"""End-to-end test of 'run' against a local mock of the Neon API and a real local Postgres.

The mock follows the request and response shapes this template expects from the
Neon API v2. It is not Neon: passing here shows the tool's own logic works, not
that Neon behaves the same way.
"""

import json
import os
import shutil
import socket
import subprocess
import tempfile
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from nbr import keys
from nbr.cli import main
from nbr.receipt import verify

ROOT = Path(__file__).resolve().parents[1]
PG_BIN = Path(os.environ.get("PG_BIN", "/usr/lib/postgresql/16/bin"))
API_KEY = "test-key-not-real"


def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _as_pg_user(cmd):
    if os.geteuid() == 0:
        return ["runuser", "-u", "postgres", "--"] + cmd
    return cmd


@pytest.fixture(scope="module")
def local_pg():
    if not (PG_BIN / "initdb").exists():
        pytest.skip("local Postgres binaries not found; set PG_BIN")
    data = Path(tempfile.mkdtemp(prefix="nbr-pg-"))
    if os.geteuid() == 0:
        shutil.chown(data, "postgres", "postgres")
    port = _free_port()
    subprocess.run(_as_pg_user([str(PG_BIN / "initdb"), "-D", str(data / "d"), "-A", "trust", "-U", "postgres"]),
                   check=True, capture_output=True)
    proc = subprocess.Popen(_as_pg_user([str(PG_BIN / "postgres"), "-D", str(data / "d"), "-p", str(port),
                                         "-k", str(data), "-c", "listen_addresses=127.0.0.1"]),
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(100):
        if subprocess.run([str(PG_BIN / "pg_isready"), "-h", "127.0.0.1", "-p", str(port)],
                          capture_output=True).returncode == 0:
            break
        time.sleep(0.1)
    yield port
    proc.terminate()
    proc.wait(timeout=10)
    shutil.rmtree(data, ignore_errors=True)


class MockNeon:
    def __init__(self, pg_port):
        self.pg_port = pg_port
        self.requests = []
        self.branches = {}
        self.op_polls = {}
        self.counter = 0
        mock = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _send(self, code, obj):
                data = json.dumps(obj).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def _handle(self, method):
                length = int(self.headers.get("Content-Length") or 0)
                body = json.loads(self.rfile.read(length)) if length else None
                mock.requests.append((method, self.path, body, self.headers.get("Authorization")))
                if self.headers.get("Authorization") != f"Bearer {API_KEY}":
                    return self._send(401, {"message": "bad key"})
                code, obj = mock.route(method, self.path, body)
                self._send(code, obj)

            def do_GET(self):
                self._handle("GET")

            def do_POST(self):
                self._handle("POST")

            def do_DELETE(self):
                self._handle("DELETE")

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.base_url = f"http://127.0.0.1:{self.server.server_address[1]}/api/v2"

    def route(self, method, path, body):
        parts = path.split("?")[0].split("/")[3:]  # after /api/v2
        if method == "POST" and parts[2:] == ["branches"]:
            self.counter += 1
            bid = f"br-mock-{self.counter}"
            db = f"branch_{uuid.uuid4().hex[:12]}"
            subprocess.run([str(PG_BIN / "createdb"), "-h", "127.0.0.1", "-p", str(self.pg_port),
                            "-U", "postgres", db], check=True)
            self.branches[bid] = {"db": db, "alive": True}
            branch = {"id": bid, "name": body["branch"]["name"], "parent_id": "br-parent",
                      "parent_lsn": "0/1A2B3C4", "created_at": "2026-01-01T00:00:00Z",
                      "expires_at": body["branch"].get("expires_at")}
            return 201, {"branch": branch, "endpoints": [{"id": f"ep-mock-{self.counter}"}],
                         "operations": [{"id": f"op-create-{self.counter}", "status": "running"}],
                         "connection_uris": [{"connection_uri": "postgresql://secret@should-not-leak/db"}]}
        if method == "GET" and parts[2] == "operations":
            n = self.op_polls.get(parts[3], 0)
            self.op_polls[parts[3]] = n + 1
            return 200, {"operation": {"id": parts[3], "action": "x",
                                       "status": "finished" if n >= 1 else "running"}}
        if method == "GET" and parts[2] == "connection_uri":
            from urllib.parse import parse_qs, urlparse
            q = parse_qs(urlparse(path).query)
            db = self.branches[q["branch_id"][0]]["db"]
            return 200, {"uri": f"postgresql://postgres@127.0.0.1:{self.pg_port}/{db}"}
        if parts[2] == "branches" and len(parts) == 4:
            br = self.branches.get(parts[3])
            if method == "DELETE" and br and br["alive"]:
                br["alive"] = False
                return 200, {"branch": {"id": parts[3]}, "operations": [{"id": f"op-del-{parts[3]}"}]}
            if method == "GET":
                return (200, {"branch": {"id": parts[3]}}) if br and br["alive"] else (404, {"message": "not found"})
        return 404, {"message": f"unhandled {method} {path}"}


@pytest.fixture
def signer(tmp_path):
    key_path, pub_path = keys.generate(tmp_path / "signer")
    return key_path, pub_path


def _run(mock, signer, tmp_path, plan=ROOT / "checks" / "plan.json"):
    key_path, _ = signer
    out = tmp_path / "receipt.json"
    os.environ["NEON_API_KEY"] = API_KEY
    try:
        rc = main(["run", "--project-id", "proj-mock", "--plan", str(plan), "--key", str(key_path),
                   "--api-base-url", mock.base_url, "--database", "ignored", "--role", "ignored",
                   "--out", str(out)])
    finally:
        del os.environ["NEON_API_KEY"]
    return rc, out


def test_run_end_to_end_passes_and_tears_down(local_pg, signer, tmp_path):
    mock = MockNeon(local_pg)
    rc, out = _run(mock, signer, tmp_path)
    receipt = json.loads(out.read_text())
    assert rc == 0, receipt["body"]
    body = receipt["body"]
    assert body["outcome"] == "pass"
    assert [r["id"] for r in body["results"]] == ["migrate", "row_totals", "check_constraint", "server_version"]
    assert body["results"][3]["rows"] == [["16"]]
    assert body["teardown"]["ok"] is True and body["teardown"]["get_branch_http_status_after"] == 404
    assert body["neon"]["branch_id"] == "br-mock-1" and body["neon"]["parent_branch_id"] == "br-parent"
    assert not mock.branches["br-mock-1"]["alive"]
    # request shape: one read-write endpoint and an expires_at safety net
    post = [r for r in mock.requests if r[0] == "POST"][0]
    assert post[2]["endpoints"] == [{"type": "read_write"}]
    assert post[2]["branch"]["expires_at"].endswith("Z")
    # no secrets in the receipt
    text = out.read_text()
    assert "postgresql://" not in text and API_KEY not in text and "secret" not in text
    pub = keys.load_public_hex(signer[1].read_text())
    assert verify(receipt, [pub]) == []


def test_failed_assert_still_tears_down(local_pg, signer, tmp_path):
    plan_dir = tmp_path / "plan"
    plan_dir.mkdir()
    for f in (ROOT / "checks").iterdir():
        (plan_dir / f.name).write_bytes(f.read_bytes())
    plan = json.loads((plan_dir / "plan.json").read_text())
    plan["steps"][1]["expect"] = [["3", "999"]]
    (plan_dir / "plan.json").write_text(json.dumps(plan))
    mock = MockNeon(local_pg)
    rc, out = _run(mock, signer, tmp_path, plan_dir / "plan.json")
    body = json.loads(out.read_text())["body"]
    assert rc == 1 and body["outcome"] == "fail"
    assert [r["ok"] for r in body["results"]] == [True, False]  # stops at first failure
    assert body["teardown"]["ok"] is True
    assert not mock.branches["br-mock-1"]["alive"]


def test_failed_migration_rolls_back_and_tears_down(local_pg, signer, tmp_path):
    plan_dir = tmp_path / "plan"
    plan_dir.mkdir()
    for f in (ROOT / "checks").iterdir():
        (plan_dir / f.name).write_bytes(f.read_bytes())
    (plan_dir / "001_migration.sql").write_text(
        (ROOT / "checks" / "001_migration.sql").read_text() + "INSERT INTO receipt_demo_items VALUES (4, 'D', -1);\n")
    mock = MockNeon(local_pg)
    rc, out = _run(mock, signer, tmp_path, plan_dir / "plan.json")
    body = json.loads(out.read_text())["body"]
    assert rc == 1 and body["results"][0]["ok"] is False
    assert "CheckViolation" in body["results"][0]["error"]
    assert body["teardown"]["ok"] is True
