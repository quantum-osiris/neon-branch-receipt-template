"""Command line: keygen, run, record, verify."""

from __future__ import annotations

import argparse
import json
import os
import sys
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from . import TEMPLATE_VERSION
from . import keys as keymod
from .checks import evaluate, load_plan
from .neon_api import DEFAULT_BASE_URL, NeonAPI, parse_create_response
from .receipt import outcome_of, sign, verify

SECRET_MARKERS = ("postgres://", "postgresql://", "npg_")
SECRET_KEYS = {"password", "connection_uri", "connection_uris", "uri", "api_key"}


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _write_receipt(receipt: dict[str, Any], out: Path) -> None:
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(receipt, indent=2, ensure_ascii=False) + "\n")


def _plan_summary(plan) -> dict[str, Any]:
    return {
        "plan_sha256": plan.plan_sha256,
        "steps": [{"id": s.id, "kind": s.kind, "sql_sha256": s.sql_sha256} for s in plan.steps],
    }


def _body(*, executor, neon, plan, results, teardown, started, finished) -> dict[str, Any]:
    return {
        "receipt_id": str(uuid.uuid4()),
        "template_version": TEMPLATE_VERSION,
        "executor": executor,
        "neon": neon,
        "plan": _plan_summary(plan),
        "results": results,
        "teardown": teardown,
        "outcome": outcome_of(results, len(plan.steps), teardown.get("ok") is True),
        "started_at": started,
        "finished_at": finished,
    }


def cmd_keygen(args) -> int:
    key_path, pub_path = keymod.generate(Path(args.out))
    pub = keymod.load_public_hex(pub_path.read_text())
    print(f"private key: {key_path} (keep it out of git)")
    print(f"public key:  {pub_path}")
    print(f"key_id:      {keymod.key_id(pub)}")
    return 0


def cmd_run(args) -> int:
    from .executor import run_plan  # imported here so 'verify' works without psycopg

    api_key = os.environ.get("NEON_API_KEY", "")
    if not api_key:
        print("NEON_API_KEY is not set", file=sys.stderr)
        return 2
    plan = load_plan(Path(args.plan))
    private = keymod.load_private(Path(args.key))
    api = NeonAPI(api_key, base_url=args.api_base_url)

    started_dt = _now()
    name = args.branch_name or f"receipt-check-{started_dt.strftime('%Y%m%dT%H%M%SZ')}"
    expires_at = None
    if args.ttl_minutes > 0:
        expires_at = (started_dt + timedelta(minutes=args.ttl_minutes)).strftime("%Y-%m-%dT%H:%M:%SZ")

    created = parse_create_response(api.create_branch(args.project_id, name, args.parent_branch_id, expires_at))
    branch_id = created["branch_id"]
    print(f"created branch {branch_id} ({name})")
    results: list[dict[str, Any]] = []
    run_error = None
    try:
        api.wait_for_operations(args.project_id, created["operation_ids"])
        uri = api.connection_uri(args.project_id, branch_id, args.database, args.role)
        results = run_plan(uri, plan)
        del uri
    except Exception as exc:  # recorded in the receipt; teardown still runs
        run_error = f"{type(exc).__name__}: {exc}"[:500]
        print(f"run error: {run_error}", file=sys.stderr)
    finally:
        teardown: dict[str, Any] = {"delete_requested_at": _iso(_now())}
        try:
            deleted = api.delete_branch(args.project_id, branch_id)
            ops = [op["id"] for op in deleted.get("operations") or [] if "id" in op]
            api.wait_for_operations(args.project_id, ops)
            status = api.get_branch_status(args.project_id, branch_id)
            teardown.update(
                method="neon-api DELETE branch, then GET branch",
                get_branch_http_status_after=status,
                checked_at=_iso(_now()),
                ok=status == 404,
            )
        except Exception as exc:
            teardown.update(ok=False, error=f"{type(exc).__name__}: {exc}"[:500])
        print(f"teardown ok: {teardown['ok']}")

    neon = {"project_id": args.project_id, **{k: v for k, v in created.items() if k != "operation_ids"}}
    executor = {"name": "neon-api+psycopg", "note": "this tool made every API call and ran every query"}
    if run_error:
        executor["run_error"] = run_error
    body = _body(
        executor=executor, neon=neon, plan=plan, results=results,
        teardown=teardown, started=_iso(started_dt), finished=_iso(_now()),
    )
    receipt = sign(body, private)
    out = Path(args.out or f"receipts/{body['receipt_id']}.json")
    _write_receipt(receipt, out)
    print(f"receipt: {out}  outcome: {body['outcome']}")
    return 0 if body["outcome"] == "pass" else 1


def _assert_no_secrets(obj: Any, path: str = "$") -> None:
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k.lower() in SECRET_KEYS:
                raise ValueError(f"observations contain a secret-looking field at {path}.{k}; remove it")
            _assert_no_secrets(v, f"{path}.{k}")
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            _assert_no_secrets(v, f"{path}[{i}]")
    elif isinstance(obj, str) and any(m in obj for m in SECRET_MARKERS):
        raise ValueError(f"observations contain a secret-looking string at {path}; remove it")


def cmd_record(args) -> int:
    """Sign a receipt from observations captured by another executor (for example an MCP client)."""
    obs = json.loads(Path(args.observations).read_text())
    _assert_no_secrets(obs)
    plan = load_plan(Path(args.plan))
    private = keymod.load_private(Path(args.key))
    created = parse_create_response(obs["create_response"])
    results = []
    for step in plan.steps:
        got = obs["steps"].get(step.id)
        if got is None:
            break
        record = evaluate(step, got.get("rows"), got.get("error"))
        record["started_at"] = got["started_at"]
        record["finished_at"] = got["finished_at"]
        results.append(record)
        if not record["ok"]:
            break
    td = obs["teardown"]
    teardown = {
        "delete_requested_at": td["delete_requested_at"],
        "method": td["method"],
        "observed_after_delete": td["observed_after_delete"],
        "checked_at": td["checked_at"],
        "ok": td["branch_absent"] is True,
    }
    neon = {"project_id": obs["project_id"], **{k: v for k, v in created.items() if k != "operation_ids"}}
    executor = {"name": obs["executor"]["name"], "note": obs["executor"]["note"]}
    body = _body(
        executor=executor, neon=neon, plan=plan, results=results,
        teardown=teardown, started=obs["started_at"], finished=obs["finished_at"],
    )
    receipt = sign(body, private)
    out = Path(args.out or f"receipts/{body['receipt_id']}.json")
    _write_receipt(receipt, out)
    print(f"receipt: {out}  outcome: {body['outcome']}")
    return 0 if body["outcome"] == "pass" else 1


def cmd_verify(args) -> int:
    receipt = json.loads(Path(args.receipt).read_text())
    trusted = [keymod.load_public_hex(Path(p).read_text()) for p in args.pubkey]
    problems = verify(receipt, trusted)
    if args.plan and not problems:
        plan = load_plan(Path(args.plan))
        if plan.plan_sha256 != receipt["body"]["plan"]["plan_sha256"]:
            problems.append("plan_sha256 differs from the plan files given with --plan")
    if problems:
        for p in problems:
            print(f"FAIL: {p}")
        return 1
    body = receipt["body"]
    print(f"OK: signature valid, key_id {receipt['signature']['key_id']}")
    print(f"    outcome {body['outcome']}, {len(body['results'])}/{len(body['plan']['steps'])} steps, "
          f"teardown ok {body['teardown']['ok']}, branch {body['neon']['branch_id']}")
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="python -m nbr", description=__doc__)
    sub = p.add_subparsers(dest="cmd", required=True)

    k = sub.add_parser("keygen", help="make a fresh Ed25519 signing key")
    k.add_argument("--out", default=".keys/receipt-signer", help="path prefix for .key and .pub")
    k.set_defaults(fn=cmd_keygen)

    r = sub.add_parser("run", help="create a branch, run the plan, sign a receipt, delete the branch")
    r.add_argument("--project-id", required=True)
    r.add_argument("--parent-branch-id", help="defaults to the project's default branch")
    r.add_argument("--branch-name")
    r.add_argument("--plan", default="checks/plan.json")
    r.add_argument("--key", default=".keys/receipt-signer.key")
    r.add_argument("--database", default="neondb")
    r.add_argument("--role", default="neondb_owner")
    r.add_argument("--ttl-minutes", type=int, default=30, help="branch expires_at safety net; 0 to omit")
    r.add_argument("--api-base-url", default=DEFAULT_BASE_URL)
    r.add_argument("--out")
    r.set_defaults(fn=cmd_run)

    rec = sub.add_parser("record", help="sign a receipt from observations another executor captured")
    rec.add_argument("--observations", required=True)
    rec.add_argument("--plan", default="checks/plan.json")
    rec.add_argument("--key", default=".keys/receipt-signer.key")
    rec.add_argument("--out")
    rec.set_defaults(fn=cmd_record)

    v = sub.add_parser("verify", help="check a receipt's signature and internal consistency")
    v.add_argument("receipt")
    v.add_argument("--pubkey", action="append", required=True, help="trusted public key file (hex); repeatable")
    v.add_argument("--plan", help="also check the receipt was made from these plan files")
    v.set_defaults(fn=cmd_verify)

    args = p.parse_args(argv)
    return args.fn(args)
