import copy
import json
from pathlib import Path

import pytest

from nbr import keys
from nbr.canonical import canonical_bytes
from nbr.checks import evaluate, load_plan
from nbr.cli import _assert_no_secrets, main
from nbr.receipt import sign, verify

ROOT = Path(__file__).resolve().parents[1]
PLAN = ROOT / "checks" / "plan.json"


def _body(plan, results, teardown_ok=True, outcome=None):
    from nbr.receipt import outcome_of

    return {
        "receipt_id": "00000000-0000-4000-8000-000000000000",
        "template_version": "test",
        "executor": {"name": "test", "note": "unit test"},
        "neon": {"project_id": "p", "branch_id": "br-x"},
        "plan": {"plan_sha256": plan.plan_sha256,
                 "steps": [{"id": s.id, "kind": s.kind, "sql_sha256": s.sql_sha256} for s in plan.steps]},
        "results": results,
        "teardown": {"ok": teardown_ok},
        "outcome": outcome or outcome_of(results, len(plan.steps), teardown_ok),
        "started_at": "2026-01-01T00:00:00.000000Z",
        "finished_at": "2026-01-01T00:00:01.000000Z",
    }


def _passing_results(plan):
    rows = {"row_totals": [["3", "17"]],
            "check_constraint": [["receipt_demo_items_qty_check", "CHECK ((qty >= 0))"]],
            "server_version": [["17"]]}
    return [evaluate(s, rows.get(s.id), None) for s in plan.steps]


@pytest.fixture
def keypair(tmp_path):
    key_path, pub_path = keys.generate(tmp_path / "k")
    return keys.load_private(key_path), keys.load_public_hex(pub_path.read_text()), key_path, pub_path


def test_sign_and_verify(keypair):
    private, public, *_ = keypair
    plan = load_plan(PLAN)
    receipt = sign(_body(plan, _passing_results(plan)), private)
    assert receipt["body"]["outcome"] == "pass"
    assert verify(receipt, [public]) == []


def test_key_file_mode_and_no_overwrite(keypair, tmp_path):
    *_, key_path, _ = keypair
    assert oct(key_path.stat().st_mode & 0o777) == "0o600"
    with pytest.raises(FileExistsError):
        keys.generate(tmp_path / "k")


def test_tampered_body_fails(keypair):
    private, public, *_ = keypair
    plan = load_plan(PLAN)
    receipt = sign(_body(plan, _passing_results(plan)), private)
    bad = copy.deepcopy(receipt)
    bad["body"]["neon"]["branch_id"] = "br-other"
    assert "signature does not match the body" in verify(bad, [public])


def test_embedded_key_is_not_trusted(keypair, tmp_path):
    private, public, *_ = keypair
    plan = load_plan(PLAN)
    receipt = sign(_body(plan, _passing_results(plan)), private)
    assert verify(receipt, [])[0].startswith("no trusted public key")
    _, other_pub = keys.generate(tmp_path / "other")
    other = keys.load_public_hex(other_pub.read_text())
    assert "not one of the trusted keys" in verify(receipt, [other])[0]


def test_resigned_with_attacker_key_and_swapped_hint_fails(keypair, tmp_path):
    private, public, *_ = keypair
    plan = load_plan(PLAN)
    body = _body(plan, _passing_results(plan))
    attacker_key, _ = keys.generate(tmp_path / "attacker")
    forged = sign(body, keys.load_private(attacker_key))
    forged["signature"]["key_id"] = keys.key_id(public)  # claim the trusted key id
    assert verify(forged, [public]) == ["signature does not match the body"]


def test_signed_but_inconsistent_outcome_is_flagged(keypair):
    private, public, *_ = keypair
    plan = load_plan(PLAN)
    results = _passing_results(plan)
    results[1]["ok"] = False
    receipt = sign(_body(plan, results, outcome="pass"), private)
    assert any("outcome says 'pass'" in p for p in verify(receipt, [public]))


def test_teardown_failure_means_fail(keypair):
    private, public, *_ = keypair
    plan = load_plan(PLAN)
    receipt = sign(_body(plan, _passing_results(plan), teardown_ok=False), private)
    assert receipt["body"]["outcome"] == "fail"
    assert verify(receipt, [public]) == []


def test_wrong_rows_fail_assert():
    plan = load_plan(PLAN)
    step = plan.steps[1]
    assert evaluate(step, [[3, 17]], None)["ok"] is True  # ints normalize to text
    assert evaluate(step, [["3", "18"]], None)["ok"] is False


def test_floats_rejected():
    with pytest.raises(ValueError):
        canonical_bytes({"x": 1.5})


def test_unknown_plan_fields_rejected(tmp_path):
    (tmp_path / "a.sql").write_text("select 1")
    (tmp_path / "plan.json").write_text(json.dumps(
        {"steps": [{"id": "a", "kind": "observe", "sql": "a.sql", "timeout": 5}]}))
    with pytest.raises(ValueError, match="unknown step fields"):
        load_plan(tmp_path / "plan.json")


def test_sql_outside_plan_folder_rejected(tmp_path):
    (tmp_path / "sub").mkdir()
    (tmp_path / "a.sql").write_text("select 1")
    (tmp_path / "sub" / "plan.json").write_text(json.dumps(
        {"steps": [{"id": "a", "kind": "observe", "sql": "../a.sql"}]}))
    with pytest.raises(ValueError, match="under the plan"):
        load_plan(tmp_path / "sub" / "plan.json")


def test_observations_with_secrets_rejected():
    with pytest.raises(ValueError):
        _assert_no_secrets({"create_response": {"connection_uris": []}})
    with pytest.raises(ValueError):
        _assert_no_secrets({"x": ["postgresql://u:p@h/db"]})


def test_cli_verify_detects_plan_change(keypair, tmp_path, capsys):
    private, public, key_path, pub_path = keypair
    plan = load_plan(PLAN)
    rpath = tmp_path / "r.json"
    rpath.write_text(json.dumps(sign(_body(plan, _passing_results(plan)), private)))
    assert main(["verify", str(rpath), "--pubkey", str(pub_path), "--plan", str(PLAN)]) == 0
    changed = tmp_path / "plan2"
    changed.mkdir()
    for f in (ROOT / "checks").iterdir():
        (changed / f.name).write_bytes(f.read_bytes())
    (changed / "assert_row_totals.sql").write_text("SELECT '3', '17';\n")
    assert main(["verify", str(rpath), "--pubkey", str(pub_path), "--plan", str(changed / "plan.json")]) == 1
    assert "plan_sha256 differs" in capsys.readouterr().out
