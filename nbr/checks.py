"""Check plan: which SQL runs on the branch, and what each query must return.

A plan is a JSON file listing steps in order. Each step names one SQL file
(relative to the plan) and a kind:

- "migration": run the whole file in one transaction; it passes if it commits.
- "assert": run one query; it passes if the rows equal "expect" exactly.
- "observe": run one query and record the rows; it always passes if it runs.

Assertion and observation queries should return text columns (cast with ::text)
so results compare the same whatever driver ran them.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .canonical import canonical_bytes, sha256_hex

KINDS = {"migration", "assert", "observe"}
STEP_KEYS = {"id", "kind", "sql", "expect", "description"}


@dataclass(frozen=True)
class Step:
    id: str
    kind: str
    sql_path: Path
    sql_text: str
    sql_sha256: str
    expect: list[list[Any]] | None
    description: str = ""


@dataclass(frozen=True)
class Plan:
    path: Path
    plan_sha256: str
    steps: list[Step] = field(default_factory=list)


def load_plan(path: Path) -> Plan:
    raw = path.read_bytes()
    data = json.loads(raw)
    if set(data) - {"steps", "description"}:
        raise ValueError(f"unknown plan fields: {sorted(set(data) - {'steps', 'description'})}")
    steps: list[Step] = []
    seen: set[str] = set()
    for entry in data["steps"]:
        unknown = set(entry) - STEP_KEYS
        if unknown:
            raise ValueError(f"unknown step fields {sorted(unknown)} in {entry.get('id')}")
        sid, kind = entry["id"], entry["kind"]
        if kind not in KINDS:
            raise ValueError(f"step {sid}: unknown kind {kind!r}")
        if sid in seen:
            raise ValueError(f"duplicate step id {sid}")
        seen.add(sid)
        expect = entry.get("expect")
        if kind == "assert" and expect is None:
            raise ValueError(f"assert step {sid} needs 'expect'")
        if kind != "assert" and expect is not None:
            raise ValueError(f"step {sid}: only assert steps take 'expect'")
        sql_path = (path.parent / entry["sql"]).resolve()
        if path.parent.resolve() not in sql_path.parents:
            raise ValueError(f"step {sid}: SQL file must sit under the plan's folder")
        sql_bytes = sql_path.read_bytes()
        steps.append(
            Step(
                id=sid,
                kind=kind,
                sql_path=sql_path,
                sql_text=sql_bytes.decode("utf-8"),
                sql_sha256=sha256_hex(sql_bytes),
                expect=expect,
                description=entry.get("description", ""),
            )
        )
    # The plan digest covers the plan file and every SQL file it names.
    digest_input = {
        "plan_file_sha256": sha256_hex(raw),
        "steps": [{"id": s.id, "sql_sha256": s.sql_sha256} for s in steps],
    }
    return Plan(path=path, plan_sha256=sha256_hex(canonical_bytes(digest_input)), steps=steps)


def normalize_rows(rows: list[list[Any]] | list[tuple[Any, ...]]) -> list[list[str | None]]:
    """Every value becomes a string (or null) so drivers cannot disagree on types."""
    out: list[list[str | None]] = []
    for row in rows:
        out.append([None if v is None else (v if isinstance(v, str) else str(v)) for v in row])
    return out


def evaluate(step: Step, rows: list[list[Any]] | None, error: str | None) -> dict[str, Any]:
    """Turn what happened on the branch into one result record for the receipt."""
    record: dict[str, Any] = {"id": step.id, "kind": step.kind, "sql_sha256": step.sql_sha256}
    if error is not None:
        record.update(ok=False, error=error[:500])
        return record
    if step.kind == "migration":
        record["ok"] = True
        return record
    norm = normalize_rows(rows or [])
    record["rows"] = norm
    record["rows_sha256"] = sha256_hex(canonical_bytes(norm))
    if step.kind == "assert":
        record["expect_sha256"] = sha256_hex(canonical_bytes(step.expect))
        record["ok"] = norm == step.expect
    else:
        record["ok"] = True
    return record
