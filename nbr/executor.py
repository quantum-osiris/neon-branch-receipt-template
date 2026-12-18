"""Runs the check plan against a branch over a normal Postgres connection."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

import psycopg

from .checks import Plan, evaluate


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def run_plan(conninfo: str, plan: Plan, connect_timeout: int = 30) -> list[dict[str, Any]]:
    """Run every step in order; stop after the first failure. Never logs conninfo."""
    results: list[dict[str, Any]] = []
    with psycopg.connect(conninfo, connect_timeout=connect_timeout, autocommit=True) as conn:
        for step in plan.steps:
            started = utc_now()
            rows: list[Any] | None = None
            error: str | None = None
            try:
                if step.kind == "migration":
                    # No parameters, so psycopg sends the file as one simple query:
                    # several statements, all or nothing inside this transaction.
                    with conn.transaction():
                        conn.execute(step.sql_text)
                else:
                    with conn.transaction():
                        cur = conn.execute(step.sql_text)
                        rows = [list(r) for r in cur.fetchall()]
            except psycopg.Error as exc:
                error = f"{type(exc).__name__}: {exc}".strip()
            record = evaluate(step, rows, error)
            record["started_at"] = started
            record["finished_at"] = utc_now()
            results.append(record)
            if not record["ok"]:
                break
    return results
