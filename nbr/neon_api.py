"""Minimal client for the Neon API v2 branch lifecycle (create, wait, connect, delete).

Uses only the standard library. The API key is read from the environment by the
caller and is never written to a receipt or a log.
"""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

DEFAULT_BASE_URL = "https://console.neon.tech/api/v2"
TERMINAL_OK = {"finished", "skipped"}
TERMINAL_BAD = {"failed", "error", "cancelled"}


class NeonAPIError(RuntimeError):
    def __init__(self, status: int, message: str):
        super().__init__(f"Neon API returned HTTP {status}: {message}")
        self.status = status


class NeonAPI:
    def __init__(self, api_key: str, base_url: str = DEFAULT_BASE_URL, timeout: float = 30.0):
        if not api_key:
            raise ValueError("a Neon API key is required")
        self._key = api_key
        self._base = base_url.rstrip("/")
        self._timeout = timeout

    def _request(self, method: str, path: str, body: Any = None, query: dict | None = None) -> Any:
        url = self._base + path
        if query:
            url += "?" + urllib.parse.urlencode(query)
        data = None if body is None else json.dumps(body).encode()
        req = urllib.request.Request(url, data=data, method=method)
        req.add_header("Authorization", f"Bearer {self._key}")
        req.add_header("Accept", "application/json")
        if data is not None:
            req.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(req, timeout=self._timeout) as resp:
                text = resp.read().decode() or "null"
                return json.loads(text)
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode(errors="replace")[:300]
            raise NeonAPIError(exc.code, detail) from None

    def create_branch(
        self, project_id: str, name: str, parent_id: str | None, expires_at: str | None
    ) -> dict[str, Any]:
        return self._request("POST", f"/projects/{project_id}/branches", create_branch_body(name, parent_id, expires_at))

    def wait_for_operations(self, project_id: str, operation_ids: list[str], timeout: float = 180.0) -> None:
        deadline = time.monotonic() + timeout
        pending = list(operation_ids)
        while pending:
            op_id = pending[0]
            op = self._request("GET", f"/projects/{project_id}/operations/{op_id}")["operation"]
            status = op.get("status")
            if status in TERMINAL_OK:
                pending.pop(0)
                continue
            if status in TERMINAL_BAD:
                raise RuntimeError(f"Neon operation {op_id} ({op.get('action')}) ended as {status}")
            if time.monotonic() > deadline:
                raise TimeoutError(f"Neon operation {op_id} still {status} after {timeout}s")
            time.sleep(1.0)

    def connection_uri(self, project_id: str, branch_id: str, database: str, role: str) -> str:
        res = self._request(
            "GET",
            f"/projects/{project_id}/connection_uri",
            query={"branch_id": branch_id, "database_name": database, "role_name": role},
        )
        return res["uri"]

    def delete_branch(self, project_id: str, branch_id: str) -> dict[str, Any]:
        return self._request("DELETE", f"/projects/{project_id}/branches/{branch_id}")

    def get_branch_status(self, project_id: str, branch_id: str) -> int:
        """HTTP status of GET branch: 200 while it exists, 404 once it is gone."""
        try:
            self._request("GET", f"/projects/{project_id}/branches/{branch_id}")
            return 200
        except NeonAPIError as exc:
            if exc.status == 404:
                return 404
            raise


def create_branch_body(name: str, parent_id: str | None, expires_at: str | None) -> dict[str, Any]:
    """Request body for POST /projects/{id}/branches, with one read-write compute."""
    branch: dict[str, Any] = {"name": name}
    if parent_id:
        branch["parent_id"] = parent_id
    if expires_at:
        # Safety net: Neon deletes the branch itself at this time if teardown never runs.
        branch["expires_at"] = expires_at
    return {"branch": branch, "endpoints": [{"type": "read_write"}]}


def parse_create_response(res: dict[str, Any]) -> dict[str, Any]:
    """Keep only non-secret fields. Connection URIs and passwords are dropped here."""
    branch = res["branch"]
    endpoints = res.get("endpoints") or []
    return {
        "branch_id": branch["id"],
        "branch_name": branch.get("name"),
        "parent_branch_id": branch.get("parent_id"),
        "parent_lsn": branch.get("parent_lsn"),
        "branch_created_at": branch.get("created_at"),
        "branch_expires_at": branch.get("expires_at"),
        "endpoint_ids": sorted(e["id"] for e in endpoints if "id" in e),
        "operation_ids": [op["id"] for op in res.get("operations") or [] if "id" in op],
    }
