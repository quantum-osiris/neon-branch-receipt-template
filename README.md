# Neon branch receipt template

Create a throwaway Neon branch, run a fixed set of SQL checks on it, delete the
branch, and write a signed receipt of what happened that anyone with your public
key can verify.

```
create branch ──> run checks ──> delete branch ──> confirm it is gone ──> sign receipt
   (Neon API)     (Postgres)      (Neon API)        (GET returns 404)     (Ed25519)
```

The branch is created with an `expires_at` 30 minutes out, so Neon removes it
even if the script is killed before teardown.

## Run it

Requirements: Python 3.10+, a Neon project, and a Neon API key in your environment.

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt

# 1. Make a signing key (private key stays in .keys/, which git ignores)
python -m nbr keygen --out .keys/receipt-signer

# 2. Run: create branch, run checks/plan.json, delete branch, sign receipt
export NEON_API_KEY=...            # your own key; never commit it
python -m nbr run --project-id <your-project-id>
#   optional: --parent-branch-id br-...  (default: the project's default branch)
#             --database neondb --role neondb_owner --ttl-minutes 30

# 3. Verify, trusting only the public key you choose
python -m nbr verify receipts/<receipt-id>.json \
    --pubkey .keys/receipt-signer.pub --plan checks/plan.json
```

`run` exits 0 only when every step passed and the branch was confirmed gone.

Verify the example receipt from a real run on 2026-12-18:

```bash
python -m nbr verify receipts/2026-12-18-neon-run.json \
    --pubkey receipts/2026-12-18-signer.pub --plan checks/plan.json
```

Run the tests (the end-to-end test needs local PostgreSQL binaries; set `PG_BIN`):

```bash
pip install pytest && python -m pytest -q
```

## What the checks do

`checks/plan.json` lists the steps in order. Each step points at one SQL file:

| Step | Kind | What it does |
|---|---|---|
| `migrate` | migration | Creates `receipt_demo_items` with a `CHECK (qty >= 0)` and inserts 3 rows, in one transaction |
| `row_totals` | assert | Expects 3 rows with quantities summing to 17 |
| `check_constraint` | assert | Expects the constraint to exist with that definition |
| `server_version` | observe | Records the Postgres major version |

Replace these with your own migration and queries. Assert and observe queries
should return text columns (`::text`) so results compare the same whatever driver
ran them. The run stops at the first failing step, then still deletes the branch.

## The receipt

```json
{
  "format": "neon-branch-receipt/v1",
  "body": {
    "receipt_id": "...", "template_version": "0.1.0",
    "executor": {"name": "...", "note": "..."},
    "neon": {"project_id", "branch_id", "branch_name", "parent_branch_id",
             "parent_lsn", "branch_created_at", "branch_expires_at", "endpoint_ids"},
    "plan": {"plan_sha256": "...", "steps": [{"id", "kind", "sql_sha256"}]},
    "results": [{"id", "kind", "ok", "sql_sha256", "rows", "rows_sha256",
                 "expect_sha256", "started_at", "finished_at"}],
    "teardown": {"delete_requested_at", "method", "checked_at", "ok", ...},
    "outcome": "pass | fail",
    "started_at": "...", "finished_at": "..."
  },
  "signature": {"alg": "ed25519", "key_id": "sha256 of public key",
                "public_key_hint": "...", "body_sha256": "...", "value": "base64url"}
}
```

The signature covers the bytes `neon-branch-receipt/v1\0` followed by the RFC 8785
canonical JSON of `body`. Floats are not allowed anywhere in the body.

`verify` fails when:

- no trusted public key is given, or the receipt's `key_id` is not one you trust
  (the key copy inside the receipt is never trusted by itself);
- the signature does not match the body (any edited field, row or timestamp);
- `outcome` does not follow from the signed results and teardown;
- a `rows_sha256` does not match its rows, or results are out of plan order;
- with `--plan`, the plan or any SQL file differs from what the receipt names.

Connection strings, passwords and the API key are never written to the receipt.

## What a receipt proves, and what it doesn't

It proves:

- whoever holds the private key signed exactly this body, and nobody changed it since;
- which plan and SQL files (by SHA-256) the signer says ran, and the rows the
  signer says came back;
- the signer says the branch was deleted and that Neon answered 404 afterwards.

It does not prove:

- that the events happened. The signer reports them. A dishonest signer can sign
  anything; the receipt only makes later edits detectable.
- the times. Timestamps come from the signer's clock, not a trusted time source.
- who the signer is. That depends on how you publish and pin the public key.
- that the parent branch was untouched. Branch writes are isolated by Neon, but
  the template does not check the parent.
- that data is erased. A 404 shows the branch is gone from the API; it says
  nothing about Neon's internal retention.
- anything about compliance with any standard or regulation.

## Two ways to produce a receipt

- `run`: this tool makes every Neon API call (stdlib HTTP client) and runs every
  query (psycopg). `executor.name` is `neon-api+psycopg`.
- `record`: signs a receipt from an observations file captured by some other
  executor (for example an MCP client). The same parsing, evaluation and signing
  code runs, but the receipt is only as good as that executor's report, and
  `executor.note` should say how it ran. `record` refuses observation files that
  contain connection strings or password fields.

## How this was tested (2026-12-18)

- **Local:** 16 tests pass. They cover signing, tamper detection, untrusted and
  swapped keys, inconsistent outcomes, plan changes, secret scrubbing, and three
  `run` cases end to end against a local mock of the Neon API and a real local
  PostgreSQL 16 (pass, failed assert, failed migration). The mock follows the API
  shapes this tool expects; it is not Neon.
- **Neon:** the example receipt `receipts/2026-12-18-neon-run.json` comes from a
  real branch (`br-silent-base-avsgv919`, Postgres 18), made with `record`. The
  branch create and delete went to the Neon API with the exact request body this
  tool builds, and the SQL ran through Neon's MCP tools: the migration file was
  sent as its two statements in one transaction. All 4 steps passed and
  `GET branch` returned 404 after the delete. The Neon project id was replaced
  with `redacted` before the receipt was signed, as its `executor.note` says.
  The `run` command's own HTTP client
  and psycopg path have not yet been run against Neon itself.

## Layout

```
nbr/            canonical.py keys.py checks.py executor.py neon_api.py receipt.py cli.py
checks/         plan.json and its SQL files
receipts/       example receipt and the public key that verifies it
tests/          unit tests and the local end-to-end test
```

## License

MIT. See [LICENSE](LICENSE).
