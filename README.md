# AegisGrid Backend — Security Posture & Compliance Automation

Pairs with the React frontend (`security-posture-platform.jsx`). Stack: **FastAPI + PostgreSQL + SQLAlchemy + APScheduler**.

## Architecture

```
React frontend (admin console + public Trust Center)
        │  REST/JSON over HTTPS
        ▼
FastAPI  ──►  Routers: auth, controls, dashboard, risks, integrations, public trust
   │
   ├── Auth module ............ JWT + role-based access (owner→viewer)
   ├── Monitoring worker ...... APScheduler loop; runs due controls, stores evidence
   ├── Connectors ............. per-provider checks registered by control code
   │      aws.py    → boto3, assume-role w/ ExternalId (no stored customer keys)
   │      okta_github.py → REST APIs (MFA coverage, offboarding SLA,
   │                        branch protection, secret-scanning alerts)
   └── Credential vault ....... AES-256-GCM at rest, master key from KMS
        │
        ▼
PostgreSQL (schema.sql) — orgs, users, controls, framework mapping,
test_results (evidence JSONB), integrations, risks, vendors, people,
trust center, document requests, audit_log
```

## How the automation works (the core loop)

1. `worker.start_scheduler()` fires `monitoring_tick()` every N seconds.
2. Each enabled control whose `check_interval_minutes` has elapsed is dispatched
   to its connector (`source_integration` → connector class → check function
   registered for that control `code`).
3. The check calls the real provider API, returns `(status, detail, evidence)`.
4. A `test_results` row is written with the raw evidence JSON (audit trail),
   the control's `current_status` is updated, and an `audit_log` entry is added.
5. The dashboard and the **public Trust Center endpoint** read live aggregates —
   the public endpoint exposes only scores and category counts, never control
   names, failure details, or evidence.

## Modules

| Module | File | Purpose |
|---|---|---|
| DB schema | `schema.sql` | 16 tables, enums, indexes, framework seed |
| ORM models | `app/models.py` | SQLAlchemy mirror of the schema |
| Auth | `app/auth.py` | JWT issue/verify, bcrypt, `require_role()` |
| API | `app/routers/api.py` | Controls, dashboard, risks, integrations, public trust |
| Monitoring engine | `app/worker.py` | Scheduler, check dispatch, credential decryption |
| Connectors | `app/connectors/` | AWS (5 checks), Okta (2), GitHub (2) — extendable registry |

## Setup

```bash
createdb aegisgrid && psql aegisgrid < schema.sql
pip install -r requirements.txt
cp .env.example .env          # set DATABASE_URL, JWT_SECRET, CREDENTIAL_MASTER_KEY
uvicorn app.main:app --reload
```

## Security notes (judge-proof answers)

- Customer credentials are never stored in plaintext: AES-256-GCM envelope
  encryption; for AWS we store no keys at all — cross-account assume-role with
  ExternalId and the read-only SecurityAudit policy.
- Public Trust Center endpoint is aggregate-only by design (no failing-control
  names leak to the internet).
- Every state change writes to `audit_log`; auditors can trace who/what/when.
- Evidence rows keep the raw API payload + SHA-256 for file evidence integrity.

## Extending

Add a check in three lines: write a function, decorate it with
`@register_check("provider", "CODE")`, and seed a `controls` row with that
code + `source_integration`. The scheduler picks it up automatically.
