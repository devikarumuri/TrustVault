# TrustVault – Secure Document Sharing System

**Snovasys Fresher Hiring Challenge 2026**

> **Project Status (Phases 1–8 – Verified Against Live PostgreSQL 16; Render Blueprint Ready, Hosted Deployment Pending):**
> Phases 1–8 code and tests are verified: hardened `ProductionConfig` (`DEBUG=False`, `TESTING=False`, `SESSION_COOKIE_SECURE=True`, `ProxyFix`, `Strict-Transport-Security`, `Permissions-Policy`, `AUDIT_HMAC_KEY` and PostgreSQL required in production), `normalize_database_uri()` for hosted `postgres://` URLs, `GET /health` readiness probe, `render.yaml` Blueprint, `gunicorn.conf.py` & `Procfile`, dialect-aware PostgreSQL pooling, safe `503`/`500`/`409` rollback handlers, Alembic migrations (`4149add8f5e0 -> 9b7d2c4e1a30`), `Flask-Session` server-side authentication, secure upload/management, `VIEW`/`DOWNLOAD` sharing & immediate revocation, and tamper-evident HMAC audit trail. Across 70 collected Pytest tests executed against live PostgreSQL 16 (`trustvault_test_db`), **70 passed**, **0 failed**, and **0 skipped** (including all **3** PostgreSQL integration/audit-trigger tests and **4** production-readiness tests). Hosted Render deployment remains pending.

---

## Project Objective

TrustVault is a security-focused web application designed to let authenticated users upload confidential documents, share them with specific users under strict `view` or `download` permissions, revoke access immediately, and maintain a tamper-evident, append-only audit trail.

## Technology Stack

- **Frontend:** HTML, CSS, JavaScript, Bootstrap 5 (`app/templates/` & `app/static/`)
- **Backend:** Python Flask (`create_app` factory + modular Blueprints)
- **Database:** PostgreSQL
- **ORM & Migrations:** Flask-SQLAlchemy, Flask-Migrate (Alembic)
- **Authentication & Security:** `Flask-Session` (SQLAlchemy server-side store, opaque random session ID cookie, `HttpOnly`/`SameSite`/`Secure`, server-side session rotation & expiration), Werkzeug password hashing, Flask-WTF CSRF protection
- **Testing:** Pytest (`tests/test_auth.py`, `tests/test_documents.py`, `tests/test_sharing.py`, `tests/test_audit.py`, `tests/test_database_config.py`, `tests/test_postgres_integration.py`, `tests/test_production_readiness.py`)

---

## Project Structure

```text
TrustVault/
├── app/
│   ├── __init__.py                  # Flask app factory, dialect-aware DB pooling, health check, csrf/Flask-Session init, DB error handlers
│   ├── models.py                    # SQLAlchemy models (User, Document, DocumentPermission, AuditLog) + ORM mutation guards
│   ├── auth/
│   │   ├── __init__.py              # Authentication blueprint (/auth)
│   │   ├── decorators.py            # login_required and admin_required server-side guards
│   │   ├── forms.py                 # Flask-WTF RegistrationForm, LoginForm, LogoutForm
│   │   └── routes.py                # /auth/register, /auth/login, /auth/logout, /auth/dashboard
│   ├── documents/
│   │   ├── __init__.py              # Document management & sharing blueprint (/documents)
│   │   ├── authz.py                 # Reusable server-side authorization (authorize_document_access, authorize_permission_management)
│   │   ├── forms.py                 # DocumentUploadForm, DeleteDocumentForm, ShareDocumentForm, UpdatePermissionForm, RevokePermissionForm
│   │   ├── service.py               # Extension/path validation, random filenames, SHA-256 streaming, safe removal
│   │   └── routes.py                # /documents/, /upload, /<uuid>, /download, /share, /permissions/<id>/{update,revoke}, /admin, /delete
│   ├── audit/
│   │   ├── __init__.py              # Audit trail blueprint (/audit)
│   │   ├── service.py               # record_audit_event() and read-only verify_audit_chain() HMAC verifier
│   │   └── routes.py                # /audit/, /audit/documents/<uuid>, /audit/verify/<uuid> (paginated HTML & JSON)
│   ├── templates/
│   │   ├── base.html                # Shared Bootstrap 5 navy & white layout + CSRF navbar + audit/admin links
│   │   ├── auth/
│   │   │   ├── register.html        # Responsive registration page with password toggle
│   │   │   ├── login.html           # Responsive login page with password toggle
│   │   │   └── dashboard.html       # Protected user dashboard, vault summary & recent activity
│   │   ├── documents/
│   │   │   ├── index.html           # My Documents & Shared With Me dashboard, upload/share modals
│   │   │   ├── upload.html          # Dedicated document upload page
│   │   │   ├── share.html           # Share Document, recipient list, permission updates & immediate revocation
│   │   │   └── admin.html           # Admin-only document sharing governance overview
│   │   ├── audit/
│   │   │   ├── overview.html        # Owner/admin audit trail overview & chain integrity summary
│   │   │   ├── document.html        # Paginated per-document audit event history
│   │   │   └── verify.html          # Cryptographic hash-chain & HMAC verification report view
│   │   └── errors/
│   │       └── error.html           # Styled 403, 404, 413, 500, and 503 error view
│   ├── static/
│   │   ├── css/style.css            # Navy blue & white TrustVault theme
│   │   ├── js/auth.js               # Password visibility toggle behavior
│   │   └── js/documents.js          # Upload progress, delete/revoke confirmations, quick-share modal & user picker
├── migrations/
│   ├── env.py                       # Alembic environment with SQLAlchemy engine lookup & migration rollback handling
│   └── versions/
│       ├── 4149add8f5e0_*.py        # Initial schema (users, documents, document_permissions, audit_logs, sessions)
│       └── 9b7d2c4e1a30_*.py        # PostgreSQL BEFORE UPDATE & BEFORE DELETE immutability triggers on audit_logs
├── tests/
│   ├── conftest.py                  # Isolated Flask & CSRF test fixtures (.env TEST_DATABASE_URL auto-loaded)
│   ├── test_auth.py                 # Authentication & server-side session security tests (15 tests)
│   ├── test_documents.py            # Document upload, traversal, owner access, CSRF/413, delete & audit tests (24 tests)
│   ├── test_sharing.py              # Sharing, VIEW vs DOWNLOAD enforcement, immediate revocation, IDOR & admin tests (10 tests)
│   ├── test_audit.py                # Audit ORM/PostgreSQL trigger immutability, verification, tampering, access & pagination tests (10 tests)
│   ├── test_database_config.py      # DB URI validation, pooling, credential redaction & 503/500/409 rollback error tests (5 tests)
│   └── test_postgres_integration.py # Live PostgreSQL connectivity, migrations, security workflow & audit trigger tests (2 tests, @pytest.mark.postgres)
├── uploads/                         # Private server-side document storage outside app/static/
├── config.py                        # Environment-driven configuration profiles (dev, testing, production) + pool settings & URI redaction
├── pytest.ini                       # Pytest configuration (pythonpath, testpaths, postgres marker)
├── requirements.txt                 # Python package dependencies (includes psycopg2-binary & python-dotenv)
├── run.py                           # Application entry point
├── .env.example                     # Example environment variables including DB_POOL_* (secrets never hardcoded)
├── .gitignore                       # Excludes .env, virtualenvs, caches, and private uploads
├── README.md                        # Project overview, PostgreSQL setup, DB hardening, and testing guide
├── THREATS.md                       # Security threat model and G1–G5 mitigations
└── PROMPTS.md                       # Engineering prompt and architectural decision log
```

---

## Authentication Module (Phase 2)

Implemented in `app/auth/` and `app/audit/service.py`:

- **Server-Side Sessions (`Flask-Session` + SQLAlchemy):** Configured with `SESSION_TYPE = "sqlalchemy"`, `SESSION_SQLALCHEMY_TABLE = "sessions"`, `SESSION_USE_SIGNER = False` (256-bit cryptographic random session IDs per Flask-Session 0.8), `SESSION_PERMANENT = True`, `HttpOnly = True`, `SameSite = "Lax"`, and `Secure = True` (in production). Only an opaque random session identifier (`trustvault_session`) is stored in the browser cookie; all session payloads (`user_id`, `session_nonce`, expiry) reside in the database `sessions` table.
- **Registration (`GET/POST /auth/register`):** Validates `full_name`, `username`, `email`, `password` (minimum 8 chars with upper/lowercase + digit), and `confirm_password` server-side via `RegistrationForm`; rejects case-insensitive duplicate usernames and emails; hashes passwords with Werkzeug (`User.set_password`); ignores any client-submitted `role` or `user_id`; records `AUTH_REGISTER_SUCCESS` in `AuditLog`.
- **Login (`GET/POST /auth/login`):** Authenticates via email and Werkzeug `check_password_hash`; mitigates session fixation via `_rotate_and_clear_session()` (`session_interface.regenerate()` + `session.clear()`) before assigning `session["user_id"]` and `session["session_nonce"]`; prevents open redirects on `?next=`; records `AUTH_LOGIN_SUCCESS` and `AUTH_LOGIN_FAILURE` in `AuditLog`.
- **Logout (`POST /auth/logout`):** Protected by `@login_required` and Flask-WTF CSRF token; records `AUTH_LOGOUT` in `AuditLog`; deletes the server-side session record immediately via `_rotate_and_clear_session()` and redirects to `/auth/login`.
- **Protected Dashboard (`GET /auth/dashboard`):** Protected by `@login_required` and `load_logged_in_user()` (`before_app_request` verifying active DB user on every request and invalidating sessions of deactivated users); displays user profile attributes (never `password_hash`), owned and shared document counts, and recent `AuditLog` entries.

---

## Document Management & Sharing Module (Phases 3–4)

Implemented in `app/documents/`:

- **Secure Upload (`GET/POST /documents/upload`):** Protected by `@login_required` and CSRF (`DocumentUploadForm`). Validates allowed extensions (`PDF`, `DOCX`, `TXT`, `PNG`), rejects empty-stem or path-traversal/separator filenames, preserves valid extensions on non-ASCII stems and caps sanitized `original_filename` at 255 characters, rejects empty (`400`) and oversized (`413`, both via Flask `MAX_CONTENT_LENGTH` error handling and server-side byte streaming) payloads, derives canonical MIME types server-side, stores files under cryptographically random 64-char hex filenames (`secrets.token_hex(32).ext`) inside `uploads/` (outside `app/static/`), computes SHA-256 checksums, assigns `owner_id = g.current_user.id`, keeps documents private by default (zero permission rows), and records `DOC_UPLOAD` in `AuditLog`.
- **Reusable Live Authorization (`app/documents/authz.py`):** Every document access (`GET /documents/<uuid:public_id>`, `GET /documents/<uuid:public_id>/download`) calls `authorize_document_access()`, verifying authenticated active user (`is_active`), non-deleted document existence, ownership, active unrevoked/unexpired `DocumentPermission` row, and `view` vs `download` level on every request with zero permission caching or public share URLs. Permission management routes call `authorize_permission_management()` to restrict sharing/updating/revoking to the document owner or server-verified admins (`role == 'admin'`).
- **Authorized Inline View & Download (`GET /documents/<uuid:public_id>`, `GET /documents/<uuid:public_id>/download`):** `VIEW` permissions permit inline viewing (`Content-Disposition: inline`, `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`) while rejecting `/download` with `403` and `DOC_ACCESS_DENIED`. `DOWNLOAD` permissions (and owners) allow both inline view and attachment download. Successful accesses record `DOC_VIEW` / `DOC_DOWNLOAD` in `AuditLog`.
- **My Documents & Shared With Me Dashboard (`GET /documents/`):** Displays owned documents (with `Private` or `Shared (N)` status badges, quick-share modal, dedicated share page link, audit trail link, view/download/delete actions) and a **Shared With Me** section displaying active shares with `VIEW ONLY` / `DOWNLOAD` indicators and permission-appropriate actions.
- **Document Sharing & Immediate Revocation (`GET/POST /documents/<uuid:public_id>/share`, `POST .../permissions/<id>/update`, `POST .../permissions/<id>/revoke`):** Owners or admins can search/select active registered users by email and grant `VIEW` or `DOWNLOAD` access (`DOC_SHARE`), update active permission levels immediately (`DOC_SHARE`), or revoke permissions immediately (`DOC_REVOKE`). Prevents self-sharing with the owner, duplicate active permissions, cross-document `permission_id` IDOR, and non-owner tampering (`403` + `PERMISSION_CHANGE_DENIED`).
- **Admin Governance (`GET /documents/admin`):** Protected by `@admin_required`; ordinary users receive `403` + `PERMISSION_CHANGE_DENIED`, while verified admins can govern document sharing and audit verification across accounts without bypassing file view/download permission checks.
- **Secure Deletion (`POST /documents/<uuid:public_id>/delete`):** Protected by `@login_required` and CSRF. Enforces server-side ownership (`403` + `DOC_DELETE_DENIED` for non-owners), validates the target upload path, marks `is_deleted = True` and `deleted_at` and records `DOC_DELETE` atomically in SQLAlchemy, and removes the physical file from `uploads/` after commit.

---

## Tamper-Evident Audit Trail & Verification Module (Phase 5)

Implemented in `app/audit/`, `app/models.py`, and `migrations/versions/9b7d2c4e1a30_*.py`:

- **ORM & PostgreSQL Immutability Protection:**
  - ORM layer (`app/models.py`): `AuditLog` `before_update`/`before_delete` listeners plus a `Session` `do_orm_execute` listener reject instance mutations and bulk ORM `UPDATE`/`DELETE` queries with `PermissionError`.
  - PostgreSQL migration (`migrations/versions/9b7d2c4e1a30_add_audit_log_immutability_triggers.py`): Installs `prevent_audit_log_mutation()` along with `trg_audit_logs_prevent_update` (`BEFORE UPDATE ON audit_logs`) and `trg_audit_logs_prevent_delete` (`BEFORE DELETE ON audit_logs`), raising SQLSTATE `42501` on direct SQL mutations. `downgrade()` drops only the triggers and function without touching or deleting `audit_logs` rows.
- **Owner/Admin Audit Inspection (`GET /audit/`, `GET /audit/documents/<uuid:public_id>`):**
  - Strictly enforces owner-or-admin authorization (`403` + `DOC_ACCESS_DENIED` for unauthorized callers, including shared recipients who do not own the document; `404` for unknown/invalid IDs). Soft-deleted documents remain inspectable by owners and admins.
  - Supports pagination (`?page=&per_page=`), displays actor, action, document, target user, UTC timestamp, and outcome (both Bootstrap 5 HTML and sanitized `?format=json`), and never exposes secrets, password hashes, or storage paths.
- **Read-Only Hash-Chain & HMAC Verification (`GET /audit/verify/<uuid:public_id>`, `verify_audit_chain()`):**
  - Walks the ordered `AuditLog` chain in read-only mode, checking `GENESIS_HASH` linkage, consecutive `previous_hash == prev.entry_hash` links, and `HMAC-SHA256` signatures using `AUDIT_HMAC_KEY` (`hmac.compare_digest`), detecting modified entries, deleted middle/leading rows, wrong HMAC keys, and broken links without modifying any audit records.

---

## Security Guarantees Architecture (G1–G5)

| Guarantee | Architectural Mechanism |
| :--- | :--- |
| **G1: Server-side authorization for every operation** | `load_logged_in_user()` verifies `session["user_id"]` and `is_active` on every request; `@login_required` and `@admin_required` guard routes; `authorize_document_access()`, `authorize_permission_management()`, and `_get_audit_authorized_document_or_abort()` perform live DB authorization on every request regardless of UI state or submitted IDs. |
| **G2: Immediate access revocation** | `POST /documents/<uuid>/permissions/<id>/revoke` sets `is_revoked = True` and `revoked_at = utcnow()` immediately in DB; `authorize_document_access()` evaluates live `is_revoked` and `expires_at` on every view/download request with `Cache-Control: no-store` and no public URLs or cached grants. |
| **G3: Strict view and download permission enforcement** | `DocumentPermission.permission_level` is constrained at the DB level to `'view'` or `'download'`. `authorize_document_access()` enforces `view` vs `download` server-side so `VIEW` recipients receive `403` on `/download`, while `DOWNLOAD` recipients and owners can both view and download. |
| **G4: Only document owners or admins can share, revoke, or delete documents** | `authorize_permission_management()` restricts sharing, updating, and revoking exclusively to `doc.owner_id == user.id` or `user.is_admin` (`403` + `PERMISSION_CHANGE_DENIED` otherwise); deletion enforces owner-only access (`403` + `DOC_DELETE_DENIED`), and cross-document `permission_id` swaps return `404`. |
| **G5: Tamper-evident, append-only audit logging** | `AuditLog` chains each entry via `previous_hash` and `entry_hash` (`AUDIT_HMAC_KEY`), verified read-only via `verify_audit_chain()` (`/audit/verify/<uuid>`). ORM listeners (`before_update`, `before_delete`, `do_orm_execute`) and `ondelete="RESTRICT"` FKs are verified via tests; PostgreSQL `BEFORE UPDATE`/`BEFORE DELETE` triggers are implemented in Alembic revision `9b7d2c4e1a30` *(runtime PostgreSQL execution pending a live PostgreSQL instance)*. |

### Non-Negotiable Storage & Secret Rules
- **No hardcoded secrets:** `SECRET_KEY`, `DATABASE_URL`, `TEST_DATABASE_URL`, and `AUDIT_HMAC_KEY` are read solely from environment variables; `create_app()` validates both keys and SQLAlchemy URI syntax/dialects at startup (`make_url`) and raises a `RuntimeError` using `redact_database_uri()` so database passwords never appear in logs or error messages.
- **No public uploads:** `_validate_configuration()` verifies at startup that `UPLOAD_FOLDER` (`uploads/`) is never located inside `app/static/`.
- **Opaque file references:** `Document.public_id` (UUID4) is used in external routes instead of sequential database IDs, while `Document.stored_filename` uses a server-generated opaque name on disk; no public share tokens or public file URLs exist.

---

## Database Design (`app/models.py`)

### 1. `users` (`User`)
Stores user identities (`full_name`, `username`, `email`), roles (`'user'` or `'admin'`), account activation state (`is_active`), and Werkzeug-hashed passwords (`password_hash` via `set_password()` / `check_password()`).

### 2. `documents` (`Document`)
Stores metadata for confidential files without exposing internal disk paths:
- `public_id` (`UUID`, unique, indexed) for unpredictable external URLs.
- `owner_id` (`FK -> users.id`, `ondelete="RESTRICT"`).
- `original_filename` (display label) vs `stored_filename` (unique server-generated disk key in `uploads/`).
- `mime_type`, `size_bytes` (`>= 0` check constraint), `sha256_checksum`, and soft-deletion flags (`is_deleted`, `deleted_at`) to preserve audit trail references.

### 3. `document_permissions` (`DocumentPermission`)
Controls per-user document sharing:
- Unique constraint on `(document_id, user_id)` to prevent duplicate permission rows.
- `permission_level` constrained to `'view'` or `'download'`.
- `is_revoked`, `revoked_at`, `expires_at`, and `granted_by_id` (`FK -> users.id`) supporting immediate revocation (G2) and strict permission checks via `is_currently_active()`.

### 4. `audit_logs` (`AuditLog`)
Records security-relevant actions (`actor_id`, `document_id`, `target_user_id`, `action`, `outcome` in `('SUCCESS', 'DENIED', 'FAILURE')`, `ip_address`, `user_agent`, `details`, `created_at`) linked in a cryptographic hash chain (`previous_hash`, `entry_hash`). Foreign keys use `ondelete="RESTRICT"` so cascading deletes/updates cannot alter historical audit rows.

---

## PostgreSQL Setup, Pooling, Migrations & Role Hardening (Phase 6)

### Connection Pooling & Error Handling (`config.py`, `app/__init__.py`, `migrations/env.py`)
- **Environment-Driven URIs:** Runtime uses `DATABASE_URL`; tests read `TEST_DATABASE_URL` (auto-loaded from `.env` in `tests/conftest.py`). Invalid URIs or missing credentials fail fast before serving traffic.
- **Dialect-Aware Connection Pooling:** `_configure_database_pooling()` sets `pool_pre_ping = True` universally and attaches `pool_size` (`DB_POOL_SIZE`, default `5`), `max_overflow` (`DB_MAX_OVERFLOW`, default `10`), `pool_recycle` (`DB_POOL_RECYCLE`, default `1800`), and `pool_timeout` (`DB_POOL_TIMEOUT`, default `30`) whenever `SQLALCHEMY_DATABASE_URI` targets `postgresql*`, without breaking SQLite test engines.
- **Startup, Runtime & Transaction Fault Handling:**
  - Startup `Flask-Session` initialization catches `SQLAlchemyError` and raises a `RuntimeError` referencing `redact_database_uri()` instead of leaking credentials or connection URLs.
  - Runtime handlers catch `OperationalError` / `InterfaceError` (`503 Database Unavailable`) and general `SQLAlchemyError` (`500 Database Transaction Error`), rolling back failed sessions via `db.session.rollback()`.
  - `check_database_health()` executes `SELECT 1` safely and returns structured health status.
  - Permission sharing catches `IntegrityError` (`409 Conflict` with rollback), and permission update, revocation, and document deletion commit via `_commit_or_rollback()` (preserving stored files on disk if DB commit fails).
  - `migrations/env.py` wraps `context.run_migrations()` with explicit transaction rollback and exception logging.

### PostgreSQL Database & Least-Privilege Role Setup
1. **Create migration owner role and databases** (as PostgreSQL superuser `postgres`):
   ```sql
   CREATE USER trustvault_user WITH PASSWORD 'replace-with-strong-password';
   CREATE DATABASE trustvault_db OWNER trustvault_user;
   CREATE DATABASE trustvault_test_db OWNER trustvault_user;
   ```
2. **Apply and verify the Alembic migration chain (`4149add8f5e0 -> 9b7d2c4e1a30`):**
   ```bash
   flask db upgrade
   flask db current
   ```
   This creates `users`, `documents`, `document_permissions`, `audit_logs`, `sessions`, PL/pgSQL function `prevent_audit_log_mutation()`, and triggers `trg_audit_logs_prevent_update` / `trg_audit_logs_prevent_delete`.
3. **Restrict the runtime application role on `audit_logs` (Defense-in-Depth against `TRUNCATE` and trigger tampering):**
   Row-level `BEFORE UPDATE` / `BEFORE DELETE` triggers block direct `UPDATE`/`DELETE`, but PostgreSQL `TRUNCATE` bypasses row-level triggers and table owners can run `ALTER TABLE ... DISABLE TRIGGER`. In production, run migrations as `trustvault_user` (table owner) and configure the Flask app `DATABASE_URL` to connect as a **non-owner** runtime role (`trustvault_app`) with `UPDATE`, `DELETE`, and `TRUNCATE` revoked on `audit_logs`:
   ```sql
   CREATE USER trustvault_app WITH PASSWORD 'replace-with-runtime-password';

   GRANT USAGE ON SCHEMA public TO trustvault_app;
   GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE users, documents, document_permissions, sessions TO trustvault_app;
   GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO trustvault_app;

   -- Append-only enforcement on audit_logs: allow reads and appends only
   REVOKE ALL ON TABLE audit_logs FROM PUBLIC;
   REVOKE UPDATE, DELETE, TRUNCATE ON TABLE audit_logs FROM trustvault_app;
   GRANT SELECT, INSERT ON TABLE audit_logs TO trustvault_app;
   GRANT USAGE, SELECT ON SEQUENCE audit_logs_id_seq TO trustvault_app;
   ```

---

## Local Setup & Testing

1. **Create and activate a virtual environment:**
   ```bash
   python -m venv .venv
   # Windows PowerShell:
   .venv\Scripts\Activate.ps1
   # Linux/macOS:
   source .venv/bin/activate
   ```
2. **Install dependencies:**
   ```bash
   pip install -r requirements.txt
   ```
3. **Configure environment variables:**
   Copy `.env.example` to `.env` and populate strong random values for `SECRET_KEY`, `AUDIT_HMAC_KEY`, `DATABASE_URL`, `TEST_DATABASE_URL`, and optional `DB_POOL_*` settings.
4. **Run the complete Pytest suite:**
   ```bash
   python -m pytest -v -rs
   ```
   **Latest observed test results against live PostgreSQL 16 (`trustvault_test_db`, 70 collected items):**
   - **Full Pytest suite:** `70 passed`, `0 failed`, `0 skipped`
   - **PostgreSQL 16 integration & audit-trigger tests (`-m postgres`):** `3 passed` (`test_postgresql_triggers_reject_direct_update_and_delete` in `tests/test_audit.py`, plus `test_postgres_connectivity_pooling_and_migrations` and `test_postgres_full_security_workflow_and_audit_triggers` in `tests/test_postgres_integration.py`) — confirming live `BEFORE UPDATE` and `BEFORE DELETE` trigger rejection on `audit_logs`
   - **Production-readiness tests (`tests/test_production_readiness.py`):** `4 passed`
   - **Core auth, documents, sharing, audit & DB-config tests:** `63 passed` (`15` in `test_auth.py`, `24` in `test_documents.py`, `10` in `test_sharing.py`, `9` in `test_audit.py`, `5` in `test_database_config.py`)
   *(Note: If `TEST_DATABASE_URL` is unset, those 3 `@pytest.mark.postgres` tests skip explicitly rather than running on SQLite.)*
5. **Run PostgreSQL-only tests directly:**
   When `TEST_DATABASE_URL` in `.env` points to `trustvault_test_db`:
   ```bash
   python -m pytest -v -rs -m postgres
   python -m pytest -v -rs
   ```

---

## Production Deployment Guide (Phase 7 & Render Free Blueprint)

1. **Deployment Artifacts ($0/month Free Tier):**
   - [render.yaml](render.yaml): Render Blueprint defining the `trustvault-web` Python web service (`plan: free`, `startCommand: flask db upgrade && gunicorn --config gunicorn.conf.py run:app`, `healthCheckPath: /health`, private ephemeral `UPLOAD_FOLDER=uploads` outside `app/static/`) and managed PostgreSQL database `trustvault-db` (`plan: free`, `trustvault_db` / `trustvault_user`), with `generateValue: true` for `SECRET_KEY` and `AUDIT_HMAC_KEY` and `fromDatabase` wiring for `DATABASE_URL`.
   - `Procfile`: `release: flask db upgrade` and `web: gunicorn --config gunicorn.conf.py run:app`
   - `gunicorn.conf.py`: Binds `0.0.0.0:$PORT`, uses `gthread` workers (`WEB_CONCURRENCY=2`, `GUNICORN_THREADS=4`), logs to stdout/stderr, and trusts reverse-proxy headers (`FORWARDED_ALLOW_IPS`).
   - Healthcheck endpoint: `GET /health` returns `200 {"status": "healthy"}` or `503 {"status": "unhealthy"}` without exposing secrets.
   - **Render Free Tier Limitations:** Render Free web services spin down after 15 minutes of inactivity and use an **ephemeral filesystem** (uploaded files in `uploads/` are wiped on sleep, restart, or redeploy, while DB metadata remains), and Free PostgreSQL databases expire after 30 days. For persistent file storage across restarts, upgrade to a paid web plan + Persistent Disk (`sizeGB: 1`).
2. **Deploying via Render Blueprint:**
   1. Connect your private GitHub repository (`https://github.com/devikarumuri/TrustVault`) in the Render Dashboard under **Blueprints -> New Blueprint Instance**.
   2. Render reads `render.yaml`, provisions `trustvault-db` (`free`) and `trustvault-web` (`free`), generates `SECRET_KEY` and `AUDIT_HMAC_KEY`, wires `DATABASE_URL`, runs `pip install -r requirements.txt`, executes `flask db upgrade` (`4149add8f5e0 -> 9b7d2c4e1a30`) before starting Gunicorn, and exposes the app over HTTPS.
   3. Verify `GET /health` returns HTTP `200 {"status": "healthy"}` over HTTPS.
3. **Post-Deploy Least-Privilege Database Role Hardening:**
   - After `flask db upgrade` completes as `trustvault_user` (schema owner), connect to `trustvault_db` as `trustvault_user` (or admin) and apply the `trustvault_app` SQL grants from the PostgreSQL section above (`REVOKE UPDATE, DELETE, TRUNCATE ON TABLE audit_logs FROM trustvault_app;`), then update `DATABASE_URL` in Render's **Environment** tab to use `trustvault_app`.
