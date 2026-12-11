# Prompt & Architectural Engineering Log (`PROMPTS.md`)

This file documents the engineering prompts, design constraints, and architectural decisions used to build **TrustVault – Secure Document Sharing System** for the Snovasys Fresher Hiring Challenge 2026.

---

## Phase 1: Project Structure, Configuration, Database Models & Security Architecture

### Objective & Constraints
- Establish a modular Flask application structure (`app/`, `auth/`, `documents/`, `audit/`, `templates/`, `static/`, `tests/`, `migrations/`, `uploads/`).
- Configure PostgreSQL via Flask-SQLAlchemy using environment variables only (no hardcoded secrets or database credentials).
- Configure hardened Flask session cookies (`HttpOnly`, `SameSite`, `Secure`, bounded lifetime) and CSRF protection.
- Enforce private file storage outside `app/static/`.
- Design the four core database models (`User`, `Document`, `DocumentPermission`, `AuditLog`) supporting guarantees **G1–G5**.
- Produce architecture and threat-model documentation without fabricating unimplemented routes or fake functionality.

### Key Architectural Decisions Made
1. **App Factory & Fail-Fast Startup Validation (`app/__init__.py`, `config.py`):**
   - `create_app()` loads environment-specific classes from `CONFIG_MAP` (`development`, `testing`, `production`).
   - Startup explicitly fails with `RuntimeError` if `SECRET_KEY` or `SQLALCHEMY_DATABASE_URI` is missing, or if `UPLOAD_FOLDER` resolves inside `app/static/`.
2. **Non-Predictable Document Addressing (`app/models.py`):**
   - `Document` separates internal integer primary keys (`id`) from external route identifiers (`public_id` UUID4) and disk storage names (`stored_filename`), preventing IDOR enumeration and path traversal.
3. **Immediate Revocation & Strict Permission Separation (`DocumentPermission`):**
   - Enforces a unique `(document_id, user_id)` constraint and a DB `CHECK` constraint limiting `permission_level` to `'view'` or `'download'`.
   - `is_revoked`, `revoked_at`, and `expires_at` allow instant revocation checked on every request.
4. **Tamper-Evident Append-Only Audit Trail (`AuditLog`):**
   - Uses a `previous_hash` -> `entry_hash` SHA-256/HMAC chain (`AuditLog.compute_entry_hash`), SQLAlchemy `before_update`/`before_delete` event listeners, and `ondelete="RESTRICT"` foreign keys paired with soft deletion (`Document.is_deleted`, `User.is_active`).

### Planned Next Phases
- **Phase 2 (Completed):** Authentication module (`/auth/register`, `/auth/login`, `/auth/logout`, `/auth/dashboard`), SQLAlchemy-backed `Flask-Session` server-side sessions, Alembic migrations (`migrations/`), CSRF protection, Bootstrap 5 templates, and Pytest security suite.
- **Phase 3 (Completed):** Secure document upload, private `uploads/` storage confinement, owner-only inline viewing/download, My Documents dashboard, safe deletion, audit logging, and Pytest document security suite.
- **Phase 4 (Completed):** Document sharing (`VIEW` / `DOWNLOAD`), reusable live server-side authorization (`app/documents/authz.py`), immediate revocation, admin sharing governance, audit logging, and Pytest security suite.
- **Phase 5 (Completed):** Audit log inspection UI/routes (`/audit/`, `/audit/documents/<uuid>`, `/audit/verify/<uuid>`), read-only HMAC hash-chain verification & tampering detection (`verify_audit_chain`), bulk+instance ORM guards, Alembic PostgreSQL `BEFORE UPDATE`/`BEFORE DELETE` trigger migration (`9b7d2c4e1a30`), and Pytest audit suite (`tests/test_audit.py`).
- **Phase 6 (Completed):** Environment-driven `DATABASE_URL` / `TEST_DATABASE_URL` configuration, `redact_database_uri()`, dialect-aware PostgreSQL pooling (`DB_POOL_*`), startup/runtime/transaction rollback handling (`503`/`500`/`409`), `check_database_health()`, Alembic rollback hardening, least-privilege DB role documentation, `tests/test_database_config.py`, and `tests/test_postgres_integration.py`.
- **Phase 7 (Completed):** Hardened `ProductionConfig` (`DEBUG=False`, `SESSION_COOKIE_SECURE=True`, `ProxyFix`, `Strict-Transport-Security`, `Permissions-Policy`, PostgreSQL & `AUDIT_HMAC_KEY` enforced in production), `normalize_database_uri()`, `GET /health`, `gunicorn.conf.py`, `Procfile`, `requirements.txt` (`gunicorn`), `tests/test_production_readiness.py` (`4 passed`).
- **Phase 8 (Verified Locally Against PostgreSQL 16; Render Deployment Pending):** Prepared `render.yaml` Blueprint (`trustvault-web` `plan: starter` with persistent private disk `/var/data/trustvault/uploads`, `preDeployCommand: flask db upgrade`, `trustvault-db` `plan: basic-256mb`), fixed `db.session.remove()` lock cleanup in PostgreSQL tests and `ENABLE_PROXY_FIX` test isolation, and verified **70 passed, 0 failed, 0 skipped** against live PostgreSQL 16 (`trustvault_test_db`). Magic-byte inspection, rate limiting, and hosted Render deployment remain pending.

---

## Phase 2: Authentication Module

### Objective & Constraints
- Inspect and preserve the existing `app/__init__.py`, `app/models.py`, and `config.py` architecture without recreating the project.
- Implement user registration (`full_name`, `username`, `email`, `password`, `confirm_password`), email+password login, CSRF-protected logout, and a protected dashboard.
- Enforce server-side input validation, duplicate username/email checks, Werkzeug password hashing, session fixation protection, and audit logging on login.
- Build a responsive Bootstrap 5 navy-blue and white frontend (`register.html`, `login.html`, `dashboard.html`) with password visibility toggles.

### Key Implementation Decisions Made
1. **Model Extension (`app/models.py`):**
   - Added `full_name` (`String(120)`, non-null) to `User` while preserving all existing constraints and relationships.
2. **Server-Side Sessions (`config.py`, `app/__init__.py`, `app/auth/routes.py`):**
   - Replaced Flask's default client-side cookie session with `Flask-Session` (`SESSION_TYPE = "sqlalchemy"`, `SESSION_SQLALCHEMY_TABLE = "sessions"`, `SESSION_USE_SIGNER = False`, caching the SQLAlchemy session model on `db` via `_init_server_session` for multi-app/test isolation).
   - Browser cookies store only an opaque 256-bit random session ID (`trustvault_session`), while session payloads (`user_id`, `session_nonce`, `expiry`) remain server-side in the database.
   - Added `_rotate_and_clear_session()` using `session_interface.regenerate()` so login rotates the server-side `sid` (eliminating session fixation), logout deletes the server-side session row immediately, and inactive user sessions are purged on request.
   - Configured `SESSION_PERMANENT = True` with `PERMANENT_SESSION_LIFETIME` (default 30 minutes) and `SESSION_CLEANUP_N_REQUESTS = 100`.
3. **Database Migrations (`migrations/`):**
   - Initialized Flask-Migrate/Alembic and generated the initial migration (`4149add8f5e0`) covering `users` (including `full_name`), `documents`, `document_permissions`, `audit_logs`, and `sessions` without destructive operations.
4. **CSRF-Protected Logout & Unforged Roles (`app/auth/forms.py`, `app/auth/routes.py`):**
   - Logout requires `POST /auth/logout` with a valid Flask-WTF CSRF token (`LogoutForm`), preventing cross-site logout CSRF.
   - Registration explicitly assigns `role="user"` and ignores any client-submitted `role` or `user_id` parameters.
5. **Hash-Chained Authentication Audit Trail (`app/audit/service.py`):**
   - Added `record_audit_event()` to log `AUTH_REGISTER_SUCCESS`, `AUTH_LOGIN_SUCCESS`, `AUTH_LOGIN_FAILURE`, and `AUTH_LOGOUT` in the append-only `AuditLog` chain.

---

## Phase 3: Secure Document Upload & Document Management

### Objective & Constraints
- Implement authenticated document upload, owner-only private document viewing/downloading, My Documents dashboard, and owner-only document deletion while preserving all existing auth/session controls and leaving sharing unimplemented until Phase 4.

### Key Implementation Decisions Made
1. **Validation & Path Confinement (`app/documents/service.py`, `config.py`):**
   - Whitelisted `PDF`, `DOCX`, `TXT`, and `PNG` extensions and derived canonical MIME types server-side (`ALLOWED_DOCUMENT_MIME_TYPES`), never trusting client `Content-Type` headers.
   - Rejected filenames containing null bytes, `/`, `\`, or `..` before sanitizing `original_filename` with Werkzeug `secure_filename()`.
   - Generated physical storage filenames via `secrets.token_hex(32).<ext>` and verified every path resolution via `resolve_safe_upload_path()` (`candidate.parent == upload_root.resolve()`).
   - Streamed uploads in 64 KiB chunks while computing `SHA-256` checksums and enforcing `MAX_CONTENT_LENGTH` (unlinking partial files on failure or empty uploads).
2. **Owner-Only Access & Deletion (`app/documents/routes.py`):**
   - All `/documents` endpoints require `@login_required` and address documents exclusively via `UUID4` `public_id`.
   - `_get_owned_document_or_abort()` enforces `doc.owner_id == g.current_user.id`, returning `404` for missing/deleted documents and `403` (with `DOC_ACCESS_DENIED` / `DOC_DELETE_DENIED` audit events) for non-owners.
   - Deletion removes the stored physical file from `uploads/`, marks `is_deleted = True` and `deleted_at = utcnow()`, and commits a single `DOC_DELETE` audit event atomically.
3. **UI & Error Handling (`app/templates/documents/`, `app/templates/errors/error.html`, `app/__init__.py`):**
   - Built responsive Bootstrap 5 `documents/index.html` (with upload modal, progress feedback, and empty state) and `documents/upload.html`, plus styled `403`, `404`, and `413` error handlers.

### Phase 3 Continuation: Fixes, Edge-Case Hardening & Verification
1. **`413` Error Handler & Form Binding Fix (`app/__init__.py`, `app/auth/routes.py`, `app/documents/routes.py`):**
   - Fixed a `RequestEntityTooLarge` crash triggered inside `payload_too_large_error` when `inject_auth_context()` instantiated `LogoutForm()` (whose default `FlaskForm` binding inspects `request.files`) during an oversized `POST`. Passed `formdata=None` to display-only form instances (`LogoutForm`, modal `DocumentUploadForm`, and `DeleteDocumentForm`) and registered blueprints before `csrf.init_app(app)` so `g.current_user` is populated before early `400`/`413` responses render.
2. **Filename, Storage Path & Deletion Hardening (`app/documents/service.py`, `config.py`, `app/documents/routes.py`):**
   - Hardened `validate_and_sanitize_filename()` to reject empty stems (`" .pdf"`), preserve valid extensions when `secure_filename()` strips non-ASCII characters (`"日本語.pdf"` -> `"document.pdf"`), and cap `original_filename` at 255 characters.
   - Resolved relative `UPLOAD_FOLDER` values against `BASE_DIR` in `config.py`.
   - Extracted `_serve_owned_document()` to eliminate view/download duplication and record `DOC_VIEW` and `DOC_DOWNLOAD` hash-chained `AuditLog` entries; eager-loaded `Document.owner` in `list_documents()`; and updated `delete_document()` to validate the upload path and commit the soft-delete + `DOC_DELETE` audit log before unlinking the stored file.
3. **Test Harness & Expanded Security Suite (`pytest.ini`, `tests/test_documents.py`):**
   - Added `pytest.ini` (`pythonpath = .`, `testpaths = tests`) so `pytest -v` executes directly from the repository root, and added tests for empty (`0`-byte) uploads, filename edge cases, `DOC_VIEW`/`DOC_DOWNLOAD`/`DOC_DELETE` audit chaining, CSRF protection + `413` handling under `WTF_CSRF_ENABLED=True`, and soft-deleted exclusion from listings/dashboard counts (`39/39` tests passing across `tests/test_auth.py` and `tests/test_documents.py`).

---

## Phase 4: Secure Document Sharing, Permission Enforcement & Immediate Revocation

### Objective & Constraints
- Inspect and preserve all existing Phase 1–3 code, database models, authentication decorators, audit logging, and 39 passing tests without recreating the project.
- Allow document owners or server-verified admins to share documents with registered users by email under `VIEW` or `DOWNLOAD` permission levels, enforce permissions live on the server, support immediate revocation, never issue public share links or cached permissions, and record hash-chained audit logs (`DOC_SHARE`, `DOC_REVOKE`, `DOC_VIEW`, `DOC_DOWNLOAD`, `DOC_ACCESS_DENIED`, `PERMISSION_CHANGE_DENIED`).

### Key Implementation Decisions Made
1. **Reusable Server-Side Authorization Service (`app/documents/authz.py`, `app/models.py`):**
   - Created `authorize_document_access()` and `authorize_permission_management()` returning structured `AccessDecision` outcomes after verifying active `User.is_active`, non-deleted `Document`, ownership, live `DocumentPermission` status (`is_revoked == False`, unexpired `expires_at`), and `view` vs `download` level on every request.
   - Normalized naive vs. UTC-aware datetimes inside `DocumentPermission.is_currently_active()` so expiration comparisons work identically on both SQLite and PostgreSQL.
2. **Sharing, Permission Updates, Immediate Revocation & Admin Governance (`app/documents/routes.py`, `app/documents/forms.py`, `app/auth/decorators.py`):**
   - Added `ShareDocumentForm`, `UpdatePermissionForm`, and `RevokePermissionForm` using WTForms `SelectChoice` with case-insensitive email/permission normalization and strict validation against `{'view', 'download'}`.
   - Implemented `/documents/<uuid>/share` (`GET/POST`), `/documents/<uuid>/permissions/<id>/update` (`POST`), `/documents/<uuid>/permissions/<id>/revoke` (`POST`), and `@admin_required` `/documents/admin` (`GET`).
   - Prevented owner self-sharing, duplicate active permissions (while reactivating previously revoked/expired rows cleanly under `uq_document_user_permission`), forged `document_id`/`owner_id` fields, and cross-document `permission_id` IDOR (`filter_by(id=permission_id, document_id=doc.id)` -> `404`).
   - Updated `admin_required` to record `PERMISSION_CHANGE_DENIED` on denied admin access attempts.
3. **Frontend & Security Verification (`app/templates/documents/`, `app/templates/base.html`, `app/templates/auth/dashboard.html`, `app/static/js/documents.js`, `tests/test_sharing.py`):**
   - Built `documents/share.html`, `documents/admin.html`, Shared With Me & Quick Share modal in `documents/index.html`, and conditional `Admin Governance` navigation in `base.html`.
   - Added 10 comprehensive security tests in `tests/test_sharing.py` verifying sharing, `VIEW` vs `DOWNLOAD` enforcement, immediate revocation of previously working URLs, immediate permission updates, IDOR/tampering resistance, admin vs. ordinary user controls, inactive/expired user blocks, CSRF protection, and `AuditLog` HMAC chain verification (`49/49` tests passing across `tests/test_auth.py`, `tests/test_documents.py`, and `tests/test_sharing.py`).

---

## Phase 5: Complete Tamper-Evident Audit Trail

### Objective & Constraints
- Preserve all existing Phase 1–4 features and 49 passing tests without recreating the project.
- Add PostgreSQL database-level `BEFORE UPDATE` and `BEFORE DELETE` immutability triggers via Alembic migration with a safe downgrade that never deletes audit entries, alongside existing ORM listeners.
- Implement owner/admin-only audit inspection and read-only HMAC hash-chain verification routes, tampering detection, pagination, and comprehensive tests distinguishing live PostgreSQL execution from SQLite verification.

### Key Implementation Decisions Made
1. **PostgreSQL Trigger Migration & Bulk ORM Guard (`migrations/versions/9b7d2c4e1a30_add_audit_log_immutability_triggers.py`, `app/models.py`):**
   - Added Alembic revision `9b7d2c4e1a30` (revising `4149add8f5e0`) installing PL/pgSQL `prevent_audit_log_mutation()` and triggers `trg_audit_logs_prevent_update` (`BEFORE UPDATE ON audit_logs`) and `trg_audit_logs_prevent_delete` (`BEFORE DELETE ON audit_logs`) on PostgreSQL, with a safe `downgrade()` dropping only the triggers and function.
   - Strengthened `app/models.py` with a `Session` `do_orm_execute` listener blocking bulk ORM `UPDATE`/`DELETE` queries targeting `AuditLog`, complementing `before_update` and `before_delete` instance listeners.
2. **Read-Only Hash-Chain & HMAC Verification (`app/audit/service.py`):**
   - Implemented `verify_audit_chain()` (`AuditChainReport`, `AuditVerificationIssue`) checking genesis linkage (`GENESIS_HASH`), consecutive `previous_hash == prev.entry_hash` links, and `HMAC-SHA256` signatures (`AUDIT_HMAC_KEY`, normalizing UTC timestamps across SQLite and PostgreSQL) without mutating any records.
   - Detects modified entries (`modified_entry`), wrong HMAC keys, deleted middle/leading rows (`broken_chain_link`, `missing_genesis_or_broken_link`), and missing document audit logs (`missing_document_audit_entries`).
3. **Owner/Admin Audit Inspection Routes & Templates (`app/audit/routes.py`, `app/templates/audit/`, `app/templates/base.html`, `app/templates/documents/`):**
   - Implemented `GET /audit/` (`audit_overview`), `GET /audit/documents/<uuid:public_id>` (`document_audit_log`), and `GET /audit/verify/<uuid:public_id>` (`verify_document_audit`) using SQLAlchemy 2.0 `sa.select(...)` with `db.paginate()`, supporting both Bootstrap 5 HTML views and sanitized `?format=json` output without exposing `password_hash`, `stored_filename`, `UPLOAD_FOLDER`, or secret keys.
   - Enforced strict owner-or-admin checks (allowing inspection of soft-deleted documents, returning `403` + `DOC_ACCESS_DENIED` to non-owners including shared recipients, and `404` for unknown/invalid IDs).
4. **Testing & Honest Environment Reporting (`tests/test_audit.py`, `pytest.ini`):**
   - Added 10 tests in `tests/test_audit.py` covering ORM instance & bulk mutation blocks, Alembic migration structure & safe downgrade, live PostgreSQL trigger enforcement (`@pytest.mark.postgres`), valid chain verification & read-only behavior, out-of-band modification & wrong-key detection, deleted-row & broken-link detection, unauthorized inspection denial, owner/admin post-delete inspection, pagination, and full event coverage.
   - Ran `python -m pytest -v` across all 59 collected tests: `58 passed` against isolated SQLite databases, and `1 skipped` (`test_postgresql_triggers_reject_direct_update_and_delete`) because no PostgreSQL server or `TEST_DATABASE_URL` is configured on this host.

---

## Phase 6: PostgreSQL Integration & Production Database Verification

### Objective & Constraints
- Inspect the existing repository baseline (Phase 5 state) without recreating files or overwriting Phases 1–5 behavior, preserving all 58 passing SQLite tests and existing extension initialization ordering (`blueprints` registered before `csrf.init_app(app)`).
- Configure `DATABASE_URL` and `TEST_DATABASE_URL` from environment variables only, verify SQLAlchemy PostgreSQL connection pooling and `Flask-Session` database integration, verify Alembic migration chain `4149add8f5e0 -> 9b7d2c4e1a30`, document least-privilege DB role restrictions (`UPDATE`, `DELETE`, `TRUNCATE` on `audit_logs`), add PostgreSQL + error-handling tests, and report SQLite vs. PostgreSQL test results separately and honestly.

### Key Implementation Decisions Made
1. **Environment, Pooling & URI Redaction (`config.py`, `.env.example`, `tests/conftest.py`):**
   - Added `_parse_int()`, `redact_database_uri()`, and PostgreSQL pool parameters (`DB_POOL_SIZE=5`, `DB_MAX_OVERFLOW=10`, `DB_POOL_RECYCLE=1800`, `DB_POOL_TIMEOUT=30`) in `BaseConfig` while keeping `SQLALCHEMY_ENGINE_OPTIONS = {"pool_pre_ping": True}` compatible with SQLite.
   - Updated `tests/conftest.py` to call `load_dotenv(override=False)` so `.env` `TEST_DATABASE_URL` is picked up automatically when present.
2. **Startup Validation, Dialect-Aware Pooling, Health Check & Safe Fault Handlers (`app/__init__.py`):**
   - Added SQLAlchemy `make_url()` URI syntax/dialect validation in `_validate_configuration()` and attached PostgreSQL pool options (`pool_size`, `max_overflow`, `pool_recycle`, `pool_timeout`) exclusively for `postgresql*` URIs via `_configure_database_pooling()`.
   - Wrapped `_init_server_session()` DB initialization errors so redacted `RuntimeError(f"... {redact_database_uri(db_uri)}")` is raised without exposing credentials.
   - Added `check_database_health()`, null-guard on `LogoutForm` handling in `inject_auth_context()`, and global error handlers returning `503` on `OperationalError`/`InterfaceError` and `500` on `SQLAlchemyError` after `db.session.rollback()`.
3. **Migration Rollback & Route Transaction Safety (`migrations/env.py`, `app/documents/routes.py`):**
   - Updated `migrations/env.py` to resolve `current_app.extensions["migrate"].db.engine` safely and catch/rollback/log failures around `context.run_migrations()`.
   - Wrapped `share_document()` commit to handle concurrent `IntegrityError` (`uq_document_user_permission`) with rollback and HTTP `409 Conflict`, and extracted `_commit_or_rollback()` for `update_permission()`, `revoke_permission()`, and `delete_document()` (so physical upload removal never executes if DB commit fails).
4. **Tests & Honest Environment Verification (`tests/test_database_config.py`, `tests/test_postgres_integration.py`):**
   - Added 5 tests in `tests/test_database_config.py` covering missing/invalid DB URIs & credential redaction, dialect-aware pooling, sanitized startup connection errors, runtime `503`/`500` DB fault rollbacks + `check_database_health()`, and duplicate-permission `IntegrityError` `409` rollback.
   - Added 2 `@pytest.mark.postgres` integration tests in `tests/test_postgres_integration.py` verifying PostgreSQL connectivity, pooling, Alembic `4149add8f5e0 -> 9b7d2c4e1a30` schema/triggers, full auth/upload/share/VIEW/DOWNLOAD/revocation/audit workflow, and direct SQL `UPDATE`/`DELETE` rejection on `audit_logs`.
   - Inspected host environment: `psycopg2-binary` and `python-dotenv` are installed in `.venv`, **but no PostgreSQL server (`psql`, `createdb`, `pg_isready`, or Docker) is installed/running on this Windows host**. Running `.venv\Scripts\python.exe -m pytest -v -rs` produced **63 passed** (SQLite / config / fault-simulation tests), **0 failed**, **0 PostgreSQL tests passed**, and **3 explicitly skipped PostgreSQL tests** (`test_audit.py::test_postgresql_triggers_reject_direct_update_and_delete` plus both tests in `tests/test_postgres_integration.py`).

---

## Phase 7: Production Deployment & Final Security Preparation

### Objective & Constraints
- Prepare TrustVault for production Python/Gunicorn + hosted PostgreSQL deployment without recreating the project or breaking any of the 63 passing tests.

### Key Implementation Decisions Made
1. **Production Configuration & Security Invariants (`config.py`, `app/__init__.py`, `run.py`):**
   - Added `load_dotenv(override=False)` at the top of `config.py` and before `from app import create_app` in `run.py` so `.env` variables load before `BaseConfig` evaluates.
   - Added `normalize_database_uri()` to convert hosted `postgres://` URIs to `postgresql+psycopg2://`.
   - Hardened `ProductionConfig` (`DEBUG=False`, `TESTING=False`, `SESSION_COOKIE_SECURE=True`, `PREFERRED_URL_SCHEME="https"`, `WTF_CSRF_ENABLED=True`, `ENABLE_PROXY_FIX=True`) and enforced in `_validate_configuration()` that production rejects `DEBUG=True`, `TESTING=True`, `SESSION_COOKIE_SECURE=False`, `WTF_CSRF_ENABLED=False`, `sqlite://` URIs, and missing `AUDIT_HMAC_KEY`.
   - Added `ProxyFix` when `ENABLE_PROXY_FIX` is enabled, `GET /health` backed by `check_database_health()`, and `Permissions-Policy` + `Strict-Transport-Security` headers in HTTPS production mode.
2. **Deployment Configuration (`requirements.txt`, `Procfile`, `gunicorn.conf.py`, `.env.example`, `.gitignore`):**
   - Added `gunicorn>=22.0,<24.0` to `requirements.txt`, created `Procfile` (`release: flask db upgrade`, `web: gunicorn --config gunicorn.conf.py run:app`) and `gunicorn.conf.py`, updated `.env.example` with `PORT`/`WEB_CONCURRENCY`/`ENABLE_PROXY_FIX`, and added `*.db`/`*.sqlite3` to `.gitignore`.
3. **Verification (`tests/test_production_readiness.py`):**
   - Added 4 tests covering production config invariants/rejections, `GET /health`, deployment artifact hygiene, and end-to-end G1–G5 verification.
   - Ran `.venv\Scripts\python.exe -m pytest -v -rs`: **67 passed** (SQLite/config/production-readiness), **0 PostgreSQL passed**, **3 PostgreSQL skipped**, **0 failed**.

---

## Phase 8: Render Blueprint & Live PostgreSQL 16 Verification

### Key Implementation & Verification Outcomes
1. **Render Blueprint (`render.yaml`, `README.md`, `tests/test_production_readiness.py`):**
   - Added `render.yaml` defining `trustvault-web` (`runtime: python`, `plan: starter`, `preDeployCommand: flask db upgrade`, `startCommand: gunicorn --config gunicorn.conf.py run:app`, `healthCheckPath: /health`, persistent disk mounted at `/var/data/trustvault/uploads`) and `trustvault-db` (`plan: basic-256mb`), with `generateValue: true` for `SECRET_KEY` and `AUDIT_HMAC_KEY` and `fromDatabase` wiring for `DATABASE_URL`.
2. **Live PostgreSQL 16 Test Fixes & Full Suite Run (`tests/test_audit.py`, `tests/test_postgres_integration.py`, `tests/test_production_readiness.py`):**
   - Added `db.session.remove()` before `migrate_downgrade`/`migrate_upgrade`/`_reset_pg_schema()` in PostgreSQL trigger/integration tests to prevent `ACCESS SHARE` / `DROP TRIGGER` self-deadlocks across pooled connections.
   - Passed explicit `ENABLE_PROXY_FIX=True` in `test_production_config_invariants_and_rejections` so local `.env` `ENABLE_PROXY_FIX=false` does not override `ProductionConfig` proxy middleware verification.
   - Executed `.venv\Scripts\python.exe -m pytest -v -rs` against local PostgreSQL 16 (`trustvault_test_db`): **70 passed, 0 failed, 0 skipped** (including all **3** PostgreSQL integration/audit-trigger tests verifying live `BEFORE UPDATE` and `BEFORE DELETE` rejection on `audit_logs`, and all **4** production-readiness tests). Hosted Render deployment remains pending.


