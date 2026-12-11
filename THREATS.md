# TrustVault Threat Model & Security Architecture (`THREATS.md`)

This document identifies primary security threats to **TrustVault** and maps each threat to concrete architectural controls anchored in guarantees **G1–G5**.

> **Implementation Scope Note:** Phases 1–8 protections are implemented and verified: hardened `ProductionConfig` (`DEBUG=False`, `TESTING=False`, `SESSION_COOKIE_SECURE=True`, `ProxyFix`, `Strict-Transport-Security`, `Permissions-Policy`, PostgreSQL & `AUDIT_HMAC_KEY` required in production), `normalize_database_uri()`, `GET /health` probe, `render.yaml`/`gunicorn.conf.py`/`Procfile`, configuration URI/credential validation (`redact_database_uri`), dialect-aware PostgreSQL pooling (`DB_POOL_*`), safe startup/runtime/transaction rollback handlers (`503`/`500`/`409`), `Flask-Session` server-side sessions, authentication routes, secure upload/deletion, reusable live authorization (`app/documents/authz.py`), `VIEW`/`DOWNLOAD` sharing & immediate revocation, admin governance, owner/admin audit inspection & HMAC hash-chain verification (`app/audit/`), ORM bulk & instance immutability guards, and Alembic PostgreSQL `BEFORE UPDATE` / `BEFORE DELETE` trigger migration `9b7d2c4e1a30`. Executed against local PostgreSQL 16 (`trustvault_test_db`): **70 passed, 0 failed, 0 skipped** (including all **3** live PostgreSQL integration/trigger tests and **4** production-readiness tests). Hosted Render deployment remains pending.

---

## Trust Boundaries

1. **Browser / Client Boundary (Untrusted):** All HTTP inputs, cookies, form fields, query parameters, filenames, `Content-Type` headers, and client-side UI states are untrusted.
2. **Flask Application Boundary (Trusted Compute):** Performs authentication, server-side session verification, CSRF validation, extension/size/path validation, SHA-256 hashing, live server-side authorization (`authorize_document_access`, `authorize_permission_management`), and audit hash computation.
3. **PostgreSQL Database Boundary (Trusted State):** Enforces relational integrity, check constraints, unique constraints, server-side session state (`sessions`), live sharing permissions (`document_permissions`), and append-only audit protections.
4. **Private File Storage (`uploads/`) Boundary (Restricted Disk):** Enforced outside `app/static/` at startup, never mounted as a static web route, and addressed only via server-generated 64-character hex filenames (`secrets.token_hex(32)`).

---

## Threat Matrix & Mitigations

### T1. Broken Object Level Authorization (BOLA / IDOR) & Predictable URLs
- **Threat:** An attacker enumerates sequential document IDs (e.g., `/documents/1`, `/documents/2`) or guesses URLs/permission IDs to view, download, share, update, revoke, or delete confidential files belonging to other users.
- **Guarantees:** G1, G4
- **Mitigations:**
  - `Document.public_id` uses `UUID4` (`uuid.uuid4`), and all document/sharing routes accept `<uuid:public_id>` only.
  - `authorize_document_access()` and `authorize_permission_management()` verify live ownership/permission state against DB on every request, returning `403` + `DOC_ACCESS_DENIED` / `PERMISSION_CHANGE_DENIED` for unauthorized access and `404` for missing/deleted records.
  - Permission updates and revocations scope `DocumentPermission.query.filter_by(id=permission_id, document_id=doc.id)` so cross-document `permission_id` swapping returns `404` without modifying another document's grants.

### T2. Client-Side Authorization Bypass & Form Tampering
- **Threat:** A user alters hidden form fields (`owner_id`, `document_id`, `permission_level`, `role`), modifies DOM controls (e.g., triggering `/download` when only `View` is rendered), or sends direct HTTP requests to share/revoke/delete another user's document.
- **Guarantees:** G1, G4
- **Mitigations:**
  - Upload unconditionally sets `owner_id = g.current_user.id` from the server-verified session.
  - Sharing, update, revocation, and deletion resolve targets strictly from URL `<uuid:public_id>` and server DB lookups, ignoring forged `document_id`, `owner_id`, or `granted_by_id` parameters; `ShareDocumentForm` and `UpdatePermissionForm` enforce `permission_level in {'view', 'download'}` server-side and reject owner self-sharing or duplicate active grants.
  - Flask-WTF `CSRFProtect` is enabled globally (`WTF_CSRF_ENABLED = True`) across upload, share, update, revoke, delete, and logout POST actions; display-only forms (`LogoutForm(formdata=None)`, modal/delete/revoke forms on GET) avoid binding arbitrary request payloads during error rendering.

### T3. Stale Access After Revocation
- **Threat:** A previously authorized user continues accessing a document after the owner or admin revokes their permission (e.g., via previously working view/download URLs, open tabs, or long-lived signed URLs).
- **Guarantees:** G2
- **Mitigations:**
  - TrustVault does not issue public share tokens or stateless pre-signed download URLs, and sets `Cache-Control: no-store` on every served document response.
  - `POST /documents/<uuid:public_id>/permissions/<int:permission_id>/revoke` immediately sets `is_revoked = True` and `revoked_at = utcnow()` in DB and records `DOC_REVOKE`.
  - `authorize_document_access()` queries `DocumentPermission` live on every request, checks `is_revoked` and `expires_at` (via `is_currently_active()`), and immediately denies previously working URLs with `403` + `DOC_ACCESS_DENIED`.

### T4. View-Only Privilege Escalation & MIME Sniffing
- **Threat:** A recipient with `VIEW` permission attempts to download the document via `/documents/<uuid>/download`, or tricks the browser into executing uploaded HTML/JS or spoofing client `Content-Type` headers.
- **Guarantees:** G3
- **Mitigations:**
  - `authorize_document_access(..., required_level="download")` explicitly rejects `permission_level == 'view'` with `403` + `DOC_ACCESS_DENIED` (`reason="view_only_cannot_download"`).
  - Only whitelisted extensions (`PDF`, `DOCX`, `TXT`, `PNG`) are accepted; `mime_type` is derived server-side from the validated extension rather than trusting the client's `Content-Type`.
  - `X-Content-Type-Options: nosniff` and `X-Frame-Options: DENY` are applied globally in `app/__init__.py`.
  - View uses `Content-Disposition: inline`; download uses `Content-Disposition: attachment`.

### T5. Direct File Exposure, Arbitrary File Upload & Path Traversal
- **Threat:** Attackers access uploaded documents directly via `/static/...`, upload executable extensions (e.g. `.exe`, `.html`, `.pdf.exe`), exhaust disk via oversized uploads, or supply path traversal filenames (`../../etc/passwd.txt`).
- **Guarantees:** G1, G3
- **Mitigations:**
  - `_validate_configuration()` verifies at startup that `UPLOAD_FOLDER` (`uploads/`, resolved against `BASE_DIR` when relative) is strictly outside `app/static/`.
  - `validate_and_sanitize_filename()` rejects null bytes, `/`, `\`, `..`, blank stems (`" .pdf"`), and non-whitelisted extensions, preserves canonical `.{ext}` suffixes for non-ASCII stems, and caps `original_filename` at 255 characters.
  - `generate_random_storage_filename()` stores files under `secrets.token_hex(32).<ext>`, never using `original_filename` on disk.
  - `resolve_safe_upload_path()` enforces `candidate.parent == upload_root.resolve()` on every write, read, and delete.
  - Both Flask `MAX_CONTENT_LENGTH` (with styled `413` error handling safe under global `CSRFProtect`) and streaming byte counting in `save_uploaded_file_securely()` reject empty (`400`) and oversized (`413`) payloads and unlink partial files on error.

### T6. Audit Log Tampering or Deletion
- **Threat:** A compromised application path or malicious insider deletes, updates, or truncates historical `AuditLog` records to hide unauthorized sharing, access, or deletion activity.
- **Guarantees:** G5 *(Application/ORM guards, cryptographic verification, and PostgreSQL `BEFORE UPDATE` / `BEFORE DELETE` triggers verified against live PostgreSQL 16)*
- **Mitigations:**
  - **Cryptographic Hash Chaining & Verification:** `record_audit_event()` chains every `AuditLog` entry (`AUTH_*`, `DOC_UPLOAD`, `DOC_SHARE`, `DOC_REVOKE`, `DOC_VIEW`, `DOC_DOWNLOAD`, `DOC_DELETE`, `DOC_ACCESS_DENIED`, `DOC_DELETE_DENIED`, `PERMISSION_CHANGE_DENIED`) via `previous_hash` and `entry_hash` (`AUDIT_HMAC_KEY`). `verify_audit_chain()` (`/audit/verify/<uuid>`) verifies genesis linkage, chain continuity, and HMAC signatures read-only, detecting modified fields, wrong keys, deleted entries, and broken chain links.
  - **ORM Immutability Guards:** SQLAlchemy `before_update`, `before_delete`, and `Session.do_orm_execute` listeners on `AuditLog` reject instance updates/deletes and bulk ORM `UPDATE`/`DELETE` statements with `PermissionError`.
  - **Database-Layer Triggers & Least-Privilege Role:** Alembic migration `9b7d2c4e1a30` creates `prevent_audit_log_mutation()` plus `trg_audit_logs_prevent_update` (`BEFORE UPDATE ON audit_logs`) and `trg_audit_logs_prevent_delete` (`BEFORE DELETE ON audit_logs`) for PostgreSQL, with a safe `downgrade()` removing only triggers/function without deleting rows. Because PostgreSQL `TRUNCATE` bypasses row-level triggers and table owners can alter triggers, `README.md` documents running migrations as `trustvault_user` while connecting the runtime application as a non-owner `trustvault_app` role with `REVOKE UPDATE, DELETE, TRUNCATE ON TABLE audit_logs FROM trustvault_app;` (`SELECT, INSERT` only).
  - **Referential Stability & Access Control:** `Document` deletion commits `is_deleted = True` (soft delete) alongside `DOC_DELETE` with `ondelete="RESTRICT"` FKs before unlinking files, and `/audit/documents/<uuid>` + `/audit/verify/<uuid>` restrict inspection strictly to document owners or server-verified admins.

### T7. Credential Compromise & Session Hijacking
- **Threat:** Leaked database records expose user passwords, hardcoded repository secrets are abused, or session cookies are stolen/fixated.
- **Mitigations:**
  - Passwords are hashed using Werkzeug (`generate_password_hash` / `check_password_hash`); plaintext passwords are never stored.
  - `SECRET_KEY`, `DATABASE_URL`, and `AUDIT_HMAC_KEY` have no hardcoded defaults.
  - Server-side `Flask-Session` stores session payloads in the database `sessions` table; browser cookies contain only an opaque 256-bit random session ID with `HttpOnly = True`, `SameSite = "Lax"`, `Secure = True` (production), session rotation on login/logout, and expiration enforcement (`is_active` checked on every request).

### T8. Database Credential Exposure, Connection Faults & Concurrent Constraint Races
- **Threat:** Malformed or failing database connections leak credentials from `DATABASE_URL` in stack traces, concurrent sharing requests raise unhandled `IntegrityError` crashes leaving partial session state, or stale/exhausted pool connections break requests.
- **Mitigations:**
  - `_validate_configuration()` validates SQLAlchemy URI syntax/dialects via `make_url()`, and `redact_database_uri()` masks passwords when raising startup configuration or `_init_server_session()` `SQLAlchemyError` failures.
  - `_configure_database_pooling()` enables `pool_pre_ping = True` universally and configures `pool_size`, `max_overflow`, `pool_recycle`, and `pool_timeout` for PostgreSQL connections (`DB_POOL_*`).
  - Global Flask error handlers catch `OperationalError` / `InterfaceError` (`503 Database Unavailable`) and `SQLAlchemyError` (`500 Database Transaction Error`), rolling back active sessions via `db.session.rollback()` without rendering secrets.
  - `share_document()` catches `IntegrityError` (`uq_document_user_permission`) and returns `409 Conflict` after rollback; `update_permission()`, `revoke_permission()`, and `delete_document()` commit through `_commit_or_rollback()` (preserving stored files if DB commit fails); `migrations/env.py` rolls back failed migrations and logs errors safely.

---

## Remaining Security Limitations (Current Scope)
- **Hosted Render Deployment & Post-Deploy Role Hardening Pending:** Local PostgreSQL 16 integration & trigger verification passed (**70 passed, 0 failed, 0 skipped**, including `test_postgresql_triggers_reject_direct_update_and_delete` and `tests/test_postgres_integration.py`). Production deployment to Render and applying the non-owner `trustvault_app` `REVOKE UPDATE, DELETE, TRUNCATE ON TABLE audit_logs FROM trustvault_app;` SQL grants on the hosted database remain pending deployment.
- **Least-Privilege Runtime DB Role Not Applied Automatically:** Production deployments must apply the `trustvault_app` SQL role grants and `REVOKE UPDATE, DELETE, TRUNCATE ON TABLE audit_logs FROM trustvault_app;` documented in `README.md` so the application DB user cannot `TRUNCATE` or disable `audit_logs` triggers.
- **No Content / Magic-Byte Sniffing Yet:** Upload validation currently checks filename extensions, traversal characters, and byte size, and derives MIME types from the extension; deep magic-byte inspection (e.g. `python-magic` / header verification) or antivirus scanning is not yet implemented.
- **No Brute-Force Rate Limiting Yet:** Login, sharing, and audit routes do not yet enforce IP/account-level rate limiting or CAPTCHA throttling.
