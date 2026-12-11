"""Phase 5 tests for tamper-evident audit logging, PostgreSQL triggers, inspection, and verification."""

import io
import os
from pathlib import Path
import secrets
import sqlite3

from alembic.config import Config as AlembicConfig
from alembic.script import ScriptDirectory
from flask_migrate import downgrade as migrate_downgrade
from flask_migrate import upgrade as migrate_upgrade
import pytest
import sqlalchemy as sa

from app import create_app, db
from app.audit.service import verify_audit_chain
from app.models import AuditLog, Document, DocumentPermission, User


def _register_and_login(
    client,
    *,
    full_name: str,
    username: str,
    email: str,
    password: str = "Str0ngPass!1",
):
    reg = client.post(
        "/auth/register",
        data={
            "full_name": full_name,
            "username": username,
            "email": email,
            "password": password,
            "confirm_password": password,
        },
        follow_redirects=False,
    )
    assert reg.status_code == 302
    login = client.post(
        "/auth/login",
        data={"email": email, "password": password},
        follow_redirects=False,
    )
    assert login.status_code == 302


def _login_only(client, *, email: str, password: str = "Str0ngPass!1"):
    client.post("/auth/logout")
    resp = client.post(
        "/auth/login",
        data={"email": email, "password": password},
        follow_redirects=False,
    )
    assert resp.status_code == 302


def _upload_doc(
    client,
    *,
    title: str = "Audited Asset",
    filename: str = "asset.txt",
    content: bytes = b"Audit protected content",
):
    resp = client.post(
        "/documents/upload",
        data={"title": title, "file": (io.BytesIO(content), filename)},
        content_type="multipart/form-data",
        follow_redirects=False,
    )
    assert resp.status_code == 302


def test_audit_records_cannot_be_updated_through_orm(app, client):
    """ORM instance updates and bulk ORM UPDATE queries on AuditLog are rejected."""
    _register_and_login(
        client, full_name="Alice Owner", username="alice_orm", email="alice@example.com"
    )

    with app.app_context():
        entry = AuditLog.query.first()
        assert entry is not None
        original_action = entry.action

        entry.action = "TAMPERED_ACTION"
        with pytest.raises(PermissionError, match="append-only"):
            db.session.commit()
        db.session.rollback()

        with pytest.raises(PermissionError, match="append-only"):
            AuditLog.query.filter_by(id=entry.id).update({"action": "TAMPERED_BULK"})
        db.session.rollback()

        with pytest.raises(PermissionError, match="append-only"):
            db.session.execute(
                sa.update(AuditLog)
                .where(AuditLog.id == entry.id)
                .values(outcome="FAILURE")
            )
        db.session.rollback()

        persisted = db.session.get(AuditLog, entry.id)
        assert persisted.action == original_action


def test_audit_records_cannot_be_deleted_through_orm(app, client):
    """ORM instance deletions and bulk ORM DELETE queries on AuditLog are rejected."""
    _register_and_login(
        client, full_name="Alice Owner", username="alice_del", email="alice@example.com"
    )

    with app.app_context():
        initial_count = AuditLog.query.count()
        entry = AuditLog.query.first()
        assert entry is not None

        db.session.delete(entry)
        with pytest.raises(PermissionError, match="append-only"):
            db.session.commit()
        db.session.rollback()

        with pytest.raises(PermissionError, match="append-only"):
            AuditLog.query.filter_by(id=entry.id).delete()
        db.session.rollback()

        with pytest.raises(PermissionError, match="append-only"):
            db.session.execute(sa.delete(AuditLog).where(AuditLog.id == entry.id))
        db.session.rollback()

        assert AuditLog.query.count() == initial_count


def test_alembic_audit_trigger_migration_structure_and_safe_downgrade(tmp_path: Path):
    """Migration 9b7d2c4e1a30 defines BEFORE UPDATE/DELETE triggers and safe downgrade."""
    alembic_cfg = AlembicConfig("migrations/alembic.ini")
    alembic_cfg.set_main_option("script_location", "migrations")
    script_dir = ScriptDirectory.from_config(alembic_cfg)

    heads = script_dir.get_heads()
    assert heads == ["9b7d2c4e1a30"]

    rev = script_dir.get_revision("9b7d2c4e1a30")
    assert rev.down_revision == "4149add8f5e0"

    migration_source = Path(rev.path).read_text(encoding="utf-8")
    assert "BEFORE UPDATE ON audit_logs" in migration_source
    assert "BEFORE DELETE ON audit_logs" in migration_source
    assert "prevent_audit_log_mutation" in migration_source
    assert "DROP TRIGGER IF EXISTS trg_audit_logs_prevent_update" in migration_source
    assert "DROP TRIGGER IF EXISTS trg_audit_logs_prevent_delete" in migration_source
    assert "DELETE FROM audit_logs" not in migration_source
    assert "TRUNCATE" not in migration_source

    # Verify Alembic upgrade/downgrade chain runs cleanly across all revisions.
    sqlite_app = create_app(
        config_name="testing",
        config_overrides={
            "SECRET_KEY": secrets.token_hex(32),
            "AUDIT_HMAC_KEY": secrets.token_hex(32),
            "SQLALCHEMY_DATABASE_URI": f"sqlite:///{tmp_path / 'alembic_check.db'}",
            "UPLOAD_FOLDER": str(tmp_path / "uploads_alembic"),
        },
    )
    with sqlite_app.app_context():
        migrate_upgrade(directory="migrations")
        migrate_downgrade(directory="migrations", revision="4149add8f5e0")
        migrate_upgrade(directory="migrations")


@pytest.mark.postgres
def test_postgresql_triggers_reject_direct_update_and_delete(tmp_path: Path):
    """Live PostgreSQL BEFORE UPDATE/DELETE triggers block direct SQL mutations and survive downgrade safely."""
    pg_url = os.environ.get("TEST_DATABASE_URL", "")
    if not pg_url.lower().startswith("postgresql"):
        pytest.skip(
            "PostgreSQL TEST_DATABASE_URL is not configured; live PostgreSQL trigger "
            "tests require an active PostgreSQL database and were not executed on SQLite."
        )

    pg_app = create_app(
        config_name="testing",
        config_overrides={
            "SECRET_KEY": secrets.token_hex(32),
            "AUDIT_HMAC_KEY": secrets.token_hex(32),
            "SQLALCHEMY_DATABASE_URI": pg_url,
            "UPLOAD_FOLDER": str(tmp_path / "uploads_pg"),
            "WTF_CSRF_ENABLED": False,
        },
    )

    def _reset_pg_schema() -> None:
        for stmt in (
            "DROP TRIGGER IF EXISTS trg_audit_logs_prevent_delete ON audit_logs;",
            "DROP TRIGGER IF EXISTS trg_audit_logs_prevent_update ON audit_logs;",
            "DROP FUNCTION IF EXISTS prevent_audit_log_mutation();",
            "DROP TABLE IF EXISTS document_permissions CASCADE;",
            "DROP TABLE IF EXISTS audit_logs CASCADE;",
            "DROP TABLE IF EXISTS documents CASCADE;",
            "DROP TABLE IF EXISTS users CASCADE;",
            "DROP TABLE IF EXISTS sessions CASCADE;",
            "DROP TABLE IF EXISTS alembic_version CASCADE;",
        ):
            db.session.execute(sa.text(stmt))
        db.session.commit()

    with pg_app.app_context():
        _reset_pg_schema()
        try:
            migrate_upgrade(directory="migrations")

            # Verify both PostgreSQL triggers exist on audit_logs.
            trigger_names = {
                row[0]
                for row in db.session.execute(
                    sa.text(
                        "SELECT tgname FROM pg_trigger "
                        "WHERE tgrelid = 'audit_logs'::regclass AND NOT tgisinternal"
                    )
                ).fetchall()
            }
            assert "trg_audit_logs_prevent_update" in trigger_names
            assert "trg_audit_logs_prevent_delete" in trigger_names

            c = pg_app.test_client()
            _register_and_login(
                c,
                full_name="PG Audit Tester",
                username=f"pg_user_{secrets.token_hex(4)}",
                email=f"pg_{secrets.token_hex(4)}@example.com",
            )
            _upload_doc(c, title="PG Trigger Doc", filename="pg.txt", content=b"pg-trigger")

            latest = AuditLog.query.order_by(AuditLog.id.desc()).first()
            assert latest is not None
            pre_count = AuditLog.query.count()

            # Direct SQL UPDATE must be rejected by BEFORE UPDATE trigger.
            with pytest.raises(sa.exc.DBAPIError):
                db.session.execute(
                    sa.text("UPDATE audit_logs SET outcome = 'FAILURE' WHERE id = :id"),
                    {"id": latest.id},
                )
                db.session.commit()
            db.session.rollback()

            # Direct SQL DELETE must be rejected by BEFORE DELETE trigger.
            with pytest.raises(sa.exc.DBAPIError):
                db.session.execute(
                    sa.text("DELETE FROM audit_logs WHERE id = :id"),
                    {"id": latest.id},
                )
                db.session.commit()
            db.session.rollback()

            assert AuditLog.query.count() == pre_count
            assert db.session.get(AuditLog, latest.id).outcome == latest.outcome
            db.session.remove()

            # Downgrade removes triggers safely without deleting audit_logs rows.
            migrate_downgrade(directory="migrations", revision="4149add8f5e0")
            assert AuditLog.query.count() == pre_count
            db.session.remove()

            # Restore head triggers.
            migrate_upgrade(directory="migrations")
        finally:
            db.session.remove()
            _reset_pg_schema()


def test_audit_chain_verification_succeeds_for_valid_records_and_is_read_only(app, client):
    """Valid audit chains verify as VALID and verification never modifies any audit rows."""
    _register_and_login(
        client, full_name="Alice Owner", username="alice_v", email="alice@example.com"
    )
    _upload_doc(client, title="Verify Doc", filename="verify.txt", content=b"verify payload")
    client.post("/auth/logout")
    _register_and_login(
        client, full_name="Bob Viewer", username="bob_v", email="bob@example.com"
    )
    _login_only(client, email="alice@example.com")

    with app.app_context():
        doc = Document.query.filter_by(title="Verify Doc").first()
        public_id = doc.public_id

    client.post(
        f"/documents/{public_id}/share",
        data={"email": "bob@example.com", "permission_level": "view"},
    )
    _login_only(client, email="bob@example.com")
    assert client.get(f"/documents/{public_id}").status_code == 200
    assert client.get(f"/documents/{public_id}/download").status_code == 403

    _login_only(client, email="alice@example.com")
    with app.app_context():
        before_hashes = [
            (row.id, row.previous_hash, row.entry_hash)
            for row in AuditLog.query.order_by(AuditLog.id.asc()).all()
        ]

    verify_html = client.get(f"/audit/verify/{public_id}")
    assert verify_html.status_code == 200
    assert b"VALID" in verify_html.data
    assert b"Chain Intact" in verify_html.data

    verify_json = client.get(f"/audit/verify/{public_id}?format=json")
    assert verify_json.status_code == 200
    payload = verify_json.get_json()
    assert payload["status"] == "VALID"
    assert payload["is_valid"] is True
    assert payload["global_chain_valid"] is True
    assert payload["document_entries_valid"] is True
    assert payload["hmac_configured"] is True
    assert payload["issues"] == []

    with app.app_context():
        after_hashes = [
            (row.id, row.previous_hash, row.entry_hash)
            for row in AuditLog.query.order_by(AuditLog.id.asc()).all()
        ]
        assert after_hashes == before_hashes


def test_modified_audit_entry_and_wrong_hmac_key_detected(tmp_path: Path):
    """Out-of-band modification of an audit row or wrong HMAC key is detected as TAMPERED."""
    db_path = tmp_path / "tamper_mod.db"
    hmac_key = secrets.token_hex(32)
    tamper_app = create_app(
        config_name="testing",
        config_overrides={
            "SECRET_KEY": secrets.token_hex(32),
            "AUDIT_HMAC_KEY": hmac_key,
            "SQLALCHEMY_DATABASE_URI": f"sqlite:///{db_path}",
            "UPLOAD_FOLDER": str(tmp_path / "uploads_mod"),
            "WTF_CSRF_ENABLED": False,
        },
    )

    with tamper_app.app_context():
        db.create_all()

    try:
        c = tamper_app.test_client()
        _register_and_login(
            c, full_name="Alice Mod", username="alice_mod", email="alice@example.com"
        )
        _upload_doc(c, title="Mod Doc", filename="mod.txt", content=b"mod content")

        with tamper_app.app_context():
            doc = Document.query.filter_by(title="Mod Doc").first()
            public_id = doc.public_id
            doc_log = AuditLog.query.filter_by(document_id=doc.id, action="DOC_UPLOAD").first()
            target_log_id = doc_log.id

            # Wrong HMAC key must fail signature verification.
            wrong_key_report = verify_audit_chain(
                document_id=doc.id, hmac_key=secrets.token_hex(32)
            )
            assert wrong_key_report.is_valid is False
            assert wrong_key_report.status == "TAMPERED"
            assert any(i.issue_type == "modified_entry" for i in wrong_key_report.issues)

        # Simulate out-of-band DB alteration bypassing ORM listeners.
        with sqlite3.connect(db_path) as conn:
            conn.execute(
                "UPDATE audit_logs SET outcome = 'FAILURE' WHERE id = ?",
                (target_log_id,),
            )
            conn.commit()

        verify_resp = c.get(f"/audit/verify/{public_id}?format=json")
        assert verify_resp.status_code == 200
        data = verify_resp.get_json()
        assert data["status"] == "TAMPERED"
        assert data["is_valid"] is False
        assert any(
            issue["entry_id"] == target_log_id and issue["issue_type"] == "modified_entry"
            for issue in data["issues"]
        )

        verify_html = c.get(f"/audit/verify/{public_id}")
        assert verify_html.status_code == 200
        assert b"TAMPERED" in verify_html.data
        assert b"modified_entry" in verify_html.data
    finally:
        with tamper_app.app_context():
            db.session.remove()
            db.drop_all()


def test_broken_hash_link_and_deleted_audit_entry_detected(tmp_path: Path):
    """Deleted middle/genesis entries and broken previous_hash links are detected."""
    db_path = tmp_path / "tamper_del.db"
    tamper_app = create_app(
        config_name="testing",
        config_overrides={
            "SECRET_KEY": secrets.token_hex(32),
            "AUDIT_HMAC_KEY": secrets.token_hex(32),
            "SQLALCHEMY_DATABASE_URI": f"sqlite:///{db_path}",
            "UPLOAD_FOLDER": str(tmp_path / "uploads_del"),
            "WTF_CSRF_ENABLED": False,
        },
    )

    with tamper_app.app_context():
        db.create_all()

    try:
        c = tamper_app.test_client()
        _register_and_login(
            c, full_name="Alice Chain", username="alice_chain", email="alice@example.com"
        )
        _upload_doc(c, title="Chain Doc", filename="chain.txt", content=b"chain content")

        with tamper_app.app_context():
            doc = Document.query.filter_by(title="Chain Doc").first()
            public_id = doc.public_id
            logs = AuditLog.query.order_by(AuditLog.id.asc()).all()
            assert len(logs) >= 3
            middle_id = logs[1].id  # AUTH_LOGIN_SUCCESS between REGISTER and DOC_UPLOAD

        # Simulate deletion of a middle audit log row.
        with sqlite3.connect(db_path) as conn:
            conn.execute("DELETE FROM audit_logs WHERE id = ?", (middle_id,))
            conn.commit()

        verify_resp = c.get(f"/audit/verify/{public_id}?format=json")
        assert verify_resp.status_code == 200
        data = verify_resp.get_json()
        assert data["is_valid"] is False
        assert data["status"] == "TAMPERED"
        assert data["sequence_gap_count"] >= 1
        assert any(issue["issue_type"] == "broken_chain_link" for issue in data["issues"])

        # Simulate deletion of the genesis entry as well.
        with sqlite3.connect(db_path) as conn:
            conn.execute("DELETE FROM audit_logs WHERE id = ?", (logs[0].id,))
            conn.commit()

        genesis_resp = c.get(f"/audit/verify/{public_id}?format=json")
        gdata = genesis_resp.get_json()
        assert gdata["is_valid"] is False
        assert any(
            issue["issue_type"] == "missing_genesis_or_broken_link"
            for issue in gdata["issues"]
        )
    finally:
        with tamper_app.app_context():
            db.session.remove()
            db.drop_all()


def test_unauthorized_users_cannot_inspect_or_verify_audit_logs(app, client):
    """Non-owners (even shared recipients) cannot inspect or verify another owner's audit logs."""
    _register_and_login(
        client, full_name="Alice Owner", username="alice_o", email="alice@example.com"
    )
    _upload_doc(client, title="Alice Secret", filename="secret.txt", content=b"secret")
    client.post("/auth/logout")
    _register_and_login(
        client, full_name="Bob Shared", username="bob_s", email="bob@example.com"
    )
    _login_only(client, email="alice@example.com")

    with app.app_context():
        doc = Document.query.filter_by(title="Alice Secret").first()
        bob = User.query.filter_by(email="bob@example.com").first()
        public_id = doc.public_id

    # Share DOWNLOAD access with Bob: Bob still does NOT own the document and cannot audit it.
    client.post(
        f"/documents/{public_id}/share",
        data={"email": "bob@example.com", "permission_level": "download"},
    )

    _login_only(client, email="bob@example.com")
    assert client.get(f"/audit/documents/{public_id}").status_code == 403
    assert client.get(f"/audit/verify/{public_id}").status_code == 403
    assert (
        client.get("/audit/documents/00000000-0000-4000-8000-000000000000").status_code
        == 404
    )
    assert (
        client.get("/audit/verify/00000000-0000-4000-8000-000000000000").status_code
        == 404
    )
    assert client.get("/audit/documents/1").status_code == 404

    bob_overview = client.get("/audit/")
    assert bob_overview.status_code == 200
    assert b"Alice Secret" not in bob_overview.data

    with app.app_context():
        denied = AuditLog.query.filter_by(
            action="DOC_ACCESS_DENIED", actor_id=bob.id, document_id=doc.id
        ).all()
        assert len(denied) == 2


def test_owner_and_admin_can_inspect_audit_logs_safely_even_after_delete(app, client):
    """Owners and admins can inspect/verify audit history without leaking sensitive fields."""
    _register_and_login(
        client, full_name="Alice Owner", username="alice_o", email="alice@example.com"
    )
    _upload_doc(client, title="Inspectable Doc", filename="insp.txt", content=b"inspect")
    client.post("/auth/logout")
    _register_and_login(
        client, full_name="Bob Recipient", username="bob_r", email="bob@example.com"
    )
    client.post("/auth/logout")
    _register_and_login(
        client, full_name="Sec Admin", username="sec_admin", email="admin@example.com"
    )

    with app.app_context():
        admin = User.query.filter_by(email="admin@example.com").first()
        admin.role = "admin"
        db.session.commit()
        doc = Document.query.filter_by(title="Inspectable Doc").first()
        public_id = doc.public_id
        stored_filename = doc.stored_filename
        upload_folder = app.config["UPLOAD_FOLDER"]
        secret_key = app.config["SECRET_KEY"]
        hmac_key = app.config["AUDIT_HMAC_KEY"]
        alice = User.query.filter_by(email="alice@example.com").first()
        alice_hash = alice.password_hash

    _login_only(client, email="alice@example.com")
    client.post(
        f"/documents/{public_id}/share",
        data={"email": "bob@example.com", "permission_level": "view"},
    )
    assert client.post(f"/documents/{public_id}/delete").status_code == 302

    # Owner can inspect audit trail even after soft deletion.
    owner_audit = client.get(f"/audit/documents/{public_id}")
    assert owner_audit.status_code == 200
    assert b"Inspectable Doc" in owner_audit.data
    assert b"DOC_UPLOAD" in owner_audit.data
    assert b"DOC_SHARE" in owner_audit.data
    assert b"DOC_DELETE" in owner_audit.data
    assert b"@alice_o" in owner_audit.data
    assert b"@bob_r" in owner_audit.data

    # Sensitive internals must never appear in responses.
    for sensitive in (stored_filename, upload_folder, secret_key, hmac_key, alice_hash):
        assert sensitive.encode() not in owner_audit.data

    # Admin can inspect and verify too.
    _login_only(client, email="admin@example.com")
    admin_audit = client.get(f"/audit/documents/{public_id}")
    assert admin_audit.status_code == 200
    assert b"DOC_DELETE" in admin_audit.data

    admin_verify = client.get(f"/audit/verify/{public_id}?format=json")
    assert admin_verify.status_code == 200
    assert admin_verify.get_json()["is_valid"] is True

    admin_overview = client.get("/audit/")
    assert admin_overview.status_code == 200
    assert b"Global Chain: VALID" in admin_overview.data


def test_audit_pagination_and_complete_event_coverage(app, client):
    """Pagination slices document audit logs cleanly and all action types record once."""
    _register_and_login(
        client, full_name="Alice Owner", username="alice_p", email="alice@example.com"
    )
    _upload_doc(client, title="Paginated Doc", filename="page.txt", content=b"paginated")
    client.post("/auth/logout")
    _register_and_login(
        client, full_name="Bob User", username="bob_p", email="bob@example.com"
    )
    client.post("/auth/logout")

    # Failed login attempt
    bad_login = client.post(
        "/auth/login",
        data={"email": "bob@example.com", "password": "WrongPassword1!"},
    )
    assert bad_login.status_code == 401

    _login_only(client, email="alice@example.com")
    with app.app_context():
        doc = Document.query.filter_by(title="Paginated Doc").first()
        bob = User.query.filter_by(email="bob@example.com").first()
        public_id = doc.public_id

    # Generate multiple events on the document (> 5 so pagination spans multiple pages).
    client.post(
        f"/documents/{public_id}/share",
        data={"email": "bob@example.com", "permission_level": "view"},
    )
    with app.app_context():
        perm_id = DocumentPermission.query.filter_by(document_id=doc.id, user_id=bob.id).first().id

    client.post(
        f"/documents/{public_id}/permissions/{perm_id}/update",
        data={"permission_level": "download"},
    )

    _login_only(client, email="bob@example.com")
    assert client.get(f"/documents/{public_id}").status_code == 200
    assert client.get(f"/documents/{public_id}/download").status_code == 200
    assert client.post(f"/documents/{public_id}/share", data={"email": "alice@example.com", "permission_level": "view"}).status_code == 403

    _login_only(client, email="alice@example.com")
    client.post(f"/documents/{public_id}/permissions/{perm_id}/revoke")

    _login_only(client, email="bob@example.com")
    assert client.get(f"/documents/{public_id}").status_code == 403

    _login_only(client, email="alice@example.com")
    client.post(f"/documents/{public_id}/delete")

    # Verify pagination on /audit/documents/<public_id> with per_page=3.
    p1 = client.get(f"/audit/documents/{public_id}?page=1&per_page=3&format=json").get_json()
    p2 = client.get(f"/audit/documents/{public_id}?page=2&per_page=3&format=json").get_json()
    p3 = client.get(f"/audit/documents/{public_id}?page=3&per_page=3&format=json").get_json()

    assert p1["pagination"]["total"] == 9
    assert p1["pagination"]["pages"] == 3
    assert p1["pagination"]["has_prev"] is False
    assert p1["pagination"]["has_next"] is True
    assert p2["pagination"]["has_prev"] is True
    assert p2["pagination"]["has_next"] is True
    assert p3["pagination"]["has_next"] is False
    assert len(p1["entries"]) == 3
    assert len(p2["entries"]) == 3
    assert len(p3["entries"]) == 3

    all_ids = [e["id"] for page in (p1, p2, p3) for e in page["entries"]]
    assert len(set(all_ids)) == 9

    # Verify HTML pagination renders page controls.
    html_p1 = client.get(f"/audit/documents/{public_id}?page=1&per_page=3")
    assert html_p1.status_code == 200
    assert b"Page 1 of 3" in html_p1.data
    assert b"Next" in html_p1.data

    # Verify complete coverage across all security-relevant actions.
    with app.app_context():
        actions = {row.action for row in AuditLog.query.all()}
        expected_actions = {
            "AUTH_REGISTER_SUCCESS",
            "AUTH_LOGIN_SUCCESS",
            "AUTH_LOGIN_FAILURE",
            "AUTH_LOGOUT",
            "DOC_UPLOAD",
            "DOC_SHARE",
            "DOC_REVOKE",
            "DOC_VIEW",
            "DOC_DOWNLOAD",
            "DOC_DELETE",
            "DOC_ACCESS_DENIED",
            "PERMISSION_CHANGE_DENIED",
        }
        assert expected_actions <= actions
