"""End-to-end PostgreSQL integration tests for TrustVault (Phase 6).

Requires a live PostgreSQL instance configured via `TEST_DATABASE_URL`
(e.g. `postgresql+psycopg2://user:pass@localhost:5432/trustvault_test_db`).
All tests in this module are marked `@pytest.mark.postgres` and explicitly skip
when `TEST_DATABASE_URL` is unset or non-PostgreSQL; they never run on SQLite.
"""

import io
import os
from pathlib import Path
import secrets

from flask_migrate import downgrade as migrate_downgrade
from flask_migrate import upgrade as migrate_upgrade
import pytest
import sqlalchemy as sa

from app import check_database_health, create_app, db
from app.audit.service import verify_audit_chain
from app.models import AuditLog, Document, DocumentPermission, User

pytestmark = pytest.mark.postgres


def _require_postgres_url() -> str:
    pg_url = os.environ.get("TEST_DATABASE_URL", "").strip()
    if not pg_url.lower().startswith("postgresql"):
        pytest.skip(
            "Live PostgreSQL TEST_DATABASE_URL is not configured; skipping PostgreSQL "
            "integration tests rather than running on SQLite."
        )
    return pg_url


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


@pytest.fixture
def pg_app(tmp_path: Path):
    """Create a Flask app connected to live PostgreSQL with full Alembic migrations."""
    pg_url = _require_postgres_url()
    flask_app = create_app(
        config_name="testing",
        config_overrides={
            "SECRET_KEY": secrets.token_hex(32),
            "AUDIT_HMAC_KEY": secrets.token_hex(32),
            "SQLALCHEMY_DATABASE_URI": pg_url,
            "UPLOAD_FOLDER": str(tmp_path / "uploads_pg"),
            "WTF_CSRF_ENABLED": False,
        },
    )
    with flask_app.app_context():
        _reset_pg_schema()
        migrate_upgrade(directory="migrations")
        try:
            yield flask_app
        finally:
            db.session.remove()
            _reset_pg_schema()


def test_postgres_connectivity_pooling_and_migrations(pg_app):
    """Verify PostgreSQL connectivity, pooling config, schema constraints, and triggers."""
    with pg_app.app_context():
        assert db.engine.dialect.name == "postgresql"
        ok, msg = check_database_health()
        assert ok is True, msg

        opts = pg_app.config["SQLALCHEMY_ENGINE_OPTIONS"]
        assert opts["pool_pre_ping"] is True
        assert opts["pool_size"] >= 1
        assert opts["max_overflow"] >= 0

        inspector = sa.inspect(db.engine)
        tables = set(inspector.get_table_names())
        assert {
            "users",
            "documents",
            "document_permissions",
            "audit_logs",
            "sessions",
            "alembic_version",
        } <= tables

        alembic_rev = db.session.execute(
            sa.text("SELECT version_num FROM alembic_version")
        ).scalar()
        assert alembic_rev == "9b7d2c4e1a30"

        # Verify PostgreSQL check constraints and unique constraints exist.
        perm_uqs = {uc["name"] for uc in inspector.get_unique_constraints("document_permissions")}
        assert "uq_document_user_permission" in perm_uqs
        perm_cks = {ck["name"] for ck in inspector.get_check_constraints("document_permissions")}
        assert "ck_document_permissions_level" in perm_cks
        audit_cks = {ck["name"] for ck in inspector.get_check_constraints("audit_logs")}
        assert "ck_audit_logs_outcome" in audit_cks

        # Verify PostgreSQL triggers exist on audit_logs.
        triggers = {
            row[0]
            for row in db.session.execute(
                sa.text(
                    "SELECT tgname FROM pg_trigger "
                    "WHERE tgrelid = 'audit_logs'::regclass AND NOT tgisinternal"
                )
            ).fetchall()
        }
        assert "trg_audit_logs_prevent_update" in triggers
        assert "trg_audit_logs_prevent_delete" in triggers


def test_postgres_full_security_workflow_and_audit_triggers(pg_app):
    """Verify auth, upload, sharing, view/download, revocation, owner controls, and triggers on PostgreSQL."""
    client = pg_app.test_client()

    def register_login(full_name: str, username: str, email: str):
        assert (
            client.post(
                "/auth/register",
                data={
                    "full_name": full_name,
                    "username": username,
                    "email": email,
                    "password": "Str0ngPass!1",
                    "confirm_password": "Str0ngPass!1",
                },
            ).status_code
            == 302
        )
        assert (
            client.post(
                "/auth/login",
                data={"email": email, "password": "Str0ngPass!1"},
            ).status_code
            == 302
        )

    def login(email: str):
        client.post("/auth/logout")
        assert (
            client.post(
                "/auth/login",
                data={"email": email, "password": "Str0ngPass!1"},
            ).status_code
            == 302
        )

    register_login("Alice PG", "alice_pg", "alice.pg@example.com")
    with pg_app.app_context():
        session_model = pg_app.session_interface.sql_session_model
        assert session_model.query.count() >= 1

    payload = b"%PDF-1.4\nPostgreSQL Integration Payload\n"
    assert (
        client.post(
            "/documents/upload",
            data={"title": "PG Contract", "file": (io.BytesIO(payload), "contract.pdf")},
            content_type="multipart/form-data",
        ).status_code
        == 302
    )

    client.post("/auth/logout")
    register_login("Bob PG", "bob_pg", "bob.pg@example.com")
    client.post("/auth/logout")
    register_login("Charlie PG", "charlie_pg", "charlie.pg@example.com")

    with pg_app.app_context():
        doc = Document.query.filter_by(title="PG Contract").first()
        bob = User.query.filter_by(email="bob.pg@example.com").first()
        public_id = doc.public_id

    # Owner shares VIEW with Bob and DOWNLOAD with Charlie.
    login("alice.pg@example.com")
    assert (
        client.post(
            f"/documents/{public_id}/share",
            data={"email": "bob.pg@example.com", "permission_level": "view"},
        ).status_code
        == 302
    )
    assert (
        client.post(
            f"/documents/{public_id}/share",
            data={"email": "charlie.pg@example.com", "permission_level": "download"},
        ).status_code
        == 302
    )

    # Bob (VIEW): inline view allowed (200), download denied (403), share/audit denied (403).
    login("bob.pg@example.com")
    assert client.get(f"/documents/{public_id}").status_code == 200
    assert client.get(f"/documents/{public_id}/download").status_code == 403
    assert (
        client.post(
            f"/documents/{public_id}/share",
            data={"email": "charlie.pg@example.com", "permission_level": "view"},
        ).status_code
        == 403
    )
    assert client.get(f"/audit/documents/{public_id}").status_code == 403

    # Charlie (DOWNLOAD): both view and download succeed (200).
    login("charlie.pg@example.com")
    assert client.get(f"/documents/{public_id}").status_code == 200
    assert client.get(f"/documents/{public_id}/download").status_code == 200

    # Immediate revocation for Bob blocks previously working view URL.
    login("alice.pg@example.com")
    with pg_app.app_context():
        bob_perm_id = (
            DocumentPermission.query.filter_by(document_id=doc.id, user_id=bob.id)
            .first()
            .id
        )
    assert (
        client.post(f"/documents/{public_id}/permissions/{bob_perm_id}/revoke").status_code
        == 302
    )

    login("bob.pg@example.com")
    assert client.get(f"/documents/{public_id}").status_code == 403

    # Owner verifies audit hash-chain on PostgreSQL.
    login("alice.pg@example.com")
    verify_resp = client.get(f"/audit/verify/{public_id}?format=json")
    assert verify_resp.status_code == 200
    assert verify_resp.get_json()["is_valid"] is True
    assert verify_resp.get_json()["status"] == "VALID"

    # Direct PostgreSQL UPDATE and DELETE on audit_logs must be rejected by triggers.
    with pg_app.app_context():
        latest = AuditLog.query.order_by(AuditLog.id.desc()).first()
        pre_count = AuditLog.query.count()

        with pytest.raises(sa.exc.DBAPIError):
            db.session.execute(
                sa.text("UPDATE audit_logs SET outcome = 'FAILURE' WHERE id = :id"),
                {"id": latest.id},
            )
            db.session.commit()
        db.session.rollback()

        with pytest.raises(sa.exc.DBAPIError):
            db.session.execute(
                sa.text("DELETE FROM audit_logs WHERE id = :id"),
                {"id": latest.id},
            )
            db.session.commit()
        db.session.rollback()

        assert AuditLog.query.count() == pre_count
        report = verify_audit_chain(document_id=doc.id)
        assert report.is_valid is True
        db.session.remove()

        # Safe downgrade removes triggers without deleting any audit rows.
        migrate_downgrade(directory="migrations", revision="4149add8f5e0")
        assert AuditLog.query.count() == pre_count
        db.session.remove()
        migrate_upgrade(directory="migrations")
