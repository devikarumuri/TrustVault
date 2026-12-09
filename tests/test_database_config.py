"""Tests for database configuration, PostgreSQL pooling, and error handling."""

from pathlib import Path
import secrets

import pytest
from sqlalchemy.exc import IntegrityError, OperationalError, SQLAlchemyError

from app import check_database_health, create_app, db
from app.models import Document, User
from config import redact_database_uri


def test_missing_or_invalid_database_uri_and_secret_key_rejected(tmp_path: Path):
    """Startup fails fast on missing/invalid DB URI or SECRET_KEY without leaking credentials."""
    with pytest.raises(RuntimeError, match="SECRET_KEY"):
        create_app(
            config_name="testing",
            config_overrides={
                "SECRET_KEY": "",
                "SQLALCHEMY_DATABASE_URI": f"sqlite:///{tmp_path / 'a.db'}",
            },
        )

    with pytest.raises(RuntimeError, match="SQLALCHEMY_DATABASE_URI"):
        create_app(
            config_name="testing",
            config_overrides={
                "SECRET_KEY": secrets.token_hex(32),
                "SQLALCHEMY_DATABASE_URI": "",
            },
        )

    secret_uri = "postgresql+psycopg2://user:TopSecretPass!123@dbhost:5432/trustvault"
    assert "TopSecretPass!123" not in redact_database_uri(secret_uri)
    assert "***" in redact_database_uri(secret_uri)

    with pytest.raises(RuntimeError, match="Invalid SQLALCHEMY_DATABASE_URI"):
        create_app(
            config_name="testing",
            config_overrides={
                "SECRET_KEY": secrets.token_hex(32),
                "SQLALCHEMY_DATABASE_URI": "not_a_valid_sqlalchemy_url",
            },
        )


def test_postgresql_pooling_configured_only_for_postgresql_uris(tmp_path: Path, monkeypatch):
    """PostgreSQL URIs get QueuePool options while SQLite URIs omit incompatible pool args."""
    sqlite_app = create_app(
        config_name="testing",
        config_overrides={
            "SECRET_KEY": secrets.token_hex(32),
            "SQLALCHEMY_DATABASE_URI": f"sqlite:///{tmp_path / 'pool_sqlite.db'}",
            "UPLOAD_FOLDER": str(tmp_path / "uploads_sqlite"),
        },
    )
    assert sqlite_app.config["SQLALCHEMY_ENGINE_OPTIONS"]["pool_pre_ping"] is True
    assert "pool_size" not in sqlite_app.config["SQLALCHEMY_ENGINE_OPTIONS"]

    # Simulate PostgreSQL configuration without requiring a live server by intercepting
    # session table creation inside _init_server_session.
    import app as app_pkg

    captured_options = {}

    def _fake_init_session(flask_app):
        captured_options.update(flask_app.config["SQLALCHEMY_ENGINE_OPTIONS"])

    monkeypatch.setattr(app_pkg, "_init_server_session", _fake_init_session)
    pg_app = create_app(
        config_name="testing",
        config_overrides={
            "SECRET_KEY": secrets.token_hex(32),
            "SQLALCHEMY_DATABASE_URI": "postgresql+psycopg2://tv_user:secret@localhost:5432/tv_db",
            "UPLOAD_FOLDER": str(tmp_path / "uploads_pg_cfg"),
        },
    )
    assert pg_app.config["SQLALCHEMY_ENGINE_OPTIONS"]["pool_pre_ping"] is True
    assert pg_app.config["SQLALCHEMY_ENGINE_OPTIONS"]["pool_size"] == 5
    assert pg_app.config["SQLALCHEMY_ENGINE_OPTIONS"]["max_overflow"] == 10
    assert pg_app.config["SQLALCHEMY_ENGINE_OPTIONS"]["pool_recycle"] == 1800
    assert pg_app.config["SQLALCHEMY_ENGINE_OPTIONS"]["pool_timeout"] == 30
    assert captured_options == pg_app.config["SQLALCHEMY_ENGINE_OPTIONS"]


def test_database_connection_failure_on_startup_sanitizes_credentials(tmp_path: Path, monkeypatch):
    """Startup connection failures raise sanitized RuntimeError masking DB passwords."""
    import app as app_pkg

    def _raise_conn_error(bind=None, checkfirst=True):
        raise OperationalError("SELECT 1", {}, Exception("connection refused"))

    from flask_session.sqlalchemy import sqlalchemy as fs_sa

    real_create_model = fs_sa.create_session_model

    def _mock_session_model(sqla_db, table_name):
        model = real_create_model(sqla_db, table_name)
        monkeypatch.setattr(model.__table__, "create", _raise_conn_error)
        return model

    monkeypatch.setattr(app_pkg, "create_session_model", _mock_session_model)
    cached = getattr(db, "_trustvault_session_models", {})
    cached.pop("sessions_conn_fail_test", None)

    with pytest.raises(RuntimeError) as exc_info:
        create_app(
            config_name="testing",
            config_overrides={
                "SECRET_KEY": secrets.token_hex(32),
                "SQLALCHEMY_DATABASE_URI": "postgresql+psycopg2://tv_user:SuperSecretPwd@127.0.0.1:59999/tv_db",
                "SESSION_SQLALCHEMY_TABLE": "sessions_conn_fail_test",
                "UPLOAD_FOLDER": str(tmp_path / "uploads_conn_fail"),
            },
        )
    message = str(exc_info.value)
    assert "Unable to connect to the configured database" in message
    assert "SuperSecretPwd" not in message
    assert "***" in message


def test_runtime_database_errors_rollback_and_render_safe_pages(app, client, monkeypatch):
    """OperationalError returns 503 and SQLAlchemyError returns 500 with rollback and health probe."""
    with app.app_context():
        ok, health_msg = check_database_health()
        assert ok is True
        assert "healthy" in health_msg.lower()

    @app.route("/_test_op_error")
    def _raise_op():
        raise OperationalError("SELECT 1", {}, Exception("lost connection"))

    @app.route("/_test_sa_error")
    def _raise_sa():
        raise SQLAlchemyError("transaction aborted")

    # Register and login Alice before simulating runtime DB faults.
    client.post(
        "/auth/register",
        data={
            "full_name": "Alice DB",
            "username": "alice_db",
            "email": "alice@example.com",
            "password": "Str0ngPass!1",
            "confirm_password": "Str0ngPass!1",
        },
    )
    client.post(
        "/auth/login",
        data={"email": "alice@example.com", "password": "Str0ngPass!1"},
    )

    resp_503 = client.get("/_test_op_error")
    assert resp_503.status_code == 503
    assert b"Database Unavailable" in resp_503.data

    resp_500 = client.get("/_test_sa_error")
    assert resp_500.status_code == 500
    assert b"Database Transaction Error" in resp_500.data

    with app.app_context():
        def _fail_exec(*args, **kwargs):
            raise OperationalError("SELECT 1", {}, Exception("down"))

        monkeypatch.setattr(db.session, "execute", _fail_exec)
        healthy, msg = check_database_health()
        assert healthy is False
        assert "OperationalError" in msg


def test_duplicate_permission_commit_integrity_error_rolls_back_with_409(app, client, monkeypatch):
    """Concurrent duplicate DocumentPermission IntegrityError rolls back cleanly with 409."""
    for name, uname, email in (
        ("Alice Owner", "alice_dup", "alice@example.com"),
        ("Bob Target", "bob_dup", "bob@example.com"),
    ):
        client.post(
            "/auth/register",
            data={
                "full_name": name,
                "username": uname,
                "email": email,
                "password": "Str0ngPass!1",
                "confirm_password": "Str0ngPass!1",
            },
        )
    client.post("/auth/login", data={"email": "alice@example.com", "password": "Str0ngPass!1"})

    import io

    client.post(
        "/documents/upload",
        data={"title": "Race Doc", "file": (io.BytesIO(b"race"), "race.txt")},
        content_type="multipart/form-data",
    )

    with app.app_context():
        doc = Document.query.filter_by(title="Race Doc").first()
        public_id = doc.public_id

    real_commit = db.session.commit
    state = {"triggered": False}

    def _simulate_race_integrity_error():
        if not state["triggered"]:
            state["triggered"] = True
            raise IntegrityError("INSERT INTO document_permissions", {}, Exception("duplicate key"))
        return real_commit()

    monkeypatch.setattr(db.session, "commit", _simulate_race_integrity_error)
    resp = client.post(
        f"/documents/{public_id}/share",
        data={"email": "bob@example.com", "permission_level": "view"},
    )
    assert resp.status_code == 409
    assert b"already has a permission record" in resp.data
