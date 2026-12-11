"""Phase 7 production readiness, deployment config, and G1–G5 verification tests."""

import io
from pathlib import Path
import re
import secrets

import pytest
from werkzeug.middleware.proxy_fix import ProxyFix

import app as app_pkg
from app import check_database_health, create_app, db
from app.audit.service import verify_audit_chain
from app.models import AuditLog, Document, DocumentPermission
from config import ProductionConfig, normalize_database_uri, redact_database_uri


def _extract_csrf_token(html_bytes: bytes) -> str:
    matches = re.findall(rb'name="csrf_token"[^>]*value="([^"]+)"', html_bytes)
    assert matches
    return matches[-1].decode("utf-8")


def test_production_config_invariants_and_rejections(tmp_path: Path, monkeypatch):
    """Production mode enforces DEBUG=False, HTTPS cookies, CSRF, AUDIT_HMAC_KEY, and PostgreSQL."""
    assert ProductionConfig.DEBUG is False
    assert ProductionConfig.TESTING is False
    assert ProductionConfig.SESSION_COOKIE_SECURE is True
    assert ProductionConfig.WTF_CSRF_ENABLED is True

    # SQLite must be rejected in production.
    with pytest.raises(RuntimeError, match="PostgreSQL"):
        create_app(
            config_name="production",
            config_overrides={
                "SECRET_KEY": secrets.token_hex(32),
                "AUDIT_HMAC_KEY": secrets.token_hex(32),
                "SQLALCHEMY_DATABASE_URI": f"sqlite:///{tmp_path / 'prod_bad.db'}",
                "UPLOAD_FOLDER": str(tmp_path / "uploads_prod_bad"),
            },
        )

    # Missing AUDIT_HMAC_KEY must be rejected in production.
    with pytest.raises(RuntimeError, match="AUDIT_HMAC_KEY"):
        create_app(
            config_name="production",
            config_overrides={
                "SECRET_KEY": secrets.token_hex(32),
                "AUDIT_HMAC_KEY": "",
                "SQLALCHEMY_DATABASE_URI": "postgresql+psycopg2://u:p@localhost:5432/db",
                "UPLOAD_FOLDER": str(tmp_path / "uploads_prod_hmac"),
            },
        )

    # DEBUG=True, SESSION_COOKIE_SECURE=False, WTF_CSRF_ENABLED=False must be rejected.
    for bad_override, match_text in (
        ({"DEBUG": True}, "DEBUG"),
        ({"SESSION_COOKIE_SECURE": False}, "SESSION_COOKIE_SECURE"),
        ({"WTF_CSRF_ENABLED": False}, "WTF_CSRF_ENABLED"),
    ):
        overrides = {
            "SECRET_KEY": secrets.token_hex(32),
            "AUDIT_HMAC_KEY": secrets.token_hex(32),
            "SQLALCHEMY_DATABASE_URI": "postgresql+psycopg2://u:p@localhost:5432/db",
            "UPLOAD_FOLDER": str(tmp_path / "uploads_prod_inv"),
        }
        overrides.update(bad_override)
        with pytest.raises(RuntimeError, match=match_text):
            create_app(config_name="production", config_overrides=overrides)

    # Hosted postgres:// and bare postgresql:// URIs are normalized to postgresql+psycopg2://.
    raw_hosted = "postgres://tv_user:TopSecret99@pg.example.com:5432/trustvault"
    normalized = normalize_database_uri(raw_hosted)
    assert normalized.startswith("postgresql+psycopg2://")
    bare_postgresql = "postgresql://tv_user:TopSecret99@pg.example.com:5432/trustvault"
    assert normalize_database_uri(bare_postgresql).startswith("postgresql+psycopg2://")
    assert "TopSecret99" not in redact_database_uri(raw_hosted)
    assert "TopSecret99" not in redact_database_uri(bare_postgresql)

    monkeypatch.setattr(app_pkg, "_init_server_session", lambda flask_app: None)
    prod_app = create_app(
        config_name="production",
        config_overrides={
            "SECRET_KEY": secrets.token_hex(32),
            "AUDIT_HMAC_KEY": secrets.token_hex(32),
            "SQLALCHEMY_DATABASE_URI": raw_hosted,
            "UPLOAD_FOLDER": str(tmp_path / "uploads_prod_ok"),
            "ENABLE_PROXY_FIX": True,
        },
    )
    assert isinstance(prod_app.wsgi_app, ProxyFix)
    assert prod_app.config["SQLALCHEMY_DATABASE_URI"].startswith("postgresql+psycopg2://")

    resp = prod_app.test_client().get("/auth/login")
    assert resp.headers["X-Content-Type-Options"] == "nosniff"
    assert resp.headers["X-Frame-Options"] == "DENY"
    assert "Strict-Transport-Security" in resp.headers
    assert "Permissions-Policy" in resp.headers


def test_health_endpoint_returns_200_and_503_without_leaking_secrets(app, client, monkeypatch):
    """GET /health reports healthy (200) and unhealthy (503) without exposing DB details."""
    ok_resp = client.get("/health")
    assert ok_resp.status_code == 200
    assert ok_resp.get_json() == {"status": "healthy"}

    monkeypatch.setattr(
        app_pkg,
        "check_database_health",
        lambda: (False, "Database connection unavailable (OperationalError)."),
    )
    fail_resp = client.get("/health")
    assert fail_resp.status_code == 503
    assert fail_resp.get_json() == {"status": "unhealthy"}


def test_deployment_artifacts_and_secret_hygiene():
    """Verify gunicorn, Procfile, requirements.txt, run.py, and .gitignore are configured."""
    root = Path(__file__).resolve().parent.parent

    reqs = (root / "requirements.txt").read_text(encoding="utf-8")
    assert "gunicorn" in reqs
    assert "psycopg2-binary" in reqs

    procfile = (root / "Procfile").read_text(encoding="utf-8")
    assert "flask db upgrade" in procfile
    assert "gunicorn" in procfile
    assert "run:app" in procfile

    gunicorn_cfg = (root / "gunicorn.conf.py").read_text(encoding="utf-8")
    compile(gunicorn_cfg, "gunicorn.conf.py", "exec")
    assert "bind" in gunicorn_cfg
    assert "workers" in gunicorn_cfg

    gitignore = (root / ".gitignore").read_text(encoding="utf-8")
    assert ".env" in gitignore
    assert "uploads/*" in gitignore
    assert "*.db" in gitignore

    run_src = (root / "run.py").read_text(encoding="utf-8")
    assert run_src.index("load_dotenv") < run_src.index("from app import create_app")

    render_yaml = (root / "render.yaml").read_text(encoding="utf-8")
    assert "runtime: python" in render_yaml
    assert "plan: free" in render_yaml
    assert "plan: starter" not in render_yaml
    assert "plan: basic-256mb" not in render_yaml
    assert "preDeployCommand:" not in render_yaml
    assert "disk:" not in render_yaml
    assert "startCommand: flask db upgrade && gunicorn --config gunicorn.conf.py run:app" in render_yaml
    assert "healthCheckPath: /health" in render_yaml
    assert "value: uploads" in render_yaml
    assert "key: SECRET_KEY" in render_yaml
    assert "key: AUDIT_HMAC_KEY" in render_yaml
    assert "key: DATABASE_URL" in render_yaml
    assert "generateValue: true" in render_yaml


def test_security_guarantees_g1_through_g5_end_to_end(app, client):
    """End-to-end verification of G1–G5."""
    def register_and_login(full_name: str, username: str, email: str):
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

    register_and_login("Alice Owner", "alice_g", "alice.g@example.com")
    assert (
        client.post(
            "/documents/upload",
            data={
                "title": "Production Spec",
                "file": (io.BytesIO(b"Confidential G1-G5"), "spec.txt"),
            },
            content_type="multipart/form-data",
        ).status_code
        == 302
    )
    client.post("/auth/logout")

    register_and_login("Bob Recipient", "bob_g", "bob.g@example.com")
    client.post("/auth/logout")
    register_and_login("Eve Stranger", "eve_g", "eve.g@example.com")

    with app.app_context():
        doc = Document.query.filter_by(title="Production Spec").first()
        public_id = doc.public_id
        doc_id = doc.id

    # G1 & G4: Stranger cannot view, download, or manage sharing.
    assert client.get(f"/documents/{public_id}").status_code == 403
    assert client.get(f"/documents/{public_id}/download").status_code == 403
    assert client.get(f"/documents/{public_id}/share").status_code == 403

    # Owner shares VIEW with Bob.
    login("alice.g@example.com")
    assert (
        client.post(
            f"/documents/{public_id}/share",
            data={"email": "bob.g@example.com", "permission_level": "view"},
        ).status_code
        == 302
    )

    # G3: Bob can view (200) but cannot download (403).
    login("bob.g@example.com")
    assert client.get(f"/documents/{public_id}").status_code == 200
    assert client.get(f"/documents/{public_id}/download").status_code == 403

    # G2: Owner revokes Bob; previously working view URL fails immediately (403).
    login("alice.g@example.com")
    with app.app_context():
        perm = DocumentPermission.query.filter_by(document_id=doc_id).first()
        perm_id = perm.id
    assert (
        client.post(
            f"/documents/{public_id}/permissions/{perm_id}/revoke",
        ).status_code
        == 302
    )

    login("bob.g@example.com")
    assert client.get(f"/documents/{public_id}").status_code == 403

    # G5: Audit records are append-only in ORM and hash-chain verifies cleanly.
    with app.app_context():
        entry = AuditLog.query.first()
        entry.action = "TAMPERED"
        with pytest.raises(PermissionError):
            db.session.commit()
        db.session.rollback()
        report = verify_audit_chain(document_id=doc_id)
        assert report.is_valid is True
        assert report.status == "VALID"
