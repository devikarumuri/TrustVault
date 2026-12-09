"""Pytest fixtures for TrustVault authentication and security tests."""

import os
from pathlib import Path
import secrets

from dotenv import load_dotenv
import pytest

from app import create_app, db

load_dotenv(override=False)


@pytest.fixture
def app(tmp_path: Path):
    """Create an isolated TrustVault Flask app for testing."""
    db_uri = os.environ.get("TEST_DATABASE_URL") or f"sqlite:///{tmp_path / 'test.db'}"
    upload_dir = tmp_path / "uploads"

    flask_app = create_app(
        config_name="testing",
        config_overrides={
            "SECRET_KEY": secrets.token_hex(32),
            "AUDIT_HMAC_KEY": secrets.token_hex(32),
            "SQLALCHEMY_DATABASE_URI": db_uri,
            "UPLOAD_FOLDER": str(upload_dir),
            "WTF_CSRF_ENABLED": False,
        },
    )

    with flask_app.app_context():
        db.create_all()
        yield flask_app
        db.session.remove()
        db.drop_all()


@pytest.fixture
def csrf_app(tmp_path: Path):
    """Create an isolated TrustVault Flask app with CSRF protection enabled."""
    db_uri = os.environ.get("TEST_DATABASE_URL") or f"sqlite:///{tmp_path / 'test_csrf.db'}"
    upload_dir = tmp_path / "uploads_csrf"

    flask_app = create_app(
        config_name="testing",
        config_overrides={
            "SECRET_KEY": secrets.token_hex(32),
            "AUDIT_HMAC_KEY": secrets.token_hex(32),
            "SQLALCHEMY_DATABASE_URI": db_uri,
            "UPLOAD_FOLDER": str(upload_dir),
            "WTF_CSRF_ENABLED": True,
        },
    )

    with flask_app.app_context():
        db.create_all()
        yield flask_app
        db.session.remove()
        db.drop_all()


@pytest.fixture
def client(app):
    """Return a Flask test client."""
    return app.test_client()


@pytest.fixture
def csrf_client(csrf_app):
    """Return a Flask test client with CSRF enabled."""
    return csrf_app.test_client()
