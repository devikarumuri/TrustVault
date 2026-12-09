"""TrustVault Flask application factory and extension initialization."""

import os
from pathlib import Path
from typing import Any

from flask import Flask, Response, jsonify, render_template
from flask_migrate import Migrate
from flask_session.base import ServerSideSessionInterface
from flask_session.defaults import Defaults
from flask_session.sqlalchemy.sqlalchemy import (
    SqlAlchemySessionInterface,
    create_session_model,
)
from flask_sqlalchemy import SQLAlchemy
from flask_wtf.csrf import CSRFProtect
import sqlalchemy as sa
from sqlalchemy.engine import make_url
from sqlalchemy.exc import ArgumentError, InterfaceError, OperationalError, SQLAlchemyError
from werkzeug.middleware.proxy_fix import ProxyFix

from config import CONFIG_MAP, normalize_database_uri, redact_database_uri

db = SQLAlchemy()
migrate = Migrate()
csrf = CSRFProtect()


def _init_server_session(app: Flask) -> None:
    """Attach SQLAlchemy-backed Flask-Session safely across repeated create_app calls."""
    table_name = app.config.get(
        "SESSION_SQLALCHEMY_TABLE", Defaults.SESSION_SQLALCHEMY_TABLE
    )
    key_prefix = app.config.get("SESSION_KEY_PREFIX", Defaults.SESSION_KEY_PREFIX)
    use_signer = app.config.get("SESSION_USE_SIGNER", Defaults.SESSION_USE_SIGNER)
    permanent = app.config.get("SESSION_PERMANENT", Defaults.SESSION_PERMANENT)
    sid_length = app.config.get("SESSION_ID_LENGTH", Defaults.SESSION_ID_LENGTH)
    serialization_format = app.config.get(
        "SESSION_SERIALIZATION_FORMAT", Defaults.SESSION_SERIALIZATION_FORMAT
    )
    cleanup_n_requests = app.config.get(
        "SESSION_CLEANUP_N_REQUESTS", Defaults.SESSION_CLEANUP_N_REQUESTS
    )

    cached_models: dict[str, Any] = getattr(db, "_trustvault_session_models", {})
    if table_name not in cached_models:
        cached_models[table_name] = create_session_model(db, table_name)
        db._trustvault_session_models = cached_models

    session_model = cached_models[table_name]
    try:
        with app.app_context():
            session_model.__table__.create(bind=db.engine, checkfirst=True)
    except SQLAlchemyError as exc:
        safe_uri = redact_database_uri(app.config.get("SQLALCHEMY_DATABASE_URI"))
        app.logger.error(
            "Database connection failed during server-side session initialization (%s): %s",
            safe_uri,
            type(exc).__name__,
        )
        raise RuntimeError(
            f"Unable to connect to the configured database ({safe_uri}). "
            "Verify the database service is running and DATABASE_URL/TEST_DATABASE_URI is valid."
        ) from exc

    interface = SqlAlchemySessionInterface.__new__(SqlAlchemySessionInterface)
    interface.app = app
    interface.client = db
    interface.sql_session_model = session_model
    ServerSideSessionInterface.__init__(
        interface,
        app,
        key_prefix,
        use_signer,
        permanent,
        sid_length,
        serialization_format,
        cleanup_n_requests,
    )
    app.session_interface = interface


def _validate_configuration(app: Flask) -> None:
    """Validate mandatory security, database URI, and storage invariants on startup."""
    if not app.config.get("SECRET_KEY"):
        raise RuntimeError(
            "SECRET_KEY is not configured. Set the SECRET_KEY environment variable."
        )

    raw_db_uri = app.config.get("SQLALCHEMY_DATABASE_URI")
    if not raw_db_uri or not isinstance(raw_db_uri, str):
        raise RuntimeError(
            "SQLALCHEMY_DATABASE_URI is not configured. Set DATABASE_URL "
            "(or TEST_DATABASE_URL for testing) in the environment."
        )

    db_uri = normalize_database_uri(raw_db_uri)
    app.config["SQLALCHEMY_DATABASE_URI"] = db_uri

    try:
        parsed_url = make_url(db_uri)
    except ArgumentError as exc:
        raise RuntimeError(
            "Invalid SQLALCHEMY_DATABASE_URI configuration. "
            "Check DATABASE_URL or TEST_DATABASE_URL syntax."
        ) from exc

    if not parsed_url.drivername:
        raise RuntimeError(
            "Invalid SQLALCHEMY_DATABASE_URI configuration: missing database dialect."
        )

    if app.config.get("TRUSTVAULT_ENV") == "production":
        if app.config.get("DEBUG") or app.config.get("TESTING"):
            raise RuntimeError("DEBUG and TESTING must be disabled in production.")
        if not app.config.get("SESSION_COOKIE_SECURE"):
            raise RuntimeError(
                "SESSION_COOKIE_SECURE must be True in production over HTTPS."
            )
        if not app.config.get("WTF_CSRF_ENABLED", True):
            raise RuntimeError("WTF_CSRF_ENABLED must be enabled in production.")
        if not parsed_url.drivername.startswith("postgresql"):
            raise RuntimeError(
                "Production deployment requires a PostgreSQL database; SQLite is not permitted in production."
            )
        if not app.config.get("AUDIT_HMAC_KEY"):
            raise RuntimeError(
                "AUDIT_HMAC_KEY is not configured. Set the AUDIT_HMAC_KEY environment variable in production."
            )

    upload_folder = Path(app.config["UPLOAD_FOLDER"]).resolve()
    if app.static_folder:
        static_folder = Path(app.static_folder).resolve()
        if upload_folder == static_folder or static_folder in upload_folder.parents:
            raise RuntimeError(
                "UPLOAD_FOLDER must not be placed inside the public static directory."
            )

    upload_folder.mkdir(parents=True, exist_ok=True)


def _configure_database_pooling(app: Flask) -> None:
    """Configure SQLAlchemy connection pooling safely for PostgreSQL vs SQLite."""
    db_uri = str(app.config.get("SQLALCHEMY_DATABASE_URI", ""))
    engine_options = dict(app.config.get("SQLALCHEMY_ENGINE_OPTIONS") or {})
    engine_options.setdefault("pool_pre_ping", True)

    if db_uri.lower().startswith("postgresql"):
        engine_options.setdefault("pool_size", app.config.get("DB_POOL_SIZE", 5))
        engine_options.setdefault("max_overflow", app.config.get("DB_MAX_OVERFLOW", 10))
        engine_options.setdefault("pool_recycle", app.config.get("DB_POOL_RECYCLE", 1800))
        engine_options.setdefault("pool_timeout", app.config.get("DB_POOL_TIMEOUT", 30))

    app.config["SQLALCHEMY_ENGINE_OPTIONS"] = engine_options


def check_database_health() -> tuple[bool, str]:
    """Verify live database connectivity using a lightweight SELECT 1 probe."""
    try:
        db.session.execute(sa.text("SELECT 1"))
        return True, "Database connection healthy."
    except SQLAlchemyError as exc:
        try:
            db.session.rollback()
        except Exception:
            pass
        return False, f"Database connection unavailable ({type(exc).__name__})."


def create_app(
    config_name: str | None = None,
    config_overrides: dict[str, Any] | None = None,
) -> Flask:
    """Create and configure a TrustVault Flask application instance.

    Args:
        config_name: Configuration profile ('development', 'testing', 'production').
            Defaults to FLASK_ENV or 'development'.
        config_overrides: Optional dictionary of config values for test overrides.
    """
    selected_config = (
        config_name or os.environ.get("FLASK_ENV") or "development"
    ).lower()
    if selected_config not in CONFIG_MAP:
        raise ValueError(
            f"Unknown configuration profile '{selected_config}'. "
            f"Expected one of: {', '.join(CONFIG_MAP)}."
        )

    app = Flask(__name__)
    app.config.from_object(CONFIG_MAP[selected_config])
    app.config["TRUSTVAULT_ENV"] = selected_config

    if config_overrides:
        app.config.update(config_overrides)

    if app.config.get("ENABLE_PROXY_FIX"):
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)

    _validate_configuration(app)
    _configure_database_pooling(app)

    db.init_app(app)
    app.config["SESSION_SQLALCHEMY"] = db
    migrate.init_app(app, db)

    # Import models so SQLAlchemy and Flask-Migrate register all tables.
    from app import models  # noqa: F401

    _init_server_session(app)

    from app.audit import audit_bp
    from app.auth import auth_bp
    from app.documents import documents_bp

    app.register_blueprint(auth_bp)
    app.register_blueprint(documents_bp)
    app.register_blueprint(audit_bp)

    # Register CSRF protection after auth_bp.before_app_request so g.current_user
    # is loaded before early 400/413 error handlers render templates.
    csrf.init_app(app)

    from flask import g, redirect, url_for
    from app.auth.forms import LogoutForm

    @app.context_processor
    def inject_auth_context() -> dict[str, Any]:
        current_user = getattr(g, "current_user", None)
        return {
            "current_user": current_user,
            "logout_form": LogoutForm(formdata=None) if current_user is not None else None,
        }

    @app.route("/", methods=["GET"])
    def index():
        if getattr(g, "current_user", None) is not None:
            return redirect(url_for("auth.dashboard"))
        return redirect(url_for("auth.login"))

    @app.route("/health", methods=["GET"])
    def health():
        """Lightweight health probe for PaaS/load-balancer readiness checks."""
        healthy, _ = check_database_health()
        if healthy:
            return jsonify({"status": "healthy"}), 200
        return jsonify({"status": "unhealthy"}), 503

    @app.errorhandler(403)
    def forbidden_error(error):
        return (
            render_template(
                "errors/error.html",
                status_code=403,
                title="Access Forbidden",
                message="You do not have permission to access or modify this resource.",
            ),
            403,
        )

    @app.errorhandler(404)
    def not_found_error(error):
        return (
            render_template(
                "errors/error.html",
                status_code=404,
                title="Resource Not Found",
                message="The requested resource could not be found.",
            ),
            404,
        )

    @app.errorhandler(413)
    def payload_too_large_error(error):
        return (
            render_template(
                "errors/error.html",
                status_code=413,
                title="File Too Large",
                message="The uploaded file exceeds the maximum allowed upload size.",
            ),
            413,
        )

    def _safe_rollback() -> None:
        try:
            db.session.rollback()
        except Exception:
            pass

    @app.errorhandler(OperationalError)
    @app.errorhandler(InterfaceError)
    def database_connection_error(error):
        _safe_rollback()
        app.logger.error("Database connectivity failure: %s", type(error).__name__)
        return (
            render_template(
                "errors/error.html",
                status_code=503,
                title="Database Unavailable",
                message="The database service is temporarily unavailable. No partial changes were saved.",
            ),
            503,
        )

    @app.errorhandler(SQLAlchemyError)
    def database_transaction_error(error):
        _safe_rollback()
        app.logger.error("Database transaction rolled back: %s", type(error).__name__)
        return (
            render_template(
                "errors/error.html",
                status_code=500,
                title="Database Transaction Error",
                message="The operation could not be completed and was safely rolled back.",
            ),
            500,
        )

    @app.after_request
    def apply_security_headers(response: Response) -> Response:
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault(
            "Referrer-Policy", "strict-origin-when-cross-origin"
        )
        response.headers.setdefault(
            "Permissions-Policy", "camera=(), microphone=(), geolocation=()"
        )
        if (
            app.config.get("SESSION_COOKIE_SECURE")
            and not app.config.get("DEBUG")
            and not app.config.get("TESTING")
        ):
            response.headers.setdefault(
                "Strict-Transport-Security",
                "max-age=31536000; includeSubDomains",
            )
        return response

    return app
