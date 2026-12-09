"""Authentication routes for registration, login, logout, and user dashboard."""

import secrets
from urllib.parse import urlparse

from flask import current_app, flash, g, redirect, render_template, request, session, url_for
from sqlalchemy import func
from sqlalchemy.exc import IntegrityError

from app import db
from app.audit.service import record_audit_event
from app.auth import auth_bp
from app.auth.decorators import login_required
from app.auth.forms import LoginForm, LogoutForm, RegistrationForm
from app.models import AuditLog, Document, DocumentPermission, User


def _is_safe_redirect_target(target: str | None) -> bool:
    """Allow only relative internal paths to prevent open-redirect attacks."""
    if not target:
        return False
    parsed = urlparse(target)
    return (
        not parsed.scheme
        and not parsed.netloc
        and target.startswith("/")
        and not target.startswith("//")
    )


def _rotate_and_clear_session() -> None:
    """Invalidate any existing server-side session, rotate SID, and clear data."""
    if hasattr(current_app.session_interface, "regenerate"):
        session["_rotate"] = True
        current_app.session_interface.regenerate(session)
    session.clear()


@auth_bp.before_app_request
def load_logged_in_user() -> None:
    """Load the authenticated user from the server-verified session ID."""
    user_id = session.get("user_id")
    if user_id is None:
        g.current_user = None
        return

    if not isinstance(user_id, int) or isinstance(user_id, bool):
        _rotate_and_clear_session()
        g.current_user = None
        return

    user = db.session.get(User, user_id)
    if user is None or not user.is_active:
        _rotate_and_clear_session()
        g.current_user = None
        return

    g.current_user = user


@auth_bp.route("/register", methods=["GET", "POST"])
def register():
    """Register a new TrustVault user account."""
    if g.current_user is not None:
        return redirect(url_for("auth.dashboard"))

    form = RegistrationForm()
    if form.validate_on_submit():
        # Never trust any role or user_id from client inputs; always default to 'user'.
        user = User(
            full_name=form.full_name.data,
            username=form.username.data,
            email=form.email.data,
            role="user",
            is_active=True,
        )
        user.set_password(form.password.data)

        try:
            db.session.add(user)
            db.session.flush()
            record_audit_event(
                action="AUTH_REGISTER_SUCCESS",
                outcome="SUCCESS",
                actor_id=user.id,
                details={"username": user.username},
            )
            db.session.commit()
        except IntegrityError:
            db.session.rollback()
            flash(
                "An account with that email address or username already exists.",
                "danger",
            )
            return render_template("auth/register.html", form=form), 400

        flash("Registration successful. Please sign in with your credentials.", "success")
        return redirect(url_for("auth.login"))

    status_code = 400 if request.method == "POST" else 200
    return render_template("auth/register.html", form=form), status_code


@auth_bp.route("/login", methods=["GET", "POST"])
def login():
    """Authenticate an existing user via email and password."""
    if g.current_user is not None:
        return redirect(url_for("auth.dashboard"))

    form = LoginForm()
    next_url = request.args.get("next") or request.form.get("next")

    if form.validate_on_submit():
        user = User.query.filter(
            func.lower(User.email) == form.email.data.lower()
        ).first()

        if user is None or not user.is_active or not user.check_password(form.password.data):
            record_audit_event(
                action="AUTH_LOGIN_FAILURE",
                outcome="FAILURE",
                actor_id=user.id if user is not None else None,
                details={"reason": "invalid_credentials"},
            )
            db.session.commit()
            flash("Invalid email or password.", "danger")
            return render_template("auth/login.html", form=form, next_url=next_url), 401

        # Mitigate session fixation by rotating the server-side session ID
        # and clearing all pre-auth session state before authenticating.
        _rotate_and_clear_session()
        session["user_id"] = user.id
        session["session_nonce"] = secrets.token_urlsafe(32)
        session.permanent = True
        session.modified = True

        record_audit_event(
            action="AUTH_LOGIN_SUCCESS",
            outcome="SUCCESS",
            actor_id=user.id,
            details={"auth_method": "password"},
        )
        db.session.commit()

        flash(f"Welcome back, {user.full_name}.", "success")
        if _is_safe_redirect_target(next_url):
            return redirect(next_url)
        return redirect(url_for("auth.dashboard"))

    status_code = 400 if request.method == "POST" else 200
    return render_template("auth/login.html", form=form, next_url=next_url), status_code


@auth_bp.route("/logout", methods=["POST"])
@login_required
def logout():
    """Clear the authenticated server-side session and redirect to login."""
    actor_id = g.current_user.id
    record_audit_event(
        action="AUTH_LOGOUT",
        outcome="SUCCESS",
        actor_id=actor_id,
    )
    db.session.commit()

    _rotate_and_clear_session()
    flash("You have been signed out securely.", "info")
    return redirect(url_for("auth.login"))


@auth_bp.route("/dashboard", methods=["GET"])
@login_required
def dashboard():
    """Display the authenticated user's security dashboard."""
    recent_events = (
        AuditLog.query.filter_by(actor_id=g.current_user.id)
        .order_by(AuditLog.created_at.desc(), AuditLog.id.desc())
        .limit(10)
        .all()
    )
    document_count = Document.query.filter_by(
        owner_id=g.current_user.id, is_deleted=False
    ).count()
    shared_rows = (
        DocumentPermission.query.join(Document, DocumentPermission.document_id == Document.id)
        .filter(
            DocumentPermission.user_id == g.current_user.id,
            DocumentPermission.is_revoked.is_(False),
            Document.is_deleted.is_(False),
            Document.owner_id != g.current_user.id,
        )
        .all()
    )
    shared_document_count = sum(1 for row in shared_rows if row.is_currently_active())
    return render_template(
        "auth/dashboard.html",
        user=g.current_user,
        recent_events=recent_events,
        document_count=document_count,
        shared_document_count=shared_document_count,
        logout_form=LogoutForm(formdata=None),
    )
