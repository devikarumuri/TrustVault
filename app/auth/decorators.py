"""Server-side authentication and authorization decorators."""

from functools import wraps
from typing import Callable

from flask import abort, flash, g, redirect, request, session, url_for

from app import db
from app.audit.service import record_audit_event


def login_required(view_func: Callable) -> Callable:
    """Require an active, database-verified authenticated user session."""

    @wraps(view_func)
    def wrapped_view(*args, **kwargs):
        user = getattr(g, "current_user", None)
        if user is None or not user.is_active:
            session.clear()
            flash("Please sign in to access that page.", "warning")
            return redirect(url_for("auth.login", next=request.path))
        return view_func(*args, **kwargs)

    return wrapped_view


def admin_required(view_func: Callable) -> Callable:
    """Require an authenticated user with the server-verified admin role."""

    @wraps(view_func)
    @login_required
    def wrapped_view(*args, **kwargs):
        if not g.current_user.is_admin:
            record_audit_event(
                action="PERMISSION_CHANGE_DENIED",
                outcome="DENIED",
                actor_id=g.current_user.id,
                details={
                    "reason": "admin_role_required",
                    "path": request.path,
                },
            )
            db.session.commit()
            abort(403)
        return view_func(*args, **kwargs)

    return wrapped_view
