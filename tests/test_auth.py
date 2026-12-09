"""Authentication and session security tests for TrustVault."""

from datetime import datetime, timedelta, timezone

from flask import session

from app import db
from app.models import AuditLog, User


def _register_user(
    client,
    *,
    full_name: str = "Alice Security",
    username: str = "alice_sec",
    email: str = "alice@example.com",
    password: str = "Str0ngPass!1",
    confirm_password: str = "Str0ngPass!1",
    extra_fields: dict | None = None,
):
    payload = {
        "full_name": full_name,
        "username": username,
        "email": email,
        "password": password,
        "confirm_password": confirm_password,
    }
    if extra_fields:
        payload.update(extra_fields)
    return client.post("/auth/register", data=payload, follow_redirects=False)


def _login_user(
    client,
    *,
    email: str = "alice@example.com",
    password: str = "Str0ngPass!1",
    follow_redirects: bool = False,
):
    return client.post(
        "/auth/login",
        data={"email": email, "password": password},
        follow_redirects=follow_redirects,
    )


def test_successful_registration(app, client):
    """Registering with valid inputs creates an active user and redirects to login."""
    response = _register_user(client)
    assert response.status_code == 302
    assert response.headers["Location"].endswith("/auth/login")

    with app.app_context():
        user = User.query.filter_by(email="alice@example.com").first()
        assert user is not None
        assert user.full_name == "Alice Security"
        assert user.username == "alice_sec"
        assert user.role == "user"
        assert user.is_active is True

        audit = AuditLog.query.filter_by(
            action="AUTH_REGISTER_SUCCESS", actor_id=user.id
        ).first()
        assert audit is not None
        assert audit.outcome == "SUCCESS"


def test_duplicate_email_registration(app, client):
    """Duplicate email registration (case-insensitive) is rejected."""
    first = _register_user(client)
    assert first.status_code == 302

    second = _register_user(
        client,
        username="alice_other",
        email="ALICE@example.com",
    )
    assert second.status_code == 400
    assert b"already exists" in second.data

    with app.app_context():
        assert User.query.count() == 1


def test_duplicate_username_registration(app, client):
    """Duplicate username registration (case-insensitive) is rejected."""
    first = _register_user(client)
    assert first.status_code == 302

    second = _register_user(
        client,
        username="ALICE_SEC",
        email="alice2@example.com",
    )
    assert second.status_code == 400
    assert b"already taken" in second.data

    with app.app_context():
        assert User.query.count() == 1


def test_password_hashing_never_stores_plaintext(app, client):
    """Passwords are hashed via Werkzeug and never stored or exposed in plaintext."""
    raw_password = "Str0ngPass!1"
    response = _register_user(client, password=raw_password, confirm_password=raw_password)
    assert response.status_code == 302

    with app.app_context():
        user = User.query.filter_by(username="alice_sec").first()
        assert user is not None
        assert user.password_hash != raw_password
        assert raw_password not in user.password_hash
        assert user.password_hash.startswith(("scrypt:", "pbkdf2:"))
        assert user.check_password(raw_password) is True
        assert user.check_password("WrongPass!1") is False


def test_successful_login_creates_session_and_audit_log(app, client):
    """Valid login creates a session, redirects to dashboard, and writes AuditLog."""
    _register_user(client)

    response = _login_user(client)
    assert response.status_code == 302
    assert response.headers["Location"].endswith("/auth/dashboard")

    dashboard = client.get("/auth/dashboard")
    assert dashboard.status_code == 200
    assert b"Alice Security" in dashboard.data
    assert b"alice@example.com" in dashboard.data

    with app.app_context():
        user = User.query.filter_by(email="alice@example.com").first()
        assert user.password_hash.encode() not in dashboard.data

        audit = AuditLog.query.filter_by(
            action="AUTH_LOGIN_SUCCESS", actor_id=user.id
        ).first()
        assert audit is not None
        assert audit.outcome == "SUCCESS"
        assert audit.entry_hash
        assert audit.previous_hash != ""


def test_login_invalid_password(app, client):
    """Invalid password fails with 401, does not authenticate, and logs failure."""
    _register_user(client)

    response = _login_user(client, password="WrongPassword1!")
    assert response.status_code == 401
    assert b"Invalid email or password." in response.data

    dashboard = client.get("/auth/dashboard")
    assert dashboard.status_code == 302
    assert "/auth/login" in dashboard.headers["Location"]

    with app.app_context():
        failure_log = AuditLog.query.filter_by(action="AUTH_LOGIN_FAILURE").first()
        assert failure_log is not None
        assert failure_log.outcome == "FAILURE"


def test_login_invalid_email(app, client):
    """Unknown email fails with generic 401 message and does not authenticate."""
    _register_user(client)

    response = _login_user(client, email="nobody@example.com")
    assert response.status_code == 401
    assert b"Invalid email or password." in response.data

    dashboard = client.get("/auth/dashboard")
    assert dashboard.status_code == 302
    assert "/auth/login" in dashboard.headers["Location"]

    with app.app_context():
        failure_log = AuditLog.query.filter_by(action="AUTH_LOGIN_FAILURE").first()
        assert failure_log is not None
        assert failure_log.actor_id is None
        assert failure_log.outcome == "FAILURE"


def test_unauthorized_dashboard_access_blocked(client):
    """Unauthenticated visitors are redirected from /auth/dashboard to login."""
    response = client.get("/auth/dashboard", follow_redirects=False)
    assert response.status_code == 302
    assert "/auth/login" in response.headers["Location"]


def test_successful_logout_clears_session_and_redirects(app, client):
    """Logging out clears session state and blocks subsequent dashboard access."""
    _register_user(client)
    _login_user(client)

    with client.session_transaction() as sess:
        assert "user_id" in sess

    logout_resp = client.post("/auth/logout", follow_redirects=False)
    assert logout_resp.status_code == 302
    assert logout_resp.headers["Location"].endswith("/auth/login")

    with client.session_transaction() as sess:
        assert "user_id" not in sess
        assert "session_nonce" not in sess
        assert set(sess.keys()) <= {"_flashes", "_permanent"}

    dashboard = client.get("/auth/dashboard", follow_redirects=False)
    assert dashboard.status_code == 302
    assert "/auth/login" in dashboard.headers["Location"]

    with app.app_context():
        logout_audit = AuditLog.query.filter_by(action="AUTH_LOGOUT").first()
        assert logout_audit is not None
        assert logout_audit.outcome == "SUCCESS"


def test_session_security_fixation_cookie_flags_and_tampering(app, client, csrf_client):
    """Verify session fixation prevention, cookie flags, CSRF, and untrusted frontend IDs."""
    # 1. Registering with forged 'role=admin' or 'user_id=999' must be ignored.
    reg_resp = _register_user(
        client,
        extra_fields={"role": "admin", "user_id": "999"},
    )
    assert reg_resp.status_code == 302
    with app.app_context():
        created = User.query.filter_by(email="alice@example.com").first()
        assert created.role == "user"
        assert created.id != 999

    # 2. Pre-login session keys are wiped on login (session fixation mitigation).
    with client.session_transaction() as pre_sess:
        pre_sess["attacker_marker"] = "fixated_value"
        pre_sess["user_id"] = 99999

    login_resp = _login_user(client)
    assert login_resp.status_code == 302

    with client.session_transaction() as post_sess:
        assert "attacker_marker" not in post_sess
        assert post_sess["user_id"] == created.id
        assert isinstance(post_sess.get("session_nonce"), str)
        assert len(post_sess["session_nonce"]) >= 32

    # 3. Session cookie carries HttpOnly and SameSite=Lax flags.
    set_cookies = login_resp.headers.getlist("Set-Cookie")
    session_cookies = [c for c in set_cookies if "trustvault_session=" in c]
    assert len(session_cookies) >= 1
    cookie_header = session_cookies[-1]
    assert "HttpOnly" in cookie_header
    assert "SameSite=Lax" in cookie_header

    # 4. Tampered cookie cannot access dashboard.
    client.set_cookie("trustvault_session", "tampered.invalid.cookie")
    tampered_resp = client.get("/auth/dashboard", follow_redirects=False)
    assert tampered_resp.status_code == 302
    assert "/auth/login" in tampered_resp.headers["Location"]

    # 5. CSRF protection rejects POST without CSRF token when enabled.
    csrf_resp = csrf_client.post(
        "/auth/register",
        data={
            "full_name": "Bob Test",
            "username": "bob_test",
            "email": "bob@example.com",
            "password": "Str0ngPass!1",
            "confirm_password": "Str0ngPass!1",
        },
    )
    assert csrf_resp.status_code == 400


def _get_store_id(app, cookie_value: str) -> str:
    """Extract the server-side store_id from a session cookie value."""
    sid = (
        app.session_interface._unsign(app, cookie_value)
        if app.session_interface.use_signer
        else cookie_value
    )
    return app.session_interface._get_store_id(sid)


def test_session_data_stored_server_side_and_cookie_has_no_user_info(app, client):
    """Session payload lives in the SQLAlchemy sessions table; cookie holds only an opaque SID."""
    _register_user(client)
    _login_user(client)

    cookie = client.get_cookie("trustvault_session")
    assert cookie is not None
    raw_cookie_value = cookie.value

    # Cookie must not contain user attributes or session payload keys.
    for forbidden in ("alice", "alice@example.com", "Alice", "user_id", "session_nonce", "role"):
        assert forbidden not in raw_cookie_value

    with app.app_context():
        store_id = _get_store_id(app, raw_cookie_value)
        session_model = app.session_interface.sql_session_model
        record = session_model.query.filter_by(session_id=store_id).first()

        assert record is not None
        assert record.expiry is not None
        decoded = app.session_interface.serializer.decode(record.data)
        user = User.query.filter_by(email="alice@example.com").first()
        assert decoded["user_id"] == user.id
        assert "session_nonce" in decoded


def test_logout_invalidates_server_side_session_immediately(app, client):
    """Logging out deletes the server-side session row and rejects cookie replay."""
    _register_user(client)
    _login_user(client)

    pre_logout_cookie = client.get_cookie("trustvault_session").value
    with app.app_context():
        pre_store_id = _get_store_id(app, pre_logout_cookie)
        session_model = app.session_interface.sql_session_model
        assert session_model.query.filter_by(session_id=pre_store_id).first() is not None

    logout_resp = client.post("/auth/logout", follow_redirects=False)
    assert logout_resp.status_code == 302

    # Old server-side session record must be deleted immediately.
    with app.app_context():
        session_model = app.session_interface.sql_session_model
        assert session_model.query.filter_by(session_id=pre_store_id).first() is None

    # Replaying the captured pre-logout cookie must be denied.
    client.set_cookie("trustvault_session", pre_logout_cookie)
    replay_resp = client.get("/auth/dashboard", follow_redirects=False)
    assert replay_resp.status_code == 302
    assert "/auth/login" in replay_resp.headers["Location"]


def test_expired_session_is_rejected(app, client):
    """Expired server-side sessions are rejected and purged from the database."""
    _register_user(client)
    _login_user(client)

    cookie_val = client.get_cookie("trustvault_session").value
    with app.app_context():
        store_id = _get_store_id(app, cookie_val)
        session_model = app.session_interface.sql_session_model
        record = session_model.query.filter_by(session_id=store_id).first()
        assert record is not None
        record.expiry = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(
            minutes=5
        )
        db.session.commit()

    response = client.get("/auth/dashboard", follow_redirects=False)
    assert response.status_code == 302
    assert "/auth/login" in response.headers["Location"]

    with app.app_context():
        session_model = app.session_interface.sql_session_model
        assert session_model.query.filter_by(session_id=store_id).first() is None


def test_inactive_user_cannot_access_protected_routes(app, client):
    """Deactivating a user immediately blocks dashboard access and invalidates their session."""
    _register_user(client)
    _login_user(client)

    cookie_val = client.get_cookie("trustvault_session").value
    with app.app_context():
        store_id = _get_store_id(app, cookie_val)
        user = User.query.filter_by(email="alice@example.com").first()
        user.is_active = False
        db.session.commit()

    response = client.get("/auth/dashboard", follow_redirects=False)
    assert response.status_code == 302
    assert "/auth/login" in response.headers["Location"]

    with app.app_context():
        session_model = app.session_interface.sql_session_model
        assert session_model.query.filter_by(session_id=store_id).first() is None


def test_session_fixation_rotates_server_side_session_id(app, client):
    """Login rotates the server-side session ID and invalidates the pre-login cookie."""
    _register_user(client)

    with client.session_transaction() as pre_sess:
        pre_sess["attacker_marker"] = "planted"

    pre_cookie = client.get_cookie("trustvault_session").value
    with app.app_context():
        pre_store_id = _get_store_id(app, pre_cookie)

    login_resp = _login_user(client)
    assert login_resp.status_code == 302

    post_cookie = client.get_cookie("trustvault_session").value
    assert post_cookie != pre_cookie

    with app.app_context():
        post_store_id = _get_store_id(app, post_cookie)
        assert post_store_id != pre_store_id
        session_model = app.session_interface.sql_session_model
        assert session_model.query.filter_by(session_id=pre_store_id).first() is None

    # Replaying the pre-login session cookie must not grant dashboard access.
    client.set_cookie("trustvault_session", pre_cookie)
    replay_resp = client.get("/auth/dashboard", follow_redirects=False)
    assert replay_resp.status_code == 302
    assert "/auth/login" in replay_resp.headers["Location"]

