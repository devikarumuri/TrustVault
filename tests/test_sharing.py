"""Phase 4 security and authorization tests for document sharing and revocation."""

from datetime import timedelta
import io
from pathlib import Path
import re
import secrets

import pytest

from app import create_app, db
from app.documents.authz import authorize_document_access
from app.models import AuditLog, Document, DocumentPermission, User, utcnow


def _register_and_login(
    client,
    *,
    full_name: str,
    username: str,
    email: str,
    password: str = "Str0ngPass!1",
):
    reg_resp = client.post(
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
    assert reg_resp.status_code == 302

    login_resp = client.post(
        "/auth/login",
        data={"email": email, "password": password},
        follow_redirects=False,
    )
    assert login_resp.status_code == 302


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
    title: str = "Shared Strategy",
    filename: str = "strategy.txt",
    content: bytes = b"Confidential Phase 4 Document Content",
):
    resp = client.post(
        "/documents/upload",
        data={"title": title, "file": (io.BytesIO(content), filename)},
        content_type="multipart/form-data",
        follow_redirects=False,
    )
    assert resp.status_code == 302


def _extract_csrf_token(html_bytes: bytes) -> str:
    match = re.search(rb'name="csrf_token"[^>]*value="([^"]+)"', html_bytes)
    assert match is not None
    return match.group(1).decode("utf-8")


def test_owner_can_share_document_with_view_and_download(app, client):
    """Document owners can share with VIEW or DOWNLOAD and write one DOC_SHARE log each."""
    _register_and_login(
        client, full_name="Alice Owner", username="alice_owner", email="alice@example.com"
    )
    _upload_doc(client)
    client.post("/auth/logout")

    _register_and_login(
        client, full_name="Bob Viewer", username="bob_viewer", email="bob@example.com"
    )
    client.post("/auth/logout")

    _register_and_login(
        client, full_name="Charlie Downloader", username="charlie_dl", email="charlie@example.com"
    )
    _login_only(client, email="alice@example.com")

    with app.app_context():
        doc = Document.query.filter_by(title="Shared Strategy").first()
        alice = User.query.filter_by(email="alice@example.com").first()
        bob = User.query.filter_by(email="bob@example.com").first()
        charlie = User.query.filter_by(email="charlie@example.com").first()
        public_id = doc.public_id

    share_page = client.get(f"/documents/{public_id}/share")
    assert share_page.status_code == 200
    assert b"bob@example.com" in share_page.data
    assert b"charlie@example.com" in share_page.data

    resp_bob = client.post(
        f"/documents/{public_id}/share",
        data={"email": "BOB@example.com", "permission_level": "VIEW"},
        follow_redirects=False,
    )
    assert resp_bob.status_code == 302

    resp_charlie = client.post(
        f"/documents/{public_id}/share",
        data={"email": "charlie@example.com", "permission_level": "download"},
        follow_redirects=False,
    )
    assert resp_charlie.status_code == 302

    with app.app_context():
        bob_perm = DocumentPermission.query.filter_by(document_id=doc.id, user_id=bob.id).first()
        charlie_perm = DocumentPermission.query.filter_by(
            document_id=doc.id, user_id=charlie.id
        ).first()
        assert bob_perm is not None
        assert bob_perm.permission_level == "view"
        assert bob_perm.is_revoked is False
        assert bob_perm.granted_by_id == alice.id

        assert charlie_perm is not None
        assert charlie_perm.permission_level == "download"
        assert charlie_perm.is_revoked is False

        share_logs = (
            AuditLog.query.filter_by(action="DOC_SHARE", document_id=doc.id)
            .order_by(AuditLog.id.asc())
            .all()
        )
        assert len(share_logs) == 2
        assert share_logs[0].actor_id == alice.id
        assert share_logs[0].target_user_id == bob.id
        assert share_logs[0].outcome == "SUCCESS"
        assert share_logs[1].target_user_id == charlie.id


def test_self_sharing_duplicate_active_and_invalid_recipient_rejected(app, client):
    """Owner self-share, duplicate active share, and unknown/invalid permission inputs fail."""
    _register_and_login(
        client, full_name="Alice Owner", username="alice_owner", email="alice@example.com"
    )
    _upload_doc(client)
    client.post("/auth/logout")
    _register_and_login(
        client, full_name="Bob User", username="bob_user", email="bob@example.com"
    )
    _login_only(client, email="alice@example.com")

    with app.app_context():
        doc = Document.query.first()
        bob = User.query.filter_by(email="bob@example.com").first()
        public_id = doc.public_id

    # Cannot share with document owner.
    self_resp = client.post(
        f"/documents/{public_id}/share",
        data={"email": "alice@example.com", "permission_level": "view"},
    )
    assert self_resp.status_code == 400
    assert b"own owner" in self_resp.data

    # Unknown user email fails cleanly.
    unknown_resp = client.post(
        f"/documents/{public_id}/share",
        data={"email": "nobody@example.com", "permission_level": "view"},
    )
    assert unknown_resp.status_code == 400

    # Invalid permission level rejected by server validation.
    bad_perm_resp = client.post(
        f"/documents/{public_id}/share",
        data={"email": "bob@example.com", "permission_level": "admin"},
    )
    assert bad_perm_resp.status_code == 400

    # Initial share succeeds.
    ok_resp = client.post(
        f"/documents/{public_id}/share",
        data={"email": "bob@example.com", "permission_level": "view"},
    )
    assert ok_resp.status_code == 302

    # Duplicate active permission is rejected.
    dup_resp = client.post(
        f"/documents/{public_id}/share",
        data={"email": "bob@example.com", "permission_level": "download"},
    )
    assert dup_resp.status_code == 400
    assert b"already has active" in dup_resp.data

    with app.app_context():
        assert DocumentPermission.query.filter_by(document_id=doc.id, user_id=bob.id).count() == 1
        assert AuditLog.query.filter_by(action="DOC_SHARE", document_id=doc.id).count() == 1


def test_view_permission_allows_view_and_denies_download(app, client):
    """VIEW permission grants inline viewing, hides storage paths, and blocks /download."""
    payload = b"View-only confidential specification"
    _register_and_login(
        client, full_name="Alice Owner", username="alice_owner", email="alice@example.com"
    )
    _upload_doc(client, title="Spec Doc", filename="spec.txt", content=payload)
    client.post("/auth/logout")
    _register_and_login(
        client, full_name="Bob Viewer", username="bob_viewer", email="bob@example.com"
    )
    _login_only(client, email="alice@example.com")

    with app.app_context():
        doc = Document.query.filter_by(title="Spec Doc").first()
        public_id = doc.public_id
        stored_name = doc.stored_filename
        upload_dir = app.config["UPLOAD_FOLDER"]

    client.post(
        f"/documents/{public_id}/share",
        data={"email": "bob@example.com", "permission_level": "view"},
    )

    _login_only(client, email="bob@example.com")

    listing = client.get("/documents/")
    assert listing.status_code == 200
    assert b"Spec Doc" in listing.data
    assert b"VIEW ONLY" in listing.data
    assert f"/documents/{public_id}/download".encode() not in listing.data

    view_resp = client.get(f"/documents/{public_id}")
    assert view_resp.status_code == 200
    assert view_resp.data == payload
    assert "inline" in view_resp.headers["Content-Disposition"]
    assert view_resp.headers["X-Content-Type-Options"] == "nosniff"
    assert view_resp.headers["Cache-Control"] == "no-store"
    assert stored_name not in str(view_resp.headers)
    assert upload_dir not in str(view_resp.headers)

    dl_resp = client.get(f"/documents/{public_id}/download")
    assert dl_resp.status_code == 403

    with app.app_context():
        bob = User.query.filter_by(email="bob@example.com").first()
        assert AuditLog.query.filter_by(action="DOC_VIEW", actor_id=bob.id, document_id=doc.id).count() == 1
        denied = AuditLog.query.filter_by(
            action="DOC_ACCESS_DENIED", actor_id=bob.id, document_id=doc.id
        ).first()
        assert denied is not None
        assert denied.outcome == "DENIED"


def test_download_permission_allows_view_and_download(app, client):
    """DOWNLOAD permission allows both inline viewing and attachment downloads."""
    payload = b"%PDF-1.4\nDownloadable Confidential Report\n"
    _register_and_login(
        client, full_name="Alice Owner", username="alice_owner", email="alice@example.com"
    )
    _upload_doc(client, title="Annual Audit", filename="audit.pdf", content=payload)
    client.post("/auth/logout")
    _register_and_login(
        client, full_name="Bob Downloader", username="bob_dl", email="bob@example.com"
    )
    _login_only(client, email="alice@example.com")

    with app.app_context():
        doc = Document.query.filter_by(title="Annual Audit").first()
        public_id = doc.public_id

    client.post(
        f"/documents/{public_id}/share",
        data={"email": "bob@example.com", "permission_level": "download"},
    )

    _login_only(client, email="bob@example.com")

    view_resp = client.get(f"/documents/{public_id}")
    assert view_resp.status_code == 200
    assert view_resp.data == payload
    assert "inline" in view_resp.headers["Content-Disposition"]

    dl_resp = client.get(f"/documents/{public_id}/download")
    assert dl_resp.status_code == 200
    assert dl_resp.data == payload
    assert "attachment" in dl_resp.headers["Content-Disposition"]
    assert "audit.pdf" in dl_resp.headers["Content-Disposition"]

    with app.app_context():
        bob = User.query.filter_by(email="bob@example.com").first()
        assert AuditLog.query.filter_by(action="DOC_VIEW", actor_id=bob.id, document_id=doc.id).count() == 1
        assert AuditLog.query.filter_by(action="DOC_DOWNLOAD", actor_id=bob.id, document_id=doc.id).count() == 1


def test_immediate_revocation_blocks_previously_working_urls(app, client):
    """Revoking access immediately blocks subsequent view and download on prior URLs."""
    _register_and_login(
        client, full_name="Alice Owner", username="alice_owner", email="alice@example.com"
    )
    _upload_doc(client, title="Revocable Doc", filename="rev.txt", content=b"secret text")
    client.post("/auth/logout")
    _register_and_login(
        client, full_name="Bob User", username="bob_user", email="bob@example.com"
    )
    _login_only(client, email="alice@example.com")

    with app.app_context():
        doc = Document.query.filter_by(title="Revocable Doc").first()
        bob = User.query.filter_by(email="bob@example.com").first()
        public_id = doc.public_id

    client.post(
        f"/documents/{public_id}/share",
        data={"email": "bob@example.com", "permission_level": "download"},
    )

    with app.app_context():
        perm = DocumentPermission.query.filter_by(document_id=doc.id, user_id=bob.id).first()
        perm_id = perm.id

    view_url = f"/documents/{public_id}"
    download_url = f"/documents/{public_id}/download"

    # Bob confirms both URLs work while active.
    _login_only(client, email="bob@example.com")
    assert client.get(view_url).status_code == 200
    assert client.get(download_url).status_code == 200

    # Alice immediately revokes Bob's access.
    _login_only(client, email="alice@example.com")
    revoke_resp = client.post(
        f"/documents/{public_id}/permissions/{perm_id}/revoke",
        follow_redirects=False,
    )
    assert revoke_resp.status_code == 302

    with app.app_context():
        perm = db.session.get(DocumentPermission, perm_id)
        assert perm.is_revoked is True
        assert perm.revoked_at is not None
        revoke_logs = AuditLog.query.filter_by(action="DOC_REVOKE", document_id=doc.id).all()
        assert len(revoke_logs) == 1
        assert revoke_logs[0].target_user_id == bob.id

    # Bob immediately tries previously working URLs and fails.
    _login_only(client, email="bob@example.com")
    assert client.get(view_url).status_code == 403
    assert client.get(download_url).status_code == 403
    bob_list = client.get("/documents/")
    assert b"Revocable Doc" not in bob_list.data

    # Re-sharing reactivates existing permission row cleanly without duplicates.
    _login_only(client, email="alice@example.com")
    reshare_resp = client.post(
        f"/documents/{public_id}/share",
        data={"email": "bob@example.com", "permission_level": "view"},
        follow_redirects=False,
    )
    assert reshare_resp.status_code == 302
    _login_only(client, email="bob@example.com")
    assert client.get(view_url).status_code == 200
    assert client.get(download_url).status_code == 403


def test_permission_changes_are_reflected_immediately(app, client):
    """Updating permission between VIEW and DOWNLOAD applies immediately on next request."""
    _register_and_login(
        client, full_name="Alice Owner", username="alice_owner", email="alice@example.com"
    )
    _upload_doc(client, title="Mutable Perm", filename="perm.txt", content=b"perm content")
    client.post("/auth/logout")
    _register_and_login(
        client, full_name="Bob User", username="bob_user", email="bob@example.com"
    )
    _login_only(client, email="alice@example.com")

    with app.app_context():
        doc = Document.query.first()
        bob = User.query.filter_by(email="bob@example.com").first()
        public_id = doc.public_id

    client.post(
        f"/documents/{public_id}/share",
        data={"email": "bob@example.com", "permission_level": "view"},
    )
    with app.app_context():
        perm_id = DocumentPermission.query.filter_by(document_id=doc.id, user_id=bob.id).first().id

    _login_only(client, email="bob@example.com")
    assert client.get(f"/documents/{public_id}").status_code == 200
    assert client.get(f"/documents/{public_id}/download").status_code == 403

    # Upgrade VIEW -> DOWNLOAD
    _login_only(client, email="alice@example.com")
    up_resp = client.post(
        f"/documents/{public_id}/permissions/{perm_id}/update",
        data={"permission_level": "download"},
        follow_redirects=False,
    )
    assert up_resp.status_code == 302

    _login_only(client, email="bob@example.com")
    assert client.get(f"/documents/{public_id}/download").status_code == 200

    # Downgrade DOWNLOAD -> VIEW
    _login_only(client, email="alice@example.com")
    down_resp = client.post(
        f"/documents/{public_id}/permissions/{perm_id}/update",
        data={"permission_level": "view"},
        follow_redirects=False,
    )
    assert down_resp.status_code == 302

    _login_only(client, email="bob@example.com")
    assert client.get(f"/documents/{public_id}").status_code == 200
    assert client.get(f"/documents/{public_id}/download").status_code == 403


def test_non_owner_cannot_share_revoke_or_tamper_permission_ids(app, client):
    """Non-owners cannot share/revoke others' documents or swap document/permission IDs."""
    _register_and_login(
        client, full_name="Alice Owner", username="alice_owner", email="alice@example.com"
    )
    _upload_doc(client, title="Alice Private", filename="alice.txt", content=b"alice data")
    client.post("/auth/logout")

    _register_and_login(
        client, full_name="Bob User", username="bob_user", email="bob@example.com"
    )
    _upload_doc(client, title="Bob Private", filename="bob.txt", content=b"bob data")
    client.post("/auth/logout")

    _register_and_login(
        client, full_name="Charlie Target", username="charlie_t", email="charlie@example.com"
    )
    _login_only(client, email="alice@example.com")

    with app.app_context():
        alice_doc = Document.query.filter_by(title="Alice Private").first()
        bob_doc = Document.query.filter_by(title="Bob Private").first()
        bob = User.query.filter_by(email="bob@example.com").first()
        charlie = User.query.filter_by(email="charlie@example.com").first()
        alice_pub = alice_doc.public_id
        bob_pub = bob_doc.public_id

    # Alice shares her document with Bob (even DOWNLOAD does not allow Bob to manage permissions).
    client.post(
        f"/documents/{alice_pub}/share",
        data={"email": "bob@example.com", "permission_level": "download"},
    )
    with app.app_context():
        alice_perm_id = (
            DocumentPermission.query.filter_by(document_id=alice_doc.id, user_id=bob.id)
            .first()
            .id
        )

    # Bob cannot access or modify Alice's document permissions, nor view Charlie's unshared files.
    _login_only(client, email="bob@example.com")
    assert client.get(f"/documents/{alice_pub}/share").status_code == 403
    assert (
        client.post(
            f"/documents/{alice_pub}/share",
            data={"email": "charlie@example.com", "permission_level": "download"},
        ).status_code
        == 403
    )
    assert (
        client.post(
            f"/documents/{alice_pub}/permissions/{alice_perm_id}/update",
            data={"permission_level": "view"},
        ).status_code
        == 403
    )
    assert (
        client.post(f"/documents/{alice_pub}/permissions/{alice_perm_id}/revoke").status_code
        == 403
    )

    # Bob submitting forged hidden document_id / owner_id on his own share URL only affects Bob's doc.
    forged_resp = client.post(
        f"/documents/{bob_pub}/share",
        data={
            "email": "charlie@example.com",
            "permission_level": "view",
            "document_id": str(alice_doc.id),
            "owner_id": str(alice_doc.owner_id),
        },
        follow_redirects=False,
    )
    assert forged_resp.status_code == 302

    # Bob attempting cross-document IDOR by passing Alice's permission_id under Bob's doc UUID gets 404.
    assert (
        client.post(f"/documents/{bob_pub}/permissions/{alice_perm_id}/revoke").status_code
        == 404
    )
    assert (
        client.post(
            f"/documents/{bob_pub}/permissions/{alice_perm_id}/update",
            data={"permission_level": "view"},
        ).status_code
        == 404
    )

    with app.app_context():
        assert (
            DocumentPermission.query.filter_by(
                document_id=alice_doc.id, user_id=charlie.id
            ).first()
            is None
        )
        alice_perm = db.session.get(DocumentPermission, alice_perm_id)
        assert alice_perm.is_revoked is False
        denied_perm_logs = AuditLog.query.filter_by(
            action="PERMISSION_CHANGE_DENIED", actor_id=bob.id, document_id=alice_doc.id
        ).all()
        assert len(denied_perm_logs) == 4


def test_ordinary_users_blocked_from_admin_operations_but_admin_can_govern(app, client):
    """Ordinary users get 403 on admin operations; verified admins can govern sharing."""
    _register_and_login(
        client, full_name="Alice Owner", username="alice_owner", email="alice@example.com"
    )
    _upload_doc(client, title="Governed Doc", filename="gov.txt", content=b"governed")
    client.post("/auth/logout")

    _register_and_login(
        client, full_name="Bob Ordinary", username="bob_ord", email="bob@example.com"
    )
    client.post("/auth/logout")

    _register_and_login(
        client, full_name="Admin User", username="sec_admin", email="admin@example.com"
    )

    with app.app_context():
        admin = User.query.filter_by(email="admin@example.com").first()
        admin.role = "admin"
        db.session.commit()
        doc = Document.query.filter_by(title="Governed Doc").first()
        bob = User.query.filter_by(email="bob@example.com").first()
        public_id = doc.public_id

    # Ordinary user Bob cannot access admin governance endpoint.
    _login_only(client, email="bob@example.com")
    bob_admin_resp = client.get("/documents/admin")
    assert bob_admin_resp.status_code == 403

    with app.app_context():
        assert (
            AuditLog.query.filter_by(
                action="PERMISSION_CHANGE_DENIED", actor_id=bob.id, outcome="DENIED"
            ).count()
            == 1
        )

    # Admin can inspect admin governance, share Alice's document, and revoke access.
    _login_only(client, email="admin@example.com")
    admin_page = client.get("/documents/admin")
    assert admin_page.status_code == 200
    assert b"Governed Doc" in admin_page.data

    # Admin cannot view or download Alice's private document without a permission grant.
    assert client.get(f"/documents/{public_id}").status_code == 403
    assert client.get(f"/documents/{public_id}/download").status_code == 403

    share_resp = client.post(
        f"/documents/{public_id}/share",
        data={"email": "bob@example.com", "permission_level": "view"},
        follow_redirects=False,
    )
    assert share_resp.status_code == 302

    with app.app_context():
        perm = DocumentPermission.query.filter_by(document_id=doc.id, user_id=bob.id).first()
        assert perm is not None
        perm_id = perm.id

    revoke_resp = client.post(
        f"/documents/{public_id}/permissions/{perm_id}/revoke",
        follow_redirects=False,
    )
    assert revoke_resp.status_code == 302

    with app.app_context():
        perm = db.session.get(DocumentPermission, perm_id)
        assert perm.is_revoked is True


def test_inactive_user_and_expired_or_private_document_access_denied(app, client):
    """Inactive users, expired permissions, unshared private docs, and deleted docs are blocked."""
    _register_and_login(
        client, full_name="Alice Owner", username="alice_owner", email="alice@example.com"
    )
    _upload_doc(client, title="Shared Active", filename="shared.txt", content=b"shared")
    _upload_doc(client, title="Strict Private", filename="private.txt", content=b"private")
    client.post("/auth/logout")

    _register_and_login(
        client, full_name="Bob User", username="bob_user", email="bob@example.com"
    )
    _login_only(client, email="alice@example.com")

    with app.app_context():
        shared_doc = Document.query.filter_by(title="Shared Active").first()
        private_doc = Document.query.filter_by(title="Strict Private").first()
        bob = User.query.filter_by(email="bob@example.com").first()
        shared_pub = shared_doc.public_id
        private_pub = private_doc.public_id

    client.post(
        f"/documents/{shared_pub}/share",
        data={"email": "bob@example.com", "permission_level": "download"},
    )

    # Bob cannot access Alice's unshared private document.
    _login_only(client, email="bob@example.com")
    assert client.get(f"/documents/{private_pub}").status_code == 403
    assert client.get(f"/documents/{private_pub}/download").status_code == 403
    assert client.get(f"/documents/{shared_pub}/download").status_code == 200

    # Expired permission immediately fails authorization.
    with app.app_context():
        perm = DocumentPermission.query.filter_by(
            document_id=shared_doc.id, user_id=bob.id
        ).first()
        perm.expires_at = utcnow() - timedelta(minutes=1)
        db.session.commit()

    assert client.get(f"/documents/{shared_pub}").status_code == 403
    assert client.get(f"/documents/{shared_pub}/download").status_code == 403

    # Clear expiry, then deactivate Bob: session is invalidated and access denied.
    with app.app_context():
        perm = DocumentPermission.query.filter_by(
            document_id=shared_doc.id, user_id=bob.id
        ).first()
        perm.expires_at = None
        bob = db.session.get(User, bob.id)
        bob.is_active = False
        db.session.commit()

        decision = authorize_document_access(bob, shared_pub, "view")
        assert decision.allowed is False
        assert decision.status_code == 401

    inactive_view = client.get(f"/documents/{shared_pub}", follow_redirects=False)
    assert inactive_view.status_code == 302
    assert "/auth/login" in inactive_view.headers["Location"]

    # Reactivate Bob, then Alice deletes the shared document: Bob sees 404 and doc vanishes from Shared With Me.
    with app.app_context():
        bob = db.session.get(User, bob.id)
        bob.is_active = True
        db.session.commit()

    _login_only(client, email="alice@example.com")
    assert client.post(f"/documents/{shared_pub}/delete", follow_redirects=False).status_code == 302

    _login_only(client, email="bob@example.com")
    assert client.get(f"/documents/{shared_pub}").status_code == 404
    assert client.get(f"/documents/{shared_pub}/download").status_code == 404
    bob_list_after_del = client.get("/documents/")
    assert b"Shared Active" not in bob_list_after_del.data


def test_sharing_csrf_protection_and_audit_hash_chain_integrity(tmp_path: Path):
    """CSRF tokens are enforced on share/update/revoke and audit logs form a valid HMAC chain."""
    hmac_key = secrets.token_hex(32)
    csrf_app = create_app(
        config_name="testing",
        config_overrides={
            "SECRET_KEY": secrets.token_hex(32),
            "AUDIT_HMAC_KEY": hmac_key,
            "SQLALCHEMY_DATABASE_URI": f"sqlite:///{tmp_path / 'csrf_share.db'}",
            "UPLOAD_FOLDER": str(tmp_path / "uploads_csrf_share"),
            "WTF_CSRF_ENABLED": True,
        },
    )

    with csrf_app.app_context():
        db.create_all()

    try:
        c = csrf_app.test_client()

        def register_user(full_name: str, username: str, email: str):
            tok = _extract_csrf_token(c.get("/auth/register").data)
            r = c.post(
                "/auth/register",
                data={
                    "csrf_token": tok,
                    "full_name": full_name,
                    "username": username,
                    "email": email,
                    "password": "Str0ngPass!1",
                    "confirm_password": "Str0ngPass!1",
                },
                follow_redirects=False,
            )
            assert r.status_code == 302

        def login_user(email: str):
            tok = _extract_csrf_token(c.get("/auth/login").data)
            r = c.post(
                "/auth/login",
                data={"csrf_token": tok, "email": email, "password": "Str0ngPass!1"},
                follow_redirects=False,
            )
            assert r.status_code == 302

        register_user("Alice CSRF", "alice_c", "alice@example.com")
        register_user("Bob CSRF", "bob_c", "bob@example.com")
        login_user("alice@example.com")

        up_tok = _extract_csrf_token(c.get("/documents/upload").data)
        assert (
            c.post(
                "/documents/upload",
                data={
                    "csrf_token": up_tok,
                    "title": "CSRF Shared",
                    "file": (io.BytesIO(b"csrf shared data"), "csrf.txt"),
                },
                content_type="multipart/form-data",
            ).status_code
            == 302
        )

        with csrf_app.app_context():
            doc = Document.query.filter_by(title="CSRF Shared").first()
            public_id = doc.public_id

        # POST /share without CSRF fails 400.
        assert (
            c.post(
                f"/documents/{public_id}/share",
                data={"email": "bob@example.com", "permission_level": "view"},
            ).status_code
            == 400
        )

        # Valid CSRF on share succeeds.
        share_tok = _extract_csrf_token(c.get(f"/documents/{public_id}/share").data)
        assert (
            c.post(
                f"/documents/{public_id}/share",
                data={
                    "csrf_token": share_tok,
                    "email": "bob@example.com",
                    "permission_level": "view",
                },
            ).status_code
            == 302
        )

        with csrf_app.app_context():
            perm_id = DocumentPermission.query.filter_by(document_id=doc.id).first().id

        # POST /update and /revoke without CSRF fail 400.
        assert (
            c.post(
                f"/documents/{public_id}/permissions/{perm_id}/update",
                data={"permission_level": "download"},
            ).status_code
            == 400
        )
        assert (
            c.post(f"/documents/{public_id}/permissions/{perm_id}/revoke").status_code == 400
        )

        # Valid CSRF on update and revoke succeeds.
        upd_tok = _extract_csrf_token(c.get(f"/documents/{public_id}/share").data)
        assert (
            c.post(
                f"/documents/{public_id}/permissions/{perm_id}/update",
                data={"csrf_token": upd_tok, "permission_level": "download"},
            ).status_code
            == 302
        )

        rev_tok = _extract_csrf_token(c.get(f"/documents/{public_id}/share").data)
        assert (
            c.post(
                f"/documents/{public_id}/permissions/{perm_id}/revoke",
                data={"csrf_token": rev_tok},
            ).status_code
            == 302
        )

        # Verify complete AuditLog hash chain across all events.
        with csrf_app.app_context():
            logs = AuditLog.query.order_by(AuditLog.id.asc()).all()
            assert len(logs) >= 6
            expected_prev = AuditLog.GENESIS_HASH
            for entry in logs:
                assert entry.previous_hash == expected_prev
                created_at = entry.created_at
                if created_at.tzinfo is None:
                    from datetime import timezone

                    created_at = created_at.replace(tzinfo=timezone.utc)
                recomputed = AuditLog.compute_entry_hash(
                    previous_hash=entry.previous_hash,
                    actor_id=entry.actor_id,
                    document_id=entry.document_id,
                    target_user_id=entry.target_user_id,
                    action=entry.action,
                    outcome=entry.outcome,
                    ip_address=entry.ip_address,
                    details=entry.details,
                    created_at=created_at,
                    hmac_key=hmac_key,
                )
                assert entry.entry_hash == recomputed
                expected_prev = entry.entry_hash
    finally:
        with csrf_app.app_context():
            db.session.remove()
            db.drop_all()
