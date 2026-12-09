"""Security and functional tests for TrustVault Phase 3 document management."""

import hashlib
import io
from pathlib import Path
import re
import secrets

import pytest

from app import create_app, db
from app.documents.service import resolve_safe_upload_path, save_uploaded_file_securely
from app.models import AuditLog, Document, DocumentPermission, User
from werkzeug.datastructures import FileStorage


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


def _upload_sample(
    client,
    *,
    title: str = "Confidential Policy",
    filename: str = "policy.pdf",
    content: bytes = b"%PDF-1.4\nConfidential TrustVault document\n",
    extra_fields: dict | None = None,
    follow_redirects: bool = False,
):
    data = {
        "title": title,
        "file": (io.BytesIO(content), filename),
    }
    if extra_fields:
        data.update(extra_fields)
    return client.post(
        "/documents/upload",
        data=data,
        content_type="multipart/form-data",
        follow_redirects=follow_redirects,
    )


def test_authenticated_document_upload(app, client):
    """Authenticated users can upload supported formats with checksum and owner metadata."""
    _register_and_login(
        client,
        full_name="Alice Owner",
        username="alice_owner",
        email="alice@example.com",
    )

    payload = b"%PDF-1.4\nSecret financial report\n"
    expected_sha256 = hashlib.sha256(payload).hexdigest()

    resp = _upload_sample(
        client,
        title="Q4 Report",
        filename="q4_report.pdf",
        content=payload,
        extra_fields={"owner_id": "999"},
    )
    assert resp.status_code == 302
    assert resp.headers["Location"].endswith("/documents/")

    with app.app_context():
        alice = User.query.filter_by(email="alice@example.com").first()
        doc = Document.query.filter_by(title="Q4 Report").first()
        assert doc is not None
        assert doc.owner_id == alice.id
        assert doc.original_filename == "q4_report.pdf"
        assert doc.mime_type == "application/pdf"
        assert doc.size_bytes == len(payload)
        assert doc.sha256_checksum == expected_sha256
        assert doc.is_deleted is False

        stored_path = Path(app.config["UPLOAD_FOLDER"]) / doc.stored_filename
        assert stored_path.is_file()
        assert stored_path.read_bytes() == payload

    listing = client.get("/documents/")
    assert listing.status_code == 200
    assert b"Q4 Report" in listing.data
    assert b"q4_report.pdf" in listing.data
    assert b"Private" in listing.data


def test_unauthenticated_upload_rejected(app, client):
    """Unauthenticated visitors cannot access /documents/ or upload files."""
    get_list = client.get("/documents/", follow_redirects=False)
    assert get_list.status_code == 302
    assert "/auth/login" in get_list.headers["Location"]

    post_upload = _upload_sample(client)
    assert post_upload.status_code == 302
    assert "/auth/login" in post_upload.headers["Location"]

    with app.app_context():
        assert Document.query.count() == 0
        upload_files = [
            p for p in Path(app.config["UPLOAD_FOLDER"]).iterdir() if p.name != ".gitkeep"
        ]
        assert upload_files == []


def test_documents_are_private_by_default(app, client):
    """Uploaded documents have no sharing permissions and are absent from other users' lists."""
    _register_and_login(
        client,
        full_name="Alice Owner",
        username="alice_owner",
        email="alice@example.com",
    )
    _upload_sample(client, title="Alice Secret", filename="secret.txt", content=b"top secret")

    with app.app_context():
        assert DocumentPermission.query.count() == 0

    client.post("/auth/logout")
    _register_and_login(
        client,
        full_name="Bob Other",
        username="bob_other",
        email="bob@example.com",
    )
    bob_list = client.get("/documents/")
    assert bob_list.status_code == 200
    assert b"Alice Secret" not in bob_list.data
    assert b"No Documents Uploaded Yet" in bob_list.data


@pytest.mark.parametrize(
    "bad_filename",
    ["malware.exe", "script.html", "payload.py", "report.pdf.exe", "noextension"],
)
def test_invalid_file_extension_rejected(app, client, bad_filename):
    """Unsupported or double extensions are rejected on the server."""
    _register_and_login(
        client,
        full_name="Alice Owner",
        username="alice_owner",
        email="alice@example.com",
    )

    resp = _upload_sample(
        client,
        title="Bad File",
        filename=bad_filename,
        content=b"unsafe content",
    )
    assert resp.status_code == 400
    assert b"Unsupported file format" in resp.data

    with app.app_context():
        assert Document.query.count() == 0


def test_oversized_file_rejected(tmp_path: Path):
    """Files exceeding MAX_CONTENT_LENGTH are rejected and never persisted."""
    small_limit_app = create_app(
        config_name="testing",
        config_overrides={
            "SECRET_KEY": secrets.token_hex(32),
            "AUDIT_HMAC_KEY": secrets.token_hex(32),
            "SQLALCHEMY_DATABASE_URI": f"sqlite:///{tmp_path / 'size_test.db'}",
            "UPLOAD_FOLDER": str(tmp_path / "uploads_size"),
            "MAX_CONTENT_LENGTH": 512,
            "WTF_CSRF_ENABLED": False,
        },
    )

    with small_limit_app.app_context():
        db.create_all()
        small_client = small_limit_app.test_client()
        _register_and_login(
            small_client,
            full_name="Alice Owner",
            username="alice_owner",
            email="alice@example.com",
        )

        oversized_payload = b"A" * 2048
        resp = _upload_sample(
            small_client,
            title="Too Big",
            filename="large.txt",
            content=oversized_payload,
        )
        assert resp.status_code == 413
        assert Document.query.count() == 0

        # Also verify streaming size enforcement directly in service layer.
        storage = FileStorage(
            stream=io.BytesIO(oversized_payload),
            filename="large.txt",
        )
        with pytest.raises(Exception) as exc_info:
            save_uploaded_file_securely(
                storage,
                small_limit_app.config["UPLOAD_FOLDER"],
                "test_oversized.txt",
                max_bytes=512,
            )
        assert getattr(exc_info.value, "status_code", None) == 413
        assert not (Path(small_limit_app.config["UPLOAD_FOLDER"]) / "test_oversized.txt").exists()

        db.session.remove()
        db.drop_all()


def test_random_storage_filename_generation(app, client):
    """Stored filenames are cryptographically random and independent of original filenames."""
    _register_and_login(
        client,
        full_name="Alice Owner",
        username="alice_owner",
        email="alice@example.com",
    )

    _upload_sample(client, title="Notes One", filename="notes.txt", content=b"first")
    _upload_sample(client, title="Notes Two", filename="notes.txt", content=b"second")

    with app.app_context():
        docs = Document.query.order_by(Document.id.asc()).all()
        assert len(docs) == 2
        for doc in docs:
            assert doc.stored_filename != doc.original_filename
            assert "notes" not in doc.stored_filename
            assert re.fullmatch(r"[0-9a-f]{64}\.txt", doc.stored_filename)
        assert docs[0].stored_filename != docs[1].stored_filename


@pytest.mark.parametrize(
    "traversal_name",
    ["../../etc/passwd.txt", "..\\..\\secret.pdf", "../config.txt", "sub/file.png"],
)
def test_path_traversal_prevention(app, client, traversal_name):
    """Path traversal filenames and route traversal attempts are rejected."""
    _register_and_login(
        client,
        full_name="Alice Owner",
        username="alice_owner",
        email="alice@example.com",
    )

    resp = _upload_sample(
        client,
        title="Traversal Attempt",
        filename=traversal_name,
        content=b"malicious",
    )
    assert resp.status_code == 400
    assert b"path traversal" in resp.data

    with app.app_context():
        assert Document.query.count() == 0

    with pytest.raises(ValueError):
        resolve_safe_upload_path(app.config["UPLOAD_FOLDER"], "../config.py")

    route_traversal = client.get("/documents/../../config.py", follow_redirects=False)
    assert route_traversal.status_code == 404


def test_owner_only_document_access_and_headers(app, client):
    """Document owners can view inline and download attachments without exposing disk paths."""
    _register_and_login(
        client,
        full_name="Alice Owner",
        username="alice_owner",
        email="alice@example.com",
    )
    png_bytes = b"\x89PNG\r\n\x1a\nfake-png-body"
    _upload_sample(client, title="Diagram", filename="diagram.png", content=png_bytes)

    with app.app_context():
        doc = Document.query.first()
        public_id = doc.public_id
        stored_name = doc.stored_filename
        upload_dir = app.config["UPLOAD_FOLDER"]

    view_resp = client.get(f"/documents/{public_id}")
    assert view_resp.status_code == 200
    assert view_resp.data == png_bytes
    assert view_resp.headers["Content-Type"].startswith("image/png")
    assert "inline" in view_resp.headers["Content-Disposition"]
    assert view_resp.headers["X-Content-Type-Options"] == "nosniff"
    assert view_resp.headers["Cache-Control"] == "no-store"
    assert stored_name not in str(view_resp.headers)
    assert upload_dir not in str(view_resp.headers)

    dl_resp = client.get(f"/documents/{public_id}/download")
    assert dl_resp.status_code == 200
    assert dl_resp.data == png_bytes
    assert "attachment" in dl_resp.headers["Content-Disposition"]
    assert "diagram.png" in dl_resp.headers["Content-Disposition"]


def test_unauthorized_document_access_rejected(app, client):
    """Non-owners receive 403 on view/download and 404 for unknown UUIDs."""
    _register_and_login(
        client,
        full_name="Alice Owner",
        username="alice_owner",
        email="alice@example.com",
    )
    _upload_sample(client, title="Private Doc", filename="private.docx", content=b"PK\x03\x04docx")

    with app.app_context():
        doc = Document.query.first()
        doc_id = doc.id
        public_id = doc.public_id

    client.post("/auth/logout")
    _register_and_login(
        client,
        full_name="Bob Attacker",
        username="bob_attacker",
        email="bob@example.com",
    )

    view_resp = client.get(f"/documents/{public_id}")
    assert view_resp.status_code == 403

    dl_resp = client.get(f"/documents/{public_id}/download")
    assert dl_resp.status_code == 403

    missing_resp = client.get("/documents/00000000-0000-4000-8000-000000000000")
    assert missing_resp.status_code == 404

    with app.app_context():
        denied_logs = AuditLog.query.filter_by(
            action="DOC_ACCESS_DENIED", document_id=doc_id, outcome="DENIED"
        ).all()
        assert len(denied_logs) == 2


def test_owner_only_deletion_and_storage_cleanup(app, client):
    """Only the document owner can delete their document; physical file is removed safely."""
    _register_and_login(
        client,
        full_name="Alice Owner",
        username="alice_owner",
        email="alice@example.com",
    )
    _upload_sample(client, title="Delete Me", filename="temp.txt", content=b"erase me")

    with app.app_context():
        doc = Document.query.first()
        public_id = doc.public_id
        stored_path = Path(app.config["UPLOAD_FOLDER"]) / doc.stored_filename
        assert stored_path.is_file()

    # Non-owner Bob cannot delete Alice's document.
    client.post("/auth/logout")
    _register_and_login(
        client,
        full_name="Bob Intruder",
        username="bob_intruder",
        email="bob@example.com",
    )
    bob_del = client.post(
        f"/documents/{public_id}/delete",
        data={"document_id": "1", "owner_id": str(2)},
        follow_redirects=False,
    )
    assert bob_del.status_code == 403

    with app.app_context():
        doc = Document.query.filter_by(public_id=public_id).first()
        assert doc.is_deleted is False
        assert stored_path.is_file()

    # Log back in as Alice and delete successfully.
    client.post("/auth/logout")
    client.post(
        "/auth/login",
        data={"email": "alice@example.com", "password": "Str0ngPass!1"},
    )
    alice_del = client.post(f"/documents/{public_id}/delete", follow_redirects=False)
    assert alice_del.status_code == 302
    assert alice_del.headers["Location"].endswith("/documents/")

    with app.app_context():
        doc = Document.query.filter_by(public_id=public_id).first()
        assert doc.is_deleted is True
        assert doc.deleted_at is not None
        assert not stored_path.exists()

    # Deleted document is no longer accessible.
    after_del_view = client.get(f"/documents/{public_id}")
    assert after_del_view.status_code == 404


def test_audit_events_recorded_for_upload_and_deletion(app, client):
    """Exactly one SUCCESS AuditLog entry is created for each upload and deletion."""
    _register_and_login(
        client,
        full_name="Alice Owner",
        username="alice_owner",
        email="alice@example.com",
    )

    headers = {"User-Agent": "TrustVault-Pytest-Agent/1.0"}
    client.post(
        "/documents/upload",
        data={
            "title": "Audited Doc",
            "file": (io.BytesIO(b"audit payload"), "audit.txt"),
        },
        content_type="multipart/form-data",
        headers=headers,
    )

    with app.app_context():
        alice = User.query.filter_by(email="alice@example.com").first()
        doc = Document.query.filter_by(title="Audited Doc").first()
        upload_logs = AuditLog.query.filter_by(
            action="DOC_UPLOAD", document_id=doc.id
        ).all()
        assert len(upload_logs) == 1
        up_log = upload_logs[0]
        assert up_log.actor_id == alice.id
        assert up_log.outcome == "SUCCESS"
        assert up_log.created_at is not None
        assert up_log.ip_address is not None
        assert up_log.user_agent == "TrustVault-Pytest-Agent/1.0"
        assert up_log.entry_hash
        public_id = doc.public_id

    client.post(f"/documents/{public_id}/delete", headers=headers)

    with app.app_context():
        delete_logs = AuditLog.query.filter_by(
            action="DOC_DELETE", document_id=doc.id
        ).all()
        assert len(delete_logs) == 1
        del_log = delete_logs[0]
        assert del_log.actor_id == alice.id
        assert del_log.outcome == "SUCCESS"
        assert del_log.created_at is not None
        assert del_log.ip_address is not None
        assert del_log.user_agent == "TrustVault-Pytest-Agent/1.0"
        assert del_log.previous_hash == up_log.entry_hash


def test_physical_storage_outside_static_directory(app, client, tmp_path: Path):
    """Uploaded files reside outside static/ and startup refuses UPLOAD_FOLDER inside static/."""
    _register_and_login(
        client,
        full_name="Alice Owner",
        username="alice_owner",
        email="alice@example.com",
    )
    _upload_sample(client, title="Non Public", filename="private.txt", content=b"hidden")

    with app.app_context():
        doc = Document.query.first()
        upload_dir = Path(app.config["UPLOAD_FOLDER"]).resolve()
        static_dir = Path(app.static_folder).resolve()
        assert upload_dir != static_dir
        assert static_dir not in upload_dir.parents
        stored_file = upload_dir / doc.stored_filename
        assert stored_file.is_file()
        static_attempt = client.get(f"/static/{doc.stored_filename}")
        assert static_attempt.status_code == 404

    # Startup validation must reject UPLOAD_FOLDER placed inside app/static/.
    bad_static_sub = Path(app.static_folder).resolve() / "uploads_bad"
    with pytest.raises(RuntimeError, match="UPLOAD_FOLDER"):
        create_app(
            config_name="testing",
            config_overrides={
                "SECRET_KEY": secrets.token_hex(32),
                "SQLALCHEMY_DATABASE_URI": f"sqlite:///{tmp_path / 'bad.db'}",
                "UPLOAD_FOLDER": str(bad_static_sub),
            },
        )


def _extract_csrf_token(html_bytes: bytes) -> str:
    """Extract the hidden CSRF token value from a rendered HTML form."""
    match = re.search(
        rb'name="csrf_token"[^>]*value="([^"]+)"',
        html_bytes,
    )
    assert match is not None, "Expected csrf_token hidden input in HTML response"
    return match.group(1).decode("utf-8")


def test_empty_file_upload_rejected(app, client):
    """Empty (0-byte) uploads are rejected cleanly with 400 and leave no stored file."""
    _register_and_login(
        client,
        full_name="Alice Owner",
        username="alice_owner",
        email="alice@example.com",
    )

    resp = _upload_sample(
        client,
        title="Empty Document",
        filename="empty.txt",
        content=b"",
    )
    assert resp.status_code == 400
    assert b"must not be empty" in resp.data

    with app.app_context():
        assert Document.query.count() == 0
        upload_files = [
            p for p in Path(app.config["UPLOAD_FOLDER"]).iterdir() if p.name != ".gitkeep"
        ]
        assert upload_files == []


def test_filename_sanitization_edge_cases(app, client):
    """Empty-stem filenames are rejected; non-ASCII and long filenames keep valid extensions."""
    _register_and_login(
        client,
        full_name="Alice Owner",
        username="alice_owner",
        email="alice@example.com",
    )

    empty_stem_resp = _upload_sample(
        client,
        title="Blank Stem",
        filename=" .pdf",
        content=b"%PDF-1.4\nblank stem\n",
    )
    assert empty_stem_resp.status_code == 400
    assert b"Invalid filename" in empty_stem_resp.data

    non_ascii_resp = _upload_sample(
        client,
        title="Unicode File",
        filename="日本語.pdf",
        content=b"%PDF-1.4\nunicode\n",
    )
    assert non_ascii_resp.status_code == 302

    long_name = ("a" * 280) + ".txt"
    long_resp = _upload_sample(
        client,
        title="Long Name File",
        filename=long_name,
        content=b"long filename content",
    )
    assert long_resp.status_code == 302

    with app.app_context():
        unicode_doc = Document.query.filter_by(title="Unicode File").first()
        assert unicode_doc is not None
        assert unicode_doc.original_filename == "document.pdf"
        assert unicode_doc.mime_type == "application/pdf"

        long_doc = Document.query.filter_by(title="Long Name File").first()
        assert long_doc is not None
        assert len(long_doc.original_filename) <= 255
        assert long_doc.original_filename.endswith(".txt")


def test_document_view_download_and_delete_audit_chain(app, client):
    """View, download, and deletion operations preserve a valid AuditLog hash chain."""
    _register_and_login(
        client,
        full_name="Alice Owner",
        username="alice_owner",
        email="alice@example.com",
    )
    _upload_sample(client, title="Chained Doc", filename="chain.txt", content=b"chain-data")

    with app.app_context():
        doc = Document.query.filter_by(title="Chained Doc").first()
        public_id = doc.public_id

    assert client.get(f"/documents/{public_id}").status_code == 200
    assert client.get(f"/documents/{public_id}/download").status_code == 200
    assert client.post(f"/documents/{public_id}/delete").status_code == 302

    with app.app_context():
        doc_logs = (
            AuditLog.query.filter_by(document_id=doc.id)
            .order_by(AuditLog.id.asc())
            .all()
        )
        assert [log.action for log in doc_logs] == [
            "DOC_UPLOAD",
            "DOC_VIEW",
            "DOC_DOWNLOAD",
            "DOC_DELETE",
        ]
        for prev, curr in zip(doc_logs, doc_logs[1:]):
            assert curr.previous_hash == prev.entry_hash
            assert curr.outcome == "SUCCESS"


def test_document_csrf_protection_and_oversized_upload_with_csrf(tmp_path: Path):
    """CSRF tokens are required for document upload/delete and 413 renders cleanly."""
    hmac_key = secrets.token_hex(32)
    csrf_limit_app = create_app(
        config_name="testing",
        config_overrides={
            "SECRET_KEY": secrets.token_hex(32),
            "AUDIT_HMAC_KEY": hmac_key,
            "SQLALCHEMY_DATABASE_URI": f"sqlite:///{tmp_path / 'csrf_docs.db'}",
            "UPLOAD_FOLDER": str(tmp_path / "uploads_csrf_docs"),
            "MAX_CONTENT_LENGTH": 2048,
            "WTF_CSRF_ENABLED": True,
        },
    )

    with csrf_limit_app.app_context():
        db.create_all()

    try:
        c = csrf_limit_app.test_client()

        reg_page = c.get("/auth/register")
        reg_csrf = _extract_csrf_token(reg_page.data)
        reg_resp = c.post(
            "/auth/register",
            data={
                "csrf_token": reg_csrf,
                "full_name": "Alice CSRF",
                "username": "alice_csrf",
                "email": "alice.csrf@example.com",
                "password": "Str0ngPass!1",
                "confirm_password": "Str0ngPass!1",
            },
            follow_redirects=False,
        )
        assert reg_resp.status_code == 302

        login_page = c.get("/auth/login")
        login_csrf = _extract_csrf_token(login_page.data)
        login_resp = c.post(
            "/auth/login",
            data={
                "csrf_token": login_csrf,
                "email": "alice.csrf@example.com",
                "password": "Str0ngPass!1",
            },
            follow_redirects=False,
        )
        assert login_resp.status_code == 302

        # Missing CSRF token on upload is rejected with 400.
        no_csrf_upload = _upload_sample(
            c,
            title="No CSRF",
            filename="nocsrf.txt",
            content=b"blocked",
        )
        assert no_csrf_upload.status_code == 400

        # Valid CSRF token allows upload.
        upload_page = c.get("/documents/upload")
        upload_csrf = _extract_csrf_token(upload_page.data)
        ok_upload = _upload_sample(
            c,
            title="CSRF Verified",
            filename="verified.txt",
            content=b"verified payload",
            extra_fields={"csrf_token": upload_csrf},
        )
        assert ok_upload.status_code == 302

        # Oversized upload with CSRF enabled returns styled 413 error page cleanly.
        oversized_resp = _upload_sample(
            c,
            title="Oversized CSRF",
            filename="big.txt",
            content=b"X" * 4096,
            extra_fields={"csrf_token": upload_csrf},
        )
        assert oversized_resp.status_code == 413
        assert b"File Too Large" in oversized_resp.data
        assert b"Return to Dashboard" in oversized_resp.data

        with csrf_limit_app.app_context():
            doc = Document.query.filter_by(title="CSRF Verified").first()
            assert doc is not None
            public_id = doc.public_id

        # Missing CSRF token on delete is rejected with 400.
        no_csrf_del = c.post(f"/documents/{public_id}/delete")
        assert no_csrf_del.status_code == 400

        # Valid CSRF token on delete succeeds.
        list_page = c.get("/documents/")
        del_csrf = _extract_csrf_token(list_page.data)
        ok_del = c.post(
            f"/documents/{public_id}/delete",
            data={"csrf_token": del_csrf},
            follow_redirects=False,
        )
        assert ok_del.status_code == 302
    finally:
        with csrf_limit_app.app_context():
            db.session.remove()
            db.drop_all()


def test_soft_deleted_document_excluded_from_listings_and_dashboard(app, client):
    """Deleted documents vanish from /documents/, dashboard count, and return 404 on routes."""
    _register_and_login(
        client,
        full_name="Alice Owner",
        username="alice_owner",
        email="alice@example.com",
    )
    _upload_sample(client, title="Ephemeral Doc", filename="temp.txt", content=b"ephemeral")

    with app.app_context():
        doc = Document.query.filter_by(title="Ephemeral Doc").first()
        public_id = doc.public_id

    dash_before = client.get("/auth/dashboard")
    assert b">1<" in dash_before.data

    del_resp = client.post(f"/documents/{public_id}/delete", follow_redirects=False)
    assert del_resp.status_code == 302

    dash_after = client.get("/auth/dashboard")
    assert b">0<" in dash_after.data

    list_after = client.get("/documents/")
    assert b"Ephemeral Doc" not in list_after.data
    assert b"No Documents Uploaded Yet" in list_after.data

    assert client.get(f"/documents/{public_id}").status_code == 404
    assert client.get(f"/documents/{public_id}/download").status_code == 404
    assert client.post(f"/documents/{public_id}/delete").status_code == 404

