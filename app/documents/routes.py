"""Document upload, sharing, live authorization, listing, and deletion routes."""

import uuid

from flask import (
    abort,
    current_app,
    flash,
    g,
    redirect,
    render_template,
    request,
    send_file,
    url_for,
)
from sqlalchemy import func
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import joinedload

from app import db
from app.audit.service import record_audit_event
from app.auth.decorators import admin_required, login_required
from app.documents import documents_bp
from app.documents.authz import (
    AccessDecision,
    authorize_document_access,
    authorize_permission_management,
)
from app.documents.forms import (
    DeleteDocumentForm,
    DocumentUploadForm,
    RevokePermissionForm,
    ShareDocumentForm,
    UpdatePermissionForm,
)
from app.documents.service import (
    DocumentValidationError,
    format_file_size,
    generate_random_storage_filename,
    remove_stored_file_safely,
    resolve_safe_upload_path,
    save_uploaded_file_securely,
    validate_and_sanitize_filename,
)
from app.models import Document, DocumentPermission, User, utcnow


def _commit_or_rollback() -> None:
    """Commit the active database transaction, rolling back on SQLAlchemy errors."""
    try:
        db.session.commit()
    except SQLAlchemyError:
        db.session.rollback()
        raise


def _get_owned_document_or_abort(public_id: uuid.UUID, action_name: str) -> Document:
    """Fetch a non-deleted document by UUID and enforce strict owner-only access."""
    doc = Document.query.filter_by(public_id=public_id, is_deleted=False).first()
    if doc is None:
        abort(404)

    if doc.owner_id != g.current_user.id:
        record_audit_event(
            action=action_name,
            outcome="DENIED",
            actor_id=g.current_user.id,
            document_id=doc.id,
            details={"reason": "not_document_owner"},
        )
        db.session.commit()
        abort(403)

    return doc


def _authorize_view_or_download_or_abort(
    public_id: uuid.UUID,
    *,
    required_level: str,
) -> AccessDecision:
    """Enforce live DB authorization for view/download requests and audit denials."""
    decision = authorize_document_access(g.current_user, public_id, required_level)
    if not decision.allowed:
        if decision.status_code == 404:
            abort(404)
        if decision.status_code == 401:
            abort(401)
        record_audit_event(
            action="DOC_ACCESS_DENIED",
            outcome="DENIED",
            actor_id=g.current_user.id,
            document_id=decision.document.id if decision.document else None,
            details={
                "reason": decision.reason,
                "requested_level": required_level,
            },
        )
        db.session.commit()
        abort(403)
    return decision


def _authorize_permission_management_or_abort(
    public_id: uuid.UUID,
    *,
    attempted_action: str,
) -> AccessDecision:
    """Enforce owner-or-admin authorization for sharing/revocation and audit denials."""
    decision = authorize_permission_management(g.current_user, public_id)
    if not decision.allowed:
        if decision.status_code == 404:
            abort(404)
        if decision.status_code == 401:
            abort(401)
        record_audit_event(
            action="PERMISSION_CHANGE_DENIED",
            outcome="DENIED",
            actor_id=g.current_user.id,
            document_id=decision.document.id if decision.document else None,
            details={
                "reason": decision.reason,
                "attempted_action": attempted_action,
            },
        )
        db.session.commit()
        abort(403)
    return decision


def _active_share_counts_by_doc(document_ids: list[int]) -> dict[int, int]:
    """Return active (unrevoked, unexpired) share counts keyed by document.id."""
    if not document_ids:
        return {}
    counts: dict[int, int] = {doc_id: 0 for doc_id in document_ids}
    rows = DocumentPermission.query.filter(
        DocumentPermission.document_id.in_(document_ids),
        DocumentPermission.is_revoked.is_(False),
    ).all()
    for row in rows:
        if row.is_currently_active():
            counts[row.document_id] = counts.get(row.document_id, 0) + 1
    return counts


def _load_share_context(doc: Document) -> dict:
    """Load current permission records and selectable active recipients for a document."""
    permissions = (
        DocumentPermission.query.options(
            joinedload(DocumentPermission.user),
            joinedload(DocumentPermission.granted_by),
        )
        .filter_by(document_id=doc.id)
        .order_by(DocumentPermission.is_revoked.asc(), DocumentPermission.granted_at.desc())
        .all()
    )
    selectable_users = (
        User.query.filter(User.is_active.is_(True), User.id != doc.owner_id)
        .order_by(User.full_name.asc(), User.email.asc())
        .all()
    )
    active_count = sum(1 for perm in permissions if perm.is_currently_active())
    return {
        "permissions": permissions,
        "selectable_users": selectable_users,
        "active_share_count": active_count,
        "update_form": UpdatePermissionForm(formdata=None),
        "revoke_form": RevokePermissionForm(formdata=None),
    }


@documents_bp.route("/", methods=["GET"])
@login_required
def list_documents():
    """Display the authenticated user's owned and shared documents dashboard."""
    owned_documents = (
        Document.query.options(joinedload(Document.owner))
        .filter_by(owner_id=g.current_user.id, is_deleted=False)
        .order_by(Document.created_at.desc(), Document.id.desc())
        .all()
    )
    active_share_counts = _active_share_counts_by_doc([doc.id for doc in owned_documents])

    raw_shared_permissions = (
        DocumentPermission.query.join(Document, DocumentPermission.document_id == Document.id)
        .options(
            joinedload(DocumentPermission.document).joinedload(Document.owner),
            joinedload(DocumentPermission.granted_by),
        )
        .filter(
            DocumentPermission.user_id == g.current_user.id,
            DocumentPermission.is_revoked.is_(False),
            Document.is_deleted.is_(False),
            Document.owner_id != g.current_user.id,
        )
        .order_by(DocumentPermission.granted_at.desc(), DocumentPermission.id.desc())
        .all()
    )
    shared_permissions = [
        perm for perm in raw_shared_permissions if perm.is_currently_active()
    ]
    selectable_users = (
        User.query.filter(User.is_active.is_(True), User.id != g.current_user.id)
        .order_by(User.full_name.asc(), User.email.asc())
        .all()
    )

    max_bytes = current_app.config["MAX_CONTENT_LENGTH"]
    return render_template(
        "documents/index.html",
        documents=owned_documents,
        active_share_counts=active_share_counts,
        shared_permissions=shared_permissions,
        selectable_users=selectable_users,
        upload_form=DocumentUploadForm(formdata=None),
        delete_form=DeleteDocumentForm(formdata=None),
        share_form=ShareDocumentForm(formdata=None),
        format_file_size=format_file_size,
        max_upload_label=format_file_size(max_bytes),
        allowed_extensions=sorted(
            ext.upper() for ext in current_app.config["ALLOWED_DOCUMENT_EXTENSIONS"]
        ),
    )


@documents_bp.route("/upload", methods=["GET", "POST"])
@login_required
def upload():
    """Handle secure document upload for authenticated users."""
    form = DocumentUploadForm()
    max_bytes = current_app.config["MAX_CONTENT_LENGTH"]
    allowed_extensions = current_app.config["ALLOWED_DOCUMENT_EXTENSIONS"]
    mime_map = current_app.config["ALLOWED_DOCUMENT_MIME_TYPES"]

    if form.validate_on_submit():
        uploaded_file = form.file.data
        try:
            original_filename, ext = validate_and_sanitize_filename(
                uploaded_file.filename, allowed_extensions
            )
            stored_filename = generate_random_storage_filename(ext)
            upload_folder = current_app.config["UPLOAD_FOLDER"]

            size_bytes, sha256_checksum = save_uploaded_file_securely(
                uploaded_file,
                upload_folder,
                stored_filename,
                max_bytes=max_bytes,
            )
        except DocumentValidationError as exc:
            flash(exc.message, "danger")
            return (
                render_template(
                    "documents/upload.html",
                    form=form,
                    max_upload_label=format_file_size(max_bytes),
                    allowed_extensions=sorted(e.upper() for e in allowed_extensions),
                ),
                exc.status_code,
            )

        document = Document(
            owner_id=g.current_user.id,
            title=form.title.data,
            original_filename=original_filename,
            stored_filename=stored_filename,
            mime_type=mime_map[ext],
            size_bytes=size_bytes,
            sha256_checksum=sha256_checksum,
            is_deleted=False,
        )

        try:
            db.session.add(document)
            db.session.flush()
            record_audit_event(
                action="DOC_UPLOAD",
                outcome="SUCCESS",
                actor_id=g.current_user.id,
                document_id=document.id,
                details={
                    "title": document.title,
                    "original_filename": document.original_filename,
                    "size_bytes": document.size_bytes,
                    "sha256_checksum": document.sha256_checksum,
                },
            )
            db.session.commit()
        except Exception:
            db.session.rollback()
            remove_stored_file_safely(upload_folder, stored_filename)
            raise

        flash(f"Document '{document.title}' uploaded securely.", "success")
        return redirect(url_for("documents.list_documents"))

    status_code = 400 if request.method == "POST" else 200
    return (
        render_template(
            "documents/upload.html",
            form=form,
            max_upload_label=format_file_size(max_bytes),
            allowed_extensions=sorted(e.upper() for e in allowed_extensions),
        ),
        status_code,
    )


def _serve_authorized_document(
    public_id: uuid.UUID,
    *,
    required_level: str,
    as_attachment: bool,
    audit_action: str,
):
    """Authorize live access and serve a private document without exposing disk paths."""
    decision = _authorize_view_or_download_or_abort(
        public_id, required_level=required_level
    )
    doc = decision.document
    file_path = resolve_safe_upload_path(
        current_app.config["UPLOAD_FOLDER"], doc.stored_filename
    )
    if not file_path.is_file():
        abort(404)

    record_audit_event(
        action=audit_action,
        outcome="SUCCESS",
        actor_id=g.current_user.id,
        document_id=doc.id,
        details={
            "title": doc.title,
            "original_filename": doc.original_filename,
            "access_via": decision.reason,
        },
    )
    db.session.commit()

    response = send_file(
        file_path,
        mimetype=doc.mime_type,
        as_attachment=as_attachment,
        download_name=doc.original_filename,
    )
    response.headers["Cache-Control"] = "no-store"
    return response


@documents_bp.route("/<uuid:public_id>", methods=["GET"])
@login_required
def view_document(public_id: uuid.UUID):
    """Serve an owned or VIEW/DOWNLOAD-shared document inline."""
    return _serve_authorized_document(
        public_id,
        required_level="view",
        as_attachment=False,
        audit_action="DOC_VIEW",
    )


@documents_bp.route("/<uuid:public_id>/download", methods=["GET"])
@login_required
def download_document(public_id: uuid.UUID):
    """Serve an owned or DOWNLOAD-shared document as an attachment download."""
    return _serve_authorized_document(
        public_id,
        required_level="download",
        as_attachment=True,
        audit_action="DOC_DOWNLOAD",
    )


@documents_bp.route("/<uuid:public_id>/share", methods=["GET", "POST"])
@login_required
def share_document(public_id: uuid.UUID):
    """Allow the document owner or an admin to share access and inspect permissions."""
    decision = _authorize_permission_management_or_abort(
        public_id, attempted_action="share_document"
    )
    doc = decision.document

    if request.method == "GET":
        return render_template(
            "documents/share.html",
            document=doc,
            share_form=ShareDocumentForm(formdata=None),
            format_file_size=format_file_size,
            **_load_share_context(doc),
        )

    form = ShareDocumentForm()
    if not form.validate_on_submit():
        return (
            render_template(
                "documents/share.html",
                document=doc,
                share_form=form,
                format_file_size=format_file_size,
                **_load_share_context(doc),
            ),
            400,
        )

    target_email = form.email.data
    permission_level = form.permission_level.data
    target_user = User.query.filter(func.lower(User.email) == target_email.lower()).first()

    if target_user is None or not target_user.is_active:
        flash("No active registered user found with that email address.", "danger")
        return (
            render_template(
                "documents/share.html",
                document=doc,
                share_form=form,
                format_file_size=format_file_size,
                **_load_share_context(doc),
            ),
            400,
        )

    if target_user.id == doc.owner_id:
        flash("Documents cannot be shared with their own owner account.", "danger")
        return (
            render_template(
                "documents/share.html",
                document=doc,
                share_form=form,
                format_file_size=format_file_size,
                **_load_share_context(doc),
            ),
            400,
        )

    existing = DocumentPermission.query.filter_by(
        document_id=doc.id,
        user_id=target_user.id,
    ).first()
    if existing is not None and existing.is_currently_active():
        flash(
            f"{target_user.email} already has active '{existing.permission_level.upper()}' access to this document.",
            "warning",
        )
        return (
            render_template(
                "documents/share.html",
                document=doc,
                share_form=form,
                format_file_size=format_file_size,
                **_load_share_context(doc),
            ),
            400,
        )

    if existing is not None:
        existing.permission_level = permission_level
        existing.is_revoked = False
        existing.revoked_at = None
        existing.expires_at = None
        existing.granted_at = utcnow()
        existing.granted_by_id = g.current_user.id
    else:
        permission = DocumentPermission(
            document_id=doc.id,
            user_id=target_user.id,
            granted_by_id=g.current_user.id,
            permission_level=permission_level,
            is_revoked=False,
        )
        db.session.add(permission)

    record_audit_event(
        action="DOC_SHARE",
        outcome="SUCCESS",
        actor_id=g.current_user.id,
        document_id=doc.id,
        target_user_id=target_user.id,
        details={
            "title": doc.title,
            "target_email": target_user.email,
            "target_username": target_user.username,
            "permission_level": permission_level,
            "via_admin": g.current_user.id != doc.owner_id,
        },
    )
    try:
        db.session.commit()
    except IntegrityError:
        db.session.rollback()
        flash(
            f"{target_user.email} already has a permission record for this document.",
            "warning",
        )
        return (
            render_template(
                "documents/share.html",
                document=doc,
                share_form=form,
                format_file_size=format_file_size,
                **_load_share_context(doc),
            ),
            409,
        )
    except SQLAlchemyError:
        db.session.rollback()
        raise

    flash(
        f"Shared '{doc.title}' with {target_user.email} ({permission_level.upper()}).",
        "success",
    )
    return redirect(url_for("documents.share_document", public_id=doc.public_id))


@documents_bp.route(
    "/<uuid:public_id>/permissions/<int:permission_id>/update",
    methods=["POST"],
)
@login_required
def update_permission(public_id: uuid.UUID, permission_id: int):
    """Update an active user's sharing permission level immediately."""
    decision = _authorize_permission_management_or_abort(
        public_id, attempted_action="update_permission"
    )
    doc = decision.document

    perm = (
        DocumentPermission.query.options(joinedload(DocumentPermission.user))
        .filter_by(id=permission_id, document_id=doc.id)
        .first()
    )
    if perm is None:
        abort(404)

    form = UpdatePermissionForm()
    if not form.validate_on_submit():
        flash("Invalid permission level selected.", "danger")
        return (
            render_template(
                "documents/share.html",
                document=doc,
                share_form=ShareDocumentForm(formdata=None),
                format_file_size=format_file_size,
                **_load_share_context(doc),
            ),
            400,
        )

    if not perm.is_currently_active():
        flash(
            "Cannot update a revoked or expired permission. Share the document again to grant access.",
            "danger",
        )
        return (
            render_template(
                "documents/share.html",
                document=doc,
                share_form=ShareDocumentForm(formdata=None),
                format_file_size=format_file_size,
                **_load_share_context(doc),
            ),
            400,
        )

    new_level = form.permission_level.data
    if new_level == perm.permission_level:
        flash(
            f"{perm.user.email} already has '{new_level.upper()}' permission.",
            "info",
        )
        return redirect(url_for("documents.share_document", public_id=doc.public_id))

    old_level = perm.permission_level
    perm.permission_level = new_level
    perm.granted_by_id = g.current_user.id

    record_audit_event(
        action="DOC_SHARE",
        outcome="SUCCESS",
        actor_id=g.current_user.id,
        document_id=doc.id,
        target_user_id=perm.user_id,
        details={
            "title": doc.title,
            "target_email": perm.user.email,
            "target_username": perm.user.username,
            "permission_level": new_level,
            "previous_permission_level": old_level,
            "change_type": "permission_updated",
            "via_admin": g.current_user.id != doc.owner_id,
        },
    )
    _commit_or_rollback()

    flash(
        f"Updated permission for {perm.user.email} to {new_level.upper()}.",
        "success",
    )
    return redirect(url_for("documents.share_document", public_id=doc.public_id))


@documents_bp.route(
    "/<uuid:public_id>/permissions/<int:permission_id>/revoke",
    methods=["POST"],
)
@login_required
def revoke_permission(public_id: uuid.UUID, permission_id: int):
    """Immediately revoke a user's document sharing permission in the database."""
    decision = _authorize_permission_management_or_abort(
        public_id, attempted_action="revoke_permission"
    )
    doc = decision.document

    perm = (
        DocumentPermission.query.options(joinedload(DocumentPermission.user))
        .filter_by(id=permission_id, document_id=doc.id)
        .first()
    )
    if perm is None:
        abort(404)

    if perm.is_revoked:
        flash("Access for this user has already been revoked.", "info")
        return redirect(url_for("documents.share_document", public_id=doc.public_id))

    perm.is_revoked = True
    perm.revoked_at = utcnow()
    record_audit_event(
        action="DOC_REVOKE",
        outcome="SUCCESS",
        actor_id=g.current_user.id,
        document_id=doc.id,
        target_user_id=perm.user_id,
        details={
            "title": doc.title,
            "target_email": perm.user.email if perm.user else None,
            "target_username": perm.user.username if perm.user else None,
            "revoked_permission_level": perm.permission_level,
            "via_admin": g.current_user.id != doc.owner_id,
        },
    )
    _commit_or_rollback()

    flash(
        f"Access revoked immediately for {perm.user.email if perm.user else 'recipient'}.",
        "info",
    )
    return redirect(url_for("documents.share_document", public_id=doc.public_id))


@documents_bp.route("/admin", methods=["GET"])
@admin_required
def admin_documents_overview():
    """Admin-only governance overview for managing document sharing and revocations."""
    all_documents = (
        Document.query.options(joinedload(Document.owner))
        .filter_by(is_deleted=False)
        .order_by(Document.created_at.desc(), Document.id.desc())
        .all()
    )
    active_share_counts = _active_share_counts_by_doc([doc.id for doc in all_documents])
    return render_template(
        "documents/admin.html",
        documents=all_documents,
        active_share_counts=active_share_counts,
        format_file_size=format_file_size,
    )


@documents_bp.route("/<uuid:public_id>/delete", methods=["POST"])
@login_required
def delete_document(public_id: uuid.UUID):
    """Delete an owned document's file on disk, mark metadata deleted, and audit."""
    doc = _get_owned_document_or_abort(public_id, action_name="DOC_DELETE_DENIED")

    upload_folder = current_app.config["UPLOAD_FOLDER"]
    file_path = resolve_safe_upload_path(upload_folder, doc.stored_filename)

    doc.is_deleted = True
    doc.deleted_at = utcnow()
    record_audit_event(
        action="DOC_DELETE",
        outcome="SUCCESS",
        actor_id=g.current_user.id,
        document_id=doc.id,
        details={
            "title": doc.title,
            "original_filename": doc.original_filename,
            "sha256_checksum": doc.sha256_checksum,
        },
    )
    _commit_or_rollback()
    file_path.unlink(missing_ok=True)

    flash(f"Document '{doc.title}' has been permanently deleted.", "info")
    return redirect(url_for("documents.list_documents"))
