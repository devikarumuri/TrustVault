"""Read-only audit trail inspection and hash-chain verification routes."""

import uuid

from flask import abort, g, jsonify, render_template, request
import sqlalchemy as sa
from sqlalchemy.orm import joinedload

from app import db
from app.audit import audit_bp
from app.audit.service import (
    _normalize_utc,
    record_audit_event,
    verify_audit_chain,
)
from app.auth.decorators import login_required
from app.models import AuditLog, Document


def _parse_pagination_args(default_per_page: int = 10) -> tuple[int, int]:
    """Parse and clamp pagination query arguments safely."""
    page = request.args.get("page", 1, type=int) or 1
    per_page = request.args.get("per_page", default_per_page, type=int) or default_per_page
    return max(1, page), min(max(1, per_page), 50)


def _wants_json_response() -> bool:
    """Check whether the client explicitly requested JSON output."""
    if request.args.get("format", "").strip().lower() == "json":
        return True
    best = request.accept_mimetypes.best_match(["application/json", "text/html"])
    return (
        best == "application/json"
        and request.accept_mimetypes[best] > request.accept_mimetypes["text/html"]
    )


def _get_audit_authorized_document_or_abort(
    public_id: uuid.UUID,
    *,
    attempted_action: str,
) -> Document:
    """Fetch a document (including soft-deleted) and enforce owner/admin access."""
    doc = (
        Document.query.options(joinedload(Document.owner))
        .filter_by(public_id=public_id)
        .first()
    )
    if doc is None:
        abort(404)

    if doc.owner_id != g.current_user.id and not g.current_user.is_admin:
        record_audit_event(
            action="DOC_ACCESS_DENIED",
            outcome="DENIED",
            actor_id=g.current_user.id,
            document_id=doc.id,
            details={
                "reason": "audit_inspection_denied",
                "attempted_action": attempted_action,
                "path": request.path,
            },
        )
        db.session.commit()
        abort(403)

    return doc


def _serialize_audit_entry(entry: AuditLog) -> dict:
    """Serialize an AuditLog record without exposing sensitive internal fields."""
    return {
        "id": entry.id,
        "action": entry.action,
        "outcome": entry.outcome,
        "actor": (
            {
                "username": entry.actor.username,
                "full_name": entry.actor.full_name,
            }
            if entry.actor is not None
            else None
        ),
        "target_user": (
            {
                "username": entry.target_user.username,
                "full_name": entry.target_user.full_name,
            }
            if entry.target_user is not None
            else None
        ),
        "document": (
            {
                "public_id": str(entry.document.public_id),
                "title": entry.document.title,
            }
            if entry.document is not None
            else None
        ),
        "created_at": _normalize_utc(entry.created_at).isoformat(),
        "entry_hash_prefix": entry.entry_hash[:12],
    }


@audit_bp.route("/", methods=["GET"])
@login_required
def audit_overview():
    """Display paginated document audit activity scoped to owner or admin."""
    page, per_page = _parse_pagination_args(default_per_page=15)

    if g.current_user.is_admin:
        stmt = (
            sa.select(AuditLog)
            .options(
                joinedload(AuditLog.actor),
                joinedload(AuditLog.document),
                joinedload(AuditLog.target_user),
            )
            .order_by(AuditLog.created_at.desc(), AuditLog.id.desc())
        )
        documents = (
            Document.query.options(joinedload(Document.owner))
            .order_by(Document.created_at.desc(), Document.id.desc())
            .all()
        )
        report = verify_audit_chain()
    else:
        stmt = (
            sa.select(AuditLog)
            .join(Document, AuditLog.document_id == Document.id)
            .options(
                joinedload(AuditLog.actor),
                joinedload(AuditLog.document),
                joinedload(AuditLog.target_user),
            )
            .filter(Document.owner_id == g.current_user.id)
            .order_by(AuditLog.created_at.desc(), AuditLog.id.desc())
        )
        documents = (
            Document.query.options(joinedload(Document.owner))
            .filter_by(owner_id=g.current_user.id)
            .order_by(Document.created_at.desc(), Document.id.desc())
            .all()
        )
        report = None

    pagination = db.paginate(stmt, page=page, per_page=per_page, error_out=False)
    return render_template(
        "audit/overview.html",
        pagination=pagination,
        entries=pagination.items,
        documents=documents,
        report=report,
        per_page=per_page,
    )


@audit_bp.route("/documents/<uuid:public_id>", methods=["GET"])
@login_required
def document_audit_log(public_id: uuid.UUID):
    """Inspect paginated audit history for a specific document (owner or admin only)."""
    doc = _get_audit_authorized_document_or_abort(
        public_id, attempted_action="inspect_document_audit"
    )
    page, per_page = _parse_pagination_args(default_per_page=10)

    stmt = (
        sa.select(AuditLog)
        .options(
            joinedload(AuditLog.actor),
            joinedload(AuditLog.document),
            joinedload(AuditLog.target_user),
        )
        .filter_by(document_id=doc.id)
        .order_by(AuditLog.created_at.desc(), AuditLog.id.desc())
    )
    pagination = db.paginate(stmt, page=page, per_page=per_page, error_out=False)
    report = verify_audit_chain(document_id=doc.id)

    if _wants_json_response():
        return jsonify(
            {
                "document": {
                    "public_id": str(doc.public_id),
                    "title": doc.title,
                    "original_filename": doc.original_filename,
                    "is_deleted": doc.is_deleted,
                },
                "integrity_status": report.status,
                "is_valid": report.is_valid,
                "pagination": {
                    "page": pagination.page,
                    "per_page": pagination.per_page,
                    "total": pagination.total,
                    "pages": pagination.pages,
                    "has_next": pagination.has_next,
                    "has_prev": pagination.has_prev,
                },
                "entries": [_serialize_audit_entry(item) for item in pagination.items],
            }
        )

    return render_template(
        "audit/document.html",
        document=doc,
        pagination=pagination,
        entries=pagination.items,
        report=report,
        per_page=per_page,
    )


@audit_bp.route("/verify/<uuid:public_id>", methods=["GET"])
@login_required
def verify_document_audit(public_id: uuid.UUID):
    """Verify hash-chain and HMAC integrity for a document's audit trail (owner or admin)."""
    doc = _get_audit_authorized_document_or_abort(
        public_id, attempted_action="verify_document_audit"
    )
    report = verify_audit_chain(document_id=doc.id)

    if _wants_json_response():
        return jsonify(
            {
                "document": {
                    "public_id": str(doc.public_id),
                    "title": doc.title,
                    "is_deleted": doc.is_deleted,
                },
                "status": report.status,
                "is_valid": report.is_valid,
                "global_chain_valid": report.global_chain_valid,
                "document_entries_valid": report.document_entries_valid,
                "hmac_configured": report.hmac_configured,
                "total_entries_checked": report.total_entries_checked,
                "document_entry_count": report.document_entry_count,
                "sequence_gap_count": report.sequence_gap_count,
                "issues": [
                    {
                        "entry_id": issue.entry_id,
                        "issue_type": issue.issue_type,
                        "message": issue.message,
                    }
                    for issue in report.issues
                ],
            }
        )

    return render_template(
        "audit/verify.html",
        document=doc,
        report=report,
    )
