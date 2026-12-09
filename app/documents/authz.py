"""Reusable server-side document authorization service (Guarantees G1–G4).

Every document access and permission management operation queries live
database state rather than relying on client inputs, URL parameters, or cached
permissions.
"""

from dataclasses import dataclass
import uuid

from app.models import Document, DocumentPermission, User

VALID_PERMISSION_LEVELS = {"view", "download"}


@dataclass(frozen=True)
class AccessDecision:
    """Result of a server-side document authorization check."""

    allowed: bool
    status_code: int
    reason: str
    document: Document | None = None
    permission: DocumentPermission | None = None
    effective_level: str | None = None


def authorize_document_access(
    user: User | None,
    public_id: uuid.UUID,
    required_level: str,
) -> AccessDecision:
    """Authorize a user's view or download request against live DB records.

    Checks in order:
    1. Authenticated and active user account.
    2. Document existence and non-deleted status.
    3. Document ownership (owners always have view and download access).
    4. Active, unrevoked, and unexpired DocumentPermission row.
    5. Permission level sufficiency (`download` satisfies both `view` and
       `download`; `view` satisfies `view` only).
    """
    normalized_required = required_level.strip().lower()
    if normalized_required not in VALID_PERMISSION_LEVELS:
        raise ValueError(f"Unsupported required permission level: {required_level!r}")

    if user is None or not user.is_active:
        return AccessDecision(
            allowed=False,
            status_code=401,
            reason="inactive_or_unauthenticated",
        )

    doc = Document.query.filter_by(public_id=public_id, is_deleted=False).first()
    if doc is None:
        return AccessDecision(
            allowed=False,
            status_code=404,
            reason="document_not_found",
        )

    if doc.owner_id == user.id:
        return AccessDecision(
            allowed=True,
            status_code=200,
            reason="owner",
            document=doc,
            effective_level="owner",
        )

    permission = DocumentPermission.query.filter_by(
        document_id=doc.id,
        user_id=user.id,
    ).first()
    if permission is None:
        return AccessDecision(
            allowed=False,
            status_code=403,
            reason="no_sharing_permission",
            document=doc,
        )

    if permission.is_revoked:
        return AccessDecision(
            allowed=False,
            status_code=403,
            reason="permission_revoked",
            document=doc,
            permission=permission,
        )

    if not permission.is_currently_active():
        return AccessDecision(
            allowed=False,
            status_code=403,
            reason="permission_expired",
            document=doc,
            permission=permission,
        )

    if normalized_required == "view":
        return AccessDecision(
            allowed=True,
            status_code=200,
            reason=f"shared_{permission.permission_level}",
            document=doc,
            permission=permission,
            effective_level=permission.permission_level,
        )

    if permission.permission_level == "download":
        return AccessDecision(
            allowed=True,
            status_code=200,
            reason="shared_download",
            document=doc,
            permission=permission,
            effective_level="download",
        )

    return AccessDecision(
        allowed=False,
        status_code=403,
        reason="view_only_cannot_download",
        document=doc,
        permission=permission,
        effective_level=permission.permission_level,
    )


def authorize_permission_management(
    user: User | None,
    public_id: uuid.UUID,
) -> AccessDecision:
    """Authorize sharing, updating, or revoking permissions for a document.

    Only the document owner or a server-verified admin may manage permissions.
    """
    if user is None or not user.is_active:
        return AccessDecision(
            allowed=False,
            status_code=401,
            reason="inactive_or_unauthenticated",
        )

    doc = Document.query.filter_by(public_id=public_id, is_deleted=False).first()
    if doc is None:
        return AccessDecision(
            allowed=False,
            status_code=404,
            reason="document_not_found",
        )

    if doc.owner_id == user.id:
        return AccessDecision(
            allowed=True,
            status_code=200,
            reason="owner",
            document=doc,
            effective_level="owner",
        )

    if user.is_admin:
        return AccessDecision(
            allowed=True,
            status_code=200,
            reason="admin",
            document=doc,
            effective_level="admin",
        )

    return AccessDecision(
        allowed=False,
        status_code=403,
        reason="not_owner_or_admin",
        document=doc,
    )
