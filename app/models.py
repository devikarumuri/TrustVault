"""SQLAlchemy database models for TrustVault.

Defines the four core tables:
1. User: Authentication identities, Werkzeug password hashes, and roles.
2. Document: Confidential document metadata with opaque UUID public identifiers.
3. DocumentPermission: Per-user view/download access grants and immediate revocation state.
4. AuditLog: Tamper-evident, append-only security audit trail with hash chaining.
"""

from datetime import datetime, timezone
import hashlib
import hmac
import json
from typing import Any
import uuid

from sqlalchemy import event
from sqlalchemy.orm import Session
from werkzeug.security import check_password_hash, generate_password_hash

from app import db


def utcnow() -> datetime:
    """Return a timezone-aware UTC timestamp."""
    return datetime.now(timezone.utc)


class User(db.Model):
    """Registered TrustVault user account."""

    __tablename__ = "users"
    __table_args__ = (
        db.CheckConstraint("role IN ('user', 'admin')", name="ck_users_role"),
    )

    id = db.Column(db.Integer, primary_key=True)
    full_name = db.Column(db.String(120), nullable=False)
    username = db.Column(db.String(64), unique=True, nullable=False, index=True)
    email = db.Column(db.String(255), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(255), nullable=False)
    role = db.Column(db.String(20), nullable=False, default="user")
    is_active = db.Column(db.Boolean, nullable=False, default=True)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow)
    updated_at = db.Column(
        db.DateTime(timezone=True), nullable=False, default=utcnow, onupdate=utcnow
    )

    owned_documents = db.relationship(
        "Document",
        back_populates="owner",
        foreign_keys="Document.owner_id",
        lazy="dynamic",
    )
    permissions = db.relationship(
        "DocumentPermission",
        back_populates="user",
        foreign_keys="DocumentPermission.user_id",
        cascade="all, delete-orphan",
        lazy="dynamic",
    )
    granted_permissions = db.relationship(
        "DocumentPermission",
        back_populates="granted_by",
        foreign_keys="DocumentPermission.granted_by_id",
        lazy="dynamic",
    )
    audit_logs = db.relationship(
        "AuditLog",
        back_populates="actor",
        foreign_keys="AuditLog.actor_id",
        lazy="dynamic",
    )

    def set_password(self, raw_password: str) -> None:
        """Hash and store a plaintext password using Werkzeug."""
        if not raw_password:
            raise ValueError("Password must not be empty.")
        self.password_hash = generate_password_hash(raw_password)

    def check_password(self, raw_password: str) -> bool:
        """Verify a plaintext password against the stored Werkzeug hash."""
        if not raw_password or not self.password_hash:
            return False
        return check_password_hash(self.password_hash, raw_password)

    @property
    def is_admin(self) -> bool:
        """Return True if the user holds the admin role."""
        return self.role == "admin"

    def __repr__(self) -> str:
        return f"<User id={self.id} username={self.username!r} role={self.role!r}>"


class Document(db.Model):
    """Confidential uploaded document metadata.

    Actual file bytes are stored outside app/static/ using `stored_filename`
    (a server-generated opaque filename) and addressed externally only via
    `public_id` (UUID4) to prevent predictable download URLs and path traversal.
    """

    __tablename__ = "documents"
    __table_args__ = (
        db.CheckConstraint("size_bytes >= 0", name="ck_documents_size_nonnegative"),
    )

    id = db.Column(db.Integer, primary_key=True)
    public_id = db.Column(
        db.Uuid(as_uuid=True),
        unique=True,
        nullable=False,
        index=True,
        default=uuid.uuid4,
    )
    owner_id = db.Column(
        db.Integer,
        db.ForeignKey("users.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    title = db.Column(db.String(255), nullable=False)
    original_filename = db.Column(db.String(255), nullable=False)
    stored_filename = db.Column(db.String(255), unique=True, nullable=False)
    mime_type = db.Column(db.String(128), nullable=False)
    size_bytes = db.Column(db.BigInteger, nullable=False)
    sha256_checksum = db.Column(db.String(64), nullable=False)
    is_deleted = db.Column(db.Boolean, nullable=False, default=False, index=True)
    deleted_at = db.Column(db.DateTime(timezone=True), nullable=True)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow)
    updated_at = db.Column(
        db.DateTime(timezone=True), nullable=False, default=utcnow, onupdate=utcnow
    )

    owner = db.relationship(
        "User",
        back_populates="owned_documents",
        foreign_keys=[owner_id],
    )
    permissions = db.relationship(
        "DocumentPermission",
        back_populates="document",
        cascade="all, delete-orphan",
        lazy="dynamic",
    )
    audit_logs = db.relationship(
        "AuditLog",
        back_populates="document",
        foreign_keys="AuditLog.document_id",
        lazy="dynamic",
    )

    def __repr__(self) -> str:
        return (
            f"<Document id={self.id} public_id={self.public_id} "
            f"owner_id={self.owner_id} is_deleted={self.is_deleted}>"
        )


class DocumentPermission(db.Model):
    """Per-user permission grant for a specific document.

    Enforces G2 (immediate access revocation via `is_revoked` and `revoked_at`)
    and G3 (strict separation of `'view'` vs `'download'` permission levels).
    """

    __tablename__ = "document_permissions"
    __table_args__ = (
        db.UniqueConstraint(
            "document_id", "user_id", name="uq_document_user_permission"
        ),
        db.CheckConstraint(
            "permission_level IN ('view', 'download')",
            name="ck_document_permissions_level",
        ),
    )

    id = db.Column(db.Integer, primary_key=True)
    document_id = db.Column(
        db.Integer,
        db.ForeignKey("documents.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    user_id = db.Column(
        db.Integer,
        db.ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    granted_by_id = db.Column(
        db.Integer,
        db.ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )
    permission_level = db.Column(db.String(20), nullable=False)
    is_revoked = db.Column(db.Boolean, nullable=False, default=False, index=True)
    granted_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow)
    revoked_at = db.Column(db.DateTime(timezone=True), nullable=True)
    expires_at = db.Column(db.DateTime(timezone=True), nullable=True)

    document = db.relationship("Document", back_populates="permissions")
    user = db.relationship(
        "User",
        back_populates="permissions",
        foreign_keys=[user_id],
    )
    granted_by = db.relationship(
        "User",
        back_populates="granted_permissions",
        foreign_keys=[granted_by_id],
    )

    def is_currently_active(self, now: datetime | None = None) -> bool:
        """Check whether this permission row is unrevoked and unexpired."""
        if self.is_revoked:
            return False
        if self.expires_at is not None:
            current_time = now or utcnow()
            if current_time.tzinfo is None:
                current_time = current_time.replace(tzinfo=timezone.utc)
            expires_at = (
                self.expires_at.replace(tzinfo=timezone.utc)
                if self.expires_at.tzinfo is None
                else self.expires_at
            )
            if expires_at <= current_time:
                return False
        return True

    def __repr__(self) -> str:
        return (
            f"<DocumentPermission doc_id={self.document_id} user_id={self.user_id} "
            f"level={self.permission_level!r} revoked={self.is_revoked}>"
        )


class AuditLog(db.Model):
    """Append-only, tamper-evident security audit log entry (Guarantee G5).

    Each entry records `previous_hash` (linking to the preceding log row) and
    `entry_hash` (cryptographic digest of the canonical payload + previous_hash).
    ORM listeners reject UPDATE and DELETE operations on this model; PostgreSQL
    triggers and restricted DB role permissions reinforce this at the DB layer.
    """

    __tablename__ = "audit_logs"
    __table_args__ = (
        db.CheckConstraint(
            "outcome IN ('SUCCESS', 'DENIED', 'FAILURE')",
            name="ck_audit_logs_outcome",
        ),
    )

    GENESIS_HASH = "0" * 64

    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    actor_id = db.Column(
        db.Integer,
        db.ForeignKey("users.id", ondelete="RESTRICT"),
        nullable=True,
        index=True,
    )
    document_id = db.Column(
        db.Integer,
        db.ForeignKey("documents.id", ondelete="RESTRICT"),
        nullable=True,
        index=True,
    )
    target_user_id = db.Column(
        db.Integer,
        db.ForeignKey("users.id", ondelete="RESTRICT"),
        nullable=True,
        index=True,
    )
    action = db.Column(db.String(64), nullable=False, index=True)
    outcome = db.Column(db.String(16), nullable=False)
    ip_address = db.Column(db.String(45), nullable=True)
    user_agent = db.Column(db.String(255), nullable=True)
    details = db.Column(db.JSON, nullable=True)
    previous_hash = db.Column(db.String(64), nullable=False)
    entry_hash = db.Column(db.String(64), unique=True, nullable=False)
    created_at = db.Column(
        db.DateTime(timezone=True), nullable=False, default=utcnow, index=True
    )

    actor = db.relationship(
        "User",
        back_populates="audit_logs",
        foreign_keys=[actor_id],
    )
    document = db.relationship(
        "Document",
        back_populates="audit_logs",
        foreign_keys=[document_id],
    )
    target_user = db.relationship(
        "User",
        foreign_keys=[target_user_id],
    )

    @classmethod
    def compute_entry_hash(
        cls,
        *,
        previous_hash: str,
        actor_id: int | None,
        document_id: int | None,
        target_user_id: int | None,
        action: str,
        outcome: str,
        ip_address: str | None,
        details: dict[str, Any] | None,
        created_at: datetime,
        hmac_key: str | None = None,
    ) -> str:
        """Compute deterministic SHA-256 (or HMAC-SHA256) digest for an audit entry."""
        canonical_payload = json.dumps(
            {
                "previous_hash": previous_hash,
                "actor_id": actor_id,
                "document_id": document_id,
                "target_user_id": target_user_id,
                "action": action,
                "outcome": outcome,
                "ip_address": ip_address,
                "details": details or {},
                "created_at": created_at.isoformat(),
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")

        if hmac_key:
            return hmac.new(
                hmac_key.encode("utf-8"), canonical_payload, hashlib.sha256
            ).hexdigest()
        return hashlib.sha256(canonical_payload).hexdigest()

    def __repr__(self) -> str:
        return (
            f"<AuditLog id={self.id} action={self.action!r} "
            f"outcome={self.outcome!r} actor_id={self.actor_id}>"
        )


@event.listens_for(AuditLog, "before_update")
def _prevent_audit_log_update(mapper: Any, connection: Any, target: AuditLog) -> None:
    """Block ORM-level updates to preserve append-only audit integrity."""
    raise PermissionError(
        "AuditLog entries are append-only and cannot be updated."
    )


@event.listens_for(AuditLog, "before_delete")
def _prevent_audit_log_delete(mapper: Any, connection: Any, target: AuditLog) -> None:
    """Block ORM-level deletions to preserve append-only audit integrity."""
    raise PermissionError(
        "AuditLog entries are append-only and cannot be deleted."
    )


@event.listens_for(Session, "do_orm_execute")
def _prevent_bulk_audit_log_mutation(execute_state: Any) -> None:
    """Block bulk ORM UPDATE and DELETE statements targeting AuditLog."""
    if not (execute_state.is_update or execute_state.is_delete):
        return
    statement = execute_state.statement
    table = getattr(statement, "table", None)
    if table is not None and table.name == AuditLog.__tablename__:
        raise PermissionError(
            "AuditLog entries are append-only and cannot be updated or deleted."
        )
