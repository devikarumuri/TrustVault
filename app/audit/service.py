"""Audit trail recording and verification service for TrustVault (Guarantee G5).

Appends hash-chained entries to `audit_logs` using `AuditLog.compute_entry_hash`
and provides read-only cryptographic hash-chain and HMAC signature verification.
"""

from dataclasses import dataclass, field
from datetime import datetime, timezone
import hmac
from typing import Any

from flask import current_app, has_request_context, request
from sqlalchemy.orm import joinedload

from app import db
from app.models import AuditLog, utcnow


@dataclass(frozen=True)
class AuditVerificationIssue:
    """Single tampering or chain-integrity anomaly detected during verification."""

    entry_id: int | None
    document_id: int | None
    issue_type: str
    message: str


@dataclass(frozen=True)
class AuditChainReport:
    """Read-only integrity report across the audit hash chain."""

    status: str
    is_valid: bool
    global_chain_valid: bool
    document_entries_valid: bool
    hmac_configured: bool
    total_entries_checked: int
    document_entry_count: int
    sequence_gap_count: int
    issues: list[AuditVerificationIssue] = field(default_factory=list)
    document_issues: list[AuditVerificationIssue] = field(default_factory=list)


def _normalize_utc(dt: datetime) -> datetime:
    """Ensure datetime timestamps are normalized to timezone-aware UTC."""
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def record_audit_event(
    *,
    action: str,
    outcome: str,
    actor_id: int | None = None,
    document_id: int | None = None,
    target_user_id: int | None = None,
    details: dict[str, Any] | None = None,
    ip_address: str | None = None,
    user_agent: str | None = None,
) -> AuditLog:
    """Create and stage a hash-chained `AuditLog` entry in the current DB session.

    Caller is responsible for committing the SQLAlchemy session so the audit entry
    commits atomically with the business operation (or separately on failures).
    """
    if has_request_context():
        if ip_address is None:
            ip_address = request.remote_addr
        if user_agent is None:
            raw_ua = request.headers.get("User-Agent")
            user_agent = raw_ua[:255] if raw_ua else None

    if ip_address is not None:
        ip_address = ip_address[:45]

    last_entry = AuditLog.query.order_by(AuditLog.id.desc()).first()
    previous_hash = last_entry.entry_hash if last_entry else AuditLog.GENESIS_HASH
    created_at = utcnow()
    hmac_key = current_app.config.get("AUDIT_HMAC_KEY")

    entry_hash = AuditLog.compute_entry_hash(
        previous_hash=previous_hash,
        actor_id=actor_id,
        document_id=document_id,
        target_user_id=target_user_id,
        action=action,
        outcome=outcome,
        ip_address=ip_address,
        details=details,
        created_at=created_at,
        hmac_key=hmac_key,
    )

    entry = AuditLog(
        actor_id=actor_id,
        document_id=document_id,
        target_user_id=target_user_id,
        action=action,
        outcome=outcome,
        ip_address=ip_address,
        user_agent=user_agent,
        details=details,
        previous_hash=previous_hash,
        entry_hash=entry_hash,
        created_at=created_at,
    )
    db.session.add(entry)
    return entry


def verify_audit_chain(
    *,
    document_id: int | None = None,
    hmac_key: str | None = None,
) -> AuditChainReport:
    """Verify the entire AuditLog chain without modifying any database records.

    Checks:
    1. Genesis linkage (`previous_hash == GENESIS_HASH` on the first log row).
    2. Consecutive hash chaining (`curr.previous_hash == prev.entry_hash`), detecting
       deleted middle rows, inserted rows, or broken chain links.
    3. Cryptographic entry hash / HMAC signature verification using `AUDIT_HMAC_KEY`,
       detecting any modified field values.
    """
    effective_key = (
        hmac_key if hmac_key is not None else current_app.config.get("AUDIT_HMAC_KEY")
    )
    entries = (
        AuditLog.query.options(
            joinedload(AuditLog.actor),
            joinedload(AuditLog.document),
            joinedload(AuditLog.target_user),
        )
        .order_by(AuditLog.id.asc())
        .all()
    )

    issues: list[AuditVerificationIssue] = []
    sequence_gap_count = 0
    doc_entry_count = 0

    for idx, entry in enumerate(entries):
        if document_id is not None and entry.document_id == document_id:
            doc_entry_count += 1

        if idx == 0:
            if not hmac.compare_digest(entry.previous_hash, AuditLog.GENESIS_HASH):
                issues.append(
                    AuditVerificationIssue(
                        entry_id=entry.id,
                        document_id=entry.document_id,
                        issue_type="missing_genesis_or_broken_link",
                        message=(
                            f"First audit entry #{entry.id} does not link to GENESIS_HASH "
                            "(leading entries may have been deleted or altered)."
                        ),
                    )
                )
        else:
            prev_entry = entries[idx - 1]
            if entry.id - prev_entry.id > 1:
                sequence_gap_count += 1
            if not hmac.compare_digest(entry.previous_hash, prev_entry.entry_hash):
                issues.append(
                    AuditVerificationIssue(
                        entry_id=entry.id,
                        document_id=entry.document_id,
                        issue_type="broken_chain_link",
                        message=(
                            f"Entry #{entry.id} previous_hash does not match preceding "
                            f"entry #{prev_entry.id} entry_hash (possible deleted or "
                            "tampered row)."
                        ),
                    )
                )

        recomputed_hash = AuditLog.compute_entry_hash(
            previous_hash=entry.previous_hash,
            actor_id=entry.actor_id,
            document_id=entry.document_id,
            target_user_id=entry.target_user_id,
            action=entry.action,
            outcome=entry.outcome,
            ip_address=entry.ip_address,
            details=entry.details,
            created_at=_normalize_utc(entry.created_at),
            hmac_key=effective_key,
        )
        if not hmac.compare_digest(entry.entry_hash, recomputed_hash):
            issues.append(
                AuditVerificationIssue(
                    entry_id=entry.id,
                    document_id=entry.document_id,
                    issue_type="modified_entry",
                    message=(
                        f"Entry #{entry.id} ({entry.action}) failed cryptographic "
                        "HMAC/hash verification (entry payload was modified or signed "
                        "with an invalid key)."
                    ),
                )
            )

    if document_id is not None:
        document_issues = [
            issue for issue in issues if issue.document_id == document_id
        ]
        if doc_entry_count == 0:
            missing_issue = AuditVerificationIssue(
                entry_id=None,
                document_id=document_id,
                issue_type="missing_document_audit_entries",
                message="No audit log entries exist for this document (expected at least DOC_UPLOAD).",
            )
            issues.append(missing_issue)
            document_issues.append(missing_issue)
    else:
        document_issues = []

    global_chain_valid = len(issues) == 0
    document_entries_valid = len(document_issues) == 0
    if document_id is not None:
        is_valid = global_chain_valid and document_entries_valid and doc_entry_count > 0
        status = "VALID" if is_valid else "TAMPERED"
    else:
        if len(entries) == 0:
            is_valid = True
            status = "EMPTY"
        else:
            is_valid = global_chain_valid
            status = "VALID" if is_valid else "TAMPERED"

    return AuditChainReport(
        status=status,
        is_valid=is_valid,
        global_chain_valid=global_chain_valid,
        document_entries_valid=document_entries_valid,
        hmac_configured=bool(effective_key),
        total_entries_checked=len(entries),
        document_entry_count=doc_entry_count,
        sequence_gap_count=sequence_gap_count,
        issues=issues,
        document_issues=document_issues,
    )
