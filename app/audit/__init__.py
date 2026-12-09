"""Audit trail blueprint package for TrustVault.

Handles owner/admin read-only audit log inspection and cryptographic hash-chain
and HMAC verification views.
"""

from flask import Blueprint

audit_bp = Blueprint("audit", __name__, url_prefix="/audit")

from app.audit import routes  # noqa: E402, F401
