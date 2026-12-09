"""Document management and sharing blueprint package for TrustVault.

Implements secure document upload, private listing, live server-side
authorization, sharing with VIEW/DOWNLOAD permissions, immediate revocation,
admin sharing governance, and safe deletion.
"""

from flask import Blueprint

documents_bp = Blueprint("documents", __name__, url_prefix="/documents")

from app.documents import routes  # noqa: E402, F401
