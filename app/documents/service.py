"""Secure document validation, storage confinement, and checksum helpers."""

import hashlib
from pathlib import Path
import secrets

from werkzeug.datastructures import FileStorage
from werkzeug.utils import secure_filename

_CHUNK_SIZE = 65536


class DocumentValidationError(Exception):
    """Raised when an uploaded file or filename fails server-side validation."""

    def __init__(self, message: str, status_code: int = 400) -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code


def validate_and_sanitize_filename(
    raw_filename: str | None,
    allowed_extensions: set[str],
) -> tuple[str, str]:
    """Validate uploaded filename against path traversal and allowed extensions.

    Returns:
        (sanitized_original_filename, lowercase_extension)
    """
    if not raw_filename or not isinstance(raw_filename, str):
        raise DocumentValidationError("No filename was provided.", status_code=400)

    if (
        "\x00" in raw_filename
        or "/" in raw_filename
        or "\\" in raw_filename
        or ".." in raw_filename
    ):
        raise DocumentValidationError(
            "Invalid filename: path traversal characters are not permitted.",
            status_code=400,
        )

    parsed_path = Path(raw_filename)
    ext = parsed_path.suffix.lower().lstrip(".")
    if not ext or ext not in allowed_extensions:
        allowed_list = ", ".join(sorted(e.upper() for e in allowed_extensions))
        raise DocumentValidationError(
            f"Unsupported file format. Allowed formats: {allowed_list}.",
            status_code=400,
        )

    if not parsed_path.stem.strip():
        raise DocumentValidationError("Invalid filename.", status_code=400)

    sanitized = secure_filename(raw_filename)
    if not sanitized:
        raise DocumentValidationError("Invalid filename.", status_code=400)

    # Preserve canonical extension if secure_filename stripped a non-ASCII stem.
    if "." not in sanitized or sanitized.rsplit(".", 1)[-1].lower() != ext:
        sanitized = f"document.{ext}"

    if len(sanitized) > 255:
        max_stem_len = 255 - len(ext) - 1
        stem_part = sanitized.rsplit(".", 1)[0][:max_stem_len] or "document"
        sanitized = f"{stem_part}.{ext}"

    return sanitized, ext


def generate_random_storage_filename(extension: str) -> str:
    """Generate a cryptographically random disk filename with the validated extension."""
    clean_ext = extension.lower().lstrip(".")
    if not clean_ext or not clean_ext.isalnum():
        raise ValueError("Invalid file extension for storage filename.")
    return f"{secrets.token_hex(32)}.{clean_ext}"


def resolve_safe_upload_path(upload_folder: str, stored_filename: str) -> Path:
    """Resolve a stored filename strictly inside the configured UPLOAD_FOLDER."""
    if (
        not stored_filename
        or "\x00" in stored_filename
        or "/" in stored_filename
        or "\\" in stored_filename
        or ".." in stored_filename
    ):
        raise ValueError("Unsafe storage filename rejected.")

    upload_root = Path(upload_folder).resolve()
    candidate = (upload_root / stored_filename).resolve()
    if candidate.parent != upload_root:
        raise ValueError("Path traversal outside upload directory detected.")
    return candidate


def save_uploaded_file_securely(
    file_storage: FileStorage,
    upload_folder: str,
    stored_filename: str,
    max_bytes: int,
) -> tuple[int, str]:
    """Stream an uploaded file to disk safely while computing size and SHA-256."""
    destination = resolve_safe_upload_path(upload_folder, stored_filename)
    destination.parent.mkdir(parents=True, exist_ok=True)

    hasher = hashlib.sha256()
    total_bytes = 0

    try:
        file_storage.stream.seek(0)
        with destination.open("wb") as handle:
            while True:
                chunk = file_storage.stream.read(_CHUNK_SIZE)
                if not chunk:
                    break
                total_bytes += len(chunk)
                if total_bytes > max_bytes:
                    raise DocumentValidationError(
                        "Uploaded file exceeds the maximum allowed size.",
                        status_code=413,
                    )
                hasher.update(chunk)
                handle.write(chunk)

        if total_bytes == 0:
            raise DocumentValidationError(
                "Uploaded file must not be empty.",
                status_code=400,
            )
    except Exception:
        destination.unlink(missing_ok=True)
        raise

    return total_bytes, hasher.hexdigest()


def remove_stored_file_safely(upload_folder: str, stored_filename: str) -> None:
    """Delete a stored file from UPLOAD_FOLDER without allowing path traversal."""
    target_path = resolve_safe_upload_path(upload_folder, stored_filename)
    target_path.unlink(missing_ok=True)


def format_file_size(size_bytes: int) -> str:
    """Format byte counts cleanly for display."""
    if size_bytes < 1024:
        return f"{size_bytes} B"
    if size_bytes < 1024 * 1024:
        return f"{size_bytes / 1024:.1f} KB"
    return f"{size_bytes / (1024 * 1024):.2f} MB"
