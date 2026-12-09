"""Flask-WTF forms for secure document upload, management, and sharing."""

import re

from flask_wtf import FlaskForm
from flask_wtf.file import FileField, FileRequired
from wtforms import SelectChoice, SelectField, StringField, SubmitField
from wtforms.validators import AnyOf, DataRequired, Length, Regexp

_EMAIL_REGEX = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_PERMISSION_CHOICES = [
    SelectChoice("view", "VIEW (View Only)"),
    SelectChoice("download", "DOWNLOAD (View & Download)"),
]


def _strip_text(value: str | None) -> str:
    """Trim leading and trailing whitespace."""
    return value.strip() if isinstance(value, str) else ""


def _normalize_email(value: str | None) -> str:
    """Trim whitespace and lowercase email inputs consistently."""
    return value.strip().lower() if isinstance(value, str) else ""


def _normalize_permission(value: str | None) -> str:
    """Normalize permission level values to lowercase."""
    return value.strip().lower() if isinstance(value, str) else ""


class DocumentUploadForm(FlaskForm):
    """Form for uploading a confidential document."""

    title = StringField(
        "Document Title",
        filters=[_strip_text],
        validators=[
            DataRequired(message="Document title is required."),
            Length(
                min=2,
                max=255,
                message="Document title must be between 2 and 255 characters.",
            ),
        ],
    )
    file = FileField(
        "Document File",
        validators=[FileRequired(message="Please select a file to upload.")],
    )
    submit = SubmitField("Upload Document")


class DeleteDocumentForm(FlaskForm):
    """CSRF-protected form for deleting an owned document."""

    submit = SubmitField("Delete")


class ShareDocumentForm(FlaskForm):
    """Form for sharing a document with a registered user by email."""

    email = StringField(
        "Recipient User Email",
        filters=[_normalize_email],
        validators=[
            DataRequired(message="Recipient email address is required."),
            Length(max=255, message="Email address must not exceed 255 characters."),
            Regexp(_EMAIL_REGEX, message="Please enter a valid email address."),
        ],
    )
    permission_level = SelectField(
        "Permission Level",
        choices=_PERMISSION_CHOICES,
        filters=[_normalize_permission],
        validators=[
            DataRequired(message="Permission level is required."),
            AnyOf(["view", "download"], message="Permission must be VIEW or DOWNLOAD."),
        ],
        default="view",
    )
    submit = SubmitField("Share Document")


class UpdatePermissionForm(FlaskForm):
    """CSRF-protected form for updating an active user's permission level."""

    permission_level = SelectField(
        "Permission Level",
        choices=_PERMISSION_CHOICES,
        filters=[_normalize_permission],
        validators=[
            DataRequired(message="Permission level is required."),
            AnyOf(["view", "download"], message="Permission must be VIEW or DOWNLOAD."),
        ],
    )
    submit = SubmitField("Update")


class RevokePermissionForm(FlaskForm):
    """CSRF-protected form for revoking a user's document permission."""

    submit = SubmitField("Revoke Access")
