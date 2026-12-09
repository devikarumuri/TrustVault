"""WTForms definitions and server-side input validators for authentication."""

import re

from flask_wtf import FlaskForm
from sqlalchemy import func
from wtforms import PasswordField, StringField, SubmitField
from wtforms.validators import DataRequired, EqualTo, Length, Regexp, ValidationError

from app.models import User

_EMAIL_REGEX = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_USERNAME_REGEX = re.compile(r"^[A-Za-z0-9_.-]+$")


def _strip_text(value: str | None) -> str:
    """Strip leading and trailing whitespace from text inputs."""
    return value.strip() if isinstance(value, str) else ""


def _normalize_email(value: str | None) -> str:
    """Strip whitespace and lowercase email addresses consistently."""
    return value.strip().lower() if isinstance(value, str) else ""


def _validate_password_strength(form: FlaskForm, field: PasswordField) -> None:
    """Require at least one uppercase letter, lowercase letter, and digit."""
    password = field.data or ""
    if (
        not any(ch.islower() for ch in password)
        or not any(ch.isupper() for ch in password)
        or not any(ch.isdigit() for ch in password)
    ):
        raise ValidationError(
            "Password must include at least one uppercase letter, one lowercase letter, and one digit."
        )


class RegistrationForm(FlaskForm):
    """User registration form with strict server-side validation."""

    full_name = StringField(
        "Full Name",
        filters=[_strip_text],
        validators=[
            DataRequired(message="Full name is required."),
            Length(min=2, max=120, message="Full name must be between 2 and 120 characters."),
        ],
    )
    username = StringField(
        "Username",
        filters=[_strip_text],
        validators=[
            DataRequired(message="Username is required."),
            Length(min=3, max=64, message="Username must be between 3 and 64 characters."),
            Regexp(
                _USERNAME_REGEX,
                message="Username may contain only letters, numbers, underscores, hyphens, and periods.",
            ),
        ],
    )
    email = StringField(
        "Email Address",
        filters=[_normalize_email],
        validators=[
            DataRequired(message="Email address is required."),
            Length(max=255, message="Email address must not exceed 255 characters."),
            Regexp(_EMAIL_REGEX, message="Please enter a valid email address."),
        ],
    )
    password = PasswordField(
        "Password",
        validators=[
            DataRequired(message="Password is required."),
            Length(min=8, max=128, message="Password must be between 8 and 128 characters."),
            _validate_password_strength,
        ],
    )
    confirm_password = PasswordField(
        "Confirm Password",
        validators=[
            DataRequired(message="Please confirm your password."),
            EqualTo("password", message="Passwords do not match."),
        ],
    )
    submit = SubmitField("Create Account")

    def validate_username(self, field: StringField) -> None:
        """Prevent duplicate usernames (case-insensitive)."""
        existing = User.query.filter(
            func.lower(User.username) == field.data.lower()
        ).first()
        if existing is not None:
            raise ValidationError("That username is already taken.")

    def validate_email(self, field: StringField) -> None:
        """Prevent duplicate email registrations (case-insensitive)."""
        existing = User.query.filter(
            func.lower(User.email) == field.data.lower()
        ).first()
        if existing is not None:
            raise ValidationError("An account with this email address already exists.")


class LoginForm(FlaskForm):
    """User login form authenticating with email and password."""

    email = StringField(
        "Email Address",
        filters=[_normalize_email],
        validators=[
            DataRequired(message="Email address is required."),
            Length(max=255, message="Email address must not exceed 255 characters."),
            Regexp(_EMAIL_REGEX, message="Please enter a valid email address."),
        ],
    )
    password = PasswordField(
        "Password",
        validators=[DataRequired(message="Password is required.")],
    )
    submit = SubmitField("Sign In")


class LogoutForm(FlaskForm):
    """CSRF-protected logout action form."""

    submit = SubmitField("Sign Out")
