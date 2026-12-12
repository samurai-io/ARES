import pytest
from pydantic import ValidationError

from ares_api.settings import Settings


def test_production_can_require_email_mfa_fail_closed_without_smtp() -> None:
    with pytest.raises(ValidationError, match="Production requires SMTP email MFA"):
        Settings(_env_file=None, environment="production", auth_mfa_required=True)


def test_smtp_username_and_password_must_be_configured_together() -> None:
    with pytest.raises(ValidationError, match="Set both ARES_SMTP_USERNAME and ARES_SMTP_PASSWORD"):
        Settings(
            _env_file=None,
            smtp_host="smtp.example.test",
            smtp_from="ares@example.test",
            smtp_username="mailer",
        )
