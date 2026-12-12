from email.message import EmailMessage
from smtplib import SMTP, SMTP_SSL
from ssl import create_default_context

from ares_api.settings import get_settings


def send_otp_email(address: str, code: str, purpose: str) -> None:
    settings = get_settings()
    if not settings.smtp_host or not settings.smtp_from:
        raise RuntimeError("Email verification is not configured")
    if not (settings.smtp_implicit_tls or settings.smtp_starttls):
        raise RuntimeError("Email verification requires encrypted SMTP")

    message = EmailMessage()
    message["Subject"] = "ARES email verification code"
    message["From"] = settings.smtp_from
    message["To"] = address
    task = "create your account" if purpose == "signup" else "sign in to ARES"
    message.set_content(
        f"Use {code} to {task}. This code expires in 10 minutes. "
        "If you did not request it, you can ignore this email."
    )

    context = create_default_context()
    client = (
        SMTP_SSL(settings.smtp_host, settings.smtp_port, timeout=12, context=context)
        if settings.smtp_implicit_tls
        else SMTP(settings.smtp_host, settings.smtp_port, timeout=12)
    )
    try:
        client.ehlo()
        if settings.smtp_starttls and not settings.smtp_implicit_tls:
            client.starttls(context=context)
            client.ehlo()
        if settings.smtp_username:
            client.login(settings.smtp_username, settings.smtp_password.get_secret_value())
        client.send_message(message)
    finally:
        try:
            client.quit()
        except Exception:
            client.close()
