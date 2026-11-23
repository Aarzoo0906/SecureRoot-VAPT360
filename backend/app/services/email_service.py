"""Outbound email (invitations, password resets), 2026-11-23.

SMTP settings come from the environment; the password only from a file
(SMTP_PASSWORD_FILE). Message bodies contain a one-time link; neither the body
nor the link is ever logged. With no SMTP host configured, `deliver` raises
EmailNotConfigured and the caller decides (development: hand the link to the
acting administrator; elsewhere: refuse).
"""
from __future__ import annotations

import logging
import smtplib
import ssl
from email.message import EmailMessage
from pathlib import Path

from app.core.config import get_settings

log = logging.getLogger("vapt360.email")


class EmailNotConfigured(Exception):
    pass


class EmailDeliveryFailed(Exception):
    pass


def configured() -> bool:
    return bool(get_settings().smtp_host)


def deliver(to: str, subject: str, body: str) -> None:
    s = get_settings()
    if not s.smtp_host:
        raise EmailNotConfigured()
    msg = EmailMessage()
    msg["From"], msg["To"], msg["Subject"] = s.smtp_from, to, subject
    msg.set_content(body)
    password = None
    if s.smtp_password_file:
        try:
            password = Path(s.smtp_password_file).read_text(encoding="utf-8").strip()
        except OSError:
            raise EmailDeliveryFailed("SMTP password file cannot be read") from None
    try:
        with smtplib.SMTP(s.smtp_host, s.smtp_port, timeout=15) as smtp:
            if s.smtp_starttls:
                smtp.starttls(context=ssl.create_default_context())
            if s.smtp_username and password:
                smtp.login(s.smtp_username, password)
            smtp.send_message(msg)
    except (OSError, smtplib.SMTPException) as exc:
        # Recipient domain only; never the body or link.
        log.warning("email delivery failed to %s: %s", to.rsplit("@", 1)[-1], type(exc).__name__)
        raise EmailDeliveryFailed("Email could not be delivered") from None
