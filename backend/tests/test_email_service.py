"""SMTP delivery (2026-11-23): settings, password file, failure handling, no leaks.

A fake smtplib.SMTP is used; nothing touches the network.
"""
import logging
import smtplib

import pytest

from app.core.config import get_settings
from app.services import email_service


class FakeSMTP:
    instances: list["FakeSMTP"] = []
    fail_on: str | None = None

    def __init__(self, host, port, timeout):
        self.host, self.port, self.timeout = host, port, timeout
        self.calls: list[tuple] = []
        FakeSMTP.instances.append(self)
        if FakeSMTP.fail_on == "connect":
            raise ConnectionRefusedError()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def starttls(self, context):
        self.calls.append(("starttls",))

    def login(self, user, password):
        self.calls.append(("login", user, password))
        if FakeSMTP.fail_on == "login":
            raise smtplib.SMTPAuthenticationError(535, b"no")

    def send_message(self, msg):
        self.calls.append(("send", msg["From"], msg["To"], msg["Subject"], msg.get_content()))


@pytest.fixture
def smtp(monkeypatch, tmp_path):
    FakeSMTP.instances, FakeSMTP.fail_on = [], None
    monkeypatch.setattr(email_service.smtplib, "SMTP", FakeSMTP)
    s = get_settings()
    pw = tmp_path / "smtp_password"
    pw.write_text("not-a-real-password\n", encoding="utf-8")
    for key, value in {"smtp_host": "smtp.example.test", "smtp_port": 2525, "smtp_username": "mailer",
                       "smtp_password_file": str(pw), "smtp_from": "VAPT360 <no-reply@example.test>",
                       "smtp_starttls": True}.items():
        monkeypatch.setattr(s, key, value)
    return s


def test_not_configured_raises(monkeypatch):
    monkeypatch.setattr(get_settings(), "smtp_host", None)
    assert email_service.configured() is False
    with pytest.raises(email_service.EmailNotConfigured):
        email_service.deliver("a@example.com", "s", "b")


def test_delivers_with_starttls_and_password_from_file(smtp):
    assert email_service.configured() is True
    email_service.deliver("user@example.com", "Invitation", "Open https://app/x?token=abc")
    conn = FakeSMTP.instances[0]
    assert (conn.host, conn.port, conn.timeout) == ("smtp.example.test", 2525, 15)
    assert conn.calls[0] == ("starttls",)
    assert conn.calls[1] == ("login", "mailer", "not-a-real-password")      # stripped, from the file
    assert conn.calls[2][:4] == ("send", "VAPT360 <no-reply@example.test>", "user@example.com", "Invitation")


def test_no_starttls_and_no_login_without_credentials(smtp, monkeypatch):
    monkeypatch.setattr(smtp, "smtp_starttls", False)
    monkeypatch.setattr(smtp, "smtp_password_file", None)
    email_service.deliver("user@example.com", "s", "b")
    assert [c[0] for c in FakeSMTP.instances[0].calls] == ["send"]


def test_unreadable_password_file_fails_cleanly(smtp, monkeypatch, tmp_path):
    monkeypatch.setattr(smtp, "smtp_password_file", str(tmp_path / "missing"))
    with pytest.raises(email_service.EmailDeliveryFailed, match="password file"):
        email_service.deliver("user@example.com", "s", "b")
    assert FakeSMTP.instances == []                                          # never connected


@pytest.mark.parametrize("stage", ["connect", "login"])
def test_delivery_failure_logs_domain_only(smtp, stage):
    FakeSMTP.fail_on = stage
    records: list[str] = []
    handler = logging.Handler(level=logging.WARNING)
    handler.emit = lambda record: records.append(record.getMessage())
    logger = logging.getLogger("vapt360.email")
    old_level = logger.level
    logger.addHandler(handler)
    logger.setLevel(logging.WARNING)
    try:
        with pytest.raises(email_service.EmailDeliveryFailed):
            email_service.deliver("victim@example.com", "Reset", "secret link https://app/r?token=SECRETTOKEN")
    finally:
        logger.removeHandler(handler)
        logger.setLevel(old_level)
    text = " ".join(records)
    assert "example.com" in text
    assert "victim" not in text and "SECRETTOKEN" not in text and "not-a-real-password" not in text
