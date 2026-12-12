"""Outbound notifications: secrets, egress policy, adapters and schemas (no database)."""
from __future__ import annotations

import base64
import json
import uuid
from types import SimpleNamespace

import httpx
import pytest
from pydantic import ValidationError

from app.modules.notifications import channels, egress
from app.modules.notifications.channels import ChannelError, Note, build_request
from app.modules.notifications.events import EVENTS, audit_types_for
from app.modules.notifications.schemas import ChannelCreate, normalise_config
from app.modules.notifications.secrets import ChannelSecret, SecretUnavailable, load_secret, secret_exists
from app.services import email_service

ORG = uuid.UUID("11111111-1111-4111-8111-111111111111")
NOTE = Note(event_key="findings.new", subject="2 new findings", lines=("1 critical, 1 high", "[CRITICAL] RCE"),
            link="https://vapt.example.org/#/vulnerabilities")
PUBLIC = lambda host: ["93.184.216.34"]            # noqa: E731
SLACK_URL = "https://hooks.slack.com/services/T0/B0/SECRETTOKEN"


def write_secret(tmp_path, ref: str, data, org=ORG):
    folder = tmp_path / str(org)
    folder.mkdir(parents=True, exist_ok=True)
    (folder / f"{ref}.json").write_text(data if isinstance(data, str) else json.dumps(data), encoding="utf-8")
    return str(tmp_path)


def settings(tmp_path=None, hosts="hooks.slack.com,.atlassian.net"):
    return SimpleNamespace(notification_secrets_dir=str(tmp_path) if tmp_path else None,
                           notification_allowed_hosts=hosts, notification_http_timeout_seconds=5)


# ------------------------------------------------------------------ secrets

def test_secret_is_loaded_only_for_its_organisation_and_kind(tmp_path):
    root = write_secret(tmp_path, "sec-alerts", {"kind": "slack", "url": SLACK_URL})
    secret = load_secret(root, "sec-alerts", organization_id=ORG, kind="slack")
    assert secret.url == SLACK_URL and "SECRETTOKEN" not in repr(secret)
    assert secret_exists(root, ORG, "sec-alerts") and not secret_exists(root, uuid.uuid4(), "sec-alerts")
    with pytest.raises(SecretUnavailable) as other_org:
        load_secret(root, "sec-alerts", organization_id=uuid.uuid4(), kind="slack")
    assert other_org.value.code == "secret_not_found"
    with pytest.raises(SecretUnavailable) as wrong_kind:
        load_secret(root, "sec-alerts", organization_id=ORG, kind="teams")
    assert wrong_kind.value.code == "secret_kind_mismatch"


@pytest.mark.parametrize("ref", ["../x", "a/b", "UPPER", "", "x" * 65, "..", "a.json"])
def test_secret_reference_cannot_traverse(tmp_path, ref):
    root = write_secret(tmp_path, "ok", {"kind": "slack", "url": SLACK_URL})
    assert not secret_exists(root, ORG, ref)
    with pytest.raises(SecretUnavailable) as exc:
        load_secret(root, ref, organization_id=ORG, kind="slack")
    assert exc.value.code == "invalid_secret_ref"


@pytest.mark.parametrize("content, code", [
    ("not json", "secret_malformed"), ("[]", "secret_malformed"), ({"kind": "slack"}, "secret_malformed"),
    ({"kind": "slack", "url": ""}, "secret_malformed"), ({"kind": "jira", "site": "x.atlassian.net", "email": "a@b.co"}, "secret_malformed"),
    ({"kind": "jira", "site": "bad host/", "email": "a@b.co", "api_token": "t"}, "secret_malformed"),
    ("x" * 9000, "secret_malformed"),
])
def test_malformed_secret_files_give_fixed_codes(tmp_path, content, code):
    kind = content.get("kind", "slack") if isinstance(content, dict) else "slack"
    root = write_secret(tmp_path, "s", content)
    with pytest.raises(SecretUnavailable) as exc:
        load_secret(root, "s", organization_id=ORG, kind=kind)
    assert exc.value.code == code


def test_secrets_directory_must_be_configured_and_absolute(tmp_path):
    for root in (None, "", "relative/dir"):
        with pytest.raises(SecretUnavailable) as exc:
            load_secret(root, "s", organization_id=ORG, kind="slack")
        assert exc.value.code == "notification_secrets_not_configured"
    with pytest.raises(SecretUnavailable) as exc:
        load_secret(str(tmp_path), "s", organization_id="not-a-uuid", kind="slack")
    assert exc.value.code == "invalid_organization"


# ------------------------------------------------------------------- egress

def test_allowlist_matches_exact_hosts_and_dot_suffixes():
    allowed = egress.parse_allowed_hosts(" hooks.slack.com, .Atlassian.net ,, ")
    assert allowed == (".atlassian.net", "hooks.slack.com")
    assert egress.host_allowed("hooks.slack.com", allowed) and egress.host_allowed("acme.atlassian.net", allowed)
    for host in ("evil-hooks.slack.com", "hooks.slack.com.evil.org", "atlassian.net", "xatlassian.net", "slack.com"):
        assert not egress.host_allowed(host, allowed), host
    assert not egress.host_allowed("hooks.slack.com", ())           # empty allowlist: fail closed


@pytest.mark.parametrize("url, code", [
    ("http://hooks.slack.com/x", "destination_invalid"), ("https://user:pw@hooks.slack.com/x", "destination_invalid"),
    ("https://hooks.slack.com:8443/x", "destination_invalid"), ("https:///x", "destination_invalid"),
    ("https://hooks.slack.com:bad/x", "destination_invalid"), ("https://example.org/x", "destination_not_allowed"),
])
def test_urls_outside_the_policy_are_refused(url, code):
    with pytest.raises(egress.EgressRefused) as exc:
        egress.check_url(url, ("hooks.slack.com",), PUBLIC)
    assert exc.value.code == code


@pytest.mark.parametrize("addresses, code", [
    (["127.0.0.1"], "destination_address_refused"), (["169.254.169.254"], "destination_address_refused"),
    (["10.0.0.8"], "destination_address_refused"), (["93.184.216.34", "192.168.1.1"], "destination_address_refused"),
    (["::1"], "destination_address_refused"), ([], "dns_failed"), (["not-an-ip"], "dns_failed"),
])
def test_an_allowed_name_cannot_point_at_internal_addresses(addresses, code):
    with pytest.raises(egress.EgressRefused) as exc:
        egress.check_url(SLACK_URL, ("hooks.slack.com",), lambda host: addresses)
    assert exc.value.code == code
    assert egress.check_url(SLACK_URL, ("hooks.slack.com",), PUBLIC) == "hooks.slack.com"


# ----------------------------------------------------------------- adapters

def test_slack_and_cliq_requests_are_plain_text():
    for kind in ("slack", "zoho_cliq"):
        request = build_request(kind, ChannelSecret(kind=kind, url=SLACK_URL), {}, NOTE)
        assert request.url == SLACK_URL and request.headers == {}
        assert request.json == {"text": "2 new findings\n1 critical, 1 high\n[CRITICAL] RCE\nhttps://vapt.example.org/#/vulnerabilities"}
        assert "SECRETTOKEN" not in repr(request)


def test_teams_request_is_an_adaptive_card_message():
    body = build_request("teams", ChannelSecret(kind="teams", url=SLACK_URL), {}, NOTE).json
    assert body["type"] == "message" and len(body["attachments"]) == 1
    attachment = body["attachments"][0]
    assert attachment["contentType"] == "application/vnd.microsoft.card.adaptive"
    card = attachment["content"]
    assert card["type"] == "AdaptiveCard" and [b["text"] for b in card["body"]] == ["2 new findings", "1 critical, 1 high", "[CRITICAL] RCE"]
    assert card["actions"] == [{"type": "Action.OpenUrl", "title": "Open in AutoInspect", "url": NOTE.link}]


def test_jira_request_creates_one_issue_with_basic_auth():
    secret = ChannelSecret(kind="jira", site="acme.atlassian.net", email="bot@acme.example", api_token="TOKEN123")
    request = build_request("jira", secret, {"project_key": "SEC", "issue_type": "Bug"}, NOTE)
    assert request.url == "https://acme.atlassian.net/rest/api/2/issue"
    assert base64.b64decode(request.headers["Authorization"].split()[1]).decode() == "bot@acme.example:TOKEN123"
    fields = request.json["fields"]
    assert fields["project"] == {"key": "SEC"} and fields["issuetype"] == {"name": "Bug"}
    assert fields["summary"] == "2 new findings" and fields["description"].startswith("2 new findings\n1 critical")
    assert "TOKEN123" not in repr(request) and "TOKEN123" not in repr(secret)


def test_a_secret_of_another_kind_is_never_used():
    with pytest.raises(ChannelError) as exc:
        build_request("teams", ChannelSecret(kind="slack", url=SLACK_URL), {}, NOTE)
    assert exc.value.code == "secret_kind_mismatch"


def test_deliver_posts_to_the_webhook_and_maps_failures(tmp_path):
    write_secret(tmp_path, "sec", {"kind": "slack", "url": SLACK_URL})
    seen = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append((str(request.url), json.loads(request.content)))
        return httpx.Response(200, text="ok")

    args = dict(kind="slack", config={}, secret_ref="sec", organization_id=ORG, note=NOTE, resolver=PUBLIC)
    channels.deliver(**args, settings=settings(tmp_path), transport=httpx.MockTransport(handler))
    assert seen == [(SLACK_URL, {"text": NOTE.text()})]

    for status in (302, 404, 500):
        with pytest.raises(ChannelError) as exc:
            channels.deliver(**args, settings=settings(tmp_path), transport=httpx.MockTransport(lambda r, s=status: httpx.Response(s)))
        assert exc.value.code == f"http_{status}"

    def timeout(request):
        raise httpx.ReadTimeout("slow", request=request)

    def refused(request):
        raise httpx.ConnectError("no route", request=request)

    for handler_, code in ((timeout, "timeout"), (refused, "connection_failed")):
        with pytest.raises(ChannelError) as exc:
            channels.deliver(**args, settings=settings(tmp_path), transport=httpx.MockTransport(handler_))
        assert exc.value.code == code and "SECRETTOKEN" not in str(exc.value)


def test_deliver_fails_closed_before_any_request(tmp_path):
    write_secret(tmp_path, "sec", {"kind": "slack", "url": SLACK_URL})
    called = []
    transport = httpx.MockTransport(lambda r: called.append(1) or httpx.Response(200))
    args = dict(kind="slack", config={}, secret_ref="sec", organization_id=ORG, note=NOTE, transport=transport)
    cases = [
        (settings(tmp_path, hosts=""), PUBLIC, "destination_not_allowed"),                  # empty allowlist
        (settings(tmp_path), lambda h: ["10.1.2.3"], "destination_address_refused"),         # private address
        (settings(None), PUBLIC, "notification_secrets_not_configured"),
    ]
    for s, resolver, code in cases:
        with pytest.raises(ChannelError) as exc:
            channels.deliver(**args, settings=s, resolver=resolver)
        assert exc.value.code == code
    with pytest.raises(ChannelError) as exc:
        channels.deliver(**{**args, "secret_ref": "missing"}, settings=settings(tmp_path), resolver=PUBLIC)
    assert exc.value.code == "secret_not_found"
    assert called == []


def test_email_channel_uses_the_mailer_for_each_recipient():
    sent = []
    channels.deliver(kind="email", config={"recipients": ["a@example.org", "b@example.org"]}, secret_ref=None,
                     organization_id=ORG, note=NOTE, settings=settings(), mailer=lambda to, subject, body: sent.append((to, subject, body)))
    assert [s[0] for s in sent] == ["a@example.org", "b@example.org"]
    assert sent[0][1] == "[AutoInspect] 2 new findings" and sent[0][2] == NOTE.text()

    def not_configured(*a):
        raise email_service.EmailNotConfigured()

    def failed(*a):
        raise email_service.EmailDeliveryFailed("x")

    for mailer, code in ((not_configured, "email_not_configured"), (failed, "email_delivery_failed")):
        with pytest.raises(ChannelError) as exc:
            channels.deliver(kind="email", config={"recipients": ["a@example.org"]}, secret_ref=None, organization_id=ORG,
                             note=NOTE, settings=settings(), mailer=mailer)
        assert exc.value.code == code
    with pytest.raises(ChannelError) as exc:
        channels.deliver(kind="email", config={}, secret_ref=None, organization_id=ORG, note=NOTE, settings=settings())
    assert exc.value.code == "no_recipients"


# ------------------------------------------------------------------ schemas

def test_event_keys_map_to_audit_types():
    assert audit_types_for(["findings.new", "findings.reopened"]) == ("findings.ingested",)
    assert audit_types_for(["authorization.changed", "scan.failed", "nope"]) == (
        "authorization.approval_invalidated", "authorization.approved", "authorization.revoked", "execution.failed",
        "execution.interrupted", "execution.timed_out", "scan_job.failed")
    assert audit_types_for([]) == () and all(not key.startswith("notification.") for key in EVENTS)


def test_channel_shapes_are_validated_per_kind():
    ok = ChannelCreate(name="  Sec   alerts ", kind="slack", secret_ref="sec-alerts", events=["scan.failed", "findings.new", "scan.failed"])
    assert ok.name == "Sec alerts" and ok.events == ["findings.new", "scan.failed"] and ok.min_severity == "high" and ok.config == {}
    email = ChannelCreate(name="Mail", kind="email", config={"recipients": ["B@Example.org", "a@example.org", "a@example.org"]}, events=["report.ready"])
    assert email.config == {"recipients": ["a@example.org", "b@example.org"]}
    jira = ChannelCreate(name="Jira", kind="jira", secret_ref="jira", config={"project_key": "SEC"}, events=["findings.new"])
    assert jira.config == {"project_key": "SEC", "issue_type": "Task"}
    bad = [
        dict(name="x", kind="slack", events=["findings.new"]),                                              # no secret_ref
        dict(name="x", kind="slack", secret_ref="https://hooks.slack.com/services/T/B/X", events=["findings.new"]),  # a URL, not a name
        dict(name="x", kind="slack", secret_ref="s", config={"url": "https://x"}, events=["findings.new"]),
        dict(name="x", kind="email", secret_ref="s", config={"recipients": ["a@example.org"]}, events=["findings.new"]),
        dict(name="x", kind="email", config={"recipients": []}, events=["findings.new"]),
        dict(name="x", kind="email", config={"recipients": ["nope"]}, events=["findings.new"]),
        dict(name="x", kind="email", config={"recipients": [f"u{i}@example.org" for i in range(11)]}, events=["findings.new"]),
        dict(name="x", kind="jira", secret_ref="s", config={"project_key": "sec"}, events=["findings.new"]),
        dict(name="x", kind="jira", secret_ref="s", config={"project_key": "SEC", "site": "x"}, events=["findings.new"]),
        dict(name="x", kind="slack", secret_ref="s", events=[]),
        dict(name="x", kind="slack", secret_ref="s", events=["made.up"]),
        dict(name="   ", kind="slack", secret_ref="s", events=["findings.new"]),
        dict(name="x", kind="pager", secret_ref="s", events=["findings.new"]),
        dict(name="x", kind="slack", secret_ref="s", events=["findings.new"], url="https://x"),               # extra field
    ]
    for body in bad:
        with pytest.raises(ValidationError):
            ChannelCreate(**body)
    with pytest.raises(ValueError):
        normalise_config("teams", {"anything": 1})
