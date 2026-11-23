"""Analyst comments on findings (Day 24).

Rules
-----
* Plain text only. The body is never interpreted as HTML or Markdown here;
  the UI renders it as a text node. Angle brackets are kept verbatim, because
  escaping is the renderer's job and double escaping corrupts notes.
* Normalisation: CRLF/CR -> LF, surrounding whitespace trimmed, runs of more
  than two blank lines collapsed. Control characters other than LF and TAB
  (including NUL) are rejected, not silently dropped.
* Length 1-4000 characters after normalisation (also a DB CHECK).
* Secrets an analyst pastes by mistake (bearer tokens, `password=...`,
  private keys...) are redacted with the same patterns as scanner evidence
  before the row is written. The caller is told when that happened.
* Append-only: there is no update or delete. A correction is a new comment.
* Every comment writes a `finding.comment_added` audit event carrying ids and
  the length only, never the text.
"""
from __future__ import annotations

import re
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models.finding import Finding
from app.models.finding_comment import MAX_COMMENT_LENGTH, FindingComment
from app.models.user import User
from app.services import audit_service
from app.services.exceptions import ValidationFailed
from app.workers.redaction import redact_text

_FORBIDDEN_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")
_EXCESS_BLANK_LINES = re.compile(r"\n{4,}")


def normalise_body(raw: str) -> str:
    """Return the cleaned body or raise ValidationFailed."""
    if not isinstance(raw, str):
        raise ValidationFailed("comment must be text")
    text = raw.replace("\r\n", "\n").replace("\r", "\n")
    if _FORBIDDEN_CONTROL.search(text):
        raise ValidationFailed("comment contains control characters")
    text = "\n".join(line.rstrip() for line in text.split("\n")).strip()
    text = _EXCESS_BLANK_LINES.sub("\n\n\n", text)
    if not text:
        raise ValidationFailed("comment must not be empty")
    if len(text) > MAX_COMMENT_LENGTH:
        raise ValidationFailed(f"comment must be at most {MAX_COMMENT_LENGTH} characters")
    return text


@dataclass(frozen=True)
class AddedComment:
    comment: FindingComment
    redacted: bool


def add_comment(db: Session, finding: Finding, *, author: User, body: str) -> AddedComment:
    """Validate, redact, insert, audit. The caller commits."""
    text = normalise_body(body)
    redacted_text = redact_text(text) or ""
    redacted = redacted_text != text
    if len(redacted_text) > MAX_COMMENT_LENGTH:  # a redaction marker can lengthen a short match
        redacted_text = redacted_text[:MAX_COMMENT_LENGTH]
    # Wall-clock time from the application (as status history does), not the
    # transaction start time: two notes in one transaction keep their order.
    comment = FindingComment(finding_id=finding.id, author_id=author.id, body=redacted_text,
                             created_at=datetime.now(UTC))
    db.add(comment)
    db.flush()
    audit_service.record(
        db, "finding.comment_added", outcome="success", detail="analyst comment added to finding",
        actor=author, project_id=finding.project_id, asset_id=finding.asset_id,
        metadata={"finding_id": str(finding.id), "comment_id": str(comment.id),
                  "length": len(redacted_text), "redacted": redacted},
    )
    return AddedComment(comment=comment, redacted=redacted)


def list_comments(db: Session, finding_id: uuid.UUID, *, limit: int, offset: int):
    """Oldest first, so a thread reads top to bottom. Returns (rows, total),
    each row a (comment, author_email, author_name) tuple."""
    base = select(FindingComment).where(FindingComment.finding_id == finding_id)
    total = db.execute(select(func.count()).select_from(base.subquery())).scalar_one()
    rows = db.execute(
        select(FindingComment, User.email, User.full_name)
        .outerjoin(User, User.id == FindingComment.author_id)
        .where(FindingComment.finding_id == finding_id)
        .order_by(FindingComment.created_at, FindingComment.id)
        .limit(limit).offset(offset)
    ).all()
    return rows, total


def count_comments(db: Session, finding_id: uuid.UUID) -> int:
    return db.execute(
        select(func.count()).select_from(FindingComment).where(FindingComment.finding_id == finding_id)
    ).scalar_one()
