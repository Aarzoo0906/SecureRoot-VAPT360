"""Analyst comments on findings (Day 24).

Append-only: the application inserts rows and never updates or deletes them,
so a note cannot be silently overwritten. A correction is a new comment. The
body is plain text, never HTML: it is validated and stored as typed (after
whitespace normalisation and secret redaction) and rendered as text by the UI.

`author_id` becomes NULL if the user is later removed; the comment and its
timestamp survive. Deleting the finding removes its comments with it.
"""
import uuid
from datetime import datetime
from typing import TYPE_CHECKING

from sqlalchemy import CheckConstraint, DateTime, ForeignKey, Text, func
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base, UUIDPrimaryKeyMixin

if TYPE_CHECKING:
    from app.models.finding import Finding
    from app.models.user import User

MAX_COMMENT_LENGTH = 4000


class FindingComment(UUIDPrimaryKeyMixin, Base):
    __tablename__ = "finding_comments"
    __table_args__ = (
        CheckConstraint(
            f"char_length(body) >= 1 AND char_length(body) <= {MAX_COMMENT_LENGTH}", name="body_length"
        ),
    )

    finding_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("findings.id", ondelete="CASCADE"), nullable=False, index=True
    )
    author_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), index=True
    )
    body: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), index=True
    )

    finding: Mapped["Finding"] = relationship()
    author: Mapped["User | None"] = relationship(foreign_keys=[author_id])

    def __repr__(self) -> str:
        return f"<FindingComment finding={self.finding_id}>"
