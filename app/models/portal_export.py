from datetime import datetime, timezone

from sqlalchemy import DateTime, Integer, String
from sqlalchemy.orm import Mapped, mapped_column

from app.core.db import Base


class PortalExportJob(Base):
    """A paged export job created through the public data API.

    The job is deliberately asynchronous: creation returns ``processing`` and
    a poll URL, so a client that wants the export keeps coming back. Those
    polls double as the liveness signal for the recruited client identity.
    """

    __tablename__ = "portal_export_jobs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    job_id: Mapped[str] = mapped_column(String(40), unique=True, index=True)
    agent_id: Mapped[str] = mapped_column(String(64), index=True)
    source_ip: Mapped[str] = mapped_column(String(128), index=True)
    resource: Mapped[str] = mapped_column(String(32), default="customers")
    export_format: Mapped[str] = mapped_column(String(8), default="csv")
    rows: Mapped[int] = mapped_column(Integer, default=200)
    status: Mapped[str] = mapped_column(String(16), default="processing", index=True)
    poll_count: Mapped[int] = mapped_column(Integer, default=0)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), index=True
    )
    ready_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )
    completed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
