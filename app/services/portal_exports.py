"""Asynchronous export jobs for the public data API.

Creation returns immediately with a poll URL; the job flips to ``ready`` after
a short delay. Status polls measure export activity only.
"""
from __future__ import annotations

import csv
import io
import json
import secrets
from datetime import datetime, timedelta, timezone

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models.portal_export import PortalExportJob
from app.services.counter_intel import poison_customers
from app.services.timefmt import as_utc

READY_DELAY_SECONDS = 6
JOB_TTL_MINUTES = 120
MAX_ROWS = 2000
MAX_JOBS_PER_AGENT_HOUR = 20


def _now() -> datetime:
    return datetime.now(timezone.utc)


def recent_job_count(db: Session, agent_id: str, *, hours: float = 1.0) -> int:
    cutoff = _now() - timedelta(hours=hours)
    stmt = (
        select(func.count())
        .select_from(PortalExportJob)
        .where(
            PortalExportJob.agent_id == agent_id,
            PortalExportJob.created_at >= cutoff,
        )
    )
    return int(db.scalar(stmt) or 0)


def create_job(
    db: Session,
    *,
    agent_id: str,
    source_ip: str,
    resource: str = "customers",
    export_format: str = "csv",
    rows: int = 200,
) -> PortalExportJob:
    fmt = "json" if str(export_format or "").strip().lower() == "json" else "csv"
    safe_rows = max(1, min(int(rows or 200), MAX_ROWS))
    now = _now()
    job = PortalExportJob(
        job_id=secrets.token_hex(10),
        agent_id=agent_id,
        source_ip=source_ip,
        resource=(resource or "customers")[:32],
        export_format=fmt,
        rows=safe_rows,
        status="processing",
        created_at=now,
        ready_at=now + timedelta(seconds=READY_DELAY_SECONDS),
    )
    db.add(job)
    db.commit()
    db.refresh(job)
    return job


def get_job(db: Session, job_id: str) -> PortalExportJob | None:
    return db.scalar(
        select(PortalExportJob).where(PortalExportJob.job_id == job_id)
    )


def sync_status(db: Session, job: PortalExportJob) -> PortalExportJob:
    """Flip ``processing`` to ``ready`` once the delay has elapsed."""
    now = _now()
    if job.status == "processing" and as_utc(job.ready_at) <= now:
        job.status = "ready"
        job.completed_at = now
        db.add(job)
        db.commit()
        db.refresh(job)
    return job


def is_expired(job: PortalExportJob) -> bool:
    created = as_utc(job.created_at)
    return created is not None and created < _now() - timedelta(minutes=JOB_TTL_MINUTES)


def record_poll(db: Session, job: PortalExportJob) -> None:
    job.poll_count = int(job.poll_count or 0) + 1
    db.add(job)
    db.commit()


def export_records(canary: str, job: PortalExportJob) -> list[dict]:
    """Watermarked rows for the requested window (10 rows per dataset page)."""
    rows: list[dict] = []
    page = 1
    while len(rows) < job.rows:
        rows.extend(poison_customers(canary or "anon", page))
        page += 1
    return rows[: job.rows]


def render_export(job: PortalExportJob, records: list[dict]) -> tuple[bytes, str]:
    if job.export_format == "json":
        body = json.dumps(
            {"job_id": job.job_id, "resource": job.resource, "records": records},
            ensure_ascii=False,
        ).encode("utf-8")
        return body, "application/json"
    buf = io.StringIO()
    if records:
        writer = csv.DictWriter(buf, fieldnames=list(records[0].keys()))
        writer.writeheader()
        writer.writerows(records)
    return buf.getvalue().encode("utf-8"), "text/csv; charset=utf-8"
