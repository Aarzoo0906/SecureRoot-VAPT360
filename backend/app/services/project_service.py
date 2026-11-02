"""Project use-cases. Projects always belong to the client given in the URL."""
import uuid

from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.models.asset import Asset
from app.models.project import Project
from app.models.scan_job import ScanJob
from app.models.user import User
from app.schemas.project import ProjectCreate, ProjectUpdate
from app.services.client_service import get_client
from app.services.exceptions import ConflictError, NotFoundError


def _name_taken(
    db: Session, client_id: uuid.UUID, name: str, exclude_id: uuid.UUID | None = None
) -> bool:
    stmt = select(Project.id).where(
        Project.client_id == client_id, func.lower(Project.name) == name.lower()
    )
    if exclude_id is not None:
        stmt = stmt.where(Project.id != exclude_id)
    return db.scalar(stmt) is not None


def get_project(db: Session, project_id: uuid.UUID) -> Project:
    project = db.get(Project, project_id)
    if project is None:
        raise NotFoundError("Project not found")
    return project


def lock_project(db: Session, project_id: uuid.UUID) -> Project:
    """Load the project with a row lock (SELECT ... FOR UPDATE). Every
    authorization, scope and scan-job mutation takes this lock first, so the
    authorization check and the scan-job insert cannot interleave with a
    revocation or scope change for the same project."""
    project = db.scalar(select(Project).where(Project.id == project_id).with_for_update())
    if project is None:
        raise NotFoundError("Project not found")
    return project


def list_projects_for_client(
    db: Session, client_id: uuid.UUID, *, limit: int, offset: int
) -> list[Project]:
    get_client(db, client_id)  # 404 if the parent does not exist
    stmt = (
        select(Project)
        .where(Project.client_id == client_id)
        .order_by(Project.created_at.desc())
        .limit(limit)
        .offset(offset)
    )
    return list(db.scalars(stmt))


def create_project(
    db: Session, client_id: uuid.UUID, data: ProjectCreate, created_by: User
) -> Project:
    client = get_client(db, client_id)
    if _name_taken(db, client.id, data.name):
        raise ConflictError("A project with this name already exists for this client")

    project = Project(**data.model_dump(), client_id=client.id, created_by_id=created_by.id)
    db.add(project)
    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise ConflictError("A project with this name already exists for this client") from exc
    db.refresh(project)
    return project


def update_project(db: Session, project_id: uuid.UUID, data: ProjectUpdate) -> Project:
    project = get_project(db, project_id)
    changes = data.model_dump(exclude_unset=True)

    if "name" in changes and _name_taken(
        db, project.client_id, changes["name"], exclude_id=project.id
    ):
        raise ConflictError("A project with this name already exists for this client")

    # Date ordering across the stored and incoming values.
    start = changes.get("start_date", project.start_date)
    end = changes.get("end_date", project.end_date)
    if start is not None and end is not None and end < start:
        raise ConflictError("end_date must be on or after start_date")

    for field, value in changes.items():
        setattr(project, field, value)
    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise ConflictError("A project with this name already exists for this client") from exc
    db.refresh(project)
    return project


def delete_project(db: Session, project_id: uuid.UUID) -> None:
    """Refuse to delete a project with assets, scan history or authorization
    history. The database would cascade through authorizations, scope entries
    and approval snapshots, which is authorization evidence; the API refuses
    instead. Use status=archived to retire a project."""
    from app.models.authorization import Authorization  # local: avoids a model import cycle

    project = lock_project(db, project_id)  # serialise with authorization/scope writers
    asset_count = db.scalar(
        select(func.count()).select_from(Asset).where(Asset.project_id == project.id)
    )
    scan_count = db.scalar(
        select(func.count()).select_from(ScanJob).where(ScanJob.project_id == project.id)
    )
    authorization_count = db.scalar(
        select(func.count()).select_from(Authorization).where(Authorization.project_id == project.id)
    )
    if asset_count or scan_count or authorization_count:
        raise ConflictError(
            f"Project has {asset_count} asset(s), {scan_count} scan job(s) and "
            f"{authorization_count} authorization record(s); archive it instead of deleting"
        )
    db.delete(project)
    db.commit()
