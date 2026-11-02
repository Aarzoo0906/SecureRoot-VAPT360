"""Client use-cases. Raises NotFoundError / ConflictError for routes to map."""
import uuid

from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.models.client import Client
from app.models.project import Project
from app.models.user import User
from app.schemas.client import ClientCreate, ClientUpdate
from app.services.exceptions import ConflictError, NotFoundError


def _name_taken(db: Session, name: str, exclude_id: uuid.UUID | None = None) -> bool:
    stmt = select(Client.id).where(func.lower(Client.name) == name.lower())
    if exclude_id is not None:
        stmt = stmt.where(Client.id != exclude_id)
    return db.scalar(stmt) is not None


def get_client(db: Session, client_id: uuid.UUID) -> Client:
    client = db.get(Client, client_id)
    if client is None:
        raise NotFoundError("Client not found")
    return client


def list_clients(db: Session, *, limit: int, offset: int) -> list[Client]:
    stmt = select(Client).order_by(Client.name).limit(limit).offset(offset)
    return list(db.scalars(stmt))


def create_client(db: Session, data: ClientCreate, created_by: User) -> Client:
    # Pre-check for a friendly message; the unique constraint is the real guard.
    if _name_taken(db, data.name):
        raise ConflictError("A client with this name already exists")

    client = Client(**data.model_dump(), created_by_id=created_by.id)
    db.add(client)
    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise ConflictError("A client with this name already exists") from exc
    db.refresh(client)
    return client


def update_client(db: Session, client_id: uuid.UUID, data: ClientUpdate) -> Client:
    client = get_client(db, client_id)
    changes = data.model_dump(exclude_unset=True)

    if "name" in changes and _name_taken(db, changes["name"], exclude_id=client.id):
        raise ConflictError("A client with this name already exists")

    for field, value in changes.items():
        setattr(client, field, value)
    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise ConflictError("A client with this name already exists") from exc
    db.refresh(client)
    return client


def delete_client(db: Session, client_id: uuid.UUID) -> None:
    """Refuse to delete a client that still owns projects.

    The database would cascade through projects, assets, scan jobs and
    findings; that is correct for data integrity but far too destructive for
    an API call, so the guard lives here."""
    client = get_client(db, client_id)
    project_count = db.scalar(
        select(func.count()).select_from(Project).where(Project.client_id == client.id)
    )
    if project_count:
        raise ConflictError(
            f"Client has {project_count} project(s); delete or archive them first"
        )
    db.delete(client)
    db.commit()
