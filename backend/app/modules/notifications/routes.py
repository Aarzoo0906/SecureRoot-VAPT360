"""Notification channels API. Mounted only while FEATURE_NOTIFICATIONS_ENABLED is true (module.py).

    GET    /notification-channels/meta               kinds, event keys, what the operator has configured
    GET    /notification-channels                    the organisation's channels
    POST   /notification-channels                    create
    PATCH  /notification-channels/{id}               change (kind is fixed)
    DELETE /notification-channels/{id}               remove
    POST   /notification-channels/{id}/test          send one test message now
    GET    /notification-channels/{id}/deliveries    the 20 most recent deliveries

Organisation administrators only, scoped to their own organisation (RLS enforces the same); another organisation's
channel is 404. Errors are fixed codes. No response carries a webhook URL, a token or a file path.
"""
from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, HTTPException, Response, status
from sqlalchemy.orm import Session

from app.api.deps import require_admin
from app.core import rate_limit
from app.db.session import get_db
from app.models.user import User
from app.modules.notifications import schemas as s
from app.modules.notifications import service

router = APIRouter(prefix="/notification-channels", tags=["notifications"])
TEST_SEND = rate_limit.Limit("notification-test", 10, 10 * 60)      # per administrator


def _http(exc: service.NotificationError) -> HTTPException:
    return HTTPException(exc.status, exc.code)


def _org(user: User) -> uuid.UUID:
    if user.organization_id is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "channel_not_found")
    return user.organization_id


@router.get("/meta", response_model=s.MetaOut)
def channel_meta(current_user: User = Depends(require_admin)):
    _org(current_user)
    return service.meta()


@router.get("", response_model=list[s.ChannelOut])
def list_channels(current_user: User = Depends(require_admin), db: Session = Depends(get_db)):
    return service.list_channels(db, _org(current_user))


@router.post("", response_model=s.ChannelOut, status_code=status.HTTP_201_CREATED)
def create_channel(payload: s.ChannelCreate, current_user: User = Depends(require_admin), db: Session = Depends(get_db)):
    _org(current_user)
    try:
        return service.create_channel(db, current_user, payload)
    except service.NotificationError as exc:
        raise _http(exc) from None


@router.patch("/{channel_id}", response_model=s.ChannelOut)
def update_channel(channel_id: uuid.UUID, payload: s.ChannelUpdate, current_user: User = Depends(require_admin),
                   db: Session = Depends(get_db)):
    _org(current_user)
    try:
        return service.update_channel(db, current_user, channel_id, payload)
    except service.NotificationError as exc:
        raise _http(exc) from None


@router.delete("/{channel_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_channel(channel_id: uuid.UUID, current_user: User = Depends(require_admin), db: Session = Depends(get_db)):
    _org(current_user)
    try:
        service.delete_channel(db, current_user, channel_id)
    except service.NotificationError as exc:
        raise _http(exc) from None
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post("/{channel_id}/test", response_model=s.TestResult)
def test_channel(channel_id: uuid.UUID, current_user: User = Depends(require_admin), db: Session = Depends(get_db)):
    _org(current_user)
    rate_limit.enforce(TEST_SEND, str(current_user.id))
    try:
        return service.send_test(db, current_user, channel_id)
    except service.NotificationError as exc:
        raise _http(exc) from None


@router.get("/{channel_id}/deliveries", response_model=list[s.DeliveryOut])
def channel_deliveries(channel_id: uuid.UUID, current_user: User = Depends(require_admin), db: Session = Depends(get_db)):
    _org(current_user)
    try:
        return service.list_deliveries(db, current_user, channel_id)
    except service.NotificationError as exc:
        raise _http(exc) from None
