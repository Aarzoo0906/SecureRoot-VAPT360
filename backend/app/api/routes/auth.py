from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from app.api.deps import get_current_user
from app.core import rate_limit
from app.core.config import get_settings
from app.db.session import get_db
from app.models.user import User
from app.schemas.auth import LoginRequest, PasswordChangeRequest, RegisterRequest, TokenResponse
from app.schemas.organization import (
    InvitationAccept, InvitationPreview, PasswordResetConfirm, PasswordResetRequest, PasswordResetRequested, TokenBody,
)
from app.schemas.user import CurrentUserResponse, UserResponse
from app.services import auth_service, identity_service
from app.services.exceptions import ConflictError, NotFoundError, PermissionDenied

_bearer = HTTPBearer(auto_error=False)
# Custom header required on the cookie-authenticated endpoint: a cross-site
# form or image cannot set it and CORS refuses it from foreign origins, so
# together with SameSite=Strict it is the CSRF protection for the cookie.
CSRF_HEADER = "X-VAPT360-Request"


def _set_refresh_cookie(response: Response, raw: str, expires) -> None:
    s = get_settings()
    response.set_cookie(
        s.refresh_cookie_name, raw, expires=expires, httponly=True, samesite="strict",
        secure=s.app_env != "development", path="/api/v1/auth",
    )


def _clear_refresh_cookie(response: Response) -> None:
    s = get_settings()
    response.delete_cookie(s.refresh_cookie_name, path="/api/v1/auth", httponly=True, samesite="strict",
                           secure=s.app_env != "development")


def _require_csrf_header(request: Request) -> None:
    if request.headers.get(CSRF_HEADER) != "1":
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Missing request header")

router = APIRouter(prefix="/auth", tags=["auth"])


@router.get("/registration")
def registration_status() -> dict[str, bool]:
    """Public: whether self-registration is open, so the sign-up page can say
    so up front instead of failing on submit. Reveals one boolean only."""
    return {"enabled": get_settings().allow_public_registration}


@router.post("/register", response_model=UserResponse, status_code=status.HTTP_201_CREATED)
def register(payload: RegisterRequest, request: Request, db: Session = Depends(get_db)) -> User:
    """Create an analyst account. Admin accounts cannot be created here; see
    the `create-admin` CLI command."""
    if not get_settings().allow_public_registration:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Public registration is disabled",
        )
    rate_limit.enforce(rate_limit.REGISTER_PER_IP, rate_limit.client_ip(request))
    try:
        return auth_service.register_user(
            db,
            email=payload.email,
            full_name=payload.full_name,
            password=payload.password,
        )
    except auth_service.EmailAlreadyRegistered:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An account with this email already exists",
        ) from None


@router.post("/login", response_model=TokenResponse)
def login(payload: LoginRequest, request: Request, response: Response, db: Session = Depends(get_db)) -> TokenResponse:
    # Day 28: failures per (IP, hashed account) + an overall per-IP ceiling.
    # Checked before the password is evaluated, so a locked pair learns nothing.
    ip = rate_limit.client_ip(request)
    pair = f"{ip}|{rate_limit.account_key(str(payload.email))}"
    if rate_limit.enabled():
        retry = rate_limit.limiter.retry_after(rate_limit.LOGIN_FAILURES, pair)
        if retry is not None:
            raise rate_limit.too_many(retry)
        rate_limit.enforce(rate_limit.LOGIN_PER_IP, ip)
    try:
        user = auth_service.authenticate_user(
            db, email=payload.email, password=payload.password
        )
    except auth_service.InvalidCredentials:
        if rate_limit.enabled():
            rate_limit.limiter.record(rate_limit.LOGIN_FAILURES, pair)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect email or password",
            headers={"WWW-Authenticate": "Bearer"},
        ) from None
    except auth_service.InactiveUser:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Account is inactive",
        ) from None
    if rate_limit.enabled():
        rate_limit.limiter.clear(rate_limit.LOGIN_FAILURES, pair)  # a success resets the pair's failures
    if user.organization_id is not None:
        from app.models.organization import Organization, OrganizationStatus
        org = db.get(Organization, user.organization_id)
        if org is None or org.status is not OrganizationStatus.ACTIVE:
            raise HTTPException(status.HTTP_403_FORBIDDEN, "Organisation is suspended")
    # Session handle for silent renewal (httpOnly cookie; 2026-11-23).
    raw, expires = identity_service.issue_refresh_token(db, user)
    db.commit()
    _set_refresh_cookie(response, raw, expires)
    return auth_service.issue_token(user)


@router.post("/refresh", response_model=TokenResponse)
def refresh(request: Request, response: Response, db: Session = Depends(get_db)) -> TokenResponse:
    """New access token from the refresh cookie; the cookie is rotated. A
    reused (stolen) refresh token ends the whole session family."""
    _require_csrf_header(request)
    rate_limit.enforce(rate_limit.TOKEN_REFRESH, rate_limit.client_ip(request))
    raw = request.cookies.get(get_settings().refresh_cookie_name)
    if not raw:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Session expired")
    try:
        user, new_raw, expires = identity_service.rotate_refresh_token(db, raw)
    except PermissionDenied as exc:
        _clear_refresh_cookie(response)
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, exc.detail) from None
    _set_refresh_cookie(response, new_raw, expires)
    return auth_service.issue_token(user)


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
def logout(request: Request, response: Response,
           credentials: HTTPAuthorizationCredentials | None = Depends(_bearer),
           current_user: User = Depends(get_current_user), db: Session = Depends(get_db)) -> Response:
    """Revoke the presented access token (by its jti) and the refresh session."""
    from app.core.security import decode_access_token
    from app.services import audit_service
    payload = decode_access_token(credentials.credentials) if credentials else {}
    identity_service.revoke_access_token(db, current_user, payload.get("jti"), payload.get("exp"))
    identity_service.revoke_refresh_token(db, request.cookies.get(get_settings().refresh_cookie_name))
    audit_service.record(db, "user.logout", outcome="success", detail="signed out", actor=current_user, metadata={})
    db.commit()
    response.status_code = status.HTTP_204_NO_CONTENT
    _clear_refresh_cookie(response)
    return response


@router.post("/password-reset/request", response_model=PasswordResetRequested, status_code=status.HTTP_202_ACCEPTED)
def password_reset_request(payload: PasswordResetRequest, request: Request, db: Session = Depends(get_db)):
    """Always 202 with the same body, whether or not the account exists."""
    rate_limit.enforce(rate_limit.PASSWORD_RESET, rate_limit.client_ip(request))
    delivery = identity_service.request_password_reset(db, payload.email)
    return PasswordResetRequested(dev_reset_url=delivery.dev_link if delivery else None)


@router.post("/password-reset/confirm", status_code=status.HTTP_204_NO_CONTENT)
def password_reset_confirm(payload: PasswordResetConfirm, request: Request, db: Session = Depends(get_db)) -> Response:
    rate_limit.enforce(rate_limit.PASSWORD_RESET, rate_limit.client_ip(request))
    try:
        identity_service.confirm_password_reset(db, payload.token, payload.new_password)
    except NotFoundError as exc:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, exc.detail) from None
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post("/invitations/preview", response_model=InvitationPreview)
def invitation_preview(payload: TokenBody, request: Request, db: Session = Depends(get_db)):
    """Token in the body (never in a URL that reaches access logs)."""
    rate_limit.enforce(rate_limit.INVITE_ACCEPT, rate_limit.client_ip(request))
    try:
        inv, org = identity_service.preview_invitation(db, payload.token)
    except NotFoundError as exc:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, exc.detail) from None
    return InvitationPreview(organization_name=org.name, email=inv.email, role=inv.role, expires_at=inv.expires_at)


@router.post("/invitations/accept", response_model=UserResponse, status_code=status.HTTP_201_CREATED)
def invitation_accept(payload: InvitationAccept, request: Request, db: Session = Depends(get_db)) -> User:
    rate_limit.enforce(rate_limit.INVITE_ACCEPT, rate_limit.client_ip(request))
    try:
        return identity_service.accept_invitation(db, payload.token, full_name=payload.full_name, password=payload.password)
    except NotFoundError as exc:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, exc.detail) from None
    except ConflictError as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, exc.detail) from None


@router.post("/change-password", response_model=TokenResponse)
def change_password(
    payload: PasswordChangeRequest,
    response: Response,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> TokenResponse:
    """The signed-in user changes their own password (current one required).
    Attempts are limited per user; wrong current passwords count. Every
    existing session ends; the caller receives a fresh token."""
    rate_limit.enforce(rate_limit.PASSWORD_CHANGE, str(current_user.id))
    try:
        auth_service.change_password(
            db, current_user, current_password=payload.current_password, new_password=payload.new_password
        )
    except auth_service.InvalidCredentials:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="The current password is incorrect") from None
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from None
    identity_service.revoke_all_sessions(db, current_user)   # other devices' refresh sessions end too
    raw, expires = identity_service.issue_refresh_token(db, current_user)   # this device keeps a fresh session
    db.commit()
    db.refresh(current_user)
    _set_refresh_cookie(response, raw, expires)
    return auth_service.issue_token(current_user)


@router.get("/me", response_model=CurrentUserResponse)
def me(current_user: User = Depends(get_current_user)) -> User:
    return current_user
