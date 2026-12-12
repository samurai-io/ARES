from datetime import UTC, datetime

from fastapi import Cookie, Depends, HTTPException, Request, status
from sqlalchemy import select, text
from sqlalchemy.orm import Session

from ares_api.database import get_db
from ares_api.models import SessionToken, User
from ares_api.security import token_digest


def get_current_user(
    db: Session = Depends(get_db),
    session_cookie: str | None = Cookie(default=None, alias="ares_session"),
) -> User:
    if not session_cookie:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Sign in required")
    token = db.scalar(
        select(SessionToken).where(SessionToken.token_hash == token_digest(session_cookie))
    )
    expiry = (
        token.expires_at.replace(tzinfo=UTC)
        if token and token.expires_at.tzinfo is None
        else (token.expires_at if token else None)
    )
    if token is None or expiry <= datetime.now(UTC):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Session expired")
    user = db.get(User, token.user_id)
    if user is None or not user.is_active:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Account unavailable")
    if db.bind is not None and db.bind.dialect.name == "postgresql":
        db.execute(
            text("SELECT set_config('ares.tenant_id', :tenant_id, true)"),
            {"tenant_id": str(user.tenant_id)},
        )
    return user


def require_approved_user(user: User = Depends(get_current_user)) -> User:
    if user.approved_at is None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Account is awaiting administrator approval",
        )
    return user


def require_roles(*roles: str):
    def dependency(user: User = Depends(require_approved_user)) -> User:
        if user.role not in roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN, detail="Insufficient permissions"
            )
        return user

    return dependency


def require_csrf(request: Request) -> None:
    from ares_api.security import csrf_matches

    if not csrf_matches(request.cookies.get("ares_csrf"), request.headers.get("x-ares-csrf")):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="CSRF validation failed")


def check_rate_limit(identity: str, bucket: str, limit: int = 10, window: int = 300) -> None:
    from ares_api.cache import rate_limit

    try:
        allowed = rate_limit(f"ares:limit:{bucket}:{identity}", limit, window)
    except Exception as exc:
        raise HTTPException(
            status_code=503, detail="Authentication protection is unavailable"
        ) from exc
    if not allowed:
        raise HTTPException(status_code=429, detail="Too many attempts; try again later")
