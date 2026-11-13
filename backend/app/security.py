import hashlib
import hmac
import os
import secrets

from fastapi import Depends, Header, HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from .database import session
from .models import Endpoint


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def bearer(authorization: str | None = Header(default=None)) -> str:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(401, "Bearer token required")
    return authorization[7:]


def provision(token: str = Depends(bearer)) -> None:
    expected = os.environ.get("ENROLLMENT_TOKEN", "")
    if not expected or not hmac.compare_digest(token, expected):
        raise HTTPException(403, "Enrollment denied")


def agent(token: str = Depends(bearer), db: Session = Depends(session)) -> Endpoint:
    endpoint = db.scalar(
        select(Endpoint).where(Endpoint.token_hash == token_hash(token))
    )
    if endpoint is None:
        raise HTTPException(401, "Invalid agent credential")
    return endpoint


def analyst(token: str = Depends(bearer)) -> str:
    expected = os.environ.get("ANALYST_TOKEN", "")
    if not expected or not hmac.compare_digest(token, expected):
        raise HTTPException(401, "Invalid analyst credential")
    return "analyst"


def new_agent_token() -> str:
    return secrets.token_urlsafe(32)
