from __future__ import annotations

from collections.abc import Callable

from fastapi import HTTPException, Security
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from hyperd.auth.context import UserContext
from hyperd.auth.jwt import AuthenticationError, JwtAuthenticator

security = HTTPBearer()


def make_jwt_dependency(
    authenticator: JwtAuthenticator | None = None,
) -> Callable[..., UserContext]:
    """Create a FastAPI dependency that validates Bearer JWTs into `UserContext`."""
    auth = authenticator or JwtAuthenticator()

    def _dependency(
        creds: HTTPAuthorizationCredentials = Security(security),
    ) -> UserContext:
        try:
            return auth.decode(creds.credentials)
        except AuthenticationError as exc:
            raise HTTPException(status_code=401, detail=str(exc)) from exc

    return _dependency


get_current_user = make_jwt_dependency()

__all__ = ["get_current_user", "make_jwt_dependency", "security"]
