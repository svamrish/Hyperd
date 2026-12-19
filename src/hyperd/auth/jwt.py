from __future__ import annotations

from collections.abc import Sequence
import os

import jwt

from hyperd.auth.context import UserContext

DEFAULT_JWT_SECRET = "change-me-in-production"
JWT_SECRET = os.getenv("JWT_SECRET", DEFAULT_JWT_SECRET)
JWT_ALGORITHM = os.getenv("JWT_ALGORITHM", "HS256")


class AuthenticationError(Exception):
    """Raised when a bearer token cannot be decoded or lacks required identity claims."""


class JwtAuthenticator:
    """Framework-agnostic JWT verifier returning an immutable `UserContext`."""

    def __init__(
        self,
        *,
        secret: str | None = None,
        algorithms: Sequence[str] | None = None,
        default_roles: tuple[str, ...] = ("viewer",),
        subject_claim: str = "sub",
        tenant_claim: str = "tenant_id",
        roles_claim: str = "roles",
        attributes_claim: str = "attrs",
    ) -> None:
        self._secret = secret
        self._algorithms = tuple(algorithms) if algorithms is not None else None
        self._default_roles = default_roles
        self._subject_claim = subject_claim
        self._tenant_claim = tenant_claim
        self._roles_claim = roles_claim
        self._attributes_claim = attributes_claim

    def _resolve_secret(self) -> str:
        if self._secret is not None:
            return self._secret
        return os.getenv("JWT_SECRET", JWT_SECRET)

    def _resolve_algorithms(self) -> list[str]:
        if self._algorithms is not None:
            return list(self._algorithms)
        return [os.getenv("JWT_ALGORITHM", JWT_ALGORITHM)]

    def decode(self, token: str) -> UserContext:
        """Verify `token` and construct a `UserContext` from its claims."""
        try:
            claims = jwt.decode(
                token,
                self._resolve_secret(),
                algorithms=self._resolve_algorithms(),
            )
        except jwt.PyJWTError as exc:
            raise AuthenticationError(f"Invalid token: {exc}") from exc

        subject = claims.get(self._subject_claim)
        if not isinstance(subject, str) or not subject:
            raise AuthenticationError(
                f"Token missing required claim '{self._subject_claim}'."
            )

        tenant_id = claims.get(self._tenant_claim)
        if not isinstance(tenant_id, str) or not tenant_id:
            raise AuthenticationError(
                f"Token missing required claim '{self._tenant_claim}'."
            )

        raw_roles = claims.get(self._roles_claim)
        roles = tuple(raw_roles) if raw_roles is not None else self._default_roles

        raw_attrs = claims.get(self._attributes_claim)
        attributes = raw_attrs if isinstance(raw_attrs, dict) else {}

        try:
            return UserContext(
                user_id=subject,
                tenant_id=tenant_id,
                roles=roles,
                attributes=attributes,
            )
        except Exception as exc:
            raise AuthenticationError(f"Invalid identity claims: {exc}") from exc


def decode_jwt_token(
    token: str,
    *,
    secret: str | None = None,
    algorithms: Sequence[str] | None = None,
) -> UserContext:
    """Convenience helper that decodes a JWT into a `UserContext`."""
    return JwtAuthenticator(secret=secret, algorithms=algorithms).decode(token)
