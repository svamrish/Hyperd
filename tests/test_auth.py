from __future__ import annotations

import time

from fastapi import Depends, FastAPI
import httpx
import jwt
import pytest

from hyperd.auth import (
    AuthenticationError,
    JWT_ALGORITHM,
    JWT_SECRET,
    JwtAuthenticator,
    UserContext,
    decode_jwt_token,
)
from hyperd.auth.fastapi import get_current_user, make_jwt_dependency

TEST_SECRET = "super-secret-test-signing-key-32-bytes-min"


def _make_token(
    payload: dict,
    *,
    secret: str = TEST_SECRET,
    algorithm: str = "HS256",
) -> str:
    return jwt.encode(payload, secret, algorithm=algorithm)


def test_user_context_role_and_claim_helpers() -> None:
    user = UserContext(
        user_id="u1",
        tenant_id="t1",
        roles=frozenset({"analyst", "viewer"}),  # type: ignore[arg-type]
        attributes={"region": "APAC"},
    )
    assert isinstance(user.roles, tuple)
    assert user.has_any_role(["admin", "analyst"]) is True
    assert user.has_any_role(["admin"]) is False
    assert user.has_any_role([]) is False

    assert user.has_all_roles(["analyst", "viewer"]) is True
    assert user.has_all_roles(["analyst", "admin"]) is False
    assert user.has_all_roles([]) is False

    assert user.get_claim("tenant_id") == "t1"
    assert user.get_claim("user_id") == "u1"
    assert user.get_claim("region") == "APAC"
    assert user.get_claim("missing") is None


def test_jwt_authenticator_valid_and_custom_claims() -> None:
    auth = JwtAuthenticator(
        secret=TEST_SECRET,
        algorithms=["HS256"],
        default_roles=("guest",),
        subject_claim="uid",
        tenant_claim="org",
        roles_claim="perms",
        attributes_claim="meta",
    )
    token = _make_token(
        {
            "uid": "user-42",
            "org": "acme",
            "meta": {"department": "finance"},
            "exp": int(time.time()) + 300,
        }
    )
    ctx = auth.decode(token)
    assert ctx == UserContext(
        user_id="user-42",
        tenant_id="acme",
        roles=("guest",),
        attributes={"department": "finance"},
    )

    standard = _make_token(
        {
            "sub": "u1",
            "tenant_id": "t1",
            "roles": ["admin"],
            "attrs": {"region": "EMEA"},
            "exp": int(time.time()) + 300,
        }
    )
    decoded = decode_jwt_token(standard, secret=TEST_SECRET)
    assert decoded.user_id == "u1"
    assert decoded.tenant_id == "t1"
    assert decoded.roles == ("admin",)
    assert decoded.attributes == {"region": "EMEA"}


def test_jwt_authenticator_rejects_invalid_expired_and_missing_claims() -> None:
    auth = JwtAuthenticator(secret=TEST_SECRET, algorithms=["HS256"])

    wrong_sig = _make_token(
        {"sub": "u1", "tenant_id": "t1", "exp": int(time.time()) + 300},
        secret="wrong-secret-key-that-is-32-bytes-long",
    )
    with pytest.raises(AuthenticationError, match="Invalid token"):
        auth.decode(wrong_sig)

    expired = _make_token(
        {"sub": "u1", "tenant_id": "t1", "exp": int(time.time()) - 10}
    )
    with pytest.raises(AuthenticationError, match="Invalid token"):
        auth.decode(expired)

    missing_sub = _make_token({"tenant_id": "t1", "exp": int(time.time()) + 300})
    with pytest.raises(AuthenticationError, match="sub"):
        auth.decode(missing_sub)

    missing_tenant = _make_token({"sub": "u1", "exp": int(time.time()) + 300})
    with pytest.raises(AuthenticationError, match="tenant_id"):
        auth.decode(missing_tenant)


@pytest.mark.asyncio
async def test_fastapi_jwt_dependencies() -> None:
    app = FastAPI()
    custom_dep = make_jwt_dependency(JwtAuthenticator(secret=TEST_SECRET))

    @app.get("/default")
    def default_route(user: UserContext = Depends(get_current_user)):
        return user.model_dump()

    @app.get("/custom")
    def custom_route(user: UserContext = Depends(custom_dep)):
        return user.model_dump()

    valid_custom = _make_token(
        {"sub": "alice", "tenant_id": "acme", "roles": ["admin"], "exp": int(time.time()) + 300},
        secret=TEST_SECRET,
    )
    valid_default = _make_token(
        {"sub": "bob", "tenant_id": "beta", "roles": ["viewer"], "exp": int(time.time()) + 300},
        secret=JWT_SECRET,
        algorithm=JWT_ALGORITHM,
    )

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        assert (await client.get("/custom")).status_code in (401, 403)
        assert (
            await client.get("/custom", headers={"Authorization": "Bearer not-a-jwt"})
        ).status_code == 401

        resp = await client.get(
            "/custom", headers={"Authorization": f"Bearer {valid_custom}"}
        )
        assert resp.status_code == 200
        assert resp.json()["user_id"] == "alice"
        assert resp.json()["tenant_id"] == "acme"

        resp_default = await client.get(
            "/default", headers={"Authorization": f"Bearer {valid_default}"}
        )
        assert resp_default.status_code == 200
        assert resp_default.json()["user_id"] == "bob"
