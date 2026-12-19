from __future__ import annotations

from collections.abc import Collection

from pydantic import BaseModel, Field


class UserContext(BaseModel, frozen=True):
    """Immutable authenticated caller context used across hyperd governance layers."""

    user_id: str
    tenant_id: str
    roles: tuple[str, ...]
    attributes: dict[str, str] = Field(default_factory=dict)

    def has_any_role(self, allowed_roles: Collection[str]) -> bool:
        """Return True if the user holds at least one role in `allowed_roles` (fail-closed)."""
        if not allowed_roles:
            return False
        return bool(set(self.roles) & set(allowed_roles))

    def has_all_roles(self, required_roles: Collection[str]) -> bool:
        """Return True if the user holds every role in `required_roles` (fail-closed)."""
        if not required_roles:
            return False
        return set(required_roles).issubset(set(self.roles))

    def get_claim(self, claim_name: str) -> str | None:
        """Resolve a named claim from core identity fields or custom attributes."""
        if claim_name == "tenant_id":
            return self.tenant_id
        if claim_name == "user_id":
            return self.user_id
        return self.attributes.get(claim_name)
