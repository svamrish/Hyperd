use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

/// Immutable authenticated caller context used across `hyperd` governance layers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserContext {
    user_id: String,
    tenant_id: String,
    roles: Vec<String>,
    #[serde(default)]
    attributes: BTreeMap<String, String>,
}

impl UserContext {
    /// Construct a new caller context.
    pub fn new(
        user_id: impl Into<String>,
        tenant_id: impl Into<String>,
        roles: impl IntoIterator<Item = impl Into<String>>,
        attributes: BTreeMap<String, String>,
    ) -> Self {
        Self {
            user_id: user_id.into(),
            tenant_id: tenant_id.into(),
            roles: roles.into_iter().map(Into::into).collect(),
            attributes,
        }
    }

    pub fn user_id(&self) -> &str {
        &self.user_id
    }

    pub fn tenant_id(&self) -> &str {
        &self.tenant_id
    }

    pub fn roles(&self) -> &[String] {
        &self.roles
    }

    pub fn attributes(&self) -> &BTreeMap<String, String> {
        &self.attributes
    }

    /// Return `true` if the user holds at least one role in `allowed_roles` (fail-closed).
    pub fn has_any_role<S: AsRef<str>>(&self, allowed_roles: &[S]) -> bool {
        if allowed_roles.is_empty() {
            return false;
        }
        let user_roles: BTreeSet<&str> = self.roles.iter().map(String::as_str).collect();
        allowed_roles
            .iter()
            .any(|role| user_roles.contains(role.as_ref()))
    }

    /// Return `true` if the user holds every role in `required_roles` (fail-closed).
    pub fn has_all_roles<S: AsRef<str>>(&self, required_roles: &[S]) -> bool {
        if required_roles.is_empty() {
            return false;
        }
        let user_roles: BTreeSet<&str> = self.roles.iter().map(String::as_str).collect();
        required_roles
            .iter()
            .all(|role| user_roles.contains(role.as_ref()))
    }

    /// Resolve a named claim from core identity fields (`tenant_id`, `user_id`) or attributes.
    pub fn get_claim(&self, claim_name: &str) -> Option<&str> {
        match claim_name {
            "tenant_id" => Some(&self.tenant_id),
            "user_id" => Some(&self.user_id),
            other => self.attributes.get(other).map(String::as_str),
        }
    }
}
