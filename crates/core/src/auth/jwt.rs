use std::collections::{BTreeMap, HashSet};

use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode};
use serde_json::{Map, Value};
use thiserror::Error;

use crate::auth::UserContext;

/// Minimum HMAC secret length in bytes (RFC 7518 Section 3.2 for HS256).
pub const MIN_HS256_SECRET_LEN: usize = 32;

/// Errors produced when configuring or running [`JwtAuthenticator`].
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum AuthError {
    #[error("Invalid token: {0}")]
    InvalidToken(String),
    #[error("Token missing required claim '{0}'.")]
    MissingClaim(String),
    #[error("Invalid identity claims: {0}")]
    InvalidClaims(String),
    #[error("Invalid authenticator configuration: {0}")]
    Config(String),
}

/// JWT verifier returning an immutable [`UserContext`].
///
/// Each constructor locks validation to a single algorithm to prevent algorithm-confusion
/// attacks. No default signing secret is provided.
pub struct JwtAuthenticator {
    decoding_key: DecodingKey,
    algorithm: Algorithm,
    default_roles: Vec<String>,
    subject_claim: String,
    tenant_claim: String,
    roles_claim: String,
    attributes_claim: String,
    require_exp: bool,
    leeway_secs: u64,
    audience: Option<String>,
    issuer: Option<String>,
}

impl JwtAuthenticator {
    fn from_key(decoding_key: DecodingKey, algorithm: Algorithm) -> Self {
        Self {
            decoding_key,
            algorithm,
            default_roles: vec!["viewer".to_owned()],
            subject_claim: "sub".to_owned(),
            tenant_claim: "tenant_id".to_owned(),
            roles_claim: "roles".to_owned(),
            attributes_claim: "attrs".to_owned(),
            require_exp: true,
            leeway_secs: 30,
            audience: None,
            issuer: None,
        }
    }

    /// Build an HS256 authenticator from a shared secret (must be at least 32 bytes).
    pub fn hs256(secret: &[u8]) -> Result<Self, AuthError> {
        if secret.len() < MIN_HS256_SECRET_LEN {
            return Err(AuthError::Config(format!(
                "HS256 secret must be at least {MIN_HS256_SECRET_LEN} bytes (got {}).",
                secret.len()
            )));
        }
        Ok(Self::from_key(
            DecodingKey::from_secret(secret),
            Algorithm::HS256,
        ))
    }

    /// Build an RS256 authenticator from a PEM-encoded RSA public key.
    pub fn rs256_from_pem(pem: &[u8]) -> Result<Self, AuthError> {
        let key = DecodingKey::from_rsa_pem(pem)
            .map_err(|err| AuthError::Config(format!("Invalid RS256 PEM public key: {err}")))?;
        Ok(Self::from_key(key, Algorithm::RS256))
    }

    /// Build an ES256 authenticator from a PEM-encoded EC public key.
    pub fn es256_from_pem(pem: &[u8]) -> Result<Self, AuthError> {
        let key = DecodingKey::from_ec_pem(pem)
            .map_err(|err| AuthError::Config(format!("Invalid ES256 PEM public key: {err}")))?;
        Ok(Self::from_key(key, Algorithm::ES256))
    }

    pub fn default_roles(mut self, roles: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.default_roles = roles.into_iter().map(Into::into).collect();
        self
    }

    pub fn subject_claim(mut self, claim: impl Into<String>) -> Self {
        self.subject_claim = claim.into();
        self
    }

    pub fn tenant_claim(mut self, claim: impl Into<String>) -> Self {
        self.tenant_claim = claim.into();
        self
    }

    pub fn roles_claim(mut self, claim: impl Into<String>) -> Self {
        self.roles_claim = claim.into();
        self
    }

    pub fn attributes_claim(mut self, claim: impl Into<String>) -> Self {
        self.attributes_claim = claim.into();
        self
    }

    pub fn require_exp(mut self, require_exp: bool) -> Self {
        self.require_exp = require_exp;
        self
    }

    pub fn leeway_secs(mut self, leeway_secs: u64) -> Self {
        self.leeway_secs = leeway_secs;
        self
    }

    pub fn audience(mut self, audience: impl Into<String>) -> Self {
        self.audience = Some(audience.into());
        self
    }

    pub fn issuer(mut self, issuer: impl Into<String>) -> Self {
        self.issuer = Some(issuer.into());
        self
    }

    /// Verify `token` and construct a [`UserContext`] from its claims.
    pub fn decode(&self, token: &str) -> Result<UserContext, AuthError> {
        let mut validation = Validation::new(self.algorithm);
        validation.leeway = self.leeway_secs;
        validation.validate_exp = true;
        validation.validate_nbf = true;
        validation.required_spec_claims = if self.require_exp {
            HashSet::from(["exp".to_owned()])
        } else {
            HashSet::new()
        };

        if let Some(aud) = &self.audience {
            validation.set_audience(&[aud.as_str()]);
        } else {
            validation.validate_aud = false;
        }

        if let Some(iss) = &self.issuer {
            validation.set_issuer(&[iss.as_str()]);
        }

        let token_data = decode::<Map<String, Value>>(token, &self.decoding_key, &validation)
            .map_err(|err| AuthError::InvalidToken(err.to_string()))?;
        let claims = token_data.claims;

        let subject = extract_required_string(&claims, &self.subject_claim)?;
        let tenant_id = extract_required_string(&claims, &self.tenant_claim)?;
        let roles = extract_roles(&claims, &self.roles_claim, &self.default_roles)?;
        let attributes = extract_attributes(&claims, &self.attributes_claim)?;

        Ok(UserContext::new(subject, tenant_id, roles, attributes))
    }
}

fn extract_required_string(claims: &Map<String, Value>, claim: &str) -> Result<String, AuthError> {
    match claims.get(claim) {
        Some(Value::String(val)) if !val.is_empty() => Ok(val.clone()),
        _ => Err(AuthError::MissingClaim(claim.to_owned())),
    }
}

fn extract_roles(
    claims: &Map<String, Value>,
    claim: &str,
    default_roles: &[String],
) -> Result<Vec<String>, AuthError> {
    match claims.get(claim) {
        None | Some(Value::Null) => Ok(default_roles.to_vec()),
        Some(Value::String(role)) => Ok(vec![role.clone()]),
        Some(Value::Array(items)) => {
            let mut roles = Vec::with_capacity(items.len());
            for item in items {
                match item {
                    Value::String(role) => roles.push(role.clone()),
                    _ => {
                        return Err(AuthError::InvalidClaims(format!(
                            "Claim '{claim}' array elements must be strings."
                        )));
                    }
                }
            }
            Ok(roles)
        }
        Some(_) => Err(AuthError::InvalidClaims(format!(
            "Claim '{claim}' must be a string or array of strings."
        ))),
    }
}

fn extract_attributes(
    claims: &Map<String, Value>,
    claim: &str,
) -> Result<BTreeMap<String, String>, AuthError> {
    match claims.get(claim) {
        Some(Value::Object(map)) => {
            let mut attrs = BTreeMap::new();
            for (k, v) in map {
                match v {
                    Value::String(s) => {
                        attrs.insert(k.clone(), s.clone());
                    }
                    _ => {
                        return Err(AuthError::InvalidClaims(format!(
                            "Attribute '{claim}.{k}' must be a string."
                        )));
                    }
                }
            }
            Ok(attrs)
        }
        _ => Ok(BTreeMap::new()),
    }
}
