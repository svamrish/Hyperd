use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};

use hyperd_core::auth::{AuthError, JwtAuthenticator, UserContext};
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use serde_json::{Value, json};

const TEST_SECRET: &[u8] = b"super-secret-test-signing-key-32-bytes-min";

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock after epoch")
        .as_secs()
}

fn make_token(payload: Value, secret: &[u8]) -> String {
    encode(
        &Header::new(Algorithm::HS256),
        &payload,
        &EncodingKey::from_secret(secret),
    )
    .expect("encode test jwt")
}

#[test]
fn user_context_role_and_claim_helpers() {
    let mut attrs = BTreeMap::new();
    attrs.insert("region".to_owned(), "APAC".to_owned());
    let user = UserContext::new("u1", "t1", ["analyst", "viewer"], attrs);

    assert!(user.has_any_role(&["admin", "analyst"]));
    assert!(!user.has_any_role(&["admin"]));
    assert!(!user.has_any_role(&[] as &[&str]));

    assert!(user.has_all_roles(&["analyst", "viewer"]));
    assert!(!user.has_all_roles(&["analyst", "admin"]));
    assert!(!user.has_all_roles(&[] as &[&str]));

    assert_eq!(user.get_claim("tenant_id"), Some("t1"));
    assert_eq!(user.get_claim("user_id"), Some("u1"));
    assert_eq!(user.get_claim("region"), Some("APAC"));
    assert_eq!(user.get_claim("missing"), None);
}

#[test]
fn jwt_authenticator_valid_and_custom_claims() {
    let auth = JwtAuthenticator::hs256(TEST_SECRET)
        .expect("valid secret")
        .default_roles(["guest"])
        .subject_claim("uid")
        .tenant_claim("org")
        .roles_claim("perms")
        .attributes_claim("meta");

    let token = make_token(
        json!({
            "uid": "user-42",
            "org": "acme",
            "meta": {"department": "finance"},
            "exp": now_secs() + 300,
        }),
        TEST_SECRET,
    );
    let ctx = auth.decode(&token).expect("decode custom token");
    let mut expected_attrs = BTreeMap::new();
    expected_attrs.insert("department".to_owned(), "finance".to_owned());
    assert_eq!(
        ctx,
        UserContext::new("user-42", "acme", ["guest"], expected_attrs)
    );

    let standard_auth = JwtAuthenticator::hs256(TEST_SECRET).expect("valid secret");
    let standard = make_token(
        json!({
            "sub": "u1",
            "tenant_id": "t1",
            "roles": ["admin"],
            "attrs": {"region": "EMEA"},
            "exp": now_secs() + 300,
        }),
        TEST_SECRET,
    );
    let decoded = standard_auth.decode(&standard).expect("decode standard");
    assert_eq!(decoded.user_id(), "u1");
    assert_eq!(decoded.tenant_id(), "t1");
    assert_eq!(decoded.roles(), &["admin".to_owned()]);
    assert_eq!(decoded.get_claim("region"), Some("EMEA"));
}

#[test]
fn jwt_authenticator_rejects_invalid_expired_and_missing_claims() {
    let auth = JwtAuthenticator::hs256(TEST_SECRET).expect("valid secret");

    let wrong_sig = make_token(
        json!({"sub": "u1", "tenant_id": "t1", "exp": now_secs() + 300}),
        b"wrong-secret-key-that-is-32-bytes-long",
    );
    let err = auth.decode(&wrong_sig).expect_err("wrong sig must fail");
    assert!(matches!(err, AuthError::InvalidToken(_)));
    assert!(err.to_string().starts_with("Invalid token: "));

    let expired = make_token(
        json!({"sub": "u1", "tenant_id": "t1", "exp": now_secs().saturating_sub(120)}),
        TEST_SECRET,
    );
    let err = auth.decode(&expired).expect_err("expired must fail");
    assert!(matches!(err, AuthError::InvalidToken(_)));
    assert!(err.to_string().starts_with("Invalid token: "));

    let missing_sub = make_token(
        json!({"tenant_id": "t1", "exp": now_secs() + 300}),
        TEST_SECRET,
    );
    let err = auth
        .decode(&missing_sub)
        .expect_err("missing sub must fail");
    assert!(matches!(err, AuthError::MissingClaim(ref c) if c == "sub"));
    assert!(err.to_string().contains("sub"));

    let missing_tenant = make_token(json!({"sub": "u1", "exp": now_secs() + 300}), TEST_SECRET);
    let err = auth
        .decode(&missing_tenant)
        .expect_err("missing tenant must fail");
    assert!(matches!(err, AuthError::MissingClaim(ref c) if c == "tenant_id"));
    assert!(err.to_string().contains("tenant_id"));
}

#[test]
fn jwt_authenticator_exp_requirement_and_secret_and_claim_validation() {
    // Reject secrets shorter than 32 bytes
    let short_err = JwtAuthenticator::hs256(b"too-short")
        .err()
        .expect("short secret must fail");
    assert!(matches!(short_err, AuthError::Config(_)));

    // Reject invalid PEM keys
    let bad_rsa = JwtAuthenticator::rs256_from_pem(b"not a pem")
        .err()
        .expect("bad rsa pem");
    assert!(matches!(bad_rsa, AuthError::Config(_)));
    let bad_ec = JwtAuthenticator::es256_from_pem(b"not a pem")
        .err()
        .expect("bad ec pem");
    assert!(matches!(bad_ec, AuthError::Config(_)));

    // Missing `exp` rejected by default, accepted with require_exp(false)
    let no_exp = make_token(json!({"sub": "u1", "tenant_id": "t1"}), TEST_SECRET);
    let strict = JwtAuthenticator::hs256(TEST_SECRET).expect("valid secret");
    assert!(matches!(
        strict.decode(&no_exp),
        Err(AuthError::InvalidToken(_))
    ));
    let relaxed = JwtAuthenticator::hs256(TEST_SECRET)
        .expect("valid secret")
        .require_exp(false);
    let ctx = relaxed.decode(&no_exp).expect("allow missing exp");
    assert_eq!(ctx.user_id(), "u1");
    assert_eq!(ctx.roles(), &["viewer".to_owned()]);

    // Non-string attribute value rejected
    let bad_attr = make_token(
        json!({
            "sub": "u1",
            "tenant_id": "t1",
            "attrs": {"count": 42},
            "exp": now_secs() + 300,
        }),
        TEST_SECRET,
    );
    assert!(matches!(
        strict.decode(&bad_attr),
        Err(AuthError::InvalidClaims(_))
    ));
}
