//! Helpers for the hosted, per-user-token MCP mode.
use crate::api::Api;
use anyhow::Result;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    time::{Duration, Instant},
};
use tokio::sync::Mutex;

pub const PROTECTED_RESOURCE_PATH: &str = "/.well-known/oauth-protected-resource";
/// ZITADEL only accepts a token on its own management APIs when the token carries this audience scope.
pub const ZITADEL_API_SCOPE: &str = "urn:zitadel:iam:org:project:id:zitadel:aud";

/// Caches successful userinfo lookups by SHA-256 of the token. Failures are never cached.
pub struct TokenCache {
    ttl: Duration,
    entries: Mutex<HashMap<[u8; 32], (String, Instant)>>,
}

impl TokenCache {
    pub fn new(ttl: Duration) -> Self {
        Self {
            ttl,
            entries: Mutex::new(HashMap::new()),
        }
    }

    pub async fn subject(&self, api: &Api, token: &str) -> Result<String> {
        let key: [u8; 32] = Sha256::digest(token.as_bytes()).into();
        {
            let mut entries = self.entries.lock().await;
            let now = Instant::now();
            entries.retain(|_, (_, at)| now.duration_since(*at) < self.ttl);
            if let Some((subject, _)) = entries.get(&key) {
                return Ok(subject.clone());
            }
        }
        let subject = api.userinfo_subject(token).await?;
        self.entries
            .lock()
            .await
            .insert(key, (subject.clone(), Instant::now()));
        Ok(subject)
    }
}

pub fn protected_resource(public_url: &str, issuer: &str) -> Value {
    json!({
        "resource": format!("{public_url}/mcp"),
        "authorization_servers": [issuer],
        "bearer_methods_supported": ["header"],
        "scopes_supported": ["openid", "profile", "offline_access", ZITADEL_API_SCOPE]
    })
}

pub fn www_authenticate(public_url: &str) -> String {
    format!("Bearer resource_metadata=\"{public_url}{PROTECTED_RESOURCE_PATH}\"")
}

/// Extracts the token from an `Authorization` value. RFC 9110 makes the scheme
/// case-insensitive, and RFC 6750 allows one or more spaces before the token.
pub fn bearer_token(value: &str) -> Option<&str> {
    let (scheme, rest) = value.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    let token = rest.trim_start_matches(' ');
    (!token.is_empty()).then_some(token)
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{header, method, path},
    };

    async fn api_for(server: &MockServer) -> Api {
        let mut api = Api::new("https://test.invalid", Some("123".into()), None).unwrap();
        api.issuer = server.uri();
        api
    }

    #[test]
    fn protected_resource_has_expected_shape() {
        let value = protected_resource(
            "https://zictl-mcp.hatchtech.dev",
            "https://id.hatchtech.dev",
        );
        assert_eq!(value["resource"], "https://zictl-mcp.hatchtech.dev/mcp");
        assert_eq!(
            value["authorization_servers"],
            json!(["https://id.hatchtech.dev"])
        );
        assert_eq!(value["bearer_methods_supported"], json!(["header"]));
        assert!(
            value["scopes_supported"]
                .as_array()
                .unwrap()
                .iter()
                .any(|s| s == ZITADEL_API_SCOPE)
        );
        assert_eq!(
            www_authenticate("https://zictl-mcp.hatchtech.dev"),
            "Bearer resource_metadata=\"https://zictl-mcp.hatchtech.dev/.well-known/oauth-protected-resource\""
        );
    }

    #[tokio::test]
    async fn successful_lookup_is_cached_within_ttl() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/oidc/v1/userinfo"))
            .and(header("authorization", "Bearer token-a"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"sub": "user-a"})))
            .expect(1)
            .mount(&server)
            .await;
        let api = api_for(&server).await;
        let cache = TokenCache::new(Duration::from_secs(60));
        assert_eq!(cache.subject(&api, "token-a").await.unwrap(), "user-a");
        assert_eq!(cache.subject(&api, "token-a").await.unwrap(), "user-a");
    }

    #[tokio::test]
    async fn cached_lookup_expires_after_ttl() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/oidc/v1/userinfo"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"sub": "user-a"})))
            .expect(2)
            .mount(&server)
            .await;
        let api = api_for(&server).await;
        let cache = TokenCache::new(Duration::from_millis(50));
        cache.subject(&api, "token-a").await.unwrap();
        tokio::time::sleep(Duration::from_millis(80)).await;
        cache.subject(&api, "token-a").await.unwrap();
    }

    #[tokio::test]
    async fn rejected_tokens_are_not_cached() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/oidc/v1/userinfo"))
            .respond_with(ResponseTemplate::new(401))
            .expect(2)
            .mount(&server)
            .await;
        let api = api_for(&server).await;
        let cache = TokenCache::new(Duration::from_secs(60));
        assert!(cache.subject(&api, "revoked").await.is_err());
        assert!(cache.subject(&api, "revoked").await.is_err());
    }

    #[tokio::test]
    async fn each_token_is_verified_with_its_own_value() {
        let server = MockServer::start().await;
        for (token, sub) in [("token-a", "user-a"), ("token-b", "user-b")] {
            Mock::given(method("GET"))
                .and(path("/oidc/v1/userinfo"))
                .and(header("authorization", format!("Bearer {token}").as_str()))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({"sub": sub})))
                .mount(&server)
                .await;
        }
        let api = api_for(&server).await;
        let cache = TokenCache::new(Duration::from_secs(60));
        assert_eq!(cache.subject(&api, "token-a").await.unwrap(), "user-a");
        assert_eq!(cache.subject(&api, "token-b").await.unwrap(), "user-b");
    }

    #[test]
    fn bearer_scheme_is_case_insensitive_and_space_tolerant() {
        assert_eq!(bearer_token("Bearer token-a"), Some("token-a"));
        assert_eq!(bearer_token("bearer token-a"), Some("token-a"));
        assert_eq!(bearer_token("BEARER token-a"), Some("token-a"));
        assert_eq!(bearer_token("Bearer  token-a"), Some("token-a"));
        assert_eq!(bearer_token("Bearer "), None);
        assert_eq!(bearer_token("Bearer"), None);
        assert_eq!(bearer_token("Basic dXNlcjpwYXNz"), None);
        assert_eq!(bearer_token("Bearertoken-a"), None);
    }

    #[test]
    fn request_token_rejects_invalid_characters() {
        let api = Api::new("https://test.invalid", None, None).unwrap();
        assert!(api.for_request_token("bad token with space").is_err());
        assert!(api.for_request_token("").is_err());
        assert!(api.for_request_token("good-token_123").is_ok());
    }
}
