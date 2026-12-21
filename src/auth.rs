use crate::config::{Profile, Settings, private_dir, save, state_path};
use anyhow::{Context, Result, anyhow, ensure};
use axum::{
    Router,
    http::{HeaderMap, StatusCode, Uri},
    response::{Html, IntoResponse, Redirect},
    routing::get,
};
use openidconnect::{
    AccessTokenHash, AuthorizationCode, ClientId, CsrfToken, HttpRequest, HttpResponse, IssuerUrl,
    Nonce, OAuth2TokenResponse, PkceCodeChallenge, RedirectUrl, RefreshToken, Scope, TokenResponse,
    core::{
        CoreAuthPrompt, CoreAuthenticationFlow, CoreClient, CoreProviderMetadata, CoreTokenResponse,
    },
};
use reqwest::Url;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    fs, io,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{net::TcpListener, sync::oneshot};

const HOST: &str = "127.0.0.1:49167";
const REDIRECT: &str = "http://127.0.0.1:49167/callback";
const AUD: &str = "urn:zitadel:iam:org:project:id:zitadel:aud";

#[derive(Clone)]
pub struct Store {
    path: PathBuf,
    issuer: String,
    client: String,
}

#[derive(Serialize, Deserialize)]
struct Session {
    issuer: String,
    client_id: String,
    subject: String,
    access_token: String,
    refresh_token: Option<String>,
    expires_at: u64,
}

fn now() -> Result<u64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}

impl Store {
    pub fn new(name: &str, profile: &Profile) -> Result<Self> {
        Ok(Self {
            path: state_path(name)?,
            issuer: profile.issuer.clone(),
            client: profile.client_id.clone().context(
                "Register a native OIDC client and supply --client-id or client_id in config.toml",
            )?,
        })
    }
    async fn lock(&self) -> Result<fs::File> {
        private_dir(self.path.parent().context("No session directory")?)?;
        let f = fs::File::options()
            .create(true)
            .write(true)
            .truncate(false)
            .open(self.path.with_extension("lock"))?;
        tokio::time::timeout(Duration::from_secs(35), async {
            loop {
                match f.try_lock() {
                    Ok(()) => return Ok(f),
                    Err(fs::TryLockError::WouldBlock) => {
                        tokio::time::sleep(Duration::from_millis(100)).await
                    }
                    Err(fs::TryLockError::Error(e)) => return Err(e.into()),
                }
            }
        })
        .await
        .context("Session is locked")?
    }
    fn read(&self) -> Result<Option<Session>> {
        if !self.path.try_exists()? {
            return Ok(None);
        }
        let meta = fs::symlink_metadata(&self.path)?;
        ensure!(
            meta.is_file() && meta.len() < 131072,
            "Invalid session file"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            ensure!(
                meta.permissions().mode() & 0o077 == 0,
                "Session must be owner-only (chmod 600)"
            );
        }
        let s: Session = serde_json::from_slice(&fs::read(&self.path)?)
            .map_err(|_| anyhow!("Invalid session file"))?;
        ensure!(
            s.issuer == self.issuer && s.client_id == self.client,
            "Saved session belongs to a different issuer or client"
        );
        Ok(Some(s))
    }
    pub fn status(&self) -> Result<Value> {
        let Some(s) = self.read()? else {
            return Ok(json!({"logged_in":false}));
        };
        let expired = s.expires_at <= now()?;
        Ok(
            json!({"logged_in":!expired||s.refresh_token.is_some(),"subject":s.subject,"expires_at":s.expires_at,"expired":expired,"refreshable":s.refresh_token.is_some()}),
        )
    }
    pub async fn logout(&self) -> Result<()> {
        let _lock = self.lock().await?;
        if self.read()?.is_some() {
            fs::remove_file(&self.path)?;
        }
        Ok(())
    }
    pub async fn access(&self, force: bool) -> Result<String> {
        let _lock = self.lock().await?;
        let mut s = self
            .read()?
            .context("No browser session. Run zictl auth login")?;
        if force || s.expires_at <= now()? + 45 {
            let refresh = RefreshToken::new(
                s.refresh_token
                    .clone()
                    .context("Session expired. Run zictl auth login")?,
            );
            let transport = http(&self.issuer)?;
            let client = CoreClient::from_provider_metadata(
                discover(&self.issuer, &transport).await?,
                ClientId::new(self.client.clone()),
                None,
            );
            let r = client
                .exchange_refresh_token(&refresh)?
                .request_async(&transport)
                .await
                .map_err(|_| {
                    anyhow!("Token refresh failed. Check connectivity or run zictl auth login")
                })?;
            s.update(&r)?;
            save(&self.path, &serde_json::to_vec(&s)?)?;
        }
        Ok(s.access_token)
    }
}
impl Session {
    fn update(&mut self, response: &CoreTokenResponse) -> Result<()> {
        self.expires_at = now()?
            .checked_add(
                response
                    .expires_in()
                    .context("Missing access token lifetime")?
                    .as_secs(),
            )
            .context("Invalid token lifetime")?;
        self.access_token = response.access_token().secret().clone();
        if let Some(refresh) = response.refresh_token() {
            self.refresh_token = Some(refresh.secret().clone());
        }
        Ok(())
    }
}

// Pin all discovery, key and token requests to the configured HTTPS origin.
type HttpFuture =
    std::pin::Pin<Box<dyn std::future::Future<Output = io::Result<HttpResponse>> + Send>>;
fn http(issuer: &str) -> Result<impl Fn(HttpRequest) -> HttpFuture + use<>> {
    let http = reqwest::Client::builder()
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .timeout(Duration::from_secs(15))
        .build()?;
    let origin = issuer.to_owned();
    Ok(move |req: HttpRequest| -> HttpFuture {
        let http = http.clone();
        let origin = origin.clone();
        Box::pin(async move {
            let (parts, body) = req.into_parts();
            let url = Url::parse(&parts.uri.to_string()).map_err(io::Error::other)?;
            if url.origin().ascii_serialization() != origin {
                return Err(io::Error::other("Unexpected OIDC endpoint origin"));
            }
            let mut r = http
                .request(parts.method, url)
                .headers(parts.headers)
                .body(body)
                .send()
                .await
                .map_err(io::Error::other)?;
            let mut out = HttpResponse::new(Vec::new());
            *out.status_mut() = r.status();
            *out.headers_mut() = r.headers().clone();
            while let Some(bytes) = r.chunk().await.map_err(io::Error::other)? {
                if out.body().len() + bytes.len() > 2097152 {
                    return Err(io::Error::other("OIDC response too large"));
                }
                out.body_mut().extend_from_slice(&bytes);
            }
            Ok(out)
        })
    })
}
async fn discover<'a>(
    issuer: &str,
    transport: &'a impl openidconnect::AsyncHttpClient<'a>,
) -> Result<CoreProviderMetadata> {
    let metadata =
        CoreProviderMetadata::discover_async(IssuerUrl::new(issuer.to_owned())?, transport)
            .await
            .map_err(|_| anyhow!("OIDC discovery or signing key lookup failed for {issuer}"))?;
    ensure!(
        metadata
            .authorization_endpoint()
            .url()
            .origin()
            .ascii_serialization()
            == issuer,
        "Unexpected authorization endpoint origin"
    );
    Ok(metadata)
}

fn callback(uri: &Uri, expected: &str, issuer: &str) -> Option<Result<String>> {
    let fields =
        openidconnect::url::form_urlencoded::parse(uri.query()?.as_bytes()).collect::<Vec<_>>();
    let one = |name: &str| {
        let mut values = fields.iter().filter(|(k, _)| k == name);
        let (_, value) = values.next()?;
        if values.next().is_some() {
            return None;
        }
        Some(value.as_ref())
    };
    if one("state")? != expected {
        return None;
    }
    if fields.iter().any(|(k, _)| k == "iss") && one("iss")? != issuer {
        return None;
    }
    if fields.iter().any(|(k, _)| k == "error") {
        return Some(Err(anyhow!("Authorization was denied or cancelled")));
    }
    Some(Ok(one("code").filter(|c| !c.is_empty())?.to_owned()))
}

pub async fn login(settings: &mut Settings, p: &Profile, no_browser: bool) -> Result<()> {
    let store = Store::new(&settings.name, p)?;
    let transport = http(&p.issuer)?;
    let client = CoreClient::from_provider_metadata(
        discover(&p.issuer, &transport).await?,
        ClientId::new(store.client.clone()),
        None,
    )
    .set_redirect_uri(RedirectUrl::new(REDIRECT.to_owned())?);
    let (challenge, verifier) = PkceCodeChallenge::new_random_sha256();
    let (url, state, nonce) = client
        .authorize_url(
            CoreAuthenticationFlow::AuthorizationCode,
            CsrfToken::new_random,
            Nonce::new_random,
        )
        .add_scope(Scope::new("profile".into()))
        .add_scope(Scope::new("offline_access".into()))
        .add_scope(Scope::new(AUD.into()))
        .add_prompt(CoreAuthPrompt::Consent)
        .set_pkce_challenge(challenge)
        .url();
    let listener = TcpListener::bind(HOST)
        .await
        .context("Cannot bind callback at 127.0.0.1:49167. Close other login attempts")?;
    let (send, receive) = oneshot::channel::<(Result<String>, oneshot::Sender<bool>)>();
    let sender = Arc::new(Mutex::new(Some(send)));
    let issuer = p.issuer.clone();
    let approval_path = format!("/login/{}", CsrfToken::new_random().secret());
    let local = format!("http://{HOST}{approval_path}");
    let html = include_str!("approve.html")
        .replace("ISSUER", &p.issuer)
        .replace("PROFILE", &settings.name);
    let cancel = sender.clone();
    let approved = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let gate = approved.clone();
    const CSP: &str =
        "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'";
    type Choices = std::collections::HashMap<String, String>;
    let valid_host =
        |headers: &HeaderMap| headers.get("host").and_then(|h| h.to_str().ok()) == Some(HOST);
    let approve = get(move |headers: HeaderMap| async move {
        if !valid_host(&headers) {
            return StatusCode::BAD_REQUEST.into_response();
        }
        let protection = [
            ("cache-control", "no-store"),
            ("referrer-policy", "same-origin"),
            ("content-security-policy", CSP),
        ];
        (protection, Html(html)).into_response()
    })
    .post(
        move |headers: HeaderMap, axum::Form(data): axum::Form<Choices>| async move {
            let origin = headers.get("origin").and_then(|h| h.to_str().ok());
            if !valid_host(&headers) || origin != Some("http://127.0.0.1:49167") {
                return StatusCode::FORBIDDEN.into_response();
            }
            match data.get("choice").map(String::as_str) {
                Some("cancel") => {
                    if let Some(tx) = cancel.lock().ok().and_then(|mut t| t.take()) {
                        let error = Err(anyhow!("Login cancelled"));
                        let _ = tx.send((error, oneshot::channel::<bool>().0));
                    }
                    "Login cancelled. You can close this window.".into_response()
                }
                Some("allow") if !gate.swap(true, std::sync::atomic::Ordering::SeqCst) => {
                    let headers = [
                        ("cache-control", "no-store"),
                        ("referrer-policy", "no-referrer"),
                    ];
                    (headers, Redirect::to(url.as_str())).into_response()
                }
                _ => StatusCode::BAD_REQUEST.into_response(),
            }
        },
    );
    let router = Router::new().route(&approval_path, approve).route(
        "/callback",
        get(move |headers: HeaderMap, uri: Uri| {
            let sender = sender.clone();
            let result = approved
                .load(std::sync::atomic::Ordering::SeqCst)
                .then(|| callback(&uri, state.secret(), &issuer))
                .flatten();
            async move {
                let protection = [
                    ("cache-control", "no-store"),
                    ("referrer-policy", "no-referrer"),
                    ("content-security-policy", "default-src 'none'"),
                ];
                let bad = (
                    StatusCode::BAD_REQUEST,
                    protection,
                    "Invalid login callback. Return to the original browser window.",
                );
                if !valid_host(&headers) {
                    return bad;
                }
                let Some(result) = result else { return bad };
                let (notify, done) = oneshot::channel::<bool>();
                let Some(tx) = sender.lock().ok().and_then(|mut t| t.take()) else {
                    return bad;
                };
                if tx.send((result, notify)).is_err() {
                    return bad;
                }
                if done.await.unwrap_or(false) {
                    (
                        StatusCode::OK,
                        protection,
                        "Signed in to zictl. You can close this window.",
                    )
                } else {
                    (
                        StatusCode::BAD_REQUEST,
                        protection,
                        "Login failed. Check your terminal.",
                    )
                }
            }
        }),
    );
    let (stop, stopped) = oneshot::channel();
    let task = tokio::spawn(async move {
        axum::serve(listener, router)
            .with_graceful_shutdown(async {
                let _ = stopped.await;
            })
            .await
    });
    eprintln!(
        "Sign in at {} to authorize zictl for your existing ZITADEL permissions and offline access.",
        p.issuer
    );
    if no_browser || webbrowser::open(&local).is_err() {
        eprintln!("Open this URL on this computer:\n{local}");
    }
    let (code, notify) = tokio::time::timeout(Duration::from_secs(300), receive)
        .await
        .context("Login timed out after five minutes")??;
    let outcome: Result<()> = async {
        let tokens = client
            .exchange_code(AuthorizationCode::new(code?))?
            .set_pkce_verifier(verifier)
            .request_async(&transport)
            .await
            .map_err(|_| anyhow!("Authorization code exchange failed"))?;
        let id = tokens.id_token().context("Missing ID token")?;
        let validator = client.id_token_verifier().set_other_audience_verifier_fn(|a| {
            p.trusted_audiences.iter().any(|id| id == a.as_str())
        });
        let claims = id.claims(&validator, &nonce).map_err(|e| match e {
            openidconnect::ClaimsVerificationError::InvalidAudience(_) => {
                anyhow!("ID token audience mismatch. Verify client_id and trusted_audiences against your ZITADEL projects")
            }
            _ => anyhow!("ID token verification failed"),
        })?;
        let authorized = claims.authorized_party().map_or(
            claims.audiences().len() == 1,
            |party| party.as_str() == store.client,
        );
        ensure!(authorized, "Unexpected authorized party");
        if let Some(expected) = claims.access_token_hash() {
            let actual = AccessTokenHash::from_token(
                tokens.access_token(),
                id.signing_alg()?,
                id.signing_key(&validator)?,
            )?;
            ensure!(actual == *expected, "Access token hash mismatch");
        }
        let mut s = Session {
            issuer: p.issuer.clone(),
            client_id: store.client.clone(),
            subject: claims.subject().to_string(),
            expires_at: 0,
            access_token: String::new(),
            refresh_token: None,
        };
        s.update(&tokens)?;
        let _lock = store.lock().await?;
        if settings.current().is_none() {
            settings.add(p.clone())?;
        }
        save(&store.path, &serde_json::to_vec(&s)?)?;
        Ok(())
    }
    .await;
    let _ = notify.send(outcome.is_ok());
    let _ = stop.send(());
    let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_accept_unambiguous_callbacks() {
        let test = |query: &str| {
            callback(
                &format!("/callback?{query}").parse().unwrap(),
                "ok",
                "https://example.org",
            )
        };
        for query in [
            "code=x",
            "state=wrong&code=x",
            "state=ok&code=x&code=y",
            "state=ok&state=ok&code=x",
            "state=ok&code=x&iss=https://other.invalid",
            "state=ok&code=",
        ] {
            assert!(test(query).is_none());
        }
        assert!(test("state=ok&error=access_denied").unwrap().is_err());
        assert_eq!(
            test("state=ok&code=abc%2Bxyz&iss=https://example.org")
                .unwrap()
                .unwrap(),
            "abc+xyz"
        );
    }

    #[tokio::test]
    async fn browser_store_pins_issuer_and_client() {
        let d = tempfile::tempdir().unwrap();
        let s = Store {
            path: d.path().join("test.json"),
            issuer: "https://example.org".into(),
            client: "abc".into(),
        };
        let mut session = Session {
            issuer: s.issuer.clone(),
            client_id: s.client.clone(),
            access_token: "stored-access".into(),
            refresh_token: Some("stored-refresh".into()),
            expires_at: now().unwrap() + 500,
            subject: "person".into(),
        };
        save(&s.path, &serde_json::to_vec(&session).unwrap()).unwrap();
        assert_eq!(s.access(false).await.unwrap(), "stored-access");
        assert!(!s.status().unwrap().to_string().contains("stored-"));
        let mut other = s.clone();
        other.issuer = "https://attacker.invalid".into();
        assert!(other.access(false).await.is_err());
        other.issuer = s.issuer.clone();
        other.client = "different".into();
        assert!(other.read().is_err());
        session.expires_at = 0;
        session.refresh_token = None;
        save(&s.path, &serde_json::to_vec(&session).unwrap()).unwrap();
        assert!(s.access(false).await.is_err());
        s.logout().await.unwrap();
        assert_eq!(s.status().unwrap()["logged_in"], false);
    }
}
