use crate::catalog::{Inputs, Mode, Operation, validate_id};
use anyhow::{Context, Result, bail, ensure};
use reqwest::{Client, Method, Url, header::HeaderValue};
use serde_json::{Value, json};
use std::{
    fs::{File, OpenOptions},
    io::{Read, Write},
    path::Path,
    time::Duration,
};

fn bearer(token: &str) -> Result<HeaderValue> {
    ensure!(
        !token.is_empty() && token.len() <= 16384 && token.bytes().all(|c| c.is_ascii_graphic()),
        "Invalid access token"
    );
    let mut value = HeaderValue::from_str(&format!("Bearer {token}"))?;
    value.set_sensitive(true);
    Ok(value)
}

#[derive(Clone)]
pub struct Api {
    client: Client,
    pub issuer: String,
    pub org: Option<String>,
    token: Option<HeaderValue>,
    pub browser: Option<crate::auth::Store>,
}

pub fn load_token(path: Option<&str>) -> Result<Option<String>> {
    let Some(path) = path else {
        return Ok(std::env::var("ZITADEL_TOKEN").ok());
    };
    let f = File::open(path).context("Cannot open token file")?;
    let meta = f.metadata()?;
    ensure!(
        meta.is_file() && meta.len() <= 16384,
        "Expected a small regular token file"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        ensure!(
            meta.permissions().mode() & 0o077 == 0,
            "Restrict the token file to its owner (chmod 600)"
        );
    }
    let mut text = String::new();
    f.take(16385).read_to_string(&mut text)?;
    Ok(Some(text.trim_end().to_owned()))
}

fn secret_file(path: &str) -> Result<File> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(Path::new(path))
        .context("Cannot create secret file. Choose a new private path")
}

fn redact(v: &mut Value, token: Option<&str>) {
    match v {
        Value::Array(items) => {
            for item in items {
                redact(item, token);
            }
        }
        Value::Object(obj) => {
            for (key, val) in obj {
                let name = key.to_ascii_lowercase().replace(['_', '-'], "");
                if [
                    "secret",
                    "password",
                    "privatekey",
                    "token",
                    "emailcode",
                    "phonecode",
                    "apikey",
                ]
                .iter()
                .any(|s| name.ends_with(s))
                {
                    *val = json!("[redacted]");
                } else {
                    redact(val, token);
                }
            }
        }
        Value::String(s) => {
            if let Some(pat) = token.filter(|t| s.contains(t)) {
                *s = s.replace(pat, "[redacted]");
            }
        }
        _ => {}
    }
}

struct Plan {
    method: Method,
    path: String,
    body: Option<Value>,
}

impl Operation {
    fn request(self, args: &Inputs) -> Result<Plan> {
        self.validate(args)?;
        let field = |key: &str| args.get(key).and_then(Value::as_str).unwrap_or_default();
        let project = field("project_id");
        let user = field("user_id");
        let name = field("name");
        let roles = || field("roles").split(',').map(str::trim).collect::<Vec<_>>();
        let page = || {
            json!({"query":{
                "offset":args.get("offset").and_then(Value::as_u64).unwrap_or(0).to_string(),
                "limit":args.get("limit").and_then(Value::as_u64).unwrap_or(50),"asc":true
            }})
        };
        let get = |p: String| Plan {
            method: Method::GET,
            path: p,
            body: None,
        };
        let post = |p: String, b: Value| Plan {
            method: Method::POST,
            path: p,
            body: Some(b),
        };
        let mut plan = match (self.group, self.action) {
            ("issuer", "show") => get("/.well-known/openid-configuration".into()),
            ("org", "list") => post("/v2/organizations/_search".into(), page()),
            ("org", "create") => post("/v2/organizations".into(), json!({"name":name})),
            ("org", "show") => get("/orgs/me".into()),
            ("org", "domains" | "members") => {
                post(format!("/orgs/me/{}/_search", self.action), page())
            }
            ("policy", "show") => get("/policies/login".into()),
            ("user", "list") => post("/users/_search".into(), page()),
            ("user", "show") => get(format!("/users/{user}")),
            ("user", "invite") => post(
                "/users/human".into(),
                json!({
                    "userName":field("email"),"email":{"email":field("email"),"isEmailVerified":false},
                    "profile":{"firstName":field("first_name"),"lastName":field("last_name")}
                }),
            ),
            ("user", "deactivate" | "reactivate") => {
                post(format!("/users/{user}/_{}", self.action), json!({}))
            }
            ("project", "list") => post("/projects/_search".into(), page()),
            ("project", "show") => get(format!("/projects/{project}")),
            ("project", "create") => post(
                "/projects".into(),
                json!({"name":name,"projectRoleCheck":true,"projectRoleAssertion":true}),
            ),
            ("role", "list") => post(format!("/projects/{project}/roles/_search"), page()),
            ("role", "create") => post(
                format!("/projects/{project}/roles"),
                json!({"roleKey":field("key"),"displayName":name}),
            ),
            ("app", "list") => post(format!("/projects/{project}/apps/_search"), page()),
            ("app", "show") => get(format!("/projects/{project}/apps/{}", field("app_id"))),
            ("app", "create" | "create-web") => {
                let web = self.mode == Mode::Sensitive;
                post(
                    format!("/projects/{project}/apps/oidc"),
                    json!({
                        "name":name,"redirectUris":[field("redirect_uri")],
                        "responseTypes":["OIDC_RESPONSE_TYPE_CODE"],
                        "grantTypes":["OIDC_GRANT_TYPE_AUTHORIZATION_CODE"],
                        "appType":if web{"OIDC_APP_TYPE_WEB"}else{"OIDC_APP_TYPE_USER_AGENT"},
                        "authMethodType":if web{"OIDC_AUTH_METHOD_TYPE_POST"}else{"OIDC_AUTH_METHOD_TYPE_NONE"},
                        "devMode":false
                    }),
                )
            }
            ("grant", "list") => post(format!("/projects/{project}/grants/_search"), page()),
            ("grant", "create") => post(
                format!("/projects/{project}/grants"),
                json!({"grantedOrgId":field("target_org_id"),"roleKeys":roles()}),
            ),
            ("assignment", "list") => post("/users/grants/_search".into(), page()),
            ("assignment", "create") => post(
                format!("/users/{user}/grants"),
                json!({"projectId":project,"roleKeys":roles()}),
            ),
            ("assignment", "delegate") => post(
                format!("/users/{user}/grants"),
                json!({"projectId":project,"projectGrantId":field("project_grant_id"),"roleKeys":roles()}),
            ),
            ("assignment", "revoke") => Plan {
                method: Method::DELETE,
                path: format!("/users/{user}/grants/{}", field("grant_id")),
                body: None,
            },
            _ => bail!("Unsupported operation"),
        };
        if self.scoped() {
            plan.path.insert_str(0, "/management/v1");
        }
        Ok(plan)
    }
}

impl Api {
    pub fn has_token(&self) -> bool {
        self.token.is_some()
    }
    pub fn matches_token(&self, value: &str) -> bool {
        self.token.as_ref().is_some_and(|t| t == value)
    }
    pub fn new(issuer: &str, org: Option<String>, token: Option<String>) -> Result<Self> {
        let u = Url::parse(issuer).context("Invalid issuer URL")?;
        ensure!(
            u.scheme() == "https"
                && u.has_host()
                && u.path() == "/"
                && u.username().is_empty()
                && u.password().is_none()
                && u.query().is_none()
                && u.fragment().is_none(),
            "Issuer must be an HTTPS origin"
        );
        if let Some(id) = &org {
            validate_id(id)?;
        }
        let token = token.map(|t| bearer(&t)).transpose()?;
        let client = Client::builder()
            .timeout(Duration::from_secs(25))
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .build()?;
        Ok(Self {
            client,
            issuer: u.origin().ascii_serialization(),
            org,
            token,
            browser: None,
        })
    }

    /// Clone this client with another caller's token. Browser sessions are dropped.
    pub fn for_request_token(&self, token: &str) -> Result<Api> {
        let mut next = self.clone();
        next.token = Some(bearer(token)?);
        next.browser = None;
        Ok(next)
    }

    /// Verify an access token with ZITADEL's userinfo endpoint and return its subject.
    pub async fn userinfo_subject(&self, token: &str) -> Result<String> {
        let response = self
            .client
            .get(format!("{}/oidc/v1/userinfo", self.issuer))
            .header("accept", "application/json")
            .header("authorization", bearer(token)?)
            .send()
            .await
            .context("Could not verify the access token with ZITADEL")?;
        ensure!(
            response.status().is_success(),
            "Access token rejected by ZITADEL"
        );
        let body: Value = response.json().await.context("Invalid userinfo response")?;
        body["sub"]
            .as_str()
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .context("Userinfo response has no subject")
    }

    pub async fn execute(&self, op: Operation, args: &Inputs, dry: bool) -> Result<Value> {
        let plan = op.request(args)?;
        let scope = if op.scoped() {
            Some(
                self.org
                    .as_deref()
                    .context("Set --org-id or ZITADEL_ORG_ID")?,
            )
        } else {
            None
        };
        let url = format!("{}{}", self.issuer, plan.path);
        if dry {
            return Ok(
                json!({"method":plan.method.as_str(),"url":url,"organizationId":scope,"body":plan.body}),
            );
        }
        let mut request = self
            .client
            .request(plan.method, url)
            .header("accept", "application/json");
        if let Some(org) = scope {
            request = request.header("x-zitadel-orgid", org);
        }
        let mut token = self.token.clone();
        if op.group != "issuer" {
            if let Some(store) = &self.browser {
                let mut header =
                    HeaderValue::from_str(&format!("Bearer {}", store.access(false).await?))?;
                header.set_sensitive(true);
                token = Some(header);
            }
            request = request.header(
                "authorization",
                token
                    .clone()
                    .context("Run zictl auth login, set ZITADEL_TOKEN or use --token-file")?,
            );
        }
        if let Some(body) = plan.body {
            request = request.json(&body);
        }
        let mut output = if op.mode == Mode::Sensitive {
            Some(secret_file(
                args.get("secret_out")
                    .and_then(Value::as_str)
                    .context("Missing secret output")?,
            )?)
        } else {
            None
        };
        let mut response = request
            .send()
            .await
            .context("Request failed. Check the server before retrying writes")?;
        let status = response.status();
        if !status.is_success() {
            let hint = match status.as_u16() {
                401 => "missing, invalid or expired token",
                403 => "check the service user's permissions and organization",
                404 => "verify resource IDs and issuer",
                409 => "check whether the resource already exists",
                429 => "rate limited. Wait before retrying",
                _ => "check arguments and server state before retrying",
            };
            bail!("ZITADEL {status} for {}. {hint}", op.tool_name());
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await? {
            ensure!(
                bytes.len() + chunk.len() <= 4 * 1024 * 1024,
                "Response exceeds 4 MiB. Reduce --limit"
            );
            bytes.extend_from_slice(&chunk);
        }
        let mut result: Value = if bytes.is_empty() {
            json!({"ok":true})
        } else {
            serde_json::from_slice(&bytes).context("Expected a JSON response")?
        };
        if op.group == "issuer" {
            ensure!(result["issuer"] == self.issuer, "Discovery issuer mismatch");
        }
        if let Some(ref mut file) = output {
            let secret = result["clientSecret"]
                .as_str()
                .filter(|s| !s.is_empty())
                .context("App may exist but no client secret was returned")?;
            file.write_all(secret.as_bytes())
                .and_then(|()| file.sync_all())
                .context("App created but secret could not be saved. Rotate it in the console")?;
        }
        redact(
            &mut result,
            token
                .as_ref()
                .and_then(|t| t.to_str().ok()?.strip_prefix("Bearer ")),
        );
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog::OPS;
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{body_json, header, header_exists, method, path},
    };

    fn op(name: &str) -> Operation {
        *OPS.iter().find(|o| o.tool_name() == name).unwrap()
    }
    fn inputs(v: Value) -> Inputs {
        v.as_object().unwrap().clone()
    }
    fn api(server: &MockServer) -> Api {
        let mut client = Api::new(
            "https://test.invalid",
            Some("123".into()),
            Some("sample-credential".into()),
        )
        .unwrap();
        client.issuer = server.uri();
        client
    }

    #[tokio::test]
    async fn scope_page_and_redaction() {
        let server = MockServer::start().await;
        Mock::given(method("POST")).and(path("/management/v1/projects/_search"))
          .and(header("authorization","Bearer sample-credential")).and(header("x-zitadel-orgid","123"))
          .and(body_json(json!({"query":{"offset":"17","limit":20,"asc":true}})))
          .respond_with(ResponseTemplate::new(200).set_body_json(json!({"result":[{"name":"sample-credential","clientSecret":"canary","private_key":"canary"}]}))).expect(1).mount(&server).await;
        let v = api(&server)
            .execute(
                op("project_list"),
                &inputs(json!({"limit":20,"offset":17})),
                false,
            )
            .await
            .unwrap();
        assert!(!v.to_string().contains("canary"));
        assert!(!v.to_string().contains("sample-credential"));
    }

    #[tokio::test]
    async fn preview_all_operations_without_sending() {
        let server = MockServer::start().await;
        let api = api(&server);
        for operation in OPS {
            let args = operation
                .fields
                .iter()
                .map(|&f| {
                    (
                        f.to_owned(),
                        json!(match f {
                            "email" => "user@example.com",
                            "redirect_uri" => "https://example.com/callback",
                            _ => "123",
                        }),
                    )
                })
                .collect();
            let request = api.execute(*operation, &args, true).await.unwrap();
            assert!(!request.to_string().contains("sample-credential"));
            assert_eq!(request["organizationId"].is_string(), operation.scoped());
        }
        assert!(server.received_requests().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn no_token_on_discovery_and_no_redirect() {
        let server = MockServer::start().await;
        Mock::given(header_exists("authorization"))
            .respond_with(ResponseTemplate::new(500))
            .expect(0)
            .mount(&server)
            .await;
        Mock::given(path("/.well-known/openid-configuration"))
            .respond_with(ResponseTemplate::new(302).insert_header("location", "/unsafe"))
            .expect(1)
            .mount(&server)
            .await;
        let error = api(&server)
            .execute(op("issuer_show"), &Inputs::new(), false)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("302"));
        assert_eq!(server.received_requests().await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn write_once_and_hide_api_errors() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/management/v1/projects"))
            .and(body_json(
                json!({"name":"Test","projectRoleAssertion":true,"projectRoleCheck":true}),
            ))
            .respond_with(ResponseTemplate::new(403).set_body_string("canary"))
            .expect(1)
            .mount(&server)
            .await;
        let err = api(&server)
            .execute(op("project_create"), &inputs(json!({"name":"Test"})), false)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("403"));
        assert!(!err.to_string().contains("canary"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn private_secret_never_overwrites() {
        use std::os::unix::fs::PermissionsExt;
        let server = MockServer::start().await;
        Mock::given(path("/management/v1/projects/1/apps/oidc"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!({"clientId":"id","clientSecret":"one-time-value"})),
            )
            .expect(1)
            .mount(&server)
            .await;
        let output = std::env::temp_dir().join(format!("zictl-test-{}", std::process::id()));
        let args = inputs(
            json!({"project_id":"1","name":"Demo","redirect_uri":"https://example.org/auth","secret_out":output}),
        );
        let client = api(&server);
        let result = client
            .execute(op("app_create_web"), &args, false)
            .await
            .unwrap();
        assert_eq!(result["clientSecret"], "[redacted]");
        assert_eq!(
            std::fs::metadata(&output).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(std::fs::read_to_string(&output).unwrap(), "one-time-value");
        assert!(
            client
                .execute(op("app_create_web"), &args, false)
                .await
                .is_err()
        );
        std::fs::remove_file(output).unwrap();
    }

    #[test]
    fn reject_untrusted_parameters() {
        for url in [
            "http://example.com",
            "https://user@example.com",
            "https://example.org/?params",
            "https://example.org/api",
        ] {
            assert!(Api::new(url, None, None).is_err());
        }
        for args in [
            json!({"limit":0}),
            json!({"offset":-1}),
            json!({"limit":"10"}),
            json!({"issuer":"https://bad.example"}),
        ] {
            assert!(op("org_list").request(&inputs(args)).is_err());
        }
        assert!(
            op("project_show")
                .request(&inputs(json!({"project_id":"../me"})))
                .is_err()
        );
        assert!(
            op("app_create")
                .request(&inputs(
                    json!({"project_id":"1","name":"X","redirect_uri":"https://*.example.org"})
                ))
                .is_err()
        );
    }
}
