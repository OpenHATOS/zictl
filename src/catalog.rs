//! The CLI and MCP expose the same operations, parameters and authorization gates.
use anyhow::{Result, ensure};
use serde_json::{Map, Value, json};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Read,
    Write,
    Sensitive,
}
#[derive(Clone, Copy)]
pub struct Operation {
    pub group: &'static str,
    pub action: &'static str,
    pub description: &'static str,
    pub fields: &'static [&'static str],
    pub mode: Mode,
}

macro_rules! catalog {
    ($($group:literal $action:literal $mode:ident [$($field:literal),*] $doc:literal;)+) => {
        pub const OPS: &[Operation] = &[$(Operation {
            group:$group, action:$action, fields:&[$($field),*], description:$doc, mode:Mode::$mode
        }),+];
    };
}
catalog! {
    "issuer" "show" Read [] "Read public OpenID Connect discovery metadata";
    "org" "list" Read [] "List organizations visible to the caller across the instance";
    "org" "show" Read [] "Show the selected organization";
    "org" "domains" Read [] "List the selected organization's domains";
    "org" "members" Read [] "List organization administrators";
    "org" "create" Write ["name"] "Create an organization without assigning administrators";
    "policy" "show" Read [] "Show the effective login policy";
    "user" "list" Read [] "List users in the selected organization";
    "user" "show" Read ["user_id"] "Get a user by ID";
    "user" "invite" Write ["email","first_name","last_name"] "Create a human user and trigger initialization email";
    "user" "deactivate" Write ["user_id"] "Disable a user account";
    "user" "reactivate" Write ["user_id"] "Reactivate a disabled user";
    "project" "list" Read [] "List projects";
    "project" "show" Read ["project_id"] "Get a project by ID";
    "project" "create" Write ["name"] "Create a project with role checks and role assertions enabled";
    "role" "list" Read ["project_id"] "List project roles";
    "role" "create" Write ["project_id","key","name"] "Define a new project role";
    "app" "list" Read ["project_id"] "List applications in a project";
    "app" "show" Read ["project_id","app_id"] "Get an application by ID";
    "app" "create" Write ["project_id","name","redirect_uri"] "Register a public browser client for authorization code with PKCE";
    "app" "create-web" Sensitive ["project_id","name","redirect_uri","secret_out"] "Register a confidential web client using client_secret_post and save its secret to a new private file";
    "grant" "list" Read ["project_id"] "List grants of this project to other organizations";
    "grant" "create" Write ["project_id","target_org_id","roles"] "Delegate project roles to another organization";
    "assignment" "list" Read [] "List user role assignments";
    "assignment" "create" Write ["user_id","project_id","roles"] "Assign project roles to a user";
    "assignment" "delegate" Write ["user_id","project_id","project_grant_id","roles"] "Assign roles from a project grant in the receiving organization";
    "assignment" "revoke" Write ["user_id","grant_id"] "Revoke a user role assignment by its user grant ID";
}

pub fn help(field: &str) -> &'static str {
    match field {
        "redirect_uri" => "Exact HTTPS callback URL without fragments or wildcards",
        "secret_out" => "New file for the one-time secret, never overwritten",
        "roles" => "Comma-separated role keys",
        "key" => "Role key",
        "name" => "Display name",
        "email" => "Email address used as the login name",
        "first_name" => "Given name",
        "last_name" => "Family name",
        "target_org_id" => "ID of the organization receiving access",
        "grant_id" => "User grant ID, distinct from a project grant",
        "project_grant_id" => "Project grant ID from the product owner",
        "project_id" => "Project ID",
        "app_id" => "Application ID",
        "user_id" => "User ID",
        "offset" => "Zero-based pagination offset",
        "limit" => "Page size from 1 to 100",
        _ => "Identifier",
    }
}

pub type Inputs = Map<String, Value>;

pub fn validate_id(id: &str) -> Result<()> {
    ensure!(
        !id.is_empty()
            && id.len() <= 200
            && id
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_')),
        "Expected an alphanumeric ID (hyphens and underscores allowed)"
    );
    Ok(())
}

impl Operation {
    pub fn tool_name(self) -> String {
        format!("{}_{}", self.group, self.action.replace('-', "_"))
    }
    pub fn paged(self) -> bool {
        matches!(self.action, "list" | "domains" | "members")
    }
    pub fn scoped(self) -> bool {
        !matches!(
            (self.group, self.action),
            ("issuer", _) | ("org", "list" | "create")
        )
    }
    pub fn writes(self) -> bool {
        self.mode != Mode::Read
    }
    pub fn fields(self) -> impl Iterator<Item = &'static str> {
        self.fields.iter().copied().chain(
            ["limit", "offset"]
                .into_iter()
                .filter(move |_| self.paged()),
        )
    }
    pub fn validate(self, args: &Inputs) -> Result<()> {
        ensure!(
            args.keys().all(|k| self.fields().any(|x| x == k)),
            "Unexpected argument"
        );
        for &f in self.fields {
            let s = args.get(f).and_then(Value::as_str).unwrap_or_default();
            ensure!(
                !s.is_empty()
                    && s.len() <= 2048
                    && s.trim() == s
                    && !s.chars().any(char::is_control),
                "Missing or invalid {f}"
            );
            if f.ends_with("_id") {
                validate_id(s)?;
            }
            match f {
                "roles" => ensure!(s.split(',').all(|v| !v.trim().is_empty()), "Empty role key"),
                "email" => ensure!(
                    s.split_once('@')
                        .is_some_and(|(user, domain)| !user.is_empty()
                            && !domain.is_empty()
                            && !domain.contains('@'))
                        && !s.contains(char::is_whitespace),
                    "Invalid email"
                ),
                "redirect_uri" => {
                    let u = reqwest::Url::parse(s)?;
                    ensure!(
                        u.scheme() == "https"
                            && u.has_host()
                            && u.username().is_empty()
                            && u.password().is_none()
                            && u.fragment().is_none()
                            && !s.contains(['*', '\\', ' ']),
                        "Expected an exact HTTPS redirect URI"
                    );
                }
                _ => {}
            }
        }
        for (k, max, min) in [("offset", u64::MAX, 0), ("limit", 100, 1)] {
            if let Some(v) = args.get(k) {
                ensure!(
                    v.as_u64().is_some_and(|n| (min..=max).contains(&n)),
                    "Invalid {k}"
                );
            }
        }
        Ok(())
    }
    pub fn schema(self) -> Inputs {
        let properties: Inputs = self
            .fields()
            .map(|f| {
                let mut field = match f {
                    "limit" => json!({"type":"integer","minimum":1,"maximum":100,"default":50}),
                    "offset" => json!({"type":"integer","minimum":0,"default":0}),
                    _ => json!({"type":"string","minLength":1}),
                };
                field["description"] = help(f).into();
                (f.to_owned(), field)
            })
            .collect();
        Map::from_iter([
            ("type".into(), json!("object")),
            ("properties".into(), Value::Object(properties)),
            ("required".into(), json!(self.fields)),
            ("additionalProperties".into(), json!(false)),
        ])
    }
}
