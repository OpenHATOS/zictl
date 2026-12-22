mod api;
mod auth;
mod catalog;
mod config;
mod hosted;
mod mcp;

use anyhow::{Context, Result, ensure};
use api::{Api, load_token};
use catalog::{Inputs, OPS, help};
use clap::{Arg, ArgAction, Command};
use serde_json::{Value, json};
use std::io::{self, Write};

const SKILL: &str = include_str!("../skills/zictl/SKILL.md");
const GUIDE: &str = include_str!("../skills/zitadel/SKILL.md");

fn flag(name: &'static str, description: &'static str) -> Arg {
    Arg::new(name)
        .long(name)
        .action(ArgAction::SetTrue)
        .help(description)
}

fn audiences() -> Arg {
    Arg::new("trusted-audience").long("trusted-audience").value_name("PROJECT_ID").action(ArgAction::Append).help("Additional verified ID-token audience for a new profile. Repeat for each trusted project")
}
fn cli() -> Command {
    let mut root=Command::new("zictl").version(env!("CARGO_PKG_VERSION"))
        .about(env!("CARGO_PKG_DESCRIPTION")).arg_required_else_help(true)
        .after_help("Examples:\n  export ZITADEL_ISSUER=https://id.example.org\n  zictl issuer show\n  zictl --org-id 123 project create --name Example --dry-run\n  zictl --org-id 123 mcp\n\nUse ZITADEL_TOKEN or a private token file for authenticated requests.")
        .arg(flag("skill","Print the embedded zictl skill and exit"))
        .arg(Arg::new("issuer").long("issuer").env("ZITADEL_ISSUER").help("ZITADEL HTTPS origin (or configure a profile)").global(true))
        .arg(Arg::new("org-id").long("org-id").env("ZITADEL_ORG_ID").global(true).help("Organization for Management API requests"))
        .arg(Arg::new("token-file").long("token-file").env("ZITADEL_TOKEN_FILE").global(true).help("Private file containing a ZITADEL access token"))
        .arg(Arg::new("profile").long("profile").global(true).env("ZICTL_PROFILE").help("Named TOML profile"))
        .arg(Arg::new("client-id").long("client-id").global(true).env("ZICTL_CLIENT_ID").help("Public native OIDC client ID"))
        .subcommand(Command::new("config").about("Manage XDG config.toml profiles").subcommand_required(true)
           .subcommand(Command::new("init").arg(audiences()).about("Add a profile using --issuer, --client-id and --org-id"))
           .subcommand(Command::new("show").about("Print the active profile without credentials"))
           .subcommand(Command::new("validate").about("Validate all profiles")))
        .subcommand(Command::new("auth").about("Sign in using your browser and PKCE").subcommand_required(true)
           .subcommand(Command::new("login").arg(audiences()).about("Open the browser and receive a localhost callback")
              .arg(Arg::new("url").value_name("ISSUER"))
              .arg(flag("no-browser","Show the authorization link instead of launching a browser")))
           .subcommand(Command::new("refresh").about("Refresh the saved access token now"))
           .subcommand(Command::new("status").about("Show local session metadata"))
           .subcommand(Command::new("logout").about("Forget this local session without ending browser SSO")))
        .arg(flag("json","Emit compact JSON").global(true))
        .arg(flag("dry-run","Validate and print a request without credentials or network I/O").global(true).conflicts_with("apply"))
        .arg(flag("apply","Execute a mutation").global(true))
        .subcommand(Command::new("skill").about("Print a bundled Codex skill").arg(Arg::new("topic").value_parser(["zictl","zitadel"]).default_value("zictl")))
        .subcommand(Command::new("mcp").about("Serve tools on stdio, or loopback Streamable HTTP")
            .arg(Arg::new("http").long("http").value_name("PORT").value_parser(clap::value_parser!(u16)).help("Serve http://127.0.0.1:PORT/mcp (requires ZICTL_MCP_TOKEN)"))
            .arg(flag("admin", "Enable all supported management operations with the signed-in user's permissions").conflicts_with("allow-write"))
            .arg(Arg::new("allow-write").long("allow-write").action(ArgAction::Append).value_name("TOOL").help("Enable a specific write tool by name. Repeat to enable more"))
            .arg(flag("user-tokens", "Hosted read-only HTTP mode. Each request carries its own ZITADEL bearer token. Requires --http and --public-url").conflicts_with_all(["admin", "allow-write"]))
            .arg(Arg::new("public-url").long("public-url").value_name("URL").help("Public HTTPS origin served to clients, for example https://zictl-mcp.example.org. Required with --user-tokens"))
            .arg(Arg::new("bind").long("bind").value_name("IP").default_value("127.0.0.1").value_parser(clap::value_parser!(std::net::IpAddr)).help("Listen address for --user-tokens. Use 0.0.0.0 only inside a proxied container")));
    let mut groups = std::collections::BTreeMap::new();
    for op in OPS {
        let mut cmd = Command::new(op.action).about(op.description);
        for f in op.fields() {
            let mut arg = Arg::new(f)
                .long(f.replace('_', "-"))
                .help(help(f))
                .required(op.fields.contains(&f));
            if f == "limit" {
                arg = arg.value_parser(clap::value_parser!(u64).range(1..=100));
            }
            if f == "offset" {
                arg = arg.value_parser(clap::value_parser!(u64));
            }
            cmd = cmd.arg(arg);
        }
        if op.writes() {
            cmd = cmd.after_help("Requires --apply or --dry-run.");
        }
        let group = groups.remove(op.group).unwrap_or_else(|| {
            Command::new(op.group)
                .about(match op.group {
                    "org" => "Organizations, domains and administrators",
                    "project" => "Product projects and login requirements",
                    "role" => "Project role definitions",
                    "user" => "Human users and account status",
                    "grant" => "Project delegation between organizations",
                    "assignment" => "User role assignments",
                    "app" => "Applications and OIDC client registration",
                    "policy" => "Effective login policy",
                    _ => "Public OpenID Connect discovery",
                })
                .subcommand_required(true)
                .arg_required_else_help(true)
        });
        groups.insert(op.group, group.subcommand(cmd));
    }
    for (_, group) in groups {
        root = root.subcommand(group);
    }
    root
}

pub async fn run() -> Result<()> {
    let args = cli().get_matches();
    if args.get_flag("skill") || args.subcommand_name() == Some("skill") {
        ensure!(
            !args.get_flag("skill") || args.subcommand_name().is_none(),
            "Use --skill on its own"
        );
        let general = args
            .subcommand_matches("skill")
            .and_then(|m| m.get_one::<String>("topic"))
            .is_some_and(|v| v == "zitadel");
        io::stdout()
            .lock()
            .write_all(if general { GUIDE } else { SKILL }.as_bytes())?;
        return Ok(());
    }
    let (group, sub) = args.subcommand().context("Choose a command")?;
    let apply = args.get_flag("apply");
    let dry = args.get_flag("dry-run");
    let selected = args.get_one::<String>("profile");
    let mut settings = config::Settings::load(selected)?;
    let command = sub.subcommand_name();
    let issuer = args.get_one::<String>("issuer");
    let org = args.get_one::<String>("org-id");
    let client = args.get_one::<String>("client-id");
    if matches!(group, "config" | "auth") {
        ensure!(
            !apply && !dry,
            "Execution flags are only for management requests"
        );
        if group == "config" && command == Some("validate") {
            ensure!(settings.current().is_some(), "Profile does not exist");
            return print_value(
                &args,
                &json!({"path":settings.file()?,"profiles":settings.config.profiles.len(),"valid":true}),
            );
        }
        let login = sub
            .subcommand()
            .filter(|(name, _)| *name == "login")
            .map(|(_, matches)| matches);
        let url = login.and_then(|m| m.get_one::<String>("url"));
        if let (Some(u), Some(other)) = (url, issuer) {
            ensure!(
                config::origin(u)? == config::origin(other)?,
                "Conflicting issuer values"
            );
        }
        let mut p = settings.resolve(url.or(issuer), org, client)?;
        if let Some((_, m)) = sub
            .subcommand()
            .filter(|(cmd, _)| matches!(*cmd, "login" | "init"))
            && let Some(ids) = m.get_many::<String>("trusted-audience")
        {
            ensure!(
                settings.current().is_none(),
                "Edit trusted_audiences in config.toml for an existing profile"
            );
            for id in ids {
                catalog::validate_id(id)?;
                p.trusted_audiences.push(id.to_owned());
            }
        }
        if group == "config" {
            if command == Some("init") {
                if let Some(path) = args.get_one::<String>("token-file") {
                    p.token_file = Some(std::path::absolute(path)?);
                }
                settings.add(p.clone())?;
            }
            return print_value(
                &args,
                &json!({"path":settings.file()?,"profile":settings.name,"issuer":p.issuer,"client_id":p.client_id,"trusted_audiences":p.trusted_audiences,"org_id":p.org_id,"token_file":p.token_file}),
            );
        }
        let store = auth::Store::new(&settings.name, &p)?;
        if let Some(login) = login {
            ensure!(
                settings.current().is_none_or(|x| x.client_id.is_some()),
                "Add client_id to the existing TOML profile first"
            );
            ensure!(
                p.token_file.is_none()
                    && args.get_one::<String>("token-file").is_none()
                    && std::env::var_os("ZITADEL_TOKEN").is_none(),
                "Remove explicit token settings before browser login"
            );
            auth::login(&mut settings, &p, login.get_flag("no-browser")).await?;
        } else if command == Some("refresh") {
            store.access(true).await?;
        } else if command == Some("logout") {
            store.logout().await?;
        }
        return print_value(
            &args,
            &json!({"profile":settings.name,"issuer":p.issuer,"session":store.status()?}),
        );
    }
    ensure!(
        selected.is_none() || settings.current().is_some(),
        "Unknown profile. Use config init or auth login"
    );
    let p = settings.resolve(issuer, org, client)?;
    let skip = dry || group == "issuer";
    let token = if skip {
        None
    } else if let Some(path) = args.get_one::<String>("token-file") {
        load_token(Some(path))?
    } else if std::env::var_os("ZITADEL_TOKEN").is_some() {
        load_token(None)?
    } else if let Some(path) = &p.token_file {
        load_token(Some(path.to_str().context("Non-UTF8 token path")?))?
    } else {
        None
    };
    let mut api = Api::new(&p.issuer, p.org_id.clone(), token)?;
    if !skip && p.client_id.is_some() && !api.has_token() {
        api.browser = Some(auth::Store::new(&settings.name, &p)?);
    }
    if group == "mcp" {
        ensure!(
            !apply && !dry && !args.get_flag("json"),
            "MCP accepts --admin or --allow-write TOOL instead of CLI execution flags"
        );
        if sub.get_flag("user-tokens") {
            let port = sub
                .get_one::<u16>("http")
                .copied()
                .context("--user-tokens requires --http PORT")?;
            let public = sub
                .get_one::<String>("public-url")
                .cloned()
                .context("--user-tokens requires --public-url")?;
            let bind = *sub
                .get_one::<std::net::IpAddr>("bind")
                .context("Missing bind address")?;
            return mcp::serve_user_tokens(api, public, bind, port).await;
        }
        let allow = sub
            .get_many::<String>("allow-write")
            .into_iter()
            .flatten()
            .cloned()
            .collect();
        return mcp::serve(
            api,
            allow,
            sub.get_flag("admin"),
            sub.get_one::<u16>("http").copied(),
        )
        .await;
    }
    let (action, params) = sub.subcommand().context("Choose an operation")?;
    let op = OPS
        .iter()
        .find(|o| o.group == group && o.action == action)
        .context("Unknown operation")?;
    ensure!(
        !op.writes() || apply || dry,
        "Write blocked. Preview with --dry-run or execute with --apply"
    );
    ensure!(!apply || op.writes(), "--apply only applies to writes");
    let mut inputs = Inputs::new();
    for field in op.fields() {
        if matches!(field, "limit" | "offset") {
            if let Some(v) = params.get_one::<u64>(field) {
                inputs.insert(field.into(), json!(v));
            }
        } else if let Some(v) = params.get_one::<String>(field) {
            inputs.insert(field.into(), Value::String(v.clone()));
        }
    }
    let value = api.execute(*op, &inputs, dry).await?;
    print_value(&args, &value)
}

fn print_value(args: &clap::ArgMatches, value: &Value) -> Result<()> {
    let mut out = io::stdout().lock();
    if args.get_flag("json") {
        serde_json::to_writer(&mut out, value)?;
    } else {
        serde_json::to_writer_pretty(&mut out, value)?;
    }
    writeln!(out)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn consistent_cli() {
        super::cli().debug_assert();
    }
}
