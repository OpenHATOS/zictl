use serde_json::Value;
use std::process::Command;
fn bin() -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_zictl"));
    cmd.env_clear()
        .env("ZITADEL_ISSUER", "https://example.invalid");
    cmd
}

#[test]
fn skills_are_exact_and_offline() {
    for (args, expected) in [
        (vec!["--skill"], include_str!("../skills/zictl/SKILL.md")),
        (
            vec!["skill", "zitadel"],
            include_str!("../skills/zitadel/SKILL.md"),
        ),
    ] {
        let output = bin()
            .args(args)
            .env("ZITADEL_ORG_ID", "123")
            .env("ZITADEL_TOKEN_FILE", "/does-not-exist")
            .output()
            .unwrap();
        assert!(output.status.success());
        assert!(output.stderr.is_empty());
        assert!(expected.starts_with("---"));
        assert_eq!(output.stdout, expected.as_bytes());
    }
}
#[test]
fn preview_uses_cli_before_env() {
    let o = bin()
        .env("ZITADEL_ISSUER", "https://wrong.invalid")
        .env("ZITADEL_ORG_ID", "123")
        .args([
            "project",
            "create",
            "--name",
            "Demo",
            "--issuer",
            "https://right.invalid",
            "--json",
            "--dry-run",
        ])
        .output()
        .unwrap();
    let result: Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(result["organizationId"], "123");
    assert_eq!(
        result["url"],
        "https://right.invalid/management/v1/projects"
    );
    assert_eq!(result["body"]["projectRoleCheck"], true);
}
#[test]
fn invalid_input_and_gates() {
    for args in [
        vec!["project", "create", "--name", "Demo", "--org-id", "1"],
        vec!["org", "show"],
        vec!["mcp", "--http", "0"],
        vec!["mcp", "--allow-write", "app_create_web"],
        vec![
            "user",
            "show",
            "--user-id",
            "../admin",
            "--org-id",
            "1",
            "--dry-run",
        ],
        vec!["project", "list", "--limit", "500"],
    ] {
        let output = bin().args(args).output().unwrap();
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
        assert!(!String::from_utf8_lossy(&output.stderr).contains("panicked"));
    }
}

#[test]
fn credentials_without_an_explicit_issuer_are_never_sent() {
    let out = bin()
        .env_remove("ZITADEL_ISSUER")
        .env("ZITADEL_TOKEN", "placeholder")
        .args(["org", "list"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("ZITADEL_ISSUER"));
    assert!(out.stdout.is_empty());
}

#[test]
fn named_profiles_and_local_logout() {
    let home = tempfile::tempdir().unwrap();
    let root = home.path();
    let run = |args: &[&str]| {
        bin()
            .env_remove("ZITADEL_ISSUER")
            .env("XDG_CONFIG_HOME", root.join("conf"))
            .env("XDG_STATE_HOME", root.join("state"))
            .args(args)
            .output()
            .unwrap()
    };
    let setup = [
        "--profile",
        "demo",
        "config",
        "init",
        "--issuer",
        "https://id.example.org/",
        "--org-id",
        "123",
        "--client-id",
        "456",
        "--trusted-audience",
        "789",
    ];
    assert!(run(&setup).status.success());
    let config = root.join("conf/zictl/config.toml");
    let bytes = std::fs::read(&config).unwrap();
    assert!(!run(&setup).status.success());
    assert_eq!(bytes, std::fs::read(&config).unwrap());
    assert!(run(&["config", "validate"]).status.success());
    assert!(
        run(&[
            "--profile",
            "other",
            "config",
            "init",
            "--issuer",
            "https://other.example.org"
        ])
        .status
        .success()
    );
    assert!(
        !run(&[
            "--issuer",
            "https://other.example.org",
            "org",
            "show",
            "--dry-run"
        ])
        .status
        .success()
    );
    assert!(
        !run(&["--profile", "../other", "config", "show"])
            .status
            .success()
    );
    let show = run(&["config", "show"]);
    let parsed: Value = serde_json::from_slice(&show.stdout).unwrap();
    assert_eq!(parsed["profile"], "demo");
    assert_eq!(parsed["trusted_audiences"][0], "789");
    let dir = root.join("state/zictl/sessions");
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("demo.json");
    std::fs::write(&path,r#"{"client_id":"456","issuer":"https://id.example.org","subject":"sub","expires_at":9999999999,"access_token":"canary","refresh_token":"private"}"#).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(!run(&["auth", "status"]).status.success());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let status = run(&["auth", "status"]);
    assert!(status.status.success());
    assert!(!String::from_utf8_lossy(&status.stdout).contains("canary"));
    assert!(run(&["auth", "logout"]).status.success());
    assert!(!path.exists());
    assert!(config.is_file());
}

#[test]
fn fallback_and_malformed_config() {
    let tmp = tempfile::tempdir().unwrap();
    let run = |args: &[&str]| {
        bin()
            .env("HOME", tmp.path())
            .env("XDG_CONFIG_HOME", "relative")
            .args(args)
            .output()
            .unwrap()
    };
    assert!(run(&["config", "init"]).status.success());
    let path = tmp.path().join(".config/zictl/config.toml");
    std::fs::write(&path, "token = 'secret-canary'").unwrap();
    let o = run(&["config", "validate"]);
    assert!(!o.status.success());
    assert!(!String::from_utf8_lossy(&o.stderr).contains("secret-canary"));
    assert!(run(&["--skill"]).status.success());
}
