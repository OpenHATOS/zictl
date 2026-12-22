# zictl

Rust command-line client and MCP server for ZITADEL. The two interfaces use the same operation registry. Built against the API contracts for ZITADEL v4.22.1, including v2 Organizations and the Management v1 API. Some v1 methods are deprecated upstream. Recheck the [management definitions](https://github.com/zitadel/zitadel/blob/v4.22.1/proto/zitadel/management.proto) before upgrading the instance.

## Install the agent skills

The [skills.sh CLI](https://skills.sh/docs/cli) can install either skill independently. Run these commands in the project where you want to use them. The first lists the available skills and the second installs both for Codex.

```sh
npx skills add OpenHATOS/zictl --list
npx skills add OpenHATOS/zictl --skill zictl zitadel -a codex
```

Choose just `--skill zictl` for CLI and MCP operations or `--skill zitadel` for identity design and troubleshooting. Omit `-a codex` to choose another agent. Add `-g` for a user-wide installation. Both skills include Cargo setup instructions.

## Install the CLI and MCP server

Use Rust 1.95 or newer. The CLI and stdio or HTTP MCP server share one executable. Install the GitHub build for browser login, profiles and MCP admin mode.

```sh
cargo install --git https://github.com/OpenHATOS/zictl.git --locked zictl
zictl --version
zictl mcp --help
```

Alternatively, run `cargo install --path . --locked` from this checkout or `cargo install zictl --locked` for the crates.io release. Version 0.1.0 supports token-based CLI and MCP access. The browser profile example below requires the GitHub build.

## First run

```sh
zictl --profile example config init --issuer https://id.example.org --client-id 123 --org-id 456 --trusted-audience 789 --trusted-audience 101
zictl config validate
zictl auth login https://id.example.org
zictl auth status
zictl --help
zictl --skill
zictl skill zitadel
zictl issuer show --json
```

Before running the example, register a public Native OIDC app in your own ZITADEL project. Enable authorization code with S256 PKCE and refresh tokens, use no client secret and register exactly `http://127.0.0.1:49167/callback`. Restrict login to authorized users with a project role check. Management rights come from the user's existing ZITADEL roles.

Replace the HTTPS origin and all IDs. For additional ID token audiences, verify the native app project ID and built-in ZITADEL project ID independently in the console. Add only the verified IDs with repeated --trusted-audience flags. The client ID is always required in the audience.

The first profile becomes the default. Edit `$XDG_CONFIG_HOME/zictl/config.toml` (default `~/.config/zictl/config.toml`) to change existing profiles. Use `zictl config show` to check settings.

```toml
default_profile = "example"

[profiles.example]
issuer = "https://id.example.org"
client_id = "123"
org_id = "456"
trusted_audiences = ["789", "101"]
```

Run `zictl auth login` again to sign in with the selected profile. Use --no-browser to open the private one-time link manually on the same machine. Review the requested permissions locally and continue to ZITADEL. The CLI requests consent for OpenID, profile, offline access and the [ZITADEL API audience](https://zitadel.com/docs/guides/integrate/zitadel-apis/access-zitadel-apis). An existing SSO session can skip the provider prompt.

CLI and MCP refresh access automatically. Use `zictl auth refresh` to force renewal. Tokens are stored unencrypted in `$XDG_STATE_HOME/zictl/sessions/<profile>.json` (default `~/.local/state/zictl/sessions/`, mode 0600 on Unix). Protect this directory. `zictl auth logout` forgets the local session. Provider sessions and grants remain active.

Use an HTTPS origin with no path. CLI flags take precedence over corresponding environment variables. Use separate profiles for different issuers or clients.

| Setting | Environment | Command option |
|---|---|---|
| Profile | ZICTL_PROFILE | --profile |
| Native client ID | ZICTL_CLIENT_ID | --client-id |
| Issuer | ZITADEL_ISSUER | --issuer |
| Management organization | ZITADEL_ORG_ID | --org-id |
| Owner-only file containing a raw bearer token | ZITADEL_TOKEN_FILE | --token-file |
| Bearer token when no file is configured | ZITADEL_TOKEN | None |
| Local Streamable HTTP bearer token | ZICTL_MCP_TOKEN | None |

Credential precedence is --token-file or ZITADEL_TOKEN_FILE, then ZITADEL_TOKEN, profile token_file (relative to the config directory or absolute), then the browser session. For automation use an expiring service account PAT or short-lived access token with only the roles needed for the operation. See [ZITADEL service accounts](https://zitadel.com/docs/guides/integrate/service-accounts). Do not save credentials in Git or MCP configuration. Unix token files must be readable only by the owner. A token file is read once at startup. Restart MCP after rotating credentials.

## Manage resources

```sh
export ZITADEL_ORG_ID=123456789
zictl org show
zictl policy show
zictl project list --json --limit 50 --offset 0
zictl project create --name Example --dry-run
zictl role create --project-id 123 --key viewer --name Viewer --dry-run
zictl app create-web --project-id 123 --name Console \
  --redirect-uri https://example.org/api/v1/auth/oidc/callback \
  --secret-out "$HOME/.config/zictl/new-client.secret" --dry-run
```

Use --dry-run without a token to inspect method, URL, organization and body. It performs no network or file writes. Replace it with --apply to execute a mutation. Reads return pretty JSON by default, or compact JSON with --json. Each list request returns one page. Errors go to stderr. Exit codes are 0 for success, 2 for argument parsing errors and 1 for runtime or validation errors.

| Group | Actions |
|---|---|
| issuer | show |
| org | list, show, domains, members, create |
| policy | show |
| user | list, show, invite, deactivate, reactivate |
| project | list, show, create |
| role | list, create |
| app | list, show, create, create-web |
| grant | list, create |
| assignment | list, create, delegate, revoke |

Organization list and create apply across the instance. The organization header selects context for the Management API. Only ZITADEL enforces actual permissions. New organizations have no assigned administrators. User invitation can trigger email. New projects require a role at login. Grant roles from the owning project to another organization, then use assignment delegate with the project grant ID in the receiving organization. To revoke use the user assignment ID.

Public app registration uses authorization code and a public browser client. The client must use PKCE S256. Confidential web clients use client_secret_post. Register an exact HTTPS redirect. Confidential registration reserves a new file before sending the request, mode 0600 on Unix. Use a private directory and move the secret into a secret manager. If a write fails, verify server state before retrying. A reserved file may be empty. Never forward the secret file to a model.

## MCP

For a local stdio client, configure a server using an absolute executable path available on that host. Example Codex configuration for a read-only process follows. Pass the token file path through the host environment. This example does not create an account or configure credentials.

```toml
[mcp_servers.zictl]
command = "zictl"
args = ["--org-id", "123456789", "mcp"]
env_vars = ["ZITADEL_ISSUER", "ZITADEL_TOKEN_FILE"]
```

For Streamable HTTP, inject a separate random ZICTL_MCP_TOKEN of at least 32 characters into both processes. Start `zictl mcp --http 8787`. Use `http://127.0.0.1:8787/mcp` with an Authorization bearer header. The server binds IPv4 loopback only and rejects browser Origin headers. Use --http 0 to choose an available port. The listening URL is written to stderr. Do not expose the process directly to the internet.

Both transports default to read-only. Tools use group_action names and snake_case argument keys. An operator can enable individual mutations at startup with repeated flags such as `zictl mcp --allow-write project_create --allow-write role_create`. A client with access to that process can invoke enabled operations immediately. There is no extra interactive confirmation. Use `zictl mcp --admin` to enable every supported operation, including future additions. This requires a management organization. ZITADEL still enforces the signed-in account's roles. Only connect trusted clients. In admin mode, app_create_web accepts a secret_out label of 1–200 ASCII letters, digits, underscores or hyphens. The secret goes into a new owner-only file at `$XDG_STATE_HOME/zictl/app-secrets/<label>.secret` (default `~/.local/state/zictl/app-secrets/`). The CLI continues to take a path. Keep each process scoped to one management organization and isolate credentials between tenants. The server does not accept arbitrary URLs or shell commands as tools.

## Hosted read-only endpoint

`zictl mcp --http PORT --user-tokens --public-url https://HOST` serves the Read operations over Streamable HTTP at `https://HOST/mcp`. There is no shared secret. Each request carries its caller's ZITADEL access token. The server checks that token with the issuer's userinfo endpoint, caches a success for 60 seconds, and makes the Management API call with that same token. ZITADEL enforces roles on every call. This mode refuses `--admin`, `--allow-write`, `--token-file` and `ZITADEL_TOKEN`. It serves `/healthz` and `/.well-known/oauth-protected-resource` without authentication, and it refuses browser `Origin` headers. Requests must carry the public host name in `Host`, because Streamable HTTP checks the host allowlist.

Deployment manifests are in `deploy/k8s`. The pod runs plain HTTP on port 8080 behind the shared Traefik, which terminates TLS with the cert-manager certificate. The `--bind` address defaults to `127.0.0.1`, and the container sets `0.0.0.0`. Build the image from this checkout with `docker build -t IMAGE .`.

Test locally with `curl --resolve HOST:PORT:127.0.0.1 http://HOST:PORT/healthz`, where HOST is the value passed to `--public-url`.

## Claude Code plugin

This repository is also a Claude Code plugin marketplace. The plugin bundles the `zictl` and `zitadel` skills and starts `zictl mcp --profile hatchtech` over stdio. It stays read-only, and it needs the `zictl` binary on PATH and a `hatchtech` profile from `zictl config init`. Install it in Claude Code with:

```
/plugin marketplace add OpenHATOS/zictl
/plugin install zictl --marketplace OpenHATOS/zictl
```

Writes stay a local, explicit choice. Add `--admin` or `--allow-write` to your own configuration only when you need them.

## Development

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo build --locked
python3 tests/mcp.py target/debug/zictl
cargo audit
```

The tests use local mocks, dummy tokens and isolated client processes. The executable embeds the same Markdown at build time. Rebuild and refresh installed copies when updating either skill.

## License

Dual licensed under MIT or Apache-2.0 at your option.

### Dependency audit

The 0.2.0 lockfile includes two transitive dependencies through openidconnect flagged by cargo audit. [RUSTSEC-2023-0071](https://rustsec.org/advisories/RUSTSEC-2023-0071.html) concerns RSA private-key operations. Browser login uses public keys to verify signatures. [RUSTSEC-2026-0543](https://rustsec.org/advisories/RUSTSEC-2026-0543.html) reports chrono as unmaintained. Recheck both when updating openidconnect.

### Security scans

[![Security](https://github.com/OpenHATOS/zictl/actions/workflows/security.yml/badge.svg)](https://github.com/OpenHATOS/zictl/actions/workflows/security.yml)

Run `just scan` at the repository root. The Security workflow runs the same command on pushes, pull requests, manual dispatch and Mondays at 06:23 UTC. All four checks run even if one fails. Run individual checks to investigate a failure.

| Command | Coverage and failure policy |
|---|---|
| `just trufflehog` | Git history. Fails on suspected secrets or scan errors. Provider verification is disabled. Output is limited to detector and location metadata. |
| `just gitleaks` | Git history and working files, including uncommitted changes. Fails on findings with redacted output. Excludes Cargo build products and Git metadata. |
| `just trivy` | Filesystem dependency and configuration checks. Fails on high or critical findings. |
| `just audit` | Cargo.lock against RustSec. Reports the two existing findings above and fails on new advisories or warnings. The baseline in scripts/audit.sh matches exact advisory, crate and version tuples. Remove entries as dependencies are fixed. |
| `just audit-strict` | Fails on all RustSec vulnerabilities and warnings, including both existing findings. |

Use a full Git checkout. Install Bash, Git, jq, Cargo, just, TruffleHog, Gitleaks, Trivy and cargo-audit on PATH. Database updates need network access. On Linux x86-64, the following installs the same five checksum-pinned tools used in CI into the ignored target directory. The installer also requires curl, tar and sha256sum.

```sh
scripts/install-scanners.sh target/scanners
export PATH="$PWD/target/scanners:$PATH"
just scan
```

When updating the pinned tools, verify the version and SHA-256 of each release archive before changing scripts/install-scanners.sh. If a real credential appears in history, revoke or rotate it immediately and keep its value out of issue reports.
