---
name: zitadel
description: Design, integrate and operate ZITADEL for multi-tenant SSO. Use for tenant onboarding, role delegation, OIDC client design, sign-in diagnosis and self-hosted identity operations. Includes Cargo installation for the zictl CLI and MCP server.
---

# ZITADEL

Distinguish the identity instance, the organization managing an account, the project owning an application, and the organization granting access. They can differ. For CLI syntax use `zictl --skill` where available.

## Install the CLI and MCP server with Cargo

Both run from one `zictl` binary. Installing this skill only adds instructions. Check `zictl --version` and `zictl mcp --help` first. If installation is needed, use Rust 1.95 or newer and choose one source.

- For browser login, named profiles and MCP admin mode, run `cargo install --git https://github.com/OpenHATOS/zictl.git --locked zictl`. From a checkout, use `cargo install --path . --locked` at the crate root.
- For the crates.io release, run `cargo install zictl --locked`. Version 0.1.0 supports token authentication and MCP. It lacks the profile, browser login and `--admin` options.

Ensure Cargo's binary directory (usually `~/.cargo/bin`) is on PATH for the shell and MCP host. Verify with `zictl --version` and `zictl mcp --help`. If the host has a different PATH, use the absolute binary path.

For a token-based connection with either build, set `ZITADEL_ISSUER`, `ZITADEL_ORG_ID` and `ZITADEL_TOKEN_FILE` in the MCP host environment. Use an owner-only token file. For a signed-in Git build, the default profile also works. Configure the host to launch `zictl mcp` over stdio. For clients that use `.mcp.json`, merge this entry into the existing configuration.

```json
{
  "mcpServers": {
    "zictl": { "type": "stdio", "command": "zictl", "args": ["mcp"] }
  }
}
```

Reconnect the host and call `org_show` to confirm the intended organization. Keep credentials out of the JSON. The server starts read-only by default.

## Plan access

- Use a separate project for each product with its own roles. Register separate clients for distinct callback sets, environments and trust boundaries. Keep the built-in management project separate.
- For a customer, grant the product from its owning organization to the customer with only the delegable role keys. A project grant does not assign any user a role. Inspect user assignments separately. Organization administrators have management permissions, which are distinct from product roles.
- For a private product enable the project role check. Decide whether users from other organizations should be allowed before enabling a home-organization project check. An external collaborator can have a legitimate assignment outside their home organization.
- Use issuer and subject as the stable identity. Match the chosen tenant against the organization identified in the project role assignment. Enforce resource ownership in each API and database. Test unassigned users, multiple memberships, incorrect audience, revoked access and tenant switching.

## OIDC integration

Read /.well-known/openid-configuration from the expected HTTPS origin. Require exact issuer equality. Use authorization code with S256 PKCE, exact callback URLs, state and nonce. Keep confidential client credentials on the server. Validate ID token signatures, audience, issuer and lifetime through a maintained OIDC library. For APIs check the access token audience and scopes and use introspection for opaque tokens. Do not treat an ID token as an API credential.

For sign-in failures compare the actual callback and client authentication method to the registration. For access failures check the selected organization, requested audience, role assertion settings and assignments. Check SMTP and sender verification before relying on recovery email. Avoid recording cookies, authorization codes, tokens or recovery URLs.

## Upstream references

Verify version-specific details in the [project guide](https://zitadel.com/docs/guides/manage/console/projects-overview), [claims reference](https://zitadel.com/docs/apis/openidoauth/claims) and [deployment documentation](https://zitadel.com/docs/self-hosting/deploy/kubernetes).
