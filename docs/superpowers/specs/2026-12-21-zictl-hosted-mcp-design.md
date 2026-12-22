# zictl hosted read-only MCP endpoint and plugins

Date: 2026-12-21
Status: approved approach (hosted endpoint, read-only first, deploy to DOKS ATL1). Calls marked **(my call)** were made without a separate answer and can be changed.

## Intent

Kerry wants to manage the Hatch Tech ZITADEL at https://id.hatchtech.dev from both Claude Code (locally) and claude.ai. Claude Code runs zictl over stdio on the workstation. claude.ai runs in Anthropic's cloud and can only reach a public HTTPS MCP endpoint that signs users in, so the endpoint must be hosted. The first release is read-only, so nothing a claude.ai session does can change ZITADEL.

## Goals

- claude.ai custom connector to `https://zictl-mcp.hatchtech.dev/mcp` that exposes all zictl Read operations.
- Each person authenticates with their own ZITADEL account through OAuth. ZITADEL roles decide what the call can read. The server never uses a shared management credential.
- Runs in the existing DOKS cluster (context `do-atl1-k8s-1-37-0-do-2-atl1-1793724241236`) behind the shared `hatchtech-edge` Gateway, with TLS certificates from Let's Encrypt.
- Claude Code gets a plugin that bundles the zictl and zitadel skills and launches `zictl mcp` over stdio.

## Non-goals (this release)

- Write operations over the hosted endpoint. They need a separate design for confirmation, audit and per-tool gating.
- Replacing the stdio or loopback modes. They stay as they are.
- Use of the existing `remote/` directory, which holds Cloudflare Worker dependencies and no source. It is out of scope and was not touched.

## Anti-goals

- Shared static bearer tokens on the public endpoint.
- A public endpoint that accepts unauthenticated calls to any tool. `/healthz` is the only unauthenticated route, and it returns no ZITADEL data.
- Exposing the `--admin` configuration from the parent `.mcp.json` over the network.

## Constraints

- ZITADEL discovery at `/.well-known/openid-configuration` has no `registration_endpoint`, so claude.ai needs a pre-registered OAuth client. `/.well-known/oauth-authorization-server` and `/.well-known/oauth-protected-resource` return 404 on ZITADEL, so the MCP server must advertise protected-resource metadata itself and point at the OIDC issuer.
- The shared Gateway `hatchtech-shared` passes port 443 through as TLS passthrough, with ALPN disabled. The backend must terminate TLS itself. The existing `identity-proxy` pattern (Caddy with ACME HTTP-01 on port 80) is the model to reuse.
- The zictl HTTP mode binds `127.0.0.1` only and rejects requests carrying an `Origin` header. Both behaviours stay, except that the hosted mode binds `0.0.0.0` inside the pod and the Caddy sidecar is the only path to it.
- The cluster's pool-s5-4gb nodes have high memory reservations. Pods need small requests (about 50m CPU and 64 Mi memory for zictl, the same for Caddy).
- Registry: `registry.digitalocean.com/hatchk8s`, pull secret `hatchk8s`.

## Approaches considered

1. **Per-user ZITADEL sign-in, read-only (chosen).** Each user's ZITADEL token goes to the management API. ZITADEL enforces roles on every call. Needs a server change: accept a per-request bearer token instead of one token per process.
2. Cloudflare Tunnel to the workstation plus Access. Rejected: depends on the workstation being on, and access is gated outside ZITADEL roles.
3. A Cloudflare Worker that reimplements the operations. Rejected: duplicates the operation registry, which the README says must stay single.

## Design

### zictl server change

`zictl mcp --http <port> --user-tokens --public-url https://zictl-mcp.hatchtech.dev --oauth-client-id <id> --bind 0.0.0.0`

- In `--user-tokens` mode, the server takes no static `ZICTL_MCP_TOKEN` and no `--token-file`. Each request must carry `Authorization: Bearer <access token>`.
- Token validation: the server calls the ZITADEL userinfo endpoint with the token (`/oidc/v1/userinfo`) and caches a success for 60 seconds by SHA-256 of the token. This works with opaque ZITADEL access tokens and needs no client secret **(my call)**. A 401 from userinfo gives a 401 to the caller.
- The validated token is passed to `Api` for that request only. ZITADEL enforces authorization on the management call. The server never retains the token after the request.
- Only Read operations are registered in this mode. `--allow-write` and `--admin` are rejected at startup with a clear error. This is a startup check and a catalog filter, not an endpoint-level policy.
- Unauthenticated requests to `/mcp` get `401` with `WWW-Authenticate: Bearer resource_metadata="https://zictl-mcp.hatchtech.dev/.well-known/oauth-protected-resource"`.
- `GET /.well-known/oauth-protected-resource` returns `{"resource":"https://zictl-mcp.hatchtech.dev/mcp","authorization_servers":["https://id.hatchtech.dev"],"bearer_methods_supported":["header"],"scopes_supported":["openid","profile","offline_access"]}`.
- `GET /healthz` returns `200 ok` with no ZITADEL call.
- The `Origin` rejection stays. Request body limit stays at 64 KiB.

### Deployment (DOKS)

- Namespace `zictl-mcp` (separate from `hatch-identity`, so the admin-capable tool is isolated from the identity service). **(my call)**
- Deployment with two containers: `zictl` (built from this repo, image in `registry.digitalocean.com/hatchk8s/zictl-mcp`) and `caddy` (same image pinned by digest as `identity-proxy`). Caddy terminates TLS for `zictl-mcp.hatchtech.dev` and reverse-proxies to `127.0.0.1:8787`.
- ACME state on a 1 GiB `do-block-storage-retain` PVC.
- ConfigMap holds the Caddyfile and non-secret settings (issuer, org ID, public URL, OAuth client ID). No secrets in Git.
- Cilium policy: ingress only from the shared Gateway path. Egress only to `id.hatchtech.dev` over HTTPS and DNS. **(my call)**
- ReferenceGrant in `zictl-mcp` for TLSRoute and HTTPRoute from `hatchtech-edge`. Exact-host TLSRoute on `tls`, HTTPRoute on `http` for the redirect. Route write access stays with the edge administrator.
- DNS: a DNS-only A record for `zictl-mcp.hatchtech.dev` to `134.199.133.150`, added only after the route is Accepted and tested with `curl --resolve`.

### ZITADEL client for claude.ai

- A web application in project `404989099288560163` (the hatchtech project already used by the local profile) **(my call)**. Scopes: `openid profile offline_access` and the ZITADEL API audience. Redirect URI: the value claude.ai's connector uses for its OAuth callback. This must be confirmed before creation, because I have not verified it.
- Creating the app is a production write and needs Kerry's explicit go-ahead. Dry-run first.

### Claude Code plugin

- Repo root: `.claude-plugin/plugin.json`, `.claude-plugin/marketplace.json`, and `.mcp.json` launching `zictl mcp --profile hatchtech` over stdio. The existing `skills/zictl` and `skills/zitadel` are reused.
- The plugin does not include `--admin`. Write access stays a local, explicit choice.

## What is left to the builder

- Exact claude.ai OAuth callback URL and whether connector advanced settings accept a client secret.
- Whether ZITADEL's userinfo endpoint accepts the access tokens zictl gets from `auth login`. This is verified during implementation.
- Hostname DNS zone and provider. Checked when adding the record.

## Verification

- `cargo fmt --check`, `cargo clippy --locked --all-targets -- -D warnings`, `cargo test --locked`.
- New tests: 401 without a token and resource-metadata header; 401 with a token userinfo rejects; read tool call uses the caller's token (wiremock); write flags rejected in user-token mode; `Origin` rejected.
- Deployment: pod Ready, `curl https://zictl-mcp.hatchtech.dev/healthz`, discovery of protected-resource metadata, anonymous `/mcp` returns 401, an authenticated `tools/list` returns only Read tools.

## Revision 2026-12-21: superseding decisions

Made after the design was approved. Where these conflict with the sections above, this section wins.

- **No Caddy.** The Caddy sidecar and its ACME volume were removed. The shared Traefik (`traefik-shared`) terminates TLS for every public hostname.
- **TLS certificates** come from cert-manager (`letsencrypt-prod`, DNS-01 through Cloudflare). The pod runs plain HTTP on 8080. The Certificate for this host is `zictl-mcp/zictl-mcp-hatchtech-dev-tls`.
- **Gateway:** the shared gateway keeps TLS passthrough (TLSRoute `zictl-mcp` in `hatchtech-edge`) and forwards to `traefik-shared:443`. Traefik routes by Host with an Ingress in `zictl-mcp` that uses ingress class `hatchtech-shared`.
- **Dynamic client registration is enabled** on the ZITADEL instance, and its discovery document advertises `registration_endpoint`. claude.ai can register its own OAuth client. The manual ZITADEL app creation in the plan is no longer needed.
- **Flags:** `--bind` is the listen address for `--user-tokens`. `--oauth-client-id` was dropped because the server never uses the client ID.
- **Host allowlist:** the Streamable HTTP server accepts only the host from `--public-url`.
- **Stateless MCP:** rmcp 3.16 runs in stateless mode with `legacy_session_mode(false)`, so there's no `mcp-session-id` handshake.
