# zictl hosted read-only MCP endpoint Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking. Commits are not part of these steps: the repo commits only when the user asks.

**Goal:** Serve all zictl Read operations over Streamable HTTP at `https://zictl-mcp.hatchtech.dev/mcp`, authenticated per user with ZITADEL OAuth, running on DOKS ATL1, and add a Claude Code plugin that launches zictl over stdio.

**Architecture:** zictl gains a `--user-tokens` HTTP mode. Each request's bearer token is validated against ZITADEL's userinfo endpoint (cached 60 seconds by SHA-256 of the token) and used for that request's Management API call only. The mode exposes Read operations only and advertises RFC 9728 protected-resource metadata. The image runs in namespace `zictl-mcp` with a Caddy sidecar that terminates TLS, following the `identity-proxy` pattern in `hatch-identity`. The shared `hatchtech-edge` Gateway routes the hostname by TLS passthrough.

**Tech Stack:** Rust 1.95+ (axum, reqwest, rmcp, serde_json, wiremock for tests), Docker, Kubernetes on DigitalOcean (Cilium Gateway API, Cilium network policy), Caddy 2 with Let's Encrypt, Claude Code plugin manifests.

**Spec:** `docs/superpowers/specs/2026-12-21-zictl-hosted-mcp-design.md`

> **Status (2026-12-21):** Task 1 (user-token HTTP mode) is implemented and tested: 24 library tests and 6 CLI tests pass. Task 2 (image) is built. Task 3 (manifests) is in `deploy/k8s`. Task 4 (deploy) is in progress. Caddy is removed: Traefik terminates TLS, see the spec's revision section. Task 5 is not needed, because dynamic client registration is enabled on ZITADEL. Task 6 (Claude Code plugin) is not started.

## Global Constraints

- Public hostname: `zictl-mcp.hatchtech.dev`. Public MCP URL: `https://zictl-mcp.hatchtech.dev/mcp`.
- ZITADEL issuer: `https://id.hatchtech.dev`. Hatch Tech management organization: `404961330831884576`. Hatchtech project for the OAuth client: `404989099288560163`.
- Shared edge IP: `134.199.133.150`. Gateway: `hatchtech-edge/hatchtech-shared`.
- Kubernetes context: `do-atl1-k8s-1-37-0-do-2-atl1-1793724241236`. Namespace: `zictl-mcp`. Do not change `hatch-identity`, `civpulse-*` or the shared Gateway's other routes.
- Registry: `registry.digitalocean.com/hatchk8s`. Image: `registry.digitalocean.com/hatchk8s/zictl-mcp`. Pull secret: `hatchk8s`, copied from `hatch-identity`.
- Hosted mode is read-only. `--admin` and `--allow-write` are rejected with `--user-tokens`.
- Hosted mode binds `0.0.0.0:8787` inside the pod. Port 8787 is reached only through Caddy in the same pod. Cilium policy admits only ports 80 and 443.
- Pod requests: `cpu: 50m`, `memory: 64Mi` per container. Limits: `memory: 256Mi`.
- Keep the loopback HTTP mode and its `ZICTL_MCP_TOKEN` behavior unchanged.
- Never place tokens, client secrets or session files in Git, manifests or chat.
- Run `cargo fmt --check`, `cargo clippy --locked --all-targets -- -D warnings` and `cargo test --locked` before reporting zictl work as done.

## Review Focus

1. A missing or malformed `Authorization` header returns 401 with `WWW-Authenticate` and `resource_metadata`, not a panic or 500. Test in Task 1.
2. An expired or revoked token gets 401, and a cached success never outlives 60 seconds. Test in Task 1.
3. A valid user with no ZITADEL roles gets a tool error from ZITADEL's 403, and the server keeps serving. Test in Task 1.
4. A request with an `Origin` header or a body over 64 KiB is refused. Test in Task 1.
5. Two requests with different tokens never share a token. Test in Task 1.

---

### Task 1: User-token HTTP mode in zictl

**Files:**
- Create: `src/hosted.rs`
- Modify: `src/lib.rs` (the `mcp` subcommand flags and dispatch), `src/api.rs` (two methods), `src/mcp.rs` (routing for user-token mode), `src/main.rs` only if the module list requires it
- Test: `src/hosted.rs` (`#[cfg(test)] mod tests`, wiremock), following how the existing `src/api.rs` tests point `Api` at a mock origin

**Interfaces:**
- Produces (`src/api.rs`):
  - `pub fn for_request_token(&self, token: &str) -> Result<Api>`: clone with the token replaced and `browser` set to `None`. Validates the token with the same rules as `Api::new`.
  - `pub async fn userinfo_subject(&self, token: &str) -> Result<String>`: GET `{issuer}/oidc/v1/userinfo` with `Authorization: Bearer <token>`. Returns `sub` on 200. Returns an error on any other status.
- Produces (`src/hosted.rs`):
  - `pub struct TokenCache` with `pub fn new(ttl: Duration) -> Self` and `pub async fn subject(&self, api: &Api, token: &str) -> Result<String>`. Keyed by the SHA-256 of the token. A successful lookup is cached for `ttl`. Failures are not cached.
  - `pub const PROTECTED_RESOURCE_PATH: &str = "/.well-known/oauth-protected-resource"`
  - `pub fn protected_resource(public_url: &str, issuer: &str) -> serde_json::Value`: returns `{"resource": "<public_url>/mcp", "authorization_servers": ["<issuer>"], "bearer_methods_supported": ["header"], "scopes_supported": ["openid","profile","offline_access"]}`.
  - `pub fn www_authenticate(public_url: &str) -> String`: returns `Bearer resource_metadata="<public_url>/.well-known/oauth-protected-resource"`.
- Produces (`src/lib.rs`): the `mcp` subcommand gains `--user-tokens` (flag), `--public-url <URL>` (required with `--user-tokens`), `--oauth-client-id <ID>` (recorded for the metadata and log only), `--bind <IP>` (default `127.0.0.1`, used only with `--http`). `--user-tokens` conflicts with `--admin`, `--allow-write`, `--token-file` and `ZITADEL_TOKEN`.

- [ ] **Step 1: Write failing tests in `src/hosted.rs`**

Cover, in this order, each with an assertion on status and body:
- `protected_resource` returns the exact JSON shape above for `public_url = "https://zictl-mcp.hatchtech.dev"`, `issuer = "https://id.hatchtech.dev"`.
- `TokenCache::subject` calls the mock userinfo once for two calls within the TTL (`wiremock` `expect(1)`), and calls it again after the TTL passes (use a 50 ms TTL and sleep 60 ms).
- A mock userinfo returning 401 makes `subject` return an error, and a second call hits the mock again (failures are not cached).
- `for_request_token("bad token with space")` returns an error.
- Requests with two different tokens each reach userinfo with their own bearer value (Review Focus 5).

- [ ] **Step 2: Run the tests to verify they fail**

Run: `cargo test --locked hosted::`
Expected: FAIL, with unresolved items in `hosted`.

- [ ] **Step 3: Implement `src/hosted.rs` and the two `Api` methods**

Use `sha2` only if it is already in `Cargo.lock`. Otherwise use the `openidconnect` crate's re-exported digest or add `sha2` with `cargo add sha2 --no-default-features` and record it. The cache is a `tokio::sync::Mutex<HashMap<[u8; 32], (String, Instant)>>`. Evict expired entries on each insert.

- [ ] **Step 4: Run the tests to verify they pass**

Run: `cargo test --locked hosted::`
Expected: PASS for all cases.

- [ ] **Step 5: Write failing HTTP tests for the user-token router**

In `src/mcp.rs` tests or `tests/hosted.rs`, using the router that `serve` builds, assert:
- `GET /healthz` returns 200 and the body `ok`, with no Authorization header (Review Focus 4 is not affected here).
- `GET /.well-known/oauth-protected-resource` returns 200 with the JSON from `protected_resource`.
- `POST /mcp` with no Authorization returns 401 and `WWW-Authenticate` equal to `www_authenticate(public_url)`. A malformed header such as `Basic abc` also returns 401 (Review Focus 1).
- `POST /mcp` with `Origin: https://evil.example` returns 403 (Review Focus 4).
- `POST /mcp` with a 70 KiB body returns 413 (Review Focus 4).
- `POST /mcp` with a bearer token that mock userinfo rejects returns 401 (Review Focus 2).
- A `tools/call` for `project_list` with a valid token sends the `Authorization` header carrying that same token to the mock Management API path (Review Focus 5).
- A mock Management API returning 403 becomes a structured tool error, and a later call in the same test still succeeds (Review Focus 3).
- `tools/list` returns no tool whose name ends in `_create`, `_invite`, `_deactivate`, `_reactivate`, `_delegate`, `_revoke`, `_create_web` (read-only enforcement).

- [ ] **Step 6: Run the HTTP tests to verify they fail**

Run: `cargo test --locked user_tokens`
Expected: FAIL.

- [ ] **Step 7: Implement the router and CLI wiring**

In `src/mcp.rs`, add a `serve_user_tokens` branch used when `--user-tokens` is set. It builds an `axum::Router` with:
- `/healthz` and `/.well-known/oauth-protected-resource` unauthenticated.
- `/mcp` behind a middleware that rejects any `Origin` header with 403, requires `Bearer` in `Authorization` (401 with `www_authenticate`), and calls `TokenCache::subject`. On success it inserts the validated token into request extensions. The `StreamableHttpService` factory builds a `Server` whose `api` is `api.for_request_token(token)`. Use the same `Server` type and `call_tool` path as the existing mode. The request-scoped `Server` is created per request, not shared.
- `DefaultBodyLimit` of 65536 bytes on `/mcp`.
- `available()` filters to `Mode::Read` in this branch regardless of `admin` or `allow`.

In `src/lib.rs`, validate the flag combinations above with `ensure!` and the error text "Use --user-tokens without --admin, --allow-write or a static token". Bind with `TcpListener::bind((bind, port))`.

- [ ] **Step 8: Run the full zictl check suite**

Run: `cargo fmt --check && cargo clippy --locked --all-targets -- -D warnings && cargo test --locked`
Expected: all pass with no warnings.

- [ ] **Step 9: Check the loopback mode is unchanged**

Run: `cargo test --locked`
Expected: existing `tests/cli.rs` and `api.rs` tests still pass. Also run `python3 tests/mcp.py target/debug/zictl` and expect its existing pass output.

---

### Task 2: Container image

**Files:**
- Create: `Dockerfile`, `.dockerignore`

**Interfaces:**
- Consumes: the `zictl` binary built with `--locked` from Task 1.
- Produces: image entrypoint `zictl`, runs as uid 10001, exposes 8787 inside the pod.

- [ ] **Step 1: Write the Dockerfile**

Two stages. Builder: `rust:1.95-bookworm`, `cargo build --release --locked`. Runtime: `debian:bookworm-slim`, install `ca-certificates`, copy `/src/target/release/zictl` to `/usr/local/bin/zictl`, `USER 10001:10001`, `ENTRYPOINT ["/usr/local/bin/zictl"]`. Pin base images by digest, taken from `docker pull` output. The release profile has `strip = true`.

- [ ] **Step 2: Write `.dockerignore`**

Exclude `target`, `.git`, `remote`, `docs`, `.claude`, `.codex`, `tests`, and `*.secret`.

- [ ] **Step 3: Verify the image**

Run: `docker build -t registry.digitalocean.com/hatchk8s/zictl-mcp:0.2.0 .`
Then: `docker run --rm registry.digitalocean.com/hatchk8s/zictl-mcp:0.2.0 --version`
Expected: `zictl 0.2.0`.

---

### Task 3: Kubernetes manifests

**Files:**
- Create: `deploy/k8s/zictl-mcp.yaml` (one file, multiple documents: Namespace, PersistentVolumeClaim, ConfigMap, Deployment, Service, CiliumNetworkPolicy; plus ReferenceGrant, TLSRoute and HTTPRoute resources in `hatchtech-edge` in a second file `deploy/k8s/edge-routes.yaml`)

**Interfaces:**
- Consumes: image from Task 2 (use the digest from the push in Task 4), the Task 5 OAuth client ID as the value of `--oauth-client-id`.
- Produces: Service `zictl-mcp` in `zictl-mcp` on ports 80 and 443, which the TLSRoute and HTTPRoute reference.

- [ ] **Step 1: Write the namespace, PVC and ConfigMap**

PVC `zictl-mcp-acme`, 1Gi, `storageClassName: do-block-storage-retain`, `ReadWriteOnce`. ConfigMap `zictl-mcp` with key `Caddyfile` copied from the `identity-proxy` pattern in `proxy.yaml`, changed as follows: site `https://zictl-mcp.hatchtech.dev:8443`, `reverse_proxy 127.0.0.1:8787`, `header Strict-Transport-Security "max-age=86400"`, and the same HTTP-to-HTTPS redirect on `:8080`.

- [ ] **Step 2: Write the Deployment**

Name `zictl-mcp`, `strategy: Recreate`, `automountServiceAccountToken: false`, `nodeSelector: {doks.digitalocean.com/node-pool: pool-s5-4gb}`, `runAsNonRoot`, `seccompProfile: RuntimeDefault`, `imagePullSecrets: [{name: hatchk8s}]`.
- Container `zictl`: image from Task 2, args `["mcp","--http","8787","--bind","0.0.0.0","--user-tokens","--issuer","https://id.hatchtech.dev","--org-id","404961330831884576","--public-url","https://zictl-mcp.hatchtech.dev","--oauth-client-id","<FROM_TASK_5>"]`, readiness on `GET /healthz` port 8787, `readOnlyRootFilesystem: true`, `capabilities.drop: [ALL]`, `allowPrivilegeEscalation: false`, `HOME=/tmp` and `XDG_STATE_HOME=/tmp` from an `emptyDir`.
- Container `caddy`: same digest as `identity-proxy` in `hatch-identity`. Mount the ConfigMap at `/etc/caddy` and the PVC at `/data`. Readiness on TCP 8443. Same security context as `identity-proxy`.

- [ ] **Step 3: Write the Service and network policy**

Service `zictl-mcp`, selector `app: zictl-mcp`, ports `http:80→8080` and `https:443→8443`. CiliumNetworkPolicy `zictl-mcp`: ingress only to ports 80 and 443 from the entities and selectors that `hatch-identity`'s `ciliumnetworkpolicy/proxy` allows for the edge. Egress: DNS to `kube-dns`, and TCP 443 to `world` for `id.hatchtech.dev`. Copy the exact fields from the existing policy; do not invent selectors.

- [ ] **Step 4: Write the edge routes**

In `deploy/k8s/edge-routes.yaml`: a ReferenceGrant in `zictl-mcp` allowing TLSRoute and HTTPRoute from `hatchtech-edge` to Service `zictl-mcp`. A TLSRoute in `hatchtech-edge` with `hostnames: [zictl-mcp.hatchtech.dev]`, parent `hatchtech-shared` section `tls`, backend `zictl-mcp` port 443. An HTTPRoute in `hatchtech-edge` with the same host, parent section `http`, backend port 80. Shape copied from `routes.yaml` in the parent directory.

- [ ] **Step 5: Validate the manifests**

Run: `kubectl --context do-atl1-k8s-1-37-0-do-2-atl1-1793724241236 apply --dry-run=server -f deploy/k8s/zictl-mcp.yaml -f deploy/k8s/edge-routes.yaml`
Expected: every object reports `created (server dry run)` or `configured (server dry run)`. Anything else stops the task.

---

### Task 4: Push, deploy, and DNS

**Files:** none in the repo.

**Interfaces:**
- Consumes: image from Task 2, manifests from Task 3, OAuth client ID from Task 5 (Task 5 must run before this task's rollout step; the deployment can start with the placeholder replaced in Task 5 step 3).

- [ ] **Step 1: Push the image**

Run: `doctl registry login` then `docker push registry.digitalocean.com/hatchk8s/zictl-mcp:0.2.0`. Record the digest from the push output in the Deployment's image reference.

- [ ] **Step 2: Apply the namespace, PVC, ConfigMap, Deployment, Service and network policy first**

Run: `kubectl apply -f deploy/k8s/zictl-mcp.yaml` (after copying the `hatchk8s` pull secret from `hatch-identity` into `zictl-mcp`). Then `kubectl -n zictl-mcp rollout status deploy/zictl-mcp --timeout=5m`.
Expected: rollout completes, `kubectl -n zictl-mcp logs deploy/zictl-mcp -c zictl` shows the listening line with no token values.

- [ ] **Step 3: Apply the edge routes**

Run: `kubectl apply -f deploy/k8s/edge-routes.yaml`. Then `kubectl -n hatchtech-edge get tlsroute,httproute` and check `Accepted` and `ResolvedRefs` are True.

- [ ] **Step 4: Test with a DNS override before adding DNS**

Run: `curl -sS --resolve zictl-mcp.hatchtech.dev:443:134.199.133.150 https://zictl-mcp.hatchtech.dev/healthz`
Expected: `ok` with a valid certificate. Then run the same with `/.well-known/oauth-protected-resource` and expect the JSON from Task 1. Then run `curl -sS -i --resolve ... -X POST https://zictl-mcp.hatchtech.dev/mcp` and expect `401` with `WWW-Authenticate`.

- [ ] **Step 5: Add the DNS record**

Only after Step 4 passes: add a DNS-only A record `zictl-mcp.hatchtech.dev` to `134.199.133.150`. Find the zone's provider first, then create the record. Confirm with `dig +short zictl-mcp.hatchtech.dev @1.1.1.1`.

---

### Task 5: ZITADEL OAuth client for claude.ai

**Files:** none in the repo. Record the non-secret client ID in the Task 3 ConfigMap or Deployment args.

**Interfaces:**
- Produces: `<OAUTH_CLIENT_ID>` used by Task 3 Step 2, and a secret file in the private app-secrets directory that is never displayed.

- [ ] **Step 1: Confirm the claude.ai callback URL**

Ask Kerry to confirm the claude.ai connector OAuth callback URL from the connector settings, because it has not been verified. Do not guess it.

- [ ] **Step 2: Dry-run the app creation**

Run: `zictl --profile hatchtech --org-id 404961330831884576 app create-web --project-id 404989099288560163 --name "claude.ai zictl" --redirect-uri "<CALLBACK FROM STEP 1>" --secret-out "$HOME/.config/zictl/claude-ai.secret" --dry-run`
Expected: the planned method, URL and body with no network request. Show Kerry the output and wait for an explicit yes. This creates an app in production ZITADEL.

- [ ] **Step 3: Apply the app creation after explicit approval**

Run the same command with `--apply` in place of `--dry-run`. Record the returned client ID. Do not print the secret file. Store it only in the claude.ai connector settings.

- [ ] **Step 4: Re-run the Task 3 Step 2 args with the client ID**

Update the Deployment args with the real client ID, then `kubectl -n zictl-mcp rollout restart deploy/zictl-mcp`.

---

### Task 6: Claude Code plugin

**Files:**
- Create: `.claude-plugin/plugin.json`, `.claude-plugin/marketplace.json`, `.mcp.json`
- Existing, reused unchanged: `skills/zictl/SKILL.md`, `skills/zitadel/SKILL.md`

**Interfaces:**
- Consumes: the `zictl` binary on PATH (the GitHub or local build).
- Produces: a plugin named `zictl` that provides both skills and a stdio MCP server.

- [ ] **Step 1: Write `.claude-plugin/plugin.json`**

Fields: `name: "zictl"`, `version: "0.2.0"`, `description` taken from `Cargo.toml`, `license: "MIT OR Apache-2.0"`, `repository: "https://github.com/OpenHATOS/zictl"`. Skills are discovered from `skills/` at the plugin root.

- [ ] **Step 2: Write `.mcp.json`**

```json
{
  "mcpServers": {
    "zictl": { "type": "stdio", "command": "zictl", "args": ["mcp", "--profile", "hatchtech"] }
  }
}
```

No `--admin`, no `--allow-write`. Reads only by default.

- [ ] **Step 3: Write `.claude-plugin/marketplace.json`**

Name `zictl`, one plugin entry with `name: "zictl"` and `source: "./"`.

- [ ] **Step 4: Validate**

Run: `python3 -m json.tool .claude-plugin/plugin.json`, the same for `marketplace.json` and `.mcp.json`. Then, if the Claude Code CLI exposes plugin validation, run it on the repo root. Expected: valid JSON and no validation errors.

---

### Task 7: Documentation and final verification

**Files:**
- Modify: `README.md` (a new "Hosted read-only endpoint" section and a "Claude Code plugin" section, both short)

- [ ] **Step 1: Document the two new paths**

State the URL, that the endpoint is read-only, the OAuth client it uses, that writes stay local, and that Claude Code uses the plugin manifest. Do not include any ID other than the public hostname and the org ID already in the README.

- [ ] **Step 2: Run the whole check suite**

Run: `cargo fmt --check && cargo clippy --locked --all-targets -- -D warnings && cargo test --locked && cargo build --locked && python3 tests/mcp.py target/debug/zictl`
Expected: all pass.

- [ ] **Step 3: Run the live checks**

Run: `curl -sS https://zictl-mcp.hatchtech.dev/healthz` and `curl -sS -i -X POST https://zictl-mcp.hatchtech.dev/mcp`. Expected: `ok` and `401` with `WWW-Authenticate`.
Then, with a claude.ai connector session, call `org_show` and confirm a read works and a write tool is not listed.

- [ ] **Step 4: Report**

Report the image digest, the live URL, the DNS record, the client ID (non-secret), and anything skipped. Leave changes uncommitted for review.

---

## Self-review

- Spec coverage: user-token mode (Task 1), hosted deployment (Tasks 2–4), claude.ai OAuth client (Task 5), Claude Code plugin (Task 6), docs and verification (Task 7). Read-only enforcement is covered in Task 1 Steps 5 and 7.
- Interface consistency: `for_request_token`, `userinfo_subject`, `TokenCache::subject`, `protected_resource`, `www_authenticate` are defined once in Task 1 and referenced by the same names in Task 1 tests.
- Open items deliberately left for the user: the claude.ai callback URL (Task 5 Step 1) and the production app creation (Task 5 Step 3).
