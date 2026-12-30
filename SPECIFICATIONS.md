# credentials-refresh — Specification

| Field | Value |
|---|---|
| Status | Implemented MVP (Rust-only, security-hardened) |
| Version | 1.1 |
| Date | 2026-12-06 |
| Primary use case | Local development/test on non-AWS machines before deploying to Lambda, ECS, or EKS |
| Target runtime | Docker Engine / Docker Desktop (Linux, macOS, Windows), Docker Compose |
| Implementation | Rust only. No Python implementation, runtime, or build dependency. |
| Toolchain | Rust 1.100.1 pinned by `rust-toolchain.toml` and the Dockerfile `RUST_VERSION` build arg; edition 2024. |
| Container build | New multi-stage Dockerfile authored from scratch; minimal distroless final image containing only the broker binary and required runtime files. |
| Primary SDK target | AWS SDK for Rust (`aws-config` default credential chain) |

---

## 1. Purpose

Provide a simple, secure way for a developer to run and test an application in a local Docker container with **temporary AWS credentials at startup**, refreshed **without restarting the container, without interactive login inside the container, and without long-term access keys**.

The primary audience is developers working on machines outside AWS who need to test against real AWS services before deploying the same application to Lambda, ECS, or EKS. The application code should use the normal AWS SDK default credential chain in both environments: this broker locally, and the native Lambda execution role / ECS task role / EKS Pod Identity or IRSA in AWS.

The user authenticates with **AWS IAM Identity Center (AWS SSO)** on the host. A small local **credential broker** then:

1. Reuses an existing AWS CLI SSO session when requested, or runs its own browser-based device authorization.
2. Silently refreshes the SSO session when possible.
3. Obtains short-lived role credentials from IAM Identity Center (`GetRoleCredentials`).
4. Serves them through the standard **AWS container credential provider** protocol (`AWS_CONTAINER_CREDENTIALS_FULL_URI`).

The application uses its normal AWS SDK. It does not need:

- `~/.aws/config` or `~/.aws/credentials`;
- `aws sso login` inside the container;
- static `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY`;
- a Docker socket mount;
- application code changes between local Docker and the target AWS environment.

### 1.1 Visual identity

The project includes original visual assets in `assets/`: `logo.svg` is the
scalable source and `logo.png` is a 512×512 export. The logo combines a refresh
ring (automatic credential renewal), a shield (local protection), and a keyhole
(short-lived credentials). The assets are covered by the repository's
Apache-2.0 license.

---

## 2. Goals and non-goals

### 2.1 Goals

- **G1** — No long-term AWS access keys anywhere in the solution.
- **G2** — No AWS configuration file or SSO token cache mounted into the application container.
- **G3** — No interactive authentication inside the application container.
- **G4** — Credentials available before the application starts, and refreshed before expiration.
- **G5** — The application container can keep running across credential refreshes.
- **G6** — Simple adoption through Docker Compose: no application rewrite and no AWS CLI in the application image.
- **G7** — The broker is the only component that can mint credentials; the application only receives short-lived role credentials.
- **G8** — Fail closed: never serve expired credentials.
- **G9** — First-class support for the AWS SDK for Rust, verified by an automated contract test.
- **G10** — Reuse of an existing host `aws sso login` session is optional, read-only, and never gives the long-running broker a mount of the whole `~/.aws` directory.
- **G11** — The application uses the same AWS SDK default provider chain locally and on Lambda/ECS/EKS, so deployment does not require a credential-code branch.
- **G12** — The broker is implemented entirely in Rust. Python is not used in the source tree, build pipeline, or runtime image.
- **G13** — The broker image is built with a multi-stage Dockerfile and ships as a minimal final image containing only the compiled broker and strictly required runtime artifacts.
- **G14** — Persisted SSO session material is encrypted at rest with AES-256-GCM under a key stored separately from the state volume.
- **G15** — The broker must not crash silently or serve stale credentials after a background-refresh failure.
- **G16** — Every credential request is auditable without exposing secret material.

### 2.2 Non-goals

- Replacing IAM execution roles / task roles / Pod Identity / IRSA when running **on AWS**. In Lambda, ECS, EKS, EC2, App Runner, etc., use the native mechanism and do not use this tool.
- Acting as a general AWS API proxy.
- Supporting IAM user access keys.
- Guaranteeing uninterrupted AWS access after the SSO refresh session is no longer valid. Re-authentication is then required, but it happens on the host and does not require rebuilding or redeploying the application.
- Protecting credentials from a fully compromised application process or a compromised Docker host. Any process that can use the credentials can retrieve them; this is inherent to local credential delivery.
- Running the broker itself in production on AWS.
- Kubernetes support in the MVP. Docker Compose is the supported local integration; a Kubernetes mode can be designed later.
- Eliminating all AWS CLI configuration. The AWS CLI may be used on the host for enrollment, but the application container must not need it.

---

## 2.3 Local-to-AWS development flow

The intended workflow is:

```text
Developer machine (non-AWS)                    AWS target
─────────────────────────────                  ──────────
Docker Compose                                 Lambda execution role
  ├─ credentials-broker  ── temporary creds    ECS task role
  └─ application (Rust SDK) ── same SDK code ─► EKS Pod Identity / IRSA
```

The application must not hard-code a credential provider. It should call `aws_config::load_defaults(BehaviorVersion::latest()).await` (or the equivalent default-chain loader for another SDK) and let the environment select the provider:

| Environment | Provider selected by the default chain |
|---|---|
| Local Docker | ECS/container provider via `AWS_CONTAINER_CREDENTIALS_FULL_URI` and `AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE`. |
| Lambda | Lambda execution role. |
| ECS on Fargate/EC2 | ECS task role via the task metadata endpoint. |
| EKS | EKS Pod Identity or IRSA web identity. |

Region should be supplied explicitly by the application configuration or environment in both environments. Local testing must not require the application to know it is using the broker.

---

## 3. Recommended architecture

### 3.1 Decision

Use a **broker sidecar** in the same Docker network namespace as the application:

- The broker listens on `127.0.0.1` only.
- The application reaches it through `AWS_CONTAINER_CREDENTIALS_FULL_URI`.
- The broker authenticates the caller with a per-startup bearer token (`AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE`).
- The broker stores its sensitive SSO session material in a dedicated Docker volume, **not** in the application container and **not** in `~/.aws`.
- The application shares the broker's network namespace, so no port is published on the host or on a Docker bridge network.

This is preferred over mounting a credentials file, injecting environment credentials, or exposing a host-wide HTTP endpoint.

### 3.1.1 Enrollment modes

Two enrollment modes are supported. Both end with the broker owning a protected copy of the SSO session in its state volume.

| Mode | Command | Best for | Security property |
|---|---|---|---|
| **Reuse AWS CLI SSO session** | `credentials-refresh login --from-aws-cli [--profile NAME]` | Developers already using `aws sso login`. | A short-lived helper reads only the selected SSO cache entry; the long-running broker never mounts `~/.aws`. |
| **Native device login** | `credentials-refresh login --sso-start-url ... --sso-region ...` | Developers who do not use the AWS CLI, or who want a fully separate session. | No host AWS directory is read at all. |

AWS CLI reuse requirements:

- The AWS CLI profile must use the modern `sso-session` configuration (or a profile from which the session name, region, start URL, account, and role can be resolved). Legacy non-refreshable SSO profiles are rejected with a clear message.
- The helper resolves one named profile, defaulting to `AWS_PROFILE` or `default`.
- It reads only the corresponding file under `~/.aws/sso/cache/` (or `AWS_CONFIG_FILE` / `AWS_SSO_CACHE_DIR` equivalents). It does not scan or copy unrelated profiles, credentials, or cache files.
- The host AWS directory is mounted **read-only into the one-shot helper only**, not into the `serve` container.
- The helper copies the minimum required fields (client ID, client secret, refresh token/access token, region, expiry) into the broker state volume, then exits.
- The broker does not write back to the AWS CLI cache. After enrollment, it refreshes its own copy in the state volume.
- If the AWS CLI cache has no refresh token or is otherwise incompatible, the helper fails and recommends native device login.

This preserves your existing `aws sso login` workflow without making the long-running broker a consumer of your entire AWS config directory.

### 3.2 Component diagram

```text
 Host                                               Docker
 ──────                                             ──────
 ~/.aws/sso/cache/<session>.json
        │  one-shot `login --from-aws-cli`
        │  read-only mount, selected file only
        ▼
 ┌──────────────── shared network namespace (no published ports) ──────────────┐
 │                                                                             │
 │  ┌──────────────────────┐        HTTP + bearer token                        │
 │  │ credentials-refresh  │◄────────────────────────────────┐                 │
 │  │ broker               │                                 │                 │
 │  │ 127.0.0.1:9911       │      AWS SDK for Rust           │                 │
 │  │                      │      default provider chain     │                 │
 │  │ - SSO session refresh│      (container provider)       │                 │
 │  │ - role credentials   │                          ┌──────┴───────┐         │
 │  │ - cache + scheduler  │                          │ application  │         │
 │  └─────────┬────────────┘                          │ (no AWS      │         │
 │            │                                       │  config/CLI) │         │
 │            │ named state volume                    └──────────────┘         │
 │            ▼                                                                │
 │     SSO session copy,                                                       │
 │     client registration,                                                    │
 │     selected account/role                                                   │
 └─────────────────────────────────────────────────────────────────────────────┘
             │
             ▼
   IAM Identity Center / SSO OIDC
```

Enrollment alternative: `login --sso-start-url ...` performs the device authorization flow directly and never reads `~/.aws`.

### 3.3 Why this design

| Alternative | Decision | Reason |
|---|---|---|
| Mount `~/.aws` into the container | Rejected | Exposes all profiles and SSO cache; violates the requirement. |
| Run `aws sso login` in the container | Rejected | Needs a browser/CLI interaction and interrupts the workload. |
| Pass static STS credentials as environment variables | Rejected | No automatic refresh; values are visible through inspection and process environments. |
| Mount a credentials file and rewrite it | Rejected as primary | SDK file-watching behavior is inconsistent; file may be copied or persisted. |
| `credential_process` | Optional fallback | Can refresh, but requires an AWS config file and a helper binary in the image. |
| Host HTTP endpoint on the LAN/bridge | Rejected | Larger attack surface and platform-specific routing. |
| Sidecar on shared loopback | **Selected** | No published port, no host AWS config, standard SDK protocol. |
| Native AWS task/instance role | Preferred on AWS | No credential delivery needed at all. |

---

## 4. User experience

### 4.1 One-time enrollment

Two equivalent flows are supported. Both are run from the directory containing the Compose file, and neither involves the application image.

**Option A — reuse your existing `aws sso login` (recommended for AWS CLI users):**

```bash
aws sso login --profile dev          # normal host-side AWS CLI login, if not already done

docker compose run --rm \
  -v "$HOME/.aws:/host-aws:ro" \
  credentials-broker login --from-aws-cli --profile dev \
  --account-id 123456789012 --role-name ReadOnlyAccess
```

The one-shot helper:

1. Resolves the selected AWS CLI profile and its SSO session.
2. Reads only the matching SSO token-cache entry from the read-only mount.
3. Copies the minimum session material into the broker's protected state volume, encrypted with AES-256-GCM.
4. Exits. The `$HOME/.aws` mount is not part of the long-running `serve` service.

Account and role can be read from the profile when present. If omitted, the helper may prompt with the accounts/roles available to that SSO session.

**Option B — native device login (no AWS CLI required):**

```bash
docker compose run --rm credentials-broker login \
  --sso-start-url https://example.awsapps.com/start \
  --sso-region eu-west-1 \
  --account-id 123456789012 \
  --role-name ReadOnlyAccess
```

The command registers a public SSO OIDC client if needed, starts device authorization, prints the verification URL/user code, and waits for approval in the host browser. It never reads or mounts `~/.aws`.

In both cases, the application image is not started and no AWS config file is copied into it.

### 4.2 Normal startup

```bash
docker compose up
```

- The broker applies process hardening, loads its encryption key, and decrypts the persisted SSO session.
- The broker validates the scope configuration before any OIDC/SSO call. With
  `scope_mode=none`, behavior is unchanged. With `scope_mode=scoped`, the
  broker obtains source credentials through `GetRoleCredentials`, calls
  `GetScopedCredentials` with the source session as the explicit credential
  provider, validates the scoped response, and caches only the delivered
  credential.
- The broker starts and ensures valid role credentials are available.
- Its health check becomes healthy only when credentials can be served.
- The application starts after the broker is healthy.
- The AWS SDK lazily requests credentials on the first AWS call and refreshes them automatically near expiration.

### 4.3 Re-authentication

When the SSO session can no longer be refreshed:

- The broker stops serving credentials rather than serving expired ones.
- It logs a clear message: `AWS SSO session requires re-authentication; run: docker compose run --rm credentials-broker login`.
- The application process is **not** killed or restarted.
- After the user logs in again, the broker resumes serving credentials without an application restart.

### 4.4 Status and logout

```bash
docker compose run --rm credentials-broker status
docker compose run --rm credentials-broker logout
```

`status` shows account, role, credential expiration, last refresh, and health — never secret values. `logout` deletes local session material and cached credentials. The state encryption key is a separate secret and is not deleted by `logout`.

---

## 5. Functional requirements

| ID | Requirement |
|---|---|
| FR-1 | Support IAM Identity Center using the SSO OIDC device authorization grant. |
| FR-2 | Support importing one selected session from an existing AWS CLI `aws sso login` cache using a read-only, one-shot helper. |
| FR-3 | Support silent SSO access-token refresh using the stored refresh token, when permitted by IAM Identity Center. |
| FR-4 | Obtain role credentials with `sso:GetRoleCredentials` for one configured account and role/permission set. |
| FR-5 | Expose credentials using the AWS container credential provider JSON format. |
| FR-6 | Support `AWS_CONTAINER_CREDENTIALS_FULL_URI` and `AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE`. |
| FR-7 | Pre-fetch credentials before reporting healthy, so application startup is gated on credential availability. |
| FR-8 | Refresh role credentials proactively; never return credentials at or past expiration. |
| FR-9 | Keep serving the current valid credentials during transient AWS/network failures. |
| FR-10 | Expose health and status endpoints with no secret material. |
| FR-11 | Store state with restrictive permissions and write files atomically. |
| FR-12 | Provide `login`, `serve`, `status`, and `logout` CLI commands. |
| FR-13 | Provide a reference Compose file and a minimal integration guide for a Rust application using `aws-config` defaults. |
| FR-14 | Support configuration through CLI flags and environment variables; the application requires no AWS config file. |
| FR-15 | Never print or log tokens, secrets, or credential values. |
| FR-16 | Verify the AWS SDK for Rust can obtain and refresh credentials from the broker without explicit provider configuration in application code. |
| FR-17 | Reject legacy/non-refreshable AWS CLI SSO profiles when importing, with an actionable error. |
| FR-18 | Build the broker image from a new multi-stage Dockerfile written from scratch, without relying on a pre-existing project Dockerfile or image. |
| FR-19 | The runtime image contains only the Rust broker binary, CA certificates if required by the selected TLS trust strategy, required empty directories, and a non-root identity. |
| FR-20 | The runtime image contains no Python, shell, package manager, build tools, AWS CLI, Docker CLI, tests, docs, sample applications, VCS metadata, or cache directories. |
| FR-21 | The image build fails if files outside the approved runtime allowlist are present in the final image. |
| FR-22 | The broker source is Rust only. The existing Python scaffold (`pyproject.toml`, `src/credentials_refresh/`) is excluded from the build and removed when the Rust project is created. |
| FR-23 | Seal persisted SSO state with AES-256-GCM using a random nonce and a versioned envelope, with the absolute state path as associated data. |
| FR-24 | Store the state encryption key outside the state volume, loaded from `CREDENTIALS_REFRESH_KEY_FILE`; `login` creates it if absent, and `serve` refuses to start without it. |
| FR-25 | Apply process hardening before loading secret material: suppress core dumps and clear the Linux dumpable flag, best-effort. |
| FR-26 | Supervise the background refresh task and terminate non-zero if it exits unexpectedly. |
| FR-27 | Serialize background and on-demand refreshes, and attempt a bounded on-demand refresh before returning a safety-window 503. |
| FR-28 | Emit one structured `credential_access` audit event per `/v1/credentials` request without secret material. |
| FR-29 | Support endpoint-token modes `0600`, `0640`, and `0644`, with runtime directories `0700`, `0750`, and `0755` respectively. |
| FR-30 | Reject duplicate and comma-separated `Authorization` headers. |
| FR-31 | Optionally scope down delivered credentials with STS `GetScopedCredentials` using a broker-side inline policy, preserving the source identity and never extending its expiration. |
| FR-32 | Construct STS clients only with the fresh `GetRoleCredentials` credential for the refresh; never use the AWS SDK default chain, environment credentials, IMDS, or a broker-created static credential. |
| FR-33 | Fail closed on scope-down failure: never serve the unscoped source credential; return `503 ScopeUnavailable` and mark the lifecycle `DEGRADED`. |
| FR-34 | Validate scope policy, file safety, endpoint, and IAM-dependent preflight at `login` and `serve` startup; a bad local configuration performs no AWS calls. |
| FR-35 | Persist only a non-secret scope fingerprint and reject `serve` when the scope configuration differs from the one validated at `login`. |
| FR-36 | Expose only non-secret scope metadata in `/v1/status`, CLI `status`, and audit events; never log the policy body, source credential, or scoped session token. |

---

## 6. Broker HTTP API

Base address: `http://127.0.0.1:9911` (configurable).

### 6.1 `GET /v1/credentials`

Requires header:

```text
Authorization: <contents of the token file>
```

Success — `200 OK`:

```json
{
  "AccessKeyId": "ASIA...",
  "SecretAccessKey": "...",
  "Token": "...",
  "Expiration": "2026-12-02T15:04:05Z",
  "AccountId": "123456789012"
}
```

`Expiration` is UTC RFC 3339. `AccountId` is optional metadata and must be omitted if the SDK/version does not tolerate extra fields (verify during integration tests).

Errors:

| Status | Meaning |
|---|---|
| `401` | Missing or invalid bearer token. |
| `503` | No valid credentials; body contains a non-secret error code such as `ReauthenticationRequired`, `RefreshInProgress`, or `UpstreamUnavailable`. |

The broker must not return a credential whose expiration is within the configured safety skew of the current time.

### 6.2 `GET /healthz`

Unauthenticated, no sensitive data. Returns `200` only when valid credentials are available; otherwise `503`.

### 6.3 `GET /v1/status`

Authenticated. Returns account ID, role name, expiration, last successful refresh, last error category, and broker version. No secret values.

### 6.4 HTTP hardening

- Bind explicitly to `127.0.0.1`; do not bind wildcard addresses.
- No CORS headers, redirects, JSONP, or proxy-style requests.
- Reject unexpected/missing `Host` headers using an explicit allowlist.
- Require the bearer token on credential/status endpoints, using constant-time comparison. Reject empty, duplicate, comma-separated, or malformed `Authorization` headers.
- Add `Cache-Control: no-store` and `Pragma: no-cache` to every response.
- Do not support TLS in the MVP because traffic never leaves the shared network namespace. A future TCP/bridge transport must not be enabled without authenticated TLS and a new threat model.
- Enforce small header/body limits, short timeouts, and a low request-rate limit.
- Do not log request/response bodies, query strings, or authorization headers.
- `/healthz` returns only a coarse `ok`/`unavailable` value. Account, role, expiry, version, and error details require authentication.
- Return generic `401` responses; do not reveal whether a token exists, is malformed, or is wrong.

### 6.5 Credential-access audit events

Every request to `/v1/credentials` emits one structured event with:

- `audit = "credential_access"`;
- peer loopback address, when available;
- outcome: `served`, `unauthorized`, `invalid_host`, `safety_window`, `unauthenticated`, `reauthentication_required`, `refresh_in_progress`, `degraded`, `upstream_unavailable`, or `serialization_failed`;
- account ID and role name, when known;
- credential expiration, when served.

No token, Authorization header, credential response body, or AWS response body is included.

---

## 7. Credential lifecycle

### 7.1 State machine

```text
UNAUTHENTICATED
      │ login
      ▼
AUTH_PENDING ──failure──► UNAUTHENTICATED
      │ approved
      ▼
   ACTIVE ◄──────────────┐
      │ refresh due      │ success
      ▼                  │
  REFRESHING ────────────┘
      │
      ├── transient failure, current creds still valid ──► DEGRADED
      │        (keep serving current creds; retry)
      │
      └── refresh token invalid/expired ──► REAUTH_REQUIRED
               (serve nothing; wait for `login`)
```

### 7.2 Refresh policy

- Cache role credentials in memory; the persistent state holds only the SSO session, encrypted at rest.
- Schedule refresh when **either** condition is met:
  - 70% of the credential lifetime has elapsed (configurable 1–99%); or
  - remaining lifetime is below a configurable threshold (default: 10 minutes).
- Add jitter (approximately ±10%) to avoid synchronized refreshes across multiple brokers.
- Refresh the SSO access token before calling `GetRoleCredentials` when it is expired or within five minutes of expiry.
- Use exponential backoff with jitter for transient failures: base 5 seconds, doubling up to the configured maximum sleep (default 300 seconds).
- Treat local clock skew conservatively: reject credentials that appear expired beyond a small tolerance.
- On startup, refresh before reporting healthy. If the background refresh task exits unexpectedly, the broker exits non-zero so the restart policy recovers it.

### 7.3 Single-flight and on-demand refresh

- Background and on-demand refreshes share one lock; at most one AWS exchange is in flight at a time.
- When cached credentials are inside the safety window, a request waits up to 30 seconds for an in-flight refresh or performs one bounded refresh before returning a lifecycle-specific `503`.
- A caller that queued behind another refresh re-checks the cache and returns without a second AWS exchange when the first refresh succeeded.
- On-demand attempts are rate-limited to one every five seconds to prevent a request stampede after a failure.
- Distinct outcomes are preserved: re-authentication required, role unavailable, refreshing, unauthenticated, and transient upstream failure.

### 7.4 SDK behavior

Modern AWS SDKs cache the container-provider response and call the endpoint again when their cached credentials approach expiration. The broker must therefore be:

- Available for the whole life of the application, not only at startup.
- Safe to call repeatedly; responses should be consistent until the next refresh.

The MVP must include an SDK compatibility test for the **AWS SDK for Rust**, plus a smoke test with the AWS CLI. Python, JavaScript, and Go support can be documented as expected to work and added to the test matrix later.

### 7.5 AWS SDK for Rust integration

Verified against the current `aws-config` documentation:

- The ECS/container credentials provider is part of the default provider chain, so `aws_config::load_defaults(BehaviorVersion::latest()).await` works without a custom provider.
- `AWS_CONTAINER_CREDENTIALS_FULL_URI` accepts an `http` URL when it resolves only to a loopback address. `http://127.0.0.1:9911/v1/credentials` is valid; the broker must not be reached through a hostname that resolves to a non-loopback address.
- `AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE` is supported and its contents are sent in the `Authorization` header. This is preferred over the literal `AWS_CONTAINER_AUTHORIZATION_TOKEN` variable.
- `Expiration` must be RFC 3339. A missing or malformed expiration should be treated as a broker bug, not left to SDK interpretation.

Application requirements:

- Use the default chain; do not hard-code `Credentials`, environment credentials, or a profile provider.
- Do not set `AWS_PROFILE` in the application container, because it can activate shared-config/profile behavior and confuse the local test.
- Set `AWS_REGION`/`AWS_DEFAULT_REGION` explicitly, or configure region in the application. Region is not supplied by the broker.
- Ensure no static `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` values are present in the application environment, since environment credentials may be selected before the container provider.
- The broker endpoint is called lazily on the first AWS request and again on refresh; the Rust test must prove the second call happens without an application restart.

Example application code (unchanged between Docker and AWS):

```rust
use aws_config::BehaviorVersion;

let config = aws_config::load_defaults(BehaviorVersion::latest()).await;
let sts = aws_sdk_sts::Client::new(&config);
let identity = sts.get_caller_identity().send().await?;
```

Required Rust contract test:

1. Start the broker with short-lived fake credentials and a fake SSO/Identity Center backend.
2. Start a small Rust test binary using only `aws_config::defaults`/`load_defaults`.
3. Call `sts:GetCallerIdentity`, wait past the first credential expiry, call again, and assert the second call uses the refreshed credentials.
4. Run with no `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_PROFILE`, or `~/.aws` in the test container.
5. Assert that broker logs contain no secret values.

---

## 8. Security design

Security is a release-blocking requirement, not a documentation-only concern. The implementation must pass the security acceptance criteria in section 13.2 and the negative tests in section 13.1.

### 8.1 Trust boundaries and assumptions

Trusted:

- The developer's host OS account, Docker daemon, and Docker Desktop VM, to the extent that they are not compromised.
- The broker image, Rust toolchain, and crate dependencies, after supply-chain verification.
- AWS IAM Identity Center and STS/SSO endpoints reached over validated TLS.

Not trusted:

- The application container and any code/dependencies running inside it.
- Other containers on the host.
- Any process able to reach the broker's network namespace without the endpoint token.
- Network intermediaries.
- Files in the host AWS directory other than the selected SSO cache entry.

Explicit assumptions and residual risks:

- Root or an equivalent Docker administrator on the host can read volumes, process memory, and container filesystems. This cannot be prevented by a userspace container tool.
- A compromised application can use the temporary credentials it receives and call the broker while it runs. The broker cannot distinguish legitimate SDK calls from malicious calls made by that application.
- The endpoint token is a defense-in-depth control, not a boundary against a compromised application in the same network namespace: the application must be able to read the token to authenticate.
- The design reduces credential exposure and persistence; it does not make an untrusted application safe to run.

### 8.2 Assets and security objectives

| Asset | Location | Security objective |
|---|---|---|
| SSO refresh token + client registration | Broker state volume, AES-256-GCM sealed file | Confidentiality; only the broker can use it; a copied state volume alone is unusable. |
| State encryption key | Separate broker key volume, `0600` | Confidentiality; never stored in the state volume. |
| Short-lived role credentials | Broker memory, SDK memory | Confidentiality in transit/logs; availability until expiry; no persistence beyond what is needed. |
| Per-startup endpoint token | Runtime volume, mode `0600`/`0640`/`0644` | Integrity and freshness; readable only by the intended app/broker UID(s). |
| Account ID, role name, start URL | Broker config/state | Integrity and availability; avoid unnecessary disclosure. |
| Broker image and dependencies | Registry/build pipeline | Authenticity, integrity, and vulnerability management. |
| Audit metadata | Logs | No secret content; enough information to diagnose refresh failures. |

### 8.3 Controls

#### 8.3.1 Isolation and secret handling

- The application container receives **no** SSO refresh token, client secret, AWS config, or long-term key.
- The broker state volume is separate from the runtime/token volume. Only the broker mounts the state volume.
- The runtime volume contains only the per-startup endpoint token, not AWS credentials or SSO material.
- The long-running `serve` service must not mount `~/.aws`, the Docker socket, host PID/IPC namespaces, or host devices.
- The one-shot AWS CLI import helper must use a read-only mount and must not write to the host AWS directory.
- Never serialize secrets into environment variables, image layers, `ARG`, command-line arguments, Compose files, labels, health-check output, or crash dumps.
- Do not put secrets in Rust panic messages, `Debug` output, error chains, or crash dumps. `SecretString` redacts `Debug`/`Display`, zeroizes on drop, and refuses `Serialize`; only a dedicated plaintext representation is encrypted.
- Disable core dumps for the broker process (`RLIMIT_CORE=0`, soft and hard) and clear the Linux dumpable flag (`PR_SET_DUMPABLE=0`) before loading state. Hardening is best-effort and does not block startup.
- On `logout`, remove broker state. The state encryption key is separate and is not deleted; destroy the key volume explicitly for high-assurance offboarding. Document that deletion from a Docker volume may not guarantee secure erasure on SSDs; revoke the SSO session in IAM Identity Center.

#### 8.3.2 Filesystem and volume safety

- Use a **named Docker volume**, not a bind mount to a normal host directory. Do not place state under `/tmp`.
- State directory mode `0700`, files `0600`, owned by a dedicated non-root broker UID/GID.
- Persist state as an AES-256-GCM envelope with a random nonce, a version byte, and the absolute state path as associated data. A sealed file copied to another path or opened with the wrong key must fail authentication.
- Keep the 32-byte state encryption key on a separate named volume, mounted at `/run/secrets/credentials_refresh_key` by default. The key file must be a regular file owned by the broker UID, mode `0600`, exactly 32 bytes. A bind-mounted host key must meet the same checks.
- `login` (and `init-key`) may create a missing key. `serve` must refuse to start if the key is missing, preventing silent minting of a key that would orphan existing state.
- Refuse to start if the state directory or files are group/world-accessible, are not owned by the expected UID, or are symlinks. Do not silently follow symlinks in state paths.
- Open files with `O_NOFOLLOW` where available. Create files with `O_CREAT|O_EXCL` and mode `0600`; never use predictable temporary names.
- Atomic writes: temporary file in the same directory, `fsync`, rename, then `fsync` the directory where supported.
- Validate all state paths as direct children of the configured state directory. Reject path traversal, absolute paths, and unexpected file types.
- The state volume must not be shared with the application. The runtime volume may be shared, but only for the token file.
- Document that Docker volumes are not encrypted by Docker itself and that host disk encryption is required for data-at-rest protection. State encryption protects a copied state volume alone, not host root or a live broker compromise.

#### 8.3.3 Process and container hardening

- Run as a fixed non-root UID/GID with no login shell and no package manager in the runtime image.
- Use a minimal, pinned base image and install only runtime dependencies.
- `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`, no privileged mode, no host namespaces, no Docker socket.
- Add a `tmpfs` for `/tmp` with `noexec,nosuid,nodev` if the runtime needs a writable temporary directory.
- Set memory/CPU/PID limits in the reference Compose file to reduce denial-of-service impact.
- The broker must not spawn shells or invoke subprocesses with untrusted input.
- The runtime image contains only the compiled Rust binary and required runtime files. There is no interpreter, package manager, or writable application directory.
- Apply a compiler-enforced never-crash policy: `unwrap_used`, `expect_used`, `panic`, `panic_in_result_fn`, `unwrap_in_result`, `indexing_slicing`, `string_slice`, `arithmetic_side_effects`, `mem_forget`, `dbg_macro`, `print_stdout`, `wildcard_imports`, and `allow_attributes_without_reason` are denied. Test-only relaxations live in `clippy.toml` and test modules.

#### 8.3.4 Broker HTTP surface

- Bind explicitly to `127.0.0.1`; never bind `0.0.0.0`, `::`, or a Docker bridge address in the default configuration.
- Do not publish the port in Compose. Reject configuration that attempts to expose the broker on a non-loopback address unless a future authenticated TLS transport is explicitly implemented.
- Require `Authorization` on `/v1/credentials` and `/v1/status`; use constant-time comparison and reject empty, duplicate, comma-separated, or malformed headers.
- Generate a fresh 256-bit token using a cryptographically secure RNG on every broker start. Do not reuse the SSO token or any AWS credential as the endpoint token.
- Write the token to the runtime volume with an explicit mode:
  - `0600` / runtime directory `0700`: private, same UID as the broker;
  - `0640` / runtime directory `0750`: group-shared with GID `10001`, the reference model for an arbitrary application UID;
  - `0644` / runtime directory `0755`: explicit compatibility fallback only when supplementary groups are unavailable.
- The Compose application service must add `group_add: ["10001"]` for the `0640` model and keep the runtime mount read-only. The application never receives the state or key volumes.
- Validate `Host` against an explicit allowlist (`127.0.0.1:9911`, `localhost:9911` only if needed) and reject requests with missing/unexpected `Host` headers.
- Return no CORS headers, reject unsupported methods, and do not implement JSONP or redirects.
- Enforce small request/response limits, short header/body timeouts, and a low request-rate limit. Do not log request bodies or authorization headers.
- Responses must include `Cache-Control: no-store` and `Pragma: no-cache`.
- Do not support HTTP TRACE/CONNECT, TLS renegotiation (no TLS in loopback MVP), or proxy-style absolute-form requests.
- Health endpoint must not reveal account, role, expiry, version, or error details. Detailed status requires authentication.

#### 8.3.5 AWS API and token handling

- Use explicit SSO OIDC and Identity Center clients. Disable use of ambient AWS credentials, EC2 instance metadata, ECS task metadata, and shared config for the broker's own AWS calls.
- Enforce TLS certificate validation and use the SDK's default trust store. Never provide an option to disable TLS verification.
- Use fixed AWS service endpoints derived from the configured region; reject arbitrary endpoint URLs in configuration to prevent credential exfiltration.
- Pin the SSO region and account/role. Do not follow redirects that could send bearer tokens or credentials to another host.
- Apply least privilege to the permission set used for testing. Avoid `AdministratorAccess` and broad `*:*` policies.
- Validate that the identity returned by AWS matches the configured account/role before serving credentials. Fail closed on unexpected identity.
- Treat all tokens as secrets in memory where practical, minimize copies, and avoid writing them to disk outside the state volume.
- Never log the `Authorization` header, device codes, user codes after completion, access tokens, refresh tokens, client secrets, role credentials, or full API responses.
- Do not use AWS credentials as cache keys, filenames, or metric labels.

#### 8.3.6 AWS CLI import safety

- Resolve exactly one profile and one SSO session. Reject ambiguous profile/session/account/role selection.
- Do not implement a general-purpose AWS config parser with shell expansion or command execution. Parse only the needed keys; never execute `credential_process`, `sso_credential_process`, or any command found in config.
- Do not follow symlinks outside the mounted AWS directory or read files other than the resolved config and the selected cache entry.
- Reject legacy non-refreshable SSO profiles and cache entries without a refresh token.
- Do not copy `credentials`, unrelated cache files, CLI history, or arbitrary profile properties.
- The helper must run with the same non-root/read-only/container hardening as the broker.
- The helper must make no network calls. Enrollment is a local file-to-volume operation; network access is only needed by the broker afterward.
- Verify imported state is written atomically and the helper exits non-zero on any partial failure without leaving usable partial state.

#### 8.3.7 Supply chain and build security

- `.github/workflows/ci.yml` runs `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test --locked`, `cargo build --locked`, and `docker compose config --quiet`.
- CI scans the repository with gitleaks, checks dependencies with `cargo-deny` (advisories, licenses, bans, sources), builds and scans the container image, and generates an SPDX SBOM.
- CI verifies that `THIRD-PARTY-LICENSES.md` matches the locked dependency graph using `scripts/generate-third-party-licenses.py`; a stale license inventory fails the build.
- SHA-pin third-party GitHub Actions and use `persist-credentials: false` on checkout.
- Author a new Dockerfile from scratch. Do not copy, extend, or depend on a pre-existing project Dockerfile or project-specific base image. A pinned, minimal public runtime base is allowed.
- Pin the Rust toolchain, base image, and Cargo dependency closure by version/digest/checksum. Generate an SBOM for the broker image.
- Run dependency vulnerability scanning and static analysis in CI; fail on known critical/high vulnerabilities unless explicitly triaged.
- Do not use `curl | sh`, unpinned installers, or build-time secrets in the Dockerfile.
- Use a multi-stage build. The final stage starts from a minimal runtime base and copies only the approved runtime artifacts; it must not use `COPY . .`.
- Exclude tests, fixtures, `.git`, `target`, host caches, AWS credentials, documentation, sample applications, and development tools from the build context and the final image.
- Minimize by construction: the final stage copies only the compiled broker binary and required runtime artifacts from the builder. Do not copy the Rust toolchain, Cargo registry, target directory, or build cache.
- The final image must not contain Python, a shell, package manager, compiler, linker, `cargo`, `rustc`, `pip`, `uv`, `curl`, `wget`, `git`, AWS CLI, Docker CLI, or test framework.
- Health checks must execute the broker directly, not through a shell or an external HTTP client.
- Sign published images and provide provenance/attestations where the registry supports it. Reference examples should pin the image digest.
- Add a CI check that scans the built image and test fixtures for real-looking secrets. Tests must use only fake credentials.
- Add a CI check that compares the final image filesystem against the runtime allowlist and fails on unexpected files or executables.

### 8.4 Abuse cases and required defenses

| Abuse case | Required defense | Residual risk |
|---|---|---|
| A malicious web page tries to read credentials via the local broker | Loopback-only bind, no CORS, Host allowlist, bearer token, no published port. | A browser cannot read the token file; a malicious local process still might. |
| A different container tries the broker endpoint | Separate network namespace, no published port, token required. | Containers sharing the broker network namespace are inside the trust boundary. |
| A compromised app steals credentials | Temporary credentials only; least-privilege permission set; short session; no SSO refresh token in app. | App can use credentials until expiration. |
| A malicious app tries to read broker state | State volume not mounted into app; broker UID isolation; state encrypted under a key in a separate volume. | Root/Docker admin can read key and state. |
| A copied state volume is used on another host | AES-256-GCM with a key that never leaves the separate key volume. | State and key copied together are usable. |
| A sealed state file is swapped between paths | Absolute state path is bound as AES-GCM associated data. | A swap that also controls the path and key. |
| A token is replayed by another local process | Token is per-startup and readable only by the intended UID/GID; group-scoped `0640` is the reference model. | Any process that can read the token can use it while the broker runs. |
| A symlink/path traversal attack on state files | `O_NOFOLLOW`, path validation, safe atomic writes, ownership/mode checks. | Host-level compromise bypasses file permissions. |
| A fake SSO/Identity Center endpoint steals tokens | Fixed regional endpoints, TLS validation, no configurable arbitrary endpoint, no credential-bearing redirects. | Compromise of the host trust store or AWS itself. |
| A malicious AWS CLI config executes a command | No execution of `credential_process` or shell expansion; parse only required keys. | Parser bugs; fuzz and unit tests required. |
| Secrets leak through logs/status/health | Redaction by default, no secret fields in responses, automated secret scanning. | Bugs in redaction; tests must cover exceptions and debug paths. |
| Broker is used as an open proxy | No forwarding endpoint; fixed AWS endpoints; loopback only. | None intended. |
| Credential replay after expiry | Broker refuses to serve credentials within safety skew; SDK refreshes. | Clock manipulation on a compromised host. |
| DoS against the broker | Small timeouts, rate limits, PID/memory limits, bounded queues. | A process in the same namespace can still consume resources. |

### 8.5 Security invariants

The implementation must maintain these invariants; each needs at least one automated test:

1. No AWS secret is ever written to the runtime volume.
2. No secret is ever returned by `/healthz` or written to logs.
3. The broker never listens on a non-loopback address in the default configuration.
4. The broker never serves a credential at or past its safety-adjusted expiration.
5. The broker never returns credentials without a valid endpoint token.
6. The application container has no mount of the state volume or host AWS directory.
7. The long-running broker has no mount of the host AWS directory.
8. The AWS CLI import helper never writes to the host AWS directory and never executes commands from AWS config.
9. The broker's own AWS API calls never use ambient/default AWS credentials.
10. Any state file with unsafe ownership, mode, or type causes startup failure.
11. No arbitrary AWS endpoint URL can be configured.
12. A compromised/expired SSO session results in `503`, never in fallback to another identity or long-term credentials.
13. The persisted SSO state is never readable without the separate encryption key.
14. `serve` never creates a missing encryption key; only `login`/`init-key` do.
15. At most one unattended credential refresh is in flight at any time.
16. Every credential request produces exactly one audit event without secret material.
17. An unexpected background refresh-task exit terminates the broker non-zero.
18. Duplicate or comma-separated Authorization headers are rejected before token comparison.

---

## 9. Reference Compose integration

The exact image name is a placeholder until publication.

```yaml
services:
  credentials-broker:
    image: ghcr.io/example/credentials-refresh:0.2.0
    command: ["serve"]
    user: "10001:10001"
    init: true
    environment:
      CREDENTIALS_REFRESH_SSO_REGION: eu-west-1
      CREDENTIALS_REFRESH_ACCOUNT_ID: "123456789012"
      CREDENTIALS_REFRESH_ROLE_NAME: ReadOnlyAccess
      CREDENTIALS_REFRESH_KEY_FILE: /run/secrets/credentials_refresh_key
      CREDENTIALS_REFRESH_TOKEN_MODE: "0640"
      # SSO start URL and client registration are read from enrolled state.
    volumes:
      - broker-state:/var/lib/credentials-refresh
      - broker-runtime:/run/credentials-refresh
      - broker-key:/run/secrets
    read_only: true
    tmpfs:
      - /tmp:rw,noexec,nosuid,nodev,size=16m
    cap_drop: [ALL]
    security_opt:
      - no-new-privileges:true
    pids_limit: 64
    mem_limit: 256m
    cpus: 0.50
    restart: unless-stopped
    healthcheck:
      test: ["CMD", "credentials-refresh", "healthcheck"]
      interval: 5s
      timeout: 2s
      retries: 12

  app:
    # Example: a Rust application using aws-config defaults.
    image: your-rust-application-image
    network_mode: service:credentials-broker
    depends_on:
      credentials-broker:
        condition: service_healthy
    group_add:
      - "10001"
    environment:
      AWS_CONTAINER_CREDENTIALS_FULL_URI: http://127.0.0.1:9911/v1/credentials
      AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE: /run/credentials-refresh/token
      AWS_REGION: eu-west-1
      AWS_DEFAULT_REGION: eu-west-1
      # Do NOT set AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY, or AWS_PROFILE.
    volumes:
      - broker-runtime:/run/credentials-refresh:ro
    cap_drop: [ALL]
    security_opt:
      - no-new-privileges:true

volumes:
  broker-state:
  broker-runtime:
  broker-key:
```

Compose security notes:

- The broker UID/GID (`10001:10001` in this example) must own the state and key volumes and be able to read/write them. The runtime token must be readable by the application's UID/GID; use `group_add: ["10001"]` with mode `0640` as the reference model for an arbitrary application UID. Use `0600` only when the app shares the broker UID, and `0644` only when supplementary groups are unavailable.
- If the application image cannot run as non-root, document that as an application-side residual risk; the broker must still run as non-root.
- `pids_limit`, `mem_limit`, and `cpus` are baseline values and can be tuned, but should not be removed without a reason.
- Do not add `privileged`, `network_mode: host`, `pid: host`, `ipc: host`, `devices`, or a Docker socket mount to either service.
- The application should also use `read_only: true`, `cap_drop: [ALL]`, and `no-new-privileges` wherever its image permits it. This is not enforced by the broker but is recommended in the integration guide.

One-shot AWS CLI import (run manually, not part of `docker compose up`):

```bash
aws sso login --profile dev

docker compose run --rm \
  -v "$HOME/.aws:/host-aws:ro" \
  credentials-broker login --from-aws-cli --profile dev \
  --account-id 123456789012 --role-name ReadOnlyAccess
```

Notes:

- No `ports:` entry is required.
- The application image does not need the AWS CLI, Python, Rust, or this project's package. Only the broker image contains the broker binary.
- The runtime volume holds only the per-startup endpoint token, not AWS credentials.
- The `$HOME/.aws` bind mount exists only in the one-shot `docker compose run` invocation above. Do not add it to the `credentials-broker` or `app` service definitions.
- On macOS/Windows, Docker Desktop file sharing must permit the selected host AWS directory for the one-shot import; native device login avoids that dependency.
- If the application has its own network requirements, document the trade-offs of a private Docker network plus token authentication instead of a shared network namespace.
- If the broker container is restarted, dependent containers using `network_mode: service:...` may need to be recreated. Document this as a known Compose limitation; credential refresh itself never restarts the broker.

---

## 10. CLI and configuration

### 10.1 Commands

```text
# Generate the 32-byte state encryption key
credentials-refresh init-key [--key-file PATH]

# Native IAM Identity Center device login
credentials-refresh login --sso-start-url URL --sso-region REGION
                          [--account-id ID] [--role-name NAME]
                          [--state-dir PATH] [--key-file PATH]

# Import one session from an existing AWS CLI `aws sso login` cache
credentials-refresh login --from-aws-cli [--profile NAME]
                          [--host-aws-dir PATH]
                          [--account-id ID] [--role-name NAME]
                          [--state-dir PATH] [--key-file PATH]

credentials-refresh serve [--listen 127.0.0.1:9911]
                          [--state-dir PATH] [--key-file PATH]
                          [--runtime-dir PATH] [--token-mode MODE]
credentials-refresh status [--json] [--state-dir PATH] [--key-file PATH]
credentials-refresh logout [--state-dir PATH]
credentials-refresh healthcheck [--runtime-dir PATH] [--listen ADDR]
```

### 10.2 Configuration precedence

1. CLI flags
2. `CREDENTIALS_REFRESH_*` environment variables
3. Broker state/config file
4. Built-in defaults

Environment variables:

| Variable | Purpose |
|---|---|
| `CREDENTIALS_REFRESH_SSO_START_URL` | IAM Identity Center start URL, used at enrollment. |
| `CREDENTIALS_REFRESH_SSO_REGION` | IAM Identity Center region. |
| `CREDENTIALS_REFRESH_ACCOUNT_ID` | Target AWS account. |
| `CREDENTIALS_REFRESH_ROLE_NAME` | Permission-set role to obtain. |
| `CREDENTIALS_REFRESH_LISTEN` | Loopback listen address, default `127.0.0.1:9911`. |
| `CREDENTIALS_REFRESH_STATE_DIR` | Sensitive state directory. |
| `CREDENTIALS_REFRESH_KEY_FILE` | 32-byte state encryption key, default `/run/secrets/credentials_refresh_key`. |
| `CREDENTIALS_REFRESH_RUNTIME_DIR` | Endpoint-token directory. |
| `CREDENTIALS_REFRESH_TOKEN_MODE` | `0600`, `0640`, or `0644`; default `0600`. |
| `CREDENTIALS_REFRESH_REFRESH_AT_PERCENT` | Default `70`. |
| `CREDENTIALS_REFRESH_MIN_REMAINING_SECONDS` | Default `600`. |
| `CREDENTIALS_REFRESH_LOG_LEVEL` | Default `INFO`; secrets always redacted. |

The broker must use explicit unsigned SSO OIDC calls and bearer-token SSO calls. It must not accidentally depend on the default AWS credential chain, EC2 instance metadata, or an AWS config file.

---

## 11. Implementation outline (Rust only)

The broker is a single Rust binary.

### 11.1 Project layout

Target layout:

```text
Cargo.toml
Cargo.lock
rust-toolchain.toml
Dockerfile
.dockerignore
src/
  main.rs
  cli.rs
  config.rs
  sso_oidc.rs
  aws_cli_import.rs
  identity_center.rs
  scoping.rs
  session.rs
  credentials.rs
  server.rs
  state.rs
  encryption.rs
  hardening.rs
  models.rs
  logging.rs
  security.rs
tests/
  ...
```

### 11.2 Rust toolchain and crate policy

- Pin the Rust toolchain in `rust-toolchain.toml` to the latest stable version (1.100.1 at the time of writing). Keep it at or above the AWS SDK for Rust MSRV and update it deliberately with the lockfile.
- Use edition 2024.
- Commit `Cargo.lock`. Build with `cargo build --release --locked` and reject a dirty or missing lockfile in CI.
- Use only the minimum required crates and features. Disable default features where that removes unused functionality.
- Prefer the AWS SDK for Rust for AWS API models and protocol handling:
  - `aws-sdk-ssooidc` for `RegisterClient`, `StartDeviceAuthorization`, and `CreateToken`.
  - `aws-sdk-sso` for `GetRoleCredentials`, `ListAccounts`, and `ListAccountRoles`.
  - `aws-sdk-sts` for `GetScopedCredentials`, `GetCallerIdentity`, and the
    optional `verify-scope` preflight. STS clients are built with an explicit
    regional endpoint and the fresh source credential as provider.
  - `aws-config` only where useful for shared configuration primitives; the broker must not accidentally use its ambient credential chain for its own AWS calls.
- Use `tokio` for async runtime/scheduling, `hyper` or a similarly minimal HTTP stack for the loopback server, `rustls` for TLS, `serde`/`serde_json` for state and API payloads, `tracing` with a redacting subscriber for logs, `clap` for CLI parsing, and `zeroize`/`secrecy` for secret memory handling.
- Use `aws-lc-rs` for AES-256-GCM state encryption and `nix` safe wrappers for process hardening.
- Use `proptest` as a dev dependency for parser, encoding, and redaction properties.
- Do not use `openssl-sys`, `native-tls`, or any C library that requires a runtime shared library.
- Do not add a dependency just to avoid a small amount of well-tested code. Every new crate must be justified and reviewed.

### 11.3 Module responsibilities

| Module | Responsibility |
|---|---|
| `main.rs` | Entry point, runtime setup, exit-code handling. |
| `cli.rs` | `clap` command definitions and dispatch, refresh-task supervision. |
| `config.rs` | Typed configuration and precedence handling. |
| `sso_oidc.rs` | Client registration, device authorization, token polling, token refresh. |
| `aws_cli_import.rs` | Resolve one AWS CLI profile and read only its SSO cache entry from a read-only mount. |
| `identity_center.rs` | Account/role discovery and `GetRoleCredentials`. |
| `scoping.rs` | Scope policy parsing/validation/hashing, explicit source-credential STS client factory, `GetScopedCredentials`, response validation, scope fingerprint. |
| `session.rs` | SSO session state machine, encrypted persistence, single-flight refresh coordination. |
| `credentials.rs` | Role-credential cache, expiration checks, refresh scheduler and backoff. |
| `server.rs` | Loopback HTTP server, authentication, Host validation, endpoints, audit events. |
| `state.rs` | Encrypted state storage, path validation, ownership/mode/type checks. |
| `encryption.rs` | AES-256-GCM envelope, key loading/generation, path-bound associated data. |
| `hardening.rs` | `RLIMIT_CORE` and Linux dumpable-flag hardening before state load. |
| `models.rs` | Typed data structures with redacted, non-serializable secret types. |
| `logging.rs` | Structured, redacted logging with control-character escaping. |
| `security.rs` | Security invariants: loopback-only validation, token generation/comparison, token access modes, endpoint allowlists. |

Required security implementation notes:

- Centralize secret redaction so every log, panic, error chain, and metric path uses it.
- Centralize endpoint validation so no caller can bypass the fixed AWS endpoint/region policy.
- Treat any security-check failure as fatal at startup, not as a warning.
- Avoid `unwrap()`/`expect()` on untrusted input or secret-bearing state. Panic output must be reviewed for secret leakage.
- Use constant-time comparison for the endpoint token. Do not use normal string equality.
- Prefer safe Rust. Any `unsafe` block requires a written justification and a focused security review; the default is `#![forbid(unsafe_code)]` for the broker crate.

---

## 11.4 Minimal multi-stage Dockerfile and runtime image

### 11.4.1 Meaning of "from scratch"

The Dockerfile is a new file authored for this project. It must not rely on a pre-existing project Dockerfile, a developer's local Rust environment, or a previously built project image.

"From scratch" means the Dockerfile and build context are authored from scratch. It does not necessarily mean the Docker `scratch` base; the runtime base is selected for correctness and minimal attack surface.

### 11.4.2 Build structure

The build is multi-stage:

1. **Builder stage**
   - Starts from the pinned `rust:1.100.1-bookworm` image.
   - Uses the toolchain preinstalled in the image. `rust-toolchain.toml` is for local development and is excluded from the build context so `rustup` does not attempt a network sync.
   - Installs only build dependencies (`build-essential`, `cmake`, `perl`, `pkg-config`, `ca-certificates`) needed for the Rust toolchain and `aws-lc-rs`.
   - Builds with `cargo build --release --locked` and strips the binary.
   - Contains the Rust toolchain, Cargo registry/cache, compiler, linker, and C build tools. None of these are copied to the final image.
2. **Runtime stage**
   - Uses `gcr.io/distroless/cc-debian13`.
   - Copies only the stripped release binary and the state/runtime mount points.
   - Runs as UID/GID `10001:10001`.
   - Contains no shell, package manager, Python, Rust toolchain, or build tools.

**Validated decision:** the MVP uses a dynamically linked glibc binary on `gcr.io/distroless/cc-debian13`, not a static musl binary on `scratch`. This keeps the runtime minimal while avoiding fragile musl cross-compilation of `aws-lc-rs`. The final image is approximately 33 MB, runs as non-root, and has no shell. A static musl/`scratch` variant may be added later if a reliable cross-compilation path is established, but it is not required for the MVP.

### 11.4.3 TLS and CA certificates

Select one trust strategy and test it explicitly:

- **Implemented:** the SDK default `rustls` HTTPS client with the platform CA certificates provided by the distroless/cc base image. The image is tested against real AWS endpoints in an opt-in end-to-end test.
- **Alternative for a future static image:** `rustls` with `webpki-roots`, embedding the Mozilla root set in the binary and removing the need for CA files.
- **Not used:** `openssl-sys`, `native-tls`, or any C library requiring runtime shared libraries beyond the distroless base.

In both cases:

- TLS certificate verification must remain enabled.
- The image must be tested against the real AWS endpoints used in an opt-in end-to-end test, not only mocks.
- The chosen roots must be tracked as a dependency and updated through normal dependency updates.

### 11.4.4 Build-context allowlist

A default-deny `.dockerignore` is required. The build context may contain only:

- `Dockerfile`;
- `.dockerignore`;
- `Cargo.toml`, `Cargo.lock`;
- `src/**/*.rs` and other files explicitly required at compile time;
- `LICENSE` and `THIRD-PARTY-LICENSES.md`, copied into the runtime image as
  required third-party notices;
- build scripts only if a dependency requires them and they are reviewed.

Explicitly excluded: `.git`, `target`, `tests`, `examples`, fixtures, docs, `SPECIFICATIONS.md`, `rust-toolchain.toml` (local development only; excluded so `rustup` does not attempt a network sync), sample applications, local Compose overrides, `.env`, AWS files, credentials, keys, Python files, `pyproject.toml`, virtualenvs, caches, and generated artifacts.

The Dockerfile must use targeted `COPY` instructions, never `COPY . .`. Tests and examples must not be present in the runtime image or its build stage inputs.

### 11.4.5 Runtime-image allowlist

The final image may contain only:

- the broker executable, stripped of symbols and debug info;
- CA certificates only if the selected trust strategy requires them;
- `/usr/share/doc/credentials-refresh/LICENSE` and
  `/usr/share/doc/credentials-refresh/THIRD-PARTY-LICENSES.md` for redistribution;
- empty `/var/lib/credentials-refresh`, `/run/credentials-refresh`, and `/run/secrets` mount points with correct ownership;
- a numeric non-root UID/GID (`10001:10001`);
- timezone data only if required by the implementation; otherwise omit it.

The final image must not contain:

- Python, `pip`, `uv`, `pyproject.toml`, or any Python package;
- `sh`, `bash`, `dash`, or any other shell;
- `apt`, `apk`, `dnf`, `cargo`, `rustc`, `rustup`, compilers, linkers, or build tools;
- `curl`, `wget`, `git`, `ssh`, `nc`, AWS CLI, Docker CLI, or debugging tools;
- tests, test fixtures, docs, examples, sample applications, `.git`, `.env`, or local configuration;
- `target`, Cargo registry/cache, `__pycache__`, or any build cache;
- secrets, AWS credentials, or real SSO cache files.

If a debugging tool is needed, use a separate ephemeral debug image. Do not add it to the runtime image.

### 11.4.6 Runtime behavior

- `ENTRYPOINT` must use exec form and start `/usr/local/bin/credentials-refresh` directly. No shell wrapper.
- `HEALTHCHECK` must use exec form, for example `["CMD", "/usr/local/bin/credentials-refresh", "healthcheck"]`.
- The container must run with the UID/GID declared in the image, matching the Compose `user:` setting.
- The broker must not install, upgrade, or download anything at startup.
- The broker must not require write access to its application directory.
- The binary must be stripped in the builder or by a dedicated strip step in the builder, not by installing binutils in the runtime image.

### 11.4.7 Verification

The image is acceptable only if CI can prove all of the following:

- A clean multi-stage build succeeds with no pre-existing project image or Dockerfile.
- The build context contains only allowlisted paths.
- The final image filesystem matches the runtime allowlist; unexpected files or executables fail the build.
- No Python, shell, package manager, Rust toolchain, AWS CLI, Docker CLI, compiler, or test framework is present.
- The binary runs on the pinned distroless/cc base; no unexpected shared-library dependencies are introduced outside that base.
- The broker starts, passes its health check, and completes the Rust SDK credential-refresh contract test using only the final image.
- The image runs as non-root with a read-only root filesystem and no capabilities.
- TLS works against real AWS endpoints in an opt-in end-to-end test.
- The image contains no secret fixtures or real credentials.
- The final image is scanned for vulnerabilities; untriaged critical/high findings block release.

---

## 12. Error handling

| Condition | Broker behavior | User-visible result |
|---|---|---|
| No network at startup | Retry with backoff; remain unhealthy. | App start is delayed by Compose health gating. |
| Transient AWS error while credentials valid | Serve current credentials; retry. | No application interruption. |
| SSO access token expired | Use refresh token, then retry role credentials. | Transparent. |
| Refresh token expired/revoked | Enter `REAUTH_REQUIRED`; return `503`; stay running. | Host notification/log with login command. |
| State encryption key missing at `serve` | Refuse to start; never mint a key that would orphan existing state. | Restore the key or re-run `login`/`init-key` and re-enroll. |
| State decryption fails | Refuse to start with a generic error. | Verify the key and original state path, or delete state and re-enroll. |
| Background refresh task exits | Terminate the broker non-zero. | Docker restart policy restarts it; inspect logs. |
| Refresh needed inside safety window | One bounded single-flight on-demand refresh; otherwise return lifecycle-specific 503. | Retry shortly; re-authenticate if required. |
| AWS CLI import finds no valid cache entry | Stop the one-shot helper with a clear message. | Run `aws sso login --profile ...` first, or use native device login. |
| AWS CLI profile is legacy/non-refreshable | Reject the import. | Recommend modern `sso-session` configuration or native device login. |
| AWS CLI profile/account/role is ambiguous | Stop; never guess. | Ask for `--profile`, `--account-id`, or `--role-name`. |
| Invalid account/role configuration | Fail enrollment or startup with a clear message. | No silent fallback to another role. |
| Clock appears badly skewed | Refuse to make safety decisions from ambiguous expiry; log a warning. | Clear error rather than serving questionable credentials. |
| State permissions too open | Refuse to start. Never silently chmod/chown a directory that may be attacker-controlled. | Clear remediation message with the exact path and expected owner/mode. |

Notifications beyond logs (desktop notification, webhook, file flag) are optional and can be added after the MVP.

---

## 13. Testing and acceptance criteria

### 13.1 Automated tests

- Unit tests with mocked SSO OIDC and Identity Center responses.
- Fake clock tests for refresh thresholds, jitter bounds, expiration, and clock skew.
- HTTP tests for authentication, Host validation, error responses, and absence of secrets in logs.
- Persistence tests for atomic writes and file modes.
- State-machine tests for transient failure, recovery, and re-authentication.
- Contract tests that run a real AWS SDK against the local broker with fake credentials and verify it re-requests credentials after expiration.
- A Rust integration test using `aws-config` defaults, no explicit credentials provider, no `AWS_PROFILE`, and no mounted `~/.aws`.
- AWS CLI import tests using fixture caches: modern refreshable profile, legacy profile, missing cache, malformed cache, multiple profiles, and non-default `AWS_CONFIG_FILE`.
- Optional end-to-end test against a real IAM Identity Center account, gated by explicit credentials and never run in public CI by default.

Security tests are mandatory, not optional:

- **Authentication/authorization:** missing, empty, wrong, replayed-after-restart, duplicate, comma-separated, and malformed `Authorization` headers all fail; valid token succeeds.
- **Network exposure:** the broker refuses non-loopback bind configurations; Compose inspection confirms no published ports and no host network mode.
- **DNS rebinding:** requests with attacker-controlled or missing `Host` headers are rejected.
- **Secret leakage:** scan all logs, exceptions, `/healthz`, `/v1/status`, test snapshots, and image layers for fake secret fixtures. Tests must fail if any secret appears.
- **Expiration safety:** with a fake clock, the broker never returns a credential at/after expiration or inside the safety skew.
- **State attacks:** symlinked state directory/files, wrong UID, `0644`/`0755` modes, unexpected file types, and path-traversal filenames cause startup failure.
- **State encryption:** ciphertext contains no plaintext secret; a wrong key, tampering, a different path, or a legacy plaintext state fails; a key-file reload survives process restart.
- **Key handling:** missing keys are created only during enrollment; `serve` startup with a missing key fails without creating it; unsafe key ownership/mode/length is rejected.
- **Atomicity:** simulated crash/interruption during state writes leaves either the old valid state or the new valid state, never a partial file.
- **AWS CLI import:** a fixture config containing `credential_process`, shell metacharacters, symlinks, and unrelated profiles proves no command execution, no writes, and no unrelated reads.
- **AWS CLI parse robustness:** property tests cover arbitrary section headers and INI input; inline header comments are accepted while URL fragments are preserved.
- **Ambient credentials:** broker AWS calls are tested with environment credentials and instance metadata present; the broker must ignore both.
- **Endpoint exfiltration:** configuration cannot set arbitrary SSO/Identity Center endpoints, disable TLS verification, or redirect bearer tokens to another host.
- **Identity pinning:** a mocked response for the wrong account/role causes the broker to refuse to serve credentials.
- **Redaction fuzzing:** property tests cover malformed inputs and error paths to ensure control/invisible characters and secret-like values never appear in output.
- **Refresh concurrency:** concurrent requests near expiry cause at most one AWS refresh; queued callers reuse the fresh cache.
- **Refresh supervision:** an unexpected refresh-task exit causes non-zero broker termination.
- **Compose hardening:** automated inspection verifies non-root UID, read-only root filesystem, dropped capabilities, no-new-privileges, no Docker socket, no host namespaces, no host AWS mount on the long-running broker, and separate state/key/runtime volumes.
- **Dependency/supply chain:** CI fails on untriaged critical/high vulnerabilities and verifies the runtime image contains no test fixtures or real secrets. CI also verifies that `THIRD-PARTY-LICENSES.md` is current and that the runtime image contains the license notices.
- **Minimal image:** a clean multi-stage build uses only the new Dockerfile and allowlisted build context; the final image contains no Python, Rust toolchain, shell, package manager, compiler, AWS CLI, Docker CLI, test framework, `.git`, `target`, caches, docs, or sample applications.
- **No stale base dependency:** CI builds with any previous project-specific image name unavailable, proving the Dockerfile does not rely on a pre-existing project image.
- **Runtime allowlist:** an automated filesystem inventory of the final image matches the allowlist in section 11.4.5 and fails on any unexpected executable or path.
- **Direct entrypoint:** the container starts without a shell, and the health check uses the broker executable directly.

### 13.2 MVP acceptance criteria

1. After one enrollment, `docker compose up` starts the application without any interactive prompt.
2. The application image contains no AWS config file, no AWS CLI requirement, and no long-term AWS key.
3. `docker inspect` of the application container shows only the credential URI, token-file path, and region — no AWS secret values.
4. A Rust application using `aws_config::load_defaults` can call `sts:GetCallerIdentity` and an API allowed by the permission set without explicit credential-provider code.
5. Tests demonstrate that the Rust SDK obtains fresh credentials after expiration without restarting the application.
6. `login --from-aws-cli` works from a modern refreshable AWS CLI SSO profile and never modifies the host AWS cache.
7. The long-running `credentials-broker` service has no mount of `~/.aws`; inspection of its container confirms this.
8. Disabling network access to AWS does not crash the broker or application; recovery is automatic when connectivity returns.
9. When re-authentication is required, the broker never serves expired credentials and clearly reports the host-side login command.
10. No published port exposes the credential endpoint.
11. Automated log scans find no access key, secret key, session token, SSO token, or authorization header.
12. The application can be replaced by another image using the same SDK protocol without changing the broker.
13. The same Rust application image can be deployed to Lambda/ECS/EKS with only environment/platform IAM changes and no credential-code changes.
14. All security invariants in section 8.5 have passing automated tests.
15. The broker and helper containers pass the Compose hardening checks: non-root, read-only root filesystem, all capabilities dropped, no-new-privileges, no Docker socket, no host namespaces, no host AWS mount on the long-running broker.
16. The broker refuses non-loopback listeners, arbitrary AWS endpoints, disabled TLS verification, and ambient AWS credentials.
17. The broker image is built from the new from-scratch multi-stage Dockerfile with no dependency on a pre-existing project Dockerfile or image.
18. The final runtime image passes the allowlist check and contains no Python, shell, package manager, Rust toolchain, compiler, AWS CLI, Docker CLI, tests, docs, sample applications, VCS metadata, or caches.
19. The final image runs as non-root with a read-only root filesystem, passes the health check, and completes the Rust SDK credential-refresh contract test.
20. A security review of the implemented code is completed before the MVP is declared usable by other developers.
21. Persisted state is AES-256-GCM sealed; a copied state volume without the separate key cannot be read.
22. The broker exits non-zero if its refresh task terminates unexpectedly.
23. Concurrent requests near credential expiry cause at most one AWS refresh.

Release gate: any failure of a security invariant, secret-leakage test, authentication test, or runtime-image allowlist check blocks release.

---

## 14. Delivery phases

### Phase 1 — MVP

- IAM Identity Center device login **and** one-shot import from an existing AWS CLI SSO session.
- Silent SSO refresh and short-lived role credentials.
- One account/role per broker.
- Loopback broker with bearer token, secured named state volume.
- AES-256-GCM sealed state under a separate key volume.
- Rust-only broker implementation, replacing the Python scaffold.
- New from-scratch multi-stage Dockerfile producing a minimal runtime image with only the broker binary and required runtime files.
- Compose sidecar example for a Rust application.
- `init-key`, `login`, `serve`, `status`, `logout`, `healthcheck`.
- Rust SDK contract test, mandatory security test suite, image-allowlist checks, and security documentation.
- Compiler-enforced panic policy, process hardening, structured audit events, single-flight refresh, and refresh-task supervision.
- Threat model review and remediation of all high/critical findings before release.

### Phase 2 — Convenience and hardening

- Interactive account/role selection and multiple broker profiles.
- Host-native mode using the OS keychain to protect/encrypt the state volume where available.
- Additional SDK contract tests (Python, JavaScript, Go).
- Desktop/file/webhook notification when re-authentication is required.
- Published image signing, SBOM, and automated vulnerability scanning.

### Phase 3 — Other environments

- Kubernetes sidecar / localhost mode.
- Optional `credential_process` helper for SDKs or tools that cannot use the container provider.
- IAM Roles Anywhere or OIDC web-identity sources for non-SSO environments, if there is demand.

---

## 15. Decisions and remaining questions

### 15.1 Decisions recorded

| Topic | Decision |
|---|---|
| Primary integration | Docker Compose. |
| Broker implementation | Rust only. Python is excluded from source, tests, build pipeline, and runtime image. The existing Python scaffold is removed when the Rust project is created. |
| Runtime image | Multi-stage Dockerfile; minimal final image containing only the broker binary and required runtime artifacts. |
| Primary SDK | AWS SDK for Rust using the default credential chain for the application. |
| Credential source | IAM Identity Center SSO; no IAM user access keys. |
| SSO enrollment | Support both native device login and one-shot import from an existing `aws sso login`. The AWS CLI is an optional host-side enrollment tool only; it is not part of the broker implementation or runtime image. |
| Host AWS config | Never mounted into the application or the long-running broker. Read-only, selected-session access only during AWS CLI import. |
| Sensitive storage | Dedicated named state volume, AES-256-GCM sealed under a key on a separate `broker-key` volume; restrictive permissions, non-root broker. |
| Token sharing | `0600` private, `0640` group-shared with `group_add: ["10001"]` as the reference, `0644` explicit fallback. |
| Audit | One structured `credential_access` event per credential request, never containing secrets. |
| Refresh | Background schedule plus single-flight on-demand refresh with bounded wait and exponential backoff. |
| Supervision | Broker exits non-zero if the refresh task terminates unexpectedly. |
| Target workflow | Local development/testing on non-AWS machines, then the same application on Lambda/ECS/EKS with native IAM roles. |
| Application credentials code | Must remain environment-agnostic by using the SDK default chain. |

### 15.2 Remaining questions

1. **Which AWS CLI profile name and SSO start URL should the examples use?** Defaults: profile `dev`, account `123456789012`, role `ReadOnlyAccess` as placeholders.
2. **Is one account/role per broker sufficient for the MVP?** Default: yes; run one broker per required role if several are needed.
3. **What permission-set session duration is configured?** It affects re-authentication frequency. The broker must use the actual returned expiration rather than assume a fixed TTL.
4. **Do you need Docker Desktop on macOS/Windows, or only Linux?** Default: all three, but the AWS CLI import path needs Docker Desktop file-sharing validation.
5. **Should the first release include a sample Rust application?** Default: yes, a minimal `aws-sdk-sts` example is useful to prove the workflow.

---

## 16. References

- AWS SDK for Rust crates: `aws-sdk-ssooidc` (`RegisterClient`, `StartDeviceAuthorization`, `CreateToken`), `aws-sdk-sso` (`GetRoleCredentials`, `ListAccounts`, `ListAccountRoles`), `aws-sdk-sts` (`GetScopedCredentials`, `GetCallerIdentity`), and `aws-config`.
- AWS SDK for Rust `aws-config` ECS/container provider documentation: default-chain membership, `AWS_CONTAINER_CREDENTIALS_FULL_URI`, loopback URL requirement, `AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE`.
- AWS SDK container credential provider environment variables: `AWS_CONTAINER_CREDENTIALS_FULL_URI`, `AWS_CONTAINER_CREDENTIALS_RELATIVE_URI`, `AWS_CONTAINER_AUTHORIZATION_TOKEN`, `AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE`.
- AWS CLI IAM Identity Center configuration: modern `sso-session` token cache under `~/.aws/sso/cache/`; legacy non-refreshable configuration is not supported for automated refresh.
- IAM Identity Center OIDC API: `RegisterClient`, `StartDeviceAuthorization`, `CreateToken` (device-code and refresh-token grants).
- IAM Identity Center portal API: `GetRoleCredentials`, `ListAccounts`, `ListAccountRoles`.
- AWS STS `GetScopedCredentials`: regional only, temporary source credentials only, scope-down policy intersection, source-session expiration upper bound, and explicit `sts:GetScopedCredentials` IAM authorization.
- AWS guidance: use temporary credentials and least-privilege permission sets; use Lambda execution roles, ECS task roles, EKS Pod Identity, or IRSA in AWS environments.
