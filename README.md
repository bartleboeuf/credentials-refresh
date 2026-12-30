<p align="center">
  <img src="assets/logo.jpg" alt="credentials-refresh logo" width="160" height="160">
</p>

# credentials-refresh

**Secure, short-lived AWS credentials for local Docker development — without long-term access keys.**

`credentials-refresh` is a local credential broker that authenticates a developer
through **AWS IAM Identity Center** and delivers temporary role credentials to an
application container using the standard
[AWS container credential provider](https://docs.aws.amazon.com/sdkref/latest/guide/feature-container-credentials.html)
protocol. The application keeps using the AWS SDK default credential chain, so
the same code runs locally and on Lambda, ECS, or EKS.

| What you get | What you avoid |
|---|---|
| Short-lived STS role credentials, refreshed automatically | Long-term `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` |
| One host-side login, reused by every local container | Interactive `aws sso login` inside containers |
| No AWS configuration in the application image | Mounting `~/.aws` into the application |
| A loopback-only, token-authenticated endpoint | Publishing a credential service on the host or LAN |
| A hardened, shell-less broker image | A general-purpose container with a package manager or AWS CLI |
| Optional scope-down to a narrow, operator-supplied policy | Giving the application the full permission-set credential |

> **Disclaimer:** this is an independent, personal MVP project. It is **not an
> official AWS project**, is not affiliated with or endorsed by Amazon Web
> Services, and is provided as-is for experimentation and local development.
> It is not a supported AWS service or a production-ready security product.

> **Scope:** this tool is for **local development and testing only**. When running
> on AWS, use the native Lambda execution role, ECS task role, EKS Pod Identity,
> or IRSA instead.

## How it works

### Architecture and trust boundaries

The broker is the only component that holds the IAM Identity Center session. The
application receives only temporary role credentials, and only after presenting
a per-startup endpoint token over the shared loopback interface.

```mermaid
flowchart LR
    subgraph Host["Developer workstation"]
        Browser["Web browser"]
        CLI["AWS CLI (optional)"]
        Cache[("~/.aws/sso/cache<br/>selected session only")]
    end

    subgraph Compose["Docker Compose"]
        subgraph Net["Shared network namespace - no published port"]
            Broker["credentials-refresh broker<br/>127.0.0.1:9911<br/>UID/GID 10001"]
            App["Application container<br/>AWS SDK default chain<br/>any UID/GID"]
        end
        State[("broker-state volume<br/>AES-256-GCM sealed SSO session<br/>0700 / 0600 - broker only")]
        Key[("broker-key volume<br/>AES-256 key, 0600, broker only")]
        Runtime[("broker-runtime volume<br/>per-startup endpoint token only")]
    end

    IDC["AWS IAM Identity Center<br/>SSO OIDC + GetRoleCredentials"]
    AWS["AWS service APIs"]

    Browser -->|"1. SSO sign-in / device approval"| IDC
    CLI -->|"Optional: aws sso login"| IDC
    CLI --> Cache
    Cache -->|"2a. One-shot read-only import"| State
    IDC -->|"2b. Native device login tokens"| State
    Broker -->|"3. Refresh SSO token + GetRoleCredentials (TLS)"| IDC
    IDC -->|"Temporary role credentials"| Broker
    Broker --- State
    Broker --- Key
    Broker -->|"4. Write random endpoint token"| Runtime
    Runtime -->|"5. Read-only mount; read token"| App
    App -->|"6. GET /v1/credentials<br/>Authorization: endpoint token"| Broker
    Broker -->|"7. Short-lived STS credentials<br/>loopback only"| App
    App -->|"8. SigV4-signed API calls (TLS)"| AWS
```

### Enrollment: how the broker obtains the SSO session

Two enrollment modes are available. Both end with the same protected state
volume; neither gives the long-running broker a mount of `~/.aws`.

```mermaid
sequenceDiagram
    autonumber
    actor Dev as Developer
    participant CLI as AWS CLI (host)
    participant Cache as ~/.aws/sso/cache
    participant Helper as One-shot login helper
    participant Key as Broker key volume
    participant State as Broker state volume
    participant IDC as IAM Identity Center

    alt Option A - reuse an existing AWS CLI SSO session
        Dev->>CLI: aws sso login --profile dev
        CLI->>IDC: Browser-based SSO authentication
        IDC-->>CLI: SSO session and refresh token
        CLI->>Cache: Write token cache
        Dev->>Helper: login --from-aws-cli --profile dev
        Helper->>Cache: Read config and one matching cache entry (read-only)
        Note over Helper,Cache: No credentials file, no unrelated profiles,<br/>no command execution from AWS config
        Helper->>Key: Create 32-byte key if absent (0600)
        Helper->>State: Store AES-256-GCM sealed SSO session (0600)
    else Option B - native device login
        Dev->>Helper: login --sso-start-url ... --sso-region ...
        Helper->>IDC: Register public OIDC client + start device authorization
        IDC-->>Helper: Verification URL and user code
        Dev->>IDC: Open URL in host browser and approve
        Helper->>IDC: Poll device token
        IDC-->>Helper: SSO access token + refresh token
        Helper->>Key: Create 32-byte key if absent (0600)
        Helper->>State: Store AES-256-GCM sealed SSO session (0600)
    end

    Helper->>IDC: Validate session and obtain role credentials (TLS)
    IDC-->>Helper: Temporary role credentials
    Helper-->>Dev: Enrolled account and role
```

### Runtime: how sensitive data is exchanged

```mermaid
sequenceDiagram
    autonumber
    participant App as Application (AWS SDK)
    participant Runtime as Runtime volume (token file)
    participant Broker as Broker 127.0.0.1:9911
    participant State as State volume
    participant Key as Key volume
    participant OIDC as SSO OIDC endpoint
    participant SSO as IAM Identity Center
    participant AWS as AWS service

    Note over Broker: Startup hardening: RLIMIT_CORE=0, PR_SET_DUMPABLE=0
    Note over Broker: Startup: generate a random 256-bit endpoint token
    Broker->>Runtime: Write token (0600, 0640, or 0644)
    Broker->>Key: Load 32-byte state key
    Broker->>State: Read and decrypt sealed SSO session
    Broker->>OIDC: Refresh SSO access token when needed (TLS)
    OIDC-->>Broker: Short-lived SSO access token
    Broker->>SSO: GetRoleCredentials (TLS)
    SSO-->>Broker: Temporary STS role credentials
    Note over Broker: Health check becomes healthy only now

    App->>Runtime: Read endpoint token (read-only mount)
    App->>Broker: GET /v1/credentials with Authorization: token
    Note over Broker: Reject duplicate or comma-separated auth headers
    Note over Broker: Record structured audit event (no secrets)
    Broker-->>App: AccessKeyId, SecretAccessKey, Token, Expiration
    Note over App,Broker: Loopback HTTP only. No AWS credentials are written to disk.
    App->>AWS: API request signed with temporary credentials (TLS)

    Note over Broker,App: Refresh is single-flight. Near expiry, a request can trigger
    Note over Broker,App: one bounded on-demand refresh. Transient failures back off.
```

### What is stored where

| Data | Location | Who can read it | Leaves the host? |
|---|---|---|---|
| SSO refresh token, OIDC client secret, and access token | `broker-state` volume as an AES-256-GCM sealed file (mode `0600`) | Broker UID/GID `10001` only; plaintext exists only in broker memory | Sent only to the IAM Identity Center TLS endpoint |
| State encryption key | `broker-key` volume, file `0600` | Broker UID only; mounted separately from the state volume | Never; generated locally |
| Endpoint token | `broker-runtime` volume, mode `0600`/`0640`/`0644` | Broker and the configured application UID/GID | Never; it is not an AWS credential |
| Temporary role credentials | Broker memory, then AWS SDK memory | Broker and the application | Used to sign AWS API requests sent over TLS |
| Long-term AWS access keys | **Not used** | — | — |

The endpoint token is regenerated on every broker start. It authorizes access to
the local endpoint only; it cannot be used against AWS.

## Security model

- **Broker isolation:** the broker runs as non-root UID/GID `10001`, with a
  read-only root filesystem, all capabilities dropped, `no-new-privileges`, and
  no shell or package manager in the image.
- **State isolation and encryption:** the state volume is mounted **only** into
  the broker. The persisted SSO session is sealed with AES-256-GCM under a
  32-byte key stored in a separate `broker-key` volume; the key is never in the
  state volume. State and key files must be regular files owned by the broker
  UID with mode `0600`; unsafe ownership, permissions, symlinks, and path
  traversal are rejected. A copied state volume alone cannot be decrypted. A
  plaintext `state.json` from an older version is rejected; re-run `login`.
- **Process hardening:** before loading state, the broker suppresses core dumps
  (`RLIMIT_CORE=0`) and clears the Linux dumpable flag to reduce same-user
  ptrace/`/proc/<pid>/mem` inspection. Hardening is best-effort and never
  prevents startup.
- **Refresh resilience:** background and on-demand refreshes are single-flight.
  When credentials enter the safety window, a request triggers one bounded
  refresh before the broker returns a lifecycle-specific 503. Transient
  failures use exponential backoff with jitter.
- **Auditing:** every `/v1/credentials` request emits a structured
  `credential_access` event with peer, outcome, account/role, and expiration.
  Tokens, Authorization headers, and response bodies are never logged.
- **Network isolation:** the broker binds to `127.0.0.1:9911` only and the
  application shares its network namespace. No port is published.
- **Endpoint protection:** credential and status endpoints require the
  per-startup token, compared in constant time. Duplicate or comma-separated
  `Authorization` headers are rejected. Host-header allowlisting,
  `Cache-Control: no-store`, request limits, and generic `401` responses are
  enforced.
- **Fail closed:** the broker refuses to serve credentials that are expired or
  inside the configured safety window, and stops serving when re-authentication
  is required.
- **Secret hygiene:** secrets are redacted from logs and debug output and
  zeroized on drop. Request/response bodies and authorization headers are never
  logged.

**Residual risks:** a root user or Docker administrator on the host can read
volumes, the mounted key, and process memory. A compromised application can use
the temporary credentials it receives and can call the broker while it runs.
This design reduces credential exposure and persistence; it does not make an
untrusted application safe to run. Docker volumes are not encrypted by Docker;
use host disk encryption for data-at-rest protection. Encrypting the state does
not protect against a live host compromise, because the broker must read both
the key and the sealed state.

## Quick start

### Scope down the application credentials (optional)

By default the broker delivers the full IAM Identity Center permission-set
credentials. To narrow what the application receives, create a policy file and
pass the same scope configuration to both `login` and `serve`:

```bash
cat > scope.json <<'JSON'
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Action": ["sts:GetCallerIdentity", "s3:GetObject"],
    "Resource": "*"
  }]
}
JSON

docker compose run --rm \
  -v "$HOME/.aws:/host-aws:ro" \
  -v "$PWD/scope.json:/etc/credentials-refresh/scope.json:ro" \
  credentials-broker login --from-aws-cli --profile dev \
  --account-id 123456789012 --role-name ReadOnlyAccess \
  --scope-mode scoped \
  --scope-policy-file /etc/credentials-refresh/scope.json

docker compose up
```

Set the matching `CREDENTIALS_REFRESH_SCOPE_MODE`,
`CREDENTIALS_REFRESH_SCOPE_POLICY_FILE`, and policy mount in `compose.yaml`.
The broker uses `GetScopedCredentials` with the fresh source session and never
falls back to the unscoped credential. `login` fails non-zero if the policy or
IAM/STS configuration is invalid, so misconfiguration is caught before the
broker starts. Use `verify-scope` to repeat the preflight without re-enrolling.

### Prerequisites

- Docker Engine or Docker Desktop with Docker Compose v2.
- An IAM Identity Center **permission set** assigned to your user, and its
  account ID and role name.
- For Option A only: AWS CLI v2 on the host.

### Option A — reuse an existing AWS CLI SSO login

```bash
aws sso login --profile dev

docker compose run --rm \
  -v "$HOME/.aws:/host-aws:ro" \
  credentials-broker login --from-aws-cli --profile dev \
  --account-id 123456789012 --role-name ReadOnlyAccess

docker compose up
```

The first `login` generates the 32-byte state encryption key on the dedicated
`broker-key` volume. Keep that volume separate from `broker-state` and back it
up appropriately; losing the key requires re-enrollment.

The host AWS directory is mounted **read-only into the one-shot helper only**.
The long-running broker never mounts `~/.aws`. The profile must use the modern
`sso-session` format. Account and role can be omitted when they are present in
the profile.

### Option B — native device login (no AWS CLI required)

```bash
docker compose run --rm credentials-broker login \
  --sso-start-url https://example.awsapps.com/start \
  --sso-region eu-west-1 \
  --account-id 123456789012 \
  --role-name ReadOnlyAccess

docker compose up
```

The first `login` generates the state encryption key on the `broker-key`
volume.

Open the printed verification URL in your host browser and approve the request.
This mode never reads or mounts `~/.aws`.

### Verify

```bash
# The reference app calls STS GetCallerIdentity after the broker is healthy.
docker compose up

# In another terminal:
docker compose run --rm credentials-broker status
```

See [USAGE.md](USAGE.md) for all use cases, every parameter, token-sharing
configurations, and troubleshooting.

## Application integration

Use the AWS SDK default credential chain. For Rust:

```rust
let config = aws_config::load_defaults(aws_config::BehaviorVersion::latest()).await;
let sts = aws_sdk_sts::Client::new(&config);
let identity = sts.get_caller_identity().send().await?;
```

The reference Compose file configures the application with:

```yaml
environment:
  AWS_CONTAINER_CREDENTIALS_FULL_URI: http://127.0.0.1:9911/v1/credentials
  AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE: /run/credentials-refresh/token
  AWS_REGION: eu-west-3
  AWS_DEFAULT_REGION: eu-west-3
```

Do **not** set `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN`,
or `AWS_PROFILE` in the application container. The broker does not supply the
region; configure it explicitly. Other AWS SDKs that support the container
credential provider can use the same endpoint; the contract test covers the AWS
SDK for Rust.

### Application UID/GID

The application does **not** need to run as the broker UID/GID (`10001:10001`).
The broker shares only the per-startup endpoint token, never its state volume:

| `CREDENTIALS_REFRESH_TOKEN_MODE` | Runtime directory | Application access |
|---|---|---|
| `0600` (default) | `0700` | Same UID as the broker only |
| `0640` | `0750` | Broker UID and processes with GID `10001` |
| `0644` | `0755` | Any UID/GID with access to the runtime volume |

**Important:** the endpoint token grants access to AWS credentials. Any process
that can read it while the broker is running can call `/v1/credentials` until
the credentials expire. In `0644` mode this includes every process in the
application container. Prefer `0640` with `group_add: ["10001"]`; use `0644`
only when supplementary groups are unavailable. The token is regenerated on
every broker start but not rotated while the broker runs.

## Commands

```text
credentials-refresh init-key [--key-file PATH]
credentials-refresh login   --sso-start-url URL --sso-region REGION
                            [--account-id ID] [--role-name NAME]
credentials-refresh login   --from-aws-cli [--profile NAME]
                            [--account-id ID] [--role-name NAME]
credentials-refresh serve   [--listen ADDR] [--token-mode MODE]
credentials-refresh status  [--json]
credentials-refresh logout
credentials-refresh healthcheck
```

Configuration precedence is **CLI flag > environment variable > default**.
Run `credentials-refresh <command> --help` for the complete list.

## Operations

```bash
# Status and health (no secret values)
docker compose run --rm credentials-broker status
docker compose run --rm credentials-broker status --json

# Healthcheck must run inside the broker container: it probes 127.0.0.1:9911,
# so `docker compose run` (a new container) cannot reach the broker.
docker compose exec credentials-broker /usr/local/bin/credentials-refresh healthcheck

# Re-authenticate when the SSO session is no longer refreshable.
# The helper writes the renewed state; a regular restart preserves the
# shared network namespace, so the app keeps running.
docker compose run --rm \
  -v "$HOME/.aws:/host-aws:ro" \
  credentials-broker login --from-aws-cli --profile dev
docker compose restart credentials-broker

# Remove local session material (stop the broker first)
docker compose down
docker compose run --rm credentials-broker logout
```

For high-assurance offboarding, also revoke the SSO session in IAM Identity
Center; deleting a Docker volume does not guarantee secure erasure on SSDs.

## Build and test

```bash
cargo fmt --check
cargo test
cargo clippy --all-targets -- -D warnings
cargo build --release --locked

docker build -t credentials-refresh:local .

# If your network performs TLS interception, pass your corporate CA.
# The secret is build-only and is not copied into the runtime image.
docker build \
  --secret id=ca_bundle,src=/etc/ssl/certs/ca-certificates.crt \
  -t credentials-refresh:local .
```

The runtime image is a pinned distroless image containing only the broker
binary and its mount points. It has no shell, so diagnostics use the broker's
`status` and `healthcheck` commands and the Compose health check.

## Documentation

- [USAGE.md](USAGE.md) — use-case configurations, complete parameter reference,
  and troubleshooting.
- [SECURITY.md](SECURITY.md) — vulnerability reporting, trust boundaries,
  residual risks, and operational hardening.
- [SPECIFICATIONS.md](SPECIFICATIONS.md) — full design, functional requirements,
  and security acceptance criteria.
- [THIRD-PARTY-LICENSES.md](THIRD-PARTY-LICENSES.md) — licenses for all
  third-party Rust dependencies used by the broker.

## Author

**[Bart LEBOEUF](https://github.com/bartleboeuf)** — [bartleboeuf@gmail.com](mailto:bartleboeuf@gmail.com)

## License

Apache-2.0. See [LICENSE](LICENSE) for the full license text.

Third-party dependency licenses are listed in
[THIRD-PARTY-LICENSES.md](THIRD-PARTY-LICENSES.md). The broker binary image
also includes both files under `/usr/share/doc/credentials-refresh/`.

To regenerate the third-party notices after changing `Cargo.lock`:

```bash
cargo install --locked --features cli cargo-about@0.9.3
python3 scripts/generate-third-party-licenses.py
```
