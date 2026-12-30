# credentials-refresh — Usage Guide

This guide explains how to configure and run the broker for common development
scenarios. It covers every command-line parameter and environment variable.

- [Concepts](#concepts)
- [Configuration model](#configuration-model)
- [Use cases](#use-cases)
  - [1. AWS CLI SSO session reuse](#1-aws-cli-sso-session-reuse)
  - [2. Native device login](#2-native-device-login)
  - [3. Application running as an arbitrary UID/GID](#3-application-running-as-an-arbitrary-uidgid)
  - [4. Maximum isolation with a shared UID](#4-maximum-isolation-with-a-shared-uid)
  - [5. Group-based token sharing](#5-group-based-token-sharing)
  - [6. Custom endpoint port](#6-custom-endpoint-port)
  - [7. Corporate TLS inspection](#7-corporate-tls-inspection)
  - [8. Re-authentication and session renewal](#8-re-authentication-and-session-renewal)
  - [9. Status, health, and logout](#9-status-health-and-logout)
  - [10. Application-scoped credentials](#10-application-scoped-credentials)
- [Complete parameter reference](#complete-parameter-reference)
- [Application-side configuration](#application-side-configuration)
- [Compose security settings](#compose-security-settings)
- [Refresh and failure behavior](#refresh-and-failure-behavior)
- [Audit events](#audit-events)
- [Troubleshooting](#troubleshooting)

---

## Concepts

The solution has **four** distinct security zones:

| Zone | Contains | Sensitivity |
|---|---|---|
| **Broker state** | IAM Identity Center SSO session: OIDC client registration, refresh token, access token, selected account/role. Stored as AES-256-GCM sealed JSON. | **High.** Only the broker UID can read it; the state volume alone is unusable without the separate key. Never mounted into the application. |
| **Broker key** | One 32-byte AES-256 key used to seal the state | **Critical.** Stored on the dedicated `broker-key` volume, outside the state volume; mode `0600`, broker UID only. Losing it requires re-enrollment; leaking it exposes the SSO session. |
| **Broker runtime** | One random endpoint token, regenerated at each broker start | **Medium.** Grants access to the local credential endpoint, not to AWS directly. Shared read-only with the application. |
| **Application memory** | Temporary STS role credentials returned by the broker | **High but short-lived.** Exists only in the AWS SDK credential cache. |

The broker exchanges the SSO session for temporary role credentials through
AWS TLS endpoints, then serves those credentials to the application over the
shared loopback interface. No long-term AWS access key is created, stored, or
transmitted.

## Configuration model

For every broker command, configuration precedence is:

```text
CLI flag  >  environment variable  >  built-in default
```

Enrollment settings (`sso_region`, account, role, start URL, and the SSO
session) are persisted in the state volume during `login`, encrypted under the
broker key. The `serve` command loads them automatically, so the corresponding
serve flags are normally needed only to override a stored value.

**State encryption key:**

Generate one 32-byte key and mount it outside the state volume. The reference
Compose file uses a dedicated `broker-key` volume:

```yaml
services:
  credentials-broker:
    environment:
      CREDENTIALS_REFRESH_KEY_FILE: /run/secrets/credentials_refresh_key
    volumes:
      - broker-key:/run/secrets

volumes:
  broker-key:
```

With this setup, `login` generates the key automatically on first run. To
pre-generate it explicitly, run:

```bash
docker compose run --rm credentials-broker init-key
```

For a local/non-Compose deployment, generate it with:

```bash
mkdir -p secrets
head -c 32 /dev/urandom > secrets/credentials_refresh_key
chmod 600 secrets/credentials_refresh_key
```

and point `CREDENTIALS_REFRESH_KEY_FILE` at that file. The key must be a
regular file, owned by the broker UID, exactly 32 bytes, with no group/other
permission bits. The broker refuses to start without it; it never generates a
key during `serve`, because a new key would make existing state
undecryptable.

**Account and role resolution during `login`:**

1. `--account-id` / `--role-name` CLI flags.
2. `CREDENTIALS_REFRESH_ACCOUNT_ID` / `CREDENTIALS_REFRESH_ROLE_NAME`
   environment variables.
3. Values from the AWS CLI profile, when using `--from-aws-cli`.
4. If still missing, `login` fails with an actionable error.

The `--profile` option also reads the standard `AWS_PROFILE` environment
variable, which makes the two tools consistent.

---

## Use cases

### 1. AWS CLI SSO session reuse

**Best for:** developers who already run `aws sso login` on the host.

Prerequisites:

- AWS CLI v2 on the host.
- A modern profile using an `sso-session` section, for example:

  ```ini
  [profile dev]
  sso_session = corp
  sso_account_id = 123456789012
  sso_role_name = ReadOnlyAccess
  region = eu-west-3

  [sso-session corp]
  sso_region = eu-west-1
  sso_start_url = https://example.awsapps.com/start
  ```

Run:

```bash
aws sso login --profile dev

docker compose run --rm \
  -v "$HOME/.aws:/host-aws:ro" \
  credentials-broker login --from-aws-cli --profile dev

docker compose up
```

If the profile does not contain `sso_account_id` and `sso_role_name`, add:

```bash
  --account-id 123456789012 --role-name ReadOnlyAccess
```

What happens:

1. The helper reads `~/.aws/config` from the read-only mount.
2. It resolves exactly the selected profile and its `sso-session`.
3. It reads only the matching SSO cache file, whose name is derived from the
   session name.
4. It copies the minimum session material into the broker state volume,
   encrypted with AES-256-GCM under the state key.
5. It validates the session by obtaining role credentials, then exits.

The helper never reads `~/.aws/credentials`, never copies unrelated profiles or
cache entries, and never executes `credential_process`, `sso_credential_process`,
or other commands found in the AWS config. The long-running `serve` service does
not have this mount.

Inline comments on AWS config section headers are accepted (for example
`[profile dev] # team sandbox`), but values are never globally stripped, so
URLs containing `#` or `;` are preserved.

> Legacy profiles that define `sso_start_url`/`sso_region` directly on the
> profile, without an `sso-session`, are intentionally rejected because they do
> not provide a refreshable session. Migrate the profile to the modern
> `sso-session` format.

### 2. Native device login

**Best for:** developers without the AWS CLI, or teams that want a session fully
separate from the host AWS CLI cache.

```bash
docker compose run --rm credentials-broker login \
  --sso-start-url https://example.awsapps.com/start \
  --sso-region eu-west-1 \
  --account-id 123456789012 \
  --role-name ReadOnlyAccess

docker compose up
```

The command prints a verification URL and user code. Open the URL in a browser
on the host, sign in to IAM Identity Center, and approve the request. The
helper polls until approval and stores the resulting session.

No host AWS directory is read or mounted in this mode. It works on headless
machines too: the browser can be on another device as long as you can copy the
verification URL.

### 3. Application running as an arbitrary UID/GID

**Best for:** third-party images whose user cannot be changed, or applications
that must run as a specific non-root identity.

Prefer adding the broker group to the application. This keeps the token
restricted to the application and broker instead of every local UID:

```yaml
services:
  credentials-broker:
    environment:
      CREDENTIALS_REFRESH_TOKEN_MODE: "0640"

  app:
    image: your-application-image
    network_mode: service:credentials-broker
    depends_on:
      credentials-broker:
        condition: service_healthy
    group_add:
      - "10001"
    environment:
      AWS_CONTAINER_CREDENTIALS_FULL_URI: http://127.0.0.1:9911/v1/credentials
      AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE: /run/credentials-refresh/token
      AWS_REGION: eu-west-3
    volumes:
      - broker-runtime:/run/credentials-refresh:ro
```

The runtime directory is `0750` and the token is `0640`. The application can
use any UID as long as it belongs to group `10001`.

If supplementary groups are unavailable, use `0644` as an explicit
compatibility fallback:

```yaml
services:
  credentials-broker:
    environment:
      CREDENTIALS_REFRESH_TOKEN_MODE: "0644"
```

The runtime directory becomes `0755` and every local UID can read the token.
The state volume is never shared.

### 4. Maximum isolation with a shared UID

**Best for:** an application image you control and can run as the broker
identity.

Keep the default `0600` token mode and set the application user:

```yaml
services:
  credentials-broker:
    environment:
      CREDENTIALS_REFRESH_TOKEN_MODE: "0600" # default; may be omitted

  app:
    user: "10001:10001"
    # ...network_mode, depends_on, environment, and runtime volume as above
```

The runtime directory is `0700` and the token is `0600`, so no other UID can
read the endpoint token.

### 5. Group-based token sharing

**Best for:** least-privilege sharing when the application can use GID `10001`
while keeping its own UID.

```yaml
services:
  credentials-broker:
    environment:
      CREDENTIALS_REFRESH_TOKEN_MODE: "0640"

  app:
    user: "12345:10001" # arbitrary UID, broker GID
    # ...network_mode, depends_on, environment, and runtime volume as above
```

The runtime directory becomes `0750`; the token is readable by its owner
(`10001`) and members of group `10001`, but not by other users.

For users who cannot set `group_add`, `0644` remains an explicit
world-readable fallback.

### 6. Custom endpoint port

**Best for:** avoiding a port collision inside the shared network namespace.
Only loopback addresses are accepted; the port cannot be published or exposed
on a non-loopback interface.

```yaml
services:
  credentials-broker:
    environment:
      CREDENTIALS_REFRESH_LISTEN: 127.0.0.1:9912

  app:
    environment:
      AWS_CONTAINER_CREDENTIALS_FULL_URI: http://127.0.0.1:9912/v1/credentials
      # ...
    # The health check must use the same address:
```

If you override the broker health check in Compose, pass
`--listen 127.0.0.1:9912` to `healthcheck` as well.

### 7. Corporate TLS inspection

**Best for:** networks that intercept TLS while downloading Rust crates during
the image build.

```bash
docker build \
  --secret id=ca_bundle,src=/etc/ssl/certs/ca-certificates.crt \
  -t credentials-refresh:local .
```

The build secret is mounted only for the build steps that need it and is not
copied into the runtime image. If your network also intercepts the broker's
runtime connections to AWS, your deployment image must additionally include the
corporate root CA in the runtime trust store.

On SELinux hosts, append `:z` to the host AWS bind mount if required by your
local policy, for example `-v "$HOME/.aws:/host-aws:ro,z"`.

### 8. Re-authentication and session renewal

When IAM Identity Center no longer accepts the refresh token, the broker enters
`REAUTH_REQUIRED`, stops serving credentials, and logs:

```text
SSO session requires re-authentication; run login
```

The application is not killed or restarted. Re-run either login mode:

```bash
docker compose run --rm \
  -v "$HOME/.aws:/host-aws:ro" \
  credentials-broker login --from-aws-cli --profile dev
```

Then restart the broker so it loads the renewed state. A regular restart
preserves the shared network namespace, so the application container keeps
running:

```bash
docker compose restart credentials-broker
```

Avoid recreating the broker container here: the application shares its network
namespace and would need to be recreated as well. The AWS SDK resumes obtaining
credentials once the broker is healthy.

### 9. Status, health, and logout

```bash
# Human-readable status (no secrets)
docker compose run --rm credentials-broker status

# Machine-readable status
docker compose run --rm credentials-broker status --json

# Exit code 0 only when credentials can be served. The healthcheck probes
# 127.0.0.1:9911, so it must run inside the broker's network namespace.
docker compose exec credentials-broker /usr/local/bin/credentials-refresh healthcheck

# If you see "cannot connect ... use `docker compose exec`, not
# `docker compose run`", the command was executed in a separate container
# with its own network namespace. `docker compose run` is correct for
# `status` and `logout`, but not for `healthcheck`.

# Delete local session material from the state volume
`logout` validates and deletes `state.json`. It does not delete the state key.
To destroy the key as well, remove the `broker-key` volume:

```bash
docker compose down
docker volume rm <project>_broker-key
```

docker compose down
docker compose run --rm credentials-broker logout
```

For high-assurance offboarding, also revoke the IAM Identity Center session in
the AWS console or through your identity administrator. Deleting a file from a
Docker volume does not guarantee secure erasure on SSDs.

### 10. Application-scoped credentials

**Best for:** untrusted application code that should not receive the full
permission-set credentials.

Create an inline scope-down policy (see `examples/scope-policies/`) and pass the
same scope settings to `login` and `serve`:

```bash
docker compose run --rm \
  -v "$HOME/.aws:/host-aws:ro" \
  -v "$PWD/scope.json:/etc/credentials-refresh/scope.json:ro" \
  credentials-broker login --from-aws-cli --profile dev \
  --account-id 123456789012 --role-name ReadOnlyAccess \
  --scope-mode scoped \
  --scope-policy-file /etc/credentials-refresh/scope.json
```

Then configure the long-running broker identically:

```yaml
services:
  credentials-broker:
    environment:
      CREDENTIALS_REFRESH_SCOPE_MODE: scoped
      CREDENTIALS_REFRESH_SCOPE_POLICY_FILE: /etc/credentials-refresh/scope.json
      CREDENTIALS_REFRESH_STS_REGION: eu-west-3
    volumes:
      - ./scope.json:/etc/credentials-refresh/scope.json:ro
```

The broker calls `sts:GetScopedCredentials` with the fresh source session as
the explicit credential provider; it never uses ambient AWS credentials. The
application receives only the scoped credential. If scoping fails, the broker
returns `503 ScopeUnavailable` and never falls back to the source credential.

The scope-down policy must allow `sts:GetCallerIdentity` for health probes.
Do not allow `sts:AssumeRole` unless required, because scope-down policies are
not carried into a new role session. The IAM Identity Center permission set
must also allow `sts:GetScopedCredentials` (see
`examples/iam/permission-set-scope-down.json`).

Use `verify-scope` after enrollment to repeat the local and remote preflight:

```bash
docker compose run --rm credentials-broker verify-scope \
  --scope-mode scoped \
  --scope-policy-file /etc/credentials-refresh/scope.json
```

---

### `init-key`

Generate the 32-byte state encryption key. The command fails if the file
already exists, which prevents silently overwriting a key and orphaning
encrypted state.

| CLI flag | Environment variable | Default | Description |
|---|---|---|---|
| `--key-file <PATH>` | `CREDENTIALS_REFRESH_KEY_FILE` | `/run/secrets/credentials_refresh_key` | Destination for the new key. The file is created with mode `0600`. |

### `login`

Enroll using native device authorization or an existing AWS CLI SSO session.
`login` creates the state key if it does not exist, then writes the sealed
state.

| CLI flag | Environment variable | Default | Description |
|---|---|---|---|
| `--from-aws-cli` | — | `false` | Import one session from the host AWS CLI SSO cache instead of starting device login. |
| `--profile <NAME>` | `AWS_PROFILE` | `default` | AWS CLI profile to resolve with `--from-aws-cli`. A non-default profile is read from the `[profile NAME]` section. |
| `--host-aws-dir <PATH>` | — | `/host-aws` | Path where the host AWS directory is mounted inside the one-shot helper. |
| `--sso-start-url <URL>` | `CREDENTIALS_REFRESH_SSO_START_URL` | — | IAM Identity Center start URL. Required for native device login. |
| `--sso-region <REGION>` | `CREDENTIALS_REFRESH_SSO_REGION` | — | IAM Identity Center region, for example `eu-west-1`. Required for native device login. This is the SSO region, not necessarily the workload region. |
| `--account-id <ID>` | `CREDENTIALS_REFRESH_ACCOUNT_ID` | Profile value when importing | Target 12-digit AWS account ID. Required if it cannot be resolved from the profile. |
| `--role-name <NAME>` | `CREDENTIALS_REFRESH_ROLE_NAME` | Profile value when importing | Permission-set role name in the target account, for example `ReadOnlyAccess`. |
| `--state-dir <PATH>` | `CREDENTIALS_REFRESH_STATE_DIR` | `/var/lib/credentials-refresh` | Protected state directory inside the container. Keep it on the broker-only volume. |
| `--key-file <PATH>` | `CREDENTIALS_REFRESH_KEY_FILE` | `/run/secrets/credentials_refresh_key` | 32-byte AES-256 key used to seal the state. The file must be `0600`, owned by the broker UID, and outside the state volume. |
| `--scope-mode <none\|scoped>` | `CREDENTIALS_REFRESH_SCOPE_MODE` | `none` | Credential mechanism. `scoped` uses STS `GetScopedCredentials`; `none` preserves v0.1.0 behavior. |
| `--scope-policy-file <PATH>` | `CREDENTIALS_REFRESH_SCOPE_POLICY_FILE` | — | Inline scope-down JSON file. Must be a regular, non-symlink file, not group/other-writable, ≤64 KiB, and ≤2048 compact bytes. Required for `scoped` unless a duration is supplied. |
| `--scope-sts-region <REGION>` | `CREDENTIALS_REFRESH_STS_REGION` | SSO region | Regional STS endpoint. `scoped` requires a regional endpoint and rejects `--allow-global-sts`. |
| `--allow-global-sts` | `CREDENTIALS_REFRESH_ALLOW_GLOBAL_STS` | `false` | Allow `https://sts.amazonaws.com` for `none`/`assume-role`; rejected for `scoped` and non-commercial partitions. |
| `--scope-duration-seconds <SECONDS>` | `CREDENTIALS_REFRESH_SCOPE_DURATION_SECONDS` | Source remainder | Optional shorter scoped lifetime. Must be 1–43200 and no longer than the source remainder. |
| `--scope-policy-arn <ARN>` | `CREDENTIALS_REFRESH_SCOPE_POLICY_ARN` | — | Reserved for mechanism B; rejected with `scoped`. |

Native device login requires `--sso-start-url` and `--sso-region`. In both
modes, the account and role must be supplied explicitly or resolved from the
profile.

### `serve`

Run the long-running broker. It loads the persisted session, obtains
credentials, writes the per-startup endpoint token, and starts the loopback
HTTP endpoint and refresh loop.

| CLI flag | Environment variable | Default | Description |
|---|---|---|---|
| `--listen <ADDR>` | `CREDENTIALS_REFRESH_LISTEN` | `127.0.0.1:9911` | Loopback socket for the credential endpoint. Non-loopback addresses are rejected. |
| `--state-dir <PATH>` | `CREDENTIALS_REFRESH_STATE_DIR` | `/var/lib/credentials-refresh` | Protected state directory. Must be owned by the broker UID with mode `0700`. |
| `--key-file <PATH>` | `CREDENTIALS_REFRESH_KEY_FILE` | `/run/secrets/credentials_refresh_key` | 32-byte state encryption key. The broker refuses to start if it is missing or unsafe. |
| `--runtime-dir <PATH>` | `CREDENTIALS_REFRESH_RUNTIME_DIR` | `/run/credentials-refresh` | Directory where the endpoint token is written. Share only this directory with the application. |
| `--token-mode <MODE>` | `CREDENTIALS_REFRESH_TOKEN_MODE` | `0600` | Endpoint-token file mode. Only `0600`, `0640`, and `0644` are accepted. The runtime directory becomes `0700`, `0750`, or `0755` respectively. |
| `--sso-region <REGION>` | `CREDENTIALS_REFRESH_SSO_REGION` | Stored value | Override the IAM Identity Center region stored at enrollment. |
| `--account-id <ID>` | `CREDENTIALS_REFRESH_ACCOUNT_ID` | Stored value | Override the target account stored at enrollment. |
| `--role-name <NAME>` | `CREDENTIALS_REFRESH_ROLE_NAME` | Stored value | Override the permission-set role stored at enrollment. |
| `--refresh-at-percent <1-99>` | `CREDENTIALS_REFRESH_REFRESH_AT_PERCENT` | `70` | Refresh after this percentage of the credential lifetime has elapsed. |
| `--min-remaining-seconds <SECONDS>` | `CREDENTIALS_REFRESH_MIN_REMAINING_SECONDS` | `600` | Force refresh when remaining lifetime is at or below this threshold; also the safety window in which credentials are never served. Must be non-negative. |
| `--log-level <LEVEL>` | `CREDENTIALS_REFRESH_LOG_LEVEL` | `info` | One of `error`, `warn`, `info`, `debug`, `trace`. Logs never contain secret values. |
| `--scope-mode <none\|scoped>` | `CREDENTIALS_REFRESH_SCOPE_MODE` | `none` | Credential mechanism. `scoped` uses STS `GetScopedCredentials`; `none` preserves v0.1.0 behavior. |
| `--scope-policy-file <PATH>` | `CREDENTIALS_REFRESH_SCOPE_POLICY_FILE` | — | Inline scope-down JSON file. Required for `scoped` unless a duration is supplied. |
| `--scope-sts-region <REGION>` | `CREDENTIALS_REFRESH_STS_REGION` | SSO region | Regional STS endpoint. `scoped` requires a regional endpoint and rejects `--allow-global-sts`. |
| `--allow-global-sts` | `CREDENTIALS_REFRESH_ALLOW_GLOBAL_STS` | `false` | Allow `https://sts.amazonaws.com` for `none`/`assume-role`; rejected for `scoped` and non-commercial partitions. |
| `--scope-duration-seconds <SECONDS>` | `CREDENTIALS_REFRESH_SCOPE_DURATION_SECONDS` | Source remainder | Optional shorter scoped lifetime. Must be 1–43200 and no longer than the source remainder. |
| `--scope-policy-arn <ARN>` | `CREDENTIALS_REFRESH_SCOPE_POLICY_ARN` | — | Reserved for mechanism B; rejected with `scoped`. |

The scope configuration is validated locally before any AWS call. `login`
performs one real scope-down and fails non-zero if it cannot succeed. `serve`
compares a non-secret scope fingerprint with the one recorded at login and
refuses to start on mismatch.

The token mode accepts common octal spellings such as `0644`, `644`, or `0o644`.
Writable or unsupported modes such as `0666`, malformed values, and symbolic
modes are rejected.

### `status`

Read the persisted enrollment and print account, role, region, start URL, and
SSO access-token expiry. The expiration is printed as an RFC 3339 UTC timestamp
(for example `2026-12-06T17:26:31Z`) in both human and JSON output. It never
prints secrets.

| CLI flag | Environment variable | Default | Description |
|---|---|---|---|
| `--json` | — | `false` | Emit a JSON object suitable for scripts. `access_token_expires_at` is an RFC 3339 UTC string. |
| `--state-dir <PATH>` | `CREDENTIALS_REFRESH_STATE_DIR` | `/var/lib/credentials-refresh` | State directory to inspect. |
| `--key-file <PATH>` | `CREDENTIALS_REFRESH_KEY_FILE` | `/run/secrets/credentials_refresh_key` | Key used to decrypt the state for status inspection. |
| `--scope-mode <none\|scoped>` | `CREDENTIALS_REFRESH_SCOPE_MODE` | `none` | Scope configuration to report. The offline `status` command cannot read the running broker's policy; pass the same scope flags used by `serve` to see effective metadata. |
| `--scope-policy-file <PATH>` | `CREDENTIALS_REFRESH_SCOPE_POLICY_FILE` | — | Scope policy file to report (hash, size, source only). |
| `--scope-sts-region <REGION>` | `CREDENTIALS_REFRESH_STS_REGION` | SSO region | STS region to report. |

### `verify-scope`

Run local and remote validation of the scope-down configuration against the
enrolled session. It obtains source credentials, performs one real
`GetScopedCredentials` call, validates the response, then calls
`GetCallerIdentity` with the scoped credential. It prints only non-secret
metadata and never prints credential values or the policy body.

| CLI flag | Environment variable | Default | Description |
|---|---|---|---|
| `--state-dir <PATH>` | `CREDENTIALS_REFRESH_STATE_DIR` | `/var/lib/credentials-refresh` | State directory to load. |
| `--key-file <PATH>` | `CREDENTIALS_REFRESH_KEY_FILE` | `/run/secrets/credentials_refresh_key` | Key used to decrypt the state. |
| `--scope-mode scoped` | `CREDENTIALS_REFRESH_SCOPE_MODE` | `none` | Must be `scoped`. |
| `--scope-policy-file <PATH>` | `CREDENTIALS_REFRESH_SCOPE_POLICY_FILE` | — | Scope policy file; must match the fingerprint recorded at login. |
| `--scope-sts-region <REGION>` | `CREDENTIALS_REFRESH_STS_REGION` | SSO region | Regional STS endpoint. |
| `--scope-duration-seconds <SECONDS>` | `CREDENTIALS_REFRESH_SCOPE_DURATION_SECONDS` | Source remainder | Optional shorter scoped lifetime. |

Exit code is `0` only when the scope-down and identity checks succeed.

### `logout`

Delete `state.json` from the broker state volume. Stop the broker first so it
cannot recreate or continue using the session.

The state key is a separate secret and is **not** deleted by `logout`. Delete
the `broker-key` volume explicitly when the key must be destroyed.

| CLI flag | Environment variable | Default | Description |
|---|---|---|---|
| `--state-dir <PATH>` | `CREDENTIALS_REFRESH_STATE_DIR` | `/var/lib/credentials-refresh` | State directory to delete session material from. |

### `healthcheck`

Read the endpoint token and call the local `/healthz` endpoint. Exits `0` only
when the broker reports that valid credentials are available.

The healthcheck connects to the broker over loopback. It must therefore run
inside the broker's network namespace. With Compose, use `docker compose exec`
against the running service; `docker compose run` creates a separate container
with its own network namespace and will fail with a connection error even when
the broker is healthy.

| CLI flag | Environment variable | Default | Description |
|---|---|---|---|
| `--runtime-dir <PATH>` | `CREDENTIALS_REFRESH_RUNTIME_DIR` | `/run/credentials-refresh` | Directory containing the endpoint token. |
| `--listen <ADDR>` | `CREDENTIALS_REFRESH_LISTEN` | `127.0.0.1:9911` | Broker address to query. Must match `serve --listen`. |

---

## Application-side configuration

These variables belong to the **application**, not the broker.

| Variable | Required | Example | Description |
|---|---|---|---|
| `AWS_CONTAINER_CREDENTIALS_FULL_URI` | Yes | `http://127.0.0.1:9911/v1/credentials` | Full URL of the broker credential endpoint. The AWS SDK accepts plain HTTP only for a loopback address. |
| `AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE` | Yes | `/run/credentials-refresh/token` | File containing the endpoint token. The SDK sends its contents in the `Authorization` header. Preferred over the literal token variable. |
| `AWS_REGION` | Recommended | `eu-west-3` | Workload region. The broker does not provide it. |
| `AWS_DEFAULT_REGION` | Optional | `eu-west-3` | Fallback region used by some SDKs and tools. |
| `AWS_EC2_METADATA_DISABLED` | Optional | `true` | Avoid EC2 instance-metadata lookups in local containers. |

Do not set any of the following in the application container:

- `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN`: environment
  credentials can take precedence over the container provider and bypass the
  intended flow.
- `AWS_PROFILE`: profile-based configuration can alter provider selection.
- `AWS_CONTAINER_CREDENTIALS_RELATIVE_URI`: the broker exposes a full URI, not
  an ECS relative URI.
- `AWS_CONTAINER_AUTHORIZATION_TOKEN`: use the file form so the token is not
  exposed as a container environment value.

Minimal Compose application service:

```yaml
  app:
    image: your-application-image
    network_mode: service:credentials-broker
    depends_on:
      credentials-broker:
        condition: service_healthy
    environment:
      AWS_CONTAINER_CREDENTIALS_FULL_URI: http://127.0.0.1:9911/v1/credentials
      AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE: /run/credentials-refresh/token
      AWS_REGION: eu-west-3
      AWS_DEFAULT_REGION: eu-west-3
      AWS_EC2_METADATA_DISABLED: "true"
    volumes:
      - broker-runtime:/run/credentials-refresh:ro
    cap_drop: [ALL]
    security_opt:
      - no-new-privileges:true
```

The application needs `network_mode: service:credentials-broker` so that
`127.0.0.1` reaches the broker. It must not publish or duplicate the broker
port.

---

## Compose security settings

The reference `compose.yaml` applies the following controls. Keep them when
adapting it.

| Setting | Applies to | Purpose |
|---|---|---|
| `user: "10001:10001"` | Broker | Fixed non-root identity that owns the state. |
| `read_only: true` | Broker | Immutable container root filesystem. |
| `tmpfs: /tmp:rw,noexec,nosuid,nodev,size=16m` | Broker | Small writable temporary area without execution. |
| `cap_drop: [ALL]` | Broker and app | Remove Linux capabilities. Root in a container cannot bypass file modes without them. |
| `security_opt: no-new-privileges:true` | Broker and app | Prevent privilege escalation through setuid binaries or file capabilities. |
| `pids_limit`, `mem_limit`, `cpus` | Broker | Bound resource consumption. |
| `restart: unless-stopped` | Broker | Recover from crashes without manual intervention. The broker also exits non-zero if its refresh task terminates unexpectedly, so the restart policy restores service. |
| `healthcheck` + `depends_on: service_healthy` | Broker and app | Do not start the application until credentials are available. |
| Named volumes `broker-state`, `broker-key`, `broker-runtime` | Broker | Keep state and key on separate broker-only volumes; share only the runtime token volume with the app. |
| `:ro` runtime mount | App | The application can read the token but cannot modify or replace it. |
| `group_add: ["10001"]` | App | Allow an arbitrary application UID to read a `0640` token through the broker GID without world-readable permissions. |

Do not add `~/.aws`, `/var/run/docker.sock`, host namespaces, privileged mode,
or published ports to either service.

The broker image is built from a pinned distroless base. It contains no shell,
package manager, Python, or Rust toolchain. The broker binary is the only
application artifact.

---

## Refresh and failure behavior

- The broker applies process hardening (`RLIMIT_CORE=0`, Linux
  `PR_SET_DUMPABLE=0`) before loading state.
- The broker obtains role credentials **before** reporting healthy.
- Refresh is scheduled at the earlier of:
  - `refresh_at_percent` of the credential lifetime elapsed (default 70%); or
  - `min_remaining_seconds` remaining (default 600 seconds).
- Sleep intervals are clamped and jittered by approximately ±10% to avoid
  synchronized refreshes.
- The SSO access token is refreshed automatically when it is expired or within
  five minutes of expiry, using the stored refresh token.
- Background and on-demand refreshes are **single-flight**: concurrent requests
  cannot trigger multiple AWS exchanges.
- When cached credentials enter the safety window, a request triggers one
  bounded on-demand refresh (up to 30 seconds). If that fails, the broker
  returns a lifecycle-specific error instead of serving credentials with too
  little lifetime left.
- On-demand retries are rate-limited to one attempt every five seconds to avoid
  a request stampede after a failure.
- Transient background refresh failures use exponential backoff with jitter
  (base 5 seconds, capped at the maximum sleep), while valid cached credentials
  remain servable.
- If the SSO refresh token is rejected, the broker enters
  `REAUTH_REQUIRED`, stops serving, and requires a new `login`. The application
  process continues running.
- If the background refresh task exits unexpectedly, the broker exits non-zero
  so Docker's restart policy restarts it instead of silently serving stale
  credentials.
- The AWS SDK caches the response and calls the broker again near expiration;
  no application restart or custom provider is needed.

---

## Audit events

Every request to `/v1/credentials` emits one structured JSON event with:

| Field | Meaning |
|---|---|
| `audit` | Always `credential_access`. |
| `peer` | Loopback peer address. |
| `outcome` | `served`, `unauthorized`, `invalid_host`, `safety_window`, `unauthenticated`, `reauthentication_required`, `refresh_in_progress`, `degraded`, `upstream_unavailable`, or `serialization_failed`. |
| `account_id`, `role_name` | Enrolled account and permission-set role, when known. |
| `credential_expiration` | RFC 3339 expiration of the served credentials, when available. |

The broker never logs tokens, Authorization headers, credential response
bodies, or AWS response bodies. Audit records identify the peer address, not a
PID or container identity. For local development, correlate them with
`docker compose logs` timestamps.

| Symptom | Likely cause | Resolution |
|---|---|---|
| `broker is not enrolled; run login first` | State volume is empty or the wrong volume/path is configured | Run one of the `login` commands. Check `CREDENTIALS_REFRESH_STATE_DIR` and the Compose volume mapping. |
| `AWS config not found at /host-aws/config` | Host AWS directory is not mounted or uses a non-standard location | Add `-v "$HOME/.aws:/host-aws:ro"` to the one-shot `docker compose run` command. |
| `profile 'dev' not found in AWS config` | Wrong profile name or section layout | Check `[profile dev]` in `~/.aws/config`; pass the exact name with `--profile`. The `default` profile uses `[profile default]` or `[default]`. |
| `not a modern SSO profile with a refreshable sso-session` | Legacy SSO profile without `sso-session` | Migrate the profile to the `sso-session` format, run `aws sso login`, then retry. |
| `SSO cache entry ... not found` | AWS CLI has not logged in for this session, or the cache is under another directory | Run `aws sso login --profile <NAME>` on the host, then retry the import. |
| `has no refresh token; run aws sso login again` | Cache entry is incomplete, stale, or not refreshable | Re-run `aws sso login` and retry. Use native device login if the profile cannot be made refreshable. |
| Application gets `401 Unauthorized` | Application cannot read the current token, or reads a stale runtime volume | Verify the runtime volume is mounted read-only at `/run/credentials-refresh`, and that `AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE` points to `token`. Restart the app after recreating the broker so it re-reads the token. |
| Application gets `Permission denied` reading the token | Token mode does not grant access to the application UID/GID | Prefer `0640` with `group_add: ["10001"]`; use `0600` when the app runs as UID `10001`; `0644` is the fallback for arbitrary UID/GID. |
| Connection refused to `127.0.0.1:9911` | Application is not in the broker network namespace, or the port differs | Set `network_mode: service:credentials-broker`. Align `CREDENTIALS_REFRESH_LISTEN`, `AWS_CONTAINER_CREDENTIALS_FULL_URI`, and the health check. |
| `503` / `ReauthenticationRequired` | SSO session can no longer be refreshed | Run `login` again and restart the broker as described in [use case 8](#8-re-authentication-and-session-renewal). |
| `503` / `RefreshInProgress` | An on-demand refresh is already running or was attempted in the last five seconds | Retry shortly; check logs if it persists. |
| `503` / `UpstreamUnavailable` | Transient AWS/network failure, or credentials are in the safety window | Check broker logs and network/TLS access; valid cached credentials continue to be served when possible. |
| `503` / `Unauthenticated` | State is missing or could not be loaded | Run `login` and confirm the state volume is mounted. |
| `key file ... is unsafe` / `key must be 32 bytes` | Key file has the wrong owner, mode, or length | The key must be a regular file owned by UID `10001`, mode `0600`, exactly 32 raw bytes. Bind-mounted host files often fail the ownership check; use the `broker-key` volume instead. |
| `state decryption failed` | Wrong key, tampered state, or state moved to a different path | Restore the original key and path, or delete the state and re-enroll. A copied state file is bound to its absolute path as authenticated data. |
| `state is corrupted` / plaintext state from an older version | Pre-encryption `state.json` is present | Run `login` again to replace it with an AES-256-GCM sealed state. |
| State security error (`unsafe permissions`, `unsafe ownership`, symlink) | State volume contents were modified by another UID or process | Restore broker ownership and `0700`/`0600` modes, or recreate the state volume and re-enroll. Recreating the volume deletes the SSO session. |
| Broker health check stays unhealthy | Initial login/refresh failed or the configured account/role is unavailable | Inspect `docker compose logs credentials-broker` and run `status --json`. Confirm the account ID and permission-set role name. |
| Build fails downloading crates behind a corporate proxy | TLS interception CA is not trusted during build | Use the `--secret id=ca_bundle,...` build command from [use case 7](#7-corporate-tls-inspection). |

For any failure, `docker compose logs credentials-broker` is the primary
diagnostic source. Logs contain error categories and metadata, never tokens,
client secrets, or credential values.