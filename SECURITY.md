# Security Policy

## Supported versions

This project is a pre-release development tool. Only the latest commit on the
`main` branch is supported. There are no backported security fixes.

| Version | Supported |
|---|---|
| `main` (latest) | Yes |
| Older commits / tags | No |

## Reporting a vulnerability

Please report security issues privately through the repository's security
advisory mechanism, or contact the maintainers directly. Do not open a public
issue for a suspected vulnerability.

Include:

- affected component and version/commit;
- reproduction steps or a proof of concept;
- impact and any required preconditions;
- whether the issue is already public.

We aim to acknowledge a report within five business days and to provide a
remediation plan or mitigation guidance after triage. We will coordinate
disclosure timing with the reporter.

## Security model

`credentials-refresh` is a single-tenant, loopback-only credential broker for
local Docker development. Its purpose is to keep long-lived IAM Identity Center
session material out of application containers and to deliver short-lived role
credentials through the AWS container credential provider protocol.

### Trust boundaries

| Component | Trust level |
|---|---|
| Broker container (`UID/GID 10001`) | Trusted. Holds the encrypted SSO session and the state key in memory. |
| Broker state volume | Trusted at rest. Contains an AES-256-GCM sealed session; unusable without the separate key. |
| Broker key volume | Trusted at rest. Contains the 32-byte AES-256 key (`0600`, broker UID). |
| Broker runtime volume | Shared with the application. Contains the per-startup endpoint token. |
| Application container | Untrusted code. Can read its token and the credentials it receives. |
| Host root / Docker administrator | Trusted operationally, but outside the broker's technical boundary. |
| Network beyond the shared loopback namespace | Untrusted. The broker has no published port. |

### What the broker protects against

- Plaintext SSO refresh tokens and client secrets in the state volume.
- Copying the state volume alone and using it on another machine.
- Accidental disclosure of secrets through logs, `Debug` output, or ordinary
  `Serialize` usage.
- Unauthorized local processes without the endpoint token.
- DNS-rebinding-style requests with a non-loopback Host header.
- Network exposure of the credential endpoint.
- Stale or expired credentials being served inside the safety window.
- Unbounded concurrent refresh attempts during credential expiry.
- Secret material in core dumps and same-user ptrace inspection (best effort).

### What the broker does **not** protect against

- Host root or a Docker administrator reading the state volume, key volume, or
  broker memory.
- A kernel, container runtime, or Docker daemon compromise.
- A malicious broker image or a compromised build pipeline.
- A process in the application container reading the endpoint token and using
  it to obtain credentials while the broker runs.
- An application misusing credentials it legitimately received.
- Exfiltration of credentials after they leave the broker.
- Token replay from a copied runtime volume while the broker is running with
  the same token.
- Side-channel attacks against the broker process.
- Permissions deliberately allowed by the configured scope-down policy; the
  scope reduces but does not eliminate blast radius.
- Services that do not support `GetScopedCredentials` credentials, and KMS
  data-key caching in AWS services that do not include session-specific
  context; a scope removal may not immediately invalidate already cached data
  keys.

### State encryption boundary

The state is encrypted with AES-256-GCM under a key stored in a separate
`broker-key` volume. The key and state are both available to the running
broker, so a live compromise of the broker container or host root defeats the
encryption. Its purpose is to make a copied state volume alone useless.

## Operational hardening

- Keep `CREDENTIALS_REFRESH_TOKEN_MODE` at `0600` or, preferably `0640` with
  `group_add: ["10001"]`. Treat `0644` as a compatibility fallback: every local
  UID with the runtime volume can then read the token.
- Do not mount the state or key volumes into the application.
- Do not publish the broker port or change it away from loopback.
- Keep the broker image minimal and rebuilt regularly for base-image updates.
- Use host disk encryption for the state and key volumes.
- Restrict membership in the host `docker` group; membership is equivalent to
  host root.
- Rotate the state key by re-enrolling (`login`) after a suspected key
  disclosure; delete the old key and state.

## Security controls in code

- `#![forbid(unsafe_code)]` for the broker library.
- Compiler-enforced panic policy in `Cargo.toml`.
- `SecretString` redacts `Debug`/`Display`, zeroizes on drop, and refuses
  `Serialize`; plaintext state exists only in the encrypted envelope.
- Optional scope-down uses STS `GetScopedCredentials` with the fresh
  `GetRoleCredentials` credential as the explicit STS credentials provider;
  the AWS default credential chain, environment credentials, and IMDS are never
  consulted.
- Scope-down is fail-closed: a missing, malformed, or rejected policy never
  causes the unscoped source credential to be served. The source and scoped
  credentials are validated against each other before caching.
- The scope-down policy is broker-side configuration, never caller input, and
  is read once into immutable memory. Its SHA-256 fingerprint is stored in the
  encrypted state so `serve` rejects login/serve privilege drift.
- AES-256-GCM with a random nonce per write and the absolute state path as
  associated data.
- Atomic `0600` writes with `O_EXCL` temporary files; regular-file, ownership,
  and mode checks on reads.
- Constant-time token comparison and rejection of duplicate or comma-separated
  authorization headers.
- Host allowlisting, `Cache-Control: no-store`, and generic `401` responses.
- Structured audit events without credentials, tokens, or response bodies.
- `RLIMIT_CORE=0` and Linux `PR_SET_DUMPABLE=0` before loading state.
- Distroless runtime, non-root UID, read-only root filesystem, all capabilities
  dropped, `no-new-privileges`, PID/memory limits.

## Known limitations and residual risk

- The endpoint token is not rotated while the broker runs. A process that reads
  it can use it until the broker restarts.
- Audit records identify the loopback peer and outcome, not the PID or container
  identity of the caller.
- There is no per-application authorization policy. Possession of the token is
  sufficient.
- State encryption uses a single static key. There is no automatic key
  rotation or hardware-backed key storage.
- The broker is a local development tool and must not be exposed to a network
  or used as a production credential service.