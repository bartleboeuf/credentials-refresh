//! Security primitives: token generation, constant-time comparison,
//! loopback-only validation, host allowlisting, and state-file permission checks.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rand::Rng;
use subtle::ConstantTimeEq;
use thiserror::Error;

pub const DEFAULT_PORT: u16 = 9911;
pub const TOKEN_BYTES: usize = 32;

#[derive(Debug, Error)]
pub enum SecurityError {
    #[error("listen address must be a loopback address, got {0}")]
    NonLoopbackAddress(String),
    #[error("state path is unsafe: {0}")]
    UnsafeStatePath(String),
    #[error("state path has unsafe permissions: {0}")]
    UnsafePermissions(String),
    #[error("state path has unsafe ownership: {0}")]
    UnsafeOwnership(String),
    #[error("state path is not a regular file/directory: {0}")]
    UnsafeFileType(String),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

/// Generate a 256-bit random endpoint token, URL-safe base64.
#[must_use]
pub fn generate_endpoint_token() -> String {
    let mut bytes = [0u8; TOKEN_BYTES];
    rand::rng().fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Constant-time comparison of two token strings.
#[must_use]
pub fn tokens_equal(a: &str, b: &str) -> bool {
    let a = a.as_bytes();
    let b = b.as_bytes();
    if a.len() != b.len() {
        return false;
    }
    a.ct_eq(b).into()
}

/// Parse a listen address and reject anything that is not loopback.
pub fn parse_loopback_addr(value: &str) -> Result<SocketAddr, SecurityError> {
    let addr: SocketAddr = value
        .parse()
        .map_err(|_| SecurityError::NonLoopbackAddress(value.to_owned()))?;
    if !addr.ip().is_loopback() {
        return Err(SecurityError::NonLoopbackAddress(value.to_owned()));
    }
    Ok(addr)
}

/// Default loopback listen address.
#[must_use]
pub fn default_listen_addr() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), DEFAULT_PORT)
}

/// Validate the HTTP Host header. Only loopback names/addresses are allowed.
#[must_use]
pub fn host_is_allowed(host: &str, expected_port: u16) -> bool {
    let host = host.trim();
    let allowed = [
        format!("127.0.0.1:{expected_port}"),
        format!("localhost:{expected_port}"),
        "127.0.0.1".to_owned(),
        "localhost".to_owned(),
    ];
    allowed.iter().any(|candidate| candidate == host)
}

/// Reject path traversal and require `path` to be a direct child of `parent`.
pub fn safe_child_path(parent: &Path, name: &str) -> Result<PathBuf, SecurityError> {
    if name.is_empty()
        || name.contains('/')
        || name.contains('\\')
        || name.contains('\0')
        || name == "."
        || name == ".."
    {
        return Err(SecurityError::UnsafeStatePath(name.to_owned()));
    }
    let candidate = parent.join(name);
    if candidate.parent() != Some(parent) {
        return Err(SecurityError::UnsafeStatePath(name.to_owned()));
    }
    Ok(candidate)
}

/// Ensure a directory exists with mode 0700 and safe ownership.
pub fn ensure_private_dir(path: &Path) -> Result<(), SecurityError> {
    if path.exists() {
        let meta = fs::symlink_metadata(path)?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(SecurityError::UnsafeFileType(path.display().to_string()));
        }
        check_owner(path, &meta)?;
        let mode = meta.permissions().mode() & 0o777;
        if mode != 0o700 {
            return Err(SecurityError::UnsafePermissions(format!(
                "{} has mode {:o}, expected 700",
                path.display(),
                mode
            )));
        }
        return Ok(());
    }

    fs::create_dir_all(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    Ok(())
}

/// Validate an existing state file: regular file, not a symlink, mode 0600,
/// owned by the current effective UID.
pub fn validate_private_file(path: &Path) -> Result<(), SecurityError> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(SecurityError::UnsafeFileType(path.display().to_string()));
    }
    check_owner(path, &meta)?;
    let mode = meta.permissions().mode() & 0o777;
    if mode != 0o600 {
        return Err(SecurityError::UnsafePermissions(format!(
            "{} has mode {:o}, expected 600",
            path.display(),
            mode
        )));
    }
    Ok(())
}

fn check_owner(path: &Path, meta: &fs::Metadata) -> Result<(), SecurityError> {
    let euid = current_euid();
    if meta.uid() != euid {
        return Err(SecurityError::UnsafeOwnership(format!(
            "{} is owned by uid {}, expected {}",
            path.display(),
            meta.uid(),
            euid
        )));
    }
    Ok(())
}

fn current_euid() -> u32 {
    // Safe: geteuid has no preconditions.
    nix_geteuid()
}

#[cfg(target_os = "linux")]
fn nix_geteuid() -> u32 {
    // Avoid a libc dependency: read the effective UID from /proc.
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("Uid:"))
                .and_then(|l| l.split_whitespace().nth(2))
                .and_then(|v| v.parse().ok())
        })
        .unwrap_or(0)
}

#[cfg(not(target_os = "linux"))]
fn nix_geteuid() -> u32 {
    // On non-Linux development hosts, fall back to the file owner check being
    // performed by the caller; return a sentinel that will not match.
    u32::MAX
}

/// Create a file with `O_CREAT|O_EXCL`, mode 0600. Fails if it exists.
pub fn create_private_file(path: &Path) -> Result<fs::File, SecurityError> {
    create_file_with_mode(path, 0o600)
}

/// Create a file with `O_CREAT|O_EXCL` and an explicit mode. Fails if it exists.
pub fn create_file_with_mode(path: &Path, mode: u32) -> Result<fs::File, SecurityError> {
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(path)?;
    Ok(file)
}

/// Write `contents` atomically to `path` with mode 0600.
pub fn atomic_write_private(path: &Path, contents: &[u8]) -> Result<(), SecurityError> {
    atomic_write_with_mode(path, contents, 0o600)
}

/// Write `contents` atomically to `path` with an explicit file mode.
///
/// Used for the endpoint token. The default stays owner-only (`0600`); callers
/// may deliberately share it with another UID/GID by selecting a mode such as
/// `0644`. The mode is applied to the temporary file before the atomic rename,
/// so the destination is never visible with broader permissions.
pub fn atomic_write_with_mode(
    path: &Path,
    contents: &[u8],
    mode: u32,
) -> Result<(), SecurityError> {
    let parent = path
        .parent()
        .ok_or_else(|| SecurityError::UnsafeStatePath(path.display().to_string()))?;
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| SecurityError::UnsafeStatePath(path.display().to_string()))?;
    let tmp_name = format!(".{name}.{}.tmp", random_suffix());
    let tmp_path = safe_child_path(parent, &tmp_name)?;

    let mut file = create_file_with_mode(&tmp_path, mode)?;
    file.write_all(contents)?;
    file.sync_all()?;
    drop(file);

    std::fs::rename(&tmp_path, path)?;
    if let Ok(dir) = fs::File::open(parent) {
        let _ = dir.sync_all();
    }
    Ok(())
}

/// How the per-startup endpoint token is exposed to other processes.
///
/// `Private` keeps the token at `0600` in a `0700` directory. `Group` shares it
/// read-only (`0640`) with the broker's group and makes the directory
/// group-traversable (`0750`). `World` is an explicit compatibility fallback
/// (`0644`/`0755`) for environments that cannot pass a supplementary group.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TokenAccess {
    Private,
    Group,
    World,
}

impl TokenAccess {
    /// Map a validated file mode to an access level.
    pub fn from_mode(mode: u32) -> Result<Self, SecurityError> {
        match mode {
            0o600 => Ok(Self::Private),
            0o640 => Ok(Self::Group),
            0o644 => Ok(Self::World),
            _ => Err(SecurityError::UnsafePermissions(format!(
                "unsupported token mode {mode:o}"
            ))),
        }
    }

    /// Permission bits for the token file.
    #[must_use]
    pub const fn file_mode(self) -> u32 {
        match self {
            Self::Private => 0o600,
            Self::Group => 0o640,
            Self::World => 0o644,
        }
    }

    /// Permission bits for the runtime directory.
    #[must_use]
    pub const fn dir_mode(self) -> u32 {
        match self {
            Self::Private => 0o700,
            Self::Group => 0o750,
            Self::World => 0o755,
        }
    }

    /// Whether the token is readable outside the broker UID.
    #[must_use]
    pub const fn is_shared(self) -> bool {
        !matches!(self, Self::Private)
    }
}

/// Ensure the runtime token directory has the mode required by `access`.
///
/// The directory must be owned by the current effective UID. `0640` requires
/// the reader to be a member of the directory's group; `0644` grants read
/// access to every local UID and is intended only as an explicit fallback.
pub fn ensure_runtime_dir(path: &Path, access: TokenAccess) -> Result<(), SecurityError> {
    let required = access.dir_mode();
    if path.exists() {
        let meta = fs::symlink_metadata(path)?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(SecurityError::UnsafeFileType(path.display().to_string()));
        }
        check_owner(path, &meta)?;
        let current = meta.permissions().mode() & 0o777;
        if current != required {
            fs::set_permissions(path, fs::Permissions::from_mode(required))?;
        }
        return Ok(());
    }

    fs::create_dir_all(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(required))?;
    Ok(())
}

/// Whether a token mode grants read access outside the owner.
#[must_use]
pub fn mode_is_shared(mode: u32) -> bool {
    TokenAccess::from_mode(mode).is_ok_and(TokenAccess::is_shared)
}

fn random_suffix() -> String {
    let mut bytes = [0u8; 12];
    rand::rng().fill_bytes(&mut bytes);
    hex::encode(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_is_256_bits_and_url_safe() {
        let token = generate_endpoint_token();
        assert_ne!(token.len(), 0);
        assert!(!token.contains('='));
        assert!(!token.contains('+'));
        assert!(!token.contains('/'));
        let decoded = URL_SAFE_NO_PAD.decode(token.as_bytes()).unwrap();
        assert_eq!(decoded.len(), TOKEN_BYTES);
    }

    #[test]
    fn token_comparison_is_constant_time_and_correct() {
        let a = generate_endpoint_token();
        let b = a.clone();
        assert!(tokens_equal(&a, &b));
        assert!(!tokens_equal(&a, "different"));
        assert!(!tokens_equal(&a, &a[..a.len() - 1]));
    }

    #[test]
    fn loopback_is_required() {
        assert!(parse_loopback_addr("127.0.0.1:9911").is_ok());
        assert!(parse_loopback_addr("[::1]:9911").is_ok());
        assert!(parse_loopback_addr("0.0.0.0:9911").is_err());
        assert!(parse_loopback_addr("192.168.1.10:9911").is_err());
        assert!(parse_loopback_addr("example.com:9911").is_err());
    }

    #[test]
    fn host_allowlist_is_enforced() {
        assert!(host_is_allowed("127.0.0.1:9911", 9911));
        assert!(host_is_allowed("localhost:9911", 9911));
        assert!(!host_is_allowed("evil.example:9911", 9911));
        assert!(!host_is_allowed("127.0.0.1.evil.example:9911", 9911));
        assert!(!host_is_allowed("", 9911));
    }

    #[test]
    fn traversal_is_rejected() {
        let parent = Path::new("/tmp/state");
        assert!(safe_child_path(parent, "state.json").is_ok());
        assert!(safe_child_path(parent, "../etc/passwd").is_err());
        assert!(safe_child_path(parent, "/etc/passwd").is_err());
        assert!(safe_child_path(parent, ".").is_err());
        assert!(safe_child_path(parent, "..").is_err());
        assert!(safe_child_path(parent, "a/b").is_err());
    }

    #[test]
    fn private_file_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.json");
        atomic_write_private(&path, b"secret").unwrap();
        validate_private_file(&path).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "secret");

        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    #[test]
    fn private_dir_rejects_open_permissions() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state");
        fs::create_dir(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(matches!(
            ensure_private_dir(&path),
            Err(SecurityError::UnsafePermissions(_))
        ));
    }

    #[test]
    fn runtime_dir_mode_follows_token_access() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("runtime");

        ensure_runtime_dir(&path, TokenAccess::Private).unwrap();
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700);

        ensure_runtime_dir(&path, TokenAccess::Group).unwrap();
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o750);

        ensure_runtime_dir(&path, TokenAccess::World).unwrap();
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o755);

        ensure_runtime_dir(&path, TokenAccess::Private).unwrap();
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700);
    }

    #[test]
    fn token_access_maps_only_known_modes() {
        assert_eq!(TokenAccess::from_mode(0o600).unwrap(), TokenAccess::Private);
        assert_eq!(TokenAccess::from_mode(0o640).unwrap(), TokenAccess::Group);
        assert_eq!(TokenAccess::from_mode(0o644).unwrap(), TokenAccess::World);
        assert!(TokenAccess::from_mode(0o666).is_err());
        assert!(TokenAccess::from_mode(0o604).is_err());
        assert_eq!(TokenAccess::Private.file_mode(), 0o600);
        assert_eq!(TokenAccess::Group.dir_mode(), 0o750);
        assert!(!TokenAccess::Private.is_shared());
        assert!(TokenAccess::Group.is_shared());
        assert!(TokenAccess::World.is_shared());
    }

    proptest::proptest! {
        #[test]
        fn host_header_parser_never_panics(input in ".{0,128}", port in 0_u16..=u16::MAX) {
            let _ = host_is_allowed(&input, port);
        }

        #[test]
        fn loopback_parser_never_panics(input in ".{0,128}") {
            let _ = parse_loopback_addr(&input);
        }

        #[test]
        fn arbitrary_token_comparison_never_panics(a in ".{0,64}", b in ".{0,64}") {
            let _ = tokens_equal(&a, &b);
        }
    }
}
