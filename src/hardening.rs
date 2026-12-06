//! Best-effort process hardening, applied before any secret is loaded.
//!
//! These controls reduce same-user inspection of the broker's address space
//! and prevent secret-bearing core dumps. They do not defend against root or
//! `CAP_SYS_PTRACE`. A control that the platform rejects is logged and skipped:
//! defense-in-depth must not become a startup outage.

/// Apply all available hardening controls. Infallible by design.
pub fn apply() {
    deny_core_files();
    deny_inspection();
}

/// Suppress core files, which would otherwise write the SSO session and cached
/// role credentials to disk on a crash.
fn deny_core_files() {
    use nix::sys::resource::{Resource, setrlimit};

    match setrlimit(Resource::RLIMIT_CORE, 0, 0) {
        Ok(()) => tracing::info!("hardening: RLIMIT_CORE=0 (core files suppressed)"),
        Err(err) => tracing::warn!(
            error = %err,
            "hardening: could not suppress core files"
        ),
    }
}

/// Deny ptrace attach and `/proc/<pid>/mem` reads on Linux.
///
/// `PR_SET_PTRACER` is deliberately not used: it grants a nominated process
/// ptrace permission, the inverse of the intent.
#[cfg(target_os = "linux")]
fn deny_inspection() {
    match nix::sys::prctl::set_dumpable(false) {
        Ok(()) => {
            tracing::info!("hardening: PR_SET_DUMPABLE=0 (ptrace attach and /proc/pid/mem denied)");
        }
        Err(err) => tracing::warn!(
            error = %err,
            "hardening: could not clear the dumpable flag"
        ),
    }
}

#[cfg(not(target_os = "linux"))]
fn deny_inspection() {
    tracing::warn!("hardening: no anti-inspection control available on this platform");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn core_files_are_suppressed() {
        use nix::sys::resource::{Resource, getrlimit};

        deny_core_files();
        let (soft, hard) = getrlimit(Resource::RLIMIT_CORE).unwrap();
        assert_eq!(soft, 0);
        assert_eq!(hard, 0);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn process_is_not_dumpable() {
        deny_inspection();
        assert!(!nix::sys::prctl::get_dumpable().unwrap());
    }
}
