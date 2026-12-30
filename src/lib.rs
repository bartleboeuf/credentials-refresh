//! Secure local AWS credential broker for Docker development.
//!
//! This library contains the broker implementation. The binary in `main.rs` is
//! a thin CLI wrapper.

#![forbid(unsafe_code)]
// This crate is an application, not a published library. Public functions are
// documented, but `# Errors` sections are not repeated for every internal
// Result-returning helper.
#![allow(
    clippy::missing_errors_doc,
    reason = "application crate; public functions are documented without repeating # Errors sections"
)]
// Tests use unwrap/expect on known-good fixtures; production code does not.
#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::string_slice,
        clippy::arithmetic_side_effects,
        reason = "tests assert on known-good fixtures"
    )
)]

pub mod aws_cli_import;
pub mod aws_errors;
pub mod cli;
pub mod config;
pub mod credentials;
pub mod encryption;
pub mod hardening;
pub mod identity_center;
pub mod logging;
pub mod models;
pub mod scoping;
pub mod security;
pub mod server;
pub mod session;
pub mod sso_oidc;
pub mod state;
