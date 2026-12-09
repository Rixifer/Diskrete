//! Consolidated integration test suite for `bt-app`.

#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

mod daemon_and_cli;
mod debug_log_redaction_audit;
mod declarative_config_and_init;
mod desktop_shell;
mod lifecycle_config_and_cli;
mod motw_report;
mod publish_cli;
mod release_packaging;
mod resume_binding_and_redaction;
mod supervisor_and_split;
mod trackers_cli;
mod updates_service;
mod vault_hygiene_cli;
mod vault_persistence;
mod webview_compromise_exit_gate;
mod zero_phone_home;
