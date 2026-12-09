//! Consolidated integration test suite for `bt-api`.

#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

mod adversarial_security;
mod api_confinement_audit;
mod api_hardening;
mod automation_api;
mod cluster_api;
mod desktop_ui_scope;
mod homelab_tls_dual_qr_webhooks;
mod ipc_auth;
mod lifecycle_and_orphans;
mod qbt_compat_arr;
mod range_and_sync;
mod rbac_and_arr_exit_gate;
mod scale_and_hardening;
mod security_suite;
mod torrent_creator_api;
mod tracker_batch_and_policies;
mod updates_api;
