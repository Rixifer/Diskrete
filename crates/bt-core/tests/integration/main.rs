//! Consolidated integration test suite for `bt-core`.

#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

mod audit_followup_fixes;
mod automation_conformance;
mod bep52_recovery;
mod common;
mod completion_rearm;
mod core_conformance;
mod exit_change_rotation;
mod kill_switch_socket_recovery;
mod migration_and_lazy_verify;
mod rate_limiter;
mod resume_persistence;
mod resume_removal;
mod scale_10k;
mod security_audit;
mod selection_and_quarantine;
mod swarm_e2e;
mod throughput_lab;
mod upload_backpressure;
mod vpn_nat_pmp_isolation;
