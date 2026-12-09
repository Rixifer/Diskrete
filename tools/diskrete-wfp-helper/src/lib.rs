//! Optional elevated Windows Filtering Platform (WFP) fail-closed kill-switch helper.
//!
//! Keeps persistent `diskreted.exe` block-all filters in the Windows Base Filtering Engine
//! (surviving helper crashes and active at boot before the helper starts) while holding
//! dynamic-session permits for loopback and the active VPN interface LUID.

#![deny(unsafe_op_in_unsafe_fn)]
#![deny(clippy::undocumented_unsafe_blocks)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

pub mod canary;
pub mod filter_spec;
pub mod ipc;
pub mod wfp;
