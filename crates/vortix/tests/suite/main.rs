//! One binary for the integration suite.
//!
//! Every module here was its own `tests/*.rs` target, and cargo links each target
//! against the whole `vortix` rlib. Grouping them collapses seven link steps into one.
//!
//! A file in this directory with no `mod` line below compiles into nothing and its
//! tests silently stop running. See docs/performance.md for which suites stay as
//! their own target, and why.

#[path = "../support/control_scenarios.rs"]
mod control_scenarios;

mod cli_output;
mod cli_profile_mutation;
mod dns_policy;
mod docs_match_code;
mod json_v2_envelope;
mod openvpn_credential_store;
mod profile_identity;
mod telemetry_behavior_parity;
mod wireguard_handshake_health;
