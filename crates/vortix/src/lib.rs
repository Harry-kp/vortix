//! # Vortix VPN Manager
//!
//! VPN terminal UI (TUI) for `WireGuard` and `OpenVPN` with multi-tunnel control, real-time telemetry, and a kill switch.
//! It provides profile management and an intuitive dashboard interface.
#![allow(clippy::missing_errors_doc, clippy::implicit_hasher)]

pub mod app;
pub mod cidr;
pub mod cli;
pub mod config;
pub mod constants;
pub mod control;
pub mod event;
pub mod hooks;
pub mod journal;
#[cfg(target_os = "linux")]
#[doc(hidden)]
pub mod linux;
pub mod logger;
#[cfg(target_os = "macos")]
#[doc(hidden)]
pub mod macos;
#[doc(hidden)]
pub mod mesh;
pub mod message;
#[doc(hidden)]
pub mod openvpn;
pub mod platform;
#[doc(hidden)]
pub mod process;
pub mod profile;
pub mod provider;
pub mod telemetry;
pub mod tunnel;
pub mod ui;
pub mod whats_new;
#[doc(hidden)]
pub mod wireguard;
