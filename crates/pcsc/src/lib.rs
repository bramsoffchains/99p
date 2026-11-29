//! PC/SC transport (workstream C, SPEC §7.5): `PCSC.framework` on macOS,
//! `winscard.dll` on Windows.
//!
//! Links the system library directly through hand-declared externs (no `pcsc`
//! crate, no build script) and provides:
//! - [`yubikey_readers`]: reader enumeration filtered to YubiKeys,
//! - [`PcscCard`]: `p99_core::SmartCard` over T=1 in shared mode, with
//!   [`PcscCard::transaction`] around multi-APDU operations,
//! - [`RemovalWatcher`]: a thread on `SCardGetStatusChange` that calls back
//!   once when the YubiKey goes away.
//!
//! The pure helpers (reader-list parsing, filtering, status classification)
//! build and are tested on every platform; the FFI part is macOS and Windows
//! only.

#![forbid(unsafe_op_in_unsafe_fn)]
// The status helpers are only called by the PC/SC module (and tests).
#![cfg_attr(not(any(target_os = "macos", windows)), allow(dead_code))]

mod util;

pub use util::{PcscError, is_yubikey_reader, parse_reader_list};

#[cfg(any(target_os = "macos", windows))]
mod scard;
#[cfg(target_os = "macos")]
mod sys;
#[cfg(windows)]
#[path = "sys_windows.rs"]
mod sys;

#[cfg(any(target_os = "macos", windows))]
pub use scard::{PcscCard, RemovalWatcher, yubikey_readers};
