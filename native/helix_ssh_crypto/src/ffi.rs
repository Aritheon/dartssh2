//! The C ABI. Task 1 (header freeze): every symbol exists with its final signature and fails
//! closed. Later tasks replace the bodies.

use crate::consts::*;

/// Opaque handle types of the header (`hsc_kex`, `hsc_dir`, `hsc_key`).
pub struct HscKex {
    _private: (),
}
pub struct HscDir {
    _private: (),
}
pub struct HscKey {
    _private: (),
}

/// Production symbols, exactly as declared in the header.
pub const EXPORTS: &[&str] = &[
    "hsc_init",
    "hsc_abi_version",
    "hsc_kex_new",
    "hsc_kex_finish",
    "hsc_kex_derive",
    "hsc_kex_free",
    "hsc_dir_sealed_len",
    "hsc_dir_seal",
    "hsc_dir_open_len",
    "hsc_dir_open",
    "hsc_dir_free",
    "hsc_verify",
    "hsc_key_import",
    "hsc_key_sign",
    "hsc_key_free",
];

/// Test-only symbols (Cargo feature `test-vectors`); the header declares them under
/// `#ifdef HSC_TEST_VECTORS`. Listed here unconditionally so the header test sees them.
pub const TEST_EXPORTS: &[&str] = &["hsc_test_kex_new_with_keys", "hsc_test_dir_set_padding"];

#[unsafe(no_mangle)]
pub extern "C" fn hsc_init() -> i32 {
    HSC_ERR_INTERNAL
}

#[unsafe(no_mangle)]
pub extern "C" fn hsc_abi_version() -> u32 {
    HSC_ABI_VERSION
}

#[unsafe(no_mangle)]
pub extern "C" fn hsc_kex_new(
    _alg: u32,
    _out: *mut *mut HscKex,
    _client_pub: *mut u8,
    _cap: usize,
    _len: *mut usize,
) -> i32 {
    HSC_ERR_NOT_READY
}

#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub extern "C" fn hsc_kex_finish(
    _k: *mut HscKex,
    _server_pub: *const u8,
    _len: usize,
    _h_prefix: *const u8,
    _prefix_len: usize,
    _h_out: *mut u8,
    _cap: usize,
    _h_len: *mut usize,
) -> i32 {
    HSC_ERR_ARG
}

#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub extern "C" fn hsc_kex_derive(
    _k: *mut HscKex,
    _session_id: *const u8,
    _sid_len: usize,
    _c2s_cipher: u32,
    _c2s_mac: u32,
    _s2c_cipher: u32,
    _s2c_mac: u32,
    _tx: *mut *mut HscDir,
    _rx: *mut *mut HscDir,
) -> i32 {
    HSC_ERR_ARG
}

#[unsafe(no_mangle)]
pub extern "C" fn hsc_kex_free(_k: *mut HscKex) {}

#[unsafe(no_mangle)]
pub extern "C" fn hsc_dir_sealed_len(_d: *const HscDir, _payload_len: usize) -> usize {
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn hsc_dir_seal(
    _d: *mut HscDir,
    _seq: u32,
    _payload: *const u8,
    _len: usize,
    _out: *mut u8,
    _cap: usize,
    _out_len: *mut usize,
) -> i32 {
    HSC_ERR_ARG
}

#[unsafe(no_mangle)]
pub extern "C" fn hsc_dir_open_len(
    _d: *mut HscDir,
    _head: *const u8,
    _len: usize,
    _packet_len: *mut u32,
) -> i32 {
    HSC_ERR_ARG
}

#[unsafe(no_mangle)]
pub extern "C" fn hsc_dir_open(
    _d: *mut HscDir,
    _seq: u32,
    _wire: *const u8,
    _len: usize,
    _payload: *mut u8,
    _cap: usize,
    _payload_len: *mut usize,
) -> i32 {
    HSC_ERR_ARG
}

#[unsafe(no_mangle)]
pub extern "C" fn hsc_dir_free(_d: *mut HscDir) {}

#[unsafe(no_mangle)]
pub extern "C" fn hsc_verify(
    _alg: u32,
    _pub_key: *const u8,
    _pub_len: usize,
    _sig: *const u8,
    _sig_len: usize,
    _msg: *const u8,
    _msg_len: usize,
) -> i32 {
    HSC_ERR_NOT_READY
}

#[unsafe(no_mangle)]
pub extern "C" fn hsc_key_import(
    _alg: u32,
    _pkcs8: *const u8,
    _len: usize,
    _out: *mut *mut HscKey,
) -> i32 {
    HSC_ERR_NOT_READY
}

#[unsafe(no_mangle)]
pub extern "C" fn hsc_key_sign(
    _key: *mut HscKey,
    _msg: *const u8,
    _len: usize,
    _sig: *mut u8,
    _cap: usize,
    _sig_len: *mut usize,
) -> i32 {
    HSC_ERR_ARG
}

#[unsafe(no_mangle)]
pub extern "C" fn hsc_key_free(_key: *mut HscKey) {}

#[cfg(feature = "test-vectors")]
#[unsafe(no_mangle)]
pub extern "C" fn hsc_test_kex_new_with_keys(
    _alg: u32,
    _priv_key: *const u8,
    _priv_len: usize,
    _out: *mut *mut HscKex,
    _client_pub: *mut u8,
    _cap: usize,
    _len: *mut usize,
) -> i32 {
    HSC_ERR_NOT_READY
}

#[cfg(feature = "test-vectors")]
#[unsafe(no_mangle)]
pub extern "C" fn hsc_test_dir_set_padding(_d: *mut HscDir, _byte: u8) -> i32 {
    HSC_ERR_ARG
}
