//! The C ABI (`include/helix_ssh_crypto.h`). The only module besides `dh.rs` with `unsafe`:
//! pointer checks, `slice::from_raw_parts`, and `Box::into_raw` / `from_raw`. Every body runs
//! inside `guard::boundary` (no panic crosses the boundary) and returns a status code.

use crate::consts::*;
use crate::error::{Error, code};
use crate::guard::{Handle, boundary};
use crate::init;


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


/// Borrow an input buffer. NULL is allowed only with length 0.
///
/// # Safety
/// `p` must be NULL or valid for reads of `len` bytes for the duration of the call.
unsafe fn input<'a>(p: *const u8, len: usize) -> Result<&'a [u8], Error> {
    if len == 0 {
        return Ok(&[]);
    }
    if p.is_null() || len > isize::MAX as usize {
        return Err(Error::Arg);
    }
    // SAFETY: non-null, len checked; the caller guarantees `len` readable bytes (header contract).
    Ok(unsafe { std::slice::from_raw_parts(p, len) })
}

/// Borrow an output buffer. NULL is allowed only with capacity 0.
///
/// # Safety
/// `p` must be NULL or valid for writes of `cap` bytes, and not aliased, for the call.
unsafe fn output<'a>(p: *mut u8, cap: usize) -> Result<&'a mut [u8], Error> {
    if cap == 0 {
        return Ok(&mut []);
    }
    if p.is_null() || cap > isize::MAX as usize {
        return Err(Error::Arg);
    }
    // SAFETY: non-null, cap checked; the caller guarantees `cap` writable bytes (header contract).
    Ok(unsafe { std::slice::from_raw_parts_mut(p, cap) })
}

/// Input and output buffers must not overlap (Rust aliasing rules); overlap is a caller bug.
fn disjoint(a: *const u8, a_len: usize, b: *const u8, b_len: usize) -> Result<(), Error> {
    let (a0, b0) = (a as usize, b as usize);
    if a_len == 0 || b_len == 0 || a0.saturating_add(a_len) <= b0 || b0.saturating_add(b_len) <= a0 {
        Ok(())
    } else {
        Err(Error::Arg)
    }
}

/// Write an output parameter (after all work succeeded).
///
/// # Safety
/// `p` must be NULL or valid for a write of one `T`.
unsafe fn put<T>(p: *mut T, v: T) -> Result<(), Error> {
    if p.is_null() {
        return Err(Error::Arg);
    }
    // SAFETY: non-null and, by the header contract, valid for one write of T.
    unsafe { p.write(v) };
    Ok(())
}

/// Borrow a handle.
///
/// # Safety
/// `p` must be NULL or a live pointer returned by this library and not yet freed.
unsafe fn handle<'a, T>(p: *mut T) -> Result<&'a mut T, Error> {
    // SAFETY: the caller passes a live handle (header contract) or NULL, which `as_mut` maps to None.
    unsafe { p.as_mut() }.ok_or(Error::Arg)
}

/// Hand ownership of a new handle to the caller.
fn into_raw<T>(v: T) -> *mut T {
    Box::into_raw(Box::new(v))
}

/// Take back and drop a handle (zeroizing drop of the inner value).
///
/// # Safety
/// `p` must be NULL or a pointer from `into_raw::<T>` that has not been freed.
unsafe fn free<T>(p: *mut T) {
    if !p.is_null() {
        // SAFETY: from `Box::into_raw` in `into_raw`, freed once (header contract).
        drop(unsafe { Box::from_raw(p) });
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn hsc_init() -> i32 {
    code(init::init())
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
    code(boundary(|| {
        init::ready()?;
        Err(Error::Arg) // implemented in a later task
    }))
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
    code(boundary(|| {
        init::ready()?;
        Err(Error::Arg) // implemented in a later task
    }))
}

#[unsafe(no_mangle)]
pub extern "C" fn hsc_key_import(
    _alg: u32,
    _pkcs8: *const u8,
    _len: usize,
    _out: *mut *mut HscKey,
) -> i32 {
    code(boundary(|| {
        init::ready()?;
        Err(Error::Arg) // implemented in a later task
    }))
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
