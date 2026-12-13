//! The C ABI (`include/helix_ssh_crypto.h`). The only module besides `dh.rs` with `unsafe`:
//! pointer checks, `slice::from_raw_parts`, and `Box::into_raw` / `from_raw`. Every body runs
//! inside `guard::boundary` (no panic crosses the boundary) and returns a status code.

#![allow(clippy::not_unsafe_ptr_arg_deref)] // C ABI: pointer validity is the header's caller
// contract, and every dereference goes through `input` / `output` / `handle` / `put`, which check NULL,
// length and alignment first.

use crate::consts::*;
use crate::error::{Error, code};
use crate::guard::{Handle, boundary};
use crate::init;

/// `hsc_kex`.
pub type HscKex = Handle<crate::kex::Kex>;
/// `hsc_dir`.
pub type HscDir = Handle<crate::packet::Dir>;
/// `hsc_key`.
pub type HscKey = Handle<crate::sig::Key>;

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
    if a_len == 0 || b_len == 0 || a0.saturating_add(a_len) <= b0 || b0.saturating_add(b_len) <= a0
    {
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
    if p.is_null() || !p.is_aligned() {
        return Err(Error::Arg);
    }
    // SAFETY: non-null, aligned and, by the header contract, valid for one write of T.
    unsafe { p.write(v) };
    Ok(())
}

/// Borrow a handle.
///
/// # Safety
/// `p` must be NULL or a live pointer returned by this library and not yet freed.
unsafe fn handle<'a, T>(p: *mut T) -> Result<&'a mut T, Error> {
    if !p.is_aligned() {
        return Err(Error::Arg);
    }
    // SAFETY: the caller passes a live handle (header contract) or NULL, which `as_mut` maps to None.
    unsafe { p.as_mut() }.ok_or(Error::Arg)
}

/// An output pointer the caller passed: non-null and aligned. Checked before any work, so an
/// error never leaves an output written or a new handle leaked.
fn out_ok<T>(p: *mut T) -> Result<(), Error> {
    if p.is_null() || !p.is_aligned() {
        Err(Error::Arg)
    } else {
        Ok(())
    }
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

fn kex_out(
    made: Result<(crate::kex::Kex, Vec<u8>), Error>,
    out: *mut *mut HscKex,
    client_pub: *mut u8,
    cap: usize,
    len: *mut usize,
) -> Result<(), Error> {
    out_ok(out)?;
    out_ok(len)?;
    // SAFETY: checked by `output`; contract: `cap` writable bytes.
    let buf = unsafe { output(client_pub, cap)? };
    let (kex, public) = made?;
    buf.get_mut(..public.len())
        .ok_or(Error::Arg)?
        .copy_from_slice(&public);
    // SAFETY: both checked non-null above.
    unsafe {
        put(len, public.len())?;
        put(out, into_raw(Handle::new(kex)))
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn hsc_kex_new(
    alg: u32,
    out: *mut *mut HscKex,
    client_pub: *mut u8,
    cap: usize,
    len: *mut usize,
) -> i32 {
    code(boundary(|| {
        init::ready()?;
        if out.is_null() || len.is_null() || (client_pub.is_null() && cap != 0) {
            return Err(Error::Arg);
        }
        kex_out(crate::kex::Kex::new(alg), out, client_pub, cap, len)
    }))
}

#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub extern "C" fn hsc_kex_finish(
    k: *mut HscKex,
    server_pub: *const u8,
    len: usize,
    h_prefix: *const u8,
    prefix_len: usize,
    h_out: *mut u8,
    cap: usize,
    h_len: *mut usize,
) -> i32 {
    code(boundary(|| {
        out_ok(h_len)?;
        disjoint(server_pub, len, h_out, cap)?;
        disjoint(h_prefix, prefix_len, h_out, cap)?;
        // SAFETY: pointers checked by the helpers; contract: valid for the stated lengths.
        let (h, sp, pre, out) = unsafe {
            (
                handle(k)?,
                input(server_pub, len)?,
                input(h_prefix, prefix_len)?,
                output(h_out, cap)?,
            )
        };
        if cap < h.get()?.hash_len() {
            return Err(Error::Arg); // checked before finish consumes the kex
        }
        let hash = h.call(|kex| kex.finish(sp, pre))?;
        out.get_mut(..hash.len())
            .ok_or(Error::Arg)?
            .copy_from_slice(&hash);
        // SAFETY: checked non-null above.
        unsafe { put(h_len, hash.len()) }
    }))
}

#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub extern "C" fn hsc_kex_derive(
    k: *mut HscKex,
    session_id: *const u8,
    sid_len: usize,
    c2s_cipher: u32,
    c2s_mac: u32,
    s2c_cipher: u32,
    s2c_mac: u32,
    tx: *mut *mut HscDir,
    rx: *mut *mut HscDir,
) -> i32 {
    code(boundary(|| {
        out_ok(tx)?;
        out_ok(rx)?;
        if tx == rx {
            return Err(Error::Arg);
        }
        // SAFETY: pointers checked by the helpers; contract: valid for the stated lengths.
        let (h, sid) = unsafe { (handle(k)?, input(session_id, sid_len)?) };
        let (t, r) = h.call(|kex| kex.derive(sid, (c2s_cipher, c2s_mac), (s2c_cipher, s2c_mac)))?;
        // SAFETY: both checked non-null above.
        unsafe {
            put(tx, into_raw(Handle::new(t)))?;
            put(rx, into_raw(Handle::new(r)))
        }
    }))
}

#[unsafe(no_mangle)]
pub extern "C" fn hsc_kex_free(k: *mut HscKex) {
    let _ = boundary(|| {
        // SAFETY: NULL or a handle from hsc_kex_new, freed once (header contract).
        unsafe { free(k) };
        Ok(())
    });
}

#[unsafe(no_mangle)]
pub extern "C" fn hsc_dir_sealed_len(d: *const HscDir, payload_len: usize) -> usize {
    boundary(|| {
        // SAFETY: NULL or a live handle from hsc_kex_derive (header contract); `handle` checks
        // NULL and alignment like every other entry point.
        let h = unsafe { handle(d.cast_mut())? };
        h.get()?.sealed_len(payload_len).ok_or(Error::Arg)
    })
    .unwrap_or(0)
}

#[unsafe(no_mangle)]
pub extern "C" fn hsc_dir_seal(
    d: *mut HscDir,
    seq: u32,
    payload: *const u8,
    len: usize,
    out: *mut u8,
    cap: usize,
    out_len: *mut usize,
) -> i32 {
    code(boundary(|| {
        if out_len.is_null() {
            return Err(Error::Arg);
        }
        disjoint(payload, len, out, cap)?;
        // SAFETY: pointers checked by the helpers; contract: valid for the stated lengths.
        let (h, p, o) = unsafe { (handle(d)?, input(payload, len)?, output(out, cap)?) };
        let n = h.call(|dir| dir.seal(seq, p, o))?;
        // SAFETY: checked non-null above.
        unsafe { put(out_len, n) }
    }))
}

#[unsafe(no_mangle)]
pub extern "C" fn hsc_dir_open_len(
    d: *mut HscDir,
    head: *const u8,
    len: usize,
    packet_len: *mut u32,
) -> i32 {
    code(boundary(|| {
        if packet_len.is_null() {
            return Err(Error::Arg);
        }
        // SAFETY: pointers checked by the helpers; contract: valid for the stated lengths.
        let (h, head) = unsafe { (handle(d)?, input(head, len)?) };
        let n = h.call(|dir| dir.open_len(head))?;
        // SAFETY: checked non-null above.
        unsafe { put(packet_len, n) }
    }))
}

#[unsafe(no_mangle)]
pub extern "C" fn hsc_dir_open(
    d: *mut HscDir,
    seq: u32,
    wire: *const u8,
    len: usize,
    payload: *mut u8,
    cap: usize,
    payload_len: *mut usize,
) -> i32 {
    code(boundary(|| {
        if payload_len.is_null() {
            return Err(Error::Arg);
        }
        disjoint(wire, len, payload, cap)?;
        // SAFETY: pointers checked by the helpers; contract: valid for the stated lengths.
        let (h, w, o) = unsafe { (handle(d)?, input(wire, len)?, output(payload, cap)?) };
        let n = h.call(|dir| dir.open(seq, w, o))?;
        // SAFETY: checked non-null above.
        unsafe { put(payload_len, n) }
    }))
}

#[unsafe(no_mangle)]
pub extern "C" fn hsc_dir_free(d: *mut HscDir) {
    let _ = boundary(|| {
        // SAFETY: NULL or a handle from hsc_kex_derive, freed once (header contract).
        unsafe { free(d) };
        Ok(())
    });
}

#[unsafe(no_mangle)]
pub extern "C" fn hsc_verify(
    alg: u32,
    pub_key: *const u8,
    pub_len: usize,
    sig: *const u8,
    sig_len: usize,
    msg: *const u8,
    msg_len: usize,
) -> i32 {
    code(boundary(|| {
        init::ready()?;
        // SAFETY: checked by `input`; contract: each pointer valid for its stated length.
        let (p, s, m) = unsafe {
            (
                input(pub_key, pub_len)?,
                input(sig, sig_len)?,
                input(msg, msg_len)?,
            )
        };
        crate::sig::verify(alg, p, s, m)
    }))
}

#[unsafe(no_mangle)]
pub extern "C" fn hsc_key_import(
    alg: u32,
    pkcs8: *const u8,
    len: usize,
    out: *mut *mut HscKey,
) -> i32 {
    code(boundary(|| {
        init::ready()?;
        out_ok(out)?;
        // SAFETY: checked by `input`; contract: `len` readable bytes (copied, not kept).
        let der = unsafe { input(pkcs8, len)? };
        let key = crate::sig::Key::import(alg, der)?;
        // SAFETY: checked non-null above.
        unsafe { put(out, into_raw(Handle::new(key))) }
    }))
}

#[unsafe(no_mangle)]
pub extern "C" fn hsc_key_sign(
    key: *mut HscKey,
    msg: *const u8,
    len: usize,
    sig: *mut u8,
    cap: usize,
    sig_len: *mut usize,
) -> i32 {
    code(boundary(|| {
        out_ok(sig_len)?;
        disjoint(msg, len, sig, cap)?;
        // SAFETY: pointers checked by the helpers; contract: valid for the stated lengths.
        let (h, m, out) = unsafe { (handle(key)?, input(msg, len)?, output(sig, cap)?) };
        let s = h.call(|k| k.sign(m))?;
        out.get_mut(..s.len())
            .ok_or(Error::Arg)?
            .copy_from_slice(&s);
        // SAFETY: checked non-null above.
        unsafe { put(sig_len, s.len()) }
    }))
}

#[unsafe(no_mangle)]
pub extern "C" fn hsc_key_free(key: *mut HscKey) {
    let _ = boundary(|| {
        // SAFETY: NULL or a handle from hsc_key_import, freed once (header contract).
        unsafe { free(key) };
        Ok(())
    });
}

#[cfg(feature = "test-vectors")]
#[unsafe(no_mangle)]
pub extern "C" fn hsc_test_kex_new_with_keys(
    alg: u32,
    priv_key: *const u8,
    priv_len: usize,
    out: *mut *mut HscKex,
    client_pub: *mut u8,
    cap: usize,
    len: *mut usize,
) -> i32 {
    code(boundary(|| {
        init::ready()?;
        // SAFETY: checked by `input`; contract: `priv_len` readable bytes.
        let private = unsafe { input(priv_key, priv_len)? };
        kex_out(
            crate::kex::Kex::with_keys(alg, private),
            out,
            client_pub,
            cap,
            len,
        )
    }))
}

#[cfg(feature = "test-vectors")]
#[unsafe(no_mangle)]
pub extern "C" fn hsc_test_dir_set_padding(d: *mut HscDir, byte: u8) -> i32 {
    code(boundary(|| {
        // SAFETY: NULL or a live handle (header contract).
        let h = unsafe { handle(d)? };
        h.call(|dir| {
            dir.set_fixed_padding(byte);
            Ok(())
        })
    }))
}
