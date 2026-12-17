//! FFI boundary rules that hold for every function (CONTRACT.md §1, §3, §6).

use helix_ssh_crypto::consts::*;
use helix_ssh_crypto::ffi::*;
use std::ptr::{null, null_mut};
use std::time::Instant;

#[test]
fn init_is_idempotent_and_fast() {
    let t = Instant::now();
    assert_eq!(hsc_init(), HSC_OK);
    assert_eq!(hsc_init(), HSC_OK);
    let ms = t.elapsed().as_millis();
    assert!(ms < 200, "hsc_init took {ms} ms");
}

#[test]
fn null_out_pointers_are_arg_errors_after_init() {
    assert_eq!(hsc_init(), HSC_OK);
    let mut buf = [0u8; HSC_KEX_PUB_MAX];
    let mut len = 0usize;
    // NULL handle out-pointer.
    assert_eq!(
        hsc_kex_new(
            HSC_KEX_CURVE25519_SHA256,
            null_mut(),
            buf.as_mut_ptr(),
            buf.len(),
            &mut len
        ),
        HSC_ERR_ARG
    );
    // NULL buffer with a non-zero length.
    let mut k = null_mut();
    assert_eq!(
        hsc_kex_new(HSC_KEX_CURVE25519_SHA256, &mut k, null_mut(), 64, &mut len),
        HSC_ERR_ARG
    );
    assert!(k.is_null());
    // Unknown algorithm.
    assert_eq!(
        hsc_kex_new(999, &mut k, buf.as_mut_ptr(), buf.len(), &mut len),
        HSC_ERR_ARG
    );
    assert_eq!(
        hsc_verify(999, null(), 0, null(), 0, null(), 0),
        HSC_ERR_ARG
    );
    // NULL handles on per-handle calls.
    assert_eq!(hsc_dir_sealed_len(null(), 10), 0);
    let mut out_len = 0usize;
    assert_eq!(
        hsc_dir_seal(null_mut(), 0, null(), 0, null_mut(), 0, &mut out_len),
        HSC_ERR_ARG
    );
    let mut pl = 0u32;
    assert_eq!(
        hsc_dir_open_len(null_mut(), null(), 0, &mut pl),
        HSC_ERR_ARG
    );
    assert_eq!(
        hsc_dir_open(null_mut(), 0, null(), 0, null_mut(), 0, &mut out_len),
        HSC_ERR_ARG
    );
    assert_eq!(
        hsc_key_sign(null_mut(), null(), 0, null_mut(), 0, &mut out_len),
        HSC_ERR_ARG
    );
    let mut h = [0u8; HSC_HASH_MAX];
    assert_eq!(
        hsc_kex_finish(
            null_mut(),
            null(),
            0,
            null(),
            0,
            h.as_mut_ptr(),
            h.len(),
            &mut out_len
        ),
        HSC_ERR_ARG
    );
    let (mut tx, mut rx) = (null_mut(), null_mut());
    assert_eq!(
        hsc_kex_derive(null_mut(), null(), 0, 1, 1, 1, 1, &mut tx, &mut rx),
        HSC_ERR_ARG
    );
}

#[test]
fn free_null_is_a_no_op() {
    hsc_kex_free(null_mut());
    hsc_dir_free(null_mut());
    hsc_key_free(null_mut());
}
