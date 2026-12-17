//! Its own test binary (own process): nothing has called hsc_init here.

use helix_ssh_crypto::consts::*;
use helix_ssh_crypto::ffi::*;
use std::ptr::{null, null_mut};

#[test]
fn calls_before_init_are_not_ready() {
    let mut k = null_mut();
    let mut buf = [0u8; HSC_KEX_PUB_MAX];
    let mut len = 0usize;
    let rc = hsc_kex_new(
        HSC_KEX_CURVE25519_SHA256,
        &mut k,
        buf.as_mut_ptr(),
        buf.len(),
        &mut len,
    );
    assert_eq!(rc, HSC_ERR_NOT_READY);
    assert!(k.is_null(), "no handle on failure");
    assert_eq!(
        hsc_verify(HSC_SIG_ED25519, null(), 0, null(), 0, null(), 0),
        HSC_ERR_NOT_READY
    );
    let mut key = null_mut();
    assert_eq!(
        hsc_key_import(HSC_SIG_ED25519, null(), 0, &mut key),
        HSC_ERR_NOT_READY
    );
    assert_eq!(
        hsc_abi_version(),
        HSC_ABI_VERSION,
        "abi version needs no init"
    );
}
