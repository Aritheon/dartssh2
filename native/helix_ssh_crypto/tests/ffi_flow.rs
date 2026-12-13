//! The whole client flow through the C ABI only.

use aws_lc_rs::agreement::{PrivateKey, X25519};
use helix_ssh_crypto::consts::*;
use helix_ssh_crypto::ffi::*;
use std::ptr::null_mut;

#[test]
fn kex_derive_seal_open_through_the_abi() {
    assert_eq!(hsc_init(), HSC_OK);
    let mut k = null_mut();
    let mut client_pub = [0u8; HSC_KEX_PUB_MAX];
    let mut len = 0usize;
    assert_eq!(
        hsc_kex_new(
            HSC_KEX_CURVE25519_SHA256,
            &mut k,
            client_pub.as_mut_ptr(),
            client_pub.len(),
            &mut len
        ),
        HSC_OK
    );
    assert_eq!(len, 32);
    let server = PrivateKey::generate(&X25519).unwrap();
    let server_pub = server.compute_public_key().unwrap();
    let prefix = b"prefix";
    let mut h = [0u8; HSC_HASH_MAX];
    let mut h_len = 0usize;
    let sp = server_pub.as_ref();
    assert_eq!(
        hsc_kex_finish(
            k,
            sp.as_ptr(),
            sp.len(),
            prefix.as_ptr(),
            prefix.len(),
            h.as_mut_ptr(),
            h.len(),
            &mut h_len
        ),
        HSC_OK
    );
    assert_eq!(h_len, 32);
    let (mut tx, mut rx) = (null_mut(), null_mut());
    assert_eq!(
        hsc_kex_derive(
            k,
            h.as_ptr(),
            h_len,
            HSC_CIPHER_AES128_CTR,
            HSC_MAC_HMAC_SHA256_ETM,
            HSC_CIPHER_AES128_CTR,
            HSC_MAC_HMAC_SHA256_ETM,
            &mut tx,
            &mut rx
        ),
        HSC_OK
    );
    hsc_kex_free(k);
    let n = hsc_dir_sealed_len(tx, 5);
    let mut wire = vec![0u8; n];
    let mut out_len = 0usize;
    assert_eq!(
        hsc_dir_seal(
            tx,
            0,
            b"hello".as_ptr(),
            5,
            wire.as_mut_ptr(),
            wire.len(),
            &mut out_len
        ),
        HSC_OK
    );
    assert_eq!(out_len, n);
    // Overlapping in/out buffers are refused.
    assert_eq!(
        hsc_dir_seal(
            tx,
            1,
            wire.as_ptr(),
            5,
            wire.as_mut_ptr(),
            wire.len(),
            &mut out_len
        ),
        HSC_ERR_ARG
    );
    // rx decrypts the server's direction, so it must refuse tx's packet (MAC under other keys).
    let mut payload = vec![0u8; n];
    let mut pl = 0usize;
    assert_eq!(
        hsc_dir_open(
            rx,
            0,
            wire.as_ptr(),
            wire.len(),
            payload.as_mut_ptr(),
            payload.len(),
            &mut pl
        ),
        HSC_ERR_MAC
    );
    hsc_dir_free(tx);
    hsc_dir_free(rx);
}
