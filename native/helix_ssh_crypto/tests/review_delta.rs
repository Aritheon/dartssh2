//! Delta re-review (bbfba95..bf7ea63): M1 is fixed for out/len/h_len/tx/rx/sig_len, but
//! hsc_dir_seal / hsc_dir_open still check out_len / payload_len for NULL only. A misaligned one
//! is found by put() AFTER the packet was processed: the call returns HSC_ERR_ARG, yet the
//! direction's counter has advanced (the header: "State advances only on HSC_OK").
//! EXPECTED TO FAIL at bf7ea63.

use aws_lc_rs::agreement::{PrivateKey, X25519};
use helix_ssh_crypto::consts::*;
use helix_ssh_crypto::ffi::*;
use std::ptr::null_mut;

fn dirs() -> (*mut HscDir, *mut HscDir) {
    assert_eq!(hsc_init(), HSC_OK);
    let (mut k, mut cp, mut len) = (null_mut(), [0u8; HSC_KEX_PUB_MAX], 0usize);
    assert_eq!(
        hsc_kex_new(
            HSC_KEX_CURVE25519_SHA256,
            &mut k,
            cp.as_mut_ptr(),
            cp.len(),
            &mut len
        ),
        HSC_OK
    );
    let s = PrivateKey::generate(&X25519).unwrap();
    let sp = s.compute_public_key().unwrap();
    let sp = sp.as_ref();
    let (mut h, mut hl) = ([0u8; HSC_HASH_MAX], 0usize);
    assert_eq!(
        hsc_kex_finish(
            k,
            sp.as_ptr(),
            sp.len(),
            b"p".as_ptr(),
            1,
            h.as_mut_ptr(),
            h.len(),
            &mut hl
        ),
        HSC_OK
    );
    let (mut tx, mut rx) = (null_mut(), null_mut());
    let a = (HSC_CIPHER_AES128_CTR, HSC_MAC_HMAC_SHA256_ETM);
    assert_eq!(
        hsc_kex_derive(k, h.as_ptr(), hl, a.0, a.1, a.0, a.1, &mut tx, &mut rx),
        HSC_OK
    );
    hsc_kex_free(k);
    (tx, rx)
}

#[test]
fn repro_seal_with_misaligned_out_len_advances_state() {
    let (tx, rx) = dirs();
    let n = hsc_dir_sealed_len(tx, 5);
    let (mut w1, mut w2) = (vec![0u8; n], vec![0u8; n]);
    let mut slot = [0u64; 2];
    let bad = unsafe { (slot.as_mut_ptr() as *mut u8).add(1) } as *mut usize;
    let r = hsc_dir_seal(tx, 0, b"hello".as_ptr(), 5, w1.as_mut_ptr(), n, bad);
    assert_eq!(r, HSC_ERR_ARG);
    // Observable without the test feature: the failed call already sealed into `out` (and, by
    // packet.rs:117/121, advanced the counter before put() refused out_len).
    let mut ol = 0usize;
    assert_eq!(
        hsc_dir_seal(tx, 0, b"hello".as_ptr(), 5, w2.as_mut_ptr(), n, &mut ol),
        HSC_OK
    );
    hsc_dir_free(tx);
    hsc_dir_free(rx);
    assert!(
        w1.iter().all(|&b| b == 0),
        "HSC_ERR_ARG, yet the sealed packet was written to out"
    );
}
