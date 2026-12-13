//! The server's key-exchange reply (fully server-controlled) into `Kex::finish`, for every kex.
#![no_main]

use helix_ssh_crypto::error::Error;
use helix_ssh_crypto::kex::Kex;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some((&sel, rest)) = data.split_first() else { return };
    let alg = u32::from(sel % 6) + 1; // HSC_KEX_* are 1..=6
    let (prefix, server_pub) = rest.split_at(usize::from(sel >> 3).min(rest.len()));
    let (mut k, client_pub) = Kex::new(alg).unwrap();
    assert!(!client_pub.is_empty());
    match k.finish(server_pub, prefix) {
        Ok(h) => assert!(matches!(h.len(), 32 | 48 | 64)),
        Err(e) => assert_eq!(e, Error::PeerKey, "alg {alg}"),
    }
});
