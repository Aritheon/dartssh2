//! Receive path: arbitrary wire bytes into `open_len` and `open`, for every cipher/MAC pair.
//! Forge mode (selector bit 7) MACs and encrypts the input as a packet body with the same keys, so
//! the fuzzer also reaches the checks behind the MAC (packet_len, padding_length, payload bounds).
#![no_main]

use aws_lc_rs::hmac;
use helix_ssh_crypto::consts::*;
use helix_ssh_crypto::error::Error;
use helix_ssh_crypto::packet::Dir;
use helix_ssh_crypto::sym::{Ctr, hmac_parts};
use libfuzzer_sys::fuzz_target;

const PAIRS: [(u32, u32, usize, hmac::Algorithm, usize, bool); 8] = [
    (HSC_CIPHER_AES128_CTR, HSC_MAC_HMAC_SHA256, 16, hmac::HMAC_SHA256, 32, false),
    (HSC_CIPHER_AES128_CTR, HSC_MAC_HMAC_SHA512, 16, hmac::HMAC_SHA512, 64, false),
    (HSC_CIPHER_AES128_CTR, HSC_MAC_HMAC_SHA256_ETM, 16, hmac::HMAC_SHA256, 32, true),
    (HSC_CIPHER_AES128_CTR, HSC_MAC_HMAC_SHA512_ETM, 16, hmac::HMAC_SHA512, 64, true),
    (HSC_CIPHER_AES256_CTR, HSC_MAC_HMAC_SHA256, 32, hmac::HMAC_SHA256, 32, false),
    (HSC_CIPHER_AES256_CTR, HSC_MAC_HMAC_SHA512, 32, hmac::HMAC_SHA512, 64, false),
    (HSC_CIPHER_AES256_CTR, HSC_MAC_HMAC_SHA256_ETM, 32, hmac::HMAC_SHA256, 32, true),
    (HSC_CIPHER_AES256_CTR, HSC_MAC_HMAC_SHA512_ETM, 32, hmac::HMAC_SHA512, 64, true),
];
const KEY: [u8; 32] = [7; 32];
const IV: [u8; 16] = [9; 16];
const MAC_KEY: [u8; 64] = [5; 64];

fn forge(body: &[u8], seq: u32, klen: usize, alg: hmac::Algorithm, mlen: usize, etm: bool) -> Vec<u8> {
    let ctr = Ctr::new(&KEY[..klen]).unwrap();
    let key = hmac::Key::new(alg, &MAC_KEY[..mlen]);
    let (mut wire, mut tag) = (body.to_vec(), vec![0u8; mlen]);
    let iv = u128::from_be_bytes(IV);
    if etm {
        if wire.len() >= 4 {
            ctr.apply(iv, &mut wire[4..]).unwrap();
        }
        hmac_parts(&key, &[&seq.to_be_bytes(), &wire], &mut tag).unwrap();
    } else {
        hmac_parts(&key, &[&seq.to_be_bytes(), &wire], &mut tag).unwrap();
        ctr.apply(iv, &mut wire).unwrap();
    }
    wire.extend_from_slice(&tag);
    wire
}

fuzz_target!(|data: &[u8]| {
    let Some((&sel, rest)) = data.split_first() else { return };
    let (cipher, mac, klen, alg, mlen, etm) = PAIRS[usize::from(sel & 7)];
    let seq = u32::from(sel >> 3);
    let mut d = Dir::new(cipher, mac, &KEY[..klen], &IV, &MAC_KEY[..mlen]).unwrap();
    let wire = if sel & 0x80 != 0 { forge(rest, seq, klen, alg, mlen, etm) } else { rest.to_vec() };
    match d.open_len(&wire) {
        Ok(len) => assert!(len as usize <= HSC_RECV_PACKET_MAX),
        Err(e) => assert!(matches!(e, Error::Packet | Error::Arg), "open_len: {e:?}"),
    }
    let mut out = vec![0u8; wire.len()];
    match d.open(seq, &wire, &mut out) {
        Ok(n) => assert!(n + 5 <= wire.len()),
        Err(e) => assert!(matches!(e, Error::Packet | Error::Mac | Error::Arg), "open: {e:?}"),
    }
});
