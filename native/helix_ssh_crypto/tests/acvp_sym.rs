//! AES-CTR and HMAC-SHA2 through the exact calls the packet engine uses.

mod common;

use aws_lc_rs::hmac;
use common::{hx, json};
use helix_ssh_crypto::sym::{Ctr, hmac_parts};

#[test]
fn acvp_aes_ctr() {
    let d = json("acvp/ACVP-AES-CTR-1.0/internalProjection.json");
    let mut n = 0;
    for g in d["testGroups"].as_array().unwrap() {
        let key_len = g["keyLen"].as_u64().unwrap();
        if key_len == 192 {
            continue; // not negotiable in SSH policy
        }
        for t in g["tests"].as_array().unwrap() {
            let (Some(_), Some(_), Some(iv)) =
                (t["pt"].as_str(), t["ct"].as_str(), t["iv"].as_str())
            else {
                continue;
            };
            if t["payloadLen"].as_u64().unwrap() % 8 != 0 || iv.len() != 32 {
                continue; // bit-oriented or partial-IV cases: not an SSH shape
            }
            let ctr = Ctr::new(&hx(t, "key")).unwrap();
            let counter = u128::from_be_bytes(hx(t, "iv").try_into().unwrap());
            let mut buf = hx(t, "pt");
            ctr.apply(counter, &mut buf).unwrap();
            assert_eq!(buf, hx(t, "ct"), "tcId {}", t["tcId"]);
            ctr.apply(counter, &mut buf).unwrap();
            assert_eq!(buf, hx(t, "pt"), "tcId {} decrypt", t["tcId"]);
            n += 1;
        }
    }
    assert!(n >= 50, "only {n} AES-CTR cases ran");
}

fn acvp_hmac(file: &str, alg: hmac::Algorithm) {
    let d = json(file);
    let mut n = 0;
    for g in d["testGroups"].as_array().unwrap() {
        for t in g["tests"].as_array().unwrap() {
            let key = hmac::Key::new(alg, &hx(t, "key"));
            let mac_len = (t["macLen"].as_u64().unwrap() / 8) as usize;
            let mut out = vec![0u8; mac_len];
            hmac_parts(&key, &[&hx(t, "msg")], &mut out).unwrap();
            assert_eq!(out, hx(t, "mac"), "tcId {}", t["tcId"]);
            n += 1;
        }
    }
    assert!(n >= 100, "only {n} HMAC cases ran");
}

#[test]
fn acvp_hmac_sha256() {
    acvp_hmac(
        "acvp/HMAC-SHA2-256-2.0/internalProjection.json",
        hmac::HMAC_SHA256,
    );
}

#[test]
fn acvp_hmac_sha512() {
    acvp_hmac(
        "acvp/HMAC-SHA2-512-2.0/internalProjection.json",
        hmac::HMAC_SHA512,
    );
}

fn wycheproof_hmac(file: &str, alg: hmac::Algorithm) {
    let d = json(file);
    let (mut valid, mut invalid) = (0, 0);
    for g in d["testGroups"].as_array().unwrap() {
        let tag_len = (g["tagSize"].as_u64().unwrap() / 8) as usize;
        for t in g["tests"].as_array().unwrap() {
            let key = hmac::Key::new(alg, &hx(t, "key"));
            let mut out = vec![0u8; tag_len];
            hmac_parts(&key, &[&hx(t, "msg")], &mut out).unwrap();
            let ok = helix_ssh_crypto::sym::ct_eq(&out, &hx(t, "tag"));
            match t["result"].as_str().unwrap() {
                "valid" => {
                    assert!(ok, "tcId {} valid", t["tcId"]);
                    valid += 1;
                }
                _ => {
                    assert!(!ok, "tcId {} invalid accepted", t["tcId"]);
                    invalid += 1;
                }
            }
        }
    }
    assert!(valid > 0 && invalid > 0, "valid {valid} invalid {invalid}");
}

#[test]
fn wycheproof_hmac_sha256() {
    wycheproof_hmac(
        "wycheproof/testvectors_v1/hmac_sha256_test.json",
        hmac::HMAC_SHA256,
    );
}

#[test]
fn wycheproof_hmac_sha512() {
    wycheproof_hmac(
        "wycheproof/testvectors_v1/hmac_sha512_test.json",
        hmac::HMAC_SHA512,
    );
}
