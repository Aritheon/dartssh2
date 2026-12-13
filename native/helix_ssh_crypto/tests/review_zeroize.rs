//! Phase-3 review: the builder's spy-allocator test (tests/zeroize.rs) observes ONE path:
//! curve25519 + aes256-ctr + hmac-sha2-256-etm, success only. This file reuses its method on the
//! paths it does not reach: the hybrid kex (K_pq, K_cl and the combined K), DH group 14 (Z),
//! ECDH P-256, a derive that fails after K exists, and the NON-EtM receive path with a MAC
//! failure (plaintext decrypted into the scratch before the MAC check) and then a success.
//!
//! One #[test] only: the spy is process-global.

mod common;

use aws_lc_rs::agreement::{self, PrivateKey, UnparsedPublicKey, X25519};
use aws_lc_rs::digest::{self, SHA256};
use aws_lc_rs::kem::{EncapsulationKey, ML_KEM_768};
use helix_ssh_crypto::consts::*;
use helix_ssh_crypto::dh::Dh;
use helix_ssh_crypto::kex::Kex;
use helix_ssh_crypto::packet::Dir;
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use zeroize::Zeroizing;

struct Spy;
static ARMED: AtomicBool = AtomicBool::new(false);
static HITS: AtomicUsize = AtomicUsize::new(0);
static NEEDLES: OnceLock<Vec<(&'static str, Vec<u8>)>> = OnceLock::new();
const PAYLOAD: &[u8] = b"review-canary-payload-for-the-non-etm-path-0123456789";
// Bit i set = needle i was seen (no allocation inside the allocator).
static SEEN: AtomicUsize = AtomicUsize::new(0);

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    needle.len() >= 16 && hay.windows(needle.len()).any(|w| w == needle)
}

// SAFETY: forwards every call to `System` unchanged; `dealloc` only reads the block it is handed.
unsafe impl GlobalAlloc for Spy {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: same contract as the caller's.
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if ARMED.load(Ordering::SeqCst) {
            // SAFETY: `ptr` is a live block of `layout.size()` bytes (GlobalAlloc contract).
            let block = unsafe { std::slice::from_raw_parts(ptr, layout.size()) };
            if let Some(ns) = NEEDLES.get() {
                for (i, (_, n)) in ns.iter().enumerate() {
                    if contains(block, n) {
                        HITS.fetch_add(1, Ordering::SeqCst);
                        SEEN.fetch_or(1 << i, Ordering::SeqCst);
                    }
                }
            }
        }
        // SAFETY: same contract as the caller's.
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static A: Spy = Spy;

fn acvp_dk() -> Vec<u8> {
    let d = common::json("acvp/ML-KEM-encapDecap-FIPS203/internalProjection.json");
    let g = d["testGroups"]
        .as_array()
        .unwrap()
        .iter()
        .find(|g| g["parameterSet"] == "ML-KEM-768" && g["function"] == "decapsulation")
        .unwrap();
    common::hx(&g["tests"][0], "dk")
}

#[test]
fn no_secret_survives_on_the_other_paths() {
    let prefix = b"review-prefix";
    // ---- Hybrid: client keys fixed, server side computed before arming.
    let mut hpriv = acvp_dk();
    hpriv.extend_from_slice(&[0x42; 32]);
    let (hkex, c_init) = Kex::with_keys(HSC_KEX_MLKEM768_X25519_SHA256, &hpriv).unwrap();
    let (ek, c_x) = c_init.split_at(1184);
    let (ct, k_pq) = EncapsulationKey::new(&ML_KEM_768, ek)
        .unwrap()
        .encapsulate()
        .unwrap();
    let s_x = PrivateKey::generate(&X25519).unwrap();
    let k_cl = agreement::agree(&s_x, UnparsedPublicKey::new(&X25519, c_x), (), |s| {
        Ok(s.to_vec())
    })
    .unwrap();
    let hreply = [ct.as_ref(), s_x.compute_public_key().unwrap().as_ref()].concat();
    let k_hyb = digest::digest(&SHA256, &[k_pq.as_ref(), &k_cl[..]].concat())
        .as_ref()
        .to_vec();

    // ---- DH group 14.
    let (dkex, e) = Kex::with_keys(HSC_KEX_DH_G14_SHA256, &[0x5a; 32]).unwrap();
    let (server, f) = Dh::with_private(&[0x33; 32]).unwrap();
    let z = server.compute(&e).unwrap().to_vec();

    // ---- ECDH P-256.
    let (ekex, q_c) = Kex::with_keys(HSC_KEX_ECDH_P256, &[0x11; 32]).unwrap();
    let s_e = PrivateKey::generate(&agreement::ECDH_P256).unwrap();
    let q_s = s_e.compute_public_key().unwrap().as_ref().to_vec();
    let k_ec = agreement::agree(
        &s_e,
        UnparsedPublicKey::new(&agreement::ECDH_P256, &q_c),
        (),
        |s| Ok(s.to_vec()),
    )
    .unwrap();

    // ---- Non-EtM direction pair with known keys.
    let (key, iv, mk) = ([0x21u8; 32], [0x22u8; 16], [0x23u8; 64]);
    let mut tx = Dir::new(HSC_CIPHER_AES256_CTR, HSC_MAC_HMAC_SHA512, &key, &iv, &mk).unwrap();
    let mut rx = Dir::new(HSC_CIPHER_AES256_CTR, HSC_MAC_HMAC_SHA512, &key, &iv, &mk).unwrap();
    let mut wire = vec![0u8; tx.sealed_len(PAYLOAD.len()).unwrap()];
    let mut bad = wire.clone();
    let mut out = Zeroizing::new(vec![0u8; wire.len()]);

    assert!(
        NEEDLES
            .set(vec![
                ("k_pq", k_pq.as_ref().to_vec()),
                ("k_cl", k_cl.clone()),
                ("k_hybrid", k_hyb.clone()),
                ("dh_z", z.clone()),
                ("ecdh_x", k_ec.clone()),
                ("payload", PAYLOAD.to_vec()),
            ])
            .is_ok()
    );

    ARMED.store(true, Ordering::SeqCst);
    // Positive control.
    drop(std::hint::black_box(PAYLOAD.to_vec()));
    assert_eq!(
        HITS.swap(0, Ordering::SeqCst),
        1,
        "the spy must catch an unwiped copy"
    );
    SEEN.store(0, Ordering::SeqCst);
    {
        let algs = (HSC_CIPHER_AES128_CTR, HSC_MAC_HMAC_SHA256);
        let mut hkex = hkex;
        let h = hkex.finish(&hreply, prefix).unwrap();
        let dirs = hkex.derive(&h, algs, algs).unwrap();
        drop((hkex, dirs));

        let mut dkex = dkex;
        let h = dkex.finish(&f, prefix).unwrap();
        // Failing derive (unknown MAC) after K exists: K must still be wiped.
        assert!(dkex.derive(&h, (HSC_CIPHER_AES128_CTR, 99), algs).is_err());
        drop(dkex);

        let mut ekex = ekex;
        let h = ekex.finish(&q_s, prefix).unwrap();
        drop(ekex.derive(&h, algs, algs).unwrap());
        drop(ekex);

        tx.seal(7, PAYLOAD, &mut wire).unwrap();
        bad.copy_from_slice(&wire);
        let last = bad.len() - 1;
        bad[last] ^= 1; // MAC byte: non-EtM decrypts first, then fails the MAC
        assert!(rx.open(7, &bad, &mut out).is_err());
        assert_eq!(rx.open(7, &wire, &mut out).unwrap(), PAYLOAD.len());
        drop((tx, rx));
    }
    ARMED.store(false, Ordering::SeqCst);
    let seen = SEEN.load(Ordering::SeqCst);
    let names: Vec<&str> = NEEDLES
        .get()
        .unwrap()
        .iter()
        .enumerate()
        .filter(|(i, _)| seen & (1 << i) != 0)
        .map(|(_, (n, _))| *n)
        .collect();
    assert_eq!(
        HITS.load(Ordering::SeqCst),
        0,
        "a secret was left in freed Rust heap memory: {names:?}"
    );
    drop((out, wire, bad, server, z, k_cl, k_hyb, k_ec, k_pq));
}
