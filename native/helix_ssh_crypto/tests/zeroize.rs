//! Zeroization, observed: a spy global allocator scans every Rust heap block as it is freed for
//! the session's secrets (X25519 shared secret, derived keys, a plaintext payload). A secret in a
//! freed block means a buffer this crate owned was dropped without being wiped, or was left behind
//! by a reallocation. AWS-LC's own allocations go through its OPENSSL_free, which cleanses them
//! (CONTRACT.md §8), and are not seen here.
//!
//! One #[test] only: the spy is process-global.

mod common;

use aws_lc_rs::digest::{self, SHA256};
use common::hex;
use helix_ssh_crypto::consts::*;
use helix_ssh_crypto::kdf::{derive_key, mpint};
use helix_ssh_crypto::kex::Kex;
use helix_ssh_crypto::packet::Dir;
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use zeroize::Zeroizing;

struct Spy;
static ARMED: AtomicBool = AtomicBool::new(false);
static HITS: AtomicUsize = AtomicUsize::new(0);
static NEEDLES: OnceLock<Vec<Vec<u8>>> = OnceLock::new();
const PAYLOAD: &[u8] = b"zeroize-canary-payload-0123456789abcdef";

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    needle.len() >= 16 && hay.windows(needle.len()).any(|w| w == needle)
}

// SAFETY: forwards every call to `System` unchanged; `dealloc` only reads the block it is handed
// (valid for `layout.size()` bytes until it is passed on) and touches no other allocation.
unsafe impl GlobalAlloc for Spy {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: same contract as the caller's.
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if ARMED.load(Ordering::SeqCst) {
            // SAFETY: `ptr` is a live block of `layout.size()` bytes (GlobalAlloc contract).
            let block = unsafe { std::slice::from_raw_parts(ptr, layout.size()) };
            if NEEDLES
                .get()
                .is_some_and(|ns| ns.iter().any(|n| contains(block, n)))
            {
                HITS.fetch_add(1, Ordering::SeqCst);
            }
        }
        // SAFETY: same contract as the caller's.
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static A: Spy = Spy;

#[test]
fn no_secret_survives_in_freed_rust_memory() {
    // RFC 7748 §6.1 (Alice's private key, Bob's public key, their shared secret).
    let a = Zeroizing::new(hex(
        "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
    ));
    let b_pub = hex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
    let shared = Zeroizing::new(hex(
        "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742",
    ));
    let prefix = b"zeroize-test-prefix";
    let k = mpint(&shared);
    let h = digest::digest(&SHA256, &[&prefix[..], &k].concat())
        .as_ref()
        .to_vec();
    let key = |l: u8, n: usize| derive_key(&SHA256, &k, &h, l, &h, n).to_vec();
    let (iv_a, enc_c, mac_e) = (key(b'A', 16), key(b'C', 32), key(b'E', 32));
    let needles = vec![
        a.to_vec(),
        shared.to_vec(),
        PAYLOAD.to_vec(),
        enc_c,
        key(b'D', 32),
        mac_e,
        key(b'F', 32),
    ];
    assert!(NEEDLES.set(needles).is_ok());
    let n = NEEDLES.get().unwrap();
    let (enc_c, mac_e) = (&n[3], &n[5]);

    ARMED.store(true, Ordering::SeqCst);
    // Positive control: a plain copy of a secret, dropped unwiped, must be seen.
    drop(std::hint::black_box(PAYLOAD.to_vec()));
    assert_eq!(
        HITS.swap(0, Ordering::SeqCst),
        1,
        "the spy must catch an unwiped copy"
    );
    {
        let (mut kex, _client_pub) = Kex::with_keys(HSC_KEX_CURVE25519_SHA256, &a).unwrap();
        assert_eq!(kex.finish(&b_pub, prefix).unwrap(), h);
        let algs = (HSC_CIPHER_AES256_CTR, HSC_MAC_HMAC_SHA256_ETM);
        let (mut tx, rx) = kex.derive(&h, algs, algs).unwrap();
        drop(kex);
        let mut wire = vec![0u8; tx.sealed_len(PAYLOAD.len()).unwrap()];
        tx.seal(3, PAYLOAD, &mut wire).unwrap();
        let mut server = Dir::new(algs.0, algs.1, enc_c, &iv_a, mac_e).unwrap();
        let mut out = Zeroizing::new(vec![0u8; wire.len()]);
        assert_eq!(server.open(3, &wire, &mut out).unwrap(), PAYLOAD.len());
        assert_eq!(&out[..PAYLOAD.len()], PAYLOAD);
        drop((tx, rx, server, out, wire));
    }
    ARMED.store(false, Ordering::SeqCst);
    assert_eq!(
        HITS.load(Ordering::SeqCst),
        0,
        "a secret was left in freed Rust heap memory"
    );
    drop((a, shared, k));
}
