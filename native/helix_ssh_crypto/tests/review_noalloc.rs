//! Phase-3 review: the header promises "No function allocates on the per-packet path
//! (hsc_dir_seal, hsc_dir_open_len, hsc_dir_open)". Nothing in the builder's suite checks it.
//! A counting global allocator sees every Rust-heap allocation (AWS-LC's own C mallocs are not
//! observed). One #[test] only: the counter is process-global. EXPECTED TO FAIL at bbfba95:
//! aws-lc-rs hmac::Context::with_key boxes an HMAC_CTX per call (hmac.rs:218,222), so seal and
//! open each allocate once.

use helix_ssh_crypto::consts::*;
use helix_ssh_crypto::packet::Dir;
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

struct Count;
static ON: AtomicBool = AtomicBool::new(false);
static N: AtomicUsize = AtomicUsize::new(0);

// SAFETY: forwards every call to `System` unchanged.
unsafe impl GlobalAlloc for Count {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if ON.load(Ordering::SeqCst) {
            N.fetch_add(1, Ordering::SeqCst);
        }
        // SAFETY: same contract as the caller's.
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: same contract as the caller's.
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static A: Count = Count;

#[test]
#[ignore = "M4: aws-lc-rs 1.20.0 hmac::Context::with_key boxes an HMAC_CTX per call (src/hmac.rs:218,222); a contained fix needs raw aws-lc-sys HMAC (new unsafe outside ffi.rs/dh.rs). Header wording change requested via question."]
fn repro_per_packet_calls_do_not_allocate_on_the_rust_heap() {
    let (k, iv, m) = ([1u8; 32], [2u8; 16], [3u8; 64]);
    for cipher in [HSC_CIPHER_AES128_CTR, HSC_CIPHER_AES256_CTR] {
        let klen = if cipher == HSC_CIPHER_AES128_CTR {
            16
        } else {
            32
        };
        for (mac, mlen) in [
            (HSC_MAC_HMAC_SHA256, 32),
            (HSC_MAC_HMAC_SHA512, 64),
            (HSC_MAC_HMAC_SHA256_ETM, 32),
            (HSC_MAC_HMAC_SHA512_ETM, 64),
        ] {
            let mut tx = Dir::new(cipher, mac, &k[..klen], &iv, &m[..mlen]).unwrap();
            let mut rx = Dir::new(cipher, mac, &k[..klen], &iv, &m[..mlen]).unwrap();
            let payload = vec![0x5au8; 32768];
            let mut wire = vec![0u8; tx.sealed_len(payload.len()).unwrap()];
            let mut out = vec![0u8; wire.len()];
            ON.store(true, Ordering::SeqCst);
            for seq in 0..4u32 {
                tx.seal(seq, &payload, &mut wire).unwrap();
                rx.open_len(&wire).unwrap();
                rx.open(seq, &wire, &mut out).unwrap();
            }
            ON.store(false, Ordering::SeqCst);
            assert_eq!(
                N.swap(0, Ordering::SeqCst),
                0,
                "cipher {cipher} mac {mac} allocated"
            );
        }
    }
}
