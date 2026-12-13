//! Packet engine (hsc_dir). A test-side reference (AES-ECB keystream with its own u128 counter
//! + aws-lc HMAC) checks the engine independently of its own CTR/counter code.

use aws_lc_rs::cipher::{AES_128, AES_256, EncryptingKey, UnboundCipherKey};
use aws_lc_rs::hmac;
use helix_ssh_crypto::consts::*;
use helix_ssh_crypto::error::Error;
use helix_ssh_crypto::packet::Dir;

const CIPHERS: [(u32, usize); 2] = [(HSC_CIPHER_AES128_CTR, 16), (HSC_CIPHER_AES256_CTR, 32)];
const MACS: [(u32, usize, bool); 4] = [
    (HSC_MAC_HMAC_SHA256, 32, false),
    (HSC_MAC_HMAC_SHA512, 64, false),
    (HSC_MAC_HMAC_SHA256_ETM, 32, true),
    (HSC_MAC_HMAC_SHA512_ETM, 64, true),
];

struct Keys {
    cipher: u32,
    mac: u32,
    key: Vec<u8>,
    iv: [u8; 16],
    mac_key: Vec<u8>,
    mac_len: usize,
    etm: bool,
}

fn keys(c: (u32, usize), m: (u32, usize, bool), iv: [u8; 16]) -> Keys {
    Keys {
        cipher: c.0,
        mac: m.0,
        key: vec![0x42; c.1],
        iv,
        mac_key: vec![0x17; m.1],
        mac_len: m.1,
        etm: m.2,
    }
}

fn pair(k: &Keys) -> (Dir, Dir) {
    let mk = || Dir::new(k.cipher, k.mac, &k.key, &k.iv, &k.mac_key).unwrap();
    (mk(), mk())
}

/// Reference: keystream from AES-ECB over explicit big-endian counters.
struct Ref<'a> {
    k: &'a Keys,
    counter: u128,
}

impl Ref<'_> {
    fn xor(&mut self, buf: &mut [u8]) {
        let alg = if self.k.key.len() == 16 {
            &AES_128
        } else {
            &AES_256
        };
        let ecb = EncryptingKey::ecb(UnboundCipherKey::new(alg, &self.k.key).unwrap()).unwrap();
        for chunk in buf.chunks_mut(16) {
            let mut block = self.counter.to_be_bytes();
            ecb.encrypt(&mut block).unwrap();
            chunk.iter_mut().zip(block).for_each(|(b, s)| *b ^= s);
            self.counter = self.counter.wrapping_add(1);
        }
    }
    fn mac(&self, seq: u32, data: &[u8]) -> Vec<u8> {
        let alg = if self.k.mac_len == 32 {
            hmac::HMAC_SHA256
        } else {
            hmac::HMAC_SHA512
        };
        let mut c = hmac::Context::with_key(&hmac::Key::new(alg, &self.k.mac_key));
        c.update(&seq.to_be_bytes());
        c.update(data);
        c.sign().as_ref().to_vec()
    }
    /// Decrypt one wire packet, check its MAC, return the plaintext packet (len||padlen||payload||pad).
    fn open(&mut self, seq: u32, wire: &[u8]) -> Vec<u8> {
        let (body, mac) = wire.split_at(wire.len() - self.k.mac_len);
        let mut p = body.to_vec();
        if self.k.etm {
            assert_eq!(self.mac(seq, body), mac, "etm mac");
            self.xor(&mut p[4..]);
        } else {
            self.xor(&mut p);
            assert_eq!(self.mac(seq, &p), mac, "plain mac");
        }
        p
    }
    /// Encrypt an arbitrary plaintext packet (lets tests forge bad padding with a valid MAC).
    fn seal(&mut self, seq: u32, plain: &[u8]) -> Vec<u8> {
        let mut p = plain.to_vec();
        if self.k.etm {
            self.xor(&mut p[4..]);
            let m = self.mac(seq, &p);
            p.extend(m);
        } else {
            let m = self.mac(seq, &p);
            self.xor(&mut p);
            p.extend(m);
        }
        p
    }
}

fn seal(d: &mut Dir, seq: u32, payload: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; d.sealed_len(payload.len()).unwrap()];
    let n = d.seal(seq, payload, &mut out).unwrap();
    assert_eq!(n, out.len());
    out
}

fn open(d: &mut Dir, seq: u32, wire: &[u8]) -> Result<Vec<u8>, Error> {
    let mut out = vec![0u8; wire.len()];
    let n = d.open(seq, wire, &mut out)?;
    out.truncate(n);
    Ok(out)
}

fn all() -> Vec<Keys> {
    let mut v = vec![];
    for c in CIPHERS {
        for m in MACS {
            v.push(keys(c, m, [7; 16]));
        }
    }
    v
}

fn packet_len_for(etm: bool, payload: usize) -> usize {
    let head = if etm { 1 } else { 5 };
    let mut pad = 16 - (head + payload) % 16;
    if pad < 4 {
        pad += 16;
    }
    1 + payload + pad
}

#[test]
fn seal_open_roundtrip_all_pairs() {
    for k in all() {
        let (mut tx, mut rx) = pair(&k);
        let mut r = Ref {
            k: &k,
            counter: u128::from_be_bytes(k.iv),
        };
        for (seq, n) in [0usize, 1, 15, 16, 17, 1000, 32768].into_iter().enumerate() {
            let payload: Vec<u8> = (0..n).map(|i| i as u8).collect();
            let wire = seal(&mut tx, seq as u32, &payload);
            let plain = r.open(seq as u32, &wire);
            assert_eq!(&plain[5..5 + n], &payload[..], "reference sees the payload");
            assert_eq!(open(&mut rx, seq as u32, &wire).unwrap(), payload);
        }
    }
}

#[test]
fn ctr_counter_continuity_and_wrap() {
    let mut low = [0u8; 16];
    low[8..].fill(0xff);
    for iv in [[0xff; 16], low] {
        for m in MACS {
            let k = keys(CIPHERS[0], m, iv);
            let (mut tx, mut rx) = pair(&k);
            let mut r = Ref {
                k: &k,
                counter: u128::from_be_bytes(iv),
            };
            for seq in 0..50u32 {
                let payload = vec![seq as u8; (seq as usize * 37) % 300];
                let wire = seal(&mut tx, seq, &payload);
                let plain = r.open(seq, &wire);
                assert_eq!(&plain[5..5 + payload.len()], &payload[..]);
                assert_eq!(open(&mut rx, seq, &wire).unwrap(), payload);
            }
        }
    }
}

#[test]
fn sealed_len_matches_today() {
    for k in all() {
        let (tx, _) = pair(&k);
        for p in 0..=64 {
            assert_eq!(
                tx.sealed_len(p),
                Some(4 + packet_len_for(k.etm, p) + k.mac_len),
                "payload {p}"
            );
        }
    }
}

#[test]
fn seq_wrap_macs_use_given_seq() {
    for k in all() {
        let (mut tx, mut rx) = pair(&k);
        let wire = seal(&mut tx, u32::MAX, b"hello");
        let mut rx2 = pair(&k).1;
        assert_eq!(
            open(&mut rx2, 0, &wire),
            Err(Error::Mac),
            "wrong seq must fail"
        );
        assert_eq!(open(&mut rx, u32::MAX, &wire).unwrap(), b"hello");
        let wire0 = seal(&mut tx, 0, b"world");
        assert_eq!(open(&mut rx, 0, &wire0).unwrap(), b"world");
    }
}

#[test]
fn mac_mismatch_rejected_and_state_unchanged() {
    for k in all() {
        let (mut tx, mut rx) = pair(&k);
        let wire = seal(&mut tx, 3, &[9u8; 100]);
        for i in [
            0,
            4,
            5,
            wire.len() / 2,
            wire.len() - k.mac_len,
            wire.len() - 1,
        ] {
            let mut bad = wire.clone();
            bad[i] ^= 0x01;
            let r = open(&mut rx, 3, &bad);
            assert!(
                matches!(r, Err(Error::Mac) | Err(Error::Packet)),
                "byte {i}: {r:?}"
            );
        }
        assert_eq!(
            open(&mut rx, 3, &wire).unwrap(),
            vec![9u8; 100],
            "state did not advance on failure"
        );
    }
}

#[test]
fn etm_checks_mac_before_decrypt() {
    for k in all().into_iter().filter(|k| k.etm) {
        let (mut tx, mut rx) = pair(&k);
        let mut wire = seal(&mut tx, 1, &[5u8; 64]);
        let last = wire.len() - 1;
        wire[last] ^= 1;
        let mut out = vec![0xAAu8; wire.len()];
        assert_eq!(rx.open(1, &wire, &mut out), Err(Error::Mac));
        assert!(
            out.iter().all(|&b| b == 0xAA),
            "payload buffer untouched on MAC failure"
        );
    }
}

#[test]
fn open_len_is_pure() {
    for k in all() {
        let (mut tx, mut rx) = pair(&k);
        let wire = seal(&mut tx, 0, &[1u8; 33]);
        let head = &wire[..16];
        let a = rx.open_len(head).unwrap();
        let b = rx.open_len(head).unwrap();
        assert_eq!(a, b);
        assert_eq!(a as usize, packet_len_for(k.etm, 33));
        assert_eq!(open(&mut rx, 0, &wire).unwrap(), vec![1u8; 33]);
    }
}

#[test]
fn length_limits() {
    for k in all() {
        let (mut tx, mut rx) = pair(&k);
        // Largest payload whose packet_len is <= 35000, and the next one up.
        let fits = (0..35000)
            .rev()
            .find(|&p| packet_len_for(k.etm, p) <= 35000)
            .unwrap();
        let ok = seal(&mut tx, 0, &vec![3u8; fits]);
        assert_eq!(
            rx.open_len(&ok[..16]).unwrap() as usize,
            packet_len_for(k.etm, fits)
        );
        assert_eq!(open(&mut rx, 0, &ok).unwrap().len(), fits);
        let big = seal(&mut tx, 1, &vec![3u8; fits + 16]);
        assert_eq!(
            rx.open_len(&big[..16]),
            Err(Error::Packet),
            "over HSC_RECV_PACKET_MAX"
        );
        // Send cap: packet_len <= 262144.
        let send_max = (0..262144)
            .rev()
            .find(|&p| packet_len_for(k.etm, p) <= 262144)
            .unwrap();
        assert!(tx.sealed_len(send_max).is_some());
        assert_eq!(tx.sealed_len(send_max + 16), None);
    }
}

#[test]
fn bad_lengths_and_padding() {
    for k in all() {
        let (_, mut rx) = pair(&k);
        assert_eq!(rx.open_len(&[0u8; 3]), Err(Error::Arg), "short head");
        if k.etm {
            for bad in [0u32, 12, 17, 33] {
                assert_eq!(
                    rx.open_len(&bad.to_be_bytes()),
                    Err(Error::Packet),
                    "packet_len {bad}"
                );
            }
        } else {
            assert_eq!(
                rx.open_len(&[0u8; 15]),
                Err(Error::Arg),
                "plain needs one block"
            );
        }
        // Forged packets with a valid MAC but bad padding_length.
        let l = packet_len_for(k.etm, 20);
        for padlen in [3u8, l as u8, 255] {
            let mut plain = vec![0u8; 4 + l];
            plain[..4].copy_from_slice(&(l as u32).to_be_bytes());
            plain[4] = padlen;
            let mut r = Ref {
                k: &k,
                counter: u128::from_be_bytes(k.iv),
            };
            let wire = r.seal(9, &plain);
            assert_eq!(
                open(&mut rx, 9, &wire),
                Err(Error::Packet),
                "padlen {padlen}"
            );
        }
        // Whole-wire length must be exact; cap must hold the payload.
        let (mut tx, mut rx) = pair(&k);
        let wire = seal(&mut tx, 0, &[1u8; 40]);
        let mut out = vec![0u8; wire.len()];
        assert_eq!(
            rx.open(0, &wire[..wire.len() - 1], &mut out),
            Err(Error::Arg)
        );
        assert_eq!(rx.open(0, &wire, &mut out[..39]), Err(Error::Arg));
        let mut small = vec![0u8; 3];
        assert_eq!(tx.seal(1, b"abcd", &mut small), Err(Error::Arg));
    }
}

#[test]
fn padding_is_random() {
    let k = keys(CIPHERS[0], MACS[2], [1; 16]);
    let (mut tx, _) = pair(&k);
    let mut r = Ref {
        k: &k,
        counter: u128::from_be_bytes(k.iv),
    };
    let (mut adjacent, mut pairs, mut zero_pads) = (0, 0, 0);
    for seq in 0..256u32 {
        let plain = r.open(seq, &seal(&mut tx, seq, b""));
        let pad = &plain[5..];
        zero_pads += usize::from(pad.iter().all(|&b| b == 0));
        for w in pad.windows(2) {
            pairs += 1;
            adjacent += usize::from(w[1] == w[0].wrapping_add(1));
        }
    }
    assert!(
        adjacent * 20 < pairs,
        "{adjacent}/{pairs} adjacent-increment pairs"
    );
    assert_eq!(zero_pads, 0);
}

#[test]
fn bad_key_lengths() {
    let iv = [0u8; 16];
    assert!(
        Dir::new(
            HSC_CIPHER_AES128_CTR,
            HSC_MAC_HMAC_SHA256,
            &[0; 32],
            &iv,
            &[0; 32]
        )
        .is_err()
    );
    assert!(
        Dir::new(
            HSC_CIPHER_AES256_CTR,
            HSC_MAC_HMAC_SHA256,
            &[0; 16],
            &iv,
            &[0; 32]
        )
        .is_err()
    );
    assert!(
        Dir::new(
            HSC_CIPHER_AES128_CTR,
            HSC_MAC_HMAC_SHA512,
            &[0; 16],
            &iv,
            &[0; 32]
        )
        .is_err()
    );
    assert!(Dir::new(9, HSC_MAC_HMAC_SHA256, &[0; 16], &iv, &[0; 32]).is_err());
    assert!(Dir::new(HSC_CIPHER_AES128_CTR, 9, &[0; 16], &iv, &[0; 32]).is_err());
}

#[test]
fn mac_compare_goes_through_constant_time_api() {
    let src = include_str!("../src/packet.rs");
    assert!(
        src.contains("sym::ct_eq("),
        "MAC verify must use sym::ct_eq"
    );
    assert!(!src.contains("mac =="), "no == on MAC bytes");
    assert!(!src.contains("tag =="), "no == on tag bytes");
}
