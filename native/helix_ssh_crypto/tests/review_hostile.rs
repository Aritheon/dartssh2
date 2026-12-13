//! Phase-3 review (lane review-ssh-native-core): hostile inputs the builder's suite did not try,
//! one or more per focus area. A test named `repro_*` is EXPECTED TO FAIL at bbfba95: it is the
//! evidence for a finding in the review report. Every other test passes and records a property
//! the review checked.

mod common;

use aws_lc_rs::agreement::{self, PrivateKey, UnparsedPublicKey, X25519};
use aws_lc_rs::digest::{self, SHA256};
use aws_lc_rs::kem::{EncapsulationKey, ML_KEM_768};
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{self, EcdsaKeyPair, Ed25519KeyPair, KeyPair};
use helix_ssh_crypto::consts::*;
use helix_ssh_crypto::dh::Dh;
use helix_ssh_crypto::error::Error;
use helix_ssh_crypto::ffi::*;
use helix_ssh_crypto::kex::Kex;
use helix_ssh_crypto::packet::Dir;
use helix_ssh_crypto::sig::Key;
use std::ptr::null_mut;

fn data(name: &str) -> Vec<u8> {
    std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/").to_string() + name).unwrap()
}

/// A finished curve25519 kex through the C ABI, ready for hsc_kex_derive.
fn finished_kex() -> (*mut HscKex, [u8; HSC_HASH_MAX], usize) {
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
    let server = PrivateKey::generate(&X25519).unwrap();
    let sp = server.compute_public_key().unwrap();
    let (mut h, mut h_len) = ([0u8; HSC_HASH_MAX], 0usize);
    let sp = sp.as_ref();
    assert_eq!(
        hsc_kex_finish(
            k,
            sp.as_ptr(),
            sp.len(),
            b"p".as_ptr(),
            1,
            h.as_mut_ptr(),
            h.len(),
            &mut h_len
        ),
        HSC_OK
    );
    (k, h, h_len)
}

// ---- FFI boundary ---------------------------------------------------------------------------

/// Header: "Output parameters are written only when the call returns HSC_OK." hsc_kex_derive
/// writes *tx, then finds rx misaligned and returns HSC_ERR_ARG: the caller sees an error with
/// *tx already set, and both new directions (session keys C/E and D/F) are leaked unzeroized.
#[test]
fn repro_derive_writes_tx_then_fails_on_rx() {
    let (k, h, h_len) = finished_kex();
    let mut tx: *mut HscDir = null_mut();
    let mut slot = [0u64; 3];
    // A pointer one byte into an aligned buffer: not aligned for *mut HscDir.
    let rx = unsafe { (slot.as_mut_ptr() as *mut u8).add(1) } as *mut *mut HscDir;
    let a = (HSC_CIPHER_AES128_CTR, HSC_MAC_HMAC_SHA256_ETM);
    let r = hsc_kex_derive(k, h.as_ptr(), h_len, a.0, a.1, a.0, a.1, &mut tx, rx);
    assert_eq!(r, HSC_ERR_ARG);
    let leaked = tx;
    hsc_kex_free(k);
    hsc_dir_free(leaked); // clean up the test's own leak either way
    assert!(
        leaked.is_null(),
        "*tx was written although the call returned HSC_ERR_ARG"
    );
}

/// Overlap between h_prefix and h_out is refused before the kex is consumed, so a corrected
/// retry still succeeds (the builder tested overlap only on hsc_dir_seal).
#[test]
fn finish_overlap_is_refused_without_consuming_the_kex() {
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
    let server = PrivateKey::generate(&X25519).unwrap();
    let sp = server.compute_public_key().unwrap();
    let sp = sp.as_ref();
    let mut buf = [7u8; 128];
    let mut h_len = 0usize;
    let p = buf.as_mut_ptr();
    // h_out = buf[0..64], h_prefix = buf[32..96]: overlapping.
    let r = hsc_kex_finish(
        k,
        sp.as_ptr(),
        sp.len(),
        unsafe { p.add(32) },
        64,
        p,
        64,
        &mut h_len,
    );
    assert_eq!(r, HSC_ERR_ARG);
    let mut h = [0u8; HSC_HASH_MAX];
    assert_eq!(
        hsc_kex_finish(
            k,
            sp.as_ptr(),
            sp.len(),
            b"p".as_ptr(),
            1,
            h.as_mut_ptr(),
            h.len(),
            &mut h_len
        ),
        HSC_OK
    );
    hsc_kex_free(k);
}

/// A failed derive (unknown cipher) still consumes K: a retry is HSC_ERR_ARG (call order), as the
/// header's "K is zeroized before this returns, whether it succeeds or not" implies.
#[test]
fn failed_derive_consumes_k() {
    let (k, h, h_len) = finished_kex();
    let (mut tx, mut rx) = (null_mut(), null_mut());
    let m = HSC_MAC_HMAC_SHA256;
    assert_eq!(
        hsc_kex_derive(k, h.as_ptr(), h_len, 99, m, 1, m, &mut tx, &mut rx),
        HSC_ERR_ARG
    );
    assert!(tx.is_null() && rx.is_null());
    assert_eq!(
        hsc_kex_derive(k, h.as_ptr(), h_len, 1, m, 1, m, &mut tx, &mut rx),
        HSC_ERR_ARG
    );
    // session_id length bounds on a fresh kex: 65 bytes refused.
    let (k2, _, _) = finished_kex();
    let sid = [1u8; 65];
    assert_eq!(
        hsc_kex_derive(k2, sid.as_ptr(), 65, 1, m, 1, m, &mut tx, &mut rx),
        HSC_ERR_ARG
    );
    hsc_kex_free(k);
    hsc_kex_free(k2);
}

/// Every unsafe block lives in ffi.rs or dh.rs: every other src module forbids unsafe code
/// (spec §5.5 asks for a check that fails CI; the crate had none).
#[test]
fn unsafe_only_in_ffi_and_dh() {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/src");
    for e in std::fs::read_dir(dir).unwrap() {
        let path = e.unwrap().path();
        let name = path.file_name().unwrap().to_string_lossy().to_string();
        if !name.ends_with(".rs") || name == "ffi.rs" || name == "dh.rs" {
            continue;
        }
        let src = std::fs::read_to_string(&path).unwrap();
        if name == "lib.rs" {
            assert!(!src.contains("unsafe {"), "unsafe block in lib.rs");
        } else {
            assert!(
                src.contains("#![forbid(unsafe_code)]"),
                "{name} does not forbid unsafe"
            );
        }
    }
}

// ---- Receive path ---------------------------------------------------------------------------

/// A MAC-valid packet with an EMPTY payload (padding_length = packet_len - 1) opens as Ok(0).
/// OpenSSH would then fail reading the message type; the Dart side (lane 2) must not index
/// payload[0] without a length check. Recorded as a hand-off note, not a native bug.
#[test]
fn empty_payload_opens_as_zero_length() {
    let (k, iv, m) = ([3u8; 16], [4u8; 16], [5u8; 32]);
    for mac in [HSC_MAC_HMAC_SHA256, HSC_MAC_HMAC_SHA256_ETM] {
        let mut tx = Dir::new(HSC_CIPHER_AES128_CTR, mac, &k, &iv, &m).unwrap();
        let mut rx = Dir::new(HSC_CIPHER_AES128_CTR, mac, &k, &iv, &m).unwrap();
        let mut wire = vec![0u8; tx.sealed_len(0).unwrap()];
        tx.seal(9, &[], &mut wire).unwrap();
        let mut out = vec![0u8; wire.len()];
        assert_eq!(rx.open(9, &wire, &mut out), Ok(0));
    }
}

/// open_len and open disagree on nothing an attacker controls: a different first block handed
/// to open (after open_len saw a valid one) is re-read by open, and a length change shows up
/// as a length mismatch (ARG) or a MAC failure, never an out-of-bounds read or a panic.
#[test]
fn open_rereads_the_length_it_was_given() {
    let (k, iv, m) = ([3u8; 16], [4u8; 16], [5u8; 32]);
    for mac in [HSC_MAC_HMAC_SHA256, HSC_MAC_HMAC_SHA256_ETM] {
        let mut tx = Dir::new(HSC_CIPHER_AES128_CTR, mac, &k, &iv, &m).unwrap();
        let mut rx = Dir::new(HSC_CIPHER_AES128_CTR, mac, &k, &iv, &m).unwrap();
        let mut wire = vec![0u8; tx.sealed_len(100).unwrap()];
        tx.seal(1, &[0x41; 100], &mut wire).unwrap();
        assert!(rx.open_len(&wire).is_ok());
        for bit in 0..32 {
            let mut w = wire.clone();
            w[bit / 8] ^= 1 << (bit % 8);
            let mut out = vec![0u8; w.len()];
            let r = rx.open(1, &w, &mut out);
            assert!(
                matches!(r, Err(Error::Arg | Error::Packet | Error::Mac)),
                "bit {bit}: {r:?}"
            );
        }
        let mut out = vec![0u8; wire.len()];
        assert_eq!(
            rx.open(1, &wire, &mut out),
            Ok(100),
            "state unchanged by the failures"
        );
    }
}

// ---- Key exchange ---------------------------------------------------------------------------

/// mlkem768x25519-sha256 recomputed independently from aws-lc-rs primitives (draft-ietf-sshm-
/// mlkem-hybrid-kex: C_INIT = ek || X25519 pub, S_REPLY = ct || X25519 pub, K = string(SHA-256(
/// K_pq || K_cl))), then a tampered ciphertext: ML-KEM implicit rejection must give Ok with a
/// different, deterministic H (no error oracle), not HSC_ERR_PEER_KEY.
#[test]
fn hybrid_combiner_and_implicit_rejection() {
    // Kex::with_keys needs a raw dk (aws-lc-rs exposes none for a generated key): take one from
    // the pinned ACVP fixture.
    let d = common::json("acvp/ML-KEM-encapDecap-FIPS203/internalProjection.json");
    let dk_hex = d["testGroups"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|g| g["parameterSet"] == "ML-KEM-768" && g["function"] == "decapsulation")
        .flat_map(|g| g["tests"].as_array().unwrap().iter())
        .find_map(|t| t["dk"].as_str())
        .or_else(|| {
            d["testGroups"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|g| g["parameterSet"] == "ML-KEM-768")
                .find_map(|g| g["dk"].as_str())
        })
        .expect("an ML-KEM-768 dk in the ACVP fixture");
    let dk = common::hex(dk_hex);
    let x_scalar = [0x42u8; 32];
    let mut private = dk.clone();
    private.extend_from_slice(&x_scalar);
    let new = || Kex::with_keys(HSC_KEX_MLKEM768_X25519_SHA256, &private).unwrap();
    let (mut kex, c_init) = new();
    assert_eq!(c_init.len(), 1216);
    let (ek, c_x) = c_init.split_at(1184);

    // Server side.
    let (ct, k_pq) = EncapsulationKey::new(&ML_KEM_768, ek)
        .unwrap()
        .encapsulate()
        .unwrap();
    let s_x = PrivateKey::generate(&X25519).unwrap();
    let s_x_pub = s_x.compute_public_key().unwrap();
    let k_cl = agreement::agree(&s_x, UnparsedPublicKey::new(&X25519, c_x), (), |s| {
        Ok(s.to_vec())
    })
    .unwrap();
    let mut reply = ct.as_ref().to_vec();
    reply.extend_from_slice(s_x_pub.as_ref());
    assert_eq!(reply.len(), 1120);

    let prefix = b"V_C V_S I_C I_S K_S Q_C Q_S";
    let k = digest::digest(&SHA256, &[k_pq.as_ref(), &k_cl[..]].concat());
    let mut k_enc = (32u32).to_be_bytes().to_vec();
    k_enc.extend_from_slice(k.as_ref());
    let want = digest::digest(&SHA256, &[&prefix[..], &k_enc].concat());
    assert_eq!(kex.finish(&reply, prefix).unwrap(), want.as_ref());

    let mut bad = reply.clone();
    bad[5] ^= 0x01; // inside the ML-KEM ciphertext
    let (mut k1, _) = new();
    let (mut k2, _) = new();
    let h1 = k1
        .finish(&bad, prefix)
        .expect("implicit rejection is not an error");
    let h2 = k2.finish(&bad, prefix).unwrap();
    assert_ne!(h1, want.as_ref());
    assert_eq!(h1, h2, "implicit rejection is deterministic for one dk");
}

/// OpenSSH refuses a DH public value with fewer than 4 bits set (openssh-portable dh.c:274,
/// dh_pub_is_valid: "if g==2 and bits_set==1 then computing log_g(dh_pub) is trivial").
/// helix_ssh_crypto accepts f = 2^1000. Not exploitable against the client (the server is the
/// one choosing f, and the host signature covers it), but it is an OpenSSH-parity gap in D6.
#[test]
fn repro_dh_low_hamming_weight_f_is_accepted() {
    let (mut kex, _e) = Kex::new(HSC_KEX_DH_G14_SHA256).unwrap();
    let mut f = vec![0u8; 126];
    f[0] = 0x01; // 2^1000
    assert_eq!(
        kex.finish(&f, b"p").err(),
        Some(Error::PeerKey),
        "OpenSSH parity: bits_set < 4"
    );
}

/// DH: f with a 257th leading zero byte equal to p-1 (out of range) and the two-party agreement
/// with an independently keyed server through the public Dh API.
#[test]
fn dh_more_edges() {
    let (mut kex, e) = Kex::new(HSC_KEX_DH_G14_SHA256).unwrap();
    let (server, f) =
        Dh::with_private(&[0x33; 256]).unwrap_or_else(|_| Dh::with_private(&[0x33; 255]).unwrap());
    let z = server.compute(&e).unwrap();
    assert_eq!(z.len(), 256);
    // p - 1 with a leading zero (257 bytes): refused.
    let (mut k2, _) = Kex::new(HSC_KEX_DH_G14_SHA256).unwrap();
    let mut pm1 = vec![0u8];
    pm1.extend_from_slice(&common::hex(concat!(
        "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DD",
        "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED",
        "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F",
        "83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B",
        "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA0510",
        "15728E5A8AACAA68FFFFFFFFFFFFFFFE"
    )));
    assert_eq!(pm1.len(), 257);
    assert_eq!(k2.finish(&pm1, b"p").err(), Some(Error::PeerKey));
    // Two-party: the client's H equals SHA-256(prefix || mpint(Z)).
    let h = kex.finish(&f, b"p").unwrap();
    let k = helix_ssh_crypto::kdf::mpint(&z);
    assert_eq!(
        h,
        digest::digest(&SHA256, &[&b"p"[..], &k].concat()).as_ref()
    );
}

/// ECDH: the "point at infinity" written as 0x04 || zeros, a P-384 point sent to a P-256 kex,
/// and a compressed point padded to the uncompressed length: all HSC_ERR_PEER_KEY.
#[test]
fn ecdh_hostile_points() {
    let (mut k, _) = Kex::new(HSC_KEX_ECDH_P256).unwrap();
    let mut inf = vec![0u8; 65];
    inf[0] = 4;
    assert_eq!(k.finish(&inf, b"").err(), Some(Error::PeerKey));
    let p384 = PrivateKey::generate(&agreement::ECDH_P384).unwrap();
    let q = p384.compute_public_key().unwrap();
    let (mut k, _) = Kex::new(HSC_KEX_ECDH_P256).unwrap();
    assert_eq!(k.finish(q.as_ref(), b"").err(), Some(Error::PeerKey));
    let p256 = PrivateKey::generate(&agreement::ECDH_P256).unwrap();
    let q = p256.compute_public_key().unwrap();
    let mut c = q.as_ref()[..33].to_vec();
    c[0] = 2 + (q.as_ref()[64] & 1);
    c.resize(65, 0);
    let (mut k, _) = Kex::new(HSC_KEX_ECDH_P256).unwrap();
    assert_eq!(k.finish(&c, b"").err(), Some(Error::PeerKey));
}

// ---- Keys and signing -----------------------------------------------------------------------

/// The builder's flagged gap (RSA-PSS-typed PKCS#8 "would probably import then fail at sign with
/// INTERNAL") does NOT reproduce: a key from `openssl genpkey -algorithm RSA-PSS` (OID
/// id-RSASSA-PSS) is refused at import with HSC_ERR_KEY. Kept as a regression test.
#[test]
fn rsa_pss_typed_key_is_refused_at_import() {
    assert_eq!(hsc_init(), HSC_OK);
    let der = data("review_rsa_pss_2048.pk8.der");
    let mut key = null_mut();
    let r = hsc_key_import(HSC_SIG_RSA_SHA256, der.as_ptr(), der.len(), &mut key);
    assert_eq!(r, HSC_ERR_KEY);
    assert!(key.is_null());
}

/// Ed25519 PKCS#8 v2 whose embedded public key belongs to ANOTHER key: must be refused.
/// Signing with a mismatched public key is the classic Ed25519 key-recovery hazard.
#[test]
fn ed25519_v2_with_mismatched_public_key_is_refused() {
    let rng = SystemRandom::new();
    let a = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let b =
        Ed25519KeyPair::from_pkcs8(Ed25519KeyPair::generate_pkcs8(&rng).unwrap().as_ref()).unwrap();
    let mut doc = a.as_ref().to_vec();
    let n = doc.len();
    doc[n - 32..].copy_from_slice(b.public_key().as_ref());
    assert!(Key::import(HSC_SIG_ED25519, &doc).is_err());
    // Control: the untouched document imports.
    assert!(Key::import(HSC_SIG_ED25519, a.as_ref()).is_ok());
}

/// ECDSA P-256 PKCS#8 whose optional public key is another key's point: must be refused.
#[test]
fn ecdsa_pkcs8_with_mismatched_public_key_is_refused() {
    let rng = SystemRandom::new();
    let alg = &signature::ECDSA_P256_SHA256_FIXED_SIGNING;
    let a = EcdsaKeyPair::generate_pkcs8(alg, &rng).unwrap();
    let b = EcdsaKeyPair::from_pkcs8(
        alg,
        EcdsaKeyPair::generate_pkcs8(alg, &rng).unwrap().as_ref(),
    )
    .unwrap();
    let mut doc = a.as_ref().to_vec();
    let n = doc.len();
    assert_eq!(doc[n - 65], 4, "public point at the end of the document");
    doc[n - 65..].copy_from_slice(b.public_key().as_ref());
    assert_eq!(
        Key::import(HSC_SIG_ECDSA_P256, &doc).err(),
        Some(Error::Key)
    );
    assert!(Key::import(HSC_SIG_ECDSA_P256, a.as_ref()).is_ok());
}

/// Header: "malformed PKCS#8 -> HSC_ERR_KEY". A valid document followed by trailing bytes is not
/// valid DER, yet it imports for every algorithm (aws-lc-rs parses the first element and ignores
/// the rest). Low impact (the bytes are the user's own key file), but the contract says KEY.
#[test]
fn repro_pkcs8_trailing_bytes_are_accepted() {
    let rng = SystemRandom::new();
    let a = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let mut t = a.as_ref().to_vec();
    t.push(0);
    let ed = Key::import(HSC_SIG_ED25519, &t).err();
    let alg = &signature::ECDSA_P256_SHA256_FIXED_SIGNING;
    let mut e = EcdsaKeyPair::generate_pkcs8(alg, &rng)
        .unwrap()
        .as_ref()
        .to_vec();
    e.extend_from_slice(&[0xde, 0xad]);
    let ec = Key::import(HSC_SIG_ECDSA_P256, &e).err();
    let mut r = data("rsa_8192.pk8.der");
    r.push(0);
    let rsa = Key::import(HSC_SIG_RSA_SHA256, &r).err();
    assert_eq!(
        (ed, ec, rsa),
        (Some(Error::Key), Some(Error::Key), Some(Error::Key))
    );
}

/// A truncated document is refused (control for the test above).
#[test]
fn pkcs8_truncated_is_a_key_error() {
    let rng = SystemRandom::new();
    let a = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let s = &a.as_ref()[..a.as_ref().len() - 1];
    assert_eq!(Key::import(HSC_SIG_ED25519, s).err(), Some(Error::Key));
}

/// ECDSA r || s: a signature with r = 0 and one with s = n (the group order) do not verify, and a
/// high-s signature (n - s) DOES verify (SSH has no low-s rule; this matches OpenSSH).
#[test]
fn ecdsa_verify_edges() {
    let rng = SystemRandom::new();
    let alg = &signature::ECDSA_P256_SHA256_FIXED_SIGNING;
    let kp = EcdsaKeyPair::from_pkcs8(
        alg,
        EcdsaKeyPair::generate_pkcs8(alg, &rng).unwrap().as_ref(),
    )
    .unwrap();
    let sig = kp.sign(&rng, b"msg").unwrap();
    let sig = sig.as_ref();
    let public = kp.public_key().as_ref();
    assert_eq!(
        helix_ssh_crypto::sig::verify(HSC_SIG_ECDSA_P256, public, sig, b"msg"),
        Ok(())
    );
    let n = common::hex("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551");
    let mut r0 = sig.to_vec();
    r0[..32].fill(0);
    assert_eq!(
        helix_ssh_crypto::sig::verify(HSC_SIG_ECDSA_P256, public, &r0, b"msg"),
        Err(Error::Sig)
    );
    let mut sn = sig.to_vec();
    sn[32..].copy_from_slice(&n);
    assert_eq!(
        helix_ssh_crypto::sig::verify(HSC_SIG_ECDSA_P256, public, &sn, b"msg"),
        Err(Error::Sig)
    );
    // high s: n - s
    let s = &sig[32..];
    let mut hs = vec![0u8; 32];
    let mut borrow = 0i16;
    for i in (0..32).rev() {
        let v = n[i] as i16 - s[i] as i16 - borrow;
        borrow = if v < 0 { 1 } else { 0 };
        hs[i] = (v + 256 * borrow) as u8;
    }
    let mut high = sig[..32].to_vec();
    high.extend_from_slice(&hs);
    assert_eq!(
        helix_ssh_crypto::sig::verify(HSC_SIG_ECDSA_P256, public, &high, b"msg"),
        Ok(())
    );
}
