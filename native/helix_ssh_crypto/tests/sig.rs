//! Host-key verification (Ed25519, ECDSA fixed r||s) and user-key import/sign (PKCS#8).

mod common;

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{
    self, EcdsaKeyPair, Ed25519KeyPair, KeyPair, RsaKeyPair, UnparsedPublicKey,
};
use common::{hx, json};
use helix_ssh_crypto::consts::*;
use helix_ssh_crypto::error::Error;
use helix_ssh_crypto::ffi::*;
use helix_ssh_crypto::sig::{Key, verify};
use std::ptr::null_mut;

/// Unsigned big-endian value left-padded to `n` bytes; None when it does not fit.
fn pad(b: &[u8], n: usize) -> Option<Vec<u8>> {
    let first = b.iter().position(|&x| x != 0).unwrap_or(b.len());
    let b = &b[first..];
    (b.len() <= n).then(|| [vec![0u8; n - b.len()], b.to_vec()].concat())
}

fn data(name: &str) -> Vec<u8> {
    std::fs::read(format!("{}/tests/data/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap()
}

const ECDSA: [(u32, &str, &str, usize); 3] = [
    (HSC_SIG_ECDSA_P256, "P-256", "SHA2-256", 32),
    (HSC_SIG_ECDSA_P384, "P-384", "SHA2-384", 48),
    (HSC_SIG_ECDSA_P521, "P-521", "SHA2-512", 66),
];

fn signing(alg: u32) -> &'static signature::EcdsaSigningAlgorithm {
    match alg {
        HSC_SIG_ECDSA_P256 => &signature::ECDSA_P256_SHA256_FIXED_SIGNING,
        HSC_SIG_ECDSA_P384 => &signature::ECDSA_P384_SHA384_FIXED_SIGNING,
        _ => &signature::ECDSA_P521_SHA512_FIXED_SIGNING,
    }
}

#[test]
fn acvp_eddsa_sigver() {
    let d = json("acvp/EDDSA-SigVer-1.0/internalProjection.json");
    let mut n = 0;
    for g in d["testGroups"].as_array().unwrap() {
        if g["curve"] != "ED-25519" || g["preHash"] != false {
            continue;
        }
        for t in g["tests"].as_array().unwrap() {
            let r = verify(
                HSC_SIG_ED25519,
                &hx(t, "q"),
                &hx(t, "signature"),
                &hx(t, "message"),
            );
            if t["testPassed"] == true {
                assert_eq!(r, Ok(()), "tcId {}", t["tcId"]);
            } else {
                assert_eq!(r, Err(Error::Sig), "tcId {}", t["tcId"]);
            }
            n += 1;
        }
    }
    assert!(n >= 5, "only {n} cases"); // the projection holds 5 pure Ed25519 cases (1 valid)
}

fn ecdsa_case(
    alg: u32,
    len: usize,
    qx: &[u8],
    qy: &[u8],
    r: &[u8],
    s: &[u8],
    msg: &[u8],
) -> Result<(), Error> {
    let public = [vec![4u8], pad(qx, len).unwrap(), pad(qy, len).unwrap()].concat();
    match (pad(r, len), pad(s, len)) {
        (Some(r), Some(s)) => verify(alg, &public, &[r, s].concat(), msg),
        _ => Err(Error::Sig), // r or s longer than the order: unrepresentable in fixed form
    }
}

#[test]
fn acvp_ecdsa_sigver() {
    // This projection has P-256/SHA2-256 and P-521/SHA2-512, not P-384/SHA2-384 (SigGen covers that).
    let d = json("acvp/ECDSA-SigVer-FIPS186-5/internalProjection.json");
    let mut n = 0;
    for g in d["testGroups"].as_array().unwrap() {
        let Some(&(alg, _, _, len)) = ECDSA
            .iter()
            .find(|e| g["curve"] == e.1 && g["hashAlg"] == e.2)
        else {
            continue;
        };
        for t in g["tests"].as_array().unwrap() {
            let r = ecdsa_case(
                alg,
                len,
                &hx(t, "qx"),
                &hx(t, "qy"),
                &hx(t, "r"),
                &hx(t, "s"),
                &hx(t, "message"),
            );
            let want = if t["testPassed"] == true {
                Ok(())
            } else {
                Err(Error::Sig)
            };
            assert_eq!(r, want, "{} tcId {}", g["curve"], t["tcId"]);
            n += 1;
        }
    }
    assert!(n >= 10, "only {n} cases");
}

#[test]
fn acvp_ecdsa_siggen_verify_and_sign() {
    let d = json("acvp/ECDSA-SigGen-FIPS186-5/internalProjection.json");
    let mut n = 0;
    for g in d["testGroups"].as_array().unwrap() {
        let Some(&(alg, _, _, len)) = ECDSA
            .iter()
            .find(|e| g["curve"] == e.1 && g["hashAlg"] == e.2)
        else {
            continue;
        };
        if g.get("conformance").is_some() {
            continue; // SP 800-106 randomized hashing: not what SSH signs
        }
        let (dd, qx, qy) = (hx(g, "d"), hx(g, "qx"), hx(g, "qy"));
        let q = [vec![4u8], pad(&qx, len).unwrap(), pad(&qy, len).unwrap()].concat();
        let kp = EcdsaKeyPair::from_private_key_and_public_key(
            signing(alg),
            &pad(&dd, len).unwrap(),
            &q,
        )
        .unwrap();
        let key = Key::import(alg, kp.to_pkcs8v1().unwrap().as_ref()).unwrap();
        for t in g["tests"].as_array().unwrap() {
            let msg = hx(t, "message");
            assert_eq!(
                ecdsa_case(alg, len, &qx, &qy, &hx(t, "r"), &hx(t, "s"), &msg),
                Ok(()),
                "tcId {}",
                t["tcId"]
            );
            let sig = key.sign(&msg).unwrap();
            assert_eq!(sig.len(), 2 * len);
            assert_eq!(
                verify(alg, &q, &sig, &msg),
                Ok(()),
                "own signature, tcId {}",
                t["tcId"]
            );
            n += 1;
        }
    }
    assert!(n >= 10, "only {n} cases");
}

fn wycheproof_verify(file: &str, alg: u32, public: impl Fn(&serde_json::Value) -> Vec<u8>) {
    let d = json(&format!("wycheproof/testvectors_v1/{file}"));
    let (mut ok, mut bad) = (0, 0);
    for g in d["testGroups"].as_array().unwrap() {
        let pk = public(&g["publicKey"]);
        for t in g["tests"].as_array().unwrap() {
            let r = verify(alg, &pk, &hx(t, "sig"), &hx(t, "msg"));
            match t["result"].as_str().unwrap() {
                "valid" => {
                    assert_eq!(r, Ok(()), "{file} tcId {}", t["tcId"]);
                    ok += 1;
                }
                "invalid" => {
                    assert_eq!(r, Err(Error::Sig), "{file} tcId {}", t["tcId"]);
                    bad += 1;
                }
                _ => {}
            }
        }
    }
    assert!(ok > 5 && bad > 20, "{file}: ok {ok} invalid {bad}");
}

#[test]
fn wycheproof_ecdsa_p1363() {
    for (file, alg) in [
        ("ecdsa_secp256r1_sha256_p1363_test.json", HSC_SIG_ECDSA_P256),
        ("ecdsa_secp384r1_sha384_p1363_test.json", HSC_SIG_ECDSA_P384),
        ("ecdsa_secp521r1_sha512_p1363_test.json", HSC_SIG_ECDSA_P521),
    ] {
        wycheproof_verify(file, alg, |pk| hx(pk, "uncompressed"));
    }
}

#[test]
fn wycheproof_ed25519() {
    wycheproof_verify("ed25519_test.json", HSC_SIG_ED25519, |pk| hx(pk, "pk"));
}

#[test]
fn verify_input_shapes() {
    let rng = SystemRandom::new();
    let ed = Ed25519KeyPair::generate().unwrap();
    let (pk, sig) = (
        ed.public_key().as_ref().to_vec(),
        ed.sign(b"m").as_ref().to_vec(),
    );
    assert_eq!(verify(HSC_SIG_ED25519, &pk, &sig, b"m"), Ok(()));
    assert_eq!(verify(HSC_SIG_ED25519, &pk, &sig, b"n"), Err(Error::Sig));
    assert_eq!(
        verify(HSC_SIG_ED25519, &pk[..31], &sig, b"m"),
        Err(Error::Sig)
    );
    assert_eq!(
        verify(HSC_SIG_ED25519, &pk, &sig[..63], b"m"),
        Err(Error::Sig)
    );
    let p8 =
        EcdsaKeyPair::generate_pkcs8(&signature::ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
    let kp =
        EcdsaKeyPair::from_pkcs8(&signature::ECDSA_P256_SHA256_FIXED_SIGNING, p8.as_ref()).unwrap();
    let (q, sig) = (
        kp.public_key().as_ref().to_vec(),
        kp.sign(&rng, b"m").unwrap().as_ref().to_vec(),
    );
    assert_eq!(verify(HSC_SIG_ECDSA_P256, &q, &sig, b"m"), Ok(()));
    let mut compressed = vec![2 + (q[64] & 1)];
    compressed.extend_from_slice(&q[1..33]);
    assert_eq!(
        verify(HSC_SIG_ECDSA_P256, &compressed, &sig, b"m"),
        Err(Error::Sig),
        "compressed point"
    );
    assert_eq!(
        verify(HSC_SIG_ECDSA_P256, &q, &sig[..63], b"m"),
        Err(Error::Sig)
    );
    assert_eq!(
        verify(HSC_SIG_ECDSA_P384, &q, &sig, b"m"),
        Err(Error::Sig),
        "wrong curve"
    );
    assert_eq!(
        verify(HSC_SIG_RSA_SHA256, &q, &sig, b"m"),
        Err(Error::Arg),
        "no RSA verify (D7)"
    );
    assert_eq!(verify(99, &q, &sig, b"m"), Err(Error::Arg));
}

#[test]
fn wycheproof_rsa_sig_gen() {
    for bits in [2048, 3072, 4096] {
        let d = json(&format!(
            "wycheproof/testvectors_v1/rsa_pkcs1_{bits}_sig_gen_test.json"
        ));
        let mut n = 0;
        for g in d["testGroups"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|g| g["sha"] == "SHA-256")
        {
            let key = Key::import(HSC_SIG_RSA_SHA256, &hx(g, "privateKeyPkcs8")).unwrap();
            for t in g["tests"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|t| t["result"] == "valid")
            {
                assert_eq!(
                    key.sign(&hx(t, "msg")).unwrap(),
                    hx(t, "sig"),
                    "{bits} tcId {}",
                    t["tcId"]
                );
                n += 1;
            }
        }
        assert!(n >= 5, "{bits}: only {n} cases");
    }
    let d = json("wycheproof/testvectors_v1/rsa_pkcs1_1024_sig_gen_test.json");
    for g in d["testGroups"].as_array().unwrap() {
        assert_eq!(
            Key::import(HSC_SIG_RSA_SHA256, &hx(g, "privateKeyPkcs8")).err(),
            Some(Error::KeyWeak),
            "1024-bit"
        );
    }
}

#[test]
fn rsa_size_edges() {
    assert_eq!(
        Key::import(HSC_SIG_RSA_SHA256, &data("rsa_2047.pk8.der")).err(),
        Some(Error::KeyWeak),
        "2047"
    );
    let d = json("wycheproof/testvectors_v1/rsa_pkcs1_2048_sig_gen_test.json");
    assert!(
        Key::import(
            HSC_SIG_RSA_SHA256,
            &hx(&d["testGroups"][0], "privateKeyPkcs8")
        )
        .is_ok(),
        "2048"
    );
    let p8 = data("rsa_8192.pk8.der");
    let sig = Key::import(HSC_SIG_RSA_SHA256, &p8)
        .unwrap()
        .sign(b"m")
        .unwrap();
    assert_eq!(
        sig.len(),
        HSC_SIG_MAX,
        "8192-bit signature fills HSC_SIG_MAX"
    );
    let public = RsaKeyPair::from_pkcs8(&p8)
        .unwrap()
        .public_key()
        .as_ref()
        .to_vec();
    UnparsedPublicKey::new(&signature::RSA_PKCS1_2048_8192_SHA256, public)
        .verify(b"m", &sig)
        .unwrap();
    assert_eq!(
        Key::import(HSC_SIG_RSA_SHA256, &data("rsa_8194.pk8.der")).err(),
        Some(Error::Key),
        "8194"
    );
}

#[test]
fn import_errors() {
    let rng = SystemRandom::new();
    let ed = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let p256 =
        EcdsaKeyPair::generate_pkcs8(&signature::ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
    let rsa = data("rsa_8192.pk8.der");
    assert_eq!(
        Key::import(HSC_SIG_ED25519, b"not der").err(),
        Some(Error::Key)
    );
    assert_eq!(Key::import(HSC_SIG_ED25519, &[]).err(), Some(Error::Key));
    assert_eq!(
        Key::import(HSC_SIG_ECDSA_P256, ed.as_ref()).err(),
        Some(Error::Key),
        "ed25519 as P-256"
    );
    assert_eq!(
        Key::import(HSC_SIG_ECDSA_P384, p256.as_ref()).err(),
        Some(Error::Key),
        "P-256 as P-384"
    );
    assert_eq!(
        Key::import(HSC_SIG_ED25519, &rsa).err(),
        Some(Error::Key),
        "RSA as ed25519"
    );
    assert_eq!(
        Key::import(HSC_SIG_RSA_SHA256, p256.as_ref()).err(),
        Some(Error::Key),
        "P-256 as RSA"
    );
    assert_eq!(Key::import(99, ed.as_ref()).err(), Some(Error::Arg));
}

#[test]
fn sign_roundtrip_every_alg() {
    let rng = SystemRandom::new();
    let ed8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap(); // RFC 5958 v2
    let ed = Ed25519KeyPair::from_pkcs8(ed8.as_ref()).unwrap();
    let sig = Key::import(HSC_SIG_ED25519, ed8.as_ref())
        .unwrap()
        .sign(b"msg")
        .unwrap();
    assert_eq!(sig, ed.sign(b"msg").as_ref(), "Ed25519 is deterministic");
    let v1 = ed.to_pkcs8v1().unwrap(); // RFC 5208 v1
    assert_eq!(
        Key::import(HSC_SIG_ED25519, v1.as_ref())
            .unwrap()
            .sign(b"msg")
            .unwrap(),
        sig,
        "v1 import"
    );
    for (alg, _, _, len) in ECDSA {
        let p8 = EcdsaKeyPair::generate_pkcs8(signing(alg), &rng).unwrap();
        let q = EcdsaKeyPair::from_pkcs8(signing(alg), p8.as_ref())
            .unwrap()
            .public_key()
            .as_ref()
            .to_vec();
        let sig = Key::import(alg, p8.as_ref()).unwrap().sign(b"msg").unwrap();
        assert_eq!(sig.len(), 2 * len);
        assert_eq!(verify(alg, &q, &sig, b"msg"), Ok(()));
    }
}

#[test]
fn ffi_import_sign_verify() {
    assert_eq!(hsc_init(), HSC_OK);
    let rng = SystemRandom::new();
    let p8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let pk = Ed25519KeyPair::from_pkcs8(p8.as_ref())
        .unwrap()
        .public_key()
        .as_ref()
        .to_vec();
    let mut key = null_mut();
    assert_eq!(
        hsc_key_import(
            HSC_SIG_ED25519,
            p8.as_ref().as_ptr(),
            p8.as_ref().len(),
            &mut key
        ),
        HSC_OK
    );
    let (mut sig, mut n) = ([0u8; HSC_SIG_MAX], 0usize);
    assert_eq!(
        hsc_key_sign(key, b"m".as_ptr(), 1, sig.as_mut_ptr(), 63, &mut n),
        HSC_ERR_ARG,
        "cap too small"
    );
    assert_eq!(
        hsc_key_sign(key, b"m".as_ptr(), 1, sig.as_mut_ptr(), sig.len(), &mut n),
        HSC_OK
    );
    assert_eq!(n, 64);
    assert_eq!(
        hsc_verify(
            HSC_SIG_ED25519,
            pk.as_ptr(),
            pk.len(),
            sig.as_ptr(),
            n,
            b"m".as_ptr(),
            1
        ),
        HSC_OK
    );
    assert_eq!(
        hsc_verify(
            HSC_SIG_ED25519,
            pk.as_ptr(),
            pk.len(),
            sig.as_ptr(),
            n,
            b"x".as_ptr(),
            1
        ),
        HSC_ERR_SIG
    );
    assert_eq!(
        hsc_verify(
            HSC_SIG_RSA_SHA256,
            pk.as_ptr(),
            pk.len(),
            sig.as_ptr(),
            n,
            b"m".as_ptr(),
            1
        ),
        HSC_ERR_ARG
    );
    hsc_key_free(key);
    hsc_key_free(null_mut());
    let weak = data("rsa_2047.pk8.der");
    assert_eq!(
        hsc_key_import(HSC_SIG_RSA_SHA256, weak.as_ptr(), weak.len(), &mut key),
        HSC_ERR_KEY_WEAK
    );
}
