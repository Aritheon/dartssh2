//! `hsc_init`: one known-answer test per primitive, once per process (spec §5.6). Any failure
//! leaves the library unusable for the life of the process (fail closed).
#![forbid(unsafe_code)]

use crate::consts::{HSC_SIG_ECDSA_P256, HSC_SIG_ED25519, HSC_SIG_RSA_SHA256};
use crate::error::Error;
use crate::guard::boundary;
use crate::sym::{self, Ctr};
use aws_lc_rs::{agreement, digest, hmac, kem};
use std::sync::OnceLock;
use zeroize::Zeroizing;

static VERDICT: OnceLock<Result<(), Error>> = OnceLock::new();

type Kat = fn() -> Result<(), Error>;

/// Every KAT `hsc_init` runs, in order. `init_covers_every_primitive` maps each header algorithm
/// to the entries it needs.
pub const KATS: &[(&str, Kat)] = &[
    ("aes128-ctr", || {
        kat_ctr(
            "2b7e151628aed2a6abf7158809cf4f3c",
            "874d6191b620e3261bef6864990db6ce",
        )
    }),
    ("aes256-ctr", || {
        kat_ctr(
            "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4",
            "601ec313775789a5b7a7f504bbf3d228",
        )
    }),
    ("hmac-sha256", || {
        kat_hmac(
            hmac::HMAC_SHA256,
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
        )
    }),
    ("hmac-sha512", || {
        kat_hmac(
            hmac::HMAC_SHA512,
            "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea2505549758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737",
        )
    }),
    ("sha256", || {
        kat_sha(
            &digest::SHA256,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        )
    }),
    ("sha384", || {
        kat_sha(
            &digest::SHA384,
            "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7",
        )
    }),
    ("sha512", || {
        kat_sha(
            &digest::SHA512,
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
        )
    }),
    // RFC 7748 §5.2, first vector.
    ("x25519", || {
        kat_agree(
            &agreement::X25519,
            "a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4",
            "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c",
            "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552",
        )
    }),
    // Wycheproof ecdh_secp{256,384,521}r1_ecpoint_test.json tcId 1 (each curve has its own field code).
    ("ecdh-p256", || {
        kat_agree(
            &agreement::ECDH_P256,
            "0612465c89a023ab17855b0a6bcebfd3febb53aef84138647b5352e02c10c346",
            "0462d5bd3372af75fe85a040715d0f502428e07046868b0bfdfa61d731afe44f26ac333a93a9e70a81cd5a95b5bf8d13990eb741c8c38872b4a07d275a014e30cf",
            "53020d908b0219328b658b525f26780e3ae12bcd952bb25a93bc0895e1714285",
        )
    }),
    ("ecdh-p384", || {
        kat_agree(
            &agreement::ECDH_P384,
            "766e61425b2da9f846c09fc3564b93a6f8603b7392c785165bf20da948c49fd1fb1dee4edd64356b9f21c588b75dfd81",
            "04790a6e059ef9a5940163183d4a7809135d29791643fc43a2f17ee8bf677ab84f791b64a6be15969ffa012dd9185d8796d9b954baa8a75e82df711b3b56eadff6b0f668c3b26b4b1aeb308a1fcc1c680d329a6705025f1c98a0b5e5bfcb163caa",
            "6461defb95d996b24296f5a1832b34db05ed031114fbe7d98d098f93859866e4de1e229da71fef0c77fe49b249190135",
        )
    }),
    ("ecdh-p521", || {
        kat_agree(
            &agreement::ECDH_P521,
            "01939982b529596ce77a94bc6efd03e92c21a849eb4f87b8f619d506efc9bb22e7c61640c90d598f795b64566dc6df43992ae34a1341d458574440a7371f611c7dcd",
            "040064da3e94733db536a74a0d8a5cb2265a31c54a1da6529a198377fbd38575d9d79769ca2bdf2d4c972642926d444891a652e7f492337251adf1613cf3077999b5ce00e04ad19cf9fd4722b0c824c069f70c3c0e7ebc5288940dfa92422152ae4a4f79183ced375afb54db1409ddf338b85bb6dbfc5950163346bb63a90a70c5aba098f7",
            "01f1e410f2c6262bce6879a3f46dfb7dd11d30eeee9ab49852102e1892201dd10f27266c2cf7cbccc7f6885099043dad80ff57f0df96acf283fb090de53df95f7d87",
        )
    }),
    ("mlkem768", kat_mlkem),
    ("dh-group14", kat_dh),
    // RFC 8032 §7.1 TEST 1 (empty message).
    ("ed25519", || {
        kat_verify(
            HSC_SIG_ED25519,
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
            "",
        )
    }),
    // Wycheproof ecdsa_secp256r1_sha256_p1363_test.json tcId 1.
    ("ecdsa-p256", || {
        kat_verify(
            HSC_SIG_ECDSA_P256,
            "042927b10512bae3eddcfe467828128bad2903269919f7086069c8c4df6c732838c7787964eaac00e5921fb1498a60f4606766b3d9685001558d1a974e7341513e",
            "2ba3a8be6b94d5ec80a6d9d1190a436effe50d85a1eee859b8cc6af9bd5c2e184cd60b855d442f5b3c7b11eb6c4e0ae7525fe710fab9aa7c77a67f79e6fadd76",
            "313233343030",
        )
    }),
    ("rsa-sha256", kat_rsa),
];

pub fn init() -> Result<(), Error> {
    *VERDICT.get_or_init(|| boundary(run_kats).map_err(|_| Error::Internal))
}

/// `Ok` only once `init` has succeeded in this process.
pub fn ready() -> Result<(), Error> {
    match VERDICT.get() {
        Some(Ok(())) => Ok(()),
        _ => Err(Error::NotReady),
    }
}

pub(crate) fn unhex(s: &str) -> Result<Vec<u8>, Error> {
    let b = s.as_bytes();
    if !b.len().is_multiple_of(2) {
        return Err(Error::Internal);
    }
    b.chunks(2)
        .map(|c| {
            let s = std::str::from_utf8(c).map_err(|_| Error::Internal)?;
            u8::from_str_radix(s, 16).map_err(|_| Error::Internal)
        })
        .collect()
}

fn expect(got: &[u8], want_hex: &str) -> Result<(), Error> {
    if got == unhex(want_hex)?.as_slice() {
        Ok(())
    } else {
        Err(Error::Internal)
    }
}

fn kat_ctr(key: &str, want: &str) -> Result<(), Error> {
    // NIST SP 800-38A F.5.1 / F.5.5, first block.
    let ctr = Ctr::new(&unhex(key)?)?;
    let iv = u128::from_be_bytes(
        unhex("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff")?
            .try_into()
            .map_err(|_| Error::Internal)?,
    );
    let mut buf = unhex("6bc1bee22e409f96e93d7e117393172a")?;
    ctr.apply(iv, &mut buf)?;
    expect(&buf, want)
}

fn kat_hmac(alg: hmac::Algorithm, want: &str) -> Result<(), Error> {
    // RFC 4231 test case 2.
    let key = hmac::Key::new(alg, b"Jefe");
    let mut out = vec![0u8; alg.digest_algorithm().output_len()];
    sym::hmac_parts(&key, &[b"what do ya ", b"want for nothing?"], &mut out)?;
    expect(&out, want)
}

fn kat_sha(alg: &'static digest::Algorithm, want: &str) -> Result<(), Error> {
    // FIPS 180-2 "abc".
    expect(digest::digest(alg, b"abc").as_ref(), want)
}

fn run_kats() -> Result<(), Error> {
    KATS.iter().try_for_each(|(_, kat)| kat())
}

fn kat_agree(
    alg: &'static agreement::Algorithm,
    private: &str,
    peer: &str,
    want: &str,
) -> Result<(), Error> {
    let k = agreement::PrivateKey::from_private_key(alg, &unhex(private)?)
        .map_err(|_| Error::Internal)?;
    let peer = agreement::UnparsedPublicKey::new(alg, unhex(peer)?);
    let shared = agreement::agree(&k, peer, Error::Internal, |s| {
        Ok(Zeroizing::new(s.to_vec()))
    })?;
    expect(&shared, want)
}

/// ML-KEM-768 keygen -> encaps -> decaps consistency (spec §5.6).
fn kat_mlkem() -> Result<(), Error> {
    let dk = kem::DecapsulationKey::generate(&kem::ML_KEM_768)?;
    let (ct, k1) = dk.encapsulation_key()?.encapsulate()?;
    let k2 = dk.decapsulate(ct)?;
    if sym::ct_eq(k1.as_ref(), k2.as_ref()) {
        Ok(())
    } else {
        Err(Error::Internal)
    }
}

/// Fixed exponent x = 0x5a * 32, f = e; expected hashes from Python `pow` with the RFC 3526 prime.
fn kat_dh() -> Result<(), Error> {
    let (dh, e) = crate::dh::Dh::with_private(&[0x5a; 32])?;
    expect(
        digest::digest(&digest::SHA256, &e).as_ref(),
        "f82560261814bc7629692aa8c98d9a822bba2401a69779100d8c3c353ad5947e",
    )?;
    let z = dh.compute(&e)?;
    expect(
        digest::digest(&digest::SHA256, &z).as_ref(),
        "cd35907a338171d82587c3b0d4dca327c3058f07b705cdf76e8c0083ed48724f",
    )
}

fn kat_verify(alg: u32, public: &str, signature: &str, msg: &str) -> Result<(), Error> {
    crate::sig::verify(alg, &unhex(public)?, &unhex(signature)?, &unhex(msg)?)
        .map_err(|_| Error::Internal)
}

/// PKCS#1 v1.5 is deterministic: Wycheproof rsa_pkcs1_2048_sig_gen_test.json, first SHA-256
/// group's key, tcId 81 (empty message); expected SHA-256 of the signature.
fn kat_rsa() -> Result<(), Error> {
    let key = crate::sig::Key::import(HSC_SIG_RSA_SHA256, include_bytes!("kat_rsa2048.pk8.der"))?;
    expect(
        digest::digest(&digest::SHA256, &key.sign(b"")?).as_ref(),
        "16423823733ab2b7c4fdedfd3a509fd396b7ef5f166dd2fa7041a6a7cb3d3361",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kats_pass() {
        assert_eq!(run_kats(), Ok(()));
    }

    #[test]
    fn init_covers_every_primitive() {
        // Every algorithm id in the header, and the KATs that exercise its primitives.
        let need: &[(&str, &[&str])] = &[
            (
                "HSC_KEX_MLKEM768_X25519_SHA256",
                &["mlkem768", "x25519", "sha256"],
            ),
            ("HSC_KEX_CURVE25519_SHA256", &["x25519", "sha256"]),
            ("HSC_KEX_ECDH_P256", &["ecdh-p256", "sha256"]),
            ("HSC_KEX_ECDH_P384", &["ecdh-p384", "sha384"]),
            ("HSC_KEX_ECDH_P521", &["ecdh-p521", "sha512"]),
            ("HSC_KEX_DH_G14_SHA256", &["dh-group14", "sha256"]),
            ("HSC_CIPHER_AES128_CTR", &["aes128-ctr"]),
            ("HSC_CIPHER_AES256_CTR", &["aes256-ctr"]),
            ("HSC_MAC_HMAC_SHA256", &["hmac-sha256"]),
            ("HSC_MAC_HMAC_SHA512", &["hmac-sha512"]),
            ("HSC_MAC_HMAC_SHA256_ETM", &["hmac-sha256"]),
            ("HSC_MAC_HMAC_SHA512_ETM", &["hmac-sha512"]),
            ("HSC_SIG_ED25519", &["ed25519"]),
            ("HSC_SIG_ECDSA_P256", &["ecdsa-p256"]),
            ("HSC_SIG_ECDSA_P384", &["ecdsa-p256", "ecdh-p384", "sha384"]),
            ("HSC_SIG_ECDSA_P521", &["ecdsa-p256", "ecdh-p521", "sha512"]),
            ("HSC_SIG_RSA_SHA256", &["rsa-sha256"]),
        ];
        let names: Vec<&str> = KATS.iter().map(|k| k.0).collect();
        for (id, _) in crate::consts::ALL {
            if ["HSC_KEX_", "HSC_CIPHER_", "HSC_MAC_", "HSC_SIG_"]
                .iter()
                .any(|p| id.starts_with(p))
                && !id.ends_with("_MAX")
            {
                let kats = need.iter().find(|n| n.0 == *id);
                assert!(kats.is_some(), "{id} has no KAT mapping");
                for k in kats.into_iter().flat_map(|n| n.1.iter()) {
                    assert!(names.contains(k), "{id} needs KAT {k}");
                }
            }
        }
        for (name, kat) in KATS {
            assert_eq!(kat(), Ok(()), "{name}");
        }
    }

    #[test]
    fn a_wrong_answer_fails_closed() {
        assert_eq!(expect(b"\x00", "01"), Err(Error::Internal));
    }
}
