//! Key exchange and key derivation.

mod common;

use aws_lc_rs::agreement::{self, PrivateKey, UnparsedPublicKey, X25519};
use aws_lc_rs::digest::{self, SHA256, SHA384, SHA512};
use aws_lc_rs::kem::{EncapsulationKey, ML_KEM_768};
use common::{hex, hx, json};
use helix_ssh_crypto::consts::*;
use helix_ssh_crypto::error::Error;
use helix_ssh_crypto::kdf::{derive_key, mpint, string};
use helix_ssh_crypto::kex::Kex;
use helix_ssh_crypto::packet::Dir;

const PREFIX: &[u8] = b"\x00\x00\x00\x07SSH-2.0 prefix bytes stand-in";

fn h_of(alg: &'static digest::Algorithm, k_enc: &[u8]) -> Vec<u8> {
    let mut c = digest::Context::new(alg);
    c.update(PREFIX);
    c.update(k_enc);
    c.finish().as_ref().to_vec()
}

fn finish_with(alg: u32, private: &[u8], server_pub: &[u8]) -> Result<Vec<u8>, Error> {
    let (mut k, _) = Kex::with_keys(alg, private)?;
    k.finish(server_pub, PREFIX)
}

#[test]
fn mpint_encoding() {
    assert_eq!(&mpint(&[])[..], &[0, 0, 0, 0]);
    assert_eq!(&mpint(&[0, 0])[..], &[0, 0, 0, 0]);
    assert_eq!(&mpint(&[0, 0x7f])[..], &[0, 0, 0, 1, 0x7f]);
    assert_eq!(&mpint(&[0x80])[..], &[0, 0, 0, 2, 0, 0x80]);
    assert_eq!(&mpint(&[0, 0, 0x12, 0x34])[..], &[0, 0, 0, 2, 0x12, 0x34]);
    assert_eq!(&string(b"ab")[..], &[0, 0, 0, 2, b'a', b'b']);
}

#[test]
fn acvp_ssh_kdf() {
    let d = json("acvp/kdf-components-ssh-1.0/internalProjection.json");
    let mut n = 0;
    for g in d["testGroups"].as_array().unwrap() {
        let key_len = match g["cipher"].as_str().unwrap() {
            "AES-128" => 16,
            "AES-256" => 32,
            _ => continue,
        };
        let alg: &'static digest::Algorithm = match g["hashAlg"].as_str().unwrap() {
            "SHA2-256" => &SHA256,
            "SHA2-384" => &SHA384,
            "SHA2-512" => &SHA512,
            _ => continue,
        };
        for t in g["tests"].as_array().unwrap() {
            let (k, h, sid) = (hx(t, "k"), hx(t, "h"), hx(t, "sessionId"));
            let mac_len = alg.output_len();
            for (letter, len, field) in [
                (b'A', 16, "initialIvClient"),
                (b'B', 16, "initialIvServer"),
                (b'C', key_len, "encryptionKeyClient"),
                (b'D', key_len, "encryptionKeyServer"),
                (b'E', mac_len, "integrityKeyClient"),
                (b'F', mac_len, "integrityKeyServer"),
            ] {
                assert_eq!(
                    &derive_key(alg, &k, &h, letter, &sid, len)[..],
                    &hx(t, field)[..],
                    "tcId {} {field}",
                    t["tcId"]
                );
            }
            n += 1;
        }
    }
    assert!(n >= 30, "only {n} SSH KDF cases ran");
}

#[test]
fn kdf_key_extension() {
    // SHA-256 kex with an HMAC-SHA-512 key (64 bytes) needs K2 = HASH(K || H || K1).
    let (k, h, sid) = (mpint(&[0x5a; 32]), vec![1u8; 32], vec![2u8; 32]);
    let k1 = digest::digest(&SHA256, &[&k[..], &h, b"E", &sid].concat());
    let k2 = digest::digest(&SHA256, &[&k[..], &h, k1.as_ref()].concat());
    let want = [k1.as_ref(), k2.as_ref()].concat();
    assert_eq!(&derive_key(&SHA256, &k, &h, b'E', &sid, 64)[..], &want[..]);
    assert_eq!(
        &derive_key(&SHA256, &k, &h, b'E', &sid, 16)[..],
        &k1.as_ref()[..16]
    );
}

#[test]
fn rfc7748_x25519() {
    // §5.2 first vector, and §6.1 Alice/Bob.
    let cases = [
        (
            "a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4",
            "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c",
            "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552",
        ),
        (
            "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
            "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f",
            "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742",
        ),
    ];
    for (a, u, shared) in cases {
        let h = finish_with(HSC_KEX_CURVE25519_SHA256, &hex(a), &hex(u)).unwrap();
        assert_eq!(h, h_of(&SHA256, &mpint(&hex(shared))));
    }
    let (_, alice_pub) = Kex::with_keys(HSC_KEX_CURVE25519_SHA256, &hex(cases[1].0)).unwrap();
    assert_eq!(
        alice_pub,
        hex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
    );
}

#[test]
fn x25519_all_zero_and_bad_length_rejected() {
    let a = hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
    assert_eq!(
        finish_with(HSC_KEX_CURVE25519_SHA256, &a, &[0u8; 32]),
        Err(Error::PeerKey)
    );
    let mut one = [0u8; 32];
    one[0] = 1; // u = 1: low order, all-zero output
    assert_eq!(
        finish_with(HSC_KEX_CURVE25519_SHA256, &a, &one),
        Err(Error::PeerKey)
    );
    assert_eq!(
        finish_with(HSC_KEX_CURVE25519_SHA256, &a, &[9u8; 31]),
        Err(Error::PeerKey)
    );
    assert_eq!(
        finish_with(HSC_KEX_CURVE25519_SHA256, &a, &[9u8; 33]),
        Err(Error::PeerKey)
    );
}

#[test]
fn wycheproof_x25519() {
    let d = json("wycheproof/testvectors_v1/x25519_test.json");
    let (mut ok, mut rejected) = (0, 0);
    for g in d["testGroups"].as_array().unwrap() {
        for t in g["tests"].as_array().unwrap() {
            let shared = hx(t, "shared");
            let r = finish_with(
                HSC_KEX_CURVE25519_SHA256,
                &hx(t, "private"),
                &hx(t, "public"),
            );
            let zero = shared.iter().all(|&b| b == 0);
            match (t["result"].as_str().unwrap(), zero) {
                (_, true) | ("invalid", _) => {
                    assert_eq!(r, Err(Error::PeerKey), "tcId {}", t["tcId"]);
                    rejected += 1;
                }
                _ => {
                    assert_eq!(
                        r.unwrap(),
                        h_of(&SHA256, &mpint(&shared)),
                        "tcId {}",
                        t["tcId"]
                    );
                    ok += 1;
                }
            }
        }
    }
    assert!(ok > 100 && rejected > 5, "ok {ok} rejected {rejected}");
}

fn left_pad(b: &[u8], n: usize) -> Vec<u8> {
    let b = &b[b.len().saturating_sub(n)..];
    let mut v = vec![0u8; n - b.len()];
    v.extend_from_slice(b);
    v
}

#[test]
fn wycheproof_ecdh_ecpoint() {
    for (file, alg, hash, scalar) in [
        (
            "ecdh_secp256r1_ecpoint_test.json",
            HSC_KEX_ECDH_P256,
            &SHA256,
            32,
        ),
        (
            "ecdh_secp384r1_ecpoint_test.json",
            HSC_KEX_ECDH_P384,
            &SHA384,
            48,
        ),
        (
            "ecdh_secp521r1_ecpoint_test.json",
            HSC_KEX_ECDH_P521,
            &SHA512,
            66,
        ),
    ] {
        let d = json(&format!("wycheproof/testvectors_v1/{file}"));
        let (mut ok, mut rejected) = (0, 0);
        for g in d["testGroups"].as_array().unwrap() {
            for t in g["tests"].as_array().unwrap() {
                let private = left_pad(&hx(t, "private"), scalar);
                let r = finish_with(alg, &private, &hx(t, "public"));
                let compressed = t["flags"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|f| f == "CompressedPoint");
                match t["result"].as_str().unwrap() {
                    "valid" if !compressed => {
                        assert_eq!(
                            r.unwrap(),
                            h_of(hash, &mpint(&hx(t, "shared"))),
                            "{file} tcId {}",
                            t["tcId"]
                        );
                        ok += 1;
                    }
                    _ => {
                        assert_eq!(r, Err(Error::PeerKey), "{file} tcId {}", t["tcId"]);
                        rejected += 1;
                    }
                }
            }
        }
        assert!(
            ok > 0 && rejected > 10,
            "{file}: ok {ok} rejected {rejected}"
        );
    }
}

#[test]
fn ecdh_off_curve_and_compressed_rejected() {
    for alg in [HSC_KEX_ECDH_P256, HSC_KEX_ECDH_P384, HSC_KEX_ECDH_P521] {
        let (server, server_pub) = Kex::new(alg).unwrap();
        drop(server);
        let mut off = server_pub.clone();
        let last = off.len() - 1;
        off[last] ^= 1; // (x, y+1)-style: y changed, x kept
        let (mut k, client_pub) = Kex::new(alg).unwrap();
        assert_eq!(client_pub.len(), server_pub.len());
        assert_eq!(client_pub[0], 0x04, "uncompressed out");
        assert_eq!(k.finish(&off, PREFIX), Err(Error::PeerKey));
        let mut compressed = vec![2 + (server_pub[last] & 1)];
        compressed.extend_from_slice(&server_pub[1..1 + (server_pub.len() - 1) / 2]);
        let (mut k, _) = Kex::new(alg).unwrap();
        assert_eq!(k.finish(&compressed, PREFIX), Err(Error::PeerKey));
        let (mut k, _) = Kex::new(alg).unwrap();
        assert!(
            k.finish(&server_pub, PREFIX).is_ok(),
            "valid point accepted"
        );
    }
}

/// Server side of the hybrid kex built from aws-lc primitives; returns (S_REPLY, K_enc).
fn hybrid_server(client_pub: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let ek = EncapsulationKey::new(&ML_KEM_768, &client_pub[..1184]).unwrap();
    let (ct, k_pq) = ek.encapsulate().unwrap();
    let x = PrivateKey::generate(&X25519).unwrap();
    let k_x = agreement::agree(
        &x,
        UnparsedPublicKey::new(&X25519, &client_pub[1184..]),
        (),
        |s| Ok(s.to_vec()),
    )
    .unwrap();
    let k = digest::digest(&SHA256, &[k_pq.as_ref(), &k_x].concat());
    let reply = [ct.as_ref(), x.compute_public_key().unwrap().as_ref()].concat();
    (reply, string(k.as_ref()).to_vec())
}

#[test]
fn hybrid_roundtrip_and_lengths() {
    let (mut k, client_pub) = Kex::new(HSC_KEX_MLKEM768_X25519_SHA256).unwrap();
    assert_eq!(client_pub.len(), HSC_KEX_PUB_MAX);
    let (reply, k_enc) = hybrid_server(&client_pub);
    assert_eq!(reply.len(), 1120);
    assert_eq!(k.finish(&reply, PREFIX).unwrap(), h_of(&SHA256, &k_enc));
    for len in [1119, 1121, 0, 32] {
        let (mut k, _) = Kex::new(HSC_KEX_MLKEM768_X25519_SHA256).unwrap();
        assert_eq!(
            k.finish(&vec![1u8; len], PREFIX),
            Err(Error::PeerKey),
            "len {len}"
        );
    }
    let (mut k, client_pub) = Kex::new(HSC_KEX_MLKEM768_X25519_SHA256).unwrap();
    let (mut reply, _) = hybrid_server(&client_pub);
    reply[1088..].fill(0); // all-zero X25519 half
    assert_eq!(k.finish(&reply, PREFIX), Err(Error::PeerKey));
}

#[test]
fn hybrid_acvp_mlkem768_decaps() {
    let d = json("acvp/ML-KEM-encapDecap-FIPS203/internalProjection.json");
    let x_priv = hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
    let x_server = hex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
    let x_shared = hex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
    let mut n = 0;
    for g in d["testGroups"].as_array().unwrap() {
        if g["parameterSet"] != "ML-KEM-768"
            || !matches!(
                g["function"].as_str(),
                Some("decapsulation" | "encapsulation")
            )
        {
            continue;
        }
        for t in g["tests"].as_array().unwrap() {
            let private = [hx(t, "dk"), x_priv.clone()].concat();
            let reply = [hx(t, "c"), x_server.clone()].concat();
            let k = digest::digest(&SHA256, &[hx(t, "k"), x_shared.clone()].concat());
            // Modified ciphertexts (testPassed=false) must give ML-KEM's implicit-rejection key,
            // which is what ACVP's `k` holds for them.
            let r = finish_with(HSC_KEX_MLKEM768_X25519_SHA256, &private, &reply);
            assert_eq!(
                r.unwrap(),
                h_of(&SHA256, &string(k.as_ref())),
                "tcId {}",
                t["tcId"]
            );
            n += 1;
        }
    }
    assert!(n >= 20, "only {n} ML-KEM-768 cases ran");
}

#[test]
fn call_order() {
    let (mut k, _) = Kex::new(HSC_KEX_CURVE25519_SHA256).unwrap();
    assert_eq!(
        k.derive(&[1; 32], (1, 1), (1, 1)).err(),
        Some(Error::Arg),
        "derive before finish"
    );
    // ...and the premature derive did not destroy the kex (the finish below still works).
    let (_, peer) = Kex::new(HSC_KEX_CURVE25519_SHA256).unwrap();
    assert!(k.finish(&peer, PREFIX).is_ok());
    assert_eq!(k.finish(&peer, PREFIX), Err(Error::Arg), "finish twice");
    assert!(k.derive(&[1; 32], (1, 1), (1, 1)).is_ok());
    assert_eq!(
        k.derive(&[1; 32], (1, 1), (1, 1)).err(),
        Some(Error::Arg),
        "derive twice"
    );
    let (mut k, _) = Kex::new(HSC_KEX_CURVE25519_SHA256).unwrap();
    assert_eq!(k.finish(&[0u8; 32], PREFIX), Err(Error::PeerKey));
    assert_eq!(
        k.finish(&peer, PREFIX),
        Err(Error::Arg),
        "a failed finish ends the kex"
    );
    assert!(Kex::new(999).is_err());
}

#[test]
fn derive_end_to_end_two_parties() {
    // Client: fixed X25519 key; server view: K and H computed here, keys from the KDF.
    let a = hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
    let b_pub = hex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
    let k_enc = mpint(&hex(
        "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742",
    ));
    for (cipher, key_len) in [(HSC_CIPHER_AES128_CTR, 16), (HSC_CIPHER_AES256_CTR, 32)] {
        for (mac, mac_len) in [(HSC_MAC_HMAC_SHA256_ETM, 32), (HSC_MAC_HMAC_SHA512, 64)] {
            let (mut k, _) = Kex::with_keys(HSC_KEX_CURVE25519_SHA256, &a).unwrap();
            let h = k.finish(&b_pub, PREFIX).unwrap();
            let sid = vec![0x33; 32];
            let (mut tx, mut rx) = k.derive(&sid, (cipher, mac), (cipher, mac)).unwrap();
            let key = |l: u8, n: usize| derive_key(&SHA256, &k_enc, &h, l, &sid, n);
            let mut server_rx = Dir::new(
                cipher,
                mac,
                &key(b'C', key_len),
                &key(b'A', 16),
                &key(b'E', mac_len),
            )
            .unwrap();
            let mut server_tx = Dir::new(
                cipher,
                mac,
                &key(b'D', key_len),
                &key(b'B', 16),
                &key(b'F', mac_len),
            )
            .unwrap();
            let mut wire = vec![0u8; tx.sealed_len(5).unwrap()];
            tx.seal(7, b"hello", &mut wire).unwrap();
            let mut out = vec![0u8; wire.len()];
            assert_eq!(server_rx.open(7, &wire, &mut out).unwrap(), 5);
            assert_eq!(&out[..5], b"hello");
            let mut wire = vec![0u8; server_tx.sealed_len(3).unwrap()];
            server_tx.seal(9, b"hey", &mut wire).unwrap();
            assert_eq!(rx.open(9, &wire, &mut out).unwrap(), 3);
        }
    }
}
