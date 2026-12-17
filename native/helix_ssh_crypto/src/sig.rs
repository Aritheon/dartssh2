//! Host-key signature verification and user-key signing (spec §2.1, §5.2). No RSA verify (D7):
//! Helix offers no RSA host-key algorithm.
#![forbid(unsafe_code)]

use crate::consts::*;
use crate::error::Error;
use aws_lc_rs::error::KeyRejected;
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{
    self, EcdsaKeyPair, EcdsaSigningAlgorithm, Ed25519KeyPair, KeyPair, RsaKeyPair,
    UnparsedPublicKey, VerificationAlgorithm,
};

/// Verifies `sig` over `msg`. Ok, or Sig for any malformed or failing input; Arg for an unknown alg.
pub fn verify(alg: u32, public: &[u8], sig: &[u8], msg: &[u8]) -> Result<(), Error> {
    let (va, pub_len, sig_len): (&'static dyn VerificationAlgorithm, usize, usize) = match alg {
        HSC_SIG_ED25519 => (&signature::ED25519, 32, 64),
        HSC_SIG_ECDSA_P256 => (&signature::ECDSA_P256_SHA256_FIXED, 65, 64),
        HSC_SIG_ECDSA_P384 => (&signature::ECDSA_P384_SHA384_FIXED, 97, 96),
        HSC_SIG_ECDSA_P521 => (&signature::ECDSA_P521_SHA512_FIXED, 133, 132),
        _ => return Err(Error::Arg),
    };
    // Exact shapes: 32-byte Ed25519 keys, SEC1 uncompressed EC points only, fixed-size signatures.
    if public.len() != pub_len
        || sig.len() != sig_len
        || (alg != HSC_SIG_ED25519 && public.first() != Some(&4))
    {
        return Err(Error::Sig);
    }
    UnparsedPublicKey::new(va, public)
        .verify(msg, sig)
        .map_err(|_| Error::Sig)
}

fn ecdsa_alg(alg: u32) -> Option<&'static EcdsaSigningAlgorithm> {
    match alg {
        HSC_SIG_ECDSA_P256 => Some(&signature::ECDSA_P256_SHA256_FIXED_SIGNING),
        HSC_SIG_ECDSA_P384 => Some(&signature::ECDSA_P384_SHA384_FIXED_SIGNING),
        HSC_SIG_ECDSA_P521 => Some(&signature::ECDSA_P521_SHA512_FIXED_SIGNING),
        _ => None,
    }
}

/// An imported user private key. AWS-LC parses the PKCS#8 bytes into its own key object, which
/// keeps no reference to the caller's buffer, and clears the key when it is freed.
pub enum Key {
    Ed25519(Ed25519KeyPair),
    Ecdsa(EcdsaKeyPair),
    Rsa(RsaKeyPair),
}

/// Total length (header + contents) of the DER SEQUENCE at the start of `b`.
fn der_len(b: &[u8]) -> Option<usize> {
    let (&tag, rest) = b.split_first()?;
    let (&l0, rest) = rest.split_first()?;
    if tag != 0x30 {
        return None;
    }
    if l0 < 0x80 {
        return Some(2 + usize::from(l0));
    }
    let n = usize::from(l0 & 0x7f);
    let lb = rest.get(..n).filter(|_| (1..=4).contains(&n))?;
    let len = lb.iter().fold(0usize, |a, &x| (a << 8) | usize::from(x));
    2usize.checked_add(n)?.checked_add(len)
}

fn rejected(e: KeyRejected) -> Error {
    // AWS-LC refuses RSA moduli under 2048 bits as "TooSmall" (aws-lc-rs rsa/key.rs:819); D7.
    if e.description_() == "TooSmall" {
        Error::KeyWeak
    } else {
        Error::Key
    }
}

impl Key {
    /// PKCS#8 (RFC 5208 v1 or RFC 5958 v2) for every alg; RSA 2048..=8192 bits.
    pub fn import(alg: u32, pkcs8: &[u8]) -> Result<Key, Error> {
        if !matches!(alg, HSC_SIG_ED25519..=HSC_SIG_RSA_SHA256) {
            return Err(Error::Arg);
        }
        if der_len(pkcs8) != Some(pkcs8.len()) {
            return Err(Error::Key); // AWS-LC parses the first element and ignores trailing bytes
        }
        match alg {
            HSC_SIG_ED25519 => Ed25519KeyPair::from_pkcs8(pkcs8)
                .map(Key::Ed25519)
                .map_err(rejected),
            HSC_SIG_RSA_SHA256 => RsaKeyPair::from_pkcs8(pkcs8)
                .map(Key::Rsa)
                .map_err(rejected),
            _ => {
                let a = ecdsa_alg(alg).ok_or(Error::Arg)?;
                EcdsaKeyPair::from_pkcs8(a, pkcs8)
                    .map(Key::Ecdsa)
                    .map_err(rejected)
            }
        }
    }

    /// Ed25519: 64 bytes. ECDSA: fixed r || s. RSA: PKCS#1 v1.5 SHA-256, modulus-length bytes.
    pub fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, Error> {
        let rng = SystemRandom::new();
        Ok(match self {
            Key::Ed25519(k) => k.sign(msg).as_ref().to_vec(),
            Key::Ecdsa(k) => k.sign(&rng, msg)?.as_ref().to_vec(),
            Key::Rsa(k) => {
                let mut sig = vec![0u8; k.public_modulus_len()];
                k.sign(&signature::RSA_PKCS1_SHA256, &rng, msg, &mut sig)?;
                sig
            }
        })
    }

    #[doc(hidden)]
    pub fn public(&self) -> &[u8] {
        match self {
            Key::Ed25519(k) => k.public_key().as_ref(),
            Key::Ecdsa(k) => k.public_key().as_ref(),
            Key::Rsa(k) => k.public_key().as_ref(),
        }
    }
}
