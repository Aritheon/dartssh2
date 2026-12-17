//! Key exchange objects (spec §5.2). The ephemeral private key and K never leave this module;
//! H is returned because it is signed into the user-auth challenge.
#![forbid(unsafe_code)]

use crate::consts::*;
use crate::error::Error;
use crate::kdf;
use crate::packet::Dir;
use aws_lc_rs::agreement::{
    self, ECDH_P256, ECDH_P384, ECDH_P521, PrivateKey, UnparsedPublicKey, X25519,
};
use aws_lc_rs::digest::{self, SHA256, SHA384, SHA512};
use aws_lc_rs::kem::{Ciphertext, DecapsulationKey, ML_KEM_768};
use zeroize::{Zeroize, Zeroizing};

const MLKEM_CT: usize = 1088;
const MLKEM_EK: usize = 1184;
const MLKEM_DK: usize = 2400;
const X25519_LEN: usize = 32;

enum Eph {
    X25519(PrivateKey),
    Ecdh(PrivateKey, &'static agreement::Algorithm, usize),
    Hybrid(DecapsulationKey, PrivateKey),
    Dh(crate::dh::Dh),
}

enum State {
    Fresh(Box<Eph>),
    Finished {
        k_enc: Zeroizing<Vec<u8>>,
        h: Vec<u8>,
    },
    Done,
}

pub struct Kex {
    alg: u32,
    state: State,
}

fn hash_for(alg: u32) -> &'static digest::Algorithm {
    match alg {
        HSC_KEX_ECDH_P384 => &SHA384,
        HSC_KEX_ECDH_P521 => &SHA512,
        _ => &SHA256,
    }
}

fn ecdh_params(alg: u32) -> Option<(&'static agreement::Algorithm, usize, usize)> {
    // (algorithm, private scalar length, uncompressed point length)
    match alg {
        HSC_KEX_ECDH_P256 => Some((&ECDH_P256, 32, 65)),
        HSC_KEX_ECDH_P384 => Some((&ECDH_P384, 48, 97)),
        HSC_KEX_ECDH_P521 => Some((&ECDH_P521, 66, 133)),
        _ => None,
    }
}

fn pub_bytes(k: &PrivateKey) -> Result<Vec<u8>, Error> {
    Ok(k.compute_public_key()?.as_ref().to_vec())
}

/// Raw agreement output (X25519 bytes or ECDH x-coordinate); any rejection is a peer-key error.
fn agree(
    k: &PrivateKey,
    alg: &'static agreement::Algorithm,
    peer: &[u8],
) -> Result<Zeroizing<Vec<u8>>, Error> {
    agreement::agree(k, UnparsedPublicKey::new(alg, peer), Error::PeerKey, |s| {
        Ok(Zeroizing::new(s.to_vec()))
    })
}

fn x25519_secret(k: &PrivateKey, peer: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
    if peer.len() != X25519_LEN {
        return Err(Error::PeerKey);
    }
    let s = agree(k, &X25519, peer)?;
    // RFC 8731 §3: abort on an all-zero shared secret (checked whatever AWS-LC did).
    if s.iter().fold(0u8, |acc, b| acc | b) == 0 {
        return Err(Error::PeerKey);
    }
    Ok(s)
}

impl Kex {
    /// New exchange with a fresh ephemeral key; returns the client's public value.
    pub fn new(alg: u32) -> Result<(Kex, Vec<u8>), Error> {
        let (eph, public) = match alg {
            HSC_KEX_CURVE25519_SHA256 => {
                let k = PrivateKey::generate(&X25519)?;
                let p = pub_bytes(&k)?;
                (Eph::X25519(k), p)
            }
            HSC_KEX_MLKEM768_X25519_SHA256 => {
                let dk = DecapsulationKey::generate(&ML_KEM_768)?;
                let x = PrivateKey::generate(&X25519)?;
                Self::hybrid(dk, x)?
            }
            HSC_KEX_DH_G14_SHA256 => {
                let (dh, e) = crate::dh::Dh::generate()?;
                (Eph::Dh(dh), e)
            }
            _ => {
                let (a, _, _) = ecdh_params(alg).ok_or(Error::Arg)?;
                let k = PrivateKey::generate(a)?;
                let p = pub_bytes(&k)?;
                (Eph::Ecdh(k, a, p.len()), p)
            }
        };
        Ok((
            Kex {
                alg,
                state: State::Fresh(Box::new(eph)),
            },
            public,
        ))
    }

    fn hybrid(dk: DecapsulationKey, x: PrivateKey) -> Result<(Eph, Vec<u8>), Error> {
        let mut p = dk.encapsulation_key()?.key_bytes()?.as_ref().to_vec();
        if p.len() != MLKEM_EK {
            return Err(Error::Internal);
        }
        p.extend_from_slice(&pub_bytes(&x)?);
        Ok((Eph::Hybrid(dk, x), p))
    }

    /// Test vectors only (`hsc_test_kex_new_with_keys`, KATs): a fixed ephemeral private key.
    pub fn with_keys(alg: u32, private: &[u8]) -> Result<(Kex, Vec<u8>), Error> {
        let key = |a: &'static agreement::Algorithm, b: &[u8]| {
            PrivateKey::from_private_key(a, b).map_err(|_| Error::Arg)
        };
        let (eph, public) = match alg {
            HSC_KEX_CURVE25519_SHA256 => {
                let k = key(&X25519, private)?;
                let p = pub_bytes(&k)?;
                (Eph::X25519(k), p)
            }
            HSC_KEX_MLKEM768_X25519_SHA256 => {
                if private.len() != MLKEM_DK + X25519_LEN {
                    return Err(Error::Arg);
                }
                let (dk_bytes, x) = private.split_at(MLKEM_DK);
                let dk = DecapsulationKey::new(&ML_KEM_768, dk_bytes).map_err(|_| Error::Arg)?;
                let x = key(&X25519, x)?;
                // FIPS 203 §7.1: dk = dk_pke (1152) || ek (1184) || H(ek) || z. AWS-LC does not
                // re-derive ek from a raw secret key, so take it from its fixed place in dk.
                let mut p = dk_bytes
                    .get(1152..1152 + MLKEM_EK)
                    .ok_or(Error::Arg)?
                    .to_vec();
                p.extend_from_slice(&pub_bytes(&x)?);
                (Eph::Hybrid(dk, x), p)
            }
            HSC_KEX_DH_G14_SHA256 => {
                let (dh, e) = crate::dh::Dh::with_private(private)?;
                (Eph::Dh(dh), e)
            }
            _ => {
                let (a, scalar_len, _) = ecdh_params(alg).ok_or(Error::Arg)?;
                if private.len() != scalar_len {
                    return Err(Error::Arg);
                }
                let k = key(a, private)?;
                let p = pub_bytes(&k)?;
                (Eph::Ecdh(k, a, p.len()), p)
            }
        };
        Ok((
            Kex {
                alg,
                state: State::Fresh(Box::new(eph)),
            },
            public,
        ))
    }

    /// Length of H for this kex (32, 48 or 64).
    pub fn hash_len(&self) -> usize {
        hash_for(self.alg).output_len()
    }

    /// Validates the server's value, computes K and H = HASH(h_prefix || enc(K)); returns H.
    pub fn finish(&mut self, server_pub: &[u8], h_prefix: &[u8]) -> Result<Vec<u8>, Error> {
        if !matches!(self.state, State::Fresh(_)) {
            return Err(Error::Arg); // out of order: state untouched
        }
        let State::Fresh(eph) = std::mem::replace(&mut self.state, State::Done) else {
            return Err(Error::Arg);
        };
        // From here on the ephemeral key is consumed: a failure leaves the kex Done.
        let k_enc = match *eph {
            Eph::X25519(k) => kdf::mpint(&x25519_secret(&k, server_pub)?),
            Eph::Ecdh(k, a, point_len) => {
                if server_pub.len() != point_len || server_pub.first() != Some(&0x04) {
                    return Err(Error::PeerKey); // exact length, uncompressed only (CONTRACT §3)
                }
                kdf::mpint(&agree(&k, a, server_pub)?)
            }
            Eph::Hybrid(dk, x) => {
                if server_pub.len() != MLKEM_CT + X25519_LEN {
                    return Err(Error::PeerKey);
                }
                let (ct, xs) = server_pub.split_at(MLKEM_CT);
                let x_secret = x25519_secret(&x, xs)?;
                let pq = dk
                    .decapsulate(Ciphertext::from(ct))
                    .map_err(|_| Error::PeerKey)?;
                let mut ctx = digest::Context::new(&SHA256);
                ctx.update(pq.as_ref());
                ctx.update(&x_secret);
                let mut k = ctx.finish().as_ref().to_vec();
                let enc = kdf::string(&k);
                k.zeroize();
                enc
            }
            Eph::Dh(dh) => kdf::mpint(&dh.compute(server_pub)?),
        };
        let mut ctx = digest::Context::new(hash_for(self.alg));
        ctx.update(h_prefix);
        ctx.update(&k_enc);
        let h = ctx.finish().as_ref().to_vec();
        self.state = State::Finished {
            k_enc,
            h: h.clone(),
        };
        Ok(h)
    }

    /// RFC 4253 §7.2 keys A..F; returns (tx = client-to-server, rx = server-to-client).
    /// K is zeroized before this returns, whatever the outcome.
    pub fn derive(
        &mut self,
        session_id: &[u8],
        c2s: (u32, u32),
        s2c: (u32, u32),
    ) -> Result<(Dir, Dir), Error> {
        if !matches!(self.state, State::Finished { .. }) {
            return Err(Error::Arg); // out of order: state untouched
        }
        let State::Finished { k_enc, h } = std::mem::replace(&mut self.state, State::Done) else {
            return Err(Error::Arg);
        };
        if session_id.is_empty() || session_id.len() > HSC_HASH_MAX {
            return Err(Error::Arg);
        }
        let alg = hash_for(self.alg);
        let key = |l: u8, n: usize| kdf::derive_key(alg, &k_enc, &h, l, session_id, n);
        let dir = |(cipher, mac): (u32, u32), iv: u8, enc: u8, int: u8| -> Result<Dir, Error> {
            let key_len = match cipher {
                HSC_CIPHER_AES128_CTR => 16,
                HSC_CIPHER_AES256_CTR => 32,
                _ => return Err(Error::Arg),
            };
            let mac_len = match mac {
                HSC_MAC_HMAC_SHA256 | HSC_MAC_HMAC_SHA256_ETM => 32,
                HSC_MAC_HMAC_SHA512 | HSC_MAC_HMAC_SHA512_ETM => 64,
                _ => return Err(Error::Arg),
            };
            Dir::new(
                cipher,
                mac,
                &key(enc, key_len),
                &key(iv, 16),
                &key(int, mac_len),
            )
        };
        let tx = dir(c2s, b'A', b'C', b'E')?;
        let rx = dir(s2c, b'B', b'D', b'F')?;
        Ok((tx, rx))
    }
}
