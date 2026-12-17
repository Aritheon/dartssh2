//! Symmetric primitives exactly as the packet engine and the init KATs use them.
#![forbid(unsafe_code)]

use crate::error::Error;
use aws_lc_rs::cipher::{AES_128, AES_256, EncryptingKey, EncryptionContext, UnboundCipherKey};
use aws_lc_rs::iv::FixedLength;
use aws_lc_rs::{constant_time, hmac};

/// AES-CTR with an explicit 128-bit big-endian counter (RFC 4344 §4: SSH's counter is the
/// whole IV, incremented as one big-endian integer). CTR encryption and decryption are the
/// same operation, so one key type serves both directions.
pub struct Ctr {
    key: EncryptingKey,
}

impl Ctr {
    pub fn new(key: &[u8]) -> Result<Ctr, Error> {
        let alg = match key.len() {
            16 => &AES_128,
            32 => &AES_256,
            _ => return Err(Error::Arg),
        };
        let unbound = UnboundCipherKey::new(alg, key)?;
        Ok(Ctr {
            key: EncryptingKey::ctr(unbound)?,
        })
    }

    /// XORs the keystream that starts at `counter` into `buf`, in place.
    pub fn apply(&self, counter: u128, buf: &mut [u8]) -> Result<(), Error> {
        let iv = FixedLength::from(counter.to_be_bytes());
        self.key
            .less_safe_encrypt(buf, EncryptionContext::Iv128(iv))?;
        Ok(())
    }
}

/// The counter after `bytes` (a multiple of 16) of keystream, wrapping at 2^128.
pub fn advance(counter: u128, bytes: usize) -> u128 {
    counter.wrapping_add((bytes / 16) as u128)
}

/// HMAC over the concatenation of `parts`, written to `out` (which is the tag length).
pub fn hmac_parts(key: &hmac::Key, parts: &[&[u8]], out: &mut [u8]) -> Result<(), Error> {
    let mut ctx = hmac::Context::with_key(key);
    for p in parts {
        ctx.update(p);
    }
    let tag = ctx.sign();
    let tag = tag.as_ref();
    if out.len() > tag.len() {
        return Err(Error::Internal);
    }
    out.copy_from_slice(tag.get(..out.len()).ok_or(Error::Internal)?);
    Ok(())
}

/// Constant-time equality (AWS-LC `CRYPTO_memcmp`); lengths are public.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    constant_time::verify_slices_are_equal(a, b).is_ok()
}
