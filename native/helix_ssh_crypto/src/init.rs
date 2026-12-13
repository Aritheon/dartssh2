//! `hsc_init`: one known-answer test per primitive, once per process (spec §5.6). Any failure
//! leaves the library unusable for the life of the process (fail closed).
#![forbid(unsafe_code)]

use crate::error::Error;
use crate::guard::boundary;
use crate::sym::{self, Ctr};
use aws_lc_rs::{digest, hmac};
use std::sync::OnceLock;

static VERDICT: OnceLock<Result<(), Error>> = OnceLock::new();

/// Names of the KATs `run_kats` performs, in order (checked by a test).
pub const KATS: &[&str] = &[
    "aes128-ctr",
    "aes256-ctr",
    "hmac-sha256",
    "hmac-sha512",
    "sha256",
    "sha384",
    "sha512",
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
    if b.len() % 2 != 0 {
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
    kat_ctr(
        "2b7e151628aed2a6abf7158809cf4f3c",
        "874d6191b620e3261bef6864990db6ce",
    )?;
    kat_ctr(
        "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4",
        "601ec313775789a5b7a7f504bbf3d228",
    )?;
    kat_hmac(
        hmac::HMAC_SHA256,
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
    )?;
    kat_hmac(
        hmac::HMAC_SHA512,
        "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea2505549758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737",
    )?;
    kat_sha(
        &digest::SHA256,
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
    )?;
    kat_sha(
        &digest::SHA384,
        "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7",
    )?;
    kat_sha(
        &digest::SHA512,
        "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kats_pass() {
        assert_eq!(run_kats(), Ok(()));
    }

    #[test]
    fn a_wrong_answer_fails_closed() {
        assert_eq!(expect(b"\x00", "01"), Err(Error::Internal));
    }
}
