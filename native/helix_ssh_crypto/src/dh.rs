//! diffie-hellman-group14-sha256 on AWS-LC's own FFDH (spec §4.2): the RFC 3526 prime from
//! `BN_get_rfc3526_prime_2048`, g = 2, AWS-LC's default full-length private exponent, and
//! `DH_compute_key_padded`. The second (and last) module with `unsafe`: every block is a
//! direct aws-lc-sys call on pointers this module owns.

use crate::error::Error;
use aws_lc_sys::{
    BIGNUM, BN_bin2bn, BN_bn2bin, BN_clear_free, BN_cmp, BN_free, BN_is_zero, BN_num_bytes,
    BN_set_word, BN_sub_word, DH,
};
use std::os::raw::c_int;

// aws-lc-sys's portable ("universal") bindings, the ones it ships for iOS, the iOS simulator and
// armv7/x86_64 Android, leave out the DH functions. Its full bindings exist only for a few targets,
// and on the rest they would need bindgen plus cmake. The functions are compiled into its libcrypto
// either way, under the symbol prefix of the exact aws-lc-sys version (pinned =0.48.0 in
// Cargo.toml). After a version bump these fail at link time, not at run time.
// SAFETY: the signatures match AWS-LC's include/openssl/dh.h and bn.h at that version.
unsafe extern "C" {
    #[link_name = "aws_lc_0_48_0_BN_get_rfc3526_prime_2048"]
    fn BN_get_rfc3526_prime_2048(ret: *mut BIGNUM) -> *mut BIGNUM;
    #[link_name = "aws_lc_0_48_0_DH_new"]
    fn DH_new() -> *mut DH;
    #[link_name = "aws_lc_0_48_0_DH_free"]
    fn DH_free(dh: *mut DH);
    #[link_name = "aws_lc_0_48_0_DH_set0_pqg"]
    fn DH_set0_pqg(dh: *mut DH, p: *mut BIGNUM, q: *mut BIGNUM, g: *mut BIGNUM) -> c_int;
    #[link_name = "aws_lc_0_48_0_DH_set0_key"]
    fn DH_set0_key(dh: *mut DH, pub_key: *mut BIGNUM, priv_key: *mut BIGNUM) -> c_int;
    #[link_name = "aws_lc_0_48_0_DH_generate_key"]
    fn DH_generate_key(dh: *mut DH) -> c_int;
    #[link_name = "aws_lc_0_48_0_DH_get0_pub_key"]
    fn DH_get0_pub_key(dh: *const DH) -> *const BIGNUM;
    #[link_name = "aws_lc_0_48_0_DH_size"]
    fn DH_size(dh: *const DH) -> c_int;
    #[link_name = "aws_lc_0_48_0_DH_compute_key_padded"]
    fn DH_compute_key_padded(out: *mut u8, peers_key: *const BIGNUM, dh: *mut DH) -> c_int;
}
use std::ptr::null_mut;
use zeroize::Zeroizing;

const P_BYTES: usize = 256;

/// An owned BIGNUM; `secret` ones are cleared on free.
struct Bn {
    p: *mut BIGNUM,
    secret: bool,
}

impl Bn {
    fn from_be(b: &[u8], secret: bool) -> Result<Bn, Error> {
        // SAFETY: `b` is a valid slice; BN_bin2bn reads exactly `b.len()` bytes and allocates.
        let p = unsafe { BN_bin2bn(b.as_ptr(), b.len(), null_mut()) };
        if p.is_null() {
            Err(Error::Internal)
        } else {
            Ok(Bn { p, secret })
        }
    }

    fn prime() -> Result<Bn, Error> {
        // SAFETY: with NULL, BN_get_rfc3526_prime_2048 allocates and returns a new BIGNUM.
        let p = unsafe { BN_get_rfc3526_prime_2048(null_mut()) };
        if p.is_null() {
            Err(Error::Internal)
        } else {
            Ok(Bn { p, secret: false })
        }
    }

    fn into_raw(mut self) -> *mut BIGNUM {
        std::mem::replace(&mut self.p, null_mut())
    }
}

impl Drop for Bn {
    fn drop(&mut self) {
        if !self.p.is_null() {
            // SAFETY: we own `p` (allocated by AWS-LC, not transferred).
            unsafe {
                if self.secret {
                    BN_clear_free(self.p)
                } else {
                    BN_free(self.p)
                }
            }
        }
    }
}

/// `1 < v < p-1` (RFC 4253 §8), on a value this module owns.
fn in_range(v: *const BIGNUM) -> Result<(), Error> {
    let p = Bn::prime()?;
    // SAFETY: `p.p` is a live BIGNUM we own; BN_sub_word mutates it in place.
    if unsafe { BN_sub_word(p.p, 1) } != 1 {
        return Err(Error::Internal);
    }
    let one = Bn::from_be(&[1], false)?;
    // SAFETY: all three pointers are live BIGNUMs; BN_cmp only reads.
    let ok = unsafe { BN_cmp(v, one.p) > 0 && BN_cmp(v, p.p) < 0 };
    if ok { Ok(()) } else { Err(Error::PeerKey) }
}

pub struct Dh {
    dh: *mut DH,
}

impl Drop for Dh {
    fn drop(&mut self) {
        // SAFETY: `dh` is owned by this value; DH_free clears and frees the private key.
        unsafe { DH_free(self.dh) };
    }
}

impl Dh {
    fn group() -> Result<Dh, Error> {
        // SAFETY: DH_new allocates; NULL is checked.
        let dh = unsafe { DH_new() };
        if dh.is_null() {
            return Err(Error::Internal);
        }
        let dh = Dh { dh }; // freed on every early return below
        let p = Bn::prime()?;
        let g = Bn::from_be(&[], false)?;
        // SAFETY: `g.p` is a live BIGNUM we own.
        if unsafe { BN_set_word(g.p, 2) } != 1 {
            return Err(Error::Internal);
        }
        // SAFETY: on success DH_set0_pqg takes ownership of p and g, so we release them only then.
        if unsafe { DH_set0_pqg(dh.dh, p.p, null_mut(), g.p) } != 1 {
            return Err(Error::Internal);
        }
        let _ = (p.into_raw(), g.into_raw());
        Ok(dh)
    }

    fn finish_keygen(self) -> Result<(Dh, Vec<u8>), Error> {
        // SAFETY: `self.dh` is live with p and g set (and possibly a private key).
        if unsafe { DH_generate_key(self.dh) } != 1 {
            return Err(Error::Internal);
        }
        // SAFETY: returns a pointer owned by `self.dh` (valid while it lives).
        let e = unsafe { DH_get0_pub_key(self.dh) };
        if e.is_null() {
            return Err(Error::Internal);
        }
        in_range(e).map_err(|_| Error::Internal)?; // our own e must be in range too
        // SAFETY: `e` is live; BN_num_bytes only reads.
        let n = unsafe { BN_num_bytes(e) } as usize;
        let mut out = vec![0u8; n];
        // SAFETY: `out` holds exactly BN_num_bytes(e) bytes, the most BN_bn2bin writes.
        unsafe { BN_bn2bin(e, out.as_mut_ptr()) };
        Ok((self, out))
    }

    /// Fresh key pair; returns e (minimal big-endian).
    pub fn generate() -> Result<(Dh, Vec<u8>), Error> {
        Self::group()?.finish_keygen()
    }

    /// Fixed private exponent (test vectors and KAT only).
    pub fn with_private(x: &[u8]) -> Result<(Dh, Vec<u8>), Error> {
        if x.is_empty() || x.len() > P_BYTES {
            return Err(Error::Arg);
        }
        let dh = Self::group()?;
        let x = Bn::from_be(x, true)?;
        // SAFETY: `x.p` is live; BN_is_zero only reads.
        if unsafe { BN_is_zero(x.p) } == 1 {
            return Err(Error::Arg);
        }
        // SAFETY: on success DH_set0_key takes ownership of the private key (public stays NULL;
        // DH_generate_key then computes it from the given private key).
        if unsafe { DH_set0_key(dh.dh, null_mut(), x.p) } != 1 {
            return Err(Error::Internal);
        }
        let _ = x.into_raw();
        dh.finish_keygen()
    }

    /// Shared secret for the server's f (unsigned big-endian, 1..257 bytes), padded to 256 bytes.
    pub fn compute(&self, f: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
        // OpenSSH dh_pub_is_valid (dh.c): also refuse f with fewer than 4 bits set.
        if f.is_empty()
            || f.len() > P_BYTES + 1
            || f.iter().map(|b| b.count_ones()).sum::<u32>() < 4
        {
            return Err(Error::PeerKey);
        }
        let f = Bn::from_be(f, false)?;
        in_range(f.p)?;
        // SAFETY: `self.dh` is live; DH_size only reads.
        let size = unsafe { DH_size(self.dh) } as usize;
        if size != P_BYTES {
            return Err(Error::Internal);
        }
        let mut out = Zeroizing::new(vec![0u8; P_BYTES]);
        // SAFETY: `out` has DH_size(dh) bytes, exactly what DH_compute_key_padded writes; `f.p`
        // and `self.dh` are live. AWS-LC also checks the peer value itself (returns -1).
        let n = unsafe { DH_compute_key_padded(out.as_mut_ptr(), f.p, self.dh) };
        if n != P_BYTES as i32 {
            return Err(Error::PeerKey);
        }
        Ok(out)
    }
}
