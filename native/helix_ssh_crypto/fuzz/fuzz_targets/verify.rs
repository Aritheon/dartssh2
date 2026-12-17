//! Host-key blob and signature (both server-controlled) into `sig::verify`, for every alg.
#![no_main]

use helix_ssh_crypto::consts::HSC_SIG_RSA_SHA256;
use helix_ssh_crypto::error::Error;
use helix_ssh_crypto::sig::verify;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let [sel, a, b, rest @ ..] = data else { return };
    let alg = u32::from(sel % 6) + 1; // HSC_SIG_* are 1..=5; 6 is unknown
    let (public, rest) = rest.split_at(usize::from(*a).min(rest.len()));
    let (sig, msg) = rest.split_at(usize::from(*b).min(rest.len()));
    match verify(alg, public, sig, msg) {
        Ok(()) => {}
        Err(Error::Sig) if alg <= 4 => {}
        Err(Error::Arg) if alg >= HSC_SIG_RSA_SHA256 => {}
        Err(e) => panic!("alg {alg}: {e:?}"),
    }
});
