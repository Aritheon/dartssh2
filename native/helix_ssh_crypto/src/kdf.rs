//! SSH encodings and the RFC 4253 §7.2 key derivation (with the key-extension rule).
#![forbid(unsafe_code)]

use aws_lc_rs::digest;
use zeroize::Zeroizing;

/// `mpint` of a non-negative big-endian integer (RFC 4251 §5).
pub fn mpint(be: &[u8]) -> Zeroizing<Vec<u8>> {
    let start = be.iter().position(|&b| b != 0).unwrap_or(be.len());
    let mag = be.get(start..).unwrap_or(&[]);
    let pad = mag.first().is_some_and(|&b| b & 0x80 != 0);
    let len = mag.len() + usize::from(pad);
    let mut out = Zeroizing::new(Vec::with_capacity(4 + len));
    out.extend_from_slice(&(len as u32).to_be_bytes());
    if pad {
        out.push(0);
    }
    out.extend_from_slice(mag);
    out
}

/// `string` encoding (uint32 length || bytes).
pub fn string(b: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(4 + b.len()));
    out.extend_from_slice(&(b.len() as u32).to_be_bytes());
    out.extend_from_slice(b);
    out
}

/// Key `letter` of length `len`: K1 = HASH(K || H || letter || session_id),
/// Kn = HASH(K || H || K1 || .. || Kn-1), output = (K1 || K2 || ..)[..len]. `k_enc` is K
/// already encoded (mpint, or string for the hybrid kex).
pub fn derive_key(
    alg: &'static digest::Algorithm,
    k_enc: &[u8],
    h: &[u8],
    letter: u8,
    session_id: &[u8],
    len: usize,
) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(len + alg.output_len()));
    let mut ctx = digest::Context::new(alg);
    ctx.update(k_enc);
    ctx.update(h);
    ctx.update(&[letter]);
    ctx.update(session_id);
    out.extend_from_slice(ctx.finish().as_ref());
    while out.len() < len {
        let mut ctx = digest::Context::new(alg);
        ctx.update(k_enc);
        ctx.update(h);
        ctx.update(&out);
        out.extend_from_slice(ctx.finish().as_ref());
    }
    out.truncate(len);
    out
}
