//! The binary packet protocol for one direction (RFC 4253 §6, EtM per OpenSSH PROTOCOL §1.7).
//! No allocation per packet: the receive scratch buffer is allocated once, at construction.
#![forbid(unsafe_code)]

use crate::consts::*;
use crate::error::Error;
use crate::sym::{self, Ctr};
use aws_lc_rs::{hmac, rand};
use zeroize::{Zeroize, Zeroizing};

const BLOCK: usize = 16;

pub struct Dir {
    ctr: Ctr,
    counter: u128,
    mac_key: hmac::Key,
    mac_len: usize,
    etm: bool,
    scratch: Zeroizing<Vec<u8>>,
    fixed_padding: Option<u8>,
}

impl Drop for Dir {
    fn drop(&mut self) {
        // Keys zeroize in aws-lc-rs's own Drop impls (CONTRACT.md §8); the scratch is Zeroizing.
        self.counter.zeroize();
    }
}

fn be32(b: &[u8]) -> Result<u32, Error> {
    Ok(u32::from_be_bytes(
        b.get(..4)
            .ok_or(Error::Arg)?
            .try_into()
            .map_err(|_| Error::Arg)?,
    ))
}

impl Dir {
    pub fn new(cipher: u32, mac: u32, key: &[u8], iv: &[u8], mac_key: &[u8]) -> Result<Dir, Error> {
        let key_len = match cipher {
            HSC_CIPHER_AES128_CTR => 16,
            HSC_CIPHER_AES256_CTR => 32,
            _ => return Err(Error::Arg),
        };
        let (alg, mac_len, etm) = match mac {
            HSC_MAC_HMAC_SHA256 => (hmac::HMAC_SHA256, 32, false),
            HSC_MAC_HMAC_SHA512 => (hmac::HMAC_SHA512, 64, false),
            HSC_MAC_HMAC_SHA256_ETM => (hmac::HMAC_SHA256, 32, true),
            HSC_MAC_HMAC_SHA512_ETM => (hmac::HMAC_SHA512, 64, true),
            _ => return Err(Error::Arg),
        };
        if key.len() != key_len || mac_key.len() != mac_len {
            return Err(Error::Arg);
        }
        let iv: [u8; BLOCK] = iv.try_into().map_err(|_| Error::Arg)?;
        Ok(Dir {
            ctr: Ctr::new(key)?,
            counter: u128::from_be_bytes(iv),
            mac_key: hmac::Key::new(alg, mac_key),
            mac_len,
            etm,
            scratch: Zeroizing::new(vec![0u8; 4 + HSC_RECV_PACKET_MAX]),
            fixed_padding: None,
        })
    }

    pub fn mac_len(&self) -> usize {
        self.mac_len
    }

    /// Test-only (feature `test-vectors`): constant padding for byte-equal differential tests.
    #[cfg(feature = "test-vectors")]
    pub fn set_fixed_padding(&mut self, byte: u8) {
        self.fixed_padding = Some(byte);
    }

    /// (packet_len, padding_length) for a payload: minimal padding >= 4, aligned to 16.
    fn layout(&self, payload_len: usize) -> Option<(usize, usize)> {
        let head = if self.etm { 1 } else { 5 };
        let mut pad = BLOCK - (head + payload_len % BLOCK) % BLOCK;
        if pad < 4 {
            pad += BLOCK;
        }
        let packet_len = payload_len.checked_add(1 + pad)?;
        (packet_len <= HSC_SEND_PACKET_MAX).then_some((packet_len, pad))
    }

    pub fn sealed_len(&self, payload_len: usize) -> Option<usize> {
        self.layout(payload_len).map(|(l, _)| 4 + l + self.mac_len)
    }

    fn mac_into(&self, seq: u32, data: &[u8], out: &mut [u8]) -> Result<(), Error> {
        sym::hmac_parts(&self.mac_key, &[&seq.to_be_bytes(), data], out)
    }

    pub fn seal(&mut self, seq: u32, payload: &[u8], out: &mut [u8]) -> Result<usize, Error> {
        let (packet_len, pad) = self.layout(payload.len()).ok_or(Error::Arg)?;
        let total = 4 + packet_len + self.mac_len;
        let out = out.get_mut(..total).ok_or(Error::Arg)?;
        let (body, mac_out) = out.split_at_mut(4 + packet_len);
        let (head, rest) = body.split_at_mut(5);
        head.get_mut(..4)
            .ok_or(Error::Internal)?
            .copy_from_slice(&(packet_len as u32).to_be_bytes());
        *head.get_mut(4).ok_or(Error::Internal)? = pad as u8;
        let (data, padding) = rest.split_at_mut(payload.len());
        data.copy_from_slice(payload);
        match self.fixed_padding {
            Some(b) => padding.fill(b),
            None => rand::fill(padding)?,
        }
        if self.etm {
            let enc = body.get_mut(4..).ok_or(Error::Internal)?;
            self.ctr.apply(self.counter, enc)?;
            self.mac_into(seq, body, mac_out)?;
            self.counter = sym::advance(self.counter, packet_len);
        } else {
            self.mac_into(seq, body, mac_out)?;
            self.ctr.apply(self.counter, body)?;
            self.counter = sym::advance(self.counter, 4 + packet_len);
        }
        Ok(total)
    }

    fn check_len(&self, packet_len: usize) -> Result<(), Error> {
        if packet_len > HSC_RECV_PACKET_MAX {
            return Err(Error::Packet); // before any arithmetic on it (32-bit usize)
        }
        let aligned = if self.etm { packet_len } else { 4 + packet_len };
        if aligned % BLOCK != 0 || aligned < BLOCK || packet_len < 12 {
            return Err(Error::Packet);
        }
        Ok(())
    }

    /// packet_len from the head of a packet. Changes no state.
    pub fn open_len(&self, head: &[u8]) -> Result<u32, Error> {
        let packet_len = if self.etm {
            be32(head)?
        } else {
            let mut block = Zeroizing::new([0u8; BLOCK]);
            block.copy_from_slice(head.get(..BLOCK).ok_or(Error::Arg)?);
            self.ctr.apply(self.counter, &mut block[..])?;
            be32(&block[..])?
        };
        self.check_len(packet_len as usize)?;
        Ok(packet_len)
    }

    pub fn open(&mut self, seq: u32, wire: &[u8], payload: &mut [u8]) -> Result<usize, Error> {
        let packet_len = self.open_len(wire)? as usize;
        if wire.len() != 4 + packet_len + self.mac_len || payload.len() < packet_len - 5 {
            return Err(Error::Arg);
        }
        let (body, mac) = wire.split_at(4 + packet_len);
        let mut tag = [0u8; 64];
        let tag = tag.get_mut(..self.mac_len).ok_or(Error::Internal)?;
        if self.etm {
            self.mac_into(seq, body, tag)?;
            if !sym::ct_eq(tag, mac) {
                return Err(Error::Mac);
            }
        }
        let plain = self
            .scratch
            .get_mut(..4 + packet_len)
            .ok_or(Error::Internal)?;
        plain.copy_from_slice(body);
        let result = (|| {
            if self.etm {
                self.ctr
                    .apply(self.counter, plain.get_mut(4..).ok_or(Error::Internal)?)?;
            } else {
                self.ctr.apply(self.counter, plain)?;
                sym::hmac_parts(&self.mac_key, &[&seq.to_be_bytes(), plain], tag)?;
                if !sym::ct_eq(tag, mac) {
                    return Err(Error::Mac);
                }
            }
            let padlen = usize::from(*plain.get(4).ok_or(Error::Internal)?);
            if padlen < 4 || padlen >= packet_len {
                return Err(Error::Packet);
            }
            let n = packet_len - 1 - padlen;
            payload
                .get_mut(..n)
                .ok_or(Error::Arg)?
                .copy_from_slice(plain.get(5..5 + n).ok_or(Error::Internal)?);
            Ok(n)
        })();
        plain.zeroize();
        let n = result?;
        let consumed = if self.etm { packet_len } else { 4 + packet_len };
        self.counter = sym::advance(self.counter, consumed);
        Ok(n)
    }
}
