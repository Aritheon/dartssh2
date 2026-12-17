//! diffie-hellman-group14-sha256. Expected values come from Python big-integer arithmetic with
//! the RFC 3526 prime derived from its formula (2^2048 - 2^1984 - 1 + 2^64 * (floor(2^1918 pi) +
//! 124476)), independent of AWS-LC.

mod common;

use aws_lc_rs::digest::{self, SHA256};
use common::hex;
use helix_ssh_crypto::consts::HSC_KEX_DH_G14_SHA256;
use helix_ssh_crypto::dh::Dh;
use helix_ssh_crypto::error::Error;
use helix_ssh_crypto::kdf::mpint;
use helix_ssh_crypto::kex::Kex;

const P_HEX: &str = "ffffffffffffffffc90fdaa22168c234c4c6628b80dc1cd129024e088a67cc74020bbea63b139b22514a08798e3404ddef9519b3cd3a431b302b0a6df25f14374fe1356d6d51c245e485b576625e7ec6f44c42e9a637ed6b0bff5cb6f406b7edee386bfb5a899fa5ae9f24117c4b1fe649286651ece45b3dc2007cb8a163bf0598da48361c55d39a69163fa8fd24cf5f83655d23dca3ad961c62f356208552bb9ed529077096966d670c354e4abc9804f1746c08ca18217c32905e462e36ce3be39e772c180e86039b2783a2ec07a28fb5c55df06f4c52c9de2bcbf6955817183995497cea956ae515d2261898fa051015728e5a8aacaa68ffffffffffffffff";
const X_HEX: &str = "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f20";
const E_HEX: &str = "b04ca0b2311440d424cd87a055cc7ab8b62f75389a33e4563299e29ec229dbf3116dea535cae7c3e0a901ea53571a824bf49774b9e92253a2cfa4cccacb06df948a5503b67485fefe77a10e3d3f93140c4dd4e17e873a8b047a6de84bfcf8f35461b7a9d8692aa8f892c4db51c5825d3c860d027f1ce87e4b9bc8527cd658499f5e21cdfb366d2ddd95a8079156a4f92e992aadebc80e71d8d0310de0a5cb765cc183552ed73fdb16b347e2d6c4fe8354d8d78c181db7ba7d577c28eab35101f86fc356e27d051076f246bdd8711feea95f0f23d9e7bbbb26525abc0bcf610c3c595cb76e96bf0828b1375d2be1000a3d42a627f7acfccad942396c4d3ab7041";
const F_HEX: &str = "1ad337012772a4f800c0ff25ed623ded83afbfc31b0203d8c0817e174578098395d743717e224c6271fd2ffc1dac9ef4d75a2a6ed936499633ded10898802bc670b6398b01cf39dd868c5efabb833bab68d3af7fdfba780c091d136ad47a93304dcc9905225b9b2c63dd8c8ceea6539690db1c3ff176db30df380ee1cbee43bfc8a8a6157881154b531b79f8fccaf0e4f3da629f15b25fcc971a316da4a5834eb79f303077f259335026986ca6b92ee4ebd67767880677577ab3f27e70e87e407b0752345adea117765a93419c7c22e15ad5ffd7fbcf8bafbb77f8b620ef93826123f5552440b9c55902341e8a454c4301b31b5dd60b93370f052bb1b47dd5af";
const Z_HEX: &str = "c37d1510c916bc9ebbdcb703a23bb34405a55c9e55c6f4fa715816c382765e662b3fd5e5eb3e8a9345706fb16d88b4655d4958421df7b3580726923d9fc4d5b306639ccce9601ef2c1c640bb8ceec6ed4f1603134b94dc530dbc4c1bee3c3fe9ed457a31a806095fb14cb3ad1e7428d0bc7d9eddd161d962e17dff39e7cf9b1c197c550d6726596ec09d63c63738cbf2e64e318eb6a242ca472d5bf4099926c934f93785e7fbeb078ae4c8c9bb94221af664f6e8adca9e75404eb632426199da30eedbfeb705d8bdd77e0afebc986cec7b053214437f7c681b6d6f51bc8d55a0e331e7ffa3b3b183e089b70a5033d675ae1bc124d54ea4a22bcfe78abd70abd0";

fn add_small(be: &[u8], d: i32) -> Vec<u8> {
    let mut v = be.to_vec();
    let mut carry = d;
    for b in v.iter_mut().rev() {
        let x = *b as i32 + carry;
        *b = x.rem_euclid(256) as u8;
        carry = x.div_euclid(256);
        if carry == 0 {
            break;
        }
    }
    if carry > 0 {
        v.insert(0, carry as u8);
    }
    v
}

#[test]
fn dh_kat_python() {
    let (dh, e) = Dh::with_private(&hex(X_HEX)).unwrap();
    assert_eq!(e, hex(E_HEX), "e = g^x mod p, minimal big-endian");
    assert_eq!(
        &dh.compute(&hex(F_HEX)).unwrap()[..],
        &hex(Z_HEX)[..],
        "Z padded to 256 bytes"
    );
}

#[test]
fn f_out_of_range() {
    let p = hex(P_HEX);
    let (dh, _) = Dh::with_private(&hex(X_HEX)).unwrap();
    let mut two_2048 = vec![1u8];
    two_2048.extend(vec![0u8; 256]);
    for (name, f) in [
        ("0", vec![0u8]),
        ("1", vec![1u8]),
        ("p-1", add_small(&p, -1)),
        ("p", p.clone()),
        ("p+1", add_small(&p, 1)),
        ("2^2048", two_2048),
        ("empty", vec![]),
    ] {
        assert_eq!(dh.compute(&f).err(), Some(Error::PeerKey), "f = {name}");
    }
    // M2 (OpenSSH dh_pub_is_valid): fewer than 4 bits set is refused even when in range.
    assert_eq!(
        dh.compute(&[2u8]).err(),
        Some(Error::PeerKey),
        "f = 2 has 1 bit set"
    );
    assert_eq!(
        dh.compute(&[0x07]).err(),
        Some(Error::PeerKey),
        "3 bits set"
    );
    assert!(
        dh.compute(&[0x0f]).is_ok(),
        "f = 0x0f: in range, 4 bits set"
    );
    assert!(
        dh.compute(&add_small(&p, -2)).is_ok(),
        "f = p-2 is in range"
    );
}

#[test]
fn f_leading_zeros_ok_but_258_bytes_rejected() {
    let (dh, _) = Dh::with_private(&hex(X_HEX)).unwrap();
    let f = hex(F_HEX);
    let mut z1 = vec![0u8; 257 - f.len()];
    z1.extend_from_slice(&f);
    assert_eq!(&dh.compute(&z1).unwrap()[..], &hex(Z_HEX)[..]);
    let mut z2 = vec![0u8; 258 - f.len()];
    z2.extend_from_slice(&f);
    assert_eq!(dh.compute(&z2).err(), Some(Error::PeerKey));
}

#[test]
fn generated_keys_agree_and_e_is_minimal() {
    let (a, ea) = Dh::generate().unwrap();
    let (b, eb) = Dh::generate().unwrap();
    assert!(ea[0] != 0 && ea.len() <= 256 && ea.len() > 200);
    assert_eq!(&a.compute(&eb).unwrap()[..], &b.compute(&ea).unwrap()[..]);
}

#[test]
fn private_key_input_checked() {
    assert!(Dh::with_private(&[]).is_err());
    assert!(Dh::with_private(&[1u8; 257]).is_err());
}

#[test]
fn dh_kex_h_matches() {
    let (mut k, e) = Kex::with_keys(HSC_KEX_DH_G14_SHA256, &hex(X_HEX)).unwrap();
    assert_eq!(e, hex(E_HEX));
    let h = k.finish(&hex(F_HEX), b"prefix").unwrap();
    let want = digest::digest(&SHA256, &[&b"prefix"[..], &mpint(&hex(Z_HEX))].concat());
    assert_eq!(h, want.as_ref());
    let (mut k, _) = Kex::new(HSC_KEX_DH_G14_SHA256).unwrap();
    assert_eq!(k.finish(&[1u8], b"prefix"), Err(Error::PeerKey));
}
