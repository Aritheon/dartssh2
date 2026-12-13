//! One constant per `#define HSC_*` in the header (same names and values; `tests/header.rs`
//! keeps the two in step).
#![forbid(unsafe_code)]

pub const HSC_ABI_VERSION: u32 = 1;

pub const HSC_OK: i32 = 0;
pub const HSC_ERR_ARG: i32 = 1;
pub const HSC_ERR_PACKET: i32 = 2;
pub const HSC_ERR_MAC: i32 = 3;
pub const HSC_ERR_PEER_KEY: i32 = 4;
pub const HSC_ERR_SIG: i32 = 5;
pub const HSC_ERR_INTERNAL: i32 = 6;
pub const HSC_ERR_POISONED: i32 = 7;
pub const HSC_ERR_NOT_READY: i32 = 8;
pub const HSC_ERR_KEY: i32 = 9;
pub const HSC_ERR_KEY_WEAK: i32 = 10;

pub const HSC_KEX_MLKEM768_X25519_SHA256: u32 = 1;
pub const HSC_KEX_CURVE25519_SHA256: u32 = 2;
pub const HSC_KEX_ECDH_P256: u32 = 3;
pub const HSC_KEX_ECDH_P384: u32 = 4;
pub const HSC_KEX_ECDH_P521: u32 = 5;
pub const HSC_KEX_DH_G14_SHA256: u32 = 6;

pub const HSC_CIPHER_AES128_CTR: u32 = 1;
pub const HSC_CIPHER_AES256_CTR: u32 = 2;
pub const HSC_MAC_HMAC_SHA256: u32 = 1;
pub const HSC_MAC_HMAC_SHA512: u32 = 2;
pub const HSC_MAC_HMAC_SHA256_ETM: u32 = 3;
pub const HSC_MAC_HMAC_SHA512_ETM: u32 = 4;

pub const HSC_SIG_ED25519: u32 = 1;
pub const HSC_SIG_ECDSA_P256: u32 = 2;
pub const HSC_SIG_ECDSA_P384: u32 = 3;
pub const HSC_SIG_ECDSA_P521: u32 = 4;
pub const HSC_SIG_RSA_SHA256: u32 = 5;

pub const HSC_KEX_PUB_MAX: usize = 1216;
pub const HSC_HASH_MAX: usize = 64;
pub const HSC_SIG_MAX: usize = 1024;
pub const HSC_RECV_PACKET_MAX: usize = 35000;
pub const HSC_SEND_PACKET_MAX: usize = 262144;

macro_rules! all {
    ($($name:ident),* $(,)?) => {
        /// Every constant above as (name, value), for the header test.
        pub const ALL: &[(&str, i64)] = &[$((stringify!($name), $name as i64)),*];
    };
}

all!(
    HSC_ABI_VERSION,
    HSC_OK,
    HSC_ERR_ARG,
    HSC_ERR_PACKET,
    HSC_ERR_MAC,
    HSC_ERR_PEER_KEY,
    HSC_ERR_SIG,
    HSC_ERR_INTERNAL,
    HSC_ERR_POISONED,
    HSC_ERR_NOT_READY,
    HSC_ERR_KEY,
    HSC_ERR_KEY_WEAK,
    HSC_KEX_MLKEM768_X25519_SHA256,
    HSC_KEX_CURVE25519_SHA256,
    HSC_KEX_ECDH_P256,
    HSC_KEX_ECDH_P384,
    HSC_KEX_ECDH_P521,
    HSC_KEX_DH_G14_SHA256,
    HSC_CIPHER_AES128_CTR,
    HSC_CIPHER_AES256_CTR,
    HSC_MAC_HMAC_SHA256,
    HSC_MAC_HMAC_SHA512,
    HSC_MAC_HMAC_SHA256_ETM,
    HSC_MAC_HMAC_SHA512_ETM,
    HSC_SIG_ED25519,
    HSC_SIG_ECDSA_P256,
    HSC_SIG_ECDSA_P384,
    HSC_SIG_ECDSA_P521,
    HSC_SIG_RSA_SHA256,
    HSC_KEX_PUB_MAX,
    HSC_HASH_MAX,
    HSC_SIG_MAX,
    HSC_RECV_PACKET_MAX,
    HSC_SEND_PACKET_MAX,
);
