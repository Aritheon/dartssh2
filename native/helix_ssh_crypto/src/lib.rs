//! helix_ssh_crypto: the native SSH transport crypto behind `include/helix_ssh_crypto.h`.
//!
//! `unsafe` lives only in `ffi.rs` and `dh.rs`. Every other module is `#![forbid(unsafe_code)]`.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    unsafe_op_in_unsafe_fn
)]

pub mod consts;
pub mod dh;
pub mod error;
pub mod ffi;
pub mod guard;
pub mod init;
pub mod kdf;
pub mod kex;
pub mod packet;
pub mod sig;
pub mod sym;
