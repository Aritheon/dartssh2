//! Internal error type. Carries no bytes, so no secret can travel in an error (spec §5.5).
#![forbid(unsafe_code)]

use crate::consts::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Arg,
    Packet,
    Mac,
    PeerKey,
    Sig,
    Internal,
    Poisoned,
    NotReady,
    Key,
    KeyWeak,
}

impl Error {
    pub fn code(self) -> i32 {
        match self {
            Error::Arg => HSC_ERR_ARG,
            Error::Packet => HSC_ERR_PACKET,
            Error::Mac => HSC_ERR_MAC,
            Error::PeerKey => HSC_ERR_PEER_KEY,
            Error::Sig => HSC_ERR_SIG,
            Error::Internal => HSC_ERR_INTERNAL,
            Error::Poisoned => HSC_ERR_POISONED,
            Error::NotReady => HSC_ERR_NOT_READY,
            Error::Key => HSC_ERR_KEY,
            Error::KeyWeak => HSC_ERR_KEY_WEAK,
        }
    }
}

/// Map any aws-lc-rs failure to `Internal` (used where the input was already validated).
impl From<aws_lc_rs::error::Unspecified> for Error {
    fn from(_: aws_lc_rs::error::Unspecified) -> Self {
        Error::Internal
    }
}

pub fn code(r: Result<(), Error>) -> i32 {
    match r {
        Ok(()) => HSC_OK,
        Err(e) => e.code(),
    }
}
