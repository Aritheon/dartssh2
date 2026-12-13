//! diffie-hellman-group14-sha256 over AWS-LC's DH (Task 6). Placeholder: refuses until built.
#![forbid(unsafe_code)]

use crate::error::Error;
use zeroize::Zeroizing;

pub struct Dh;

impl Dh {
    pub fn generate() -> Result<(Dh, Vec<u8>), Error> {
        Err(Error::Arg)
    }
    pub fn with_private(_x: &[u8]) -> Result<(Dh, Vec<u8>), Error> {
        Err(Error::Arg)
    }
    pub fn compute(&self, _f: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
        Err(Error::Arg)
    }
}
