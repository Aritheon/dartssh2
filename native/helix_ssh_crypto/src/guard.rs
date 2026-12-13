//! Panic containment (spec §5.5): a panic never crosses `extern "C"`, and a handle whose
//! operation panicked is poisoned for good.
#![forbid(unsafe_code)]

use crate::error::Error;
use std::panic::{AssertUnwindSafe, catch_unwind};

/// What every opaque handle (`hsc_kex`, `hsc_dir`, `hsc_key`) points at.
pub struct Handle<T> {
    poisoned: bool,
    inner: T,
}

impl<T> Handle<T> {
    pub fn new(inner: T) -> Self {
        Handle {
            poisoned: false,
            inner,
        }
    }

    pub fn is_poisoned(&self) -> bool {
        self.poisoned
    }

    /// Read-only access for calls that cannot fail half-way (e.g. `sealed_len`).
    pub fn get(&self) -> Result<&T, Error> {
        if self.poisoned {
            Err(Error::Poisoned)
        } else {
            Ok(&self.inner)
        }
    }

    /// Runs `f` on the inner value; a panic inside poisons the handle and returns `Internal`.
    pub fn call<R>(&mut self, f: impl FnOnce(&mut T) -> Result<R, Error>) -> Result<R, Error> {
        if self.poisoned {
            return Err(Error::Poisoned);
        }
        let inner = &mut self.inner;
        match catch_unwind(AssertUnwindSafe(|| f(inner))) {
            Ok(r) => r,
            Err(_) => {
                self.poisoned = true;
                Err(Error::Internal)
            }
        }
    }
}

/// Outermost wrapper of every `extern "C"` body: a panic becomes `Internal`.
pub fn boundary<R>(f: impl FnOnce() -> Result<R, Error>) -> Result<R, Error> {
    catch_unwind(AssertUnwindSafe(f)).unwrap_or(Err(Error::Internal))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[allow(clippy::panic)] // the panic under test
    fn panic_returns_internal_then_poisoned() {
        let mut h = Handle::new(5u32);
        assert_eq!(h.call(|v| Ok(*v)), Ok(5));
        let r: Result<(), Error> = h.call(|_| -> Result<(), Error> { panic!("boom") });
        assert_eq!(r, Err(Error::Internal));
        assert!(h.is_poisoned());
        assert_eq!(h.call(|v| Ok(*v)), Err(Error::Poisoned));
        assert_eq!(h.get().err(), Some(Error::Poisoned));
    }

    #[test]
    #[allow(clippy::panic)] // the panic under test
    fn boundary_catches_panics_without_a_handle() {
        let r: Result<(), Error> = boundary(|| -> Result<(), Error> { panic!("boom") });
        assert_eq!(r, Err(Error::Internal));
        assert_eq!(boundary(|| Ok(1)), Ok(1));
    }
}
