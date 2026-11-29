//! The holder of a secret value of this crate.
//!
//! The crate depends on no workspace crate (D4), so it cannot use the secret
//! type of `envelope-age`. [`ClearOnDrop`] is the small form of that type
//! that this crate needs: it clears its value when it is dropped (AD-6).

use zeroize::{Zeroize, ZeroizeOnDrop};

/// A value that is cleared when it is dropped.
///
/// The type has no `Debug`, no `Clone` and no `Deref`. Only
/// [`ClearOnDrop::get`] gives the value.
pub(crate) struct ClearOnDrop<T: Zeroize>(T);

impl<T: Zeroize> ClearOnDrop<T> {
    /// Holds `value`. The holder clears it when it is dropped.
    pub(crate) fn new(value: T) -> ClearOnDrop<T> {
        ClearOnDrop(value)
    }

    /// Gives the value.
    pub(crate) fn get(&self) -> &T {
        &self.0
    }
}

impl<T: Zeroize> Drop for ClearOnDrop<T> {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl<T: Zeroize> ZeroizeOnDrop for ClearOnDrop<T> {}

#[cfg(test)]
mod tests;
