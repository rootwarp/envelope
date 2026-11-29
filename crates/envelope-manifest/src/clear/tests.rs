use core::cell::Cell;

use super::*;

/// A value that records its clear, because the memory of a dropped value
/// cannot be read in safe code.
struct Probe<'a>(&'a Cell<bool>);

impl Zeroize for Probe<'_> {
    fn zeroize(&mut self) {
        self.0.set(true);
    }
}

#[test]
fn test_drop_clears_the_value() {
    let cleared = Cell::new(false);
    let held = ClearOnDrop::new(Probe(&cleared));
    assert!(!cleared.get(), "the value was cleared before the drop");
    drop(held);
    assert!(cleared.get(), "the drop did not clear the value");
}

#[test]
fn test_get_gives_the_value() {
    let held = ClearOnDrop::new([0x5a_u8; 4]);
    assert_eq!(held.get(), &[0x5a; 4]);
}
