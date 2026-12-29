/// Sliding window size in bits for anti-replay protection.
pub const REPLAY_WINDOW_BITS: usize = 2048;
const WINDOW_WORDS: usize = REPLAY_WINDOW_BITS / 64;

/// 2048-bit sliding window anti-replay tracker.
/// Only call `check_and_mark` AFTER AEAD authentication succeeds.
#[derive(Debug, Clone)]
pub struct ReplayWindow {
    highest: u64,
    bitmap: [u64; WINDOW_WORDS],
    initialized: bool,
}

impl Default for ReplayWindow {
    fn default() -> Self {
        Self::new()
    }
}

impl ReplayWindow {
    pub fn new() -> Self {
        Self {
            highest: 0,
            bitmap: [0u64; WINDOW_WORDS],
            initialized: false,
        }
    }

    #[inline]
    fn bit_coords(counter: u64) -> (usize, u64) {
        let idx = (counter as usize) & (REPLAY_WINDOW_BITS - 1);
        (idx / 64, 1u64 << (idx % 64))
    }

    #[inline]
    fn test_bit(&self, counter: u64) -> bool {
        let (word, mask) = Self::bit_coords(counter);
        (self.bitmap[word] & mask) != 0
    }

    #[inline]
    fn set_bit(&mut self, counter: u64) {
        let (word, mask) = Self::bit_coords(counter);
        self.bitmap[word] |= mask;
    }

    #[inline]
    fn clear_bit(&mut self, counter: u64) {
        let (word, mask) = Self::bit_coords(counter);
        self.bitmap[word] &= !mask;
    }

    /// Returns `true` if `counter` is fresh and has been recorded, `false` if replayed/too old.
    pub fn check_and_mark(&mut self, counter: u64) -> bool {
        if !self.initialized {
            self.initialized = true;
            self.highest = counter;
            self.bitmap = [0u64; WINDOW_WORDS];
            self.set_bit(counter);
            return true;
        }

        if counter > self.highest {
            let diff = counter - self.highest;
            if diff >= REPLAY_WINDOW_BITS as u64 {
                self.bitmap = [0u64; WINDOW_WORDS];
            } else {
                for step in 1..=diff {
                    self.clear_bit(self.highest + step);
                }
            }
            self.highest = counter;
            self.set_bit(counter);
            return true;
        }

        let diff = self.highest - counter;
        if diff >= REPLAY_WINDOW_BITS as u64 {
            return false;
        }

        if self.test_bit(counter) {
            return false;
        }
        self.set_bit(counter);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replay_window_handles_1500_out_of_order_packets() {
        let mut w = ReplayWindow::new();
        assert!(w.check_and_mark(1500));
        // Deliver 1499 down to 0 completely out of order.
        for c in (0..1500).rev() {
            assert!(w.check_and_mark(c), "expected fresh counter {c} to pass");
        }
        // Every single one must now be rejected as duplicate.
        for c in 0..=1500 {
            assert!(!w.check_and_mark(c), "expected duplicate counter {c} to fail");
        }
    }

    #[test]
    fn replay_window_rejects_expired_beyond_2048_and_duplicates() {
        let mut w = ReplayWindow::new();
        assert!(w.check_and_mark(3000));

        // Exact lower boundary: 3000 - 2047 = 953 is allowed once.
        assert!(w.check_and_mark(953));
        assert!(!w.check_and_mark(953));

        // Older than 2048: 3000 - 2048 = 952 is rejected.
        assert!(!w.check_and_mark(952));
        assert!(!w.check_and_mark(0));

        // Duplicate highest is rejected.
        assert!(!w.check_and_mark(3000));

        // Large jump forward clears stale bits cleanly.
        assert!(w.check_and_mark(10_000));
        assert!(!w.check_and_mark(3000));
        assert!(w.check_and_mark(10_000 - 2047));
        assert!(!w.check_and_mark(10_000 - 2048));
    }
}
