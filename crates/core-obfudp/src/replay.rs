/// 64-bit sliding window anti-replay tracker.
/// Only call `check_and_mark` AFTER AEAD authentication succeeds.
#[derive(Debug, Clone)]
pub struct ReplayWindow {
    highest: u64,
    bitmap: u64,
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
            bitmap: 0,
            initialized: false,
        }
    }

    /// Returns `true` if `counter` is fresh and has been recorded, `false` if replayed/too old.
    pub fn check_and_mark(&mut self, counter: u64) -> bool {
        if !self.initialized {
            self.initialized = true;
            self.highest = counter;
            self.bitmap = 1;
            return true;
        }

        if counter > self.highest {
            let diff = counter - self.highest;
            if diff >= 64 {
                self.bitmap = 1;
            } else {
                self.bitmap = (self.bitmap << diff) | 1;
            }
            self.highest = counter;
            return true;
        }

        let diff = self.highest - counter;
        if diff >= 64 {
            return false;
        }

        let mask = 1u64 << diff;
        if self.bitmap & mask != 0 {
            return false;
        }
        self.bitmap |= mask;
        true
    }
}
