//! A byte-budgeted log accounting for a component whose generation declares
//! how many log bytes it may emit before activation, rather than an
//! unbounded `debug_write` stream.
//!
//! Pure accounting: this module tracks a remaining byte budget and decides
//! whether the next write fits, but performs no I/O itself -- the caller
//! writes the bytes only after `BoundedLog::charge` accepts them, so a
//! denied write never reaches the console. RP5 needs this because no
//! existing mechanism bounds a component's own log output the way
//! `private_heap`/`shared_buffer`/`io_resource` already bound memory,
//! buffers, and driver requests: every `debug_write` call in this
//! repository today is unbudgeted.

/// A single log write exceeded the caller's own single-write ceiling, or the
/// component's total declared budget for its lifetime.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LogError {
    /// One write's own length exceeds the largest single write this budget
    /// ever admits, independent of how much budget remains.
    WriteTooLarge,
    /// The write would fit on its own, but not enough budget remains.
    BudgetExhausted,
}

#[derive(Clone, Copy, Debug)]
pub struct BoundedLog {
    remaining: usize,
    max_write: usize,
    charged: usize,
    denials: usize,
}

impl BoundedLog {
    /// `budget_bytes` bounds every write this log ever admits, summed over
    /// its lifetime; `max_write_bytes` additionally bounds any single write,
    /// so one call cannot consume the whole budget by itself.
    pub const fn new(budget_bytes: usize, max_write_bytes: usize) -> Self {
        Self {
            remaining: budget_bytes,
            max_write: max_write_bytes,
            charged: 0,
            denials: 0,
        }
    }
    /// Declare `len` bytes about to be written. Returns `Ok(())` once the
    /// caller may write exactly `len` bytes and charges them against the
    /// budget; returns `Err` and charges nothing if `len` cannot be admitted.
    pub fn charge(&mut self, len: usize) -> Result<(), LogError> {
        if len > self.max_write {
            self.denials += 1;
            return Err(LogError::WriteTooLarge);
        }
        if len > self.remaining {
            self.denials += 1;
            return Err(LogError::BudgetExhausted);
        }
        self.remaining -= len;
        self.charged += len;
        Ok(())
    }
    pub const fn remaining(&self) -> usize {
        self.remaining
    }
    pub const fn charged(&self) -> usize {
        self.charged
    }
    pub const fn denials(&self) -> usize {
        self.denials
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writes_within_budget_are_charged_and_reduce_remaining() {
        let mut log = BoundedLog::new(100, 40);
        assert_eq!(log.charge(30), Ok(()));
        assert_eq!(log.remaining(), 70);
        assert_eq!(log.charged(), 30);
        assert_eq!(log.charge(40), Ok(()));
        assert_eq!(log.remaining(), 30);
        assert_eq!(log.charged(), 70);
        assert_eq!(log.denials(), 0);
    }

    #[test]
    fn a_single_write_over_the_per_write_ceiling_is_denied_even_with_budget_left() {
        let mut log = BoundedLog::new(1000, 40);
        assert_eq!(log.charge(41), Err(LogError::WriteTooLarge));
        assert_eq!(log.remaining(), 1000);
        assert_eq!(log.charged(), 0);
        assert_eq!(log.denials(), 1);
    }

    #[test]
    fn a_write_that_would_exceed_remaining_budget_is_denied_and_charges_nothing() {
        let mut log = BoundedLog::new(50, 40);
        assert_eq!(log.charge(30), Ok(()));
        assert_eq!(log.charge(25), Err(LogError::BudgetExhausted));
        assert_eq!(log.remaining(), 20);
        assert_eq!(log.charged(), 30);
        assert_eq!(log.denials(), 1);
    }

    #[test]
    fn zero_length_writes_always_succeed_and_never_deny() {
        let mut log = BoundedLog::new(0, 0);
        assert_eq!(log.charge(0), Ok(()));
        assert_eq!(log.denials(), 0);
    }
}
