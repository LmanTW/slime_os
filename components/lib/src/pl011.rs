//! Polled transmit and receive for an ARM PL011 UART.
//!
//! Pure register sequencing over a caller-supplied [`Regs`] and clock. The
//! driver owns the mapping. This module sets no baud rate: the line is
//! whatever the platform left, and QEMU's PL011 takes every byte at once.
//! Every wait on the transmit side has a deadline, so a stuck transmitter
//! never hangs the caller. A receive never waits: it returns the bytes the
//! FIFO holds now.

/// Register access by byte offset from the start of the register bank.
pub trait Regs {
    fn read(&self, offset: usize) -> u32;
    fn write(&mut self, offset: usize, value: u32);
}

pub const DR: usize = 0x000;
pub const FR: usize = 0x018;
pub const LCR_H: usize = 0x02c;
pub const CR: usize = 0x030;
pub const IMSC: usize = 0x038;
pub const ICR: usize = 0x044;

/// Transmit FIFO full.
pub const FR_TXFF: u32 = 1 << 5;
/// Transmit FIFO empty: the PL011's transmitter-empty bit.
pub const FR_TXFE: u32 = 1 << 7;
/// Receive FIFO empty.
pub const FR_RXFE: u32 = 1 << 4;
/// The transmitter is shifting a character or holds one.
pub const FR_BUSY: u32 = 1 << 3;
/// Data register error bits: framing, parity, break, overrun.
pub const DR_ERROR: u32 = 0xf00;
/// Depth of each FIFO.
pub const FIFO_DEPTH: usize = 16;
/// Eight data bits and FIFOs enabled.
pub const LCR_H_8_FIFO: u32 = 0x70;
/// UART, transmitter and receiver enabled.
pub const CR_ENABLED: u32 = 0x301;
/// Clear every interrupt.
pub const ICR_ALL: u32 = 0x7ff;

/// Status reads between clock reads, so a deadline costs few clock calls.
const READS_PER_CLOCK: u32 = 16;

/// A transmit that ran out of time after `written` bytes reached the FIFO.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Timeout {
    pub written: usize,
}

/// A receive: the bytes copied out and how many of them carried a line error.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Received {
    pub count: usize,
    pub errors: usize,
}

pub struct Pl011<R: Regs> {
    regs: R,
    budget_ticks: u64,
}

impl<R: Regs> Pl011<R> {
    /// Enable the UART with FIFOs, eight data bits, and every interrupt masked.
    /// The driver polls, so no interrupt source stays armed. `budget_ticks` is
    /// the longest a transmit waits for one FIFO slot or for the final drain.
    pub fn configure(mut regs: R, budget_ticks: u64) -> Self {
        regs.write(IMSC, 0);
        regs.write(ICR, ICR_ALL);
        regs.write(LCR_H, LCR_H_8_FIFO);
        regs.write(CR, CR_ENABLED);
        Self {
            regs,
            budget_ticks: budget_ticks.max(1),
        }
    }

    /// Put `bytes` in the transmit FIFO, each once a slot is free, then wait
    /// for the transmitter to drain.
    pub fn transmit(&mut self, bytes: &[u8], now: &mut impl FnMut() -> u64) -> Result<(), Timeout> {
        for (written, byte) in bytes.iter().enumerate() {
            if !wait_until(&self.regs, FR_TXFF, false, self.budget_ticks, now) {
                return Err(Timeout { written });
            }
            self.regs.write(DR, u32::from(*byte));
        }
        if !wait_until(&self.regs, FR_BUSY, false, self.budget_ticks, now) {
            return Err(Timeout {
                written: bytes.len(),
            });
        }
        Ok(())
    }

    /// Copy the bytes the receive FIFO holds into `out`, at most `out.len()`.
    /// An empty FIFO returns at once with a count of zero.
    pub fn receive(&mut self, out: &mut [u8]) -> Received {
        let mut count = 0;
        let mut errors = 0;
        while count < out.len() && self.regs.read(FR) & FR_RXFE == 0 {
            let word = self.regs.read(DR);
            if word & DR_ERROR != 0 {
                errors += 1;
            }
            out[count] = (word & 0xff) as u8;
            count += 1;
        }
        Received { count, errors }
    }

    /// The transmitter-empty bit of the flag register, which is what the
    /// `serial-device` reply's `detail` field holds.
    pub fn flags(&self) -> u32 {
        self.regs.read(FR) & FR_TXFE
    }
}

/// Wait until `mask` in the flag register equals `set`, or the budget ends.
fn wait_until<R: Regs>(
    regs: &R,
    mask: u32,
    set: bool,
    budget_ticks: u64,
    now: &mut impl FnMut() -> u64,
) -> bool {
    if (regs.read(FR) & mask != 0) == set {
        return true;
    }
    let deadline = now().saturating_add(budget_ticks);
    let mut reads = 0u32;
    loop {
        if (regs.read(FR) & mask != 0) == set {
            return true;
        }
        reads = reads.wrapping_add(1);
        if reads.is_multiple_of(READS_PER_CLOCK) && now() >= deadline {
            return false;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::{Cell, RefCell};
    use std::collections::VecDeque;
    use std::vec::Vec;

    /// A PL011 with scripted FIFOs. A transmit moves one byte to the line per
    /// `drain_reads` flag reads, and the transmit FIFO holds `FIFO_DEPTH`.
    struct Fake {
        rx: RefCell<VecDeque<u32>>,
        tx_fifo: Cell<usize>,
        tx_line: RefCell<Vec<u8>>,
        writes: RefCell<Vec<(usize, u32)>>,
        /// Flag reads that drain one transmitted byte.
        drain_reads: Cell<u32>,
        reads_since_drain: Cell<u32>,
        /// The transmitter never drains.
        stuck: bool,
    }

    impl Fake {
        fn new() -> Self {
            Self {
                rx: Default::default(),
                tx_fifo: Cell::new(0),
                tx_line: Default::default(),
                writes: Default::default(),
                drain_reads: Cell::new(2),
                reads_since_drain: Cell::new(0),
                stuck: false,
            }
        }
    }

    impl Regs for &Fake {
        fn read(&self, offset: usize) -> u32 {
            match offset {
                FR => {
                    if !self.stuck && self.tx_fifo.get() > 0 {
                        let n = self.reads_since_drain.get() + 1;
                        if n >= self.drain_reads.get() {
                            self.tx_fifo.set(self.tx_fifo.get() - 1);
                            self.reads_since_drain.set(0);
                        } else {
                            self.reads_since_drain.set(n);
                        }
                    }
                    let mut flags = 0;
                    if self.tx_fifo.get() >= FIFO_DEPTH {
                        flags |= FR_TXFF;
                    }
                    if self.tx_fifo.get() > 0 {
                        flags |= FR_BUSY;
                    } else {
                        flags |= FR_TXFE;
                    }
                    if self.rx.borrow().is_empty() {
                        flags |= FR_RXFE;
                    }
                    flags
                }
                DR => self.rx.borrow_mut().pop_front().unwrap_or(0),
                _ => 0,
            }
        }
        fn write(&mut self, offset: usize, value: u32) {
            self.writes.borrow_mut().push((offset, value));
            if offset == DR {
                self.tx_line.borrow_mut().push(value as u8);
                self.tx_fifo.set(self.tx_fifo.get() + 1);
            }
        }
    }

    const BUDGET: u64 = 1_000;

    fn clock() -> impl FnMut() -> u64 {
        let mut ticks = 0u64;
        move || {
            ticks += 10;
            ticks
        }
    }

    #[test]
    fn configure_masks_interrupts_before_it_enables_the_uart() {
        let fake = Fake::new();
        let _ = Pl011::configure(&fake, BUDGET);
        assert_eq!(
            *fake.writes.borrow(),
            [
                (IMSC, 0),
                (ICR, ICR_ALL),
                (LCR_H, LCR_H_8_FIFO),
                (CR, CR_ENABLED)
            ]
        );
    }

    #[test]
    fn configure_sets_no_baud_register() {
        let fake = Fake::new();
        let _ = Pl011::configure(&fake, BUDGET);
        assert!(
            fake.writes
                .borrow()
                .iter()
                .all(|(offset, _)| *offset != 0x024 && *offset != 0x028)
        );
    }

    #[test]
    fn a_transmit_longer_than_the_fifo_reaches_the_line_in_order() {
        let fake = Fake::new();
        let mut uart = Pl011::configure(&fake, BUDGET);
        let bytes: Vec<u8> = (0..40).collect();
        assert_eq!(uart.transmit(&bytes, &mut clock()), Ok(()));
        assert_eq!(*fake.tx_line.borrow(), bytes);
        assert_eq!(uart.flags(), FR_TXFE);
    }

    #[test]
    fn a_stuck_transmitter_times_out_with_the_bytes_it_took() {
        let mut fake = Fake::new();
        fake.stuck = true;
        let mut uart = Pl011::configure(&fake, BUDGET);
        let bytes = [7u8; 40];
        assert_eq!(
            uart.transmit(&bytes, &mut clock()),
            Err(Timeout {
                written: FIFO_DEPTH
            })
        );
    }

    #[test]
    fn a_wait_that_needs_no_waiting_reads_no_clock() {
        let fake = Fake::new();
        let regs = &fake;
        assert!(wait_until(&regs, FR_TXFF, false, BUDGET, &mut || -> u64 {
            panic!("clock read")
        }));
    }

    #[test]
    fn flags_report_only_the_transmitter_empty_bit() {
        let fake = Fake::new();
        fake.rx.borrow_mut().extend([1u32]);
        let uart = Pl011::configure(&fake, BUDGET);
        assert_eq!(uart.flags(), FR_TXFE);
    }

    #[test]
    fn a_receive_on_an_empty_fifo_returns_zero_bytes_at_once() {
        let fake = Fake::new();
        let mut uart = Pl011::configure(&fake, BUDGET);
        let mut out = [0u8; 8];
        assert_eq!(
            uart.receive(&mut out),
            Received {
                count: 0,
                errors: 0
            }
        );
    }

    #[test]
    fn a_receive_copies_at_most_the_buffer_and_leaves_the_rest() {
        let fake = Fake::new();
        fake.rx.borrow_mut().extend(1u32..=10);
        let mut uart = Pl011::configure(&fake, BUDGET);
        let mut out = [0u8; 4];
        assert_eq!(
            uart.receive(&mut out),
            Received {
                count: 4,
                errors: 0
            }
        );
        assert_eq!(out, [1, 2, 3, 4]);
        let mut rest = [0u8; 16];
        let got = uart.receive(&mut rest);
        assert_eq!(got.count, 6);
        assert_eq!(&rest[..6], &[5, 6, 7, 8, 9, 10]);
    }

    #[test]
    fn a_received_byte_with_an_error_bit_is_counted_and_kept() {
        let fake = Fake::new();
        fake.rx.borrow_mut().extend([0x41, 0x142, 0x43]);
        let mut uart = Pl011::configure(&fake, BUDGET);
        let mut out = [0u8; 8];
        let got = uart.receive(&mut out);
        assert_eq!(
            got,
            Received {
                count: 3,
                errors: 1
            }
        );
        assert_eq!(&out[..3], &[0x41, 0x42, 0x43]);
    }

    #[test]
    fn a_receive_burst_over_the_fifo_depth_concatenates_across_reads() {
        let fake = Fake::new();
        fake.rx.borrow_mut().extend(0u32..24);
        let mut uart = Pl011::configure(&fake, BUDGET);
        let mut all = Vec::new();
        let mut reads = 0;
        loop {
            let mut out = [0u8; FIFO_DEPTH];
            let got = uart.receive(&mut out);
            if got.count == 0 {
                break;
            }
            all.extend_from_slice(&out[..got.count]);
            reads += 1;
        }
        assert_eq!(all, (0..24).collect::<Vec<u8>>());
        assert_eq!(reads, 2);
    }
}
