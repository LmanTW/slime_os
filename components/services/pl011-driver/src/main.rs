#![no_std]
#![no_main]

//! Polled byte transport over the one PL011 register bank the generation
//! grants this driver, serving `contracts/serial-device/v2` on its endpoint.
//! Each request arrives as a call and is answered through the caller's reply
//! capability, so the driver never waits on a client.
//!
//! The driver polls. The root routes no interrupt for this port, so nothing
//! here binds one. A read returns the bytes the receive FIFO holds now, at
//! most the length asked, and an empty FIFO answers `STATUS_OK` with no bytes
//! at once. A write waits only as long as the transmit budget allows, then
//! answers `STATUS_TIMEOUT` with the bytes it took.
//!
//! When the root binds no device at the ordinal, the driver stays resident and
//! answers `STATUS_NO_DEVICE`.

use slime_components::pl011::{FIFO_DEPTH, Pl011, Regs};
use slime_components::pl011_serve::{Port, serve};
use slime_proto::serial_device_v2::REPLY_LEN;
use slime_rt::console_line::Line as ConsoleLine;
use slime_rt::{
    MAX_CAPS_PER_MSG, MAX_MSG, debug_write, exit, io_device_bind, io_mmio_map, monotonic_frequency,
    monotonic_read, recv_blocking, reply,
};

slime_rt::entry!(main);

const PEER_SLOT: u32 = 0;
const DEVICE_SLOT: u32 = 1;
const MMIO_SLOT: u32 = 2;
const MMIO_BASE: u64 = 0x0000_0020_0000_0000;
const PAGE: u32 = 4096;
/// A transmit waits at most this fraction of a second for one FIFO slot.
const BUDGET_DIVISOR: u64 = 100;

/// The mapped register bank: the first 4 KiB of the port, at `MMIO_BASE`.
struct Bank {
    base: usize,
}

impl Regs for Bank {
    fn read(&self, offset: usize) -> u32 {
        debug_assert!(offset + 4 <= PAGE as usize);
        // SAFETY: `base` is the page the root mapped for this task at
        // `MMIO_BASE`, and every offset the driver uses is below `PAGE`.
        unsafe { ((self.base + offset) as *const u32).read_volatile() }
    }
    fn write(&mut self, offset: usize, value: u32) {
        debug_assert!(offset + 4 <= PAGE as usize);
        // SAFETY: as `read`.
        unsafe { ((self.base + offset) as *mut u32).write_volatile(value) }
    }
}

fn main(_: u32) {
    // A platform with nothing behind the declared ordinal refuses the bind or
    // the map. That is the device's absence, not a fault of this driver.
    let bank = io_device_bind(DEVICE_SLOT)
        .ok()
        .and_then(|device| {
            io_mmio_map(DEVICE_SLOT, MMIO_SLOT, device.epoch, MMIO_BASE, 0, PAGE).ok()
        })
        .map(|mapping| Bank {
            base: mapping.base as usize,
        });
    let mut uart = match bank {
        None => {
            debug_write(b"[pl011-driver] device absent, refusing requests\n");
            None
        }
        Some(bank) => {
            // The clock is read only while a device is bound: with none, the
            // driver makes no root call between requests.
            let tick_hz = monotonic_frequency().unwrap_or_else(|_| fail(b"clock rate"));
            let uart = Pl011::configure(bank, (tick_hz / BUDGET_DIVISOR).max(1));
            ConsoleLine::<128>::new()
                .bytes(b"[pl011-driver] port bound fifo=")
                .decimal(FIFO_DEPTH as u64)
                .bytes(b"\n")
                .emit();
            Some(Line { uart })
        }
    };

    loop {
        let mut bytes = [0u8; MAX_MSG];
        let mut caps = [0u64; MAX_CAPS_PER_MSG];
        let received = recv_blocking(PEER_SLOT, &mut bytes, &mut caps);
        if received < 0 {
            fail(b"peer receive");
        }
        let mut answer = [0u8; REPLY_LEN];
        let len = serve(uart.as_mut(), &bytes[..received as usize]).encode(&mut answer);
        // The request arrived as a call, so its sender is parked on this
        // answer and the reply capability cannot block. That capability lives
        // only until the next receive, so the answer goes out first.
        if reply(&answer[..len]) < 0 {
            fail(b"answer");
        }
    }
}

/// The bound port as `pl011_serve` sees it: transmit waits on the clock.
struct Line {
    uart: Pl011<Bank>,
}

impl Port for Line {
    fn write(&mut self, bytes: &[u8]) -> Result<(), usize> {
        self.uart
            .transmit(bytes, &mut now)
            .map_err(|timeout| timeout.written)
    }
    fn read(&mut self, out: &mut [u8]) -> (usize, usize) {
        let got = self.uart.receive(out);
        (got.count, got.errors)
    }
    fn flags(&self) -> u32 {
        self.uart.flags()
    }
}

fn now() -> u64 {
    monotonic_read().unwrap_or_else(|_| fail(b"monotonic read"))
}

fn fail(reason: &[u8]) -> ! {
    ConsoleLine::<256>::new()
        .bytes(b"[pl011-driver] fail: ")
        .bytes(reason)
        .bytes(b"\n")
        .emit();
    exit(1)
}
