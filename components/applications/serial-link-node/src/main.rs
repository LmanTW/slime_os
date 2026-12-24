#![no_std]
#![no_main]

//! The serial link node: a Zenoh connector link over QEMU virt's second serial port.
//!
//! The component owns one endpoint to the PL011 driver and the clock. The link, the framing and the device calls are the library's
//! `zenoh_serial_node`, so the host test judges the same sequence the gate reads. The node prints one line for each step. Once it
//! has closed its session it prints nothing more and yields forever, because `init` supervises it as a resident instance and ends
//! the boot when a resident instance ends.

use slime_components::pl011_probe::Peer;
use slime_components::tick_clock::TickClock;
use slime_components::zenoh_serial_node::{self as node, Step};
use slime_proto::serial_device_v2::{REPLY_LEN, REQUEST_LEN};
use slime_rt::console_line::Line;
use slime_rt::{
    MAX_MSG, call, exit, monotonic_frequency, monotonic_read, resolve_binding, yield_now,
};

slime_rt::entry!(main);

/// The driver, reached through the one declared endpoint.
struct Driver {
    slot: u32,
}

impl Peer for Driver {
    fn call(&mut self, request: &[u8; REQUEST_LEN]) -> Option<[u8; REPLY_LEN]> {
        let mut answer = [0u8; MAX_MSG];
        let received = call(self.slot, request, &mut answer);
        if received < REPLY_LEN as i64 {
            return None;
        }
        let mut reply = [0u8; REPLY_LEN];
        reply.copy_from_slice(&answer[..REPLY_LEN]);
        Some(reply)
    }
}

fn fail(reason: &[u8]) -> ! {
    Line::<128>::new()
        .bytes(b"[serial-link] fail: ")
        .bytes(reason)
        .bytes(b"\n")
        .emit();
    exit(1)
}

fn main(_: u32) {
    let slot = resolve_binding(b"link-pl011-rpc").unwrap_or_else(|_| fail(b"binding"));
    let rate = monotonic_frequency().unwrap_or_else(|_| fail(b"clock rate"));
    let base = monotonic_read().unwrap_or_else(|_| fail(b"clock read"));
    let clock = TickClock::new(rate, base).unwrap_or_else(|_| fail(b"clock rate too slow"));
    Line::<64>::new()
        .bytes(b"[serial-link] role connector\n")
        .emit();
    let outcome = node::run(
        Driver { slot },
        || clock.millis(monotonic_read().unwrap_or_else(|_| fail(b"clock read"))) as u64,
        |step| {
            match step {
                Step::Open => Line::<64>::new()
                    .bytes(b"[serial-link] session open\n")
                    .emit(),
                Step::Closing => Line::<64>::new()
                    .bytes(b"[serial-link] session closing\n")
                    .emit(),
            };
        },
        yield_now,
    );
    if let Err(failure) = outcome {
        fail(failure.reason());
    }
    Line::<64>::new()
        .bytes(b"[serial-link] session closed\n")
        .emit();
    // The composition counts this instance as required, and init ends the boot when a required instance ends.
    loop {
        yield_now();
    }
}
