#![no_std]
#![no_main]

//! The `sel4-serial` plane's subject: runs the nine cases of
//! `slime_components::pl011_probe` against the PL011 driver and against the
//! 16550 driver bound to a port the root did not inventory.
//!
//! The component owns two endpoints and the clock. The cases, the requests and
//! every line they print are the library's, so the host tests judge the same
//! sequence the gate reads. Once it has printed its closing line the probe
//! prints nothing more and yields forever, so it stays quiet while the shell's
//! input is asserted.

use slime_components::pl011_probe::{self, Peer, Sink};
use slime_proto::serial_device_v2::{REPLY_LEN, REQUEST_LEN};
use slime_rt::console_line::Line;
use slime_rt::{
    MAX_MSG, call, debug_write, exit, monotonic_frequency, monotonic_read, resolve_binding,
    yield_now,
};

slime_rt::entry!(main);

/// Seconds the burst read polls before it gives up on the host end.
const BURST_WAIT_SECONDS: u64 = 20;

/// A driver reached through one declared endpoint.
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

/// One finished line goes to the console as one record.
struct Console;

impl Sink for Console {
    fn line(&mut self, bytes: &[u8]) {
        let mut record = [0u8; 192];
        let take = bytes.len().min(record.len() - 1);
        record[..take].copy_from_slice(&bytes[..take]);
        record[take] = b'\n';
        debug_write(&record[..=take]);
    }
}

fn binding(name: &[u8]) -> u32 {
    resolve_binding(name).unwrap_or_else(|_| fail(b"binding"))
}

fn fail(reason: &[u8]) -> ! {
    Line::<128>::new()
        .bytes(b"[serial-probe] fail: ")
        .bytes(reason)
        .bytes(b"\n")
        .emit();
    exit(1)
}

fn main(_: u32) {
    let mut pl011 = Driver {
        slot: binding(b"probe-pl011-rpc"),
    };
    let mut noport = Driver {
        slot: binding(b"probe-noport-rpc"),
    };
    let wait = monotonic_frequency()
        .unwrap_or_else(|_| fail(b"clock rate"))
        .saturating_mul(BURST_WAIT_SECONDS);
    let mut now = || monotonic_read().unwrap_or_else(|_| fail(b"monotonic read"));
    let outcome = pl011_probe::run(&mut pl011, &mut noport, &mut Console, &mut now, wait);
    if outcome.cases != pl011_probe::CASES {
        fail(b"cases");
    }
    // The composition counts this instance as required, and the root prints its
    // healthy line only while no required instance has completed. Staying live
    // keeps the line reachable whenever the probe finishes before Slisp does.
    loop {
        yield_now();
    }
}
