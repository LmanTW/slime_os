#![no_std]
#![no_main]

//! The owner of a composition that runs the Zenoh service with a holder that breaks the protocol.
//!
//! The service ends once every holder the grants name has settled. The hostile holder detaches and then sends one more
//! request, so a holder that is still attached has to keep the service running until that request arrives. This component
//! spawns the service, the peer and the subscriber, runs the hostile holder to its exit, and only then spawns the
//! publisher. The subscriber and the publisher have not settled while the hostile holder runs.

use slime_rt::console_line::Line;
use slime_rt::{Termination, exit, resolve_binding, supervision_status, yield_now};

slime_rt::entry!(main);

const NAME: &[u8] = b"zenoh-hostile-supervisor";

/// Polls a child's handle. The composition's own deadline bounds the whole run, so this loop waits without a limit.
fn wait_for(handle: u32) -> Termination {
    loop {
        match supervision_status(handle) {
            Ok(Some(outcome)) => return outcome,
            Ok(None) => yield_now(),
            Err(_) => fail(b"supervision status"),
        }
    }
}

fn spawn(executable: &[u8]) -> u32 {
    let slot = resolve_binding(executable).unwrap_or_else(|_| fail(b"executable"));
    slime_rt::spawn(slot, &[])
        .unwrap_or_else(|_| fail(b"spawn"))
        .supervision_slot
}

fn main(_: u32) {
    let network = spawn(b"zenoh-network-executable");
    let peer = spawn(b"zenoh-peer-executable");
    let beta = spawn(b"zenoh-beta-executable");
    let service = spawn(b"zenoh-service-executable");

    let mallory = spawn(b"zenoh-mallory-executable");
    if wait_for(mallory) != Termination::Exit(0) {
        fail(b"mallory did not exit 0");
    }
    say(b"[zenoh-hostile-supervisor] holder mallory exited cleanly\n");

    let alpha = spawn(b"zenoh-alpha-executable");
    for (label, handle) in [
        (&b"alpha"[..], alpha),
        (&b"beta"[..], beta),
        (&b"service"[..], service),
        (&b"peer"[..], peer),
        (&b"network"[..], network),
    ] {
        if wait_for(handle) != Termination::Exit(0) {
            Line::<128>::new()
                .bytes(b"[zenoh-hostile-supervisor] fail: ")
                .bytes(label)
                .bytes(b" did not exit 0\n")
                .emit();
            exit(1)
        }
    }
    say(b"[zenoh-hostile-supervisor] all components exited cleanly\n");
    exit(0)
}

fn say(text: &[u8]) {
    Line::<128>::new().bytes(text).emit();
}

fn fail(reason: &[u8]) -> ! {
    Line::<128>::new()
        .bytes(b"[")
        .bytes(NAME)
        .bytes(b"] fail: ")
        .bytes(reason)
        .bytes(b"\n")
        .emit();
    exit(1)
}
