#![no_std]
#![no_main]

//! RP5's denial half: "missing clock... session... authority fails with a
//! named error rather than fallback state." This holder receives no clock
//! grant and no network destination at all, and proves every operation a
//! node envelope needs refuses explicitly instead of silently degrading.

use slime_proto::network_service::{self, WireNetworkCompletion, WireNetworkRequest};
use slime_proto::valid_network_completion;
use slime_rt::{
    ERR_BAD_CAP, ERR_SUCCESS, ERR_WOULDBLOCK, MAX_CAPS_PER_MSG, MAX_MSG, debug_write, exit,
    monotonic_frequency, monotonic_read, timer_arm, yield_now,
};

slime_rt::entry!(main);

const SERVICE_SLOT: u32 = 0;
const SHUTDOWN_CAPABILITY: u64 = u64::MAX;
/// An address/port this holder's own generation grant never names: the
/// composition's `rpi5-node-a`/`rpi5-node-b` destinations are 10.0.0.2:5100
/// and 5101, so this is a third, undeclared one on the same peer address.
const UNDECLARED_PORT: u16 = 5102;

fn main(_: u32) {
    // 1. Clock: no `clockAuthority` entry names this holder at all, so
    // every clock operation must refuse with the same named error an
    // ungranted clock caller gets everywhere else in this repository
    // (`ERR_BAD_CAP`), not a fallback rate or a silently-zero read.
    let mut clock_refusals = 0u64;
    if monotonic_frequency() == Err(ERR_BAD_CAP) {
        clock_refusals += 1;
    }
    if monotonic_read() == Err(ERR_BAD_CAP) {
        clock_refusals += 1;
    }
    if timer_arm(1) == Err(ERR_BAD_CAP) {
        clock_refusals += 1;
    }
    if clock_refusals != 3 {
        fail(b"clock authority was not refused with a named error");
    }
    write_number(b"[rpi5-node-intruder] clock refusals=", clock_refusals);
    debug_write(b"\n");

    // 2. Session: an undeclared destination is refused before any frame
    // leaves -- `network-service` denies at admission, never opening a
    // socket, because this holder has no `networkDestinations` entry at
    // all. This is the "refuses an undeclared destination" half of IO11's
    // own contract, exercised here for RP5's own holder rather than
    // relying on the other composition's intruder.
    let undeclared = call(destination(
        network_service::OP_CONNECT,
        [10, 0, 0, 2],
        UNDECLARED_PORT,
    ));
    if undeclared.status_detail >= 0 {
        fail(b"an undeclared destination was admitted");
    }
    write_number(
        b"[rpi5-node-intruder] destination refusals=",
        u64::from(undeclared.status_detail < 0),
    );
    debug_write(b"\n");

    // 3. Cross-holder capability reuse: ids another holder's own session
    // might carry, attempted from a holder that never opened them.
    let mut cross_holder = 0u64;
    for id in 1..=4u64 {
        let reply = call(capability(network_service::OP_SEND, id));
        if reply.status_detail >= 0 {
            fail(b"a cross-holder capability id was accepted");
        }
        cross_holder += 1;
    }
    write_number(b"[rpi5-node-intruder] cross-holder refusals=", cross_holder);
    debug_write(b"\n");

    let shutdown = call(capability(network_service::OP_CLOSE, SHUTDOWN_CAPABILITY));
    if shutdown.status_detail != 0 {
        fail(b"shutdown");
    }
    write_number(
        b"[rpi5-node-intruder] structured denials=",
        clock_refusals + 1 + cross_holder,
    );
    debug_write(b" shutdown=1\n");
    exit(0)
}

fn destination(op: u8, address: [u8; 4], port: u16) -> WireNetworkRequest {
    let mut endpoint = [0; 24];
    endpoint[..4].copy_from_slice(&address);
    WireNetworkRequest {
        magic: network_service::NETWORK_MAGIC,
        version: network_service::FORMAT_VERSION,
        op,
        transport: network_service::TRANSPORT_TCP,
        flags: 0,
        port,
        name_len: 0,
        capability: 0,
        address_kind: network_service::ADDRESS_IPV4,
        reserved: [0; 7],
        endpoint,
    }
}

fn capability(op: u8, id: u64) -> WireNetworkRequest {
    WireNetworkRequest {
        magic: network_service::NETWORK_MAGIC,
        version: network_service::FORMAT_VERSION,
        op,
        transport: network_service::TRANSPORT_NONE,
        flags: 0,
        port: 0,
        name_len: 0,
        capability: id,
        address_kind: network_service::ADDRESS_NONE,
        reserved: [0; 7],
        endpoint: [0; 24],
    }
}

fn call(request: WireNetworkRequest) -> WireNetworkCompletion {
    let bytes = request.encode();
    loop {
        match slime_rt::send(SERVICE_SLOT, &bytes, &[]) {
            ERR_WOULDBLOCK => yield_now(),
            ERR_SUCCESS => break,
            _ => fail(b"send"),
        }
    }
    let mut out = [0; MAX_MSG];
    let mut caps = [0; MAX_CAPS_PER_MSG];
    loop {
        match slime_rt::recv(SERVICE_SLOT, &mut out, &mut caps) {
            ERR_WOULDBLOCK => yield_now(),
            result if result < 0 => fail(b"recv"),
            result => {
                let reply = WireNetworkCompletion::decode(&out[..result as usize])
                    .unwrap_or_else(|| fail(b"reply"));
                if !valid_network_completion(&reply) {
                    fail(b"invalid completion");
                }
                return reply;
            }
        }
    }
}

fn write_number(prefix: &[u8], mut value: u64) {
    let mut digits = [0u8; 20];
    let mut offset = digits.len();
    loop {
        offset -= 1;
        digits[offset] = b'0' + (value % 10) as u8;
        value /= 10;
        if value == 0 {
            break;
        }
    }
    debug_write(prefix);
    debug_write(&digits[offset..]);
}

fn fail(reason: &[u8]) -> ! {
    debug_write(b"[rpi5-node-intruder] fail: ");
    debug_write(reason);
    debug_write(b"\n");
    exit(1)
}
