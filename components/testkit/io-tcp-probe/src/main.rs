#![no_std]
#![no_main]

//! IO11 client: the one component granted TCP destinations on the `sel4-io-tcp`
//! plane. It opens its declared destination through the network service,
//! sends a bounded payload, receives it back, verifies every byte, closes the
//! connection, and shuts the service session down. Every count in a marker is
//! observed.

use slime_components::tick_clock::TickClock;
use slime_proto::capability_transfer::OBJECT_KIND_SHARED_BUFFER_LOAN;
use slime_proto::network_service::{
    self, WireDataDescriptor, WireNetworkCompletion, WireNetworkRequest,
};
use slime_proto::{valid_data_descriptor, valid_network_completion};
use slime_rt::{
    ERR_SUCCESS, ERR_WOULDBLOCK, MAX_CAPS_PER_MSG, MAX_MSG, debug_write, exit, monotonic_frequency,
    monotonic_read, yield_now,
};

slime_rt::entry!(main);

const SERVICE_SLOT: u32 = 0;
/// `SharedBufferFactory` granted by the generation, exactly as
/// `network-service`'s own is at its slot 1 -- this component now seals and
/// loans a buffer of its own to send bytes, rather than only holding a bare
/// TCP capability.
const FACTORY_SLOT: u32 = 1;
const SHUTDOWN_CAPABILITY: u64 = u64::MAX;
const PEER: [u8; 4] = [10, 0, 0, 2];
const ECHO_PORT: u16 = 4242;
/// The second declared destination this component holds no live connection
/// to: proves an admitted destination that is simply never used does not by
/// itself grant or deny anything about the one that is.
const REFUSED_PORT: u16 = 4243;
const PAYLOAD_LEN: usize = 4096;
const TRANSFER_BASE: u64 = 0x0000_001b_0000_0000;
const TRANSFER_PAGE: u64 = 4096;
/// How long this component keeps the service resident after its own TCP work
/// is done: the real byte transfer now completes in well under a second, far
/// short of the peer's own ARP-then-five-ICMP-echoes schedule (250ms per
/// probe, so at least 1.25s beyond the initial ARP round trip) -- without
/// this hold the guest would shut the link down before the peer's probes
/// ever got answered, and IO11's claim that the service "answers ARP and
/// ICMP echo on its declared interface" would go unobserved.
const HOLD_MS: u64 = 3000;

fn main(_: u32) {
    let rate = monotonic_frequency().unwrap_or_else(|_| fail(b"clock rate"));
    let base = monotonic_read().unwrap_or_else(|_| fail(b"monotonic read"));
    let clock = TickClock::new(rate, base).unwrap_or_else(|_| fail(b"clock rate too slow"));
    write_number(b"[io-tcp-probe] clock rate=", rate);
    debug_write(b"\n");

    let tcp = call(destination(network_service::OP_CONNECT, PEER, ECHO_PORT));
    if tcp.status_detail != 0 || tcp.capability_kind != network_service::CAPABILITY_TCP_CONNECTION {
        fail(b"tcp connect");
    }
    debug_write(b"[io-tcp-probe] tcp capabilities=1 rights=connect,send,recv\n");

    let mut payload = [0u8; PAYLOAD_LEN];
    for (index, byte) in payload.iter_mut().enumerate() {
        *byte = (index % 251) as u8;
    }
    send_payload(tcp.capability, &payload);
    debug_write(b"[io-tcp-probe] sent bytes=");
    write_decimal(PAYLOAD_LEN as u64);
    debug_write(b"\n");

    let echoed = recv_payload(tcp.capability);
    if echoed.len() != payload.len() || echoed != payload {
        fail(b"echoed payload mismatch");
    }
    debug_write(b"[io-tcp-probe] received bytes=");
    write_decimal(echoed.len() as u64);
    debug_write(b" verified=1\n");

    let closed = call(capability(network_service::OP_CLOSE, tcp.capability));
    if closed.status_detail != 0 {
        fail(b"close");
    }

    // The second declared destination is exercised only far enough to prove
    // its own admission is independent of the first: connect, then close
    // immediately without any transfer. A stray refusal here would mean the
    // service conflated the two sockets sharing one destination's budget.
    let second = call(destination(network_service::OP_CONNECT, PEER, REFUSED_PORT));
    if second.status_detail != 0
        || second.capability_kind != network_service::CAPABILITY_TCP_CONNECTION
    {
        fail(b"second tcp connect");
    }
    let second_closed = call(capability(network_service::OP_CLOSE, second.capability));
    if second_closed.status_detail != 0 {
        fail(b"second close");
    }
    debug_write(b"[io-tcp-probe] second destination admitted and closed\n");

    // Hold the service resident on the link long enough for the peer's own
    // ARP-then-echo schedule to finish: the TCP work above is done in well
    // under a second, and the peer paces one probe every 250ms.
    while clock.millis(monotonic_read().unwrap_or_else(|_| fail(b"monotonic read")))
        < HOLD_MS as i64
    {
        yield_now();
    }
    write_number(b"[io-tcp-probe] held ms=", HOLD_MS);
    debug_write(b"\n");

    let shutdown = call(capability(network_service::OP_CLOSE, SHUTDOWN_CAPABILITY));
    if shutdown.status_detail != 0 {
        fail(b"shutdown");
    }
    write_number(b"[io-tcp-probe] closed capabilities=", 2);
    write_number(b" shutdown=", u64::from(shutdown.status_detail == 0));
    debug_write(b"\n");
    exit(0)
}

/// Seal `payload` into a fresh shared buffer, then loan and send it to the
/// service, retrying with a fresh loan each round until the socket accepts
/// it. `network-service`'s `transfer_send` denies the whole request with no
/// partial accounting when the TCP handshake with the peer has not finished
/// yet (`socket.can_send()` is false right after `OP_CONNECT`), so this
/// keeps the sealed buffer across rounds -- only the per-round loan and
/// descriptor are freshly minted -- and retries until it observes success.
fn send_payload(cap_id: u64, payload: &[u8]) {
    let pages = payload.len().div_ceil(TRANSFER_PAGE as usize).max(1);
    let buffer = slime_rt::shared_buffer_create(FACTORY_SLOT, pages, true)
        .unwrap_or_else(|_| fail(b"create"));
    if slime_rt::shared_buffer_map(buffer.slot, TRANSFER_BASE, 0, payload.len() as u64, true)
        != ERR_SUCCESS
    {
        fail(b"writable map");
    }
    // SAFETY: the map above installed exactly `payload.len()` writable bytes
    // at `TRANSFER_BASE`.
    unsafe {
        core::ptr::copy_nonoverlapping(payload.as_ptr(), TRANSFER_BASE as *mut u8, payload.len());
    }
    if slime_rt::shared_buffer_seal(buffer.slot) != ERR_SUCCESS {
        fail(b"seal");
    }
    loop {
        let loan =
            slime_rt::shared_buffer_loan(buffer.slot, SERVICE_SLOT, 0, payload.len() as u64, false)
                .unwrap_or_else(|_| fail(b"loan"));
        let descriptor = WireDataDescriptor {
            magic: network_service::DATA_MAGIC,
            version: network_service::FORMAT_VERSION as u32,
            flags: network_service::DATA_FLAG_LAST,
            capability_kind: network_service::DESCRIPTOR_KIND_LOAN,
            capability: cap_id,
            loan_id: loan.id,
            offset: 0,
            length: payload.len() as u64,
            reserved: [0; 16],
        };
        // The request goes out first; the service reads it, then blocks for
        // exactly this descriptor as the next message on the same endpoint.
        let request = capability(network_service::OP_SEND, cap_id);
        send_request(&request.encode());
        if slime_rt::capability_delegate(
            SERVICE_SLOT,
            loan.slot,
            slime_rt::CapabilityDisposition::Move,
            OBJECT_KIND_SHARED_BUFFER_LOAN,
            1 << 9,
            &descriptor.encode(),
        ) != ERR_SUCCESS
        {
            fail(b"send descriptor");
        }
        let reply = receive_completion();
        if reply.op != network_service::OP_SEND {
            fail(b"send reply");
        }
        if reply.status_detail == 0 {
            break;
        }
        yield_now();
    }
    if slime_rt::shared_buffer_unmap(buffer.slot, TRANSFER_BASE) != ERR_SUCCESS
        || slime_rt::shared_buffer_release(buffer.slot) != ERR_SUCCESS
    {
        fail(b"release send buffer");
    }
}

/// Ask the service for the socket's currently-received bytes, one round at a
/// time, and accumulate until `PAYLOAD_LEN` bytes have arrived. `OP_RECV`
/// fails with no descriptor when nothing is in the socket's receive ring yet
/// (`network-service`'s `transfer_recv` sends a `DataDescriptor` only on the
/// success path, before its `NetworkCompletion` reply), and a single round
/// that does have bytes may still return fewer than the whole transfer --
/// the peer's echo can arrive as several TCP segments before this task next
/// asks -- so every round both retries on "nothing yet" and keeps going
/// until the byte count this component itself sent has all come back.
fn recv_payload(cap_id: u64) -> [u8; PAYLOAD_LEN] {
    let mut out = [0u8; PAYLOAD_LEN];
    let mut filled = 0usize;
    while filled < PAYLOAD_LEN {
        let descriptor = loop {
            let request = capability(network_service::OP_RECV, cap_id);
            send_request(&request.encode());
            let mut message = [0u8; MAX_MSG];
            let mut caps = [0u64; MAX_CAPS_PER_MSG];
            let received = loop {
                match slime_rt::recv(SERVICE_SLOT, &mut message, &mut caps) {
                    ERR_WOULDBLOCK => yield_now(),
                    n if n < 0 => fail(b"recv descriptor"),
                    n => break n as usize,
                }
            };
            if let Some(descriptor) = WireDataDescriptor::decode(&message[..received]) {
                if !valid_data_descriptor(&descriptor, cap_id) {
                    fail(b"invalid descriptor");
                }
                break descriptor;
            }
            let completion = WireNetworkCompletion::decode(&message[..received])
                .unwrap_or_else(|| fail(b"recv reply"));
            if !valid_network_completion(&completion) || completion.op != network_service::OP_RECV {
                fail(b"recv reply");
            }
            // Nothing had arrived yet: no descriptor was sent for this
            // round, so there is no matching completion still to drain.
            // Retry the whole request instead of falling through below.
            yield_now();
        };
        let loan_slot = slime_rt::capability_import().unwrap_or_else(|_| fail(b"import recv loan"));
        if descriptor.length as usize > PAYLOAD_LEN - filled {
            fail(b"descriptor exceeds remaining payload bound");
        }
        // The loan covers a full page-rounded region (the buffer table
        // requires every loan and mapping range to be page-aligned); the
        // descriptor's own `length` names how many of those bytes are real
        // payload, so only that many get copied out below.
        if slime_rt::shared_buffer_loan_map(loan_slot, TRANSFER_BASE, 0, TRANSFER_PAGE)
            != ERR_SUCCESS
        {
            fail(b"loan map");
        }
        // SAFETY: the loan map above installed at least `descriptor.length`
        // read-only bytes at `TRANSFER_BASE` (a whole page, bounded above by
        // `descriptor.length <= PAYLOAD_LEN - filled` checked just above).
        unsafe {
            core::ptr::copy_nonoverlapping(
                TRANSFER_BASE as *const u8,
                out[filled..].as_mut_ptr(),
                descriptor.length as usize,
            );
        }
        if slime_rt::shared_buffer_unmap(loan_slot, TRANSFER_BASE) != ERR_SUCCESS
            || slime_rt::shared_buffer_return(loan_slot) != ERR_SUCCESS
        {
            fail(b"return recv loan");
        }
        let reply = receive_completion();
        if reply.status_detail != 0 || reply.op != network_service::OP_RECV {
            fail(b"recv reply");
        }
        filled += descriptor.length as usize;
    }
    out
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

fn send_request(bytes: &[u8]) {
    loop {
        match slime_rt::send(SERVICE_SLOT, bytes, &[]) {
            ERR_WOULDBLOCK => yield_now(),
            ERR_SUCCESS => return,
            _ => fail(b"send"),
        }
    }
}

fn receive_completion() -> WireNetworkCompletion {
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

fn call(request: WireNetworkRequest) -> WireNetworkCompletion {
    send_request(&request.encode());
    receive_completion()
}

fn write_number(prefix: &[u8], value: u64) {
    debug_write(prefix);
    write_decimal(value);
}

fn write_decimal(mut value: u64) {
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
    debug_write(&digits[offset..]);
}

fn fail(reason: &[u8]) -> ! {
    debug_write(b"[io-tcp-probe] fail: ");
    debug_write(reason);
    debug_write(b"\n");
    exit(1)
}
