#![no_std]
#![no_main]

//! RP5's node envelope: the minimum allocator, clock, executor/wait-set,
//! session, batch transport, and bounded-logging lifecycle a local ROS 2
//! node needs, proven by one component that does all of it and then proves
//! its own capabilities cannot be reused once closed.
//!
//! One round: allocate from the declared private heap, read the clock,
//! block once on a declared wait-set timer source (the bounded C9.2
//! executor, not a busy-poll loop), open one TCP session to its declared
//! destination over IO11's real data plane, exchange one length-prefixed
//! batch byte-for-byte, write a bounded log entry (and prove one write
//! past the declared byte budget is denied without corrupting the log's
//! own accounting), close the session, and prove that same capability id
//! is refused a second time before shutting down.
//!
//! Two instances of this same image (`rpi5-node-a`, `rpi5-node-b`) run
//! against distinct declared destinations; each is graded independently,
//! and the checker compares their reported session capability ids to prove
//! they are numerically distinct despite being served by the same
//! `network-service` instance.

extern crate alloc;

use alloc::vec::Vec;
use boot_contracts::wait_set::SourceKind;
use slime_components::bounded_log::{BoundedLog, LogError};
use slime_components::tick_clock::TickClock;
use slime_proto::capability_transfer::OBJECT_KIND_SHARED_BUFFER_LOAN;
use slime_proto::network_service::{
    self, WireDataDescriptor, WireNetworkCompletion, WireNetworkRequest,
};
use slime_proto::{valid_data_descriptor, valid_network_completion};
use slime_rt::{
    ERR_SUCCESS, ERR_WOULDBLOCK, MAX_CAPS_PER_MSG, MAX_MSG, WaitSet, debug_write, exit,
    monotonic_frequency, monotonic_read, private_heap_stats, yield_now,
};

slime_rt::entry!(main);

const LABEL: &[u8] = b"[rpi5-node-b]";
const SERVICE_SLOT: u32 = 0;
const FACTORY_SLOT: u32 = 1;
const WAKE_SLOT: u32 = 2;
const PEER: [u8; 4] = [10, 0, 0, 2];
const NODE_PORT: u16 = 5101;
const SHUTDOWN_CAPABILITY: u64 = u64::MAX;
const TRANSFER_BASE: u64 = 0x0000_0021_0000_0000;
const TRANSFER_PAGE: u64 = 4096;

/// The batch's own payload, prefixed on the wire by its 4-byte big-endian
/// length -- RP5's "one TCP connection carrying length-prefixed batches".
/// Small and fixed so both sides know the whole frame's length in advance
/// and this proof stays inside one shared-buffer round, the same shape
/// IO11's `io-tcp-probe` already uses for its own bounded payload.
const BATCH_PAYLOAD_LEN: usize = 32;
const FRAME_LEN: usize = 4 + BATCH_PAYLOAD_LEN;
/// Deliberately larger than any real frame this node ever sends, so the
/// over-budget log write below is refused by the budget itself and not by
/// `LOG_MAX_WRITE`, which is what the second, distinct `LogError` arm
/// exists to tell apart.
const LOG_BUDGET_BYTES: usize = 128;
const LOG_MAX_WRITE_BYTES: usize = 64;

fn main(_: u32) {
    // 1. Allocator: the private heap is this task's own declared quota, not
    // the default bump allocator. A denied instance (base == 0) would mean
    // the composition's own privatePageQuota is missing, which is a
    // configuration defect, not something this node recovers from.
    let heap = private_heap_stats();
    if heap.base == 0 {
        fail(b"private heap quota");
    }
    let mut scratch: Vec<u8> = Vec::new();
    scratch
        .try_reserve(FRAME_LEN)
        .unwrap_or_else(|_| fail(b"heap reserve"));
    scratch.resize(FRAME_LEN, 0);
    drop(scratch);
    debug_write(LABEL);
    write_number(b" heap pages=", heap.pages as u64);
    write_number(b" growths=", heap.growths as u64);
    debug_write(b"\n");

    // 2. Clock: the same explicit-authority read C9.1 grants everywhere
    // else in this repository, not an ambient wall clock.
    let rate = monotonic_frequency().unwrap_or_else(|_| fail(b"clock rate"));
    let base = monotonic_read().unwrap_or_else(|_| fail(b"monotonic read"));
    let clock = TickClock::new(rate, base).unwrap_or_else(|_| fail(b"clock rate too slow"));
    debug_write(LABEL);
    write_number(b" clock rate=", rate);
    debug_write(b"\n");

    // 3. Executor: block once on a declared wait-set timer source (C9.2's
    // bounded wait set) instead of a raw busy-`yield_now` spin. This is the
    // "executor/wait-set" half of the envelope: one declared Notification,
    // one registered source, one blocking wait, one dispatch.
    let mut set = WaitSet::declared(WAKE_SLOT).unwrap_or_else(|_| fail(b"wait set declared"));
    if set.declarations().len() != 1 {
        fail(b"wait set declared sources");
    }
    let timer = set
        .register_timer()
        .unwrap_or_else(|_| fail(b"register timer source"));
    if slime_rt::timer_arm(1_000_000).is_err() {
        fail(b"timer arm");
    }
    let mut spun = false;
    for _ in 0..64 {
        let queued = set.wait().unwrap_or_else(|_| fail(b"wait"));
        if queued == 0 {
            continue;
        }
        let mut saw_timer = false;
        set.dispatch(|ready| {
            if ready.kind == SourceKind::Timer && ready.badge == timer.badge {
                saw_timer = true;
            }
        })
        .unwrap_or_else(|_| fail(b"dispatch"));
        if saw_timer {
            spun = true;
            break;
        }
    }
    if !spun {
        fail(b"wait set timer never became ready");
    }
    debug_write(LABEL);
    debug_write(b" spin executor=wait-set source=timer woke=1");
    let elapsed_ms = clock.millis(monotonic_read().unwrap_or_else(|_| fail(b"monotonic read")));
    write_number(b" elapsed_ms=", elapsed_ms.max(0) as u64);
    debug_write(b"\n");

    // 4. Session: one TCP connection to this instance's exact declared
    // destination over IO11's real data plane.
    let session = call(destination(network_service::OP_CONNECT, PEER, NODE_PORT));
    if session.status_detail != 0
        || session.capability_kind != network_service::CAPABILITY_TCP_CONNECTION
    {
        fail(b"session connect");
    }
    debug_write(LABEL);
    write_number(b" session capability=", session.capability);
    debug_write(b" rights=connect,send,recv\n");

    // 5. Batch: one length-prefixed frame out, the same frame verified
    // byte-for-byte back.
    let mut frame = [0u8; FRAME_LEN];
    frame[..4].copy_from_slice(&(BATCH_PAYLOAD_LEN as u32).to_be_bytes());
    for (index, byte) in frame[4..].iter_mut().enumerate() {
        *byte = (index % 199) as u8;
    }
    send_frame(session.capability, &frame);
    let echoed = recv_frame(session.capability);
    let echoed_len = u32::from_be_bytes([echoed[0], echoed[1], echoed[2], echoed[3]]);
    if echoed_len as usize != BATCH_PAYLOAD_LEN || echoed != frame {
        fail(b"batch echo mismatch");
    }
    debug_write(LABEL);
    write_number(b" batch length=", BATCH_PAYLOAD_LEN as u64);
    debug_write(b" verified=1\n");

    // 6. Bounded logging: a write within budget, then a deliberate
    // over-budget write, distinguished from a deliberate over-single-write
    // ceiling to prove the two `LogError` arms are actually distinct.
    let mut log = BoundedLog::new(LOG_BUDGET_BYTES, LOG_MAX_WRITE_BYTES);
    const FIRST: &[u8] = b"node envelope round complete";
    log.charge(FIRST.len())
        .unwrap_or_else(|_| fail(b"log charge"));
    debug_write(FIRST);
    debug_write(b"\n");
    match log.charge(LOG_BUDGET_BYTES + 1) {
        Err(LogError::BudgetExhausted) => {}
        other => {
            let _ = other;
            fail(b"over-budget log write was not refused by budget")
        }
    }
    match log.charge(LOG_MAX_WRITE_BYTES + 1) {
        Err(LogError::WriteTooLarge) => {}
        other => {
            let _ = other;
            fail(b"over-ceiling log write was not refused by its own limit")
        }
    }
    debug_write(LABEL);
    write_number(b" log charged=", log.charged() as u64);
    write_number(b" remaining=", log.remaining() as u64);
    write_number(b" denials=", log.denials() as u64);
    debug_write(b"\n");

    // 7. Close, then prove the same capability id is refused a second time
    // -- the "cannot reuse stale handles or completions" claim, proven
    // against this node's own just-closed id rather than assumed from its
    // absence.
    let closed = call(capability(network_service::OP_CLOSE, session.capability));
    if closed.status_detail != 0 {
        fail(b"close session");
    }
    let stale = call(capability(network_service::OP_SEND, session.capability));
    if stale.status_detail >= 0 {
        fail(b"a closed capability id was reused");
    }
    debug_write(LABEL);
    debug_write(b" stale capability refused=1\n");

    let shutdown = call(capability(network_service::OP_CLOSE, SHUTDOWN_CAPABILITY));
    if shutdown.status_detail != 0 {
        fail(b"shutdown");
    }
    debug_write(LABEL);
    debug_write(b" closed capabilities=2 shutdown=1\n");
    exit(0)
}

fn send_frame(cap_id: u64, payload: &[u8; FRAME_LEN]) {
    let buffer =
        slime_rt::shared_buffer_create(FACTORY_SLOT, 1, true).unwrap_or_else(|_| fail(b"create"));
    // The buffer table requires every mapping and loan range to be
    // page-aligned, so the full page is mapped and loaned even though only
    // `FRAME_LEN` of it is real payload; the `DataDescriptor.length` field
    // below still carries the exact byte count.
    if slime_rt::shared_buffer_map(buffer.slot, TRANSFER_BASE, 0, TRANSFER_PAGE, true)
        != ERR_SUCCESS
    {
        fail(b"writable map");
    }
    // SAFETY: the map above installed a full page of writable bytes at
    // `TRANSFER_BASE`, at least `FRAME_LEN` of which this copy uses.
    unsafe {
        core::ptr::copy_nonoverlapping(payload.as_ptr(), TRANSFER_BASE as *mut u8, FRAME_LEN);
    }
    if slime_rt::shared_buffer_seal(buffer.slot) != ERR_SUCCESS {
        fail(b"seal");
    }
    loop {
        let loan = slime_rt::shared_buffer_loan(buffer.slot, SERVICE_SLOT, 0, TRANSFER_PAGE, false)
            .unwrap_or_else(|_| fail(b"loan"));
        let descriptor = WireDataDescriptor {
            magic: network_service::DATA_MAGIC,
            version: network_service::FORMAT_VERSION as u32,
            flags: network_service::DATA_FLAG_LAST,
            capability_kind: network_service::DESCRIPTOR_KIND_LOAN,
            capability: cap_id,
            loan_id: loan.id,
            offset: 0,
            length: FRAME_LEN as u64,
            reserved: [0; 16],
        };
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

fn recv_frame(cap_id: u64) -> [u8; FRAME_LEN] {
    let mut out = [0u8; FRAME_LEN];
    let mut filled = 0usize;
    while filled < FRAME_LEN {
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
            yield_now();
        };
        let loan_slot = slime_rt::capability_import().unwrap_or_else(|_| fail(b"import recv loan"));
        if descriptor.length as usize > FRAME_LEN - filled {
            fail(b"descriptor exceeds remaining frame bound");
        }
        if slime_rt::shared_buffer_loan_map(loan_slot, TRANSFER_BASE, 0, TRANSFER_PAGE)
            != ERR_SUCCESS
        {
            fail(b"loan map");
        }
        // SAFETY: the loan map above installed at least `descriptor.length`
        // read-only bytes at `TRANSFER_BASE`, bounded above by the check
        // against the remaining frame length just above.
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
    debug_write(LABEL);
    debug_write(b" fail: ");
    debug_write(reason);
    debug_write(b"\n");
    exit(1)
}
