#![no_std]
#![no_main]

//! A holder of the Zenoh service that breaks the protocol on purpose, in four steps, and prints what the service answered.
//! It sends a control message of the wrong length, writes a ring slot with a bad magic, detaches, and then sends one more
//! request on its control endpoint. The service must answer each one and keep serving the other holders.

use slime_components::zenoh_service_client::ClientIo;
use slime_proto::io_queue::{
    OFF_HEADER_COMPLETE_HEAD, OFF_HEADER_COMPLETE_TAIL, OFF_HEADER_EPOCH, OFF_HEADER_SUBMIT_HEAD,
    QUEUE_HEADER_LEN, REQUEST_SLOT_LEN, SLOT_READY, WireCompletionSlot, WireRequestSlot,
};
use slime_proto::zenoh_service_client as wire;
use slime_proto::zenoh_service_client_wire::{WireServiceCompletion, WireServiceRequest};
use slime_rt::console_line::Line;
use slime_rt::{ERR_SUCCESS, ERR_WOULDBLOCK, MAX_CAPS_PER_MSG, MAX_MSG, exit, resolve_binding};

slime_rt::entry!(main);

const NAME: &[u8] = b"mallory";
const RING_BASE: u64 = 0x0000_001e_0000_0000;
const DATA_BASE: u64 = RING_BASE + 4096;
const SLOTS: u64 = wire::QUEUE_SLOTS as u64;
const ANSWER_YIELDS: u32 = 2_000_000;

fn main(_: u32) {
    // SAFETY: these distinct page-aligned regions are reserved solely for this adapter, and the two declared
    // endpoints belong to the Zenoh service.
    let _io = unsafe {
        ClientIo::attach(
            binding(b"mallory-zenoh-control"),
            binding(b"mallory-zenoh-provision"),
            RING_BASE,
            DATA_BASE,
        )
    }
    .unwrap_or_else(|_| fail(b"attach"));
    // The adapter keeps the ring mapped while it lives. It is never used again: the raw writes below go to the same
    // mapping on purpose, and the holder detaches by hand. `main` ends in `exit`, so the adapter is never dropped and the
    // loans stay with the root until the task ends.
    let control = binding(b"mallory-zenoh-control");

    // Step 1: a control message that is not 32 bytes long.
    if slime_rt::send(control, &[0u8; wire::REQUEST_BYTES as usize - 1], &[]) != ERR_SUCCESS {
        fail(b"short send");
    }
    report(b"short-control", &answer(control));

    // Step 2: a ring slot with a bad magic, the right epoch and a request identity the service can answer.
    submit_bad_slot();
    report_ring();

    // Step 3: a detach, so the service closes the session.
    request(control, wire::OP_DETACH as u8);
    report(b"detach", &answer(control));

    // Step 4: one more request after the detach. An attach is refused because the session has ended. A publish would be
    // refused as unsupported on this endpoint whatever the session's state, so it would show nothing about a settled holder.
    request(control, wire::OP_ATTACH as u8);
    report(b"late-send", &answer(control));
    Line::<128>::new().bytes(b"[mallory] done\n").emit();
    exit(0)
}

fn request(control: u32, op: u8) {
    let request = WireServiceRequest {
        magic: wire::SERVICE_MAGIC as u32,
        version: wire::FORMAT_VERSION as u16,
        op,
        flags: 0,
        row: 0,
        reserved: [0; 2],
        sequence: 0,
        reserved2: [0; 12],
    };
    if slime_rt::send(control, &request.encode(), &[]) != ERR_SUCCESS {
        fail(b"send");
    }
}

/// The completion the service wrote on the control endpoint, or none after the polling ends.
fn answer(control: u32) -> Option<WireServiceCompletion> {
    let mut bytes = [0u8; MAX_MSG];
    let mut caps = [0u64; MAX_CAPS_PER_MSG];
    for _ in 0..ANSWER_YIELDS {
        match slime_rt::recv(control, &mut bytes, &mut caps) {
            ERR_WOULDBLOCK => slime_rt::yield_now(),
            count if count == wire::COMPLETION_BYTES => {
                return WireServiceCompletion::decode(&bytes[..wire::COMPLETION_BYTES as usize]);
            }
            _ => return None,
        }
    }
    None
}

fn report(step: &[u8], completion: &Option<WireServiceCompletion>) {
    let mut line = Line::<128>::new();
    line.bytes(b"[mallory] ").bytes(step);
    match completion {
        Some(completion) => line.bytes(b" status=").signed(i64::from(completion.status)),
        None => line.bytes(b" no-answer"),
    };
    line.bytes(b"\n").emit();
}

fn read_u64(offset: usize) -> u64 {
    // SAFETY: the ring is mapped at `RING_BASE` for the length of this component, and the offset is inside its header.
    unsafe { ((RING_BASE as usize + offset) as *const u64).read_volatile() }
}

fn write_u64(offset: usize, value: u64) {
    // SAFETY: as `read_u64`. The holder owns the client half of the header.
    unsafe { ((RING_BASE as usize + offset) as *mut u64).write_volatile(value) }
}

/// Writes one request slot whose magic is wrong into the ring, as a holder that skips the adapter would.
fn submit_bad_slot() {
    let epoch = read_u64(OFF_HEADER_EPOCH);
    let sequence = read_u64(OFF_HEADER_SUBMIT_HEAD) + 1;
    let slot = WireRequestSlot {
        magic: 0,
        state: SLOT_READY,
        flags: 0,
        payload_len: 0,
        request_id: 1,
        epoch,
        slice_buffer: 0,
        slice_lease: 0,
        slice_offset: 0,
        slice_length: 0,
        slice_direction: 0,
        slice_reserved: [0; 4],
        payload: [0; 56],
    };
    let at = QUEUE_HEADER_LEN + ((sequence % SLOTS) as usize) * REQUEST_SLOT_LEN;
    let bytes = slot.encode();
    for (index, byte) in bytes.iter().enumerate() {
        // SAFETY: the slot lies inside the mapped ring, and only this holder writes the request ring.
        unsafe { ((RING_BASE as usize + at + index) as *mut u8).write_volatile(*byte) }
    }
    write_u64(OFF_HEADER_SUBMIT_HEAD, sequence);
}

/// Reads the completion of the bad slot from the ring, and prints its status.
fn report_ring() {
    let completion_base = QUEUE_HEADER_LEN + SLOTS as usize * REQUEST_SLOT_LEN;
    for _ in 0..ANSWER_YIELDS {
        let tail = read_u64(OFF_HEADER_COMPLETE_TAIL);
        if read_u64(OFF_HEADER_COMPLETE_HEAD) == tail {
            slime_rt::yield_now();
            continue;
        }
        let sequence = tail + 1;
        let at = completion_base + ((sequence % SLOTS) as usize) * 64;
        let mut bytes = [0u8; 64];
        for (index, byte) in bytes.iter_mut().enumerate() {
            // SAFETY: the completion slot lies inside the mapped ring.
            *byte = unsafe { ((RING_BASE as usize + at + index) as *const u8).read_volatile() };
        }
        write_u64(OFF_HEADER_COMPLETE_TAIL, sequence);
        let Some(slot) = WireCompletionSlot::decode(&bytes) else {
            fail(b"completion decode")
        };
        let mut line = Line::<128>::new();
        line.bytes(b"[mallory] bad-slot status=")
            .signed(i64::from(slot.status as i32))
            .bytes(b"\n")
            .emit();
        return;
    }
    Line::<128>::new()
        .bytes(b"[mallory] bad-slot no-answer\n")
        .emit();
}

fn binding(name: &[u8]) -> u32 {
    resolve_binding(name).unwrap_or_else(|_| fail(b"binding"))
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
