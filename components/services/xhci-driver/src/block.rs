//! The mass storage device served as one `block/v2` BlockDevice over one IO0
//! ring.
//!
//! A generation that wires a block client to this driver grants the client's
//! peer endpoint, the request, completion and state notifications, and a
//! `block-authority/v1` row for the ring. The client loans the ring page and
//! its data window; the driver maps the window into its own DMA account and
//! writes into the controller only the device address that mapping returned.
//!
//! The service is read-only. GEOMETRY answers the capacity READ CAPACITY(10)
//! reported. READ becomes one READ(10) whose data stage lands in the client's
//! window. Every other operation is refused: the ring's authority refuses a
//! write or a flush before any command reaches the device.
//!
//! Requests and the peer's shutdown are polled, as `virtio-blk-driver` polls
//! them: the driver's wait set holds the controller's interrupt alone, and each
//! command waits on it in turn.

use boot_contracts::block_authority::{self, BlockAuthority};
use slime_proto::block_v2::{
    self, DEVICE_STATUS_IO_ERR, DEVICE_STATUS_OK, WireBlockReply, WireBlockRequest,
};
use slime_proto::io_queue::{
    self, REQUEST_PAYLOAD_BYTES, STATUS_BAD_RIGHTS, STATUS_BAD_SLICE, STATUS_DEVICE_ERROR,
    STATUS_MALFORMED, STATUS_OK, STATUS_UNSUPPORTED,
};
use slime_proto::io_queue_ring::{Outstanding, Queue, QueueError};
use slime_proto::{valid_block_v2_request, valid_buffer_slice};
use slime_rt::console_line::Line;
use slime_rt::{
    DmaDirection, DmaMapping, ERR_SUCCESS, MAX_CAPS_PER_MSG, MAX_MSG, block_ring_authority_read,
    capability_import, io_dma_map, io_request_begin, io_request_settle, notification_signal,
    resolve_binding, shared_buffer_loan_map, yield_now,
};

use crate::{BLOCK_BYTES, Bot, Controller, DMA_SLOT, Fault, fail};

/// The client's peer endpoint: after the four hardware grants.
const PEER_SLOT: u32 = 4;
const IO0_BASE: u64 = 0x0000_0020_0000_0000;
const DATA_BASE: u64 = 0x0000_0020_0001_0000;
const PAGE: u64 = 4096;
const IO0_BYTES: u64 = PAGE;
const DATA_BYTES: u64 = 8 * PAGE;
const IO0_SLOTS: usize = 8;
/// The one ring this driver serves.
const RING_INDEX: u32 = 0;
/// Authority rows one read may return.
const MAX_AUTHORITY_ROWS: usize = 8;

/// The bound ring of one block client.
pub struct Service {
    request_ready: u32,
    completion_ready: u32,
    state_changed: u32,
    queue: Queue<'static>,
    outstanding: Outstanding<IO0_SLOTS>,
    data: DmaMapping,
    authority: Authority,
    device: u32,
}

impl Service {
    /// Bind the block client's ring, or `None` when the generation wires no
    /// block client to this driver.
    pub fn bind(epoch: u64, device: u32) -> Option<Self> {
        let request_ready = resolve_binding(b"notification:io-block-request-ready+wait").ok()?;
        let completion_ready = binding(b"notification:io-block-completion-ready+signal");
        let state_changed = binding(b"notification:io-block-state-changed+signal");
        let (io0_loan, data_loan) = receive_loans();
        if shared_buffer_loan_map(io0_loan, IO0_BASE, 0, IO0_BYTES) != ERR_SUCCESS
            || shared_buffer_loan_map(data_loan, DATA_BASE, 0, DATA_BYTES) != ERR_SUCCESS
        {
            fail(b"loan map");
        }
        // The device writes a read's data into the window, so the one mapping
        // is device-write. A write is refused before it needs a device-read one.
        let data = io_dma_map(DMA_SLOT, data_loan, epoch, DmaDirection::DeviceWrite)
            .unwrap_or_else(|_| fail(b"device-write dma"));
        // SAFETY: the root mapped the client's one-page ring loan at `IO0_BASE`
        // for this task, and nothing else in the task aliases it.
        let io0 =
            unsafe { core::slice::from_raw_parts_mut(IO0_BASE as *mut u8, IO0_BYTES as usize) };
        let queue = Queue::attach(io0, IO0_SLOTS).unwrap_or_else(|_| fail(b"io0 attach"));
        let outstanding = Outstanding::<IO0_SLOTS>::new(queue.epoch());
        // Read before the ring is announced: a driver that cannot tell a
        // read-only ring from a read-write one must not serve either.
        let authority = Authority::read();
        Line::<128>::new()
            .bytes(b"[xhci-driver] authority rings=")
            .decimal(authority.table().ring_count() as u64)
            .bytes(b" rights=")
            .bytes(ring_rights(&authority, device, RING_INDEX))
            .bytes(b" source=generation\n")
            .emit();
        Some(Self {
            request_ready,
            completion_ready,
            state_changed,
            queue,
            outstanding,
            data,
            authority,
            device,
        })
    }
}

/// The counts the driver reports when its client stops.
#[derive(Default)]
struct Served {
    reads: u64,
    sectors: u64,
    refused: u64,
}

/// Announce the capacity, then serve the ring until the client stops.
pub fn serve(xhci: &mut Controller, bot: &mut Bot<'_>, mut service: Service, capacity: u64) {
    send_ready(capacity);
    Line::<128>::new()
        .bytes(b"[xhci-driver] block ready capacity=")
        .decimal(capacity)
        .bytes(b" device=")
        .decimal(u64::from(service.device))
        .bytes(b" ring=")
        .decimal(u64::from(RING_INDEX))
        .bytes(b"\n")
        .emit();
    let mut served = Served::default();
    loop {
        match slime_rt::notification_poll(service.request_ready) {
            Ok(Some(_)) => drain(xhci, bot, &mut service, capacity, &mut served),
            Ok(None) => {}
            Err(_) => peer_dead(xhci, &mut service),
        }
        match peer_command() {
            PeerCommand::None => {}
            PeerCommand::Shutdown => {
                // A request published between the poll and the receive is
                // drained here: the client is synchronous, so nothing follows
                // its shutdown call.
                drain(xhci, bot, &mut service, capacity, &mut served);
                Line::<128>::new()
                    .bytes(b"[xhci-driver] block served reads=")
                    .decimal(served.reads)
                    .bytes(b" sectors=")
                    .decimal(served.sectors)
                    .bytes(b" refused=")
                    .decimal(served.refused)
                    .bytes(b"\n")
                    .emit();
                // The client stays parked in its call until this reply, so its
                // loans outlive every access above.
                let _ = slime_rt::reply(&[1]);
                return;
            }
            PeerCommand::PeerGone => peer_dead(xhci, &mut service),
        }
        yield_now();
    }
}

fn drain(
    xhci: &mut Controller,
    bot: &mut Bot<'_>,
    service: &mut Service,
    capacity: u64,
    served: &mut Served,
) {
    let mut payload = [0u8; REQUEST_PAYLOAD_BYTES];
    loop {
        let submission = match service.queue.take_request(&mut payload, DATA_BYTES) {
            Ok(value) => value,
            Err(error) if error.error == QueueError::Empty => break,
            Err(error) => {
                if error.request_id != 0 {
                    complete(
                        service,
                        error.request_id,
                        STATUS_MALFORMED,
                        0,
                        reply(0, 0, DEVICE_STATUS_IO_ERR, 0),
                    );
                }
                continue;
            }
        };
        let id = submission.request_id;
        let Some(request) = WireBlockRequest::decode(&payload[..submission.payload_len]) else {
            complete(
                service,
                id,
                STATUS_MALFORMED,
                0,
                reply(0, 0, DEVICE_STATUS_IO_ERR, 0),
            );
            continue;
        };
        if !valid_block_v2_request(&request)
            || !slice_matches(&submission.slice, &request)
            || !valid_buffer_slice(&submission.slice, DATA_BYTES)
        {
            complete(
                service,
                id,
                STATUS_BAD_SLICE,
                0,
                reply(request.op, 0, DEVICE_STATUS_IO_ERR, 0),
            );
            continue;
        }
        // Shape first, then authority, as `virtio-blk-driver` orders them.
        if !service
            .authority
            .allows(service.device, RING_INDEX, &request)
        {
            served.refused += 1;
            Line::<128>::new()
                .bytes(b"[xhci-driver] refused ")
                .bytes(operation(request.op))
                .bytes(b" ring=")
                .decimal(u64::from(RING_INDEX))
                .bytes(b" rights=")
                .bytes(ring_rights(&service.authority, service.device, RING_INDEX))
                .bytes(b"\n")
                .emit();
            complete(
                service,
                id,
                STATUS_BAD_RIGHTS,
                0,
                reply(request.op, 0, DEVICE_STATUS_IO_ERR, 0),
            );
            continue;
        }
        match request.op {
            block_v2::OP_GEOMETRY => {
                complete(
                    service,
                    id,
                    STATUS_OK,
                    0,
                    reply(request.op, 0, DEVICE_STATUS_OK, capacity),
                );
            }
            block_v2::OP_READ => {
                let count = u64::from(request.sector_count);
                if request
                    .lba
                    .checked_add(count)
                    .is_none_or(|end| end > capacity)
                {
                    complete(
                        service,
                        id,
                        STATUS_DEVICE_ERROR,
                        0,
                        reply(request.op, 0, DEVICE_STATUS_IO_ERR, capacity),
                    );
                    continue;
                }
                service
                    .outstanding
                    .admit(id, submission.slice.lease, submission.slice.length)
                    .unwrap_or_else(|_| fail(b"outstanding admit"));
                service
                    .outstanding
                    .start(id)
                    .unwrap_or_else(|_| fail(b"outstanding start"));
                if io_request_begin(DMA_SLOT, service.data, id) != ERR_SUCCESS {
                    service
                        .outstanding
                        .settle(id, STATUS_DEVICE_ERROR)
                        .unwrap_or_else(|_| fail(b"begin refusal settle"));
                    complete(
                        service,
                        id,
                        STATUS_DEVICE_ERROR,
                        0,
                        reply(request.op, 0, DEVICE_STATUS_IO_ERR, 3),
                    );
                    continue;
                }
                let bytes = count as usize * BLOCK_BYTES;
                let [a, b, c, d] = (request.lba as u32).to_be_bytes();
                let [high, low] = (request.sector_count as u16).to_be_bytes();
                let outcome = bot.command_into(
                    xhci,
                    &[0x28, 0, a, b, c, d, 0, high, low, 0],
                    bytes,
                    service.data.iova + submission.slice.offset,
                    false,
                );
                let _ = io_request_settle(DMA_SLOT, service.data, id);
                // A transfer that fails, or a status wrapper that does not
                // answer the command, ends the command as a failed status does.
                let (ok, detail, reason): (bool, u64, &[u8]) = match &outcome {
                    Ok(outcome) => (
                        outcome.status == 0 && outcome.length == bytes,
                        u64::from(outcome.status),
                        b"read failed",
                    ),
                    Err(Fault(reason)) => (false, 0, reason),
                };
                let status = if ok { STATUS_OK } else { STATUS_DEVICE_ERROR };
                let settled = service
                    .outstanding
                    .settle(id, status)
                    .unwrap_or_else(|_| fail(b"outstanding settle"));
                if settled.lease != submission.slice.lease {
                    fail(b"lease identity");
                }
                if ok {
                    served.reads += 1;
                    served.sectors += count;
                    complete(
                        service,
                        id,
                        STATUS_OK,
                        bytes as u64,
                        reply(request.op, request.sector_count, DEVICE_STATUS_OK, 0),
                    );
                } else {
                    complete(
                        service,
                        id,
                        STATUS_DEVICE_ERROR,
                        0,
                        reply(request.op, 0, DEVICE_STATUS_IO_ERR, detail),
                    );
                    // The driver recovers no failed command, so it answers
                    // this one and stops serving.
                    stop(xhci, service, reason);
                }
            }
            _ => {
                complete(
                    service,
                    id,
                    STATUS_UNSUPPORTED,
                    0,
                    reply(request.op, 0, DEVICE_STATUS_IO_ERR, 0),
                );
            }
        }
    }
}

fn operation(op: u8) -> &'static [u8] {
    match op {
        block_v2::OP_READ => b"read",
        block_v2::OP_WRITE => b"write",
        block_v2::OP_FLUSH => b"flush",
        block_v2::OP_GEOMETRY => b"geometry",
        _ => b"other",
    }
}

fn slice_matches(slice: &io_queue::WireBufferSlice, request: &WireBlockRequest) -> bool {
    let bytes = u64::from(request.sector_count) * block_v2::SECTOR_BYTES as u64;
    match request.op {
        block_v2::OP_READ => {
            slice.direction == io_queue::DIRECTION_DEVICE_WRITE && slice.length == bytes
        }
        block_v2::OP_WRITE => {
            slice.direction == io_queue::DIRECTION_DEVICE_READ && slice.length == bytes
        }
        block_v2::OP_FLUSH | block_v2::OP_GEOMETRY => slice.direction == io_queue::DIRECTION_NONE,
        _ => false,
    }
}

/// The ring authority this driver serves, read once from the generation.
struct Authority {
    bytes: [u8; block_authority::HEADER_BYTES + MAX_AUTHORITY_ROWS * block_authority::ENTRY_BYTES],
    len: usize,
}

impl Authority {
    fn read() -> Self {
        let mut bytes = [0u8; block_authority::HEADER_BYTES
            + MAX_AUTHORITY_ROWS * block_authority::ENTRY_BYTES];
        bytes[..8].copy_from_slice(&block_authority::MAGIC);
        bytes[8..12].copy_from_slice(&block_authority::FORMAT_VERSION.to_le_bytes());
        bytes[12..16].copy_from_slice(&(block_authority::HEADER_BYTES as u32).to_le_bytes());
        let rows = block_ring_authority_read(0, &mut bytes[block_authority::HEADER_BYTES..])
            .unwrap_or_else(|_| fail(b"block authority read"));
        let len = block_authority::HEADER_BYTES + rows * block_authority::ENTRY_BYTES;
        bytes[24..28].copy_from_slice(&(rows as u32).to_le_bytes());
        bytes[28..32].copy_from_slice(&(len as u32).to_le_bytes());
        BlockAuthority::decode(&bytes[..len]).unwrap_or_else(|_| fail(b"block authority decode"));
        Self { bytes, len }
    }

    fn table(&self) -> BlockAuthority<'_> {
        BlockAuthority::decode(&self.bytes[..self.len]).expect("validated at start")
    }

    /// Whether `ring` on `device` may perform the request. GEOMETRY needs read
    /// authority; a read or a write is bounded by the ring's sector ceiling.
    fn allows(&self, device: u32, ring: u32, request: &WireBlockRequest) -> bool {
        let table = self.table();
        let right = match request.op {
            block_v2::OP_READ | block_v2::OP_GEOMETRY => block_authority::Right::Read,
            block_v2::OP_WRITE | block_v2::OP_FLUSH => block_authority::Right::Write,
            _ => return false,
        };
        match request.op {
            block_v2::OP_READ | block_v2::OP_WRITE => {
                table.authorizes_range(device, ring, right, request.lba, request.sector_count)
            }
            _ => table.authorizes(device, ring, right),
        }
    }
}

fn ring_rights(authority: &Authority, device: u32, ring: u32) -> &'static [u8] {
    let table = authority.table();
    match (
        table.authorizes(device, ring, block_authority::Right::Read),
        table.authorizes(device, ring, block_authority::Right::Write),
    ) {
        (true, true) => b"read,write",
        (true, false) => b"read",
        (false, true) => b"write",
        (false, false) => b"none",
    }
}

fn complete(
    service: &mut Service,
    request_id: u64,
    status: u32,
    transferred: u64,
    payload: [u8; block_v2::REPLY_LEN],
) {
    service
        .queue
        .complete(request_id, status, transferred, &payload, false)
        .unwrap_or_else(|_| fail(b"completion publish"));
    if notification_signal(service.completion_ready) != ERR_SUCCESS {
        fail(b"completion signal");
    }
}

fn reply(op: u8, sectors_done: u32, device_status: u32, detail: u64) -> [u8; block_v2::REPLY_LEN] {
    WireBlockReply {
        magic: block_v2::BLOCK_MAGIC,
        version: block_v2::FORMAT_VERSION,
        op,
        reserved: [0],
        sectors_done,
        device_status,
        detail,
    }
    .encode()
}

enum PeerCommand {
    None,
    Shutdown,
    PeerGone,
}

fn peer_command() -> PeerCommand {
    let mut message = [0u8; MAX_MSG];
    let mut caps = [0u64; MAX_CAPS_PER_MSG];
    match slime_rt::recv(PEER_SLOT, &mut message, &mut caps) {
        slime_rt::ERR_WOULDBLOCK => PeerCommand::None,
        1 if message[0] == 1 => PeerCommand::Shutdown,
        result if result < 0 => PeerCommand::PeerGone,
        _ => fail(b"shutdown command"),
    }
}

fn receive_loans() -> (u32, u32) {
    let mut message = [0u8; MAX_MSG];
    let mut caps = [0u64; MAX_CAPS_PER_MSG];
    let mut loans = [0u32; 2];
    for loan in &mut loans {
        loop {
            match slime_rt::recv(PEER_SLOT, &mut message, &mut caps) {
                slime_rt::ERR_WOULDBLOCK => yield_now(),
                result if result < 0 => fail(b"loan receive"),
                _ => {
                    *loan = capability_import().unwrap_or_else(|_| fail(b"loan import"));
                    break;
                }
            }
        }
    }
    (loans[0], loans[1])
}

fn send_ready(capacity: u64) {
    loop {
        match slime_rt::send(PEER_SLOT, &capacity.to_le_bytes(), &[]) {
            slime_rt::ERR_WOULDBLOCK => yield_now(),
            ERR_SUCCESS => return,
            _ => fail(b"ready send"),
        }
    }
}

/// The client died: stop serving.
fn peer_dead(xhci: &mut Controller, service: &mut Service) -> ! {
    stop(xhci, service, b"block client died")
}

/// Mark the ring dead, settle what is outstanding, tell the client, and stop
/// the controller before exiting, as every exit of this driver does.
fn stop(xhci: &mut Controller, service: &mut Service, reason: &[u8]) -> ! {
    service.queue.mark_driver_dead();
    let queue = &mut service.queue;
    let _ = service
        .outstanding
        .settle_all(io_queue::STATUS_PEER_DEAD, |entry| {
            let _ = queue.complete(entry.request_id, io_queue::STATUS_PEER_DEAD, 0, &[], true);
        });
    let _ = notification_signal(service.completion_ready);
    let _ = notification_signal(service.state_changed);
    xhci.halt();
    fail(reason)
}

fn binding(name: &[u8]) -> u32 {
    resolve_binding(name).unwrap_or_else(|_| fail(b"notification binding"))
}
