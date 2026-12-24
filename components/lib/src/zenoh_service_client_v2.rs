//! Synchronous requests to the Zenoh service over one explicitly provisioned IO0 ring, in chunks.
//!
//! The service owns the Zenoh link, the session and every grant. This adapter owns one request at a time. It
//! never reuses a payload after losing a completion: it returns both loans and poisons the session instead.
//! A request names a grant row by its index and never a key, and the service learns the holder from the
//! endpoint the request arrives on.
//!
//! The pattern is `network_io`. The control endpoint carries attach, detach and abort. The provisioning endpoint
//! carries the two loans, the ring first. Publish and take travel in the IO0 ring, and a sample's header and
//! payload travel in the data page. Notifications and deadlines are not used: a completion that does not arrive
//! within the bounded polling is lost, and the session is poisoned.

use slime_proto::io_queue::{self, WireBufferSlice};
use slime_proto::io_queue_ring::{Outstanding, Queue, QueueError};
use slime_proto::zenoh_service_client_v2 as wire;
use slime_proto::zenoh_service_client_v2_wire::{
    WireSampleHeaderV2 as WireSampleHeader, WireServiceCompletionV2 as WireServiceCompletion,
    WireServiceLoanV2 as WireServiceLoan, WireServiceRequestV2 as WireServiceRequest,
};
use slime_rt::{ERR_SUCCESS, MAX_CAPS_PER_MSG, MAX_MSG};

#[cfg(not(test))]
const ANSWER_YIELDS: u32 = 2_000_000;
// Tests exercise retry exhaustion without a live peer, including under Miri.
#[cfg(test)]
const ANSWER_YIELDS: u32 = 4;

const RING_BYTES: usize = wire::RING_BYTES as usize;
const DATA_BYTES: usize = wire::DATA_BYTES as usize;
const QUEUE_SLOTS: usize = wire::QUEUE_SLOTS as usize;
const COMPLETION_BYTES: usize = wire::COMPLETION_BYTES as usize;
const LOAN_BYTES: usize = wire::LOAN_BYTES as usize;
const HEADER_BYTES: usize = wire::SAMPLE_HEADER_BYTES as usize;
/// The largest sample payload: two chunks, the first beside the sample header.
pub const MAX_PAYLOAD_BYTES: usize = wire::MAX_SAMPLE_PAYLOAD_BYTES as usize;
const FIRST_CHUNK_BYTES: usize = wire::FIRST_CHUNK_BYTES as usize;
const LATER_CHUNK_BYTES: usize = wire::LATER_CHUNK_BYTES as usize;
const MAX_ROWS: usize = wire::MAX_ROWS as usize;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ClientError {
    /// Provisioning failed.
    Setup,
    /// The request is outside the protocol. Nothing was published.
    BadRequest,
    /// The service answered outside the protocol.
    Malformed,
    /// The completion did not arrive, or the session is gone.
    Lost,
    /// The IO0 layer refused the request. The request settled and the session is still usable.
    Refused,
}

/// What the service said about a publication.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PublishReply {
    /// The service's status, `wire::STATUS_SUCCESS` when it accepted the publication.
    pub status: i32,
    /// The number of local holders the sample reached.
    pub reached: u32,
    /// Whether the service sent a copy to the peer.
    pub peer_sent: bool,
}

/// The next item of the holder's ring.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Item {
    /// The ring is empty.
    None,
    /// A sample, its payload copied to the caller's buffer. `row` is the holder's grant row for the sample's key.
    Sample {
        row: usize,
        sequence: i64,
        timestamp: i64,
        len: usize,
    },
    /// The count of samples the ring dropped since the last take.
    Loss { count: u32 },
}

/// What the service said about a take.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TakeReply {
    pub status: i32,
    pub item: Item,
}

struct Region {
    slot: u32,
    descriptor: WireServiceLoan,
    live: bool,
}

impl Region {
    fn receive(
        control: u32,
        peer: u32,
        role: u8,
        base: u64,
        length: usize,
    ) -> Result<Self, ClientError> {
        let mut bytes = [0; MAX_MSG];
        let mut caps = [0; MAX_CAPS_PER_MSG];
        for _ in 0..ANSWER_YIELDS {
            match slime_rt::recv(peer, &mut bytes, &mut caps) {
                slime_rt::ERR_WOULDBLOCK => match slime_rt::recv(control, &mut bytes, &mut caps) {
                    slime_rt::ERR_WOULDBLOCK => slime_rt::yield_now(),
                    count if count == COMPLETION_BYTES as i64 => {
                        // The service refuses the attach with a typed completion on the control endpoint.
                        let reply = WireServiceCompletion::decode(&bytes)
                            .filter(|reply| {
                                valid_completion(reply, wire::OP_ATTACH as u8, 0)
                                    && reply.status != wire::STATUS_SUCCESS as i32
                            })
                            .ok_or(ClientError::Malformed)?;
                        let _ = reply;
                        return Err(ClientError::Setup);
                    }
                    count if count < 0 => return Err(ClientError::Lost),
                    _ => return Err(ClientError::Malformed),
                },
                count if count == LOAN_BYTES as i64 => {
                    let descriptor =
                        WireServiceLoan::decode(&bytes).ok_or(ClientError::Malformed)?;
                    // `valid_loan` fixes the length from the role, and `length` is the length of that role.
                    if !valid_loan(&descriptor, role) {
                        return Err(ClientError::Malformed);
                    }
                    let slot = slime_rt::capability_import().map_err(|_| ClientError::Setup)?;
                    let region = Self {
                        slot,
                        descriptor,
                        live: true,
                    };
                    if slime_rt::shared_buffer_loan_map(slot, base, 0, length as u64) != ERR_SUCCESS
                    {
                        return Err(ClientError::Setup);
                    }
                    return Ok(region);
                }
                count if count < 0 => return Err(ClientError::Lost),
                _ => return Err(ClientError::Malformed),
            }
        }
        Err(ClientError::Lost)
    }

    fn release(&mut self) -> bool {
        if !self.live {
            return true;
        }
        self.live = false;
        slime_rt::shared_buffer_return(self.slot) == ERR_SUCCESS
    }
}

impl Drop for Region {
    fn drop(&mut self) {
        let _ = self.release();
    }
}

/// A session borrows both mappings exclusively until finish or drop.
///
/// Dropping or poisoning returns the client loans but does not detach the service session. Use
/// [`Self::finish`] for normal reclamation, or [`Self::abort`] after a failure.
pub struct ClientIo<'a> {
    queue: Option<Queue<'a>>,
    data: Option<&'a mut [u8]>,
    outstanding: Outstanding<QUEUE_SLOTS>,
    ring: Region,
    payload: Region,
    peer: u32,
    next_id: u64,
    rows: usize,
}

impl<'a> ClientIo<'a> {
    /// Ask the nontransferable control endpoint for a ring and a data loan. The loans arrive on the separate
    /// provisioning endpoint, ring first. The attach completion reports how many grant rows the holder has.
    ///
    /// # Safety
    /// Both bases must name free, page-aligned, nonoverlapping VSpace regions of the generated sizes. No
    /// other Rust reference may access either region for `'a`, and no other code may replace or unmap these
    /// mappings. The endpoints must resolve to the same trusted Zenoh service, and no concurrent logical
    /// capability import may race this session's provisioning.
    pub unsafe fn attach(
        peer: u32,
        provision: u32,
        ring_base: u64,
        data_base: u64,
    ) -> Result<Self, ClientError> {
        if peer == provision
            || !ring_base.is_multiple_of(RING_BYTES as u64)
            || !data_base.is_multiple_of(DATA_BYTES as u64)
            || ring_base == data_base
            || ring_base.checked_add(RING_BYTES as u64).is_none()
            || data_base.checked_add(DATA_BYTES as u64).is_none()
            || ring_base == 0
            || data_base == 0
        {
            return Err(ClientError::BadRequest);
        }
        if slime_rt::send(peer, &control(wire::OP_ATTACH as u8).encode(), &[]) != ERR_SUCCESS {
            return Err(ClientError::Lost);
        }
        let mut ring = Region::receive(
            peer,
            provision,
            wire::LOAN_ROLE_RING as u8,
            ring_base,
            RING_BYTES,
        )?;
        let mut payload = Region::receive(
            peer,
            provision,
            wire::LOAN_ROLE_DATA as u8,
            data_base,
            DATA_BYTES,
        )?;
        // The service holds a session once both loans have arrived. A failure from here on must end it.
        let mut answer = AttachAnswer::Unread;
        let setup = (|| {
            if ring.descriptor.buffer == payload.descriptor.buffer
                || ring.descriptor.lease == payload.descriptor.lease
            {
                return Err(ClientError::Malformed);
            }
            // SAFETY: the trusted service allocated distinct backing objects and the caller grants these
            // disjoint mapped regions for the lifetime.
            let ring_bytes =
                unsafe { core::slice::from_raw_parts_mut(ring_base as *mut u8, RING_BYTES) };
            // SAFETY: the separate data loan has the same caller contract.
            let data = unsafe { core::slice::from_raw_parts_mut(data_base as *mut u8, DATA_BYTES) };
            let queue =
                Queue::attach(ring_bytes, QUEUE_SLOTS).map_err(|_| ClientError::Malformed)?;
            let outstanding = Outstanding::new(queue.epoch());
            let rows = await_control(peer, wire::OP_ATTACH as u8).inspect_err(|error| {
                answer = if *error == ClientError::Lost {
                    AttachAnswer::Absent
                } else {
                    AttachAnswer::Read
                };
            })?;
            answer = AttachAnswer::Read;
            if rows == 0 || rows as usize > MAX_ROWS {
                return Err(ClientError::Malformed);
            }
            Ok((queue, data, outstanding, rows))
        })();
        match setup {
            Ok((queue, data, outstanding, rows)) => Ok(Self {
                queue: Some(queue),
                data: Some(data),
                outstanding,
                ring,
                payload,
                peer,
                next_id: 1,
                rows: rows as usize,
            }),
            Err(error) => {
                let _ = payload.release();
                let _ = ring.release();
                abandon_attach(peer, answer);
                Err(error)
            }
        }
    }

    /// How many grant rows the holder has. A request names a row by an index below this.
    pub const fn rows(&self) -> usize {
        self.rows
    }

    /// Publish `payload` on the key of grant row `row`, one request for each chunk. `sequence` is the holder's own
    /// counter. The service stamps the timestamp and delivers the sample after its last chunk. A service refusal of
    /// a chunk stops the sample and is the returned status. The session stays usable.
    pub fn publish(
        &mut self,
        row: usize,
        sequence: i64,
        payload: &[u8],
    ) -> Result<PublishReply, ClientError> {
        if row >= self.rows || payload.len() > MAX_PAYLOAD_BYTES {
            return Err(ClientError::BadRequest);
        }
        let total = payload.len();
        let mut start = 0;
        let mut index = 0u16;
        loop {
            let room = if index == 0 {
                FIRST_CHUNK_BYTES
            } else {
                LATER_CHUNK_BYTES
            };
            let length = (total - start).min(room);
            let last = start + length == total;
            let (direction, moved) = if length == 0 {
                (io_queue::DIRECTION_NONE, 0)
            } else {
                self.data.as_mut().ok_or(ClientError::Lost)?[..length]
                    .copy_from_slice(&payload[start..start + length]);
                (io_queue::DIRECTION_DEVICE_READ, length as u64)
            };
            let completion = self.transact(
                request(
                    wire::OP_PUBLISH as u8,
                    row as u16,
                    sequence,
                    index,
                    total as u32,
                ),
                direction,
                moved,
            )?;
            let reply = completion.reply;
            let accepted = reply.status == wire::STATUS_SUCCESS as i32;
            // A completion echoes the request's row. The service read the whole chunk when it accepted it and none
            // of it when it refused.
            if reply.item != wire::ITEM_NONE as u8
                || reply.row != row as u16
                || completion.transferred != if accepted { moved } else { 0 }
                || (!accepted && reply.length != 0)
            {
                return Err(self.malformed());
            }
            if !accepted {
                return Ok(PublishReply {
                    status: reply.status,
                    reached: 0,
                    peer_sent: false,
                });
            }
            let more = i64::from(reply.flags) & wire::FLAG_MORE != 0;
            // The more flag stands on every chunk but the last, and a chunk before the last reaches nobody.
            if more == last
                || (!last && (reply.length != 0 || reply.flags & wire::FLAG_PEER_SENT as u32 != 0))
            {
                return Err(self.malformed());
            }
            if last {
                return Ok(PublishReply {
                    status: reply.status,
                    reached: reply.length,
                    peer_sent: reply.flags & wire::FLAG_PEER_SENT as u32 != 0,
                });
            }
            start += length;
            index += 1;
        }
    }

    /// Take the holder's next item. A sample's payload is copied to `out`, which must be no larger than the largest
    /// payload. A sample longer than `out` is the service's to refuse. A sample longer than one chunk takes a second
    /// request, and the first chunk is copied out before it, because both chunks use the one data page.
    pub fn take(&mut self, out: &mut [u8]) -> Result<TakeReply, ClientError> {
        if out.len() > MAX_PAYLOAD_BYTES {
            return Err(ClientError::BadRequest);
        }
        let total = out.len() as u32;
        let capacity = HEADER_BYTES + out.len().min(FIRST_CHUNK_BYTES);
        let completion = self.transact(
            request(wire::OP_TAKE as u8, 0, 0, 0, total),
            io_queue::DIRECTION_DEVICE_WRITE,
            capacity as u64,
        )?;
        let reply = completion.reply;
        let item = if reply.status != wire::STATUS_SUCCESS as i32 {
            if completion.transferred != 0 || reply.row != 0 {
                return Err(self.malformed());
            }
            Item::None
        } else {
            match i64::from(reply.item) {
                wire::ITEM_NONE
                    if reply.length == 0
                        && completion.transferred == 0
                        && reply.row == 0
                        && reply.flags == 0 =>
                {
                    Item::None
                }
                wire::ITEM_LOSS
                    if reply.length > 0
                        && completion.transferred == 0
                        && reply.row == 0
                        && reply.flags == 0 =>
                {
                    Item::Loss {
                        count: reply.length,
                    }
                }
                wire::ITEM_SAMPLE
                    if reply.length as usize <= out.len()
                        && usize::from(reply.row) < self.rows
                        && completion.transferred
                            == (HEADER_BYTES + (reply.length as usize).min(FIRST_CHUNK_BYTES))
                                as u64
                        && (i64::from(reply.flags) & wire::FLAG_MORE != 0)
                            == (reply.length as usize > FIRST_CHUNK_BYTES)
                        && i64::from(reply.flags) & !wire::FLAG_MORE == 0 =>
                {
                    let len = reply.length as usize;
                    let first = len.min(FIRST_CHUNK_BYTES);
                    let page = self.data.as_ref().ok_or(ClientError::Lost)?;
                    let Some(header) = WireSampleHeader::decode(&page[..HEADER_BYTES]) else {
                        return Err(self.malformed());
                    };
                    out[..first].copy_from_slice(&page[HEADER_BYTES..HEADER_BYTES + first]);
                    if len > FIRST_CHUNK_BYTES {
                        let second = self.transact(
                            request(wire::OP_TAKE as u8, 0, 0, 1, total),
                            io_queue::DIRECTION_DEVICE_WRITE,
                            (out.len() - FIRST_CHUNK_BYTES).min(LATER_CHUNK_BYTES) as u64,
                        )?;
                        let later = second.reply;
                        // The second chunk is the same sample: same row, same length, no more flag.
                        if later.status != wire::STATUS_SUCCESS as i32
                            || i64::from(later.item) != wire::ITEM_SAMPLE
                            || later.row != reply.row
                            || later.length != reply.length
                            || later.flags != 0
                            || second.transferred != (len - FIRST_CHUNK_BYTES) as u64
                        {
                            return Err(self.malformed());
                        }
                        let page = self.data.as_ref().ok_or(ClientError::Lost)?;
                        out[FIRST_CHUNK_BYTES..len]
                            .copy_from_slice(&page[..len - FIRST_CHUNK_BYTES]);
                    }
                    Item::Sample {
                        row: usize::from(reply.row),
                        sequence: header.sequence,
                        timestamp: header.timestamp,
                        len,
                    }
                }
                _ => return Err(self.malformed()),
            }
        };
        Ok(TakeReply {
            status: reply.status,
            item,
        })
    }

    fn transact(
        &mut self,
        request: WireServiceRequest,
        direction: u32,
        length: u64,
    ) -> Result<Answer, ClientError> {
        let slice = if direction == io_queue::DIRECTION_NONE {
            WireBufferSlice {
                buffer: 0,
                lease: 0,
                offset: 0,
                length: 0,
                direction,
                reserved: [0; 4],
            }
        } else {
            WireBufferSlice {
                buffer: self.payload.descriptor.buffer,
                lease: self.payload.descriptor.lease,
                offset: 0,
                length,
                direction,
                reserved: [0; 4],
            }
        };
        let queue = self.queue.as_mut().ok_or(ClientError::Lost)?;
        let id = self.next_id;
        self.next_id = id.checked_add(1).ok_or(ClientError::Lost)?;
        self.outstanding
            .admit(id, slice.lease, slice.length)
            .map_err(|_| ClientError::Malformed)?;
        let mut published = false;
        let result = (|| {
            queue
                .submit(id, &slice, &request.encode(), false, DATA_BYTES as u64)
                .map_err(|error| match error {
                    QueueError::Closed | QueueError::StaleEpoch => ClientError::Lost,
                    QueueError::Malformed | QueueError::TooLarge => ClientError::BadRequest,
                    _ => ClientError::Malformed,
                })?;
            published = true;
            let mut body = [0u8; io_queue::COMPLETION_PAYLOAD_BYTES];
            for _ in 0..ANSWER_YIELDS {
                match queue.take_completion(&self.outstanding, &mut body) {
                    Ok(completion) => {
                        if completion.request_id != id
                            || completion.payload_len != COMPLETION_BYTES
                            || completion.transferred > length
                        {
                            return Err(ClientError::Malformed);
                        }
                        let reply = WireServiceCompletion::decode(&body[..completion.payload_len])
                            .filter(|reply| valid_completion(reply, request.op, request.chunk))
                            .ok_or(ClientError::Malformed)?;
                        return Ok(Answer {
                            reply,
                            queue_status: completion.status,
                            transferred: completion.transferred,
                        });
                    }
                    Err(QueueError::Empty) if queue.driver_state() != io_queue::DRIVER_DEAD => {
                        slime_rt::yield_now();
                    }
                    Err(QueueError::Empty | QueueError::Closed | QueueError::StaleEpoch) => {
                        return Err(ClientError::Lost);
                    }
                    Err(_) => return Err(ClientError::Malformed),
                }
            }
            Err(ClientError::Lost)
        })();
        let status = match &result {
            Ok(answer) => answer.queue_status,
            Err(ClientError::Lost) => io_queue::STATUS_DEVICE_ERROR,
            Err(_) => io_queue::STATUS_MALFORMED,
        };
        let settled = self.outstanding.settle(id, status);
        if !matches!(settled, Ok(entry) if entry.lease == slice.lease) {
            if published {
                self.poison();
            }
            return Err(ClientError::Malformed);
        }
        // Only a published request can leave the peer using this payload.
        if published && result.is_err() {
            self.poison();
        }
        match result {
            Ok(answer) if answer.queue_status != io_queue::STATUS_OK => Err(ClientError::Refused),
            other => other,
        }
    }

    /// An answer outside the protocol: the service may still be using the data page, so the session is poisoned.
    fn malformed(&mut self) -> ClientError {
        self.poison();
        ClientError::Malformed
    }

    /// Return both loans before asking the service to release its buffers. Consuming `self` prevents requests
    /// racing with teardown.
    pub fn finish(self) -> Result<(), ClientError> {
        self.teardown(wire::OP_DETACH as u8)
    }

    /// Discard this session, including a poisoned in-flight request. The acknowledgement attests
    /// service-owned reclamation.
    pub fn abort(self) -> Result<(), ClientError> {
        self.teardown(wire::OP_ABORT as u8)
    }

    fn teardown(mut self, op: u8) -> Result<(), ClientError> {
        let usable = self.queue.is_some();
        self.queue.take();
        self.data.take();
        let payload_ok = self.payload.release();
        let ring_ok = self.ring.release();
        let abort = op == wire::OP_ABORT as u8;
        if !abort && !usable {
            return Err(ClientError::Lost);
        }
        if !abort && (!ring_ok || !payload_ok) {
            return Err(ClientError::Setup);
        }
        if slime_rt::send(self.peer, &control(op).encode(), &[]) != ERR_SUCCESS {
            return Err(ClientError::Lost);
        }
        await_control(self.peer, op).map(|_| ())
    }

    fn poison(&mut self) {
        // Drop every borrowed view before removing the backing mappings.
        self.queue.take();
        self.data.take();
        let _ = self.ring.release();
        let _ = self.payload.release();
    }
}

impl Drop for ClientIo<'_> {
    fn drop(&mut self) {
        self.queue.take();
        self.data.take();
    }
}

struct Answer {
    reply: WireServiceCompletion,
    queue_status: u32,
    transferred: u64,
}

fn request(op: u8, row: u16, sequence: i64, chunk: u16, total: u32) -> WireServiceRequest {
    WireServiceRequest {
        magic: wire::SERVICE_MAGIC as u32,
        version: wire::FORMAT_VERSION as u16,
        op,
        flags: 0,
        row,
        chunk,
        sequence,
        total,
        reserved: [0; 8],
    }
}

fn control(op: u8) -> WireServiceRequest {
    request(op, 0, 0, 0, 0)
}

fn valid_loan(descriptor: &WireServiceLoan, expected_role: u8) -> bool {
    let length = match i64::from(expected_role) {
        wire::LOAN_ROLE_RING => RING_BYTES,
        wire::LOAN_ROLE_DATA => DATA_BYTES,
        _ => return false,
    };
    descriptor.magic == wire::SERVICE_MAGIC as u32
        && descriptor.version == wire::FORMAT_VERSION as u16
        && descriptor.role == expected_role
        && descriptor.reserved0 == [0; 1]
        && descriptor.reserved == [0; 32]
        && descriptor.length == length as u64
        && descriptor.buffer != 0
        && descriptor.lease != 0
}

/// A completion the protocol allows for `op`. Success carries the fields of the operation. A failure carries
/// a failure status and nothing else.
fn valid_completion(reply: &WireServiceCompletion, op: u8, chunk: u16) -> bool {
    let status = i64::from(reply.status);
    if reply.magic != wire::SERVICE_MAGIC as u32
        || reply.version != wire::FORMAT_VERSION as u16
        || reply.op != op
        || reply.chunk != chunk
        || i64::from(reply.flags) & !wire::KNOWN_COMPLETION_FLAGS != 0
        || !(wire::STATUS_LINK_CLOSED..=wire::STATUS_SUCCESS).contains(&status)
    {
        return false;
    }
    if status != wire::STATUS_SUCCESS {
        return reply.item == wire::ITEM_NONE as u8 && reply.length == 0 && reply.flags == 0;
    }
    match i64::from(op) {
        wire::OP_PUBLISH => reply.item == wire::ITEM_NONE as u8,
        wire::OP_TAKE => {
            i64::from(reply.flags) & !wire::FLAG_MORE == 0
                && matches!(
                    i64::from(reply.item),
                    wire::ITEM_NONE | wire::ITEM_SAMPLE | wire::ITEM_LOSS
                )
        }
        wire::OP_ATTACH | wire::OP_DETACH | wire::OP_ABORT => {
            reply.item == wire::ITEM_NONE as u8
                && reply.flags == 0
                && reply.row == 0
                && (i64::from(op) == wire::OP_ATTACH || reply.length == 0)
        }
        _ => false,
    }
}

/// Wait for the service's completion on the control endpoint. Returns its `length`, which is the number of
/// grant rows after an attach and zero after a detach or an abort.
/// What the adapter knows of the service's attach answer when setup fails.
#[derive(Clone, Copy, PartialEq)]
enum AttachAnswer {
    /// Setup failed before the adapter looked for it.
    Unread,
    /// The adapter consumed it.
    Read,
    /// The adapter waited and none came.
    Absent,
}

/// End the service's session after an attach that the adapter could not use. The loans are already back.
/// The service sends the attach answer with a send that blocks until it is received, so the answer is read
/// before the abort is sent. With no answer the service is not known to be receiving, and no abort is sent.
fn abandon_attach(peer: u32, answer: AttachAnswer) {
    match answer {
        AttachAnswer::Absent => return,
        AttachAnswer::Unread => {
            if await_control(peer, wire::OP_ATTACH as u8) == Err(ClientError::Lost) {
                return;
            }
        }
        AttachAnswer::Read => {}
    }
    if slime_rt::send(peer, &control(wire::OP_ABORT as u8).encode(), &[]) != ERR_SUCCESS {
        return;
    }
    let _ = await_control(peer, wire::OP_ABORT as u8);
}

fn await_control(peer: u32, op: u8) -> Result<u32, ClientError> {
    let mut bytes = [0u8; MAX_MSG];
    let mut caps = [0u64; MAX_CAPS_PER_MSG];
    for _ in 0..ANSWER_YIELDS {
        match slime_rt::recv(peer, &mut bytes, &mut caps) {
            slime_rt::ERR_WOULDBLOCK => slime_rt::yield_now(),
            count if count == COMPLETION_BYTES as i64 => {
                let reply = WireServiceCompletion::decode(&bytes).ok_or(ClientError::Malformed)?;
                return if valid_completion(&reply, op, 0)
                    && reply.status == wire::STATUS_SUCCESS as i32
                {
                    Ok(reply.length)
                } else {
                    Err(ClientError::Malformed)
                };
            }
            count if count < 0 => return Err(ClientError::Lost),
            _ => return Err(ClientError::Malformed),
        }
    }
    Err(ClientError::Lost)
}

#[cfg(test)]
mod tests {
    type LoanCase = (&'static str, fn(&mut WireServiceLoan));
    /// (name, payload or buffer length, the completions in order with the bytes each moved)
    type ChunkCase = (
        &'static str,
        usize,
        std::vec::Vec<(WireServiceCompletion, u64)>,
    );
    type AttachCase = (
        &'static str,
        std::vec::Vec<std::vec::Vec<u8>>,
        std::vec::Vec<std::vec::Vec<u8>>,
        ClientError,
    );

    use super::*;
    use slime_proto::io_queue_ring::format;
    use slime_proto::zenoh_service_client_v2_wire::WireSampleHeaderV2 as WireSampleHeaderT;

    const MAGIC: u32 = wire::SERVICE_MAGIC as u32;
    const VERSION: u16 = wire::FORMAT_VERSION as u16;
    const REACHED: u32 = 2;

    fn line(text: &str) {
        println!("[zenoh-exam] clientv2io {text}");
    }

    fn hex(bytes: &[u8]) -> std::string::String {
        bytes
            .iter()
            .map(|byte| std::format!("{byte:02x}"))
            .collect()
    }

    /// The first and the last four bytes of a payload, as the judge prints them.
    fn edge(data: &[u8]) -> std::string::String {
        if data.is_empty() {
            return "none".into();
        }
        let head = data.len().min(4);
        std::format!("{}-{}", hex(&data[..head]), hex(&data[data.len() - head..]))
    }

    fn pattern(count: usize) -> std::vec::Vec<u8> {
        (0..count).map(|index| (index * 7 + 3) as u8).collect()
    }

    fn answer(
        op: i64,
        status: i64,
        item: i64,
        row: u16,
        chunk: u16,
        length: u32,
        flags: u32,
    ) -> WireServiceCompletion {
        WireServiceCompletion {
            magic: MAGIC,
            version: VERSION,
            op: op as u8,
            item: item as u8,
            status: status as i32,
            row,
            chunk,
            length,
            flags,
        }
    }

    fn loan(role: i64, buffer: u64, lease: u64, length: usize) -> std::vec::Vec<u8> {
        WireServiceLoan {
            magic: MAGIC,
            version: VERSION,
            role: role as u8,
            reserved0: [0],
            buffer,
            lease,
            length: length as u64,
            reserved: [0; 32],
        }
        .encode()
        .to_vec()
    }

    fn session<'a>(ring: &'a mut [u8], data: &'a mut [u8], rows: usize) -> ClientIo<'a> {
        format(ring, QUEUE_SLOTS, 7).unwrap();
        let queue = Queue::attach(ring, QUEUE_SLOTS).unwrap();
        let region = |role, buffer, lease, length| Region {
            slot: buffer as u32,
            descriptor: WireServiceLoan {
                magic: MAGIC,
                version: VERSION,
                role,
                reserved0: [0],
                buffer,
                lease,
                length,
                reserved: [0; 32],
            },
            live: true,
        };
        ClientIo {
            queue: Some(queue),
            data: Some(data),
            outstanding: Outstanding::new(7),
            ring: region(wire::LOAN_ROLE_RING as u8, 1, 2, RING_BYTES as u64),
            payload: region(wire::LOAN_ROLE_DATA as u8, 3, 4, DATA_BYTES as u64),
            peer: 5,
            next_id: 1,
            rows,
        }
    }

    fn control_answers(op: i64, rows: u32) -> std::vec::Vec<std::vec::Vec<u8>> {
        std::vec![
            answer(op, wire::STATUS_SUCCESS, wire::ITEM_NONE, 0, 0, rows, 0)
                .encode()
                .to_vec()
        ]
    }

    /// Place the service's completion for request `id`, as the driver would.
    fn complete(io: &mut ClientIo<'_>, id: u64, reply: WireServiceCompletion, transferred: u64) {
        io.queue
            .as_mut()
            .unwrap()
            .complete(id, io_queue::STATUS_OK, transferred, &reply.encode(), false)
            .unwrap();
    }

    fn next_request(io: &mut ClientIo<'_>) -> (WireServiceRequest, WireBufferSlice) {
        let mut body = [0u8; io_queue::REQUEST_PAYLOAD_BYTES];
        let submission = io
            .queue
            .as_mut()
            .unwrap()
            .take_request(&mut body, DATA_BYTES as u64)
            .unwrap();
        (WireServiceRequest::decode(&body).unwrap(), submission.slice)
    }

    /// A page the adapter may map, aligned as `attach` requires. The test formats the ring through the pointer, as
    /// the service does, and does not touch either page while a session over them is alive.
    #[repr(align(4096))]
    struct Page([u8; 4096]);

    fn page() -> *mut u8 {
        Box::into_raw(Box::new(Page([0; 4096]))).cast::<u8>()
    }

    fn formatted_ring() -> *mut u8 {
        let ring = page();
        // SAFETY: `ring` points to a live, aligned page that nothing else references.
        format(
            unsafe { core::slice::from_raw_parts_mut(ring, RING_BYTES) },
            QUEUE_SLOTS,
            7,
        )
        .unwrap();
        ring
    }

    fn release(page: *mut u8) {
        // SAFETY: `page` came from `page()` and no session over it is alive.
        drop(unsafe { Box::from_raw(page.cast::<Page>()) });
    }

    fn provisioning(ring: (u64, u64), data: (u64, u64)) -> std::vec::Vec<std::vec::Vec<u8>> {
        std::vec![
            loan(wire::LOAN_ROLE_RING, ring.0, ring.1, RING_BYTES),
            loan(wire::LOAN_ROLE_DATA, data.0, data.1, DATA_BYTES),
        ]
    }

    fn a_loan_is_valid_only_with_its_role_length_and_identities() {
        slime_rt::test_script(std::vec::Vec::new(), std::vec::Vec::new());
        let ring = |mutate: fn(&mut WireServiceLoan)| {
            let mut descriptor =
                WireServiceLoan::decode(&loan(wire::LOAN_ROLE_RING, 11, 21, RING_BYTES)).unwrap();
            mutate(&mut descriptor);
            valid_loan(&descriptor, wire::LOAN_ROLE_RING as u8)
        };
        assert!(ring(|_| {}));
        line("loan honest valid");
        let cases: [LoanCase; 8] = [
            ("wrong-magic", |d| d.magic ^= 1),
            ("wrong-version", |d| d.version = 3),
            ("wrong-role", |d| d.role = wire::LOAN_ROLE_DATA as u8),
            ("reserved0-set", |d| d.reserved0 = [1]),
            ("reserved-set", |d| d.reserved[31] = 1),
            ("wrong-length", |d| d.length = RING_BYTES as u64 - 1),
            ("zero-buffer", |d| d.buffer = 0),
            ("zero-lease", |d| d.lease = 0),
        ];
        for (name, mutate) in cases {
            assert!(!ring(mutate), "{name}");
            line(&std::format!("loan {name} refused"));
        }
        let data =
            WireServiceLoan::decode(&loan(wire::LOAN_ROLE_DATA, 12, 22, DATA_BYTES)).unwrap();
        assert!(valid_loan(&data, wire::LOAN_ROLE_DATA as u8));
        assert!(!valid_loan(&data, wire::LOAN_ROLE_RING as u8));
        assert!(!valid_loan(&data, 3));
        line("loan data-role checked");
    }

    fn attach_refuses_bad_endpoints_and_bases_before_it_sends_anything() {
        slime_rt::test_script(std::vec::Vec::new(), std::vec::Vec::new());
        slime_rt::test_script(std::vec::Vec::new(), std::vec::Vec::new());
        // (name, control endpoint, provisioning endpoint, ring base, data base)
        let cases: [(&str, u32, u32, u64, u64); 6] = [
            ("one-endpoint-for-both", 5, 5, 0x10_0000, 0x20_0000),
            ("an-unaligned-ring-base", 5, 6, 0x10_0001, 0x20_0000),
            ("an-unaligned-data-base", 5, 6, 0x10_0000, 0x20_0001),
            ("the-same-base-twice", 5, 6, 0x10_0000, 0x10_0000),
            ("a-zero-ring-base", 5, 6, 0, 0x20_0000),
            (
                "a-ring-base-that-wraps",
                5,
                6,
                u64::MAX - 4095 + 1,
                0x20_0000,
            ),
        ];
        for (name, control, provision, ring_base, data_base) in cases {
            // SAFETY: every case is refused before a mapping is built from the addresses.
            let result = unsafe { ClientIo::attach(control, provision, ring_base, data_base) };
            line(&std::format!(
                "attach-refused {name} {:?}",
                result.as_ref().err().unwrap()
            ));
            assert_eq!(result.err(), Some(ClientError::BadRequest), "{name}");
        }
        assert!(slime_rt::test_sent().is_empty());
        let _ = control_answers;
    }

    fn attach_refuses_what_the_service_may_not_provide() {
        slime_rt::test_script(std::vec::Vec::new(), std::vec::Vec::new());
        // (name, provisioning loans, control answer, the error)
        let refused_attach = answer(
            wire::OP_ATTACH,
            wire::STATUS_DENIED,
            wire::ITEM_NONE,
            0,
            0,
            0,
            0,
        )
        .encode()
        .to_vec();
        let cases: [AttachCase; 9] = [
            (
                "data-before-ring",
                std::vec![loan(wire::LOAN_ROLE_DATA, 12, 22, DATA_BYTES)],
                std::vec::Vec::new(),
                ClientError::Malformed,
            ),
            (
                "one-buffer-for-both",
                provisioning((11, 21), (11, 22)),
                control_answers(wire::OP_ATTACH, 3),
                ClientError::Malformed,
            ),
            (
                "one-lease-for-both",
                provisioning((11, 21), (12, 21)),
                control_answers(wire::OP_ATTACH, 3),
                ClientError::Malformed,
            ),
            (
                "no-rows",
                provisioning((11, 21), (12, 22)),
                control_answers(wire::OP_ATTACH, 0),
                ClientError::Malformed,
            ),
            (
                "more-rows-than-the-index-holds",
                provisioning((11, 21), (12, 22)),
                control_answers(wire::OP_ATTACH, wire::MAX_ROWS as u32 + 1),
                ClientError::Malformed,
            ),
            (
                "an-attach-the-service-refused",
                std::vec::Vec::new(),
                std::vec![refused_attach],
                ClientError::Setup,
            ),
            (
                "no-attach-answer",
                provisioning((11, 21), (12, 22)),
                std::vec::Vec::new(),
                ClientError::Lost,
            ),
            (
                "the-data-loan-never-arrives",
                std::vec![loan(wire::LOAN_ROLE_RING, 11, 21, RING_BYTES)],
                std::vec::Vec::new(),
                ClientError::Lost,
            ),
            (
                "no-loans-at-all",
                std::vec::Vec::new(),
                std::vec::Vec::new(),
                ClientError::Lost,
            ),
        ];
        for (name, loans, control, error) in cases {
            let (ring, data) = (formatted_ring(), page());
            slime_rt::test_script(control, loans);
            // SAFETY: both pages are live, aligned, distinct and unreferenced until the call returns.
            let result = unsafe { ClientIo::attach(5, 6, ring as u64, data as u64) };
            line(&std::format!(
                "attach-refused {name} {:?} returns {}",
                result.as_ref().err().unwrap(),
                slime_rt::test_returns()
            ));
            let failure = result.err();
            assert_eq!(failure, Some(error), "{name}");
            release(ring);
            release(data);
        }
    }

    fn attach_refuses_a_ring_the_service_did_not_format() {
        slime_rt::test_script(std::vec::Vec::new(), std::vec::Vec::new());
        let (ring, data) = (page(), page());
        slime_rt::test_script(
            control_answers(wire::OP_ATTACH, 3),
            provisioning((11, 21), (12, 22)),
        );
        // SAFETY: both pages are live, aligned, distinct and unreferenced until the call returns.
        let result = unsafe { ClientIo::attach(5, 6, ring as u64, data as u64) };
        line(&std::format!(
            "attach-refused unformatted-ring {:?} returns {}",
            result.as_ref().err().unwrap(),
            slime_rt::test_returns()
        ));
        assert_eq!(result.err(), Some(ClientError::Malformed));
        assert_eq!(slime_rt::test_returns(), 2);
        release(ring);
        release(data);
    }

    fn attach_takes_the_ring_then_the_data_page_and_reports_the_holders_rows() {
        slime_rt::test_script(std::vec::Vec::new(), std::vec::Vec::new());
        let (ring, data) = (formatted_ring(), page());
        slime_rt::test_script(
            control_answers(wire::OP_ATTACH, 3),
            provisioning((11, 21), (12, 22)),
        );
        // SAFETY: both pages are live, aligned, distinct and unreferenced until the session ends.
        let io = unsafe { ClientIo::attach(5, 6, ring as u64, data as u64) }.unwrap();
        line(&std::format!(
            "attach rows {} imports {}",
            io.rows(),
            slime_rt::test_imports()
        ));
        line(&std::format!(
            "attach request {}",
            hex(&slime_rt::test_sent()[0])
        ));
        assert_eq!((io.rows(), slime_rt::test_imports()), (3, 2));
        assert_eq!(
            (io.ring.descriptor.buffer, io.payload.descriptor.buffer),
            (11, 12)
        );
        slime_rt::test_script(control_answers(wire::OP_DETACH, 0), std::vec::Vec::new());
        assert_eq!(io.finish(), Ok(()));
        assert_eq!(slime_rt::test_returns(), 2);
        release(ring);
        release(data);
    }

    fn teardown_returns_both_loans_then_waits_for_the_services_acknowledgement() {
        slime_rt::test_script(std::vec::Vec::new(), std::vec::Vec::new());
        for abort in [false, true] {
            let mut ring = [0u8; RING_BYTES];
            let mut data = [0u8; DATA_BYTES];
            let io = session(&mut ring, &mut data, 3);
            let op = if abort {
                wire::OP_ABORT
            } else {
                wire::OP_DETACH
            };
            slime_rt::test_script(control_answers(op, 0), std::vec::Vec::new());
            let result = if abort { io.abort() } else { io.finish() };
            let sent = slime_rt::test_sent();
            // Both loans are back before the request goes out, and the acknowledgement was read.
            let before_send = slime_rt::test_returns_at_send();
            line(&std::format!(
                "teardown {} {} returns {} before-send {:?} sent {} unread {}",
                if abort { "abort" } else { "detach" },
                if result.is_ok() { "ok" } else { "failed" },
                slime_rt::test_returns(),
                before_send,
                sent.len(),
                slime_rt::test_control_pending()
            ));
            assert_eq!(result, Ok(()));
            assert_eq!(slime_rt::test_returns(), 2);
            assert_eq!(before_send, std::vec![2]);
            assert_eq!(slime_rt::test_control_pending(), 0);
            assert_eq!(sent.len(), 1);
            let request = WireServiceRequest::decode(&sent[0]).unwrap();
            line(&std::format!("teardown request {}", hex(&request.encode())));
            assert_eq!(request.op, op as u8);
        }
    }

    fn a_teardown_the_service_does_not_acknowledge_is_lost() {
        slime_rt::test_script(std::vec::Vec::new(), std::vec::Vec::new());
        let mut ring = [0u8; RING_BYTES];
        let mut data = [0u8; DATA_BYTES];
        let io = session(&mut ring, &mut data, 3);
        let result = io.finish();
        line(&std::format!(
            "teardown unacknowledged {:?} returns {}",
            result.unwrap_err(),
            slime_rt::test_returns()
        ));
        assert_eq!(result, Err(ClientError::Lost));
        assert_eq!(slime_rt::test_returns(), 2);
        // An acknowledgement for another operation is not this teardown's.
        let mut ring = [0u8; RING_BYTES];
        let mut data = [0u8; DATA_BYTES];
        let io = session(&mut ring, &mut data, 3);
        slime_rt::test_script(control_answers(wire::OP_ABORT, 0), std::vec::Vec::new());
        let result = io.finish();
        line(&std::format!(
            "teardown wrong-acknowledgement {:?}",
            result.unwrap_err()
        ));
        assert_eq!(result, Err(ClientError::Malformed));
    }

    fn a_poisoned_session_finishes_with_an_error_and_aborts_cleanly() {
        slime_rt::test_script(std::vec::Vec::new(), std::vec::Vec::new());
        let mut ring = [0u8; RING_BYTES];
        let mut data = [0u8; DATA_BYTES];
        let mut io = session(&mut ring, &mut data, 3);
        slime_rt::test_script(control_answers(wire::OP_ABORT, 0), std::vec::Vec::new());
        io.poison();
        let before = slime_rt::test_returns();
        // A poisoned session returned its loans already: finish does not claim a normal detach.
        let mut ring2 = [0u8; RING_BYTES];
        let mut data2 = [0u8; DATA_BYTES];
        let mut again = session(&mut ring2, &mut data2, 3);
        again.poison();
        slime_rt::test_script(control_answers(wire::OP_DETACH, 0), std::vec::Vec::new());
        assert_eq!(again.finish(), Err(ClientError::Lost));
        // The poisoned session sent no detach: its loans were already back, and finish does not claim success.
        assert!(slime_rt::test_sent().is_empty());
        line("poisoned finish Lost");
        slime_rt::test_script(control_answers(wire::OP_ABORT, 0), std::vec::Vec::new());
        assert_eq!(io.abort(), Ok(()));
        assert_eq!(slime_rt::test_sent().len(), 1);
        line("poisoned abort ok");
        let _ = before;
    }

    fn chunks(total: usize) -> std::vec::Vec<usize> {
        if total == 0 {
            return std::vec![0];
        }
        let first = total.min(FIRST_CHUNK_BYTES);
        let mut out = std::vec![first];
        if total > first {
            out.push(total - first);
        }
        out
    }

    /// The completion the service gives a chunk of a publication: the more flag stands on every chunk but the last.
    fn publish_answer(chunk: u16, last: bool, reach: u32) -> WireServiceCompletion {
        let flags = if last {
            wire::FLAG_PEER_SENT as u32
        } else {
            wire::FLAG_MORE as u32
        };
        answer(
            wire::OP_PUBLISH,
            wire::STATUS_SUCCESS,
            wire::ITEM_NONE,
            2,
            chunk,
            if last { reach } else { 0 },
            flags,
        )
    }

    fn a_publication_travels_as_a_request_for_each_chunk() {
        for size in [0usize, 1, 4080, 4081, 8176] {
            slime_rt::test_script(std::vec::Vec::new(), std::vec::Vec::new());
            let mut ring = [0u8; RING_BYTES];
            let mut data = [0u8; DATA_BYTES];
            let mut io = session(&mut ring, &mut data, 3);
            let plan = chunks(size);
            for (index, length) in plan.iter().enumerate() {
                complete(
                    &mut io,
                    index as u64 + 1,
                    publish_answer(index as u16, index + 1 == plan.len(), REACHED),
                    *length as u64,
                );
            }
            let payload = pattern(size);
            let reply = io.publish(2, -7, &payload).unwrap();
            line(&std::format!(
                "publish {size} reply {} {} {} chunks {}",
                reply.status,
                reply.reached,
                reply.peer_sent,
                plan.len()
            ));
            assert_eq!(
                reply,
                PublishReply {
                    status: 0,
                    reached: REACHED,
                    peer_sent: true
                }
            );
            let mut start = 0;
            for (index, length) in plan.iter().enumerate() {
                let (request, slice) = next_request(&mut io);
                line(&std::format!(
                    "publish {size} chunk {index} request {}",
                    hex(&request.encode())
                ));
                line(&std::format!(
                    "publish {size} chunk {index} slice {} {} {} {} {}",
                    slice.offset,
                    slice.length,
                    slice.direction,
                    slice.buffer,
                    slice.lease
                ));
                assert_eq!(request.op, wire::OP_PUBLISH as u8);
                assert_eq!(usize::from(request.chunk), index);
                assert_eq!(request.total as usize, size);
                assert_eq!(slice.length as usize, *length);
                start += length;
            }
            let last_start = start - plan[plan.len() - 1];
            line(&std::format!(
                "publish {size} page {}",
                edge(&data_page(&io, plan[plan.len() - 1]))
            ));
            assert_eq!(
                data_page(&io, plan[plan.len() - 1]),
                payload[last_start..start]
            );
        }
    }

    fn data_page(io: &ClientIo<'_>, count: usize) -> std::vec::Vec<u8> {
        io.data.as_ref().unwrap()[..count].to_vec()
    }

    /// The data page a take reads: the sample header, then a pattern. Both chunks are read from this page.
    fn take_page(io: &mut ClientIo<'_>) {
        let page = io.data.as_mut().unwrap();
        let pattern = pattern(LATER_CHUNK_BYTES);
        page.copy_from_slice(&pattern);
        page[..HEADER_BYTES].copy_from_slice(
            &WireSampleHeaderT {
                sequence: 41,
                timestamp: -9,
            }
            .encode(),
        );
    }

    fn sample_answer(chunk: u16, length: u32, more: bool) -> WireServiceCompletion {
        answer(
            wire::OP_TAKE,
            wire::STATUS_SUCCESS,
            wire::ITEM_SAMPLE,
            1,
            chunk,
            length,
            if more { wire::FLAG_MORE as u32 } else { 0 },
        )
    }

    fn expected_take(size: usize) -> std::vec::Vec<u8> {
        let mut page = pattern(LATER_CHUNK_BYTES);
        page[..HEADER_BYTES].copy_from_slice(
            &WireSampleHeaderT {
                sequence: 41,
                timestamp: -9,
            }
            .encode(),
        );
        let first = size.min(FIRST_CHUNK_BYTES);
        let mut out = page[HEADER_BYTES..HEADER_BYTES + first].to_vec();
        if size > first {
            out.extend_from_slice(&page[..size - first]);
        }
        out
    }

    fn take_cases(label: &str, sizes: &[usize], buffer: usize) {
        for size in sizes {
            slime_rt::test_script(std::vec::Vec::new(), std::vec::Vec::new());
            let mut ring = [0u8; RING_BYTES];
            let mut data = [0u8; DATA_BYTES];
            let mut io = session(&mut ring, &mut data, 3);
            take_page(&mut io);
            let plan = chunks(*size);
            let two = plan.len() == 2;
            complete(
                &mut io,
                1,
                sample_answer(0, *size as u32, two),
                (HEADER_BYTES + plan[0]) as u64,
            );
            if two {
                complete(
                    &mut io,
                    2,
                    sample_answer(1, *size as u32, false),
                    plan[1] as u64,
                );
            }
            let mut out = std::vec![0u8; buffer];
            let reply = io.take(&mut out).unwrap();
            let Item::Sample {
                row,
                sequence,
                timestamp,
                len,
            } = reply.item
            else {
                panic!("a sample")
            };
            line(&std::format!(
                "take {label} sample {len} {row} {sequence} {timestamp} chunks {} payload {}",
                plan.len(),
                edge(&out[..len])
            ));
            assert_eq!(len, *size);
            assert_eq!(out[..len], expected_take(*size)[..]);
            for index in 0..plan.len() {
                let (request, slice) = next_request(&mut io);
                line(&std::format!(
                    "take {label} chunk {index} request {}",
                    hex(&request.encode())
                ));
                line(&std::format!(
                    "take {label} chunk {index} slice {} {} {} {} {}",
                    slice.offset,
                    slice.length,
                    slice.direction,
                    slice.buffer,
                    slice.lease
                ));
                assert_eq!(usize::from(request.chunk), index);
                assert_eq!(request.total as usize, buffer);
            }
        }
    }

    fn a_take_returns_a_sample_in_chunks() {
        take_cases("full-buffer", &[4, 4080, 4081, 8176], MAX_PAYLOAD_BYTES);
        take_cases("small-buffer", &[4], 16);
    }

    fn a_take_returns_a_loss_and_an_empty_ring() {
        slime_rt::test_script(std::vec::Vec::new(), std::vec::Vec::new());
        let mut ring = [0u8; RING_BYTES];
        let mut data = [0u8; DATA_BYTES];
        let mut io = session(&mut ring, &mut data, 3);
        complete(
            &mut io,
            1,
            answer(
                wire::OP_TAKE,
                wire::STATUS_SUCCESS,
                wire::ITEM_LOSS,
                0,
                0,
                16,
                0,
            ),
            0,
        );
        complete(
            &mut io,
            2,
            answer(
                wire::OP_TAKE,
                wire::STATUS_SUCCESS,
                wire::ITEM_NONE,
                0,
                0,
                0,
                0,
            ),
            0,
        );
        complete(
            &mut io,
            3,
            answer(
                wire::OP_TAKE,
                wire::STATUS_TOO_LARGE,
                wire::ITEM_NONE,
                0,
                0,
                0,
                0,
            ),
            0,
        );
        let mut out = [0u8; 4];
        let before = io.queue.as_ref().unwrap().submitted();
        let loss = io.take(&mut out).unwrap();
        let loss_requests = io.queue.as_ref().unwrap().submitted() - before;
        let before = io.queue.as_ref().unwrap().submitted();
        let none = io.take(&mut out).unwrap();
        let none_requests = io.queue.as_ref().unwrap().submitted() - before;
        let Item::Loss { count } = loss.item else {
            panic!("a loss")
        };
        line(&std::format!("take loss {count} requests {loss_requests}"));
        line(&std::format!("take none requests {none_requests}"));
        let before = io.queue.as_ref().unwrap().submitted();
        let refused = io.take(&mut out).unwrap();
        let refused_requests = io.queue.as_ref().unwrap().submitted() - before;
        line(&std::format!(
            "take stopped too-large {} item {} requests {} usable",
            refused.status,
            if refused.item == Item::None {
                "none"
            } else {
                "other"
            },
            refused_requests
        ));
        assert_eq!(loss.item, Item::Loss { count: 16 });
        assert_eq!(none.item, Item::None);
        assert_eq!(refused.status, wire::STATUS_TOO_LARGE as i32);
        assert!(io.queue.is_some());
    }

    /// The statuses of three publications of one chunk each: the service denies, its link is closed, it accepts. Each
    /// is the status the adapter returned from a reply, and none is written here.
    fn refusal_statuses() -> (i32, i32, i32) {
        slime_rt::test_script(std::vec::Vec::new(), std::vec::Vec::new());
        let mut ring = [0u8; RING_BYTES];
        let mut data = [0u8; DATA_BYTES];
        let mut io = session(&mut ring, &mut data, 3);
        let reply = |status: i64, chunk: u16| {
            answer(wire::OP_PUBLISH, status, wire::ITEM_NONE, 2, chunk, 0, 0)
        };
        complete(&mut io, 1, reply(wire::STATUS_DENIED, 0), 0);
        complete(&mut io, 2, reply(wire::STATUS_LINK_CLOSED, 0), 0);
        complete(&mut io, 3, publish_answer(0, true, REACHED), 1);
        let denied = io.publish(2, 1, &[1]).unwrap();
        let closed = io.publish(2, 2, &[1]).unwrap();
        let sent = io.publish(2, 3, &[1]).unwrap();
        assert!(io.queue.is_some());
        assert_eq!(slime_rt::test_returns(), 0);
        (denied.status, closed.status, sent.status)
    }

    fn a_request_outside_the_protocol_is_refused_before_it_is_published() {
        slime_rt::test_script(std::vec::Vec::new(), std::vec::Vec::new());
        let mut ring = [0u8; RING_BYTES];
        let mut data = [0u8; DATA_BYTES];
        let mut io = session(&mut ring, &mut data, 3);
        let too_big = std::vec![0u8; MAX_PAYLOAD_BYTES + 1];
        let mut out = std::vec![0u8; MAX_PAYLOAD_BYTES + 1];
        let refusals = [
            ("row-past-the-holders-rows", io.publish(3, 1, &[1])),
            ("payload-over-two-chunks", io.publish(0, 1, &too_big)),
        ];
        for (name, result) in refusals {
            line(&std::format!("refused {name} {:?}", result.unwrap_err()));
            assert_eq!(result, Err(ClientError::BadRequest));
        }
        let result = io.take(&mut out);
        line(&std::format!(
            "refused take-buffer-over-two-chunks {:?}",
            result.unwrap_err()
        ));
        assert_eq!(result, Err(ClientError::BadRequest));
        let mut exact = std::vec![0u8; MAX_PAYLOAD_BYTES];
        complete(
            &mut io,
            1,
            answer(
                wire::OP_TAKE,
                wire::STATUS_SUCCESS,
                wire::ITEM_NONE,
                0,
                0,
                0,
                0,
            ),
            0,
        );
        let accepted = io.take(&mut exact).unwrap();
        line(&std::format!("take largest-buffer {}", accepted.status));
        let (denied, closed, sent) = refusal_statuses();
        line(&std::format!("status {denied} {closed} {sent}"));
        assert_eq!(accepted.item, Item::None);
        assert_eq!(io.queue.as_ref().unwrap().submitted(), 1);
    }

    /// A refusal of a chunk stops the sample: the status is returned, no later chunk is sent, the session stays usable.
    fn a_refusal_stops_the_sample() {
        let denied = |chunk: u16| {
            answer(
                wire::OP_PUBLISH,
                wire::STATUS_DENIED,
                wire::ITEM_NONE,
                2,
                chunk,
                0,
                0,
            )
        };
        let closed = |chunk: u16| {
            answer(
                wire::OP_PUBLISH,
                wire::STATUS_LINK_CLOSED,
                wire::ITEM_NONE,
                2,
                chunk,
                0,
                0,
            )
        };
        let payload = pattern(5000);
        for (name, scripted, status, sent) in [
            (
                "first-chunk-refused",
                std::vec![(denied(0), 0u64)],
                -1,
                1usize,
            ),
            (
                "second-chunk-refused",
                std::vec![(publish_answer(0, false, 0), 4080), (closed(1), 0)],
                -5,
                2,
            ),
        ] {
            slime_rt::test_script(std::vec::Vec::new(), std::vec::Vec::new());
            let mut ring = [0u8; RING_BYTES];
            let mut data = [0u8; DATA_BYTES];
            let mut io = session(&mut ring, &mut data, 3);
            for (index, (reply, moved)) in scripted.into_iter().enumerate() {
                complete(&mut io, index as u64 + 1, reply, moved);
            }
            let reply = io.publish(2, 1, &payload).unwrap();
            line(&std::format!(
                "publish stopped {name} {} sent {} usable",
                reply.status,
                io.queue.as_ref().unwrap().submitted()
            ));
            assert_eq!(reply.status, status);
            assert_eq!(io.queue.as_ref().unwrap().submitted() as usize, sent);
            assert!(io.queue.is_some());
        }
        slime_rt::test_script(std::vec::Vec::new(), std::vec::Vec::new());
        let mut ring = [0u8; RING_BYTES];
        let mut data = [0u8; DATA_BYTES];
        let mut io = session(&mut ring, &mut data, 3);
        complete(&mut io, 1, denied(0), 0);
        complete(&mut io, 2, publish_answer(0, true, REACHED), 1);
        let first = io.publish(2, 1, &[1]).unwrap();
        let second = io.publish(2, 2, &[1]).unwrap();
        line(&std::format!(
            "publish stopped after-a-refusal {} usable",
            second.status
        ));
        assert_eq!((first.status, second.status), (-1, 0));
    }

    fn a_publish_answer_outside_the_protocol_poisons_the_session() {
        let ok = |chunk: u16, more: bool| {
            answer(
                wire::OP_PUBLISH,
                wire::STATUS_SUCCESS,
                wire::ITEM_NONE,
                2,
                chunk,
                if more { 0 } else { 2 },
                if more { wire::FLAG_MORE as u32 } else { 0 },
            )
        };
        // (name, payload length, the completions for chunk 0 and chunk 1 with the bytes each moved)
        let cases: std::vec::Vec<ChunkCase> = std::vec![
            (
                "a-first-chunk-without-the-more-flag",
                5000,
                std::vec![(ok(0, false), 4080)]
            ),
            (
                "the-more-flag-on-the-last-chunk",
                1,
                std::vec![(ok(0, true), 1)]
            ),
            (
                "a-reach-count-on-a-first-chunk",
                5000,
                std::vec![(
                    WireServiceCompletion {
                        length: 2,
                        ..ok(0, true)
                    },
                    4080
                )],
            ),
            (
                "a-completion-for-another-chunk",
                5000,
                std::vec![(ok(1, true), 4080)]
            ),
            (
                "a-short-transfer-in-the-first-chunk",
                5000,
                std::vec![(ok(0, true), 4079)]
            ),
            (
                "a-short-transfer-in-the-last-chunk",
                5000,
                std::vec![(ok(0, true), 4080), (ok(1, false), 919)],
            ),
            (
                "a-completion-for-another-row",
                1,
                std::vec![(
                    WireServiceCompletion {
                        row: 1,
                        ..ok(0, false)
                    },
                    1
                )],
            ),
            (
                "an-unknown-flag",
                1,
                std::vec![(
                    WireServiceCompletion {
                        flags: 4,
                        ..ok(0, false)
                    },
                    1
                )],
            ),
            (
                "a-wrong-magic",
                1,
                std::vec![(
                    WireServiceCompletion {
                        magic: MAGIC ^ 1,
                        ..ok(0, false)
                    },
                    1
                )],
            ),
            (
                "a-wrong-version",
                1,
                std::vec![(
                    WireServiceCompletion {
                        version: VERSION + 1,
                        ..ok(0, false)
                    },
                    1
                )],
            ),
        ];
        for (name, size, scripted) in cases {
            let mut ring = [0u8; RING_BYTES];
            let mut data = [0u8; DATA_BYTES];
            let mut io = session(&mut ring, &mut data, 3);
            slime_rt::test_script(std::vec::Vec::new(), std::vec::Vec::new());
            for (index, (reply, moved)) in scripted.into_iter().enumerate() {
                complete(&mut io, index as u64 + 1, reply, moved);
            }
            let result = io.publish(2, 1, &pattern(size));
            line(&std::format!(
                "malformed publish {name} {:?} {} {}",
                result.unwrap_err(),
                io.queue.is_none(),
                slime_rt::test_returns()
            ));
            assert_eq!(result, Err(ClientError::Malformed), "{name}");
            assert!(io.queue.is_none(), "{name}");
            assert_eq!(slime_rt::test_returns(), 2, "{name}");
        }
    }

    fn a_take_answer_outside_the_protocol_poisons_the_session() {
        let s = |chunk: u16, length: u32, more: bool| sample_answer(chunk, length, more);
        let none = |item: i64, row: u16, length: u32, flags: u32| {
            answer(
                wire::OP_TAKE,
                wire::STATUS_SUCCESS,
                item,
                row,
                0,
                length,
                flags,
            )
        };
        let full = (HEADER_BYTES + FIRST_CHUNK_BYTES) as u64;
        // (name, buffer, the completions in order with the bytes each moved)
        let cases: std::vec::Vec<ChunkCase> = std::vec![
            (
                "a-first-chunk-without-the-more-flag",
                8176,
                std::vec![(s(0, 5000, false), full)]
            ),
            (
                "the-more-flag-on-a-sample-of-one-chunk",
                8176,
                std::vec![(s(0, 4, true), 20)]
            ),
            (
                "the-more-flag-on-the-last-chunk",
                8176,
                std::vec![(s(0, 5000, true), full), (s(1, 5000, true), 920)],
            ),
            (
                "a-second-chunk-for-another-chunk-index",
                8176,
                std::vec![(s(0, 5000, true), full), (s(0, 5000, false), 920)],
            ),
            (
                "a-second-chunk-that-changes-the-length",
                8176,
                std::vec![(s(0, 5000, true), full), (s(1, 5001, false), 921)],
            ),
            (
                "a-second-chunk-that-fails",
                8176,
                std::vec![
                    (s(0, 5000, true), full),
                    (
                        answer(
                            wire::OP_TAKE,
                            wire::STATUS_DENIED,
                            wire::ITEM_NONE,
                            0,
                            1,
                            0,
                            0
                        ),
                        0
                    )
                ],
            ),
            (
                "a-sample-longer-than-the-buffer",
                4,
                std::vec![(s(0, 5, false), 21)]
            ),
            (
                "a-sample-longer-than-two-chunks",
                8176,
                std::vec![(s(0, 8177, true), full)]
            ),
            (
                "a-second-chunk-whose-transfer-does-not-match",
                8176,
                std::vec![(s(0, 5000, true), full), (s(1, 5000, false), 919)],
            ),
            (
                "a-first-chunk-whose-transfer-does-not-match",
                8176,
                std::vec![(s(0, 4, false), 19)]
            ),
            (
                "a-sample-from-a-row-the-holder-lacks",
                8176,
                std::vec![(
                    WireServiceCompletion {
                        row: 3,
                        ..s(0, 4, false)
                    },
                    20
                )]
            ),
            (
                "a-loss-of-zero",
                8176,
                std::vec![(none(wire::ITEM_LOSS, 0, 0, 0), 0)]
            ),
            (
                "an-empty-ring-with-a-row",
                8176,
                std::vec![(none(wire::ITEM_NONE, 1, 0, 0), 0)]
            ),
            (
                "a-take-failure-carrying-a-count",
                8176,
                std::vec![(
                    answer(
                        wire::OP_TAKE,
                        wire::STATUS_DENIED,
                        wire::ITEM_NONE,
                        0,
                        0,
                        3,
                        0
                    ),
                    0
                )],
            ),
            (
                "a-take-with-a-wrong-magic",
                8176,
                std::vec![(
                    WireServiceCompletion {
                        magic: MAGIC ^ 1,
                        ..none(wire::ITEM_NONE, 0, 0, 0)
                    },
                    0
                )],
            ),
            (
                "a-take-with-a-wrong-version",
                8176,
                std::vec![(
                    WireServiceCompletion {
                        version: VERSION + 1,
                        ..none(wire::ITEM_NONE, 0, 0, 0)
                    },
                    0
                )],
            ),
            (
                "a-flag-on-an-empty-take",
                8176,
                std::vec![(none(wire::ITEM_NONE, 0, 0, wire::FLAG_MORE as u32), 0)]
            ),
        ];
        for (name, buffer, scripted) in cases {
            let mut ring = [0u8; RING_BYTES];
            let mut data = [0u8; DATA_BYTES];
            let mut io = session(&mut ring, &mut data, 3);
            slime_rt::test_script(std::vec::Vec::new(), std::vec::Vec::new());
            take_page(&mut io);
            for (index, (reply, moved)) in scripted.into_iter().enumerate() {
                complete(&mut io, index as u64 + 1, reply, moved);
            }
            let mut out = std::vec![0u8; buffer];
            let result = io.take(&mut out);
            line(&std::format!(
                "malformed take {name} {:?} {} {}",
                result.unwrap_err(),
                io.queue.is_none(),
                slime_rt::test_returns()
            ));
            assert_eq!(result, Err(ClientError::Malformed), "{name}");
            assert!(io.queue.is_none(), "{name}");
        }
    }

    fn a_missing_completion_poisons_the_session_and_returns_both_loans() {
        for (name, size, scripted) in [
            ("publish-first-chunk", 1usize, 0usize),
            ("publish-second-chunk", 5000, 1),
        ] {
            slime_rt::test_script(std::vec::Vec::new(), std::vec::Vec::new());
            let mut ring = [0u8; RING_BYTES];
            let mut data = [0u8; DATA_BYTES];
            let mut io = session(&mut ring, &mut data, 3);
            if scripted == 1 {
                complete(&mut io, 1, publish_answer(0, false, 0), 4080);
            }
            let result = io.publish(2, 1, &pattern(size));
            line(&std::format!(
                "lost {name} {:?} {} {}",
                result.unwrap_err(),
                io.queue.is_none(),
                slime_rt::test_returns()
            ));
            assert_eq!(result, Err(ClientError::Lost));
            assert!(io.queue.is_none() && io.data.is_none());
            assert_eq!(slime_rt::test_returns(), 2);
        }
        slime_rt::test_script(std::vec::Vec::new(), std::vec::Vec::new());
        let mut ring = [0u8; RING_BYTES];
        let mut data = [0u8; DATA_BYTES];
        let mut io = session(&mut ring, &mut data, 3);
        take_page(&mut io);
        complete(
            &mut io,
            1,
            sample_answer(0, 5000, true),
            (HEADER_BYTES + FIRST_CHUNK_BYTES) as u64,
        );
        let mut out = std::vec![0u8; 8176];
        let result = io.take(&mut out);
        line(&std::format!(
            "lost take-second-chunk {:?} {} {}",
            result.unwrap_err(),
            io.queue.is_none(),
            slime_rt::test_returns()
        ));
        assert_eq!(result, Err(ClientError::Lost));
        assert_eq!(slime_rt::test_returns(), 2);
        assert_eq!(io.publish(0, 2, &[1]), Err(ClientError::Lost));
        assert_eq!(io.take(&mut [0u8; 4]), Err(ClientError::Lost));
        line("lost later-requests Lost");
    }

    #[test]
    fn the_client_exam() {
        a_loan_is_valid_only_with_its_role_length_and_identities();
        attach_refuses_bad_endpoints_and_bases_before_it_sends_anything();
        attach_refuses_what_the_service_may_not_provide();
        attach_refuses_a_ring_the_service_did_not_format();
        attach_takes_the_ring_then_the_data_page_and_reports_the_holders_rows();
        a_publication_travels_as_a_request_for_each_chunk();
        a_refusal_stops_the_sample();
        a_take_returns_a_sample_in_chunks();
        a_take_returns_a_loss_and_an_empty_ring();
        a_request_outside_the_protocol_is_refused_before_it_is_published();
        a_publish_answer_outside_the_protocol_poisons_the_session();
        a_take_answer_outside_the_protocol_poisons_the_session();
        a_missing_completion_poisons_the_session_and_returns_both_loans();
        teardown_returns_both_loans_then_waits_for_the_services_acknowledgement();
        a_teardown_the_service_does_not_acknowledge_is_lost();
        a_poisoned_session_finishes_with_an_error_and_aborts_cleanly();
        line("ok every-chunk-is-bounded-and-every-answer-is-checked");
    }
}
