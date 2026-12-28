//! The server half of the chunked Zenoh service client protocol, version 2: take, publish and
//! attach.
//!
//! `zenoh_service_client_v2` is the holder's half. This half answers one request at a time. A sample of no more
//! than one first chunk travels as one request. A longer sample moves in two: chunk 0 writes the sample header and the
//! first 4080 payload bytes to the data page, and chunk 1 writes the rest. The sample leaves the ring on chunk 0, and its
//! remaining bytes wait in a stage the caller lends for that holder, so another holder's publication cannot evict half
//! of a sample a holder has begun to take. The stage is no more than one page, and the server keeps no buffer of its own.
//!
//! A request outside the protocol changes nothing. A chunk the server cannot take in order is malformed and ends the
//! partial sample: a repeated first chunk, a second chunk with no first, a second chunk that changes the total, and any
//! chunk past the second. A holder that stops halfway holds no ring slot, and its session ends with the roster's expiry.
//!
//! A publication stages chunk 0 in the same stage and sends the sample after its last chunk, pumping the link with the
//! heap the caller lends, because a pump with no heap fails a link that reassembles fragments. A take and a publication
//! of one holder share the stage, so a chunk 0 of one that needs it ends the other. A request of version 1 is answered in
//! version 1.

#[cfg(test)]
mod exam;

#[cfg(test)]
mod tests {
    /// The v2 server exam. The checker looks for this test by its path.
    #[test]
    fn the_server_v2_exam() {
        super::exam::run();
    }

    #[test]
    fn a_take_and_a_publication_share_one_stage() {
        super::exam::stage_is_shared();
    }
}

use crate::zenoh_link::{ByteLink, LinkHandle, LinkOf};
use crate::zenoh_service::{Core, Item, OverLink, ServiceError, Settled};
use crate::zenoh_service_server::Answer;
use slime_proto::zenoh_service_client_v2 as wire;
use slime_proto::zenoh_service_client_v2_wire::{
    COMPLETION_LEN, REQUEST_LEN, SAMPLE_HEADER_LEN, WireSampleHeaderV2, WireServiceCompletionV2,
    WireServiceRequestV2,
};

const MAGIC: u32 = wire::SERVICE_MAGIC as u32;
const VERSION: u16 = wire::FORMAT_VERSION as u16;
/// The version of the protocol a holder that does not move a sample in chunks speaks. Its request has the bytes of a
/// request of this version with chunk 0 and total 0, so it decodes here, and it is answered in its own version.
const V1: u16 = 1;
const HEADER_BYTES: usize = SAMPLE_HEADER_LEN;
const FIRST_CHUNK_BYTES: usize = wire::FIRST_CHUNK_BYTES as usize;
const LATER_CHUNK_BYTES: usize = wire::LATER_CHUNK_BYTES as usize;
const MAX_PAYLOAD_BYTES: usize = wire::MAX_SAMPLE_PAYLOAD_BYTES as usize;

/// The bytes a stage must hold: the largest sample. A take stages what a sample has beyond its first chunk, and a publish
/// stages its first chunk and then the whole sample before it is sent.
pub const STAGE_BYTES: usize = MAX_PAYLOAD_BYTES;
pub const REQUEST_BYTES: usize = REQUEST_LEN;
pub const COMPLETION_BYTES: usize = COMPLETION_LEN;

const STATUS_DENIED: i32 = wire::STATUS_DENIED as i32;
const STATUS_MALFORMED: i32 = wire::STATUS_MALFORMED as i32;
const STATUS_UNSUPPORTED: i32 = wire::STATUS_UNSUPPORTED as i32;
const STATUS_TOO_LARGE: i32 = wire::STATUS_TOO_LARGE as i32;
const STATUS_LINK_CLOSED: i32 = wire::STATUS_LINK_CLOSED as i32;
/// How many times a publication pumps the link and advances before the holder is told the link is closed. A sample
/// above one frame needs a round for each fragment, so this bound is the exam's to measure.
pub const PUMP_BOUND: usize = 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Idle,
    Attached,
    Ended,
}

/// A sample whose first chunk was taken and whose second is staged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Taking {
    row: u16,
    length: u32,
    total: u32,
}

/// A publication whose first chunk is staged and whose last is awaited.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Publishing {
    row: u16,
    sequence: i64,
    total: u32,
}

#[allow(clippy::too_many_arguments)]
fn completion(
    op: u8,
    status: i32,
    item: u8,
    row: u16,
    chunk: u16,
    length: u32,
    flags: u32,
) -> Answer {
    Answer {
        completion: WireServiceCompletionV2 {
            magic: MAGIC,
            version: VERSION,
            op,
            item,
            status,
            row,
            chunk,
            length,
            flags,
        }
        .encode(),
        page_len: 0,
    }
}

/// A completion in the version of the request it answers. A holder of version 1 reads the version, a zero in the bytes that
/// carry the chunk, and no more flag, so a request of version 1 is answered in version 1 with no chunk.
fn echo(mut answer: Answer, request: &[u8]) -> Answer {
    if request.len() == REQUEST_BYTES && request[4..6] == V1.to_le_bytes() {
        answer.completion[4..6].copy_from_slice(&V1.to_le_bytes());
        answer.completion[14..16].copy_from_slice(&[0, 0]);
    }
    answer
}

fn status_of(error: ServiceError) -> i32 {
    match error {
        ServiceError::NotGranted
        | ServiceError::UnknownHolder
        | ServiceError::ArenaTooSmall
        | ServiceError::InvalidGrants
        | ServiceError::WrongSession => STATUS_DENIED,
        ServiceError::TooLarge => STATUS_TOO_LARGE,
        ServiceError::Busy | ServiceError::Session(_) | ServiceError::Link(_) => STATUS_LINK_CLOSED,
    }
}

fn refusal(op: u8, status: i32, row: u16, chunk: u16) -> Answer {
    completion(op, status, wire::ITEM_NONE as u8, row, chunk, 0, 0)
}

/// The server over `H` holders, for version 2 requests. It keeps each holder's phase and the sample half taken.
pub struct ServerV2<const H: usize> {
    phases: [Phase; H],
    taking: [Option<Taking>; H],
    publishing: [Option<Publishing>; H],
    rounds: usize,
}

impl<const H: usize> ServerV2<H> {
    pub const fn new() -> Self {
        Self {
            phases: [Phase::Idle; H],
            taking: [None; H],
            publishing: [None; H],
            rounds: 0,
        }
    }

    pub fn attached(&self, holder: usize) -> bool {
        self.phases.get(holder) == Some(&Phase::Attached)
    }

    /// How many pump-and-advance rounds the last publication that reached the link took.
    pub const fn rounds(&self) -> usize {
        self.rounds
    }

    /// Whether `holder` has staged the first chunk of a publication and not sent the second.
    pub fn staged(&self, holder: usize) -> bool {
        self.publishing.get(holder).is_some_and(Option::is_some)
    }

    /// Whether `holder` has taken the first chunk of a sample and not the second.
    pub fn midway(&self, holder: usize) -> bool {
        self.taking.get(holder).is_some_and(Option::is_some)
    }

    /// Ends `holder`'s session whatever it was, and drops a sample it had half taken.
    pub fn lose(&mut self, holder: usize) {
        if let Some(phase) = self.phases.get_mut(holder) {
            *phase = Phase::Ended;
            self.taking[holder] = None;
            self.publishing[holder] = None;
        }
    }

    pub fn unattach(&mut self, holder: usize) {
        if let Some(phase) = self.phases.get_mut(holder)
            && *phase == Phase::Attached
        {
            *phase = Phase::Idle;
            self.taking[holder] = None;
            self.publishing[holder] = None;
        }
    }

    /// Answers the control request `bytes` that arrived on `holder`'s endpoint: attach, detach and abort.
    pub fn control<const N: usize, const R: usize>(
        &mut self,
        core: &Core<'_, H, N, R>,
        holder: usize,
        bytes: &[u8],
    ) -> Answer {
        echo(self.serve_control(core, holder, bytes), bytes)
    }

    fn serve_control<const N: usize, const R: usize>(
        &mut self,
        core: &Core<'_, H, N, R>,
        holder: usize,
        bytes: &[u8],
    ) -> Answer {
        let request = match decode(bytes) {
            Ok(request) => request,
            Err(answer) => return answer,
        };
        let op = request.op;
        let Some(phase) = self.phases.get_mut(holder) else {
            return refusal(op, STATUS_DENIED, 0, 0);
        };
        match i64::from(op) {
            wire::OP_ATTACH => {
                let count = core.row_count(holder);
                if *phase != Phase::Idle || count == 0 {
                    return refusal(op, STATUS_DENIED, 0, 0);
                }
                *phase = Phase::Attached;
                completion(op, 0, wire::ITEM_NONE as u8, 0, 0, count as u32, 0)
            }
            wire::OP_DETACH | wire::OP_ABORT => {
                if *phase != Phase::Attached {
                    return refusal(op, STATUS_DENIED, 0, 0);
                }
                *phase = Phase::Ended;
                self.taking[holder] = None;
                self.publishing[holder] = None;
                completion(op, 0, wire::ITEM_NONE as u8, 0, 0, 0, 0)
            }
            _ => refusal(op, STATUS_UNSUPPORTED, 0, 0),
        }
    }

    /// Answers a request that arrived in `holder`'s ring. `payload` is what the holder wrote to the data page for a
    /// publish chunk, `page` is the data page a take writes to, `stage` is the holder's own stage of at least
    /// [`STAGE_BYTES`] bytes, `arena` is the core's, and `heap` is the heap the link joins fragments in, so a fragment the
    /// peer sends while a publication leaves is not refused as out of memory.
    #[allow(clippy::too_many_arguments)]
    pub fn request<
        'k,
        const N: usize,
        const R: usize,
        L: ByteLink,
        const F: usize,
        const K: usize,
        const S: usize,
        const B: usize,
        const P: usize,
        const QQ: usize,
        const E: usize,
    >(
        &mut self,
        core: &mut Core<'k, H, N, R>,
        over: &mut OverLink<'k>,
        link: &mut LinkOf<L, F, K, S, B, P, QQ, E>,
        handle: LinkHandle,
        holder: usize,
        bytes: &[u8],
        payload: &[u8],
        page: &mut [u8],
        stage: &mut [u8],
        arena: &mut [u8],
        heap: &mut [u8],
        now: i64,
        tick_ms: u64,
    ) -> Answer {
        let answer = self.serve(
            core, over, link, handle, holder, bytes, payload, page, stage, arena, heap, now,
            tick_ms,
        );
        echo(answer, bytes)
    }

    #[allow(clippy::too_many_arguments)]
    fn serve<
        'k,
        const N: usize,
        const R: usize,
        L: ByteLink,
        const F: usize,
        const K: usize,
        const S: usize,
        const B: usize,
        const P: usize,
        const QQ: usize,
        const E: usize,
    >(
        &mut self,
        core: &mut Core<'k, H, N, R>,
        over: &mut OverLink<'k>,
        link: &mut LinkOf<L, F, K, S, B, P, QQ, E>,
        handle: LinkHandle,
        holder: usize,
        bytes: &[u8],
        payload: &[u8],
        page: &mut [u8],
        stage: &mut [u8],
        arena: &mut [u8],
        heap: &mut [u8],
        now: i64,
        tick_ms: u64,
    ) -> Answer {
        let request = match decode(bytes) {
            Ok(request) => request,
            Err(answer) => return answer,
        };
        let op = request.op;
        if !self.attached(holder) {
            return refusal(op, STATUS_DENIED, request.row, request.chunk);
        }
        match i64::from(op) {
            wire::OP_TAKE => match request.chunk {
                0 => self.first(core, holder, &request, page, stage, arena),
                1 => self.second(holder, &request, page, stage),
                _ => {
                    self.taking[holder] = None;
                    refusal(op, STATUS_MALFORMED, 0, request.chunk)
                }
            },
            wire::OP_PUBLISH => self.publish(
                core, over, link, handle, holder, &request, payload, stage, arena, heap, now,
                tick_ms,
            ),
            _ => refusal(op, STATUS_UNSUPPORTED, 0, request.chunk),
        }
    }

    /// Takes one chunk of a publication. A total that fits the first chunk is one request. A larger one is staged by chunk
    /// 0 and sent by chunk 1. The sample reaches the rings and the peer only after the last chunk, so a holder that stops
    /// halfway changes nothing but its own stage, and a refused chunk drops what was staged.
    #[allow(clippy::too_many_arguments)]
    fn publish<
        'k,
        const N: usize,
        const R: usize,
        L: ByteLink,
        const F: usize,
        const K: usize,
        const S: usize,
        const B: usize,
        const P: usize,
        const QQ: usize,
        const E: usize,
    >(
        &mut self,
        core: &mut Core<'k, H, N, R>,
        over: &mut OverLink<'k>,
        link: &mut LinkOf<L, F, K, S, B, P, QQ, E>,
        handle: LinkHandle,
        holder: usize,
        request: &WireServiceRequestV2,
        payload: &[u8],
        stage: &mut [u8],
        arena: &mut [u8],
        heap: &mut [u8],
        now: i64,
        tick_ms: u64,
    ) -> Answer {
        let op = wire::OP_PUBLISH as u8;
        let (row, chunk) = (request.row, request.chunk);
        // A holder of version 1 states no total: its one request carries the whole sample, and it is never staged.
        let old = request.version == V1;
        let total = if old {
            payload.len()
        } else {
            request.total as usize
        };
        let staged = self.publishing[holder].take();
        let Some((key, may_publish)) = core.row_key(holder, usize::from(row)) else {
            return refusal(op, STATUS_MALFORMED, row, chunk);
        };
        if !may_publish {
            return refusal(op, STATUS_DENIED, row, chunk);
        }
        let first = total.min(FIRST_CHUNK_BYTES);
        let rest = total - first;
        // The chunk this request must be, and the bytes it must carry.
        let (want_chunk, want_bytes) = match staged {
            None => (0, first),
            Some(_) => (1, rest),
        };
        if staged.is_none() && total == 0 && chunk == 0 && payload.is_empty() {
            return self.send(
                core,
                over,
                link,
                handle,
                holder,
                key,
                request,
                &[],
                arena,
                heap,
                now,
                tick_ms,
            );
        }
        if total > MAX_PAYLOAD_BYTES
            || usize::from(chunk) != want_chunk
            || payload.len() != want_bytes
            || staged.is_some_and(|got| {
                got.row != row || got.sequence != request.sequence || got.total != request.total
            })
        {
            return refusal(op, STATUS_MALFORMED, row, chunk);
        }
        // A sample above one chunk is staged whole before it leaves, so the stage must hold all of it.
        if rest > 0 && total > stage.len() {
            return refusal(op, STATUS_TOO_LARGE, row, chunk);
        }
        match staged {
            None if rest > 0 => {
                // A half-taken sample waits in this stage, so a publication cannot begin over it. Both end.
                if self.taking[holder].take().is_some() {
                    return refusal(op, STATUS_MALFORMED, row, chunk);
                }
                stage[..first].copy_from_slice(payload);
                self.publishing[holder] = Some(Publishing {
                    row,
                    sequence: request.sequence,
                    total: request.total,
                });
                completion(
                    op,
                    0,
                    wire::ITEM_NONE as u8,
                    row,
                    0,
                    0,
                    wire::FLAG_MORE as u32,
                )
            }
            None => self.send(
                core, over, link, handle, holder, key, request, payload, arena, heap, now, tick_ms,
            ),
            Some(_) => {
                // The whole sample is the staged first chunk and this one. The stage holds the first chunk, so the rest is
                // appended behind it and the sample is read back from the stage.
                stage[first..first + rest].copy_from_slice(payload);
                let whole = &stage[..first + rest];
                let whole: &[u8] = whole;
                self.send(
                    core, over, link, handle, holder, key, request, whole, arena, heap, now,
                    tick_ms,
                )
            }
        }
    }

    /// Hands a whole sample to the core and the link, and answers with what it reached. A sample that fits one frame is
    /// published and settled. A larger one leaves as fragments, one pump and one advance for each, up to [`PUMP_BOUND`].
    #[allow(clippy::too_many_arguments)]
    fn send<
        'k,
        const N: usize,
        const R: usize,
        L: ByteLink,
        const F: usize,
        const K: usize,
        const S: usize,
        const B: usize,
        const P: usize,
        const QQ: usize,
        const E: usize,
    >(
        &mut self,
        core: &mut Core<'k, H, N, R>,
        over: &mut OverLink<'k>,
        link: &mut LinkOf<L, F, K, S, B, P, QQ, E>,
        handle: LinkHandle,
        holder: usize,
        key: &'k str,
        request: &WireServiceRequestV2,
        whole: &[u8],
        arena: &mut [u8],
        heap: &mut [u8],
        now: i64,
        tick_ms: u64,
    ) -> Answer {
        let op = wire::OP_PUBLISH as u8;
        let (row, chunk) = (request.row, request.chunk);
        let queued = match over.publish(
            core,
            link,
            handle,
            holder,
            key,
            request.sequence,
            now,
            whole,
            arena,
        ) {
            Err(ServiceError::Link(crate::zenoh_link::Error::NeedsFragments)) => over
                .publish_large(
                    core,
                    link,
                    handle,
                    holder,
                    key,
                    request.sequence,
                    now,
                    whole,
                    arena,
                ),
            other => other,
        };
        match queued {
            Ok(Some(published)) => completion(
                op,
                0,
                wire::ITEM_NONE as u8,
                row,
                chunk,
                published.reached as u32,
                0,
            ),
            Ok(None) => {
                for round in 1..=PUMP_BOUND {
                    self.rounds = round;
                    if link.pump_with(handle, tick_ms, heap).is_err() {
                        return refusal(op, STATUS_LINK_CLOSED, row, chunk);
                    }
                    match over.advance(core, link, handle, arena) {
                        Ok(Settled::Published { reached }) => {
                            return completion(
                                op,
                                0,
                                wire::ITEM_NONE as u8,
                                row,
                                chunk,
                                reached as u32,
                                wire::FLAG_PEER_SENT as u32,
                            );
                        }
                        Ok(Settled::Waiting) => {}
                        Ok(_) | Err(_) => return refusal(op, STATUS_LINK_CLOSED, row, chunk),
                    }
                }
                refusal(op, STATUS_LINK_CLOSED, row, chunk)
            }
            Err(error) => refusal(op, status_of(error), row, chunk),
        }
    }

    fn first<const N: usize, const R: usize>(
        &mut self,
        core: &mut Core<'_, H, N, R>,
        holder: usize,
        request: &WireServiceRequestV2,
        page: &mut [u8],
        stage: &mut [u8],
        arena: &[u8],
    ) -> Answer {
        let op = wire::OP_TAKE as u8;
        // A first chunk while one is half taken is a repeat. It ends the partial sample.
        if self.taking[holder].take().is_some() {
            return refusal(op, STATUS_MALFORMED, 0, 0);
        }
        match core.peek(holder) {
            Ok(None) => completion(op, 0, wire::ITEM_NONE as u8, 0, 0, 0, 0),
            Ok(Some(Item::Lost { count })) => {
                let _ = core.take(holder);
                completion(op, 0, wire::ITEM_LOSS as u8, 0, 0, count, 0)
            }
            Ok(Some(Item::Sample(sample))) => {
                let body = sample.payload(arena);
                let length = body.len();
                // An arena that does not cover the sample reads as empty, and the sample is not served.
                if length != sample.len() {
                    return refusal(op, STATUS_DENIED, 0, 0);
                }
                let first = length.min(FIRST_CHUNK_BYTES);
                // A holder of version 1 takes the sample in one request, so it must fit the page it passed. A holder of
                // version 2 states the largest sample it holds, and takes the rest in a second request.
                let fits = if request.version == V1 {
                    length <= page.len().saturating_sub(HEADER_BYTES)
                } else {
                    length <= request.total as usize
                };
                if !fits
                    || length > MAX_PAYLOAD_BYTES
                    || page.len() < HEADER_BYTES + first
                    || length - first > stage.len()
                {
                    return refusal(op, STATUS_TOO_LARGE, 0, 0);
                }
                // A staged publication waits in this stage, so a take that needs it cannot begin. Both end, and the sample
                // stays in the ring.
                if length > first && self.publishing[holder].take().is_some() {
                    return refusal(op, STATUS_MALFORMED, 0, 0);
                }
                let Some(row) = core.row_of(holder, sample.subscription) else {
                    return refusal(op, STATUS_DENIED, 0, 0);
                };
                let row = u16::try_from(row).unwrap_or(0);
                let _ = core.take(holder);
                page[..HEADER_BYTES].copy_from_slice(
                    &WireSampleHeaderV2 {
                        sequence: sample.sequence,
                        timestamp: sample.timestamp,
                    }
                    .encode(),
                );
                page[HEADER_BYTES..HEADER_BYTES + first].copy_from_slice(&body[..first]);
                let mut flags = 0;
                if length > first {
                    stage[..length - first].copy_from_slice(&body[first..]);
                    self.taking[holder] = Some(Taking {
                        row,
                        length: length as u32,
                        total: request.total,
                    });
                    flags = wire::FLAG_MORE as u32;
                }
                let mut answer =
                    completion(op, 0, wire::ITEM_SAMPLE as u8, row, 0, length as u32, flags);
                answer.page_len = HEADER_BYTES + first;
                answer
            }
            Err(_) => refusal(op, STATUS_DENIED, 0, 0),
        }
    }

    fn second(
        &mut self,
        holder: usize,
        request: &WireServiceRequestV2,
        page: &mut [u8],
        stage: &[u8],
    ) -> Answer {
        let op = wire::OP_TAKE as u8;
        let Some(taking) = self.taking[holder].take() else {
            return refusal(op, STATUS_MALFORMED, 0, 1);
        };
        let rest = taking.length as usize - FIRST_CHUNK_BYTES;
        // The second chunk is at most one page, and a page the holder passed must hold it.
        if request.total != taking.total || rest > LATER_CHUNK_BYTES || page.len() < rest {
            return refusal(op, STATUS_MALFORMED, 0, 1);
        }
        page[..rest].copy_from_slice(&stage[..rest]);
        let mut answer = completion(
            op,
            0,
            wire::ITEM_SAMPLE as u8,
            taking.row,
            1,
            taking.length,
            0,
        );
        answer.page_len = rest;
        answer
    }
}

impl<const H: usize> Default for ServerV2<H> {
    fn default() -> Self {
        Self::new()
    }
}

/// Reads a request, or answers the one the bytes are: a request outside the protocol is answered with the operation it
/// names, and changes nothing.
fn decode(bytes: &[u8]) -> Result<WireServiceRequestV2, Answer> {
    let Some(request) =
        WireServiceRequestV2::decode(bytes).filter(|_| bytes.len() == REQUEST_BYTES)
    else {
        return Err(refusal(0, STATUS_MALFORMED, 0, 0));
    };
    let op = request.op;
    // A request of version 1 has no chunk and no total: those bytes are its reserved bytes, which it holds at zero.
    let old = request.version == V1 && request.chunk == 0 && request.total == 0;
    if request.magic != MAGIC
        || !(request.version == VERSION || old)
        || request.reserved != [0; 8]
        || request.flags != 0
    {
        return Err(refusal(op, STATUS_MALFORMED, request.row, request.chunk));
    }
    if !(wire::OP_ATTACH..=wire::OP_ABORT).contains(&i64::from(op)) {
        return Err(refusal(op, STATUS_UNSUPPORTED, request.row, request.chunk));
    }
    let take = i64::from(op) == wire::OP_TAKE;
    let publish = i64::from(op) == wire::OP_PUBLISH;
    // The schema fixes the sequence and the row at zero for every operation but a publish, and the chunk and the total at
    // zero for every operation but a publish and a take. A take states its total only as the largest sample it can hold.
    if (!publish && (request.sequence != 0 || request.row != 0))
        || (!publish && !take && (request.chunk != 0 || request.total != 0))
        || (take && request.total as usize > MAX_PAYLOAD_BYTES)
    {
        return Err(refusal(op, STATUS_MALFORMED, request.row, request.chunk));
    }
    Ok(request)
}
