//! The router pair: two router-role links and the router core, which move one ROS service call from a caller to a server and the
//! answer back.
//!
//! The pair owns no stream and no session. Each link carries its own session over its own stream. The pair reads what a link
//! holds after a pump, hands the core the message it wants, and queues what the core wrote on the other link.
//!
//! * The server's queryable, once its session holds one, is declared to the core.
//! * The call the caller's session holds becomes the REQUEST the core reads: the session keeps the id and the bytes after the
//!   key, so the pair writes the key as empty. The core never reads the key, only its length.
//! * The server's answer is the FRAME the server link received when the forwarded id ended: its RESPONSE and a 4-byte
//!   RESPONSE_FINAL. The pair cuts the messages at that boundary and hands both to the core.
//!
//! One call is in flight at a time, as in the core. A link with a batch waiting is not asked to write, so the core never
//! changes state for a write the link would refuse. `scripts/lib/zenoh_rmw_router_pair_exam.py` owns every line the test of
//! this module must print.

use crate::zenoh_link::{ByteLink, Error, LinkOf};
use crate::zenoh_profile0::MAX_BATCH_BYTES;
use crate::zenoh_rmw_router::{Core, Queryable, Refusal, Wrote};

/// The header of a REQUEST, which the core skips.
const REQUEST: u8 = 0x1C;
/// The RESPONSE_FINAL the server writes: its header, the id and the two bytes of the QoS extension.
const FINAL_BYTES: usize = 4;
const ID_RESPONSE_FINAL: u8 = 0x1A;
/// The largest id a one-byte LEB128 holds, which is the bound the core names.
const MAX_ID: u32 = 0x7F;

/// Why a step stopped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PairError {
    /// A link refused a pump or a write.
    Link(Error),
    /// The core refused a message.
    Core(Refusal),
    /// The server's answer is not a RESPONSE followed by a RESPONSE_FINAL.
    Answer,
}

impl From<Error> for PairError {
    fn from(error: Error) -> Self {
        Self::Link(error)
    }
}

impl From<Refusal> for PairError {
    fn from(refusal: Refusal) -> Self {
        Self::Core(refusal)
    }
}

/// What one step did. A step does at most one of these.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Moved {
    /// Nothing to move.
    Idle,
    /// The server's queryable reached the core.
    Declared,
    /// The caller's call became a REQUEST on the server link.
    Forwarded,
    /// The core answered the caller itself, with no server involved, and the call is released.
    Ended,
    /// The server's answer reached the caller, and the call is released.
    Answered,
}

pub struct Pair<
    L: ByteLink,
    const FRAMED: usize,
    const K: usize,
    const S: usize,
    const B: usize,
    const P: usize,
    const Q: usize,
    const E: usize,
    const R: usize,
    const W: usize,
> {
    pub server: LinkOf<L, FRAMED, K, S, B, P, Q, E, R, W>,
    pub caller: LinkOf<L, FRAMED, K, S, B, P, Q, E, R, W>,
    core: Core,
    /// The messages of the server's answer, kept from the step in which its forwarded id ended. A later batch on the server link
    /// replaces `last_received_batch`, and the caller link may still hold a batch when the answer arrives.
    answer: Option<([u8; MAX_BATCH_BYTES], usize)>,
}

impl<
    L: ByteLink,
    const FRAMED: usize,
    const K: usize,
    const S: usize,
    const B: usize,
    const P: usize,
    const Q: usize,
    const E: usize,
    const R: usize,
    const W: usize,
> Pair<L, FRAMED, K, S, B, P, Q, E, R, W>
{
    pub const fn new(
        server: LinkOf<L, FRAMED, K, S, B, P, Q, E, R, W>,
        caller: LinkOf<L, FRAMED, K, S, B, P, Q, E, R, W>,
    ) -> Self {
        Self {
            server,
            caller,
            core: Core::new(),
            answer: None,
        }
    }

    pub const fn core(&self) -> &Core {
        &self.core
    }

    /// Pumps both links, then does the first thing the links now hold that the pair has not yet moved.
    pub fn step(&mut self, now_ms: u64) -> Result<Moved, PairError> {
        let handle = self.server.handle();
        self.server.pump(handle, now_ms)?;
        let handle = self.caller.handle();
        self.caller.pump(handle, now_ms)?;
        if self.core.queryable().is_none()
            && let (Some(alias), complete) = self.server.session().peer_queryable_route()
        {
            self.core.declare(Queryable { alias, complete })?;
            return Ok(Moved::Declared);
        }
        if self.core.in_flight().is_some() {
            return self.answer();
        }
        self.call()
    }

    fn call(&mut self) -> Result<Moved, PairError> {
        let session = self.caller.session();
        let (Some(id), Some(rest)) = (session.peer_request(), session.peer_passed_on()) else {
            return Ok(Moved::Idle);
        };
        if self.server.send_pending() || self.caller.send_pending() {
            return Ok(Moved::Idle);
        }
        // The core reads the id as a LEB128, so a byte over `MAX_ID` would read as the start of a longer id and shift every field after it.
        let id = u8::try_from(id)
            .ok()
            .filter(|id| u32::from(*id) <= MAX_ID)
            .ok_or(Refusal::IdTooLarge)?;
        let mut message = [0u8; MAX_BATCH_BYTES];
        let used = 4 + rest.len();
        let slot = message.get_mut(..used).ok_or(Refusal::OutputTooSmall)?;
        slot[..4].copy_from_slice(&[REQUEST, id, 0, 0]);
        slot[4..].copy_from_slice(rest);
        let mut out = [0u8; MAX_BATCH_BYTES];
        match self.core.call(&message[..used], &mut out)? {
            Wrote::ToServer(length) => {
                let handle = self.server.handle();
                self.server.send_routed(handle, &out[..length])?;
                Ok(Moved::Forwarded)
            }
            Wrote::ToCaller(length) => {
                let handle = self.caller.handle();
                self.caller.send_routed(handle, &out[..length])?;
                self.caller.release_routed_call(handle)?;
                Ok(Moved::Ended)
            }
            Wrote::Nothing => Ok(Moved::Idle),
        }
    }

    fn answer(&mut self) -> Result<Moved, PairError> {
        if self.server.session().forwarded_request().is_some() {
            return Ok(Moved::Idle);
        }
        if self.answer.is_none() {
            let messages =
                frame_messages(self.server.last_received_batch()).ok_or(PairError::Answer)?;
            let mut kept = [0u8; MAX_BATCH_BYTES];
            kept.get_mut(..messages.len())
                .ok_or(PairError::Answer)?
                .copy_from_slice(messages);
            self.answer = Some((kept, messages.len()));
        }
        if self.caller.send_pending() {
            return Ok(Moved::Idle);
        }
        let (kept, length) = self.answer.as_ref().ok_or(PairError::Answer)?;
        let messages = kept.get(..*length).ok_or(PairError::Answer)?;
        let at = messages
            .len()
            .checked_sub(FINAL_BYTES)
            .ok_or(PairError::Answer)?;
        let (response, response_final) = messages.split_at(at);
        if response_final.first().map(|byte| byte & 0x1F) != Some(ID_RESPONSE_FINAL) {
            return Err(PairError::Answer);
        }
        let mut out = [0u8; MAX_BATCH_BYTES];
        let Wrote::ToCaller(length) = self.core.answer(response, response_final, &mut out)? else {
            return Err(PairError::Answer);
        };
        let handle = self.caller.handle();
        self.caller.send_routed(handle, &out[..length])?;
        self.caller.release_routed_call(handle)?;
        self.answer = None;
        Ok(Moved::Answered)
    }
}

/// The messages a reliable FRAME holds: the bytes after its header and its sequence number.
fn frame_messages(batch: &[u8]) -> Option<&[u8]> {
    let mut at = 1;
    loop {
        let byte = *batch.get(at)?;
        at += 1;
        if byte & 0x80 == 0 {
            return batch.get(at..);
        }
    }
}
