//! The router core: it forwards one ROS service call between two sessions the way `rmw_zenohd` does.
//!
//! A router holds the queryable a server declared and the call a caller made, and it writes each side the message the other
//! side's message becomes. It does not hold a session: the handshake, the frame sequence numbers and the stream belong to the
//! sessions on each side. The core takes a decoded message and writes the messages that follow it into a buffer the owner
//! lends.
//!
//! What the router does to a call, as `scripts/lib/zenoh_rmw_router_forward_data.py` captured it:
//!
//! * a call to a key held by a queryable declared complete is written to the server as a REQUEST under the id the router
//!   issues, counted from 1, with the key replaced by the alias the server declared. Every other byte is the caller's;
//! * the server's RESPONSE and RESPONSE_FINAL are written to the caller whole, under the caller's id;
//! * a call to a key no complete queryable holds is answered to the caller with a RESPONSE_FINAL alone, and the server is
//!   written nothing.
//!
//! The core holds one queryable and one call. A second queryable, or a call while one is in flight, is refused. It holds no
//! token and no graph, because the router needed none. `scripts/lib/zenoh_rmw_router_forward_exam.py` owns every line the
//! test of this module must print.

use crate::zenoh_profile0::MAX_BATCH_BYTES;

/// The message ids of the three query messages a router writes.
const ID_REQUEST: u8 = 0x1C;
const ID_RESPONSE: u8 = 0x1B;
const ID_RESPONSE_FINAL: u8 = 0x1A;
/// The network QoS extension of a query message, which a RESPONSE_FINAL carries: the extension header and its value.
const FINAL_QOS: [u8; 2] = [0x21, 0x0D];
/// The ids a request carries on the wire here are one byte, so the core refuses a larger one.
const MAX_ID: u32 = 0x7F;
/// A REQUEST writes the key by alias: the flags of its header differ from the caller's, which names the key in full.
const REQUEST_BY_ALIAS: u8 = 0x9C;

/// Why the core refuses an input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// A queryable is already held.
    QueryableLimit,
    /// A call is in flight.
    CallLimit,
    /// An answer arrived for a call nobody made, or under an id the router did not issue.
    UnknownCall,
    /// An id over one byte.
    IdTooLarge,
    /// The message is not the form the core forwards.
    Malformed,
    /// The lent buffer is too small for what the core would write.
    OutputTooSmall,
}

impl Refusal {
    pub const fn name(self) -> &'static str {
        match self {
            Self::QueryableLimit => "queryable-limit",
            Self::CallLimit => "call-limit",
            Self::UnknownCall => "unknown-call",
            Self::IdTooLarge => "id-too-large",
            Self::Malformed => "malformed-message",
            Self::OutputTooSmall => "output-too-small",
        }
    }
}

/// The queryable a server declared: the alias of its key, and whether it was declared complete.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Queryable {
    pub alias: u32,
    pub complete: bool,
}

/// The call in flight: the id the caller used and the id the router issued.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Call {
    caller_id: u32,
    router_id: u32,
}

/// What the core wrote for a message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Wrote {
    /// Nothing.
    Nothing,
    /// A REQUEST for the server, of this many bytes.
    ToServer(usize),
    /// A reply for the caller, of this many bytes.
    ToCaller(usize),
}

/// The router core.
#[derive(Clone, Copy, Debug, Default)]
pub struct Core {
    queryable: Option<Queryable>,
    call: Option<Call>,
    /// The id the router issues next, from 1.
    next_id: u32,
}

impl Core {
    pub const fn new() -> Self {
        Self {
            queryable: None,
            call: None,
            next_id: 1,
        }
    }

    /// The call in flight, as the id the router issued, or `None`.
    pub const fn in_flight(&self) -> Option<u32> {
        match self.call {
            Some(call) => Some(call.router_id),
            None => None,
        }
    }

    /// The queryable held, or `None`.
    pub const fn queryable(&self) -> Option<Queryable> {
        self.queryable
    }

    /// A server declared a queryable. A second one is refused and leaves the first.
    pub fn declare(&mut self, queryable: Queryable) -> Result<(), Refusal> {
        if self.queryable.is_some() {
            return Err(Refusal::QueryableLimit);
        }
        self.queryable = Some(queryable);
        Ok(())
    }

    /// A caller made a call. `message` is the REQUEST as the caller wrote it, from its header byte on, which names the key in
    /// full behind a scope of 0. The core writes the REQUEST for the server, or the RESPONSE_FINAL for the caller, into `out`.
    pub fn call(&mut self, message: &[u8], out: &mut [u8]) -> Result<Wrote, Refusal> {
        if self.call.is_some() {
            return Err(Refusal::CallLimit);
        }
        let (caller_id, after_id) = leb(message, 1).ok_or(Refusal::Malformed)?;
        if caller_id > MAX_ID {
            return Err(Refusal::IdTooLarge);
        }
        // The scope, then the key's length and the key. What follows is the caller's, and the router passes it on.
        let (scope, after_scope) = leb(message, after_id).ok_or(Refusal::Malformed)?;
        if scope != 0 {
            return Err(Refusal::Malformed);
        }
        let (key_length, key_start) = leb(message, after_scope).ok_or(Refusal::Malformed)?;
        let key_end = key_start
            .checked_add(usize::try_from(key_length).map_err(|_| Refusal::Malformed)?)
            .ok_or(Refusal::Malformed)?;
        let rest = message.get(key_end..).ok_or(Refusal::Malformed)?;
        match self.queryable {
            Some(queryable) if queryable.complete => {
                let router_id = self.next_id;
                // The caller's header named the key in full, and the router names it by the alias.
                // A one-byte LEB128 holds 0 to 127, so a larger alias or id would set the continuation bit.
                if queryable.alias > MAX_ID || router_id > MAX_ID {
                    return Err(Refusal::IdTooLarge);
                }
                let alias = u8::try_from(queryable.alias).map_err(|_| Refusal::IdTooLarge)?;
                let id = u8::try_from(router_id).map_err(|_| Refusal::IdTooLarge)?;
                let length = 3 + rest.len();
                let slot = out.get_mut(..length).ok_or(Refusal::OutputTooSmall)?;
                slot[0] = REQUEST_BY_ALIAS;
                slot[1] = id;
                slot[2] = alias;
                slot[3..].copy_from_slice(rest);
                self.call = Some(Call {
                    caller_id,
                    router_id,
                });
                self.next_id += 1;
                Ok(Wrote::ToServer(length))
            }
            _ => {
                let id = u8::try_from(caller_id).map_err(|_| Refusal::IdTooLarge)?;
                let slot = out.get_mut(..4).ok_or(Refusal::OutputTooSmall)?;
                slot[0] = ID_RESPONSE_FINAL | 0x80;
                slot[1] = id;
                slot[2..4].copy_from_slice(&FINAL_QOS);
                Ok(Wrote::ToCaller(4))
            }
        }
    }

    /// The server answered. `response` is its RESPONSE and `response_final` its RESPONSE_FINAL, each from its header byte on.
    /// The core writes both to the caller under the caller's id, and the call is over.
    pub fn answer(
        &mut self,
        response: &[u8],
        response_final: &[u8],
        out: &mut [u8],
    ) -> Result<Wrote, Refusal> {
        let call = self.call.ok_or(Refusal::UnknownCall)?;
        let (id, _) = leb(response, 1).ok_or(Refusal::Malformed)?;
        let (final_id, _) = leb(response_final, 1).ok_or(Refusal::Malformed)?;
        if id != call.router_id || final_id != call.router_id {
            return Err(Refusal::UnknownCall);
        }
        let caller = u8::try_from(call.caller_id).map_err(|_| Refusal::IdTooLarge)?;
        let length = response.len() + response_final.len();
        if length > MAX_BATCH_BYTES {
            return Err(Refusal::OutputTooSmall);
        }
        let slot = out.get_mut(..length).ok_or(Refusal::OutputTooSmall)?;
        let (first, second) = slot.split_at_mut(response.len());
        first.copy_from_slice(response);
        second.copy_from_slice(response_final);
        first[1] = caller;
        second[1] = caller;
        self.call = None;
        Ok(Wrote::ToCaller(length))
    }
}

/// A LEB128 at `at`, and the offset after it.
fn leb(bytes: &[u8], at: usize) -> Option<(u32, usize)> {
    let mut value = 0u32;
    let mut shift = 0;
    let mut cursor = at;
    loop {
        let byte = *bytes.get(cursor)?;
        cursor += 1;
        value |= u32::from(byte & 0x7F).checked_shl(shift)?;
        if byte & 0x80 == 0 {
            return Some((value, cursor));
        }
        shift += 7;
        if shift > 28 {
            return None;
        }
    }
}

const _: () = {
    assert!(ID_REQUEST == 0x1C && ID_RESPONSE == 0x1B);
};
