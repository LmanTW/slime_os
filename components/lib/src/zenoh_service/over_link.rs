//! The core over a link. A component owns a link, and the link owns the session, one send slot, retries
//! and keep-alives, so the core queues each declaration and each publication through the link.
//!
//! [`OverLink`] holds what the core queued and has not yet seen flushed. It is a separate value so the
//! core keeps the layout it was declared with. A waiting publication keeps its payload in the last cell of the
//! arena the caller lends, the one after the cells of every ring slot, so the `OverLink` itself holds no payload.
//!
//! The link has one send slot. An `OverLink` holds at most one waiting declaration or publication, and a
//! call that finds either taken, or finds the link's slot taken by a keep-alive, returns
//! [`ServiceError::Busy`] and changes nothing. A declaration counts as declared, and a publication's local
//! copies reach the rings, only after [`OverLink::settle`] sees the slot empty. That is the whole
//! guarantee: the link handed the frame to the byte stream. It is not that the peer received the frame.
//! When the stream takes a frame and then resets, `settle` drops the waiting copies and reports a closed
//! link, and the peer may still have received the frame. Profile 0 has no acknowledgement, so the core
//! cannot know more.
//!
//! An `OverLink` belongs to one core and one link. Parameters are checked and identity is not: a second
//! link declared with the core's parameters is not told apart from the first. The core carries a marker
//! that a frame is in flight, so a second `OverLink` over the same core finds the core busy. An `OverLink`
//! dropped with a frame in flight leaves the core busy, because only `settle` and `advance` clear the marker.

use super::{Core, Peer, Published, ServiceError};
use crate::zenoh_link::{ByteLink, Error as LinkError, LinkHandle, LinkOf, Notice};
use crate::zenoh_profile0::encode;

/// What `settle` found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Settled {
    /// Nothing was waiting.
    Idle,
    /// The frame is still in the link's send slot.
    Waiting,
    /// A declaration left. The subscription is now declared.
    Declared { id: u16 },
    /// A publication left, and `reached` holders took a copy.
    Published { reached: usize },
}

/// What was queued through the link and has not yet been seen flushed.
#[derive(Clone, Copy, Debug)]
enum Pending<'k> {
    None,
    /// Subscription `id` is in the link's send slot.
    Declare {
        id: u16,
    },
    /// A publication is in the link's send slot. Its local copies wait for the flush.
    Publish {
        key: &'k str,
        sequence: i64,
        timestamp: i64,
        len: u32,
    },
    /// A publication above the whole-frame size is being sent as fragments. The fragment before `at` has been queued,
    /// and the payload waits in the last cell of the arena. Its local copies wait for the last fragment to leave.
    Fragments {
        key: &'k str,
        sequence: i64,
        timestamp: i64,
        len: u32,
        at: usize,
    },
}

/// The one declaration or publication a core has queued through a link and not yet seen flushed.
#[derive(Debug)]
pub struct OverLink<'k> {
    pending: Pending<'k>,
}

impl Default for OverLink<'_> {
    fn default() -> Self {
        Self::new()
    }
}

impl<'k> OverLink<'k> {
    /// An `OverLink` with nothing waiting.
    pub const fn new() -> Self {
        Self {
            pending: Pending::None,
        }
    }

    /// Whether nothing is waiting for the link to flush it.
    pub const fn is_idle(&self) -> bool {
        matches!(self.pending, Pending::None)
    }

    /// Queues the core's next subscription through the link. The link's send slot must be free and nothing
    /// may be waiting. The subscription counts as declared only once [`settle`](Self::settle) sees it
    /// flushed. Returns `false`, queuing nothing, when every subscription is declared.
    pub fn declare_next<
        const H: usize,
        const N: usize,
        const R: usize,
        L: ByteLink,
        const F: usize,
        const K: usize,
        const S: usize,
        const B: usize,
        const PP: usize,
        const QQ: usize,
        const E: usize,
    >(
        &mut self,
        core: &mut Core<'k, H, N, R>,
        link: &mut LinkOf<L, F, K, S, B, PP, QQ, E>,
        handle: LinkHandle,
    ) -> Result<bool, ServiceError> {
        core.check(link.session())?;
        if core.in_flight || !self.is_idle() || link.send_pending() {
            return Err(ServiceError::Busy);
        }
        if core.declared == core.subscriptions {
            return Ok(false);
        }
        let queued = core.declared + 1;
        let row = core
            .rows
            .iter()
            .find(|row| row.subscription == queued)
            .ok_or(ServiceError::InvalidGrants)?;
        link.declare_subscriber(handle, u32::from(queued), row.key)
            .map_err(link_error)?;
        self.pending = Pending::Declare { id: queued };
        core.in_flight = true;
        Ok(true)
    }

    /// Queues a publication through the link. The holder needs a row that grants the right to publish the
    /// key. Local copies wait for the flush. A key the peer did not declare is reported at once, because
    /// nothing is queued for it and the local copies are delivered immediately.
    #[allow(clippy::too_many_arguments)]
    pub fn publish<
        const H: usize,
        const N: usize,
        const R: usize,
        L: ByteLink,
        const F: usize,
        const K: usize,
        const S: usize,
        const B: usize,
        const PP: usize,
        const QQ: usize,
        const E: usize,
    >(
        &mut self,
        core: &mut Core<'k, H, N, R>,
        link: &mut LinkOf<L, F, K, S, B, PP, QQ, E>,
        handle: LinkHandle,
        holder: usize,
        key: &'k str,
        sequence: i64,
        timestamp: i64,
        payload: &[u8],
        arena: &mut [u8],
    ) -> Result<Option<Published>, ServiceError> {
        core.check(link.session())?;
        core.check_arena(arena)?;
        if core.in_flight || !self.is_idle() || link.send_pending() {
            return Err(ServiceError::Busy);
        }
        if holder >= H {
            return Err(ServiceError::UnknownHolder);
        }
        let granted = core
            .rows
            .iter()
            .any(|row| usize::from(row.holder) == holder && row.publish && row.key == key);
        if !granted {
            return Err(ServiceError::NotGranted);
        }
        if payload.len() > core.cell() {
            return Err(ServiceError::TooLarge);
        }
        if !link.is_open() {
            return Err(ServiceError::Link(LinkError::SendAfterClose));
        }
        let attachment = encode::attachment(sequence, timestamp, &core.gid)
            .map_err(crate::zenoh_profile0::session::SessionError::from)?;
        match link.publish(handle, key, &attachment, payload) {
            Ok(()) => {
                let at = core.waiting_at();
                if let Some(dst) = arena.get_mut(at..at + payload.len()) {
                    dst.copy_from_slice(payload);
                }
                self.pending = Pending::Publish {
                    key,
                    sequence,
                    timestamp,
                    len: payload.len() as u32,
                };
                core.in_flight = true;
                Ok(None)
            }
            Err(LinkError::Session(
                crate::zenoh_profile0::session::SessionError::UndeclaredKey,
            )) => {
                let reached = core.deliver_key(key, sequence, timestamp, payload, arena);
                Ok(Some(Published {
                    reached,
                    peer: Peer::NotSubscribed,
                }))
            }
            Err(other) => Err(link_error(other)),
        }
    }

    /// Queues the first fragment of a publication above the whole-frame size, which [`publish`](Self::publish) refuses.
    /// The holder needs a row that grants the right to publish the key, and nothing may be waiting. The payload is kept in
    /// the last cell of the arena, and each later fragment is queued by [`advance`](Self::advance). Local copies reach the
    /// rings only after the last fragment has left the link. A key the peer did not declare is reported at once, as
    /// `publish` reports it.
    #[allow(clippy::too_many_arguments)]
    pub fn publish_large<
        const H: usize,
        const N: usize,
        const R: usize,
        L: ByteLink,
        const F: usize,
        const K: usize,
        const S: usize,
        const B: usize,
        const PP: usize,
        const QQ: usize,
        const E: usize,
    >(
        &mut self,
        core: &mut Core<'k, H, N, R>,
        link: &mut LinkOf<L, F, K, S, B, PP, QQ, E>,
        handle: LinkHandle,
        holder: usize,
        key: &'k str,
        sequence: i64,
        timestamp: i64,
        payload: &[u8],
        arena: &mut [u8],
    ) -> Result<Option<Published>, ServiceError> {
        core.check(link.session())?;
        core.check_arena(arena)?;
        if core.in_flight || !self.is_idle() || link.send_pending() {
            return Err(ServiceError::Busy);
        }
        if holder >= H {
            return Err(ServiceError::UnknownHolder);
        }
        let granted = core
            .rows
            .iter()
            .any(|row| usize::from(row.holder) == holder && row.publish && row.key == key);
        if !granted {
            return Err(ServiceError::NotGranted);
        }
        if payload.len() > core.cell() {
            return Err(ServiceError::TooLarge);
        }
        if !link.is_open() {
            return Err(ServiceError::Link(LinkError::SendAfterClose));
        }
        let attachment = encode::attachment(sequence, timestamp, &core.gid)
            .map_err(crate::zenoh_profile0::session::SessionError::from)?;
        match link.publish_part(handle, key, &attachment, payload, 0) {
            Ok(next) => {
                let at = core.waiting_at();
                if let Some(dst) = arena.get_mut(at..at + payload.len()) {
                    dst.copy_from_slice(payload);
                }
                let len = payload.len() as u32;
                self.pending = match next {
                    Some(resume) => Pending::Fragments {
                        key,
                        sequence,
                        timestamp,
                        len,
                        at: resume,
                    },
                    None => Pending::Publish {
                        key,
                        sequence,
                        timestamp,
                        len,
                    },
                };
                core.in_flight = true;
                Ok(None)
            }
            Err(LinkError::Session(
                crate::zenoh_profile0::session::SessionError::UndeclaredKey,
            )) => {
                let reached = core.deliver_key(key, sequence, timestamp, payload, arena);
                Ok(Some(Published {
                    reached,
                    peer: Peer::NotSubscribed,
                }))
            }
            Err(other) => Err(link_error(other)),
        }
    }

    /// Queues the next fragment of a publication [`publish_large`](Self::publish_large) started, when the link's send slot
    /// is free, and otherwise looks at the slot as [`settle`](Self::settle) does. It says [`Settled::Waiting`] until the
    /// last fragment has left the link, and then settles the publication. A link that closed with fragments still to send
    /// drops the waiting copies and is reported as closed. With no run in progress it is [`settle`](Self::settle).
    pub fn advance<
        const H: usize,
        const N: usize,
        const R: usize,
        L: ByteLink,
        const F: usize,
        const K: usize,
        const S: usize,
        const B: usize,
        const PP: usize,
        const QQ: usize,
        const E: usize,
    >(
        &mut self,
        core: &mut Core<'k, H, N, R>,
        link: &mut LinkOf<L, F, K, S, B, PP, QQ, E>,
        handle: LinkHandle,
        arena: &mut [u8],
    ) -> Result<Settled, ServiceError> {
        core.check(link.session())?;
        core.check_arena(arena)?;
        let Pending::Fragments {
            key,
            sequence,
            timestamp,
            len,
            at,
        } = self.pending
        else {
            return self.settle(core, link, arena);
        };
        if link.is_closed() {
            self.pending = Pending::None;
            core.in_flight = false;
            return Err(ServiceError::Link(LinkError::SendAfterClose));
        }
        if link.send_pending() {
            return Ok(Settled::Waiting);
        }
        let attachment = encode::attachment(sequence, timestamp, &core.gid)
            .map_err(crate::zenoh_profile0::session::SessionError::from)?;
        let start = core.waiting_at();
        let payload = arena.get(start..start + len as usize).unwrap_or(&[]);
        match link.publish_part(handle, key, &attachment, payload, at) {
            Ok(next) => {
                self.pending = match next {
                    Some(resume) => Pending::Fragments {
                        key,
                        sequence,
                        timestamp,
                        len,
                        at: resume,
                    },
                    None => Pending::Publish {
                        key,
                        sequence,
                        timestamp,
                        len,
                    },
                };
                Ok(Settled::Waiting)
            }
            Err(other) => {
                self.pending = Pending::None;
                core.in_flight = false;
                Err(link_error(other))
            }
        }
    }

    /// Looks at the link's send slot. A frame that left completes what was waiting for it. A link that
    /// closed with a frame still waiting drops the waiting copies and says so.
    pub fn settle<
        const H: usize,
        const N: usize,
        const R: usize,
        L: ByteLink,
        const F: usize,
        const K: usize,
        const S: usize,
        const B: usize,
        const PP: usize,
        const QQ: usize,
        const E: usize,
    >(
        &mut self,
        core: &mut Core<'k, H, N, R>,
        link: &LinkOf<L, F, K, S, B, PP, QQ, E>,
        arena: &mut [u8],
    ) -> Result<Settled, ServiceError> {
        core.check(link.session())?;
        core.check_arena(arena)?;
        if self.is_idle() {
            return Ok(Settled::Idle);
        }
        // An empty slot on a closed link does not say the frame left: a later pump flushes the CLOSE the
        // link queued and empties the slot. A closed link therefore drops what was waiting.
        if link.is_closed() {
            self.pending = Pending::None;
            core.in_flight = false;
            return Err(ServiceError::Link(LinkError::SendAfterClose));
        }
        // Fragments are still to go, and only `advance` queues them.
        if matches!(self.pending, Pending::Fragments { .. }) || link.send_pending() {
            return Ok(Settled::Waiting);
        }
        core.in_flight = false;
        match core::mem::replace(&mut self.pending, Pending::None) {
            Pending::None => Ok(Settled::Idle),
            Pending::Fragments { .. } => Ok(Settled::Waiting),
            Pending::Declare { id } => {
                core.declared = id;
                Ok(Settled::Declared { id })
            }
            Pending::Publish {
                key,
                sequence,
                timestamp,
                len,
            } => {
                // The waiting payload is in the last cell, and the rings are in the cells before it.
                let (rings, waiting) = arena.split_at_mut(core.waiting_at());
                let body = waiting.get(..len as usize).unwrap_or(&[]);
                let reached = core.deliver_key(key, sequence, timestamp, body, rings);
                Ok(Settled::Published { reached })
            }
        }
    }
}

impl<'k, const H: usize, const N: usize, const R: usize> Core<'k, H, N, R> {
    /// Takes the link's notices and routes each sample to the holders subscribed to the subscription that
    /// matched. Returns how many samples it routed. A link whose session has other parameters than the core's
    /// is refused before any notice is taken. This needs no [`OverLink`], because it queues nothing. A link
    /// that joins fragments reports a joined sample as a stored one, which this routes only when it is lent
    /// the heap: see [`drain_notices_with`](Self::drain_notices_with).
    pub fn drain_notices<
        L: ByteLink,
        const F: usize,
        const K: usize,
        const S: usize,
        const B: usize,
        const PP: usize,
        const QQ: usize,
        const E: usize,
    >(
        &mut self,
        link: &mut LinkOf<L, F, K, S, B, PP, QQ, E>,
        arena: &mut [u8],
    ) -> Result<usize, ServiceError> {
        self.drain_notices_with(link, &[], arena)
    }

    /// As [`drain_notices`](Self::drain_notices), for a link that joins fragments. `heap` is the heap the link
    /// was lent, and a stored sample lies in it at the bytes its notice names. The link reuses that cell for a
    /// later message once the notice is taken, so each sample is copied into the arena before the next notice
    /// is read. A stored sample the heap does not cover is taken off the link and routed to no holder.
    pub fn drain_notices_with<
        L: ByteLink,
        const F: usize,
        const K: usize,
        const S: usize,
        const B: usize,
        const PP: usize,
        const QQ: usize,
        const E: usize,
    >(
        &mut self,
        link: &mut LinkOf<L, F, K, S, B, PP, QQ, E>,
        heap: &[u8],
        arena: &mut [u8],
    ) -> Result<usize, ServiceError> {
        self.check(link.session())?;
        self.check_arena(arena)?;
        let mut routed = 0;
        while let Some(notice) = link.next_notice() {
            match notice {
                Notice::SampleDelivered(sample) => {
                    self.deliver_subscription(
                        sample.subscription,
                        sample.sequence,
                        sample.timestamp,
                        sample.payload(),
                        arena,
                    );
                    routed += 1;
                }
                Notice::SampleStored(sample) => {
                    let Some(payload) = heap.get(sample.start..sample.start + sample.len) else {
                        continue;
                    };
                    self.deliver_subscription(
                        sample.subscription,
                        sample.sequence,
                        sample.timestamp,
                        payload,
                        arena,
                    );
                    routed += 1;
                }
                _ => {}
            }
        }
        Ok(routed)
    }
}

fn link_error(error: LinkError) -> ServiceError {
    match error {
        LinkError::SendBusy => ServiceError::Busy,
        other => ServiceError::Link(other),
    }
}
