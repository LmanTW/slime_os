//! Zenoh Profile 0 session state machine.
//!
//! Pure: no I/O, no allocation and no clock. The caller feeds decoded batches
//! (or whole batch bodies) with the current time in milliseconds and sends the
//! batch body the machine writes into the storage it lends; the stream length
//! prefix is [`encode::stream_batch`]'s.
//!
//! A refused call leaves the session as it was, so a caller that wants the link
//! gone after a refusal must say so with [`Session::close`]. The only
//! transitions into [`State::Closed`] are a received CLOSE, a local close and
//! lease expiry. A KEEP_ALIVE is traffic on an open session and is sent every quarter of the
//! lease this side announced when nothing else was. The machine tracks the subscriptions of both sides in one
//! table: the ones this side declared, up to [`Params::local`], which a received PUSH must match to be
//! delivered, and the ones the peer declared, up to [`Params::per_side`], which a Put this side sends must
//! match.

use super::encode::{self, EncodeError, FrameEncoder};
use super::fragment::{
    FragmentError, PutMessage, PutRules, Source, Splitter, decode_fragment, decode_put,
    fits_one_frame, is_fragment,
};
use super::limits::{Limits, Mode};
use super::reassembly::{Progress, Reassembly};
use super::tables::{InsertError, Keys, SlotTable};
use super::{
    Admit, Bounds, Frame, InterestMode, MAX_BATCH_BYTES, MAX_COOKIE_BYTES, MAX_KEY_BYTES, Mapping,
    Message, Network, Refusal, STREAM_LENGTH_BYTES, WhatAmI, decode_batch_admitting,
};
use slime_proto::zenoh_profile as p;

#[cfg(test)]
#[path = "session_tests.rs"]
mod tests;

/// Events one received batch can yield; this is the contract's outstanding-sample bound.
pub const MAX_EVENTS: usize = 4;
/// The batch size the first release advertises in INIT.
const OUR_BATCH_SIZE: u16 = MAX_BATCH_BYTES as u16;
/// Table changes one FRAME may make before it is refused, so a frame that fails midway can be undone.
const JOURNAL: usize = 16;

/// What a session is declared with beyond its identity: the sizes it reads and writes, the batch it
/// announces, and whether it reassembles fragments.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Params {
    pub bounds: Bounds,
    /// The batch announced in INIT, the stream length included.
    pub announced: u16,
    pub fragments: bool,
    pub timeout_ms: u64,
    /// The largest message one reassembly may join.
    pub message_limit: usize,
    /// Subscribers the peer may declare.
    pub per_side: usize,
    /// Subscriptions this side may declare, at least 1. The subscriber table holds `per_side + local`
    /// slots.
    pub local: usize,
    /// The most events one received batch can yield; the session's event storage must hold them.
    pub events: usize,
    /// The key aliases the peer may declare.
    pub aliases: usize,
    /// The samples the owner may hold unread; the link queues two notices for each.
    pub samples: usize,
    /// Liveliness tokens each side may hold. The token table holds `2 * tokens` slots.
    pub tokens: usize,
    /// What the decoder admits beyond the first release.
    pub admit: Admit,
    /// The role this side announces. A Client can only connect.
    pub whatami: WhatAmI,
}

impl Params {
    /// The first release's: a fixed 512-byte batch.
    pub const DEMO: Self = Self {
        bounds: Bounds::DEMO,
        announced: OUR_BATCH_SIZE,
        fragments: false,
        timeout_ms: 0,
        message_limit: 0,
        per_side: 1,
        local: 1,
        events: MAX_EVENTS,
        aliases: 1,
        samples: MAX_EVENTS,
        tokens: 0,
        admit: Admit::NONE,
        whatami: WhatAmI::Peer,
    };

    /// The parameters a limits declaration describes.
    pub fn from_limits(limits: &Limits) -> Self {
        let body = limits.batch_bytes.saturating_sub(STREAM_LENGTH_BYTES);
        Self {
            bounds: Bounds {
                batch: body,
                key: limits.key_bytes,
                payload: usize::try_from(limits.payload_bytes).unwrap_or(usize::MAX),
            },
            announced: u16::try_from(limits.batch_bytes).unwrap_or(u16::MAX),
            fragments: limits.mode == Mode::Heap,
            timeout_ms: limits.reassembly_timeout_ms,
            message_limit: usize::try_from(limits.message_bytes()).unwrap_or(usize::MAX),
            per_side: limits.max_subscribers,
            local: 1,
            events: limits.events_per_batch(),
            aliases: limits.max_keys,
            samples: limits.outstanding_samples,
            tokens: 0,
            admit: Admit::NONE,
            whatami: WhatAmI::Peer,
        }
    }
}
const CLOSE_EXPIRED: u8 = p::CLOSE_EXPIRED as u8;
const ZID_BYTES: usize = p::MAX_ZID_BYTES;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Connector,
    Listener,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    /// Connector: before [`Session::connect`]. Listener: waiting for INIT_SYN.
    Idle,
    /// Connector: INIT_SYN sent.
    AwaitInitAck,
    /// Listener: INIT_ACK sent.
    AwaitOpenSyn,
    /// Connector: OPEN_SYN sent.
    AwaitOpenAck,
    Open,
    Closed,
}

/// Why the machine refuses a call. Every variant leaves the session unchanged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionError {
    /// The decoder refused the batch.
    Decode(Refusal),
    /// The encoder refused to build, or the lent storage was too small for, the reply.
    Encode(EncodeError),
    /// The [`Config`] cannot be sent on the wire.
    InvalidConfig,
    /// The session is closed.
    Closed,
    /// A send was asked for before the handshake finished.
    NotOpen,
    /// A message the current state and role do not accept, such as a FRAME before OPEN.
    UnexpectedMessage,
    /// OPEN_SYN echoed a cookie other than the one INIT_ACK carried.
    CookieMismatch,
    /// A reliable FRAME whose sequence number is not the next expected one.
    SequenceMismatch,
    /// A declaration while the single subscriber slot is occupied.
    SubscriberLimit,
    /// An undeclaration that does not name the declared subscriber.
    UnknownSubscriber,
    /// A token declaration beyond what the session holds, or under an id it already holds.
    TokenLimit,
    /// A token undeclaration that does not name a token the session holds.
    UnknownToken,
    /// A PUSH whose key is not the declared subscriber's key.
    UndeclaredKey,
    /// A FRAME yielding more than [`MAX_EVENTS`] events, or changing more than the journal holds.
    TooManyMessages,
    /// A fragmented Put or a reassembly the fragment codec or the storage refused.
    Fragment(FragmentError),
    /// The storage lent for a reassembly cannot hold the message.
    OutOfMemory,
    /// A Put too large for one frame, which a session that fragments sends as fragments.
    NeedsFragments,
}

impl From<Refusal> for SessionError {
    fn from(refusal: Refusal) -> Self {
        Self::Decode(refusal)
    }
}

impl From<FragmentError> for SessionError {
    fn from(error: FragmentError) -> Self {
        match error {
            FragmentError::Refused(refusal) => Self::Decode(refusal),
            FragmentError::SequenceMismatch => Self::SequenceMismatch,
            FragmentError::UndeclaredKey => Self::UndeclaredKey,
            FragmentError::OutOfMemory => Self::OutOfMemory,
            other => Self::Fragment(other),
        }
    }
}

impl From<EncodeError> for SessionError {
    fn from(error: EncodeError) -> Self {
        Self::Encode(error)
    }
}

/// What a session reports to its caller.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event<'a> {
    HandshakeComplete,
    SubscriberDeclared {
        id: u32,
    },
    /// A Put delivered to the declared key; `payload` borrows from the input batch.
    SampleDelivered {
        /// The id of the subscription this side declared on the key, which matched the Put.
        subscription: u32,
        sequence: i64,
        timestamp: i64,
        payload: &'a [u8],
    },
    SubscriberUndeclared {
        id: u32,
    },
    /// The peer declared liveliness token `id`.
    TokenDeclared {
        id: u32,
    },
    /// The peer undeclared liveliness token `id`.
    TokenUndeclared {
        id: u32,
    },
    /// A fragmented Put joined into the lent storage: its payload is `len` bytes at the end of the
    /// `offset + len` bytes the storage holds.
    SampleStored {
        sequence: i64,
        timestamp: i64,
        offset: usize,
        len: usize,
    },
    Closed {
        reason: u8,
    },
}

/// Up to `E` events, in the order they happened.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Events<'a, const E: usize = MAX_EVENTS> {
    items: [Option<Event<'a>>; E],
    len: usize,
}

impl<'a, const E: usize> Events<'a, E> {
    const fn empty() -> Self {
        Self {
            items: [None; E],
            len: 0,
        }
    }

    fn push(&mut self, event: Event<'a>) -> Result<(), SessionError> {
        let slot = self
            .items
            .get_mut(self.len)
            .ok_or(SessionError::TooManyMessages)?;
        *slot = Some(event);
        self.len += 1;
        Ok(())
    }

    pub const fn len(&self) -> usize {
        self.len
    }

    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn get(&self, index: usize) -> Option<&Event<'a>> {
        self.items.get(index)?.as_ref()
    }

    pub fn iter(&self) -> impl Iterator<Item = &Event<'a>> {
        self.items.iter().flatten()
    }
}

/// The result of one accepted call: the batch body written, if any, and events.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Outcome<'a, const E: usize = MAX_EVENTS> {
    /// Length of the batch body written at the start of the lent storage; 0 means nothing to send.
    pub sent: usize,
    pub events: Events<'a, E>,
}

impl<'a, const E: usize> Outcome<'a, E> {
    const fn nothing() -> Self {
        Self {
            sent: 0,
            events: Events::empty(),
        }
    }

    const fn sending(sent: usize) -> Self {
        Self {
            sent,
            events: Events::empty(),
        }
    }

    fn with(mut self, event: Event<'a>) -> Self {
        // An empty `Events` has room for one event, so the push cannot fail.
        let _ = self.events.push(event);
        self
    }

    /// The batch body written into `out`, empty when nothing was sent.
    pub fn batch<'b>(&self, out: &'b [u8]) -> &'b [u8] {
        out.get(..self.sent).unwrap_or(&[])
    }
}

/// Parameters a session announces. `cookie` is used by a listener only.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Config<'a> {
    /// 1 to 16 bytes.
    pub zid: &'a [u8],
    /// The silence after which this side closes; it is announced to the peer.
    pub lease_ms: u64,
    /// The sequence number of this side's first reliable FRAME.
    pub initial_sn: u32,
    /// 1 to 64 bytes.
    pub cookie: &'a [u8],
}

/// A table change a FRAME made, so a frame that fails midway can be undone.
#[derive(Clone, Copy, Debug)]
enum Change {
    Alias(usize),
    Subscribed(usize),
    Unsubscribed(usize),
    TokenHeld(usize),
    TokenDropped(usize),
}

/// The alias a reference names, or the refusal a reference to an alias nobody declared draws. The alias
/// resolves to the declared key and no other. The peer declared it, so it lives in the sender's mapping;
/// a reference in the receiver's mapping names an alias this side declared, and this side declares none.
fn resolve<const K: usize, const B: usize>(
    aliases: &SlotTable<K, B>,
    named: u32,
    mapping: Mapping,
) -> Result<&[u8], SessionError> {
    match aliases.key_of(u64::from(named)) {
        Some(key) if mapping == Mapping::Sender => Ok(key),
        _ => Err(SessionError::Decode(Refusal::InvalidKeyexpr)),
    }
}

fn same(left: &[u8], right: &[u8]) -> bool {
    left.len() == right.len()
        && left
            .iter()
            .zip(right)
            .fold(0u8, |diff, (a, b)| diff | (a ^ b))
            == 0
}

/// What a table that would not take a slot means: `full` for a table with no room.
fn table_error(error: InsertError, full: SessionError) -> SessionError {
    match error {
        InsertError::Full => full,
        InsertError::Duplicate => SessionError::Decode(Refusal::InvalidKeyexpr),
        InsertError::KeyTooLong => SessionError::Decode(Refusal::OverBound),
    }
}

/// Delivers a Put to this side's subscriber when it names a key one of them declared.
fn deliver<'a, const S: usize, const B: usize, const E: usize>(
    subs: &SlotTable<S, B>,
    key: &[u8],
    attachment: crate::zenoh_profile0::Attachment<'a>,
    payload: &'a [u8],
    events: &mut Events<'a, E>,
) -> Result<(), SessionError> {
    let Some(subscription) = subscription_on(subs, key) else {
        return Err(SessionError::UndeclaredKey);
    };
    events.push(Event::SampleDelivered {
        subscription,
        sequence: attachment.sequence,
        timestamp: attachment.timestamp,
        payload,
    })
}

/// The tag on the id of a subscription this side declared; the peer's carry none.
const LOCAL: u64 = 1 << 32;

/// The id of the first subscription this side declared on `key`, if any.
fn subscription_on<const S: usize, const B: usize>(
    subs: &SlotTable<S, B>,
    key: &[u8],
) -> Option<u32> {
    let at = subs.find_by(|id, held| id & LOCAL != 0 && held == key)?;
    subs.get(at).map(|(id, _)| (id & !LOCAL) as u32)
}

/// Whether this side subscribed to `key`.
fn subscribed_to<const S: usize, const B: usize>(subs: &SlotTable<S, B>, key: &[u8]) -> bool {
    subscription_on(subs, key).is_some()
}

/// A session over `K` key aliases and `S` subscribers of each side, keys of up to `B` bytes. The
/// defaults are the first release's.
#[derive(Clone, Debug)]
pub struct SessionOf<
    const K: usize = 1,
    const S: usize = 2,
    const B: usize = MAX_KEY_BYTES,
    const E: usize = MAX_EVENTS,
    const T: usize = 0,
> {
    role: Role,
    state: State,
    params: Params,
    zid: [u8; ZID_BYTES],
    zid_len: usize,
    lease_ms: u64,
    peer_lease_ms: u64,
    tx_sn: u32,
    rx_sn: u32,
    cookie: [u8; MAX_COOKIE_BYTES],
    cookie_len: usize,
    last_rx_ms: u64,
    /// When this side last sent a batch, or entered the handshake; keep-alives are due a quarter
    /// of this side's announced lease after it.
    last_tx_ms: u64,
    /// The latest time an accepted call gave the session. A send that has no clock of its own is
    /// stamped with it, and the link ticks the session on every pump.
    now_ms: u64,
    /// The batch the peer announced in its INIT; what this side sends is bounded by it.
    peer_batch: usize,
    reassembly: Reassembly,
    /// The key aliases a stock peer declared with DeclareKeyExpr, and the keys they stand for.
    aliases: SlotTable<K, B>,
    /// Every subscription, this side's and the peer's, in the `S` slots the configuration declares. A
    /// received PUSH is delivered only to the keys of this side's, and a Put this side sends must name
    /// one of the peer's.
    subs: SlotTable<S, B>,
    /// How many of `subs` each side holds, so a side's limit is checked without a scan.
    local_n: usize,
    remote_n: usize,
    /// The liveliness tokens of both sides, in the `T` slots the configuration declares; this side's carry
    /// the `LOCAL` tag. The first release declares none.
    tokens: SlotTable<T, B>,
    local_tokens: usize,
    remote_tokens: usize,
}

/// The first release's session.
pub type Session = SessionOf<1, 2, MAX_KEY_BYTES, MAX_EVENTS>;

impl<const K: usize, const S: usize, const B: usize, const E: usize, const T: usize>
    SessionOf<K, S, B, E, T>
{
    /// A session with the first release's parameters, in [`State::Idle`], or
    /// [`SessionError::InvalidConfig`] when the encoder could not announce `config`.
    pub fn new(role: Role, config: &Config<'_>) -> Result<Self, SessionError> {
        Self::with_params(role, config, Params::DEMO)
    }

    /// A session declared by `params`.
    pub fn with_params(
        role: Role,
        config: &Config<'_>,
        params: Params,
    ) -> Result<Self, SessionError> {
        // The storage is exactly what the configuration declares: the peer's aliases, our own subscriptions
        // and the peer's, the key length and the events a batch yields. Smaller refuses what the limits
        // promise and larger leaves a bound that only the array enforces. A side that may declare none
        // cannot be a subscriber, so `local` is at least 1.
        if params.bounds.key != B
            || params.events != E
            || params.aliases != K
            || params.local < 1
            || params.per_side.checked_add(params.local) != Some(S)
            || params.tokens.checked_mul(2) != Some(T)
            // A Client only connects: it has no INIT_ACK to send and no cookie to hold.
            || (role == Role::Listener && params.whatami == WhatAmI::Client)
        {
            return Err(SessionError::InvalidConfig);
        }
        let mut scratch = [0u8; 2 * MAX_BATCH_BYTES];
        encode::init_syn(&mut scratch, config.zid, params.announced)
            .map_err(|_| SessionError::InvalidConfig)?;
        encode::open_ack(&mut scratch, config.lease_ms, config.initial_sn)
            .map_err(|_| SessionError::InvalidConfig)?;
        let mut zid = [0u8; ZID_BYTES];
        let mut cookie = [0u8; MAX_COOKIE_BYTES];
        let mut cookie_len = 0;
        zid.get_mut(..config.zid.len())
            .ok_or(SessionError::InvalidConfig)?
            .copy_from_slice(config.zid);
        if role == Role::Listener {
            encode::init_ack(&mut scratch, config.zid, params.announced, config.cookie)
                .map_err(|_| SessionError::InvalidConfig)?;
            cookie
                .get_mut(..config.cookie.len())
                .ok_or(SessionError::InvalidConfig)?
                .copy_from_slice(config.cookie);
            cookie_len = config.cookie.len();
        }
        Ok(Self {
            role,
            state: State::Idle,
            params,
            zid,
            zid_len: config.zid.len(),
            lease_ms: config.lease_ms,
            peer_lease_ms: 0,
            tx_sn: config.initial_sn,
            rx_sn: 0,
            cookie,
            cookie_len,
            last_rx_ms: 0,
            last_tx_ms: 0,
            now_ms: 0,
            peer_batch: usize::from(u16::MAX),
            reassembly: Reassembly::new(params.timeout_ms, params.message_limit),
            aliases: SlotTable::new(),
            subs: SlotTable::new(),
            local_n: 0,
            remote_n: 0,
            tokens: SlotTable::new(),
            local_tokens: 0,
            remote_tokens: 0,
        })
    }

    pub const fn role(&self) -> Role {
        self.role
    }

    pub const fn state(&self) -> State {
        self.state
    }

    pub const fn is_open(&self) -> bool {
        matches!(self.state, State::Open)
    }

    pub const fn params(&self) -> &Params {
        &self.params
    }

    /// The sequence number the next reliable FRAME this side sends carries.
    pub const fn next_tx_sn(&self) -> u32 {
        self.tx_sn
    }

    /// The sequence number the next received reliable FRAME must carry; meaningful once open.
    pub const fn expected_rx_sn(&self) -> u32 {
        self.rx_sn
    }

    /// The lease the peer announced, 0 until the handshake completes.
    pub const fn peer_lease_ms(&self) -> u64 {
        self.peer_lease_ms
    }

    /// The batch the peer announced, 65535 until its INIT arrives or when it omitted the size.
    pub const fn peer_batch(&self) -> usize {
        self.peer_batch
    }

    /// The longest batch body this side sends: the smaller of its own batch and the peer's, less the
    /// stream length. The peer accepts no more, and this side's send storage holds no more.
    pub fn send_body_max(&self) -> usize {
        self.params
            .bounds
            .batch
            .min(self.peer_batch.saturating_sub(STREAM_LENGTH_BYTES))
    }

    /// Whether a reassembly is in progress.
    pub const fn reassembling(&self) -> bool {
        self.reassembly.is_open()
    }

    /// The key aliases the peer declared.
    pub const fn aliases(&self) -> usize {
        self.aliases.len()
    }

    /// The subscribers held, of both sides.
    pub const fn subscribers(&self) -> usize {
        self.local_n + self.remote_n
    }

    /// The liveliness tokens this side declared and the peer's.
    pub const fn tokens(&self) -> (usize, usize) {
        (self.local_tokens, self.remote_tokens)
    }

    /// The key of the peer's token `id`, if it holds one under that id.
    pub fn peer_token_key(&self, id: u32) -> Option<&str> {
        let at = self.tokens.find(u64::from(id))?;
        core::str::from_utf8(self.tokens.get(at)?.1).ok()
    }

    fn first_of(&self, side: u64) -> Option<(u32, &[u8])> {
        let at = self.subs.find_by(|id, _| id & LOCAL == side)?;
        let (id, key) = self.subs.get(at)?;
        Some((id as u32, key))
    }

    /// The id of the subscriber this side declared, if any.
    pub fn subscriber_id(&self) -> Option<u32> {
        self.first_of(LOCAL).map(|(id, _)| id)
    }

    /// The key of the subscriber this side declared, if any.
    pub fn subscriber_key(&self) -> Option<&str> {
        core::str::from_utf8(self.first_of(LOCAL)?.1).ok()
    }

    /// The id of the subscriber the peer declared, if any.
    pub fn peer_subscriber_id(&self) -> Option<u32> {
        self.first_of(0).map(|(id, _)| id)
    }

    /// The key of the subscriber the peer declared, if any.
    pub fn peer_subscriber_key(&self) -> Option<&str> {
        core::str::from_utf8(self.first_of(0)?.1).ok()
    }

    /// The time after which [`tick`](Self::tick) closes the session; `None`
    /// while idle or closed.
    pub fn lease_deadline(&self) -> Option<u64> {
        match self.state {
            State::Idle | State::Closed => None,
            _ => Some(self.last_rx_ms.saturating_add(self.rx_lease_ms())),
        }
    }

    /// The peer's announced lease bounds the silence we tolerate once open; our
    /// own bounds the handshake.
    const fn rx_lease_ms(&self) -> u64 {
        if self.peer_lease_ms == 0 {
            self.lease_ms
        } else {
            self.peer_lease_ms
        }
    }

    fn own_zid(&self) -> Result<&[u8], SessionError> {
        self.zid
            .get(..self.zid_len)
            .ok_or(SessionError::InvalidConfig)
    }

    fn own_cookie(&self) -> Result<&[u8], SessionError> {
        self.cookie
            .get(..self.cookie_len)
            .ok_or(SessionError::InvalidConfig)
    }

    fn shut(&mut self) {
        self.state = State::Closed;
        self.subs.clear();
        self.local_n = 0;
        self.remote_n = 0;
        self.tokens.clear();
        self.local_tokens = 0;
        self.remote_tokens = 0;
        self.aliases.clear();
        self.reassembly.release();
    }

    /// Stamps a batch this side sent, which restarts the keep-alive cadence.
    fn sent_now(&mut self, now_ms: u64) {
        self.last_tx_ms = now_ms;
    }

    /// Tells the session a batch reached the wire at `now_ms`, which restarts the keep-alive
    /// cadence from that moment. A call that builds a frame has no clock and stamps the latest time
    /// the session was given, which can be earlier than the flush; the link that owns the send slot
    /// knows the real time.
    pub fn note_sent(&mut self, now_ms: u64) {
        self.now_ms = self.now_ms.max(now_ms);
        self.last_tx_ms = self.last_tx_ms.max(now_ms);
    }

    /// Connector only: writes INIT_SYN and starts waiting for INIT_ACK.
    pub fn connect<'a>(
        &mut self,
        now_ms: u64,
        out: &mut [u8],
    ) -> Result<Outcome<'a, E>, SessionError> {
        if self.role != Role::Connector || self.state != State::Idle {
            return Err(SessionError::UnexpectedMessage);
        }
        let sent = encode::init_syn_as(
            out,
            self.own_zid()?,
            self.params.announced,
            self.params.whatami,
        )?;
        self.state = State::AwaitInitAck;
        self.last_rx_ms = now_ms;
        self.last_tx_ms = now_ms;
        self.now_ms = now_ms;
        Ok(Outcome::sending(sent))
    }

    /// Decodes `batch` (a body without its stream prefix) and applies it. A session that reassembles
    /// has no storage here, so a fragment is refused as out of memory; see
    /// [`on_batch_with`](Self::on_batch_with).
    pub fn on_batch<'a>(
        &mut self,
        batch: &'a [u8],
        now_ms: u64,
        out: &mut [u8],
    ) -> Result<Outcome<'a, E>, SessionError> {
        self.on_batch_with(batch, now_ms, out, &mut [])
    }

    /// Decodes `batch` and applies it. `cell` is the storage a fragmented message is joined into; the
    /// caller keeps lending the same cell until a message completes, and the sample it yields is the
    /// `SampleStored` range of it.
    pub fn on_batch_with<'a>(
        &mut self,
        batch: &'a [u8],
        now_ms: u64,
        out: &mut [u8],
        cell: &mut [u8],
    ) -> Result<Outcome<'a, E>, SessionError> {
        if self.state == State::Closed {
            return Err(SessionError::Closed);
        }
        if self.params.fragments && batch.first().copied().is_some_and(is_fragment) {
            let outcome = self.on_fragment(batch, now_ms, cell)?;
            self.last_rx_ms = now_ms;
            self.now_ms = now_ms;
            return Ok(outcome);
        }
        let message = decode_batch_admitting(batch, &self.params.bounds, self.params.admit)?;
        self.on_message(message, now_ms, out)
    }

    /// What a received batch can raise, judged without applying it so a link can wait until its queue
    /// and heap have room: the most notices, and how many of them are samples. A batch the decoder
    /// refuses raises none, and one that raises more than the session's events can hold is reported at
    /// the cap, so the session, not the link, refuses it and names the cause.
    pub fn events_needed(&self, batch: &[u8]) -> (usize, usize) {
        if self.params.fragments && batch.first().copied().is_some_and(is_fragment) {
            let last = batch.first().is_some_and(|header| header & 0x40 == 0);
            return (usize::from(last), usize::from(last));
        }
        match decode_batch_admitting(batch, &self.params.bounds, self.params.admit) {
            Ok(Message::Frame(frame)) => {
                let mut events = 0;
                let mut samples = 0;
                for network in frame.messages() {
                    match network {
                        Network::PushPut { .. } | Network::PushPutAlias { .. } => {
                            events += 1;
                            samples += 1;
                        }
                        Network::DeclareSubscriber { .. }
                        | Network::DeclareSubscriberAlias { .. }
                        | Network::UndeclareSubscriber { .. }
                        | Network::UndeclareSubscriberById { .. }
                        | Network::DeclareToken { .. }
                        | Network::UndeclareToken { .. } => events += 1,
                        _ => {}
                    }
                }
                (events.min(E), samples.min(E))
            }
            Ok(Message::OpenSyn { .. } | Message::OpenAck { .. } | Message::Close { .. }) => (1, 0),
            _ => (0, 0),
        }
    }

    /// Applies one decoded message. An accepted message refreshes the lease.
    pub fn on_message<'a>(
        &mut self,
        message: Message<'a>,
        now_ms: u64,
        out: &mut [u8],
    ) -> Result<Outcome<'a, E>, SessionError> {
        if self.state == State::Closed {
            return Err(SessionError::Closed);
        }
        let outcome = match message {
            Message::InitSyn { batch_size, .. } => self.on_init_syn(batch_size, out)?,
            // The decoder returns this only where clients are admitted; a caller that hands one in directly
            // meets the same rule.
            Message::InitSynClient { batch_size, .. } if self.params.admit.clients => {
                self.on_init_syn(batch_size, out)?
            }
            Message::InitSynClient { .. } => {
                return Err(SessionError::Decode(Refusal::UnsupportedWhatami));
            }
            Message::InitAck {
                cookie, batch_size, ..
            } => self.on_init_ack(cookie, batch_size, out)?,
            Message::OpenSyn {
                lease_ms,
                initial_sn,
                cookie,
            } => self.on_open_syn(lease_ms, initial_sn, cookie, out)?,
            Message::OpenAck {
                lease_ms,
                initial_sn,
            } => self.on_open_ack(lease_ms, initial_sn)?,
            Message::Close { reason, .. } => self.on_close(reason)?,
            Message::KeepAlive => self.on_keep_alive()?,
            Message::Frame(frame) => self.on_frame(frame, out)?,
        };
        self.last_rx_ms = now_ms;
        self.now_ms = now_ms;
        if outcome.sent != 0 {
            self.sent_now(now_ms);
        }
        Ok(outcome)
    }

    fn on_init_syn<'a>(
        &mut self,
        batch_size: u16,
        out: &mut [u8],
    ) -> Result<Outcome<'a, E>, SessionError> {
        if self.role != Role::Listener || self.state != State::Idle {
            return Err(SessionError::UnexpectedMessage);
        }
        let sent = encode::init_ack(
            out,
            self.own_zid()?,
            self.params.announced,
            self.own_cookie()?,
        )?;
        // The reply is a batch and cannot be fragmented: the peer must have said it accepts it, stream
        // length included.
        if sent + STREAM_LENGTH_BYTES > usize::from(batch_size) {
            return Err(SessionError::Decode(Refusal::LengthExceedsBatch));
        }
        self.peer_batch = usize::from(batch_size);
        self.state = State::AwaitOpenSyn;
        Ok(Outcome::sending(sent))
    }

    fn on_init_ack<'a>(
        &mut self,
        cookie: &[u8],
        batch_size: u16,
        out: &mut [u8],
    ) -> Result<Outcome<'a, E>, SessionError> {
        if self.role != Role::Connector || self.state != State::AwaitInitAck {
            return Err(SessionError::UnexpectedMessage);
        }
        let slot = self
            .cookie
            .get_mut(..cookie.len())
            .ok_or(SessionError::Decode(Refusal::OverBound))?;
        let sent = encode::open_syn(out, self.lease_ms, self.tx_sn, cookie)?;
        if sent + STREAM_LENGTH_BYTES > usize::from(batch_size) {
            return Err(SessionError::Decode(Refusal::LengthExceedsBatch));
        }
        slot.copy_from_slice(cookie);
        self.cookie_len = cookie.len();
        self.peer_batch = usize::from(batch_size);
        self.state = State::AwaitOpenAck;
        Ok(Outcome::sending(sent))
    }

    fn on_open_syn<'a>(
        &mut self,
        lease_ms: u64,
        initial_sn: u32,
        cookie: &[u8],
        out: &mut [u8],
    ) -> Result<Outcome<'a, E>, SessionError> {
        if self.role != Role::Listener || self.state != State::AwaitOpenSyn {
            return Err(SessionError::UnexpectedMessage);
        }
        if !same(cookie, self.own_cookie()?) {
            return Err(SessionError::CookieMismatch);
        }
        let sent = encode::open_ack(out, self.lease_ms, self.tx_sn)?;
        // The reply cannot be fragmented either: it must fit the batch the peer announced in its INIT.
        if sent + STREAM_LENGTH_BYTES > self.peer_batch {
            return Err(SessionError::Decode(Refusal::LengthExceedsBatch));
        }
        self.peer_lease_ms = lease_ms;
        self.rx_sn = initial_sn;
        self.state = State::Open;
        Ok(Outcome::sending(sent).with(Event::HandshakeComplete))
    }

    fn on_open_ack<'a>(
        &mut self,
        lease_ms: u64,
        initial_sn: u32,
    ) -> Result<Outcome<'a, E>, SessionError> {
        if self.role != Role::Connector || self.state != State::AwaitOpenAck {
            return Err(SessionError::UnexpectedMessage);
        }
        self.peer_lease_ms = lease_ms;
        self.rx_sn = initial_sn;
        self.state = State::Open;
        Ok(Outcome::nothing().with(Event::HandshakeComplete))
    }

    /// Traffic that renews the lease, and nothing else. Before OPEN it would refresh a handshake
    /// that has not finished, so it is refused there and the session is left as it was.
    fn on_keep_alive<'a>(&mut self) -> Result<Outcome<'a, E>, SessionError> {
        if self.state != State::Open {
            return Err(SessionError::UnexpectedMessage);
        }
        Ok(Outcome::nothing())
    }

    fn on_close<'a>(&mut self, reason: u8) -> Result<Outcome<'a, E>, SessionError> {
        if self.state == State::Idle {
            return Err(SessionError::UnexpectedMessage);
        }
        self.shut();
        Ok(Outcome::nothing().with(Event::Closed { reason }))
    }

    /// Takes a slot for a subscriber the peer declared. A peer that holds as many as the configuration
    /// declares, or declares an id it already holds, is at the limit.
    fn take_remote(&mut self, id: u64, key: &[u8]) -> Result<usize, SessionError> {
        if self.remote_n >= self.params.per_side || self.subs.find(id).is_some() {
            return Err(SessionError::SubscriberLimit);
        }
        let at = self
            .subs
            .insert(id, key)
            .map_err(|error| table_error(error, SessionError::SubscriberLimit))?;
        self.remote_n += 1;
        Ok(at)
    }

    /// A frame is applied whole or not at all: every table change it makes is journaled and undone if a
    /// later message in it is refused, and the sequence number commits only after all were accepted.
    fn on_frame<'a>(
        &mut self,
        frame: Frame<'a>,
        out: &mut [u8],
    ) -> Result<Outcome<'a, E>, SessionError> {
        if self.state != State::Open {
            return Err(SessionError::UnexpectedMessage);
        }
        if self.reassembly.is_open() {
            self.reassembly.release();
            return Err(SessionError::UnexpectedMessage);
        }
        if frame.sn != self.rx_sn {
            return Err(SessionError::SequenceMismatch);
        }
        let mut journal = [None; JOURNAL];
        let mut used = 0;
        let mut events = Events::empty();
        let mut asked = None;
        // The answer to an INTEREST is built last, so a frame whose answer does not fit is refused whole.
        let applied = self
            .apply_frame(&frame, &mut journal, &mut used, &mut events, &mut asked)
            .and_then(|()| match asked {
                Some((id, InterestMode::Current | InterestMode::CurrentFuture)) => {
                    self.answer_interest(id, out)
                }
                _ => Ok(0),
            });
        match applied {
            Ok(sent) => {
                for change in journal.iter().take(used).flatten() {
                    match *change {
                        Change::Unsubscribed(at) => self.subs.settle(at),
                        Change::TokenDropped(at) => self.tokens.settle(at),
                        _ => {}
                    }
                }
                self.rx_sn = self.rx_sn.wrapping_add(1);
                Ok(Outcome { sent, events })
            }
            Err(error) => {
                for change in journal.iter().take(used).rev().flatten() {
                    match *change {
                        Change::Alias(at) => self.aliases.remove(at),
                        Change::Subscribed(at) => {
                            self.subs.remove(at);
                            self.remote_n -= 1;
                        }
                        Change::Unsubscribed(at) => {
                            self.subs.restore(at);
                            self.remote_n += 1;
                        }
                        Change::TokenHeld(at) => {
                            self.tokens.remove(at);
                            self.remote_tokens -= 1;
                        }
                        Change::TokenDropped(at) => {
                            self.tokens.restore(at);
                            self.remote_tokens += 1;
                        }
                    }
                }
                Err(error)
            }
        }
    }

    fn apply_frame<'a>(
        &mut self,
        frame: &Frame<'a>,
        journal: &mut [Option<Change>; JOURNAL],
        used: &mut usize,
        events: &mut Events<'a, E>,
        asked: &mut Option<(u32, InterestMode)>,
    ) -> Result<(), SessionError> {
        // Room in the journal is claimed before a table is changed, so a frame that could not be undone
        // is refused before it does anything.
        fn room(used: &usize) -> Result<(), SessionError> {
            if *used < JOURNAL {
                Ok(())
            } else {
                Err(SessionError::TooManyMessages)
            }
        }
        fn note(journal: &mut [Option<Change>; JOURNAL], used: &mut usize, change: Change) {
            if let Some(slot) = journal.get_mut(*used) {
                *slot = Some(change);
                *used += 1;
            }
        }
        for network in frame.messages() {
            match network {
                Network::DeclareSubscriber { id, key, .. } => {
                    room(used)?;
                    let at = self.take_remote(u64::from(id), key.as_bytes())?;
                    note(journal, used, Change::Subscribed(at));
                    events.push(Event::SubscriberDeclared { id })?;
                }
                Network::DeclareSubscriberAlias {
                    id,
                    mapping,
                    alias: named,
                } => {
                    room(used)?;
                    let held = resolve(&self.aliases, named, mapping)?;
                    let mut copy = [0u8; B];
                    let key = copy
                        .get_mut(..held.len())
                        .ok_or(SessionError::Decode(Refusal::OverBound))?;
                    key.copy_from_slice(held);
                    let at = self.take_remote(u64::from(id), key)?;
                    note(journal, used, Change::Subscribed(at));
                    events.push(Event::SubscriberDeclared { id })?;
                }
                Network::UndeclareSubscriber { id, key, .. } => {
                    room(used)?;
                    let at = self
                        .subs
                        .find(u64::from(id))
                        .filter(|&at| {
                            self.subs
                                .get(at)
                                .is_some_and(|(_, held)| held == key.as_bytes())
                        })
                        .ok_or(SessionError::UnknownSubscriber)?;
                    self.subs.defer_remove(at);
                    self.remote_n -= 1;
                    note(journal, used, Change::Unsubscribed(at));
                    events.push(Event::SubscriberUndeclared { id })?;
                }
                Network::UndeclareSubscriberById { id } => {
                    room(used)?;
                    let at = self
                        .subs
                        .find(u64::from(id))
                        .ok_or(SessionError::UnknownSubscriber)?;
                    self.subs.defer_remove(at);
                    self.remote_n -= 1;
                    note(journal, used, Change::Unsubscribed(at));
                    events.push(Event::SubscriberUndeclared { id })?;
                }
                Network::PushPut {
                    key,
                    attachment,
                    payload,
                    ..
                } => deliver(&self.subs, key.as_bytes(), attachment, payload, events)?,
                Network::PushPutAlias {
                    mapping,
                    alias: named,
                    attachment,
                    payload,
                } => {
                    let held = resolve(&self.aliases, named, mapping)?;
                    deliver(&self.subs, held, attachment, payload, events)?;
                }
                Network::DeclareKeyExpr { id, key } => {
                    // The same id again is a redeclaration whether or not it names the same key; a
                    // new id with every slot taken is over the bound.
                    if self.aliases.find(u64::from(id)).is_some() {
                        return Err(SessionError::Decode(Refusal::InvalidKeyexpr));
                    }
                    room(used)?;
                    let at =
                        self.aliases
                            .insert(u64::from(id), key.as_bytes())
                            .map_err(|error| {
                                table_error(error, SessionError::Decode(Refusal::OverBound))
                            })?;
                    note(journal, used, Change::Alias(at));
                }
                Network::DeclareToken { id, key, .. } => {
                    room(used)?;
                    if self.remote_tokens >= self.params.tokens
                        || self.tokens.find(u64::from(id)).is_some()
                    {
                        return Err(SessionError::TokenLimit);
                    }
                    let at = self
                        .tokens
                        .insert(u64::from(id), key.as_bytes())
                        .map_err(|error| table_error(error, SessionError::TokenLimit))?;
                    self.remote_tokens += 1;
                    note(journal, used, Change::TokenHeld(at));
                    events.push(Event::TokenDeclared { id })?;
                }
                Network::UndeclareToken { id, key } => {
                    room(used)?;
                    let at = self
                        .tokens
                        .find(u64::from(id))
                        .filter(|&at| {
                            key.is_none_or(|key| {
                                self.tokens
                                    .get(at)
                                    .is_some_and(|(_, held)| held == key.as_bytes())
                            })
                        })
                        .ok_or(SessionError::UnknownToken)?;
                    self.tokens.defer_remove(at);
                    self.remote_tokens -= 1;
                    note(journal, used, Change::TokenDropped(at));
                    events.push(Event::TokenUndeclared { id })?;
                }
                Network::Interest { id, mode } => {
                    // One answer is written for one frame, so a second INTEREST in it is refused.
                    if asked.replace((id, mode)).is_some() {
                        return Err(SessionError::TooManyMessages);
                    }
                }
                Network::Oam | Network::DeclareFinal => {}
            }
        }
        Ok(())
    }

    /// One FRAGMENT of a message: joined into `cell`, and when the last arrives the message is read as
    /// a Put and held to what a whole-frame Put is held to. A refusal at any point frees the cell and
    /// leaves the session's sequence number where it was.
    fn on_fragment<'a>(
        &mut self,
        batch: &[u8],
        now_ms: u64,
        cell: &mut [u8],
    ) -> Result<Outcome<'a, E>, SessionError> {
        if self.state != State::Open {
            return Err(SessionError::UnexpectedMessage);
        }
        let fragment = match decode_fragment(batch, Some(usize::from(self.params.announced))) {
            Ok(fragment) => fragment,
            Err(error) => {
                self.reassembly.release();
                return Err(error.into());
            }
        };
        let progress = self
            .reassembly
            .accept(&fragment, cell, self.rx_sn, now_ms)?;
        if progress == Progress::Open {
            return Ok(Outcome::nothing());
        }
        let (message, next) = self.reassembly.finish(cell)?;
        let subs = &self.subs;
        let subscribed = |key: &[u8]| subscribed_to(subs, key);
        let rules = PutRules {
            max_key: self.params.bounds.key,
            max_payload: self.params.bounds.payload as u64,
            aliases: Some(&self.aliases),
            subscribed: &subscribed,
        };
        let view = decode_put(message, &rules)?;
        let offset = (view.payload.as_ptr() as usize).saturating_sub(message.as_ptr() as usize);
        let event = Event::SampleStored {
            sequence: view.attachment.sequence,
            timestamp: view.attachment.timestamp,
            offset,
            len: view.payload.len(),
        };
        self.rx_sn = next;
        Ok(Outcome::nothing().with(event))
    }

    /// Closes the session with a CLOSE batch once `now_ms` is past the lease deadline. An open
    /// session that has sent nothing for a quarter of its own announced lease writes a KEEP_ALIVE; before
    /// OPEN, or while the lent storage cannot take one, it only accepts and does nothing.
    pub fn tick<'a>(
        &mut self,
        now_ms: u64,
        out: &mut [u8],
    ) -> Result<Outcome<'a, E>, SessionError> {
        let expired = self.expire(now_ms, out)?;
        if expired.sent != 0 {
            self.now_ms = self.now_ms.max(now_ms);
            return Ok(expired);
        }
        if self.state == State::Open && now_ms >= self.keep_alive_due() {
            let sent = encode::keep_alive(out)?;
            self.now_ms = self.now_ms.max(now_ms);
            self.sent_now(now_ms);
            return Ok(Outcome::sending(sent));
        }
        self.now_ms = self.now_ms.max(now_ms);
        Ok(Outcome::nothing())
    }

    /// The expiry half of [`tick`](Self::tick): closes the session once `now_ms` is past the
    /// lease deadline and never writes a KEEP_ALIVE. A link whose single send slot is occupied
    /// calls this, so a keep-alive cannot collide with the batch waiting there.
    pub fn tick_lease<'a>(
        &mut self,
        now_ms: u64,
        out: &mut [u8],
    ) -> Result<Outcome<'a, E>, SessionError> {
        let outcome = self.expire(now_ms, out)?;
        self.now_ms = self.now_ms.max(now_ms);
        Ok(outcome)
    }

    /// The expiry check without the clock: a refused call must leave the session as it was, so
    /// the callers advance `now_ms` only after the whole operation has succeeded.
    fn expire<'a>(&mut self, now_ms: u64, out: &mut [u8]) -> Result<Outcome<'a, E>, SessionError> {
        // A run whose last fragment never came is refused once its deadline has passed and its storage is
        // released; the session itself stays open.
        if self.reassembly.expired(now_ms) {
            self.reassembly.release();
            return Err(FragmentError::ReassemblyTimeout.into());
        }
        match self.lease_deadline() {
            Some(deadline) if now_ms > deadline => {
                let sent = encode::close(out, CLOSE_EXPIRED, true)?;
                self.shut();
                Ok(Outcome::sending(sent).with(Event::Closed {
                    reason: CLOSE_EXPIRED,
                }))
            }
            _ => Ok(Outcome::nothing()),
        }
    }

    /// When the next KEEP_ALIVE is due: a quarter of the lease this side announced after it last
    /// sent. The peer closes after one of that lease without hearing from us, so our own lease
    /// sets the cadence, not the one the peer announced. A lease under four milliseconds still
    /// spaces keep-alives a millisecond apart, so a pump never queues a second one in the instant
    /// of the first.
    pub fn keep_alive_due(&self) -> u64 {
        self.last_tx_ms.saturating_add((self.lease_ms / 4).max(1))
    }

    /// Closes the session locally with a CLOSE batch carrying `reason`.
    pub fn close<'a>(
        &mut self,
        reason: u8,
        out: &mut [u8],
    ) -> Result<Outcome<'a, E>, SessionError> {
        if self.state == State::Closed {
            return Err(SessionError::Closed);
        }
        let sent = encode::close(out, reason, true)?;
        self.shut();
        Ok(Outcome::sending(sent).with(Event::Closed { reason }))
    }

    /// The bounds this side writes under: its own, with the batch the smaller of its own and the peer's.
    fn send_bounds(&self) -> Bounds {
        Bounds {
            batch: self.send_body_max(),
            ..self.params.bounds
        }
    }

    /// Builds one reliable FRAME with the next sequence number; the number is
    /// spent only when the frame was built.
    fn send_frame<'a>(
        &mut self,
        out: &mut [u8],
        build: impl FnOnce(&mut FrameEncoder<'_>) -> Result<(), EncodeError>,
    ) -> Result<Outcome<'a, E>, SessionError> {
        if self.state != State::Open {
            return Err(SessionError::NotOpen);
        }
        let bounds = self.send_bounds();
        let mut frame = FrameEncoder::with_bounds(out, self.tx_sn, bounds)?;
        build(&mut frame)?;
        let sent = frame.finish()?;
        self.tx_sn = self.tx_sn.wrapping_add(1);
        self.sent_now(self.now_ms);
        Ok(Outcome::sending(sent))
    }

    /// Writes a FRAME declaring this side's subscriber on `key`. A full key expression travels with
    /// the sender mapping, as the upstream encoder writes it.
    pub fn send_declare_subscriber<'a>(
        &mut self,
        id: u32,
        key: &str,
        out: &mut [u8],
    ) -> Result<Outcome<'a, E>, SessionError> {
        if self.local_n >= self.params.local || self.subs.find(LOCAL | u64::from(id)).is_some() {
            return Err(SessionError::SubscriberLimit);
        }
        let outcome = self.send_frame(out, |frame| {
            frame.declare_subscriber(id, Mapping::Sender, key)
        })?;
        self.subs
            .insert(LOCAL | u64::from(id), key.as_bytes())
            .map_err(|error| table_error(error, SessionError::SubscriberLimit))?;
        self.local_n += 1;
        Ok(outcome)
    }

    /// Writes a FRAME undeclaring this side's subscriber `id` on `key`.
    pub fn send_undeclare_subscriber<'a>(
        &mut self,
        id: u32,
        key: &str,
        out: &mut [u8],
    ) -> Result<Outcome<'a, E>, SessionError> {
        let at = self
            .subs
            .find(LOCAL | u64::from(id))
            .filter(|&at| {
                self.subs
                    .get(at)
                    .is_some_and(|(_, held)| held == key.as_bytes())
            })
            .ok_or(SessionError::UnknownSubscriber)?;
        let outcome = self.send_frame(out, |frame| {
            frame.undeclare_subscriber(id, Mapping::Sender, key)
        })?;
        self.subs.remove(at);
        self.local_n -= 1;
        Ok(outcome)
    }

    /// The token of this side with the smallest id above `after`, so an answer lists tokens in id order.
    fn next_local_token(&self, after: Option<u64>) -> Option<(u64, &[u8])> {
        (0..T)
            .filter_map(|index| self.tokens.get(index))
            .filter(|&(id, _)| id & LOCAL != 0 && after.is_none_or(|last| id > last))
            .min_by_key(|&(id, _)| id)
    }

    /// Writes the frame that answers INTEREST `interest`: this side's tokens, each carrying the interest id,
    /// then the DeclareFinal. Returns the batch length.
    fn answer_interest(&mut self, interest: u32, out: &mut [u8]) -> Result<usize, SessionError> {
        let mut frame = FrameEncoder::with_bounds(out, self.tx_sn, self.send_bounds())?;
        let mut last = None;
        while let Some((id, key)) = self.next_local_token(last) {
            let key = core::str::from_utf8(key).map_err(|_| SessionError::Decode(Refusal::InvalidKeyexpr))?;
            frame.declare_token((id & !LOCAL) as u32, Mapping::Sender, key, Some(interest))?;
            last = Some(id);
        }
        frame.declare_final(interest)?;
        let sent = frame.finish()?;
        self.tx_sn = self.tx_sn.wrapping_add(1);
        Ok(sent)
    }

    /// Writes a FRAME declaring this side's liveliness token `id` on `key`.
    pub fn send_declare_token<'a>(
        &mut self,
        id: u32,
        key: &str,
        out: &mut [u8],
    ) -> Result<Outcome<'a, E>, SessionError> {
        if self.local_tokens >= self.params.tokens
            || self.tokens.find(LOCAL | u64::from(id)).is_some()
        {
            return Err(SessionError::TokenLimit);
        }
        let outcome = self.send_frame(out, |frame| {
            frame.declare_token(id, Mapping::Sender, key, None)
        })?;
        self.tokens
            .insert(LOCAL | u64::from(id), key.as_bytes())
            .map_err(|error| table_error(error, SessionError::TokenLimit))?;
        self.local_tokens += 1;
        Ok(outcome)
    }

    /// Writes a FRAME undeclaring this side's token `id` on `key`.
    pub fn send_undeclare_token<'a>(
        &mut self,
        id: u32,
        key: &str,
        out: &mut [u8],
    ) -> Result<Outcome<'a, E>, SessionError> {
        let at = self
            .tokens
            .find(LOCAL | u64::from(id))
            .filter(|&at| {
                self.tokens
                    .get(at)
                    .is_some_and(|(_, held)| held == key.as_bytes())
            })
            .ok_or(SessionError::UnknownToken)?;
        let outcome = self.send_frame(out, |frame| {
            frame.undeclare_token(id, Mapping::Sender, key)
        })?;
        self.tokens.remove(at);
        self.local_tokens -= 1;
        Ok(outcome)
    }

    /// Writes a FRAME asking the peer for the tokens it holds. The session keeps no state for it: the
    /// peer's answer is an ordinary frame of token declarations and a DeclareFinal.
    pub fn send_interest<'a>(
        &mut self,
        id: u32,
        mode: InterestMode,
        out: &mut [u8],
    ) -> Result<Outcome<'a, E>, SessionError> {
        self.send_frame(out, |frame| frame.interest(id, mode))
    }

    /// Whether the peer declared a subscriber on `key`, which a Put must name.
    fn check_put(
        &self,
        key: &str,
        attachment: &[u8],
        payload_len: usize,
    ) -> Result<(), SessionError> {
        if self
            .subs
            .find_by(|id, held| id & LOCAL == 0 && held == key.as_bytes())
            .is_none()
        {
            return Err(SessionError::UndeclaredKey);
        }
        encode::validate_put(key, attachment, payload_len, &self.params.bounds)?;
        Ok(())
    }

    /// Whether a Put of `payload_len` bytes under `key` travels in one FRAME at the next sequence number.
    pub fn put_fits_one_frame(&self, key: &str, attachment: &[u8], payload_len: usize) -> bool {
        let message = PutMessage::new(key.as_bytes(), attachment, &[]);
        let size =
            Source::len(&message) - 1 + super::limits::leb_bytes(payload_len as u64) + payload_len;
        fits_one_frame(size, self.send_body_max() + STREAM_LENGTH_BYTES, self.tx_sn)
    }

    /// Writes a FRAME carrying a Put to a key the peer declared; `attachment` is from [`encode::attachment`].
    /// A Put that does not fit one frame is refused as over the bound in a session that cannot
    /// fragment, and as [`SessionError::NeedsFragments`] in one that can.
    pub fn send_put<'a>(
        &mut self,
        key: &str,
        attachment: &[u8],
        payload: &[u8],
        out: &mut [u8],
    ) -> Result<Outcome<'a, E>, SessionError> {
        self.check_put(key, attachment, payload.len())?;
        if self.state == State::Open && !self.put_fits_one_frame(key, attachment, payload.len()) {
            return Err(if self.params.fragments {
                SessionError::NeedsFragments
            } else {
                SessionError::Decode(Refusal::OverBound)
            });
        }
        self.send_frame(out, |frame| {
            frame.push_put(Mapping::Sender, key, attachment, payload)
        })
    }

    /// Writes the next FRAGMENT of a Put that does not fit one frame, starting at byte `at` of the
    /// message (0 for the first) and returning the position to resume from, or `None` once the whole
    /// message has been written. The caller passes the same key, attachment and payload throughout.
    pub fn send_put_fragment<'a>(
        &mut self,
        key: &str,
        attachment: &[u8],
        payload: &[u8],
        at: usize,
        out: &mut [u8],
    ) -> Result<(Outcome<'a, E>, Option<usize>), SessionError> {
        if self.state != State::Open {
            return Err(SessionError::NotOpen);
        }
        if !self.params.fragments {
            return Err(SessionError::Decode(Refusal::OverBound));
        }
        if at == 0 {
            self.check_put(key, attachment, payload.len())?;
        }
        let message = PutMessage::new(key.as_bytes(), attachment, payload);
        let mut splitter = Splitter::resume(
            message,
            self.send_body_max() + STREAM_LENGTH_BYTES,
            at,
            self.tx_sn,
        )?;
        let Some(sent) = splitter.next_body(out)? else {
            return Ok((Outcome::nothing(), None));
        };
        self.tx_sn = splitter.next_sn();
        self.sent_now(self.now_ms);
        let next = (!splitter.done()).then(|| splitter.position());
        Ok((Outcome::sending(sent), next))
    }
}
