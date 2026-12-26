//! Zenoh Profile 0: the bounded wire subset of one static peer link.
//!
//! The decoder admits the messages `contracts/rpi5-ros2-demo/v2` lists:
//! INIT and OPEN handshakes for wire version 0x09 in peer mode, reliable FRAME
//! batches carrying DECLARE_SUBSCRIBER, UNDECLARE_SUBSCRIBER and PUSH with a Put
//! body, and CLOSE. A stock eclipse-zenoh 1.0 peer adds, and only for the plain demo topic:
//! the optional QoS extension where one was seen on the wire, KEEP_ALIVE, an OAM and a
//! DeclareFinal that are accepted and ignored, and one key-expression alias declared once with
//! DeclareKeyExpr. Everything else is refused with a class from
//! `contracts/zenoh-profile/v1`, never tolerated. Every length is checked
//! against its bound before any byte is taken, nothing allocates, and decoded
//! values borrow from the input batch.
//!
//! A frame is validated in full by [`decode_batch`]; iterating its network
//! messages afterwards cannot fail. Session state, leases and the TCP link are
//! the caller's.

#[cfg(test)]
#[path = "zenoh_profile0/tests.rs"]
mod tests;

#[cfg(test)]
#[path = "zenoh_profile0/client_tests.rs"]
mod client_tests;

#[cfg(test)]
#[path = "zenoh_profile0/leb64_tests.rs"]
mod leb64_tests;

#[cfg(test)]
#[path = "zenoh_profile0/router_decoder_tests.rs"]
mod router_decoder_tests;
#[cfg(test)]
#[path = "zenoh_profile0/router_role_tests.rs"]
mod router_role_tests;
#[cfg(test)]
#[path = "zenoh_profile0/router_session_tests.rs"]
mod router_session_tests;

pub mod encode;
pub mod fragment;
pub mod graph;
pub mod keyexpr;
pub mod lane;
pub mod lane_limits;
pub mod limits;
pub mod priority_queue;
pub mod reassembly;
pub mod session;
pub mod tables;

use slime_proto::zenoh_profile as p;

const ID_INIT: u8 = p::ID_INIT as u8;
const ID_OPEN: u8 = p::ID_OPEN as u8;
const ID_CLOSE: u8 = p::ID_CLOSE as u8;
const ID_KEEP_ALIVE: u8 = p::ID_KEEP_ALIVE as u8;
const ID_FRAME: u8 = p::ID_FRAME as u8;
const ID_PUSH: u8 = p::ID_PUSH as u8;
const ID_DECLARE: u8 = p::ID_DECLARE as u8;
const ID_OAM: u8 = p::ID_OAM as u8;
const ID_D_KEYEXPR: u8 = p::ID_DECLARE_KEYEXPR as u8;
const ID_D_FINAL: u8 = p::ID_DECLARE_FINAL as u8;
const ID_D_SUBSCRIBER: u8 = p::ID_DECLARE_SUBSCRIBER as u8;
const ID_U_SUBSCRIBER: u8 = p::ID_UNDECLARE_SUBSCRIBER as u8;
const ID_D_QUERYABLE: u8 = p::ID_DECLARE_QUERYABLE as u8;
/// The info extension a router reads on a queryable declared complete: its header and its value.
const QUERYABLE_INFO_HEADER: u8 = 0x21;
const QUERYABLE_INFO_COMPLETE: u8 = 0x01;
const ID_U_QUERYABLE: u8 = p::ID_UNDECLARE_QUERYABLE as u8;
const ID_D_TOKEN: u8 = p::ID_DECLARE_TOKEN as u8;
const ID_U_TOKEN: u8 = p::ID_UNDECLARE_TOKEN as u8;
const ID_REQUEST: u8 = p::ID_REQUEST as u8;
const ID_RESPONSE: u8 = p::ID_RESPONSE as u8;
const ID_RESPONSE_FINAL: u8 = p::ID_RESPONSE_FINAL as u8;
const ID_INTEREST: u8 = 25;
/// The options byte of an INTEREST for tokens, and of one restricted to a key: the restricted form adds R, N and M,
/// and may add the key-expressions bit.
const INTEREST_TOKENS: u8 = 0x08;
const INTEREST_TOKENS_RESTRICTED: u8 = 0x78;
const INTEREST_TOKENS_KEYEXPRS_RESTRICTED: u8 = 0x79;
const ID_QUERY: u8 = p::ID_QUERY as u8;
const ID_REPLY: u8 = p::ID_REPLY as u8;
const CONSOLIDATION_LATEST: u8 = p::CONSOLIDATION_LATEST as u8;
const EXT_TIMEOUT: u8 = p::EXT_TIMEOUT as u8;
const EXT_RESPONDER: u8 = p::EXT_RESPONDER as u8;
/// The mandatory target extension of a ROS service request: id 4, a Z64 value, mandatory.
const EXT_TARGET: u8 = 0x34;
/// The target a ROS service request names: `AllComplete`, so a router forwards it only to a queryable declared complete.
const TARGET_ALL_COMPLETE: u32 = 2;
/// The consolidation a ROS service request carries: none.
const CONSOLIDATION_NONE: u8 = 1;
/// The two extensions a ROS service query carries, in this order: the request's body, which another extension follows, and
/// its 33-byte attachment, which ends the chain. Each is a ZBuf.
const EXT_QUERY_BODY: u8 = 0xC3;
const EXT_QUERY_ATTACHMENT: u8 = 0x45;
/// The largest request body the session keeps: the CDR of a service request.
pub const MAX_CALL_BODY_BYTES: usize = 32;
/// The most bytes a ROS service REQUEST holds after its key: the QoS, the target, the timeout and the query with a body of
/// 32 bytes and an attachment of 33. A session with the router role keeps them whole.
pub const MAX_PASSED_ON_BYTES: usize = 96;
/// The QoS and target extensions (2 bytes each), the timeout (a header and up to 5 bytes), the query header and consolidation,
/// then the body and the attachment, each behind a header and a length.
const _: () = assert!(
    2 + 2 + (1 + 5) + 2 + (2 + MAX_CALL_BODY_BYTES) + (2 + MAX_ATTACHMENT_BYTES)
        <= MAX_PASSED_ON_BYTES
);
/// The largest reply payload the session keeps for a ROS service call: the CDR of a service response.
pub const MAX_REPLY_BYTES: usize = 32;
/// The largest parameter string the session keeps of a history query: `_max=3;_anyke` is 13 bytes. It is held in the buffer
/// a service call's body uses, because the session holds one request at a time.
pub const MAX_QUERY_PARAMETER_BYTES: usize = MAX_CALL_BODY_BYTES;
/// The target of a history query: `All`.
const TARGET_ALL: u32 = 1;
/// The "more extensions follow" bit of an extension header.
const EXT_MORE: u8 = 0x80;
/// A responder extension holds a zenoh id of 1 to 16 bytes, its length byte, and an entity id of up to 5.
const RESPONDER_MAX_BYTES: usize = 1 + p::MAX_ZID_BYTES + 5;
const ID_PUT: u8 = p::ID_PUT as u8;
const FLAG_BIT5: u8 = p::FLAG_BIT5 as u8;
const FLAG_BIT6: u8 = p::FLAG_BIT6 as u8;
const FLAG_Z: u8 = p::FLAG_EXTENSIONS as u8;
const ID_MASK: u8 = 0x1F;
const EXT_WIRE_EXPR: u8 = p::EXT_WIRE_EXPR as u8;
const EXT_ATTACHMENT: u8 = p::EXT_ATTACHMENT as u8;
const EXT_QOS_UNIT: u8 = p::EXT_QOS_UNIT as u8;
const EXT_QOS_NETWORK: u8 = p::EXT_QOS_NETWORK as u8;
/// An OAM as a stock peer sends it: a ZBuf body behind a QoS extension.
const OAM_HEADER: u8 = FLAG_Z | FLAG_BIT6 | ID_OAM;
/// The only OAM id seen on the wire, the link-state one.
const OAM_LINK_STATE: u32 = 1;
/// The largest value the network QoS extension carries: priority, congestion and express.
const QOS_NETWORK_MAX: u32 = 0x1F;
const QOS_PRIORITY_MASK: u32 = 0x07;
const QOS_BLOCK: u32 = 0x08;
const QOS_EXPRESS: u32 = 0x10;
/// The priority of a PUSH that states none: `Priority::Data` in eclipse-zenoh 1.0.0.
const QOS_PUSH_PRIORITY: u8 = 5;
const RESOLUTION_RESERVED: u8 = 0xF0;
const PACKED_RESERVED: u8 = 0x0C;
const U_SUBSCRIBER_HEADER: u8 = FLAG_Z | ID_U_SUBSCRIBER;
/// The WireExpr extension inside U_SUBSCRIBER: flags, scope, then the suffix.
const WIRE_EXPR_FLAG_NAMED: u8 = 0x01;
const WIRE_EXPR_FLAG_SENDER: u8 = 0x02;
const WIRE_EXPR_FLAG_MASK: u8 = WIRE_EXPR_FLAG_NAMED | WIRE_EXPR_FLAG_SENDER;
const WIRE_EXPR_HEADER_BYTES: usize = 2;
/// Bytes before the GID-length byte in the attachment: two little-endian `i64`.
const ATTACHMENT_GID_LEN_AT: usize = 16;

pub use p::{
    GID_BYTES, MAX_ATTACHMENT_BYTES, MAX_BATCH_BYTES, MAX_COOKIE_BYTES, MAX_KEY_BYTES,
    MAX_PAYLOAD_BYTES, STREAM_LENGTH_BYTES,
};

/// How large a batch, a key and a payload a link will read or write. The first release's are the
/// constants of `slime_proto::zenoh_profile`; a configured link states its own. A FRAGMENT is not a
/// batch this decoder reads: a heap session recognises it by header first, and a fixed one refuses it
/// here as unsupported.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bounds {
    /// The longest batch body, the stream length not included.
    pub batch: usize,
    /// The longest key, in encoded bytes.
    pub key: usize,
    /// The largest payload of one Put.
    pub payload: usize,
    /// Whether a peer's subscription may name a set of keys with `*` and `**` chunks. Every other
    /// wildcard form, and every wildcard outside a subscription, is refused whatever this says.
    pub wildcards: bool,
}

impl Bounds {
    /// The first release's bounds: a 512-byte batch, a 129-byte key, a 12-byte payload.
    pub const DEMO: Self = Self {
        batch: MAX_BATCH_BYTES,
        key: MAX_KEY_BYTES,
        payload: MAX_PAYLOAD_BYTES,
        wildcards: false,
    };
}

/// Why the decoder refuses input. The vocabulary is `refusalClasses` in the
/// contract; each variant's [`code`](Refusal::code) is that class's code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    EmptyBatch,
    LengthExceedsBatch,
    Truncated,
    TrailingBytes,
    UnsupportedVersion,
    UnsupportedWhatami,
    UnsupportedResolution,
    UnsupportedExtension,
    UnsupportedMessage,
    MalformedMessage,
    OverBound,
    Leb128Overflow,
    Leb128Noncanonical,
    WildcardKeyexpr,
    InvalidKeyexpr,
}

impl Refusal {
    pub const fn code(self) -> u8 {
        match self {
            Self::EmptyBatch => p::REFUSAL_EMPTY_BATCH,
            Self::LengthExceedsBatch => p::REFUSAL_LENGTH_EXCEEDS_BATCH,
            Self::Truncated => p::REFUSAL_TRUNCATED,
            Self::TrailingBytes => p::REFUSAL_TRAILING_BYTES,
            Self::UnsupportedVersion => p::REFUSAL_UNSUPPORTED_VERSION,
            Self::UnsupportedWhatami => p::REFUSAL_UNSUPPORTED_WHATAMI,
            Self::UnsupportedResolution => p::REFUSAL_UNSUPPORTED_RESOLUTION,
            Self::UnsupportedExtension => p::REFUSAL_UNSUPPORTED_EXTENSION,
            Self::UnsupportedMessage => p::REFUSAL_UNSUPPORTED_MESSAGE,
            Self::MalformedMessage => p::REFUSAL_MALFORMED_MESSAGE,
            Self::OverBound => p::REFUSAL_OVER_BOUND,
            Self::Leb128Overflow => p::REFUSAL_LEB128_OVERFLOW,
            Self::Leb128Noncanonical => p::REFUSAL_LEB128_NONCANONICAL,
            Self::WildcardKeyexpr => p::REFUSAL_WILDCARD_KEYEXPR,
            Self::InvalidKeyexpr => p::REFUSAL_INVALID_KEYEXPR,
        }
    }

    /// The class name as the contract spells it.
    pub const fn name(self) -> &'static str {
        match p::refusal_name(self.code()) {
            Some(name) => name,
            None => "unknown",
        }
    }
}

/// Which side's key-expression mapping a wire expression is in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mapping {
    Sender,
    Receiver,
}

impl Mapping {
    const fn from_flag(set: bool) -> Self {
        if set { Self::Sender } else { Self::Receiver }
    }
}

/// What the network QoS extension of a PUSH states: a priority of 0 to 7, whether congestion control
/// is Block rather than Drop, and whether the message is express. `Default` is the value
/// eclipse-zenoh 1.0.0 gives a PUSH, which it writes as no extension at all.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Qos {
    priority: u8,
    block: bool,
    express: bool,
}

impl Qos {
    /// `None` when `priority` is over 7.
    pub const fn new(priority: u8, block: bool, express: bool) -> Option<Self> {
        if priority > QOS_PRIORITY_MASK as u8 {
            None
        } else {
            Some(Self {
                priority,
                block,
                express,
            })
        }
    }

    pub const fn priority(self) -> u8 {
        self.priority
    }

    pub const fn block(self) -> bool {
        self.block
    }

    pub const fn express(self) -> bool {
        self.express
    }

    /// The Z64 the extension carries.
    pub(crate) const fn value(self) -> u32 {
        self.priority as u32
            | if self.block { QOS_BLOCK } else { 0 }
            | if self.express { QOS_EXPRESS } else { 0 }
    }

    /// `value` must be at most `QOS_NETWORK_MAX`, which the caller has checked.
    const fn from_value(value: u32) -> Self {
        Self {
            priority: (value & QOS_PRIORITY_MASK) as u8,
            block: value & QOS_BLOCK != 0,
            express: value & QOS_EXPRESS != 0,
        }
    }
}

impl Default for Qos {
    fn default() -> Self {
        Self {
            priority: QOS_PUSH_PRIORITY,
            block: false,
            express: false,
        }
    }
}

/// The 33-byte `rmw_zenoh` attachment: sequence number, source timestamp and a
/// 16-byte source GID.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Attachment<'a> {
    pub raw: &'a [u8],
    pub sequence: i64,
    pub timestamp: i64,
    pub gid: &'a [u8],
}

/// One network message inside a FRAME. The alias, OAM and DeclareFinal variants are what a stock
/// peer adds; the session resolves the first and ignores the others.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Network<'a> {
    DeclareSubscriber {
        id: u32,
        mapping: Mapping,
        key: &'a str,
    },
    UndeclareSubscriber {
        id: u32,
        mapping: Mapping,
        key: &'a str,
    },
    /// A stock peer's undeclaration, which names the subscriber by id and restates no key.
    UndeclareSubscriberById { id: u32 },
    PushPut {
        mapping: Mapping,
        key: &'a str,
        qos: Qos,
        attachment: Attachment<'a>,
        payload: &'a [u8],
    },
    /// A numeric alias for a key, declared once; the session resolves messages that name it.
    DeclareKeyExpr { id: u32, key: &'a str },
    /// A subscriber declaration whose key is the alias `alias`, with no suffix.
    DeclareSubscriberAlias {
        id: u32,
        mapping: Mapping,
        alias: u32,
    },
    /// A Put whose key is the alias `alias`, with no suffix.
    PushPutAlias {
        mapping: Mapping,
        alias: u32,
        qos: Qos,
        attachment: Attachment<'a>,
        payload: &'a [u8],
    },
    /// An OAM a stock peer announces itself with; accepted and ignored.
    Oam,
    /// The end of a declaration sequence; accepted and ignored.
    DeclareFinal,
    /// A queryable on one exact key, by the key in full or through an alias. `complete` is true when the declaration
    /// carries the info extension that says so, which only a session with the router role reads.
    DeclareQueryable {
        id: u32,
        mapping: Mapping,
        key: QueryKey<'a>,
        complete: bool,
    },
    /// The withdrawal of a queryable, which names it by id and restates no key.
    UndeclareQueryable { id: u32 },
    /// A liveliness token a peer declares, under a key in full.
    DeclareToken {
        id: u32,
        mapping: Mapping,
        key: &'a str,
    },
    /// The withdrawal of a liveliness token, which names it by id and restates no key.
    UndeclareToken { id: u32 },
    /// One query for the latest value on one exact key. `timeout_ms` is 0 when the peer stated none. `call` is the
    /// request of a ROS service call, which only a session with the client role reads.
    Request {
        id: u32,
        mapping: Mapping,
        key: QueryKey<'a>,
        timeout_ms: u32,
        call: Option<ServiceCall<'a>>,
        /// The parameter string of a history query, which only a session with the client role reads.
        parameters: Option<&'a [u8]>,
        /// The bytes of a ROS service call after its key, as the caller wrote them. Only a session with the router role reads
        /// it, and it passes them on.
        passed_on: Option<&'a [u8]>,
    },
    /// One reply to a request, a Put with no timestamp or encoding. `attachment` is the 33 bytes a ROS service reply
    /// carries, which only a session with the client role reads.
    Response {
        id: u32,
        mapping: Mapping,
        key: QueryKey<'a>,
        payload: &'a [u8],
        attachment: Option<&'a [u8]>,
    },
    /// The end of the replies to a request.
    ResponseFinal { id: u32 },
}

/// An INTEREST for liveliness tokens, read only by a session with the client role. `prefix` is the key before the
/// `/**` of a restricted INTEREST, and `None` selects every key. A frame yields it through [`Frame::interests`]; its
/// network messages read it as an [`Network::Oam`], which every consumer ignores.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Interest<'a> {
    pub id: u32,
    pub mode: InterestMode,
    pub prefix: Option<&'a str>,
}

/// The mode of an INTEREST, from bits 5 and 6 of its header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InterestMode {
    Final,
    Current,
    Future,
    CurrentFuture,
}

/// The request of a ROS service call: the CDR of the request, and the 33-byte attachment whose sequence number the
/// reply repeats so the caller can match it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ServiceCall<'a> {
    pub body: &'a [u8],
    pub attachment: &'a [u8],
}

/// The key a query message names: in full, or the alias a peer declared for it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QueryKey<'a> {
    Full(&'a str),
    Alias(u32),
    /// The alias of a key this side declared and a wildcard suffix after it, as a history query names its key. Only a
    /// session with the client role reads it, and only in a request whose target is 1.
    AliasSuffix(u32, &'a str),
}

/// A validated reliable FRAME. Its network messages parse without failing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Frame<'a> {
    pub sn: u32,
    body: &'a [u8],
    bounds: Bounds,
    /// The frame was read by a session with the client role, which takes a Put's timestamp.
    client: bool,
    /// The frame was read by a session with the router role, which takes the service form of a REQUEST and the info
    /// extension of a queryable.
    router: bool,
}

impl<'a> Frame<'a> {
    /// The INTERESTs the frame holds, in order. Only a frame read by a session with the client role holds any.
    pub fn interests(&self) -> impl Iterator<Item = Interest<'a>> {
        let mut reader = Reader::new(self.body);
        let (bounds, client, router) = (self.bounds, self.client, self.router);
        core::iter::from_fn(move || {
            while reader.left() != 0 {
                match parse_message(&mut reader, &bounds, client, router) {
                    Ok(Parsed::Interest(found)) => return Some(found),
                    Ok(Parsed::Network(_)) => {}
                    Err(_) => break,
                }
            }
            None
        })
    }

    pub fn messages(&self) -> Networks<'a> {
        Networks {
            reader: Reader::new(self.body),
            bounds: self.bounds,
            client: self.client,
            router: self.router,
        }
    }
}

/// Iterator over a validated frame's network messages.
pub struct Networks<'a> {
    reader: Reader<'a>,
    bounds: Bounds,
    client: bool,
    router: bool,
}

impl<'a> Iterator for Networks<'a> {
    type Item = Network<'a>;

    fn next(&mut self) -> Option<Network<'a>> {
        if self.reader.left() == 0 {
            return None;
        }
        // `decode_batch` validated every message, so an error here is unreachable;
        // ending the iteration is the safe answer if it ever were not.
        match parse_network(&mut self.reader, &self.bounds, self.client, self.router) {
            Ok(message) => Some(message),
            Err(_) => {
                self.reader.at = self.reader.data.len();
                None
            }
        }
    }
}

/// One decoded batch body.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Message<'a> {
    InitSyn {
        zid: &'a [u8],
        batch_size: u16,
        /// The INIT carried the QoS unit extension: the peer offers priorities.
        qos: bool,
    },
    InitAck {
        zid: &'a [u8],
        batch_size: u16,
        cookie: &'a [u8],
        /// The INIT_ACK carried the QoS unit extension. Only a decoder asked for it takes one.
        qos: bool,
    },
    OpenSyn {
        lease_ms: u64,
        initial_sn: u32,
        cookie: &'a [u8],
    },
    OpenAck {
        lease_ms: u64,
        initial_sn: u32,
    },
    Close {
        reason: u8,
        session: bool,
    },
    /// The single byte `0x04`: traffic that renews the lease and carries nothing else.
    KeepAlive,
    Frame(Frame<'a>),
}

#[derive(Clone, Copy)]
struct Reader<'a> {
    data: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    const fn new(data: &'a [u8]) -> Self {
        Self { data, at: 0 }
    }

    const fn left(&self) -> usize {
        self.data.len() - self.at
    }

    fn take(&mut self, count: usize) -> Result<&'a [u8], Refusal> {
        let end = self.at.checked_add(count).ok_or(Refusal::Truncated)?;
        let chunk = self.data.get(self.at..end).ok_or(Refusal::Truncated)?;
        self.at = end;
        Ok(chunk)
    }

    fn u8(&mut self) -> Result<u8, Refusal> {
        let byte = *self.data.get(self.at).ok_or(Refusal::Truncated)?;
        self.at += 1;
        Ok(byte)
    }

    /// Whether the extensions of a REQUEST that follow carry the mandatory target of a ROS service call: the network
    /// QoS, then an extension whose id is the target's. Nothing is consumed.
    fn peek_service_target(&self) -> bool {
        let Some(rest) = self.data.get(self.at..) else {
            return false;
        };
        if rest
            .first()
            .is_none_or(|&first| first & !EXT_MORE != EXT_QOS_NETWORK || first & EXT_MORE == 0)
        {
            return false;
        }
        // The QoS value is one byte for every value the extension carries (at most five bits).
        rest.get(2)
            .is_some_and(|&next| next & !EXT_MORE == EXT_TARGET)
    }

    /// Whether the extensions that follow are those of a history query and its query body has the history form: the
    /// network QoS, the target `All`, a timeout and a query header with consolidation and a parameter string. The
    /// timeout is skipped without being judged, so a history query with a timeout the decoder refuses is still read as
    /// one, and draws that refusal. Nothing is consumed.
    fn peek_history_request(&self) -> bool {
        if !self.peek_service_target() {
            return false;
        }
        let Some(rest) = self.data.get(self.at..) else {
            return false;
        };
        let target_is_all = rest
            .get(3)
            .is_some_and(|&value| u32::from(value) == TARGET_ALL);
        if !target_is_all || rest.get(4) != Some(&EXT_TIMEOUT) {
            return false;
        }
        // A timeout is eight bytes with a continuation bit, then a ninth that holds eight bits.
        let mut end = 5;
        let mut continued = 0;
        while continued < 8 && rest.get(end).is_some_and(|&byte| byte & 0x80 != 0) {
            end += 1;
            continued += 1;
        }
        end += 1;
        rest.get(end) == Some(&(ID_QUERY | FLAG_BIT5 | FLAG_BIT6))
    }

    /// A timeout of up to nine bytes, as Zenoh writes an integer of 64 bits: eight bytes of seven bits each, and a ninth
    /// that holds eight. The largest value means no timeout and is reported as `u32::MAX`. Any other value over 32 bits
    /// is refused.
    fn timeout_wide(&mut self) -> Result<u32, Refusal> {
        let mut value: u64 = 0;
        for count in 0..9u32 {
            let byte = self.u8()?;
            if count == 8 {
                if byte == 0 {
                    return Err(Refusal::Leb128Noncanonical);
                }
                value |= u64::from(byte) << 56;
                break;
            }
            value |= u64::from(byte & 0x7F) << (7 * count);
            if byte & 0x80 == 0 {
                if count > 0 && byte == 0 {
                    return Err(Refusal::Leb128Noncanonical);
                }
                break;
            }
        }
        if value == u64::MAX {
            return Ok(u32::MAX);
        }
        u32::try_from(value).map_err(|_| Refusal::Leb128Overflow)
    }

    /// A canonical unsigned integer of up to 64 bits, which a Put's timestamp carries. The ninth byte carries 8 bits, as Zenoh's
    /// u64 codec reads it, so an integer takes at most 9 bytes.
    fn leb64(&mut self) -> Result<u64, Refusal> {
        let mut value: u64 = 0;
        for count in 0..9u32 {
            let byte = self.u8()?;
            if count == 8 {
                if byte == 0 {
                    return Err(Refusal::Leb128Noncanonical);
                }
                return Ok(value | u64::from(byte) << 56);
            }
            value |= u64::from(byte & 0x7F) << (7 * count);
            if byte & 0x80 == 0 {
                if count > 0 && byte == 0 {
                    return Err(Refusal::Leb128Noncanonical);
                }
                return Ok(value);
            }
        }
        Err(Refusal::Leb128Overflow)
    }

    /// A canonical LEB128 unsigned integer that fits `bits`.
    fn leb(&mut self, bits: u32) -> Result<u32, Refusal> {
        let maximum = bits.div_ceil(7);
        let mut value: u64 = 0;
        let mut count: u32 = 0;
        let mut last: u8;
        loop {
            let byte = self.u8()?;
            last = byte & 0x7F;
            value |= u64::from(last) << (7 * count);
            count += 1;
            if byte & 0x80 == 0 {
                break;
            }
            if count == maximum {
                return Err(Refusal::Leb128Overflow);
            }
        }
        if value >> bits != 0 {
            return Err(Refusal::Leb128Overflow);
        }
        if count > 1 && last == 0 {
            return Err(Refusal::Leb128Noncanonical);
        }
        u32::try_from(value).map_err(|_| Refusal::Leb128Overflow)
    }

    fn finish(&self) -> Result<(), Refusal> {
        if self.left() == 0 {
            Ok(())
        } else {
            Err(Refusal::TrailingBytes)
        }
    }
}

const fn no_extension(header: u8) -> Result<(), Refusal> {
    if header & FLAG_Z != 0 {
        Err(Refusal::UnsupportedExtension)
    } else {
        Ok(())
    }
}

/// The unit QoS extension on a stock peer's INIT_SYN: optional, id 1, the only extension in its
/// chain. Any other extension byte, a mandatory QoS and a chain that goes on are all refused.
fn init_qos_extension(reader: &mut Reader<'_>) -> Result<(), Refusal> {
    if reader.u8()? == EXT_QOS_UNIT {
        Ok(())
    } else {
        Err(Refusal::UnsupportedExtension)
    }
}

/// The QoS extension on an OAM and on the DECLARE that wraps a DeclareKeyExpr or DeclareSubscriber:
/// optional, id 1, a Z64 value (priority, congestion and express in the low five bits), and the only
/// extension in its chain.
fn network_qos_extension(reader: &mut Reader<'_>) -> Result<(), Refusal> {
    network_qos_value(reader).map(|_| ())
}

/// The same extension, with the value it carries.
fn network_qos_value(reader: &mut Reader<'_>) -> Result<Qos, Refusal> {
    if reader.u8()? != EXT_QOS_NETWORK {
        return Err(Refusal::UnsupportedExtension);
    }
    let value = reader.leb(p::LEB128_MAX_BITS)?;
    if value > QOS_NETWORK_MAX {
        return Err(Refusal::MalformedMessage);
    }
    Ok(Qos::from_value(value))
}

fn cookie<'a>(reader: &mut Reader<'a>) -> Result<&'a [u8], Refusal> {
    let length = reader.leb(p::LEB128_SHORT_BITS)? as usize;
    if length > MAX_COOKIE_BYTES {
        return Err(Refusal::OverBound);
    }
    if length == 0 {
        return Err(Refusal::MalformedMessage);
    }
    reader.take(length)
}

fn init<'a>(
    mut reader: Reader<'a>,
    header: u8,
    graph: bool,
    offers_qos: bool,
    client: bool,
    admit: bool,
) -> Result<Message<'a>, Refusal> {
    // An extension is refused before anything else is read, as it always was, except the QoS unit
    // extension a stock peer puts on an INIT_SYN that states its resolution and batch size. A side that
    // offers QoS also takes it on an INIT_ACK and on an INIT that keeps the default batch size, because
    // upstream writes the size parameters only when they are not the default.
    if header & FLAG_Z != 0
        && (graph || !offers_qos)
        && (header & FLAG_BIT5 != 0 || header & FLAG_BIT6 == 0)
    {
        return Err(Refusal::UnsupportedExtension);
    }
    if u32::from(reader.u8()?) != p::PROTOCOL_VERSION {
        return Err(Refusal::UnsupportedVersion);
    }
    let packed = reader.u8()?;
    if packed & PACKED_RESERVED != 0 {
        return Err(Refusal::MalformedMessage);
    }
    // A side with the client role takes an INIT_ACK of a router and no other `whatami`. A listener built to admit
    // clients also takes an INIT_SYN of a client. Every other INIT, and every INIT a side without either reads,
    // is a peer's.
    let ack = header & FLAG_BIT5 != 0;
    match (u32::from(packed & 0x03), client && ack, admit && !ack) {
        (3, _, _) => return Err(Refusal::MalformedMessage),
        (p::WHATAMI_PEER, false, _)
        | (p::WHATAMI_ROUTER, true, _)
        | (p::WHATAMI_CLIENT, _, true) => {}
        _ => return Err(Refusal::UnsupportedWhatami),
    }
    let zid = reader.take(1 + usize::from(packed >> 4))?;
    // Upstream normalises a trailing zero byte away and refuses the zero ID; a ZID that is not in
    // that canonical form is refused here rather than left with two readings of its length.
    if zid.last() == Some(&0) {
        return Err(Refusal::MalformedMessage);
    }
    let mut batch_size = u16::MAX;
    if header & FLAG_BIT6 != 0 {
        let resolution = reader.u8()?;
        if resolution & RESOLUTION_RESERVED != 0 {
            return Err(Refusal::MalformedMessage);
        }
        if u32::from(resolution) != p::DEFAULT_RESOLUTION {
            return Err(Refusal::UnsupportedResolution);
        }
        let bytes = reader.take(2)?;
        batch_size = u16::from_le_bytes([bytes[0], bytes[1]]);
        if batch_size == 0 {
            return Err(Refusal::MalformedMessage);
        }
    }
    let qos = header & FLAG_Z != 0;
    if header & FLAG_BIT5 != 0 {
        let cookie = cookie(&mut reader)?;
        if qos {
            init_qos_extension(&mut reader)?;
        }
        reader.finish()?;
        Ok(Message::InitAck {
            zid,
            batch_size,
            cookie,
            qos,
        })
    } else {
        if qos {
            if graph {
                graph::init_extensions(&mut reader)?;
            } else {
                init_qos_extension(&mut reader)?;
            }
        }
        reader.finish()?;
        Ok(Message::InitSyn {
            zid,
            batch_size,
            qos,
        })
    }
}

fn open<'a>(mut reader: Reader<'a>, header: u8) -> Result<Message<'a>, Refusal> {
    no_extension(header)?;
    let lease = reader.leb(p::LEB128_MAX_BITS)?;
    if lease == 0 {
        return Err(Refusal::MalformedMessage);
    }
    let initial_sn = reader.leb(p::LEB128_MAX_BITS)?;
    let lease_ms = if header & FLAG_BIT6 != 0 {
        u64::from(lease) * 1000
    } else {
        u64::from(lease)
    };
    if header & FLAG_BIT5 != 0 {
        reader.finish()?;
        Ok(Message::OpenAck {
            lease_ms,
            initial_sn,
        })
    } else {
        let cookie = cookie(&mut reader)?;
        reader.finish()?;
        Ok(Message::OpenSyn {
            lease_ms,
            initial_sn,
            cookie,
        })
    }
}

fn close<'a>(mut reader: Reader<'a>, header: u8) -> Result<Message<'a>, Refusal> {
    no_extension(header)?;
    if header & FLAG_BIT6 != 0 {
        return Err(Refusal::MalformedMessage);
    }
    let reason = reader.u8()?;
    if u32::from(reason) > p::CLOSE_CONNECTION_TO_SELF {
        return Err(Refusal::MalformedMessage);
    }
    reader.finish()?;
    Ok(Message::Close {
        reason,
        session: header & FLAG_BIT5 != 0,
    })
}

/// KEEP_ALIVE is the single byte `04`: no flag, no extension and no body.
fn keep_alive(reader: Reader<'_>, header: u8) -> Result<Message<'_>, Refusal> {
    no_extension(header)?;
    if header & (FLAG_BIT5 | FLAG_BIT6) != 0 {
        return Err(Refusal::MalformedMessage);
    }
    reader.finish()?;
    Ok(Message::KeepAlive)
}

fn key_expression(bytes: &[u8]) -> Result<&str, Refusal> {
    let key = core::str::from_utf8(bytes).map_err(|_| Refusal::InvalidKeyexpr)?;
    if key.bytes().any(|byte| byte == b'*' || byte == b'$') {
        return Err(Refusal::WildcardKeyexpr);
    }
    if key.bytes().any(|byte| byte == b'?' || byte == b'#')
        || key.starts_with('/')
        || key.ends_with('/')
        || key.contains("//")
    {
        return Err(Refusal::InvalidKeyexpr);
    }
    Ok(key)
}

/// The key expression of a peer's subscription. Without `wildcards` it is a key. With it, a chunk may also be
/// `*` or `**`, and nothing else with a `*` or a `$` is taken: not a wildcard inside a chunk, not `**`
/// followed by another wildcard chunk, not a verbatim `@` chunk beside a wildcard.
fn subscriber_expression(bytes: &[u8], wildcards: bool) -> Result<&str, Refusal> {
    if !wildcards {
        return key_expression(bytes);
    }
    let expression = core::str::from_utf8(bytes).map_err(|_| Refusal::InvalidKeyexpr)?;
    if expression.bytes().any(|byte| byte == b'$') {
        return Err(Refusal::WildcardKeyexpr);
    }
    if expression.bytes().any(|byte| byte == b'*') {
        let mut previous = "";
        for chunk in expression.split('/') {
            let wild = chunk == "*" || chunk == "**";
            if (chunk.contains('*') && !wild)
                || (previous == "**" && wild)
                || chunk.starts_with('@')
            {
                return Err(Refusal::WildcardKeyexpr);
            }
            previous = chunk;
        }
    }
    if expression.bytes().any(|byte| byte == b'?' || byte == b'#')
        || expression.starts_with('/')
        || expression.ends_with('/')
        || expression.contains("//")
    {
        return Err(Refusal::InvalidKeyexpr);
    }
    Ok(expression)
}

/// What a wire expression names: a key in full, or the alias a stock peer declared for it.
enum KeyRef<'a> {
    Full(&'a str),
    Alias(u32),
}

/// A wire expression, `<scope:z16>[<suffix:<u8;z16>>]`. A suffix in the global scope is a key in
/// full. A nonzero scope with no suffix is an alias reference. A suffix after a nonzero scope would
/// extend the declared key, and the alias resolves to that key and no other, so it is refused; the
/// suffix is judged first, so a wildcard or an oversized key keeps its own class.
fn key_reference<'a>(
    reader: &mut Reader<'a>,
    named: bool,
    bounds: &Bounds,
) -> Result<KeyRef<'a>, Refusal> {
    key_reference_with(reader, named, bounds, false)
}

/// [`key_reference`], taking `*` and `**` chunks when `wildcards` is set. Only a subscription's expression asks.
fn key_reference_with<'a>(
    reader: &mut Reader<'a>,
    named: bool,
    bounds: &Bounds,
    wildcards: bool,
) -> Result<KeyRef<'a>, Refusal> {
    let scope = reader.leb(p::LEB128_SHORT_BITS)?;
    if !named {
        return if scope == 0 {
            Err(Refusal::InvalidKeyexpr)
        } else {
            Ok(KeyRef::Alias(scope))
        };
    }
    let length = reader.leb(p::LEB128_SHORT_BITS)? as usize;
    if length > bounds.key {
        return Err(Refusal::OverBound);
    }
    if length == 0 {
        return Err(Refusal::InvalidKeyexpr);
    }
    let key = subscriber_expression(reader.take(length)?, wildcards)?;
    if scope != 0 {
        return Err(Refusal::InvalidKeyexpr);
    }
    Ok(KeyRef::Full(key))
}

fn declare<'a>(
    reader: &mut Reader<'a>,
    header: u8,
    bounds: &Bounds,
    router: bool,
) -> Result<Network<'a>, Refusal> {
    // The interest flag carries an interest id before the declaration. Every declaration with it
    // was refused as an unsupported message; the one a stock peer ends its declarations with, a
    // DeclareFinal, is now accepted and ignored, and anything else with the flag stays that way.
    if header & FLAG_BIT5 != 0 {
        return declare_final(reader, header);
    }
    if header & FLAG_BIT6 != 0 {
        return Err(Refusal::MalformedMessage);
    }
    let qos = header & FLAG_Z != 0;
    if qos {
        network_qos_extension(reader)?;
    }
    let sub = reader.u8()?;
    match sub & ID_MASK {
        ID_D_KEYEXPR => {
            // Only the form that names its key in full: an alias for a key the peer states.
            if sub & FLAG_BIT5 == 0 {
                return Err(Refusal::UnsupportedMessage);
            }
            if sub & FLAG_BIT6 != 0 {
                return Err(Refusal::MalformedMessage);
            }
            if sub & FLAG_Z != 0 {
                return Err(Refusal::UnsupportedExtension);
            }
            // The id is the scope every reference to the alias carries, so it has the same 16 bits;
            // a wider one could never be named and would only take the single alias slot.
            let id = reader.leb(p::LEB128_SHORT_BITS)?;
            // Scope 0 is the global scope, so no reference can name an alias with id 0.
            if id == 0 {
                return Err(Refusal::InvalidKeyexpr);
            }
            match key_reference(reader, true, bounds)? {
                KeyRef::Full(key) => Ok(Network::DeclareKeyExpr { id, key }),
                KeyRef::Alias(_) => Err(Refusal::InvalidKeyexpr),
            }
        }
        ID_D_SUBSCRIBER => {
            if sub & FLAG_Z != 0 {
                return Err(Refusal::UnsupportedExtension);
            }
            let id = reader.leb(p::LEB128_MAX_BITS)?;
            let mapping = Mapping::from_flag(sub & FLAG_BIT6 != 0);
            match key_reference_with(reader, sub & FLAG_BIT5 != 0, bounds, bounds.wildcards)? {
                KeyRef::Full(key) => Ok(Network::DeclareSubscriber { id, mapping, key }),
                KeyRef::Alias(alias) => Ok(Network::DeclareSubscriberAlias { id, mapping, alias }),
            }
        }
        ID_U_SUBSCRIBER => {
            // Behind the QoS extension only the form a stock peer sends is taken: no extension, so no
            // wire expression and no key, and the subscriber is named by its id alone.
            if qos {
                if sub & FLAG_Z != 0 {
                    return Err(Refusal::UnsupportedExtension);
                }
                if sub != ID_U_SUBSCRIBER {
                    return Err(Refusal::MalformedMessage);
                }
                let id = reader.leb(p::LEB128_MAX_BITS)?;
                return Ok(Network::UndeclareSubscriberById { id });
            }
            if sub != U_SUBSCRIBER_HEADER {
                return Err(Refusal::MalformedMessage);
            }
            let id = reader.leb(p::LEB128_MAX_BITS)?;
            if reader.u8()? != EXT_WIRE_EXPR {
                return Err(Refusal::UnsupportedExtension);
            }
            let length = reader.leb(p::LEB128_MAX_BITS)? as usize;
            if length > WIRE_EXPR_HEADER_BYTES + bounds.key {
                return Err(Refusal::OverBound);
            }
            let mut inner = Reader::new(reader.take(length)?);
            let flags = inner.u8()?;
            if flags & !WIRE_EXPR_FLAG_MASK != 0 {
                return Err(Refusal::MalformedMessage);
            }
            if inner.leb(p::LEB128_SHORT_BITS)? != 0
                || flags & WIRE_EXPR_FLAG_NAMED == 0
                || inner.left() == 0
            {
                return Err(Refusal::InvalidKeyexpr);
            }
            let rest = inner.left();
            let key = subscriber_expression(inner.take(rest)?, bounds.wildcards)?;
            Ok(Network::UndeclareSubscriber {
                id,
                mapping: Mapping::from_flag(flags & WIRE_EXPR_FLAG_SENDER != 0),
                key,
            })
        }
        ID_D_QUERYABLE => {
            // The queryable-info extension is the one extension a queryable declaration may carry, and no
            // capture has one: the default info is not written.
            if sub & FLAG_Z != 0 && !router {
                return Err(Refusal::UnsupportedExtension);
            }
            let id = reader.leb(p::LEB128_MAX_BITS)?;
            let mapping = Mapping::from_flag(sub & FLAG_BIT6 != 0);
            let key = query_key(reader, sub & FLAG_BIT5 != 0, bounds)?;
            // A session with the router role reads the info extension of a complete queryable, `21 01`, and no other.
            let complete = if sub & FLAG_Z != 0 {
                if reader.u8()? != QUERYABLE_INFO_HEADER || reader.u8()? != QUERYABLE_INFO_COMPLETE
                {
                    return Err(Refusal::UnsupportedExtension);
                }
                true
            } else {
                false
            };
            Ok(Network::DeclareQueryable {
                id,
                mapping,
                key,
                complete,
            })
        }
        ID_U_QUERYABLE => {
            // The form upstream writes: the wire-expression extension, null or restating the key, which the
            // session ignores because a queryable is named by its id.
            if sub != FLAG_Z | ID_U_QUERYABLE {
                return Err(Refusal::MalformedMessage);
            }
            let id = reader.leb(p::LEB128_MAX_BITS)?;
            withdrawn_wire_expression(reader, bounds)?;
            Ok(Network::UndeclareQueryable { id })
        }
        ID_D_TOKEN => {
            // No extension: a token carries none that a peer sends. The key is in full, because a peer
            // declares a token for a key and no alias names one.
            if sub & FLAG_Z != 0 {
                return Err(Refusal::UnsupportedExtension);
            }
            if sub & FLAG_BIT5 == 0 {
                return Err(Refusal::UnsupportedMessage);
            }
            let id = reader.leb(p::LEB128_MAX_BITS)?;
            let mapping = Mapping::from_flag(sub & FLAG_BIT6 != 0);
            match key_reference(reader, true, bounds)? {
                KeyRef::Full(key) => Ok(Network::DeclareToken { id, mapping, key }),
                KeyRef::Alias(_) => Err(Refusal::UnsupportedMessage),
            }
        }
        ID_U_TOKEN => {
            // The two forms upstream writes: the wire-expression extension, null or restating the key, and
            // the bare form behind the network QoS extension. The session ignores the key, because a token
            // is named by its id.
            if sub == ID_U_TOKEN {
                if !qos {
                    return Err(Refusal::MalformedMessage);
                }
                let id = reader.leb(p::LEB128_MAX_BITS)?;
                return Ok(Network::UndeclareToken { id });
            }
            if sub != FLAG_Z | ID_U_TOKEN {
                return Err(Refusal::MalformedMessage);
            }
            let id = reader.leb(p::LEB128_MAX_BITS)?;
            withdrawn_wire_expression(reader, bounds)?;
            Ok(Network::UndeclareToken { id })
        }
        _ => Err(Refusal::UnsupportedMessage),
    }
}

/// The wire-expression extension of a withdrawn queryable: flags, scope 0, and either no suffix or a valid key.
fn withdrawn_wire_expression(reader: &mut Reader<'_>, bounds: &Bounds) -> Result<(), Refusal> {
    if reader.u8()? != EXT_WIRE_EXPR {
        return Err(Refusal::UnsupportedExtension);
    }
    let length = reader.leb(p::LEB128_MAX_BITS)? as usize;
    if length > WIRE_EXPR_HEADER_BYTES + bounds.key {
        return Err(Refusal::OverBound);
    }
    let mut inner = Reader::new(reader.take(length)?);
    let flags = inner.u8()?;
    if flags & !WIRE_EXPR_FLAG_MASK != 0 {
        return Err(Refusal::MalformedMessage);
    }
    if inner.leb(p::LEB128_SHORT_BITS)? != 0 {
        return Err(Refusal::InvalidKeyexpr);
    }
    let rest = inner.left();
    if flags & WIRE_EXPR_FLAG_NAMED == 0 {
        return if rest == 0 {
            Ok(())
        } else {
            Err(Refusal::InvalidKeyexpr)
        };
    }
    if rest == 0 {
        return Err(Refusal::InvalidKeyexpr);
    }
    key_expression(inner.take(rest)?).map(|_| ())
}

/// A wire expression of a query message, as a key in full or an alias reference.
fn query_key<'a>(
    reader: &mut Reader<'a>,
    named: bool,
    bounds: &Bounds,
) -> Result<QueryKey<'a>, Refusal> {
    Ok(match key_reference(reader, named, bounds)? {
        KeyRef::Full(key) => QueryKey::Full(key),
        KeyRef::Alias(alias) => QueryKey::Alias(alias),
    })
}

/// The extensions of a REQUEST: the network QoS value, then the timeout, each optional and neither mandatory.
/// Any other extension, in any position, is refused. Returns the timeout in milliseconds, 0 when absent.
fn request_extensions(reader: &mut Reader<'_>) -> Result<u32, Refusal> {
    let mut header = reader.u8()?;
    if header & !EXT_MORE == EXT_QOS_NETWORK {
        qos_value(reader)?;
        if header & EXT_MORE == 0 {
            return Ok(0);
        }
        header = reader.u8()?;
    }
    if header != EXT_TIMEOUT {
        return Err(Refusal::UnsupportedExtension);
    }
    reader.leb(p::LEB128_MAX_BITS)
}

/// The extensions of a REQUEST that asks for a ROS service: the network QoS value, a mandatory target of `AllComplete`, and
/// the timeout, in that order. Returns the timeout. Any other extension, another target and a missing part are refused.
fn service_request_extensions(reader: &mut Reader<'_>) -> Result<u32, Refusal> {
    let mut header = reader.u8()?;
    if header & !EXT_MORE != EXT_QOS_NETWORK {
        return Err(Refusal::UnsupportedExtension);
    }
    qos_value(reader)?;
    if header & EXT_MORE == 0 {
        return Err(Refusal::UnsupportedExtension);
    }
    header = reader.u8()?;
    if header & !EXT_MORE != EXT_TARGET {
        return Err(Refusal::UnsupportedExtension);
    }
    if reader.leb(p::LEB128_MAX_BITS)? != TARGET_ALL_COMPLETE || header & EXT_MORE == 0 {
        return Err(Refusal::UnsupportedExtension);
    }
    if reader.u8()? != EXT_TIMEOUT {
        return Err(Refusal::UnsupportedExtension);
    }
    reader.leb(p::LEB128_MAX_BITS)
}

/// The query of a ROS service request: consolidation `None`, the body extension and the 33-byte attachment, and nothing
/// else. A body or an attachment that is not what a call carries is refused by name.
fn service_query<'a>(reader: &mut Reader<'a>) -> Result<ServiceCall<'a>, Refusal> {
    let body = reader.u8()?;
    if body & ID_MASK != ID_QUERY || body & FLAG_BIT6 != 0 {
        return Err(Refusal::UnsupportedMessage);
    }
    if body & FLAG_BIT5 == 0 || reader.u8()? != CONSOLIDATION_NONE {
        return Err(Refusal::UnsupportedMessage);
    }
    if body & FLAG_Z == 0 {
        return Err(Refusal::UnsupportedMessage);
    }
    if reader.u8()? != EXT_QUERY_BODY {
        return Err(Refusal::UnsupportedExtension);
    }
    let length = reader.leb(p::LEB128_MAX_BITS)? as usize;
    if length > MAX_CALL_BODY_BYTES {
        return Err(Refusal::OverBound);
    }
    let call_body = reader.take(length)?;
    if reader.u8()? != EXT_QUERY_ATTACHMENT {
        return Err(Refusal::UnsupportedExtension);
    }
    let length = reader.leb(p::LEB128_MAX_BITS)? as usize;
    if length > MAX_ATTACHMENT_BYTES {
        return Err(Refusal::OverBound);
    }
    if length < MAX_ATTACHMENT_BYTES {
        return Err(Refusal::MalformedMessage);
    }
    let attachment = reader.take(length)?;
    Ok(ServiceCall {
        body: call_body,
        attachment,
    })
}

/// A QoS value after its extension header: at most the five bits priority, congestion and express use.
fn qos_value(reader: &mut Reader<'_>) -> Result<(), Refusal> {
    if reader.leb(p::LEB128_MAX_BITS)? > QOS_NETWORK_MAX {
        return Err(Refusal::MalformedMessage);
    }
    Ok(())
}

/// The body of a REQUEST: a Query that asks for the latest value, with no parameters and no extension.
fn query_body(reader: &mut Reader<'_>) -> Result<(), Refusal> {
    let body = reader.u8()?;
    if body & ID_MASK != ID_QUERY || body & FLAG_BIT6 != 0 {
        return Err(Refusal::UnsupportedMessage);
    }
    if body & FLAG_Z != 0 {
        return Err(Refusal::UnsupportedExtension);
    }
    if body & FLAG_BIT5 == 0 || reader.u8()? != CONSOLIDATION_LATEST {
        return Err(Refusal::UnsupportedMessage);
    }
    Ok(())
}

/// The wildcard suffix of a history query: a `/`, then chunks that are exact, `*` or `**`. A chunk that mixes a wildcard
/// with other characters, and any character a key expression refuses, is refused.
fn history_suffix(bytes: &[u8]) -> Result<&str, Refusal> {
    let suffix = core::str::from_utf8(bytes).map_err(|_| Refusal::InvalidKeyexpr)?;
    if suffix.bytes().any(|byte| byte == b'$') {
        return Err(Refusal::WildcardKeyexpr);
    }
    if suffix.bytes().any(|byte| byte == b'?' || byte == b'#')
        || !suffix.starts_with('/')
        || suffix.ends_with('/')
        || suffix.contains("//")
    {
        return Err(Refusal::InvalidKeyexpr);
    }
    if suffix
        .split('/')
        .any(|chunk| chunk.contains('*') && chunk != "*" && chunk != "**")
    {
        return Err(Refusal::WildcardKeyexpr);
    }
    Ok(suffix)
}

/// The key of a history query: a named wildcard suffix after the alias of a key. `None` when the key is any other form,
/// which the caller reads as it always did, so every refusal keeps its class.
fn history_key<'a>(reader: &mut Reader<'a>, named: bool, bounds: &Bounds) -> Option<QueryKey<'a>> {
    if !named {
        return None;
    }
    let mut probe = *reader;
    let scope = probe.leb(p::LEB128_SHORT_BITS).ok()?;
    let length = probe.leb(p::LEB128_SHORT_BITS).ok()? as usize;
    if scope == 0 || length == 0 || length > bounds.key {
        return None;
    }
    let suffix = history_suffix(probe.take(length).ok()?).ok()?;
    *reader = probe;
    Some(QueryKey::AliasSuffix(scope, suffix))
}

/// The extensions of a history query: the network QoS value, the target `All`, and the timeout, in that order. Returns
/// the timeout in milliseconds, `u32::MAX` for none.
fn history_request_extensions(reader: &mut Reader<'_>) -> Result<u32, Refusal> {
    if reader.u8()? != EXT_QOS_NETWORK | EXT_MORE {
        return Err(Refusal::UnsupportedExtension);
    }
    qos_value(reader)?;
    if reader.u8()? != EXT_TARGET | EXT_MORE {
        return Err(Refusal::UnsupportedExtension);
    }
    if reader.leb(p::LEB128_MAX_BITS)? != TARGET_ALL {
        return Err(Refusal::UnsupportedExtension);
    }
    if reader.u8()? != EXT_TIMEOUT {
        return Err(Refusal::UnsupportedExtension);
    }
    reader.timeout_wide()
}

/// The query of a history request: consolidation `None` and a parameter string, with no extension. Returns the string.
fn history_query<'a>(reader: &mut Reader<'a>) -> Result<&'a [u8], Refusal> {
    if reader.u8()? != ID_QUERY | FLAG_BIT5 | FLAG_BIT6 {
        return Err(Refusal::UnsupportedMessage);
    }
    if reader.u8()? != CONSOLIDATION_NONE {
        return Err(Refusal::UnsupportedMessage);
    }
    let length = reader.leb(p::LEB128_MAX_BITS)? as usize;
    if length > MAX_QUERY_PARAMETER_BYTES {
        return Err(Refusal::OverBound);
    }
    reader.take(length)
}

fn request<'a>(
    reader: &mut Reader<'a>,
    header: u8,
    bounds: &Bounds,
    client: bool,
    router: bool,
) -> Result<Network<'a>, Refusal> {
    let id = reader.leb(p::LEB128_MAX_BITS)?;
    let mapping = Mapping::from_flag(header & FLAG_BIT6 != 0);
    let named = header & FLAG_BIT5 != 0;
    // A session with the client role reads a REQUEST whose target is 1 as a history query, and only then reads the alias
    // and suffix key form. The key is read ahead, so any other request keeps the refusal it always drew.
    let mut ahead = *reader;
    let history = if client && header & FLAG_Z != 0 {
        history_key(&mut ahead, named, bounds).filter(|_| ahead.peek_history_request())
    } else {
        None
    };
    let history_named = history.is_some();
    let key = match history {
        Some(key) => {
            *reader = ahead;
            key
        }
        None => query_key(reader, named, bounds)?,
    };
    if client && header & FLAG_Z != 0 && (history_named || reader.peek_history_request()) {
        let timeout_ms = history_request_extensions(reader)?;
        let parameters = history_query(reader)?;
        return Ok(Network::Request {
            id,
            mapping,
            key,
            timeout_ms,
            call: None,
            parameters: Some(parameters),
            passed_on: None,
        });
    }
    // A session with the client role reads a REQUEST that carries the mandatory target of a ROS service call as that
    // call. Any other REQUEST, and every REQUEST a session with no client role reads, is read as it always was.
    if (client || router) && header & FLAG_Z != 0 && reader.peek_service_target() {
        let from = reader.at;
        let timeout_ms = service_request_extensions(reader)?;
        let call = service_query(reader)?;
        let passed_on = if router {
            Some(&reader.data[from..reader.at])
        } else {
            None
        };
        return Ok(Network::Request {
            id,
            mapping,
            key,
            timeout_ms,
            call: Some(call),
            parameters: None,
            passed_on,
        });
    }
    let timeout_ms = if header & FLAG_Z != 0 {
        request_extensions(reader)?
    } else {
        0
    };
    query_body(reader)?;
    Ok(Network::Request {
        id,
        mapping,
        key,
        timeout_ms,
        call: None,
        parameters: None,
        passed_on: None,
    })
}

/// A RESPONSE carrying a Reply with a Put: the network QoS value and the responder identity are each optional
/// and the responder is only length-checked. An error reply, a Delete and any flag on either body are refused.
fn response<'a>(
    reader: &mut Reader<'a>,
    header: u8,
    bounds: &Bounds,
    client: bool,
    router: bool,
) -> Result<Network<'a>, Refusal> {
    let id = reader.leb(p::LEB128_MAX_BITS)?;
    let mapping = Mapping::from_flag(header & FLAG_BIT6 != 0);
    let key = query_key(reader, header & FLAG_BIT5 != 0, bounds)?;
    if header & FLAG_Z != 0 {
        let mut extension = reader.u8()?;
        let mut more = true;
        if extension & !EXT_MORE == EXT_QOS_NETWORK {
            qos_value(reader)?;
            more = extension & EXT_MORE != 0;
            if more {
                extension = reader.u8()?;
            }
        }
        if more {
            if extension != EXT_RESPONDER {
                return Err(Refusal::UnsupportedExtension);
            }
            let length = reader.leb(p::LEB128_MAX_BITS)? as usize;
            if !(2..=RESPONDER_MAX_BYTES).contains(&length) {
                return Err(Refusal::MalformedMessage);
            }
            reader.take(length)?;
        }
    }
    if reader.u8()? != ID_REPLY {
        return Err(Refusal::UnsupportedMessage);
    }
    // A session with the client role reads the put of a ROS service reply, whose only extension is the attachment. Every
    // other session, and every other put, is read as it always was.
    let put = reader.u8()?;
    let attachment = if (client || router) && put == ID_PUT | FLAG_Z {
        service_reply_attachment(reader)?
    } else if put == ID_PUT {
        None
    } else {
        return Err(Refusal::UnsupportedMessage);
    };
    let size = reader.leb(p::LEB128_MAX_BITS)? as usize;
    if size > bounds.payload {
        return Err(Refusal::OverBound);
    }
    let payload = reader.take(size)?;
    Ok(Network::Response {
        id,
        mapping,
        key,
        payload,
        attachment,
    })
}

/// The attachment extension of the put in a ROS service reply: 33 bytes, which repeat the call's sequence number.
fn service_reply_attachment<'a>(reader: &mut Reader<'a>) -> Result<Option<&'a [u8]>, Refusal> {
    if reader.u8()? != EXT_ATTACHMENT {
        return Err(Refusal::UnsupportedExtension);
    }
    let length = reader.leb(p::LEB128_MAX_BITS)? as usize;
    if length > MAX_ATTACHMENT_BYTES {
        return Err(Refusal::OverBound);
    }
    if length < MAX_ATTACHMENT_BYTES {
        return Err(Refusal::MalformedMessage);
    }
    Ok(Some(reader.take(length)?))
}

fn response_final<'a>(reader: &mut Reader<'a>, header: u8) -> Result<Network<'a>, Refusal> {
    if header & (FLAG_BIT5 | FLAG_BIT6) != 0 {
        return Err(Refusal::MalformedMessage);
    }
    let id = reader.leb(p::LEB128_MAX_BITS)?;
    if header & FLAG_Z != 0 {
        network_qos_extension(reader)?;
    }
    Ok(Network::ResponseFinal { id })
}

/// A DECLARE with the interest flag: `<interest id>` and a DeclareFinal. The DECLARE around a
/// DeclareFinal carried no extension on the wire, so an extension on it is refused.
fn declare_final<'a>(reader: &mut Reader<'a>, header: u8) -> Result<Network<'a>, Refusal> {
    if header & FLAG_BIT6 != 0 {
        return Err(Refusal::UnsupportedMessage);
    }
    reader
        .leb(p::LEB128_MAX_BITS)
        .map_err(|_| Refusal::UnsupportedMessage)?;
    if header & FLAG_Z != 0 {
        return Err(Refusal::UnsupportedExtension);
    }
    match reader.u8().map_err(|_| Refusal::UnsupportedMessage)? {
        ID_D_FINAL => Ok(Network::DeclareFinal),
        other if other & ID_MASK == ID_D_FINAL => Err(Refusal::MalformedMessage),
        _ => Err(Refusal::UnsupportedMessage),
    }
}

/// An OAM as a stock peer announces itself: the link-state id behind a QoS extension, with a ZBuf
/// body that is bounded by the batch and ignored.
fn oam<'a>(reader: &mut Reader<'a>, header: u8) -> Result<Network<'a>, Refusal> {
    if header != OAM_HEADER {
        return Err(Refusal::UnsupportedMessage);
    }
    if reader.leb(p::LEB128_SHORT_BITS)? != OAM_LINK_STATE {
        return Err(Refusal::UnsupportedMessage);
    }
    network_qos_extension(reader)?;
    let length = reader.leb(p::LEB128_SHORT_BITS)? as usize;
    reader.take(length)?;
    Ok(Network::Oam)
}

fn push<'a>(
    reader: &mut Reader<'a>,
    header: u8,
    bounds: &Bounds,
    client: bool,
) -> Result<Network<'a>, Refusal> {
    let key = key_reference(reader, header & FLAG_BIT5 != 0, bounds)?;
    // The network QoS extension sits between the key expression and the Put, and is the only extension
    // of a PUSH taken. Without it the PUSH has the default QoS.
    let qos = if header & FLAG_Z != 0 {
        network_qos_value(reader)?
    } else {
        Qos::default()
    };
    let body = reader.u8()?;
    // The timestamp flag is a Put's own stamp, which `rmw_zenoh_cpp` writes and a router forwards unchanged. Only a
    // session with the client role takes it; the encoding flag is refused for every session.
    let stamped = body & FLAG_BIT5 != 0;
    if body & ID_MASK != ID_PUT || body & FLAG_BIT6 != 0 || (stamped && !client) {
        return Err(Refusal::UnsupportedMessage);
    }
    if stamped {
        reader.leb64()?;
        // A Zenoh ID drops its trailing zero bytes, so a router forwards one of 1 to 16 bytes.
        let id = usize::from(reader.u8()?);
        if id == 0 || id > p::MAX_ZID_BYTES {
            return Err(Refusal::MalformedMessage);
        }
        reader.take(id)?;
    }
    if body & FLAG_Z == 0 {
        return Err(Refusal::MalformedMessage);
    }
    if reader.u8()? != EXT_ATTACHMENT {
        return Err(Refusal::UnsupportedExtension);
    }
    let length = reader.leb(p::LEB128_MAX_BITS)? as usize;
    if length > MAX_ATTACHMENT_BYTES {
        return Err(Refusal::OverBound);
    }
    if length < MAX_ATTACHMENT_BYTES {
        return Err(Refusal::MalformedMessage);
    }
    let raw = reader.take(length)?;
    if usize::from(raw[ATTACHMENT_GID_LEN_AT]) != GID_BYTES {
        return Err(Refusal::MalformedMessage);
    }
    let attachment = Attachment {
        raw,
        sequence: i64::from_le_bytes(word(raw, 0)),
        timestamp: i64::from_le_bytes(word(raw, 8)),
        gid: &raw[ATTACHMENT_GID_LEN_AT + 1..],
    };
    let size = reader.leb(p::LEB128_MAX_BITS)? as usize;
    if size > bounds.payload {
        return Err(Refusal::OverBound);
    }
    let mapping = Mapping::from_flag(header & FLAG_BIT6 != 0);
    let payload = reader.take(size)?;
    Ok(match key {
        KeyRef::Full(key) => Network::PushPut {
            mapping,
            key,
            qos,
            attachment,
            payload,
        },
        KeyRef::Alias(alias) => Network::PushPutAlias {
            mapping,
            alias,
            qos,
            attachment,
            payload,
        },
    })
}

fn word(bytes: &[u8], at: usize) -> [u8; 8] {
    let mut out = [0u8; 8];
    out.copy_from_slice(&bytes[at..at + 8]);
    out
}

/// The key of a restricted INTEREST: the global scope and `<prefix>/**`. Only a prefix with no wildcard in it is
/// taken, and an alias is not.
fn interest_prefix<'a>(reader: &mut Reader<'a>, bounds: &Bounds) -> Result<&'a str, Refusal> {
    if reader.leb(p::LEB128_SHORT_BITS)? != 0 {
        return Err(Refusal::UnsupportedMessage);
    }
    let length = reader.leb(p::LEB128_SHORT_BITS)? as usize;
    if length > bounds.key + "/**".len() {
        return Err(Refusal::OverBound);
    }
    let key = core::str::from_utf8(reader.take(length)?).map_err(|_| Refusal::InvalidKeyexpr)?;
    let prefix = key
        .strip_suffix("/**")
        .filter(|prefix| !prefix.is_empty())
        .ok_or(Refusal::UnsupportedMessage)?;
    match key_expression(prefix.as_bytes()) {
        Err(Refusal::WildcardKeyexpr) => Err(Refusal::UnsupportedMessage),
        other => other,
    }
}

/// An INTEREST for tokens, unrestricted (options 0x08) or restricted to `<prefix>/**` (0x78, 0x79), then the network
/// QoS extension if the header says so. Every other kind of INTEREST is refused, and so is every INTEREST a session
/// with no client role reads.
fn interest<'a>(
    reader: &mut Reader<'a>,
    header: u8,
    bounds: &Bounds,
    client: bool,
) -> Result<Interest<'a>, Refusal> {
    if !client {
        return Err(Refusal::UnsupportedMessage);
    }
    let mode = match (header & FLAG_BIT5 != 0, header & FLAG_BIT6 != 0) {
        (false, false) => InterestMode::Final,
        (true, false) => InterestMode::Current,
        (false, true) => InterestMode::Future,
        (true, true) => InterestMode::CurrentFuture,
    };
    let id = reader.leb(p::LEB128_MAX_BITS)?;
    let mut prefix = None;
    if mode != InterestMode::Final {
        match reader.u8()? {
            INTEREST_TOKENS => {}
            INTEREST_TOKENS_RESTRICTED | INTEREST_TOKENS_KEYEXPRS_RESTRICTED => {
                prefix = Some(interest_prefix(reader, bounds)?);
            }
            _ => return Err(Refusal::UnsupportedMessage),
        }
    }
    if header & FLAG_Z != 0 {
        network_qos_extension(reader)?;
    }
    Ok(Interest { id, mode, prefix })
}

/// One message of a frame: a network message, or an INTEREST.
enum Parsed<'a> {
    Network(Network<'a>),
    Interest(Interest<'a>),
}

fn parse_network<'a>(
    reader: &mut Reader<'a>,
    bounds: &Bounds,
    client: bool,
    router: bool,
) -> Result<Network<'a>, Refusal> {
    Ok(match parse_message(reader, bounds, client, router)? {
        Parsed::Network(network) => network,
        Parsed::Interest(_) => Network::Oam,
    })
}

fn parse_message<'a>(
    reader: &mut Reader<'a>,
    bounds: &Bounds,
    client: bool,
    router: bool,
) -> Result<Parsed<'a>, Refusal> {
    let header = reader.u8()?;
    if header & ID_MASK == ID_INTEREST {
        return interest(reader, header, bounds, client).map(Parsed::Interest);
    }
    match header & ID_MASK {
        ID_DECLARE => declare(reader, header, bounds, router),
        ID_PUSH => push(reader, header, bounds, client),
        ID_OAM => oam(reader, header),
        ID_REQUEST => request(reader, header, bounds, client, router),
        ID_RESPONSE => response(reader, header, bounds, client, router),
        ID_RESPONSE_FINAL => response_final(reader, header),
        _ => Err(Refusal::UnsupportedMessage),
    }
    .map(Parsed::Network)
}

fn frame<'a>(
    mut reader: Reader<'a>,
    header: u8,
    bounds: &Bounds,
    client: bool,
    router: bool,
) -> Result<Message<'a>, Refusal> {
    if header & FLAG_BIT5 == 0 {
        return Err(Refusal::UnsupportedMessage);
    }
    no_extension(header)?;
    if header & FLAG_BIT6 != 0 {
        return Err(Refusal::MalformedMessage);
    }
    let sn = reader.leb(p::LEB128_MAX_BITS)?;
    if reader.left() == 0 {
        return Err(Refusal::MalformedMessage);
    }
    frame_in(sn, &reader.data[reader.at..], bounds, client, router).map(Message::Frame)
}

/// A FRAME whose header was read elsewhere: `body` is its network messages, each validated as `frame` validates
/// them. A lane FRAME reaches the session through here.
pub(crate) fn frame_of<'a>(
    sn: u32,
    body: &'a [u8],
    bounds: &Bounds,
    client: bool,
) -> Result<Frame<'a>, Refusal> {
    frame_in(sn, body, bounds, client, false)
}

fn frame_in<'a>(
    sn: u32,
    body: &'a [u8],
    bounds: &Bounds,
    client: bool,
    router: bool,
) -> Result<Frame<'a>, Refusal> {
    let mut check = Reader::new(body);
    while check.left() != 0 {
        parse_network(&mut check, bounds, client, router)?;
    }
    Ok(Frame {
        sn,
        body,
        bounds: *bounds,
        client,
        router,
    })
}

/// Decodes one batch body, the bytes after a stream length prefix, under the first release's bounds.
pub fn decode_batch(batch: &[u8]) -> Result<Message<'_>, Refusal> {
    decode_batch_with(batch, &Bounds::DEMO)
}

/// Decodes one batch body under `bounds`.
pub fn decode_batch_with<'a>(batch: &'a [u8], bounds: &Bounds) -> Result<Message<'a>, Refusal> {
    decode_batch_in(batch, bounds, false, false, false, false, false)
}

/// Decodes one batch body for a side that offers the QoS unit extension on its own INIT. It differs from
/// [`decode_batch_with`] in the INIT only: an INIT_SYN or an INIT_ACK may carry the extension, with or
/// without the size parameters, and the message says so. Any other extension is refused as before.
pub fn decode_batch_qos<'a>(batch: &'a [u8], bounds: &Bounds) -> Result<Message<'a>, Refusal> {
    decode_batch_in(batch, bounds, false, true, false, false, false)
}

/// Decodes one batch body for a listener built to admit clients. It differs from [`decode_batch_qos`], or from
/// [`decode_batch_with`] when `qos` is false, in one place: an INIT_SYN of `whatami` 2, a client's, is taken.
pub fn decode_batch_admitting<'a>(
    batch: &'a [u8],
    bounds: &Bounds,
    qos: bool,
) -> Result<Message<'a>, Refusal> {
    decode_batch_in(batch, bounds, false, qos, false, true, false)
}

/// Decodes one batch body for a listener with the router role. It differs from [`decode_batch_admitting`] in what a FRAME
/// may hold: the service form of a REQUEST, and the info extension of a queryable declared complete.
pub fn decode_batch_router<'a>(
    batch: &'a [u8],
    bounds: &Bounds,
    qos: bool,
) -> Result<Message<'a>, Refusal> {
    decode_batch_in(batch, bounds, false, qos, false, true, true)
}

/// Decodes one batch body for a connector with the client role. It differs from [`decode_batch_qos`], or from
/// [`decode_batch_with`] when `qos` is false, in one place: an INIT_ACK of `whatami` 0, a router's, is taken, and an
/// INIT_ACK of any other `whatami` is refused as `UnsupportedWhatami`.
pub fn decode_batch_client<'a>(
    batch: &'a [u8],
    bounds: &Bounds,
    qos: bool,
) -> Result<Message<'a>, Refusal> {
    decode_batch_in(batch, bounds, false, qos, true, false, false)
}

/// Decodes one batch body. `graph` is the one difference a graph session makes to a handshake message:
/// the INIT extensions an rmw_zenoh peer sends. Its FRAMEs are read by [`graph::decode_graph_batch`].
/// `qos` is the difference a side that offers QoS makes: the unit extension on either INIT.
fn decode_batch_in<'a>(
    batch: &'a [u8],
    bounds: &Bounds,
    graph: bool,
    qos: bool,
    client: bool,
    admit: bool,
    router: bool,
) -> Result<Message<'a>, Refusal> {
    if batch.is_empty() {
        return Err(Refusal::EmptyBatch);
    }
    if batch.len() > bounds.batch {
        return Err(Refusal::LengthExceedsBatch);
    }
    let mut reader = Reader::new(batch);
    let header = reader.u8()?;
    match header & ID_MASK {
        ID_INIT => init(reader, header, graph, qos, client, admit),
        ID_OPEN => open(reader, header),
        ID_CLOSE => close(reader, header),
        ID_KEEP_ALIVE => keep_alive(reader, header),
        ID_FRAME => frame(reader, header, bounds, client, router),
        _ => Err(Refusal::UnsupportedMessage),
    }
}

/// Reassembles length-prefixed batches from a TCP byte stream in fixed storage.
///
/// [`push`](Self::push) copies what fits and reports how much it took, so a
/// caller loops: push, drain every complete batch, push the remainder. A prefix
/// is judged as soon as both its bytes have arrived, wherever the chunk
/// boundaries fall.
pub struct StreamFramerOf<const N: usize> {
    buffer: [u8; N],
    len: usize,
}

/// The first release's framer: a 512-byte batch and its two-byte length.
pub type StreamFramer = StreamFramerOf<{ STREAM_LENGTH_BYTES + MAX_BATCH_BYTES }>;

impl<const N: usize> Default for StreamFramerOf<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> StreamFramerOf<N> {
    pub const fn new() -> Self {
        Self {
            buffer: [0; N],
            len: 0,
        }
    }

    /// Bytes held that do not yet form a complete batch, plus any complete one.
    pub const fn pending(&self) -> usize {
        self.len
    }

    /// Copies as much of `chunk` as fits and returns the number of bytes taken.
    pub fn push(&mut self, chunk: &[u8]) -> usize {
        let take = chunk.len().min(self.buffer.len() - self.len);
        self.buffer[self.len..self.len + take].copy_from_slice(&chunk[..take]);
        self.len += take;
        take
    }

    /// The next complete batch, `None` while more bytes are needed, or the
    /// refusal a length prefix draws. A refusal leaves the framer unusable.
    pub fn peek_batch(&self) -> Result<Option<&[u8]>, Refusal> {
        if self.len < STREAM_LENGTH_BYTES {
            return Ok(None);
        }
        let length = usize::from(u16::from_le_bytes([self.buffer[0], self.buffer[1]]));
        if length == 0 {
            return Err(Refusal::EmptyBatch);
        }
        if length > N.saturating_sub(STREAM_LENGTH_BYTES) {
            return Err(Refusal::LengthExceedsBatch);
        }
        let end = STREAM_LENGTH_BYTES + length;
        if self.len < end {
            return Ok(None);
        }
        Ok(Some(&self.buffer[STREAM_LENGTH_BYTES..end]))
    }

    /// Drops the batch [`peek_batch`](Self::peek_batch) returned.
    pub fn consume_batch(&mut self) {
        if self.len < STREAM_LENGTH_BYTES {
            return;
        }
        let length = usize::from(u16::from_le_bytes([self.buffer[0], self.buffer[1]]));
        let end = (STREAM_LENGTH_BYTES + length).min(self.len);
        self.buffer.copy_within(end..self.len, 0);
        self.len -= end;
    }
}
