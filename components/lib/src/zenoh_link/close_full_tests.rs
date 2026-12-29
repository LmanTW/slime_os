//! Host tests for a link that ends while its send window holds a batch.
//!
//! A listener link is driven through the handshake with batches the test writes itself, then ended by a stream refusal, a
//! stream that stalls past the retry limit, or the peer's lease running out, with none, some or all of its send slots
//! holding a batch the stream has not taken. The stream takes no byte until the test lifts its budget, so the bytes the
//! link wrote afterwards are what a peer would read. The `[zenoh-exam] closefull` lines are what
//! `scripts/lib/zenoh_close_full_exam.py` judges; each is printed after the assertions of its scenario passed.

use super::*;
use crate::zenoh_profile0::session::Params;
use crate::zenoh_rmw_link::{GraphHandle, GraphLinkError, GraphLinkOf};
use std::cell::RefCell;
use std::collections::VecDeque;
use std::rc::Rc;
use std::string::String;
use std::vec::Vec;

const KEY: &str = "0/chatter/std_msgs::msg::dds_::String_/RIHS01_df668c740482bbd48fb39d76a70dfd4bd59db1288021743503259e948f6b1a18";
const ZID: [u8; 8] = [0xb1, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8];
const PEER_ZID: [u8; 8] = [0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8];
const COOKIE: &[u8] = b"close-full-cookie";
const LEASE_MS: u64 = 2000;
const OUR_SN: u32 = 100;
const PEER_SN: u32 = 7;
const SUBSCRIPTION: u32 = 1;
const STALL_AT: u64 = 100;
const REFUSAL_AT: u64 = 700;
const EXPIRY_AT: u64 = 3000;
const AFTER_AT: u64 = 3100;

type Node<const W: usize> = LinkOf<
    Scripted,
    DEMO_FRAMED,
    1,
    2,
    MAX_KEY_BYTES,
    MAX_PAYLOAD_BYTES,
    DEMO_NOTICES,
    MAX_EVENTS,
    1,
    W,
>;
type Graph = GraphLinkOf<Scripted, 512, 32, 32, 253, 4>;

fn line(text: &str) {
    std::println!("[zenoh-exam] closefull {text}");
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut out = String::new();
    for byte in bytes {
        write!(out, "{byte:02x}").expect("a string takes the digits");
    }
    if out.is_empty() {
        String::from("-")
    } else {
        out
    }
}

fn framed(batch: &[u8]) -> Vec<u8> {
    let mut out = (batch.len() as u16).to_le_bytes().to_vec();
    out.extend_from_slice(batch);
    out
}

#[derive(Default)]
struct Pipe {
    bytes: VecDeque<u8>,
}

/// One end of a scripted stream: it reads what the test feeds it and logs every byte it takes. `budget` is how many more
/// bytes `send` takes; `None` takes every byte.
struct Scripted {
    rx: Rc<RefCell<Pipe>>,
    wrote: Rc<RefCell<Vec<u8>>>,
    budget: Rc<RefCell<Option<usize>>>,
}

impl ByteLink for Scripted {
    fn send(&mut self, buf: &[u8]) -> Result<usize, LinkError> {
        let left = *self.budget.borrow();
        let take = left.map_or(buf.len(), |left| left.min(buf.len()));
        if let Some(left) = left {
            *self.budget.borrow_mut() = Some(left - take);
        }
        self.wrote.borrow_mut().extend_from_slice(&buf[..take]);
        Ok(take)
    }

    fn recv(&mut self, buf: &mut [u8]) -> Result<usize, LinkError> {
        let mut pipe = self.rx.borrow_mut();
        let mut count = 0;
        while count < buf.len() {
            match pipe.bytes.pop_front() {
                Some(byte) => {
                    buf[count] = byte;
                    count += 1;
                }
                None => break,
            }
        }
        Ok(count)
    }

    fn eof(&self) -> bool {
        false
    }
}

fn config() -> Config<'static> {
    Config {
        zid: &ZID,
        lease_ms: LEASE_MS,
        initial_sn: OUR_SN,
        cookie: COOKIE,
    }
}

fn plain_class(error: Error) -> &'static str {
    match error {
        Error::Stream(refusal) => refusal.name(),
        Error::Session(error) => error.class(),
        Error::Link(_) => "link",
        Error::RetryLimit => "retry-limit",
        _ => "other",
    }
}

/// What the scenarios need of a link, whichever type it is.
trait Subject {
    fn pump(&mut self, now: u64) -> Result<(), &'static str>;
    fn declare(&mut self);
    /// Queues a Put on the key the peer declared a subscriber for.
    fn put(&mut self);
    fn open(&self) -> bool;
    fn closed(&self) -> bool;
    fn pending(&self) -> bool;
}

const GID: [u8; 16] = [0xe0; 16];

fn attachment() -> [u8; 33] {
    crate::zenoh_profile0::encode::attachment(1, 1001, &GID).expect("attachment")
}

struct Plain<const W: usize> {
    link: Node<W>,
}

impl<const W: usize> Subject for Plain<W> {
    fn pump(&mut self, now: u64) -> Result<(), &'static str> {
        let handle = self.link.handle();
        self.link.pump(handle, now).map(|_| ()).map_err(plain_class)
    }
    fn declare(&mut self) {
        let handle = self.link.handle();
        self.link
            .declare_subscriber(handle, SUBSCRIPTION, KEY)
            .expect("the declaration is queued");
    }
    fn put(&mut self) {
        let handle = self.link.handle();
        self.link
            .publish(handle, KEY, &attachment(), &[1, 2, 3, 4])
            .expect("the Put is queued");
    }
    fn open(&self) -> bool {
        self.link.is_open()
    }
    fn closed(&self) -> bool {
        self.link.is_closed()
    }
    fn pending(&self) -> bool {
        self.link.send_pending()
    }
}

struct Graphed {
    link: Graph,
    handle: GraphHandle,
}

impl Subject for Graphed {
    fn pump(&mut self, now: u64) -> Result<(), &'static str> {
        self.link
            .pump(self.handle, now)
            .map(|_| ())
            .map_err(GraphLinkError::class)
    }
    fn declare(&mut self) {
        self.link
            .declare_subscriber(self.handle, SUBSCRIPTION, KEY)
            .expect("the declaration is queued");
    }
    fn put(&mut self) {
        self.link
            .send_put(self.handle, KEY, &attachment(), &[1, 2, 3, 4])
            .expect("the Put is queued");
    }
    fn open(&self) -> bool {
        self.link.is_open()
    }
    fn closed(&self) -> bool {
        self.link.is_closed()
    }
    fn pending(&self) -> bool {
        self.link.send_pending()
    }
}

/// The links under test. `client` says the peer announces itself as a client, which only a link with the router role takes.
struct Kind {
    name: &'static str,
    windows: usize,
    client: bool,
    build: fn(Scripted) -> Box<dyn Subject>,
}

fn plain<const W: usize>(io: Scripted) -> Plain<W> {
    Plain {
        link: Node::<W>::with_params(io, Role::Listener, &config(), Params::DEMO, 1)
            .expect("a link"),
    }
}

fn plain_one(io: Scripted) -> Box<dyn Subject> {
    Box::new(plain::<1>(io))
}

fn plain_two(io: Scripted) -> Box<dyn Subject> {
    Box::new(plain::<2>(io))
}

fn router_one(io: Scripted) -> Box<dyn Subject> {
    let Plain { link } = plain::<1>(io);
    Box::new(Plain {
        link: link.with_router_role().expect("the router role"),
    })
}

fn graph_one(io: Scripted) -> Box<dyn Subject> {
    let link =
        Graph::new(io, Role::Listener, &config(), Params::GRAPH, 0, 1).expect("a graph link");
    let handle = link.handle();
    Box::new(Graphed { link, handle })
}

const KINDS: [Kind; 4] = [
    Kind {
        name: "plain-w1",
        windows: 1,
        client: false,
        build: plain_one,
    },
    Kind {
        name: "plain-w2",
        windows: 2,
        client: false,
        build: plain_two,
    },
    Kind {
        name: "graph-w1",
        windows: 1,
        client: false,
        build: graph_one,
    },
    Kind {
        name: "router-w1",
        windows: 1,
        client: true,
        build: router_one,
    },
];

#[derive(Clone, Copy)]
enum Trigger {
    /// A zero length prefix, which the stream framer refuses.
    Refusal,
    /// The stream takes no byte until the retry limit is passed.
    Stall,
    /// The peer says nothing until its lease has run out.
    Lease,
}

impl Trigger {
    fn name(self) -> &'static str {
        match self {
            Self::Refusal => "refusal",
            Self::Stall => "stall",
            Self::Lease => "lease",
        }
    }
}

/// Ends a link of `kind` by `trigger` while `held` of its send slots hold a batch, and prints what it wrote afterwards.
fn scenario(kind: &Kind, trigger: Trigger, held: usize) {
    let rx = Rc::new(RefCell::new(Pipe::default()));
    let wrote = Rc::new(RefCell::new(Vec::new()));
    let budget = Rc::new(RefCell::new(None));
    let mut link = (kind.build)(Scripted {
        rx: rx.clone(),
        wrote: wrote.clone(),
        budget: budget.clone(),
    });
    let label = std::format!("{} {} held={held}", kind.name, trigger.name());

    let mut syn = [0u8; 64];
    let used = if kind.client {
        crate::zenoh_profile0::encode::init_syn_client(&mut syn, &PEER_ZID, u16::MAX)
    } else {
        crate::zenoh_profile0::encode::init_syn(&mut syn, &PEER_ZID, u16::MAX)
    }
    .expect("INIT_SYN");
    let mut open_syn = [0u8; 64];
    let opened = crate::zenoh_profile0::encode::open_syn(&mut open_syn, LEASE_MS, PEER_SN, COOKIE)
        .expect("OPEN_SYN");
    let mut subscribe = [0u8; 256];
    let subscribed = {
        let mut frame = crate::zenoh_profile0::encode::FrameEncoder::new(&mut subscribe, PEER_SN)
            .expect("a frame");
        frame
            .declare_subscriber(7, crate::zenoh_profile0::Mapping::Sender, KEY)
            .expect("the peer's declaration");
        frame.finish().expect("the frame")
    };
    for batch in [&syn[..used], &open_syn[..opened], &subscribe[..subscribed]] {
        rx.borrow_mut().bytes.extend(framed(batch));
        for _ in 0..4 {
            link.pump(0).expect("the handshake");
        }
    }
    assert!(link.open(), "{label}: the session is open");
    assert!(!link.pending(), "{label}: the handshake left no batch");
    wrote.borrow_mut().clear();

    // The stream takes nothing from here on, so each batch the link frames stays in its send window.
    *budget.borrow_mut() = Some(0);
    assert!(held <= kind.windows, "{label}: more batches than slots");
    if held >= 1 {
        link.declare();
    }
    if held >= 2 {
        link.put();
    }
    assert_eq!(
        link.pending(),
        held != 0,
        "{label}: the window holds a batch"
    );

    let ended = match trigger {
        Trigger::Refusal => {
            rx.borrow_mut().bytes.extend([0u8, 0u8]);
            link.pump(REFUSAL_AT)
                .expect_err("the stream refuses a zero length")
        }
        Trigger::Lease => {
            link.pump(EXPIRY_AT)
                .expect("the pump that expires the lease");
            "none"
        }
        Trigger::Stall => {
            let mut class = "none";
            for _ in 0..8 {
                if let Err(error) = link.pump(STALL_AT) {
                    class = error;
                    break;
                }
            }
            class
        }
    };
    assert!(link.closed(), "{label}: the link ended");
    assert_eq!(wrote.borrow().len(), 0, "{label}: the stream took no byte");

    // The stream takes bytes again, and the link is pumped as an owner would pump a link that ended.
    *budget.borrow_mut() = None;
    for _ in 0..4 {
        let _ = link.pump(AFTER_AT);
    }
    line(&std::format!(
        "{label} ended={ended} wrote={} pending={}",
        hex(&wrote.borrow()),
        u8::from(link.pending())
    ));
}

#[test]
fn the_full_slot_close_exam() {
    for kind in &KINDS {
        for trigger in [Trigger::Refusal, Trigger::Stall, Trigger::Lease] {
            for held in 0..=kind.windows {
                if matches!(trigger, Trigger::Stall) && held == 0 {
                    continue;
                }
                scenario(kind, trigger, held);
            }
        }
    }
}
