//! Host tests for a client-role link that answers a late subscriber's history query.
//!
//! A link with the client role is driven through the handshake and the two REQUEST frames of the capture in
//! `scripts/lib/zenoh_rmw_durability_data.py`, through a scripted byte stream. It declares the topic alias and the history
//! queryable, takes each REQUEST the router forwarded, and answers it with the owner's three cached samples and the end. The
//! run reaches the test through `ZENOH_RMW_DURABILITY_RUNS`, one line: its name, the INIT_ACK, the OPEN_ACK and the two
//! REQUEST FRAMEs. The `[zenoh-exam] durabilitylink` lines are what `scripts/lib/zenoh_rmw_durability_link_exam.py` judges;
//! each is printed after the assertions of its scenario passed. The query is read from the session, as a token set is, and no
//! line quotes the exam's own bytes: every byte a line carries is a byte the link wrote or the session held.

use super::*;
use std::cell::RefCell;
use std::collections::VecDeque;
use std::rc::Rc;
use std::string::String;
use std::vec::Vec;

const TOPIC_KEY: &str = "0/durable/std_msgs::msg::dds_::String_/RIHS01_df668c740482bbd48fb39d76a70dfd4bd59db1288021743503259e948f6b1a18";
const HISTORY_KEY: &str = "0/durable/std_msgs::msg::dds_::String_/RIHS01_df668c740482bbd48fb39d76a70dfd4bd59db1288021743503259e948f6b1a18/@adv/pub/7eae5762969384bdc910b6e9a52ae51/21/_";
const NODE_KEY: &str = "@ros2_lv/0/0102030405060708090a0b0c0d0e0f10/0/0/NN/%/%/slime_node";
const ZID: [u8; 16] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];
const LEASE_MS: u64 = 10_000;
const INITIAL_SN: u32 = 7;
const PAYLOAD: usize = 14;
const KEY_BOUND: usize = 253;
const NOTICES: usize = 8;
const TOPIC_ALIAS: u32 = 15;
const HISTORY_ALIAS: u32 = 16;
const QUERYABLE: u32 = 16;
const NODE_TOKEN: u32 = 10;
/// The stock publisher's zenoh id, its responder entity and the entity of its sample source.
const PUBLISHER_ZID: [u8; 16] = [
    0x51, 0xae, 0x52, 0x9a, 0x6e, 0x0b, 0x91, 0xdc, 0x4b, 0x38, 0x69, 0x29, 0x76, 0xe5, 0xea, 0x07,
];
const RESPONDER_ENTITY: u8 = 22;
const SOURCE_ENTITY: u8 = 21;
const GID: [u8; 16] = [
    0x1f, 0xbe, 0x43, 0x73, 0xb3, 0xc3, 0xa1, 0x43, 0xf8, 0x6b, 0xa4, 0xcb, 0xb3, 0x23, 0x5f, 0x14,
];
/// The CDR of the string `hello`.
const SAMPLE_PAYLOAD: [u8; 14] = [0, 1, 0, 0, 6, 0, 0, 0, 0x68, 0x65, 0x6c, 0x6c, 0x6f, 0];
/// One cached sample: its stamp time, its source sequence number, and the sequence number and time of its attachment.
const CACHE: [(u64, u32, i64, i64); 3] = [
    (7_720_144_823_014_672_912, 6, 7, 1_797_486_288_243_590_631),
    (7_720_144_827_309_427_312, 7, 8, 1_797_486_289_243_540_265),
    (7_720_144_831_604_796_640, 8, 9, 1_797_486_290_243_633_099),
];

type DurabilityLink = LinkOf<Scripted, 514, 2, 2, KEY_BOUND, PAYLOAD, NOTICES, MAX_EVENTS>;

struct Run {
    name: String,
    ack: Vec<u8>,
    open_ack: Vec<u8>,
    requests: [Vec<u8>; 2],
}

fn unhex(text: &str) -> Vec<u8> {
    assert!(text.len().is_multiple_of(2), "an odd number of hex digits");
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).expect("hex digits"))
        .collect()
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

fn line(text: &str) {
    std::println!("[zenoh-exam] durabilitylink {text}");
}

fn framed(batch: &[u8]) -> Vec<u8> {
    let mut out = (batch.len() as u16).to_le_bytes().to_vec();
    out.extend_from_slice(batch);
    out
}

fn runs() -> Option<Vec<Run>> {
    let record = std::env::var("ZENOH_RMW_DURABILITY_RUNS").ok()?;
    Some(
        record
            .lines()
            .map(|row| {
                let fields: Vec<&str> = row.split(' ').collect();
                assert_eq!(
                    fields.len(),
                    5,
                    "a run is a name, two handshake batches and two requests"
                );
                Run {
                    name: String::from(fields[0]),
                    ack: unhex(fields[1]),
                    open_ack: unhex(fields[2]),
                    requests: [unhex(fields[3]), unhex(fields[4])],
                }
            })
            .collect(),
    )
}

#[derive(Default)]
struct Pipe {
    bytes: VecDeque<u8>,
}

/// One end of a scripted stream: it reads what the test feeds it and logs every byte the link writes. A budget of
/// `Some(n)` takes at most `n` more bytes, so a stalled stream leaves a batch in the link's send slot.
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

fn params() -> Params {
    let mut params = Params::DEMO;
    params.bounds.key = KEY_BOUND;
    params.bounds.payload = PAYLOAD;
    params.samples = NOTICES / 2;
    params.aliases = 2;
    params
}

fn config() -> Config<'static> {
    Config {
        zid: &ZID,
        lease_ms: LEASE_MS,
        initial_sn: INITIAL_SN,
        cookie: &[],
    }
}

fn sample_with(index: usize, entity: u8, source_entity: u8) -> encode::HistorySample<'static> {
    let (stamp, source_sequence, sequence, timestamp) = CACHE[index];
    encode::HistorySample {
        key: TOPIC_KEY,
        zid: &PUBLISHER_ZID,
        entity,
        stamp,
        stamp_zid: &PUBLISHER_ZID,
        source_entity,
        source_sequence,
        sequence,
        timestamp,
        gid: &GID,
        payload: &SAMPLE_PAYLOAD,
    }
}

fn sample(index: usize) -> encode::HistorySample<'static> {
    sample_with(index, RESPONDER_ENTITY, SOURCE_ENTITY)
}

struct Rig {
    link: DurabilityLink,
    rx: Rc<RefCell<Pipe>>,
    wrote: Rc<RefCell<Vec<u8>>>,
    budget: Rc<RefCell<Option<usize>>>,
}

impl Rig {
    /// A connector link, with the client role when `client` is set.
    fn connector(client: bool) -> Self {
        let rx = Rc::new(RefCell::new(Pipe::default()));
        let wrote = Rc::new(RefCell::new(Vec::new()));
        let budget = Rc::new(RefCell::new(None));
        let io = Scripted {
            rx: rx.clone(),
            wrote: wrote.clone(),
            budget: budget.clone(),
        };
        let link = DurabilityLink::with_params(io, Role::Connector, &config(), params(), 1)
            .expect("a link");
        let link = if client {
            link.with_client_role()
                .expect("a connector takes the client role")
        } else {
            link
        };
        Self {
            link,
            rx,
            wrote,
            budget,
        }
    }

    fn pump(&mut self) {
        let handle = self.link.handle();
        self.link
            .pump(handle, 0)
            .expect("the link takes the stream");
    }

    /// Pumps until a pump neither reads nor writes and no batch waits in the send slot.
    fn settle(&mut self) {
        for _ in 0..4000 {
            let handle = self.link.handle();
            let report = self
                .link
                .pump(handle, 0)
                .expect("the link takes the stream");
            if report.batches + report.sent_bytes == 0
                && !self.link.send_pending()
                && self.rx.borrow().bytes.is_empty()
            {
                return;
            }
        }
        panic!("the link did not settle");
    }

    fn feed(&mut self, bytes: &[u8], bytewise: bool) {
        if bytewise {
            for byte in bytes {
                self.rx.borrow_mut().bytes.push_back(*byte);
                self.pump();
            }
        } else {
            self.rx.borrow_mut().bytes.extend(bytes.iter().copied());
        }
    }

    fn written(&self) -> Vec<u8> {
        self.wrote.borrow().clone()
    }

    /// Opens the session: the INIT_SYN, the router's INIT_ACK, the OPEN_SYN and the router's OPEN_ACK.
    fn open(&mut self, run: &Run, bytewise: bool) {
        let handle = self.link.handle();
        self.link.open(handle, 0).expect("the INIT_SYN is queued");
        self.settle();
        for batch in [&run.ack, &run.open_ack] {
            self.feed(&framed(batch), bytewise);
            self.settle();
        }
        assert_eq!(self.link.session().state(), State::Open);
    }

    /// The topic alias and the history queryable, each queued and settled in turn.
    fn declare(&mut self) {
        let handle = self.link.handle();
        self.link
            .declare_topic_alias(handle, TOPIC_ALIAS, TOPIC_KEY)
            .expect("the topic alias is queued");
        self.settle();
        self.link
            .declare_queryable(handle, QUERYABLE, HISTORY_ALIAS, HISTORY_KEY)
            .expect("the history queryable is queued");
        self.settle();
    }

    fn send_sample(&mut self, index: usize) -> Result<(), Error> {
        let handle = self.link.handle();
        self.link.send_history_sample(handle, &sample(index))
    }

    fn end(&mut self) -> Result<(), Error> {
        let handle = self.link.handle();
        self.link.end_history_query(handle)
    }

    /// Feeds a REQUEST and settles, as the router forwards it.
    fn take_request(&mut self, request: &[u8], bytewise: bool) {
        self.feed(&framed(request), bytewise);
        self.settle();
    }
}

fn class(error: Error) -> &'static str {
    match error {
        Error::Session(error) => error.class(),
        Error::Encode(_) => "encode",
        Error::SendBusy => "send-busy",
        other => panic!("a refusal the exam does not name: {other:?}"),
    }
}

/// Prints that the refusal just made wrote no byte to the stream, after the stream had every chance to take one.
fn untouched(rig: &mut Rig, label: &str, before: usize) {
    rig.settle();
    let wrote = rig.written()[before..].to_vec();
    assert!(wrote.is_empty(), "{label} wrote {}", hex(&wrote));
    line(&std::format!("untouched {label} wrote=none"));
}

fn run_session(run: &Run, mode_name: &str, bytewise: bool) {
    let mut rig = Rig::connector(true);
    rig.open(run, bytewise);
    rig.declare();
    line(&std::format!(
        "sent {} {mode_name} {}",
        run.name,
        hex(&rig.written())
    ));

    for request in &run.requests {
        // The REQUEST arrives, and the owner reads the query from the session, as it reads a token set. The notices taken
        // first are those of the handshake and the declarations, so what is counted after the request is what it raised.
        while rig.link.next_notice().is_some() {}
        rig.take_request(request, bytewise);
        let mut raised = 0;
        while rig.link.next_notice().is_some() {
            raised += 1;
        }
        let id = rig
            .link
            .session()
            .peer_request()
            .expect("the session holds the query");
        let parameters = String::from_utf8(
            rig.link
                .session()
                .peer_parameters()
                .expect("the query holds its parameters")
                .to_vec(),
        )
        .expect("the parameters are text");
        line(&std::format!(
            "request {} {mode_name} id={id} parameters={parameters}",
            run.name
        ));
        line(&std::format!(
            "notices {} {mode_name} id={id} after-request={raised}",
            run.name
        ));

        let before = rig.written().len();
        for index in 0..CACHE.len() {
            rig.send_sample(index).expect("the sample is queued");
            rig.settle();
            assert_eq!(
                rig.link.session().peer_request(),
                Some(id),
                "a sample keeps the request open"
            );
        }
        rig.end().expect("the end is queued");
        rig.settle();
        let wrote = rig.written()[before..].to_vec();
        let held = match rig.link.session().peer_request() {
            None => String::from("none"),
            Some(id) => std::format!("{id}"),
        };
        line(&std::format!(
            "answered {} {mode_name} id={id} wrote={} request={held}",
            run.name,
            hex(&wrote)
        ));
    }
    line(&std::format!("ok {}-{mode_name}", run.name));
}

#[test]
fn the_durability_link_exam() {
    let Some(runs) = runs() else {
        return;
    };
    for run in &runs {
        line(&std::format!(
            "fed {} {} {} {} {}",
            run.name,
            hex(&run.ack),
            hex(&run.open_ack),
            hex(&run.requests[0]),
            hex(&run.requests[1])
        ));
        for (mode_name, bytewise) in [("whole", false), ("bytewise", true)] {
            run_session(run, mode_name, bytewise);
        }
    }
    let run = &runs[0];

    // A sample with no client role: the link has no query to answer and may not write one.
    let mut rig = Rig::connector(false);
    let before = rig.written().len();
    let error = rig
        .send_sample(0)
        .expect_err("a link with no role answers nothing");
    line(&std::format!(
        "refused sample-with-no-client-role {}",
        class(error)
    ));
    untouched(&mut rig, "sample-with-no-client-role", before);

    // A sample before any request, with the session open.
    let mut rig = Rig::connector(true);
    rig.open(run, false);
    rig.declare();
    let before = rig.written().len();
    let error = rig.send_sample(0).expect_err("no request is held");
    line(&std::format!(
        "refused sample-before-any-request {}",
        class(error)
    ));
    untouched(&mut rig, "sample-before-any-request", before);

    // An end before any request, with the session open.
    let mut rig = Rig::connector(true);
    rig.open(run, false);
    rig.declare();
    let before = rig.written().len();
    let error = rig.end().expect_err("no request is held");
    line(&std::format!(
        "refused end-before-any-request {}",
        class(error)
    ));
    untouched(&mut rig, "end-before-any-request", before);

    // A topic alias before the session is open.
    let mut rig = Rig::connector(true);
    let handle = rig.link.handle();
    let before = rig.written().len();
    let error = rig
        .link
        .declare_topic_alias(handle, TOPIC_ALIAS, TOPIC_KEY)
        .expect_err("the session is not open");
    line(&std::format!(
        "refused topic-alias-before-the-session-is-open {}",
        class(error)
    ));
    untouched(&mut rig, "topic-alias-before-the-session-is-open", before);
    // The cause is gone once the session opens: the same declaration is queued, which a link that kept it would refuse.
    rig.open(run, false);
    let retried = match rig.link.declare_topic_alias(handle, TOPIC_ALIAS, TOPIC_KEY) {
        Ok(()) => "queued",
        Err(error) => class(error),
    };
    line(&std::format!(
        "retried topic-alias-before-the-session-is-open retry={retried}"
    ));

    // A sample while the send slot holds a batch: a stalled stream takes no byte.
    let mut rig = Rig::connector(true);
    rig.open(run, false);
    rig.declare();
    rig.take_request(&run.requests[0], false);
    let id = rig
        .link
        .session()
        .peer_request()
        .expect("a request is held");
    *rig.budget.borrow_mut() = Some(0);
    let handle = rig.link.handle();
    rig.link
        .declare_token(handle, NODE_TOKEN + 1, NODE_KEY)
        .expect("a token fills the slot");
    rig.pump();
    assert!(rig.link.send_pending(), "the slot is busy");
    let error = rig.send_sample(0).expect_err("the send slot is busy");
    line(&std::format!(
        "refused sample-while-the-send-slot-is-busy {}",
        class(error)
    ));
    assert_eq!(rig.link.session().peer_request(), Some(id));
    // The refusal wrote nothing of its own: with the stream free again it takes the batch that was already waiting, and no
    // byte more.
    let before_free = rig.written().len();
    *rig.budget.borrow_mut() = None;
    rig.settle();
    let wrote = rig.written()[before_free..].to_vec();
    line(&std::format!(
        "untouched sample-while-the-send-slot-is-busy wrote={}",
        hex(&wrote)
    ));
    // The refusal changed nothing: the same sample is queued, which a link that spent a sequence number on the refused try,
    // or kept half of it, would not write as it would have.
    let before_retry = rig.written().len();
    let retried = match rig.send_sample(0) {
        Ok(()) => "queued",
        Err(error) => class(error),
    };
    line(&std::format!(
        "retried sample-while-the-send-slot-is-busy retry={retried}"
    ));
    rig.settle();
    let wrote = rig.written()[before_retry..].to_vec();
    line(&std::format!(
        "resent sample-while-the-send-slot-is-busy wrote={}",
        hex(&wrote)
    ));
    let held = rig
        .link
        .session()
        .peer_request()
        .expect("a request is held");
    line(&std::format!(
        "kept sample-while-the-send-slot-is-busy request={held}"
    ));

    // A topic alias whose key is over the bound the link is declared with.
    let mut rig = Rig::connector(true);
    rig.open(run, false);
    let handle = rig.link.handle();
    let long = "k".repeat(KEY_BOUND + 1);
    let before = rig.written().len();
    let error = rig
        .link
        .declare_topic_alias(handle, TOPIC_ALIAS, &long)
        .expect_err("a key over the bound");
    line(&std::format!(
        "refused topic-alias-with-a-key-over-the-bound {}",
        class(error)
    ));
    untouched(&mut rig, "topic-alias-with-a-key-over-the-bound", before);
    // The refused key took no alias slot: a key within the bound is declared on the same alias.
    let retried = match rig.link.declare_topic_alias(handle, TOPIC_ALIAS, TOPIC_KEY) {
        Ok(()) => "queued",
        Err(error) => class(error),
    };
    line(&std::format!(
        "retried topic-alias-with-a-key-over-the-bound retry={retried}"
    ));

    // A sample whose entity id needs more than one byte: the refusal leaves the request held.
    let mut rig = Rig::connector(true);
    rig.open(run, false);
    rig.declare();
    rig.take_request(&run.requests[0], false);
    let id = rig
        .link
        .session()
        .peer_request()
        .expect("a request is held");
    let before = rig.written().len();
    let handle = rig.link.handle();
    let error = rig
        .link
        .send_history_sample(handle, &sample_with(0, 200, SOURCE_ENTITY))
        .expect_err("an entity id over 0x7f");
    line(&std::format!(
        "refused sample-with-an-entity-id-over-0x7f {}",
        class(error)
    ));
    untouched(&mut rig, "sample-with-an-entity-id-over-0x7f", before);
    assert_eq!(rig.link.session().peer_request(), Some(id));
    line(&std::format!(
        "kept sample-with-an-entity-id-over-0x7f request={id}"
    ));
}
