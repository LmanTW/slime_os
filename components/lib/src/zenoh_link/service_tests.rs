//! Host tests for a client-role link that serves a ROS service call.
//!
//! A link with the client role is driven through the handshake of the runs `rmw_zenohd` wrote, through a scripted byte
//! stream. It declares the service and the tokens of the node and of its service server, takes the REQUEST the router
//! forwarded, and answers it. The runs reach the test through `ZENOH_RMW_SERVICE_RUNS`, one run to a line: its name, the
//! INIT_SYN, the INIT_ACK, the OPEN_ACK and the REQUEST FRAME. The `[zenoh-exam] servicelink` lines are what
//! `scripts/lib/zenoh_rmw_service_link_exam.py` judges; each is printed after the assertions of its scenario passed. The
//! call is read from the session, as a token set is, and no line quotes the exam's own bytes: every byte a line carries is
//! a byte the link wrote or the session held.

use super::*;
use std::cell::RefCell;
use std::collections::VecDeque;
use std::rc::Rc;
use std::string::String;
use std::vec::Vec;

const SERVICE_KEY: &str = "0/add_two_ints/example_interfaces::srv::dds_::AddTwoInts_/RIHS01_e118de6bf5eeb66a2491b5bda11202e7b68f198d6f67922cf30364858239c81a";
const NODE_KEY: &str = "@ros2_lv/0/0102030405060708090a0b0c0d0e0f10/0/0/NN/%/%/slime_node";
const SERVER_KEY: &str = "@ros2_lv/0/0102030405060708090a0b0c0d0e0f10/0/3/SS/%/%/slime_node/%add_two_ints/example_interfaces::srv::dds_::AddTwoInts_/RIHS01_e118de6bf5eeb66a2491b5bda11202e7b68f198d6f67922cf30364858239c81a/::,:,:,:,,";
const ZID: [u8; 16] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];
const LEASE_MS: u64 = 10_000;
const INITIAL_SN: u32 = 7;
const PAYLOAD: usize = 12;
const KEY_BOUND: usize = 253;
const NOTICES: usize = 8;
const QUERYABLE: u32 = 1;
const ALIAS: u32 = 1;
const NODE_TOKEN: u32 = 10;
const SERVER_TOKEN: u32 = 13;
const REPLY_TIMESTAMP: i64 = 1_000_000_000;
const REPLY_GID: [u8; 16] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
const REPLY_PAYLOAD: [u8; 12] = [0, 1, 0, 0, 5, 0, 0, 0, 0, 0, 0, 0];

type ServiceLink = LinkOf<Scripted, 514, 1, 2, KEY_BOUND, PAYLOAD, NOTICES, MAX_EVENTS>;

struct Run {
    name: String,
    ack: Vec<u8>,
    open_ack: Vec<u8>,
    request: Vec<u8>,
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
    std::println!("[zenoh-exam] servicelink {text}");
}

fn framed(batch: &[u8]) -> Vec<u8> {
    let mut out = (batch.len() as u16).to_le_bytes().to_vec();
    out.extend_from_slice(batch);
    out
}

fn runs() -> Option<Vec<Run>> {
    let record = std::env::var("ZENOH_RMW_SERVICE_RUNS").ok()?;
    Some(
        record
            .lines()
            .map(|row| {
                let fields: Vec<&str> = row.split(' ').collect();
                assert_eq!(
                    fields.len(),
                    5,
                    "a run is a name, three handshake batches and a request"
                );
                Run {
                    name: String::from(fields[0]),
                    ack: unhex(fields[2]),
                    open_ack: unhex(fields[3]),
                    request: unhex(fields[4]),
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

struct Rig {
    link: ServiceLink,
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
        let link =
            ServiceLink::with_params(io, Role::Connector, &config(), params(), 1).expect("a link");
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

    /// The service and the two tokens, each queued and settled in turn.
    fn declare(&mut self) {
        let handle = self.link.handle();
        self.link
            .declare_queryable(handle, QUERYABLE, ALIAS, SERVICE_KEY)
            .expect("the service is queued");
        self.settle();
        self.link
            .declare_token(handle, NODE_TOKEN, NODE_KEY)
            .expect("the node token is queued");
        self.settle();
        self.link
            .declare_token(handle, SERVER_TOKEN, SERVER_KEY)
            .expect("the server token is queued");
        self.settle();
    }

    fn answer(&mut self) -> Result<(), Error> {
        let handle = self.link.handle();
        self.link.answer_service(
            handle,
            SERVICE_KEY,
            &ZID,
            REPLY_TIMESTAMP,
            &REPLY_GID,
            &REPLY_PAYLOAD,
        )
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

    // The REQUEST arrives, and the owner reads the call from the session, as it reads a token set. The notices of the
    // handshake and of the declarations are taken first, so what is counted after the request is what the request raised.
    while rig.link.next_notice().is_some() {}
    rig.feed(&framed(&run.request), bytewise);
    rig.settle();
    let mut raised = 0;
    while rig.link.next_notice().is_some() {
        raised += 1;
    }
    let id = rig
        .link
        .session()
        .peer_request()
        .expect("the session holds the call");
    let body = rig
        .link
        .session()
        .peer_call()
        .expect("the call has a body")
        .to_vec();
    let attachment = *rig
        .link
        .session()
        .peer_attachment()
        .expect("the call has an attachment");
    line(&std::format!(
        "request {} {mode_name} id={id} body={} attachment={}",
        run.name,
        hex(&body),
        hex(&attachment)
    ));

    line(&std::format!(
        "notices {} {mode_name} after-request={raised}",
        run.name
    ));
    let before = rig.written().len();
    rig.answer().expect("the answer is queued");
    rig.settle();
    let wrote = rig.written()[before..].to_vec();
    let held = match rig.link.session().peer_request() {
        None => String::from("none"),
        Some(id) => std::format!("{id}"),
    };
    line(&std::format!(
        "answered {} {mode_name} wrote={} request={held}",
        run.name,
        hex(&wrote)
    ));
    line(&std::format!("ok {}-{mode_name}", run.name));
}

#[test]
fn the_service_link_exam() {
    let Some(runs) = runs() else {
        return;
    };
    for run in &runs {
        line(&std::format!(
            "fed {} {} {} {}",
            run.name,
            hex(&run.ack),
            hex(&run.open_ack),
            hex(&run.request)
        ));
        for (mode_name, bytewise) in [("whole", false), ("bytewise", true)] {
            run_session(run, mode_name, bytewise);
        }
    }
    let run = &runs[0];

    // An answer with no client role: the link has no call to answer and may not write one.
    let mut rig = Rig::connector(false);
    let before = rig.written().len();
    let error = rig
        .answer()
        .expect_err("a link with no role answers nothing");
    line(&std::format!(
        "refused answer-with-no-client-role {}",
        class(error)
    ));
    untouched(&mut rig, "answer-with-no-client-role", before);

    // An answer before any request, with the session open.
    let mut rig = Rig::connector(true);
    rig.open(run, false);
    rig.declare();
    let before = rig.written().len();
    let error = rig.answer().expect_err("no request is held");
    line(&std::format!(
        "refused answer-before-any-request {}",
        class(error)
    ));
    untouched(&mut rig, "answer-before-any-request", before);

    // A queryable before the session is open.
    let mut rig = Rig::connector(true);
    let handle = rig.link.handle();
    let before = rig.written().len();
    let error = rig
        .link
        .declare_queryable(handle, QUERYABLE, ALIAS, SERVICE_KEY)
        .expect_err("the session is not open");
    line(&std::format!(
        "refused queryable-before-the-session-is-open {}",
        class(error)
    ));
    untouched(&mut rig, "queryable-before-the-session-is-open", before);
    // The cause is gone once the session opens: the same declaration is queued, which a link that kept it would refuse.
    rig.open(run, false);
    let retried = match rig
        .link
        .declare_queryable(handle, QUERYABLE, ALIAS, SERVICE_KEY)
    {
        Ok(()) => "queued",
        Err(error) => class(error),
    };
    line(&std::format!(
        "retried queryable-before-the-session-is-open retry={retried}"
    ));

    // A second queryable: the session holds one.
    let mut rig = Rig::connector(true);
    rig.open(run, false);
    let handle = rig.link.handle();
    rig.link
        .declare_queryable(handle, QUERYABLE, ALIAS, SERVICE_KEY)
        .expect("the first queryable is queued");
    rig.settle();
    let before = rig.written().len();
    let error = rig
        .link
        .declare_queryable(handle, QUERYABLE + 1, ALIAS + 1, SERVICE_KEY)
        .expect_err("a second queryable");
    line(&std::format!("refused second-queryable {}", class(error)));
    untouched(&mut rig, "second-queryable", before);

    // A queryable while the send slot holds a batch: a stalled stream takes no byte.
    let mut rig = Rig::connector(true);
    rig.open(run, false);
    let handle = rig.link.handle();
    *rig.budget.borrow_mut() = Some(0);
    rig.link
        .declare_token(handle, NODE_TOKEN, NODE_KEY)
        .expect("the node token is queued");
    rig.pump();
    assert!(
        rig.link.send_pending(),
        "the stalled stream left the token in the slot"
    );
    let error = rig
        .link
        .declare_queryable(handle, QUERYABLE, ALIAS, SERVICE_KEY)
        .expect_err("the send slot is busy");
    line(&std::format!(
        "refused queryable-while-the-send-slot-is-busy {}",
        class(error)
    ));
    // The refusal wrote nothing of its own: with the stream free again it takes the batch that was already waiting, and
    // no byte more.
    let before_free = rig.written().len();
    *rig.budget.borrow_mut() = None;
    rig.settle();
    let wrote = rig.written()[before_free..].to_vec();
    line(&std::format!(
        "untouched queryable-while-the-send-slot-is-busy wrote={}",
        hex(&wrote)
    ));
    // The refusal changed nothing: the same declaration is queued, which a session that kept the refused queryable would
    // refuse as `queryable-limit`.
    let retried = match rig
        .link
        .declare_queryable(handle, QUERYABLE, ALIAS, SERVICE_KEY)
    {
        Ok(()) => "queued",
        Err(error) => class(error),
    };
    line(&std::format!(
        "kept queryable-while-the-send-slot-is-busy retry={retried}"
    ));

    // An answer while the send slot holds a batch: the refusal leaves the request held.
    let mut rig = Rig::connector(true);
    rig.open(run, false);
    rig.declare();
    rig.feed(&framed(&run.request), false);
    rig.settle();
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
    let error = rig.answer().expect_err("the send slot is busy");
    line(&std::format!(
        "refused answer-while-the-send-slot-is-busy {}",
        class(error)
    ));
    assert_eq!(rig.link.session().peer_request(), Some(id));
    let before_free = rig.written().len();
    *rig.budget.borrow_mut() = None;
    rig.settle();
    let wrote = rig.written()[before_free..].to_vec();
    line(&std::format!(
        "untouched answer-while-the-send-slot-is-busy wrote={}",
        hex(&wrote)
    ));
    line(&std::format!(
        "kept answer-while-the-send-slot-is-busy request={id}"
    ));

    // A queryable whose key is over the bound the link is declared with.
    let mut rig = Rig::connector(true);
    rig.open(run, false);
    let handle = rig.link.handle();
    let long = "k".repeat(KEY_BOUND + 1);
    let before = rig.written().len();
    let error = rig
        .link
        .declare_queryable(handle, QUERYABLE, ALIAS, &long)
        .expect_err("a key over the bound");
    line(&std::format!(
        "refused queryable-with-a-key-over-the-bound {}",
        class(error)
    ));
    untouched(&mut rig, "queryable-with-a-key-over-the-bound", before);
    // The refused key took no alias slot: a key within the bound is declared on the same alias.
    let retried = match rig
        .link
        .declare_queryable(handle, QUERYABLE, ALIAS, SERVICE_KEY)
    {
        Ok(()) => "queued",
        Err(error) => class(error),
    };
    line(&std::format!(
        "retried queryable-with-a-key-over-the-bound retry={retried}"
    ));
}
