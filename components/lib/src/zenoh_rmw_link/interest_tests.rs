//! Host tests for the INTEREST a graph link with the client role writes.
//!
//! A graph link with the client role is driven through the handshake of the capture in
//! `scripts/lib/zenoh_rmw_graph_interest_data.py`, through a scripted byte stream. It writes one INTEREST for the liveliness
//! tokens, takes the seven FRAMEs the router answered with, and holds the tokens and key aliases they declare. The run
//! reaches the test through `ZENOH_RMW_GRAPH_INTEREST_RUNS`, one line: its name, the INIT_ACK, the OPEN_ACK, the INTEREST FRAME
//! the client wrote and the answer FRAMEs. The batch the refusal that is fed bytes gets reaches it through
//! `ZENOH_RMW_GRAPH_INTEREST_REFUSED`. The `[zenoh-exam] graphinterest` lines are what
//! `scripts/lib/zenoh_rmw_graph_interest_exam.py` judges; each is printed after the assertions of its scenario passed. The
//! keys the `held` line prints are read from the link's own graph, so the exam sees which key each token was held under.

use super::*;
use crate::zenoh_profile0::graph::decode_graph_batch;
use std::cell::RefCell;
use std::collections::VecDeque;
use std::rc::Rc;
use std::string::String;
use std::vec::Vec;

const ZID: [u8; 16] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];
const LEASE_MS: u64 = 10_000;
const INITIAL_SN: u32 = 7;
const FRAMED: usize = 512;
const SLOTS: usize = 32;
const KEY_BYTES: usize = 253;
const ENTITIES: usize = 16;
const QUEUE: usize = 8;
const PAYLOAD: usize = 32;
const INTEREST_ID: u32 = 4;
const INTEREST_KEY: &str = "@ros2_lv/0/**";
const NODE_ID: u32 = 10;

type InterestLink =
    GraphLinkOf<Scripted, FRAMED, SLOTS, SLOTS, KEY_BYTES, ENTITIES, QUEUE, PAYLOAD>;

struct Run {
    name: String,
    ack: Vec<u8>,
    open_ack: Vec<u8>,
    interest: Vec<u8>,
    answer: Vec<Vec<u8>>,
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
    std::println!("[zenoh-exam] graphinterest {text}");
}

fn framed(batch: &[u8]) -> Vec<u8> {
    let mut out = (batch.len() as u16).to_le_bytes().to_vec();
    out.extend_from_slice(batch);
    out
}

fn runs() -> Option<Vec<Run>> {
    let record = std::env::var("ZENOH_RMW_GRAPH_INTEREST_RUNS").ok()?;
    Some(
        record
            .lines()
            .map(|row| {
                let fields: Vec<&str> = row.split(' ').collect();
                assert!(
                    fields.len() > 4,
                    "a run is a name, two handshake batches, the INTEREST and the answer"
                );
                Run {
                    name: String::from(fields[0]),
                    ack: unhex(fields[1]),
                    open_ack: unhex(fields[2]),
                    interest: unhex(fields[3]),
                    answer: fields[4..].iter().map(|text| unhex(text)).collect(),
                }
            })
            .collect(),
    )
}

/// The batches the refusal that is fed bytes gets: label, class and bytes.
fn refused() -> Vec<(String, String, Vec<u8>)> {
    let record = std::env::var("ZENOH_RMW_GRAPH_INTEREST_REFUSED")
        .expect("the checker names the refused batches");
    record
        .lines()
        .map(|row| {
            let fields: Vec<&str> = row.split(' ').collect();
            assert_eq!(fields.len(), 3, "a refusal is a label, a class and a batch");
            (
                String::from(fields[0]),
                String::from(fields[1]),
                unhex(fields[2]),
            )
        })
        .collect()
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
    let mut params = Params::GRAPH;
    params.bounds.payload = PAYLOAD;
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
    link: InterestLink,
    rx: Rc<RefCell<Pipe>>,
    wrote: Rc<RefCell<Vec<u8>>>,
    budget: Rc<RefCell<Option<usize>>>,
}

impl Rig {
    /// A connector graph link, with the client role when `client` is set.
    fn connector(client: bool) -> Self {
        let rx = Rc::new(RefCell::new(Pipe::default()));
        let wrote = Rc::new(RefCell::new(Vec::new()));
        let budget = Rc::new(RefCell::new(None));
        let io = Scripted {
            rx: rx.clone(),
            wrote: wrote.clone(),
            budget: budget.clone(),
        };
        let link = InterestLink::new(io, Role::Connector, &config(), params(), 0, 1)
            .expect("a graph link");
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

    /// Feeds one batch behind its stream length, whole or one byte at a time, and settles.
    fn feed(&mut self, batch: &[u8], bytewise: bool) {
        let bytes = framed(batch);
        if bytewise {
            for byte in bytes {
                self.rx.borrow_mut().bytes.push_back(byte);
                self.pump();
            }
        } else {
            self.rx.borrow_mut().bytes.extend(bytes);
        }
        self.settle();
    }

    fn written(&self) -> Vec<u8> {
        self.wrote.borrow().clone()
    }

    /// Opens the session: the INIT_SYN, the router's INIT_ACK, the OPEN_SYN and the router's OPEN_ACK.
    fn open(&mut self, run: &Run, bytewise: bool) {
        let handle = self.link.handle();
        self.link.open(handle, 0).expect("the INIT_SYN is queued");
        self.settle();
        self.feed(&run.ack, bytewise);
        self.feed(&run.open_ack, bytewise);
        assert_eq!(self.link.session().state(), State::Open);
    }

    fn ask(&mut self) -> Result<(), GraphLinkError> {
        let handle = self.link.handle();
        self.link.ask_for_tokens(handle, INTEREST_ID, INTEREST_KEY)
    }
}

fn class(error: GraphLinkError) -> &'static str {
    error.class()
}

/// The tokens the link holds, as the exam prints them: the number the session counted and the keys of the entities its graph
/// holds, sorted, because the graph keeps them in no order.
fn held(link: &InterestLink) -> String {
    let mut keys: Vec<String> = link
        .graph()
        .iter()
        .map(|entity| String::from(entity.token()))
        .collect();
    keys.sort();
    std::format!(
        "tokens={} refused={} keys={}",
        link.session().declared(DeclKind::Token),
        link.refused_tokens(),
        keys.join(",")
    )
}

fn run_session(run: &Run, mode_name: &str, bytewise: bool) {
    let mut rig = Rig::connector(true);
    rig.open(run, bytewise);
    rig.ask().expect("the INTEREST is queued");
    rig.settle();
    assert_eq!(
        rig.link.session().interest_outstanding(),
        Some(INTEREST_ID),
        "the INTEREST is outstanding until the router ends it"
    );
    line(&std::format!(
        "sent {} {mode_name} {}",
        run.name,
        hex(&rig.written())
    ));
    for batch in &run.answer {
        rig.feed(batch, bytewise);
    }
    let counts = *rig.link.session().counts();
    let outstanding = match rig.link.session().interest_outstanding() {
        None => String::from("none"),
        Some(id) => std::format!("{id}"),
    };
    line(&std::format!(
        "answered {} {mode_name} frames={} tokens={} aliases={} finals={} outstanding={outstanding}",
        run.name,
        run.answer.len(),
        counts.token,
        rig.link.session().aliases(),
        counts.finals
    ));
    line(&std::format!(
        "held {} {mode_name} {}",
        run.name,
        held(&rig.link)
    ));
    line(&std::format!("ok {}-{mode_name}", run.name));
}

/// Prints that the refusal just made wrote no byte to the stream, after the stream had every chance to take one.
fn untouched(rig: &mut Rig, label: &str, before: usize) {
    rig.settle();
    let wrote = rig.written()[before..].to_vec();
    assert!(wrote.is_empty(), "{label} wrote {}", hex(&wrote));
    line(&std::format!("untouched {label} wrote=none"));
}

#[test]
fn the_graph_interest_exam() {
    let Some(runs) = runs() else {
        return;
    };
    for run in &runs {
        line(&std::format!(
            "fed {} {} {} {} {}",
            run.name,
            hex(&run.ack),
            hex(&run.open_ack),
            hex(&run.interest),
            run.answer
                .iter()
                .map(|b| hex(b))
                .collect::<Vec<_>>()
                .join(" ")
        ));
        for (mode_name, bytewise) in [("whole", false), ("bytewise", true)] {
            run_session(run, mode_name, bytewise);
        }
    }
    let run = &runs[0];

    // An INTEREST with no client role: a router lists nothing for a link that is not a client.
    let mut rig = Rig::connector(false);
    let before = rig.written().len();
    let error = rig
        .ask()
        .expect_err("a link with no role writes no INTEREST");
    line(&std::format!(
        "refused interest-with-no-client-role {}",
        class(error)
    ));
    untouched(&mut rig, "interest-with-no-client-role", before);

    // An INTEREST before the session is open.
    let mut rig = Rig::connector(true);
    let before = rig.written().len();
    let error = rig.ask().expect_err("the session is not open");
    line(&std::format!(
        "refused interest-before-the-session-is-open {}",
        class(error)
    ));
    untouched(&mut rig, "interest-before-the-session-is-open", before);

    // A graph session with no client role reads the batch that holds a token with an interest id.
    for (label, want, batch) in &refused() {
        let got = decode_graph_batch(batch, &params().bounds)
            .map(|_| "accepted")
            .unwrap_or_else(|refusal| refusal.name());
        assert_eq!(got, want, "{label}: the decoder refused it as {got}");
        line(&std::format!("refused {label} {want} {}", hex(batch)));
        // What the same decoder does with each batch of the answer: it takes the batches of key expressions alone and refuses
        // the two that hold a token that carries an interest id.
        let decoded: Vec<String> = run
            .answer
            .iter()
            .enumerate()
            .map(|(index, batch)| {
                let got = decode_graph_batch(batch, &params().bounds)
                    .map(|_| "accepted")
                    .unwrap_or_else(|refusal| refusal.name());
                std::format!("{index}={got}")
            })
            .collect();
        line(&std::format!(
            "decoded no-role-graph-session {}",
            decoded.join(" ")
        ));
    }

    // An INTEREST while the send slot holds a batch: a stalled stream takes no byte.
    let mut rig = Rig::connector(true);
    rig.open(run, false);
    *rig.budget.borrow_mut() = Some(0);
    let handle = rig.link.handle();
    rig.link
        .declare_token(
            handle,
            NODE_ID,
            "@ros2_lv/0/0102030405060708090a0b0c0d0e0f10/0/0/NN/%/%/slime_node",
        )
        .expect("a token fills the slot");
    rig.pump();
    assert!(rig.link.send_pending(), "the slot is busy");
    let error = rig.ask().expect_err("the send slot is busy");
    line(&std::format!(
        "refused interest-while-the-send-slot-is-busy {}",
        class(error)
    ));
    assert_eq!(
        rig.link.session().interest_outstanding(),
        None,
        "a refused INTEREST is not outstanding"
    );
    let before_free = rig.written().len();
    *rig.budget.borrow_mut() = None;
    rig.settle();
    let wrote = rig.written()[before_free..].to_vec();
    line(&std::format!(
        "untouched interest-while-the-send-slot-is-busy wrote={}",
        hex(&wrote)
    ));
}
