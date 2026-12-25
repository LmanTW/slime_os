//! Host tests for what a link with the router role queues when it forwards a ROS service call.
//!
//! A router-role link is opened for the server and for the caller of each captured run, from the router's own INIT_ACK and
//! OPEN_ACK, over a scripted byte stream. The runs reach the test through `ZENOH_RMW_LINKFWD_RUNS`, one run to a line: its name,
//! then for the server and for the caller its INIT_SYN, the router's INIT_ACK, its OPEN_SYN and the router's OPEN_ACK, then the
//! counts of the declaration batches, of the answers, of the forwarded FRAMEs and of the replies, then those batches in that order,
//! and last the calls the caller wrote.
//! The refusals reach it through `ZENOH_RMW_LINKFWD_REFUSED`, one to a line: the label, the class and the bytes. The test prints one
//! `[zenoh-exam] linkforward ...` line for each thing it did, and `scripts/lib/zenoh_rmw_router_link_forward_exam.py` owns what
//! those lines must be.

use super::*;
use crate::zenoh_profile0::session::State;
use std::cell::RefCell;
use std::collections::VecDeque;
use std::rc::Rc;
use std::string::String;
use std::vec::Vec;

const KEY_BOUND: usize = 253;
const PAYLOAD: usize = 12;
const NOTICES: usize = 8;

type ForwardLink = LinkOf<Scripted, 514, 1, 2, KEY_BOUND, PAYLOAD, NOTICES, MAX_EVENTS>;

fn unhex(text: &str) -> Vec<u8> {
    if text == "-" {
        return Vec::new();
    }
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
    std::println!("[zenoh-exam] linkforward {text}");
}

fn framed(batch: &[u8]) -> Vec<u8> {
    let mut out = (batch.len() as u16).to_le_bytes().to_vec();
    out.extend_from_slice(batch);
    out
}

fn leb(bytes: &[u8], mut at: usize) -> (u64, usize) {
    let (mut value, mut shift) = (0u64, 0u32);
    loop {
        let byte = bytes[at];
        value |= u64::from(byte & 0x7f) << shift;
        at += 1;
        if byte & 0x80 == 0 {
            return (value, at);
        }
        shift += 7;
    }
}

/// The message a FRAME holds, from its first header byte on.
fn message(frame: &[u8]) -> &[u8] {
    &frame[leb(frame, 1).1..]
}

struct Side {
    syn: Vec<u8>,
    ack: Vec<u8>,
    open_syn: Vec<u8>,
    open_ack: Vec<u8>,
}

struct Run {
    name: String,
    server: Side,
    caller: Side,
    declarations: Vec<Vec<u8>>,
    answers: Vec<Vec<u8>>,
    to_server: Vec<Vec<u8>>,
    to_caller: Vec<Vec<u8>>,
    calls: Vec<Vec<u8>>,
}

fn runs() -> Option<Vec<Run>> {
    let record = std::env::var("ZENOH_RMW_LINKFWD_RUNS").ok()?;
    Some(
        record
            .lines()
            .map(|row| {
                let fields: Vec<&str> = row.split(' ').collect();
                let side = |at: usize| Side {
                    syn: unhex(fields[at]),
                    ack: unhex(fields[at + 1]),
                    open_syn: unhex(fields[at + 2]),
                    open_ack: unhex(fields[at + 3]),
                };
                let counts: Vec<usize> = fields[9..13]
                    .iter()
                    .map(|count| count.parse().expect("a count"))
                    .collect();
                let (declared, answered, forwarded, replied) =
                    (counts[0], counts[1], counts[2], counts[3]);
                let batches = |from: usize, count: usize| -> Vec<Vec<u8>> {
                    fields[from..from + count]
                        .iter()
                        .map(|f| unhex(f))
                        .collect()
                };
                let after = 13;
                Run {
                    name: String::from(fields[0]),
                    server: side(1),
                    caller: side(5),
                    declarations: batches(after, declared),
                    answers: batches(after + declared, answered),
                    to_server: batches(after + declared + answered, forwarded),
                    to_caller: batches(after + declared + answered + forwarded, replied),
                    calls: batches(
                        after + declared + answered + forwarded + replied,
                        fields.len() - (after + declared + answered + forwarded + replied),
                    ),
                }
            })
            .collect(),
    )
}

fn refused_rows() -> Vec<(String, String, Vec<u8>)> {
    let record =
        std::env::var("ZENOH_RMW_LINKFWD_REFUSED").expect("the checker names the refused inputs");
    record
        .lines()
        .map(|row| {
            let fields: Vec<&str> = row.split(' ').collect();
            assert_eq!(
                fields.len(),
                3,
                "a refusal is a label, a class and its bytes"
            );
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

/// One end of a scripted stream: it reads what the test feeds it and logs every byte the link writes. A budget of `Some(n)` takes
/// at most `n` more bytes, so a stalled stream leaves a batch in the link's send slot.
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

struct Rig {
    link: ForwardLink,
    rx: Rc<RefCell<Pipe>>,
    wrote: Rc<RefCell<Vec<u8>>>,
    budget: Rc<RefCell<Option<usize>>>,
}

/// A listener link built from the router's own INIT_ACK and OPEN_ACK, with the router role or without it.
fn rig(side: &Side, router: bool) -> Rig {
    let zid_len = usize::from(side.ack[2] >> 4) + 1;
    let zid = side.ack[3..3 + zid_len].to_vec();
    let rest = &side.ack[3 + zid_len..];
    let cookie_len = usize::from(rest[3]);
    let cookie = rest[4..4 + cookie_len].to_vec();
    let (lease, at) = leb(&side.open_ack, 1);
    let (initial_sn, _) = leb(&side.open_ack, at);
    let lease_ms = if side.open_ack[0] & 0x40 != 0 {
        lease * 1000
    } else {
        lease
    };
    let config = Config {
        zid: &zid,
        lease_ms,
        initial_sn: u32::try_from(initial_sn).expect("a 32-bit sequence number"),
        cookie: &cookie,
    };
    let rx = Rc::new(RefCell::new(Pipe::default()));
    let wrote = Rc::new(RefCell::new(Vec::new()));
    let budget = Rc::new(RefCell::new(None));
    let io = Scripted {
        rx: rx.clone(),
        wrote: wrote.clone(),
        budget: budget.clone(),
    };
    let link = ForwardLink::with_params(io, Role::Listener, &config, params(), 1).expect("a link");
    let link = if router {
        link.with_router_role().expect("the router role")
    } else {
        link
    };
    Rig {
        link,
        rx,
        wrote,
        budget,
    }
}

impl Rig {
    /// Pumps until a pump neither reads nor writes and no batch waits in the send slot. Returns how many pumps read a byte.
    fn settle(&mut self) -> usize {
        let mut reading = 0;
        for _ in 0..4000 {
            let handle = self.link.handle();
            let report = self
                .link
                .pump(handle, 0)
                .expect("the link takes the stream");
            if report.received_bytes != 0 {
                reading += 1;
            }
            if report.batches + report.sent_bytes == 0
                && !self.link.send_pending()
                && self.rx.borrow().bytes.is_empty()
            {
                return reading;
            }
        }
        panic!("the link did not settle");
    }

    /// Feeds `bytes` whole or a byte at a time, and returns how many pumps read at least one byte.
    fn feed(&mut self, bytes: &[u8], mode: &str) -> usize {
        let mut reading = 0;
        if mode == "bytewise" {
            for byte in bytes {
                self.rx.borrow_mut().bytes.push_back(*byte);
                let handle = self.link.handle();
                let report = self
                    .link
                    .pump(handle, 0)
                    .expect("the link takes the stream");
                if report.received_bytes != 0 {
                    reading += 1;
                }
            }
        } else {
            self.rx.borrow_mut().bytes.extend(bytes.iter().copied());
        }
        reading + self.settle()
    }

    /// Every byte the link wrote since the last call.
    fn taken(&mut self) -> Vec<u8> {
        std::mem::take(&mut *self.wrote.borrow_mut())
    }

    /// Opens the session: the INIT_SYN of a client, then its OPEN_SYN, each answered by the router's own bytes.
    fn open(&mut self, side: &Side, mode: &str) {
        if mode == "coalesced" {
            let mut both = framed(&side.syn);
            both.extend(framed(&side.open_syn));
            self.feed(&both, "whole");
        } else {
            self.feed(&framed(&side.syn), mode);
            self.feed(&framed(&side.open_syn), mode);
        }
        self.taken();
        assert_eq!(self.link.session().state(), State::Open);
    }

    fn forwarded(&self) -> String {
        self.link
            .session()
            .forwarded_request()
            .map_or_else(|| String::from("none"), |id| std::format!("{id}"))
    }

    fn held(&self) -> String {
        self.link
            .session()
            .peer_request()
            .map_or_else(|| String::from("none"), |id| std::format!("{id}"))
    }
}

const MODES: [&str; 3] = ["whole", "bytewise", "coalesced"];

fn forwards_each_call(runs: &[Run]) {
    for run in runs.iter().filter(|run| !run.to_server.is_empty()) {
        line(&std::format!(
            "fed {} server={} caller={}",
            run.name,
            hex(&run.server.ack),
            hex(&run.caller.ack)
        ));
        for mode in MODES {
            let mut server = rig(&run.server, true);
            let mut caller = rig(&run.caller, true);
            server.open(&run.server, mode);
            caller.open(&run.caller, mode);
            // The server's own declarations come first, so the link's receive counter reaches the sequence number of its answer.
            // A coalesced stream carries them all in one write. The others carry them one batch at a time.
            let reads = if mode == "coalesced" {
                let mut all = Vec::new();
                for declaration in &run.declarations {
                    all.extend(framed(declaration));
                }
                server.feed(&all, "whole")
            } else {
                run.declarations
                    .iter()
                    .map(|declaration| server.feed(&framed(declaration), mode))
                    .sum()
            };
            line(&std::format!(
                "declared {} {mode} count={} reads={reads} state={}",
                run.name,
                run.declarations.len(),
                if server.link.session().state() == State::Open {
                    "open"
                } else {
                    "other"
                }
            ));
            for (number, request) in run.to_server.iter().enumerate() {
                // The caller's call reaches its link through the stream, and the link holds it under the caller's id.
                let reads = caller.feed(&framed(&run.calls[number]), mode);
                line(&std::format!(
                    "called {} {mode} {number} held={} reads={reads} fed={}",
                    run.name,
                    caller.held(),
                    hex(&framed(&run.calls[number]))
                ));
                let handle = server.link.handle();
                let held = server.held();
                server
                    .link
                    .send_routed(handle, message(request))
                    .expect("the link queues the forwarded REQUEST");
                server.settle();
                let wrote = server.taken();
                assert_eq!(
                    wrote,
                    framed(request),
                    "the batch the link wrote the server"
                );
                line(&std::format!(
                    "forwarded {} {mode} {number} held={held} wrote={}",
                    run.name,
                    hex(&wrote)
                ));
                line(&std::format!(
                    "forwarding {} {mode} {number} forwarded={}",
                    run.name,
                    server.forwarded()
                ));
                let reads = server.feed(&framed(&run.answers[number]), mode);
                line(&std::format!(
                    "answered {} {mode} {number} forwarded={} reads={reads} fed={}",
                    run.name,
                    server.forwarded(),
                    hex(&framed(&run.answers[number]))
                ));
                let handle = caller.link.handle();
                caller
                    .link
                    .send_routed(handle, message(&run.to_caller[number]))
                    .expect("the link queues the reply");
                caller.settle();
                let wrote = caller.taken();
                assert_eq!(
                    wrote,
                    framed(&run.to_caller[number]),
                    "the batch the link wrote the caller"
                );
                line(&std::format!(
                    "replied {} {mode} {number} wrote={}",
                    run.name,
                    hex(&wrote)
                ));
                // The reply is written, so the caller's link lets the call go and takes the next one.
                caller
                    .link
                    .release_routed_call(handle)
                    .expect("the link releases the call");
                line(&std::format!(
                    "released {} {mode} {number} held={}",
                    run.name,
                    caller.held()
                ));
            }
        }
        line(&std::format!("ok {}", run.name));
    }
}

/// A write the link refuses as busy spends no sequence number: the write that follows it, once the batch has gone, takes the number
/// after the first. The session spends a number when it writes, so a link that asks the session before it looks at its send slot
/// spends one on a write it then refuses.
fn a_refused_write_spends_no_number(run: &Run) {
    let mut rig = rig(&run.server, true);
    rig.open(&run.server, "whole");
    let request = message(&run.to_server[0]);
    *rig.budget.borrow_mut() = Some(0);
    let handle = rig.link.handle();
    rig.link
        .send_routed(handle, request)
        .expect("the first message is queued");
    rig.link
        .send_routed(handle, request)
        .expect_err("a batch is still waiting");
    *rig.budget.borrow_mut() = None;
    rig.settle();
    assert_eq!(rig.taken(), framed(&run.to_server[0]), "the first batch");
    rig.link
        .send_routed(handle, request)
        .expect("the write is retried");
    rig.settle();
    let retried = rig.taken();
    line(&std::format!(
        "retried sn={} wrote={}",
        leb(&retried, 3).0,
        hex(&retried)
    ));
}

#[test]
fn the_router_link_forward_exam() {
    let Some(runs) = runs() else {
        return;
    };
    assert!(!runs.is_empty(), "the checker handed over no run");
    forwards_each_call(&runs);
    let first = &runs[0];
    a_refused_write_spends_no_number(first);
    for (label, want, bytes) in refused_rows() {
        let (got, rig): (Error, Rig) = match label.as_str() {
            "plain-link-cannot-forward" => {
                // A plain listener refuses the INIT_SYN of a client, so this link is never opened. The role is checked first.
                let mut rig = rig(&first.server, false);
                let handle = rig.link.handle();
                let error = rig
                    .link
                    .send_routed(handle, &bytes)
                    .expect_err("a link with no router role does not forward");
                (error, rig)
            }
            "router-link-cannot-forward-before-it-is-open" => {
                let mut rig = rig(&first.server, true);
                let handle = rig.link.handle();
                let error = rig
                    .link
                    .send_routed(handle, &bytes)
                    .expect_err("a link that is not open writes nothing");
                (error, rig)
            }
            "router-link-cannot-forward-while-a-batch-waits" => {
                let mut rig = rig(&first.server, true);
                rig.open(&first.server, "whole");
                // A stalled stream leaves the first batch in the send slot, so a second write finds it busy.
                *rig.budget.borrow_mut() = Some(0);
                let handle = rig.link.handle();
                rig.link
                    .send_routed(handle, &bytes)
                    .expect("the first message is queued");
                let error = rig
                    .link
                    .send_routed(handle, &bytes)
                    .expect_err("a batch is still waiting");
                (error, rig)
            }
            "router-link-refuses-an-answer-nobody-forwarded" => {
                let mut rig = rig(&first.server, true);
                rig.open(&first.server, "whole");
                rig.rx.borrow_mut().bytes.extend(framed(&bytes));
                let handle = rig.link.handle();
                let mut error = None;
                for _ in 0..4000 {
                    match rig.link.pump(handle, 0) {
                        Ok(_) => {}
                        Err(refusal) => {
                            error = Some(refusal);
                            break;
                        }
                    }
                }
                (
                    error.expect("the link refuses an answer nobody forwarded"),
                    rig,
                )
            }
            "router-link-refuses-a-stale-handle" => {
                let mut rig = rig(&first.server, true);
                rig.open(&first.server, "whole");
                let stale = LinkHandle { generation: 2 };
                let error = rig
                    .link
                    .send_routed(stale, &bytes)
                    .expect_err("a handle of another generation");
                (error, rig)
            }
            "router-link-refuses-a-stale-handle-while-a-batch-waits" => {
                // Two faults at once: the handle is stale and a batch waits. The handle is checked first, so the refusal is the stale
                // handle and the waiting batch stays as it was.
                let mut rig = rig(&first.server, true);
                rig.open(&first.server, "whole");
                *rig.budget.borrow_mut() = Some(0);
                let handle = rig.link.handle();
                rig.link
                    .send_routed(handle, &bytes)
                    .expect("the first message is queued");
                let stale = LinkHandle { generation: 2 };
                let error = rig
                    .link
                    .send_routed(stale, &bytes)
                    .expect_err("a handle of another generation");
                (error, rig)
            }
            "router-link-refuses-a-stale-handle-before-it-is-open" => {
                let mut rig = rig(&first.server, true);
                let stale = LinkHandle { generation: 2 };
                let error = rig
                    .link
                    .send_routed(stale, &bytes)
                    .expect_err("a handle of another generation");
                (error, rig)
            }
            "router-link-cannot-release-with-a-stale-handle" => {
                let mut rig = rig(&first.server, true);
                rig.open(&first.server, "whole");
                // The link holds a call, so a release that is refused as stale must leave it held.
                rig.feed(&framed(&first.calls[0]), "whole");
                let stale = LinkHandle { generation: 2 };
                let error = rig
                    .link
                    .release_routed_call(stale)
                    .expect_err("a handle of another generation");
                (error, rig)
            }
            "router-link-cannot-release-with-no-call" => {
                let mut rig = rig(&first.server, true);
                rig.open(&first.server, "whole");
                let handle = rig.link.handle();
                let error = rig
                    .link
                    .release_routed_call(handle)
                    .expect_err("no call is held");
                (error, rig)
            }
            "plain-link-cannot-release" => {
                let mut rig = rig(&first.server, false);
                let handle = rig.link.handle();
                let error = rig
                    .link
                    .release_routed_call(handle)
                    .expect_err("a link with no router role holds no call");
                (error, rig)
            }
            other => panic!("no refusal named {other}"),
        };
        assert_eq!(
            error_class(&got),
            want,
            "{label}: refused as {}",
            error_class(&got)
        );
        line(&std::format!(
            "refused {label} {want} queued={} held={} {}",
            u8::from(rig.link.send_pending()),
            rig.held(),
            hex(&bytes)
        ));
    }
}

/// The class of the session's refusal that a link error carries.
fn error_class(error: &Error) -> &'static str {
    match error {
        Error::Session(session) => session.class(),
        Error::SendBusy => "send-busy",
        Error::StaleHandle => "stale-handle",
        _ => "other",
    }
}
