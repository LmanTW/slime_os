//! Host tests for the router pair: two router-role links and the router core, which move a ROS service call from a caller to a
//! server and the answer back.
//!
//! The runs reach the test through `ZENOH_RMW_PAIR_RUNS`, one run to a line: its name, then for the server and for the caller its
//! INIT_SYN, the router's INIT_ACK, its OPEN_SYN and the router's OPEN_ACK, then the counts of the declaration batches, of the answers
//! and of the forwarded calls, then those batches, and last the calls the caller wrote. The router's own FRAMEs for a call and a reply
//! are not given: the core builds them, and the exam holds them. The test prints
//! one `[zenoh-exam] pair ...` line for each thing it did, and `scripts/lib/zenoh_rmw_router_pair_exam.py` owns what those lines
//! must be.

use crate::zenoh_link::{ByteLink, LinkError, LinkOf};
use crate::zenoh_profile0::session::{Config, MAX_EVENTS, Params, Role, State};
use crate::zenoh_rmw_router::Refusal;
use crate::zenoh_rmw_router_pair::{Moved, Pair, PairError};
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
    std::println!("[zenoh-exam] pair {text}");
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
    /// How many calls the router forwarded in the capture. The test is given the count, never the router's bytes.
    forwarded: usize,
    calls: Vec<Vec<u8>>,
}

fn runs() -> Option<Vec<Run>> {
    let record = std::env::var("ZENOH_RMW_PAIR_RUNS").ok()?;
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
                let counts: Vec<usize> = fields[9..12]
                    .iter()
                    .map(|count| count.parse().expect("a count"))
                    .collect();
                let (declared, answered, forwarded) = (counts[0], counts[1], counts[2]);
                let batches = |from: usize, count: usize| -> Vec<Vec<u8>> {
                    fields[from..from + count]
                        .iter()
                        .map(|f| unhex(f))
                        .collect()
                };
                let after = 12;
                Run {
                    name: String::from(fields[0]),
                    server: side(1),
                    caller: side(5),
                    declarations: batches(after, declared),
                    answers: batches(after + declared, answered),
                    forwarded,
                    calls: batches(
                        after + declared + answered,
                        fields.len() - (after + declared + answered),
                    ),
                }
            })
            .collect(),
    )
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
}

type Both = Pair<Scripted, 514, 1, 2, KEY_BOUND, PAYLOAD, NOTICES, MAX_EVENTS, 1, 1>;

/// Steps the pair until neither link has a batch waiting and a step moves nothing. Returns what each step moved.
fn run_out(pair: &mut Both) -> Vec<Moved> {
    let mut moved = Vec::new();
    for _ in 0..4000 {
        let step = pair.step(0).expect("the pair takes the stream");
        if step == Moved::Idle && !pair.server.send_pending() && !pair.caller.send_pending() {
            return moved;
        }
        if step != Moved::Idle {
            moved.push(step);
        }
    }
    panic!("the pair did not settle");
}

fn held(pair: &Both) -> String {
    pair.caller
        .session()
        .peer_request()
        .map_or_else(|| String::from("none"), |id| std::format!("{id}"))
}

fn in_flight(pair: &Both) -> String {
    pair.core()
        .in_flight()
        .map_or_else(|| String::from("none"), |id| std::format!("{id}"))
}

fn moves(moved: &[Moved]) -> String {
    if moved.is_empty() {
        return String::from("none");
    }
    moved
        .iter()
        .map(|step| match step {
            Moved::Idle => "idle",
            Moved::Declared => "declared",
            Moved::Forwarded => "forwarded",
            Moved::Ended => "ended",
            Moved::Answered => "answered",
        })
        .collect::<Vec<_>>()
        .join(",")
}

#[test]
fn the_router_pair_exam() {
    let Some(runs) = runs() else {
        return;
    };
    for run in &runs {
        line(&std::format!("fed {}", run.name));
        let mut server = rig(&run.server, true);
        let mut caller = rig(&run.caller, true);
        server.open(&run.server, "whole");
        caller.open(&run.caller, "whole");
        let (server_rx, server_wrote) = (server.rx.clone(), server.wrote.clone());
        let (caller_rx, caller_wrote) = (caller.rx.clone(), caller.wrote.clone());
        let mut pair = Both::new(server.link, caller.link);
        for declaration in &run.declarations {
            server_rx
                .borrow_mut()
                .bytes
                .extend(framed(declaration).iter().copied());
        }
        let moved = run_out(&mut pair);
        let queryable = pair.core().queryable();
        line(&std::format!(
            "declared {} moved={} alias={} complete={} state={}",
            run.name,
            moves(&moved),
            queryable.map_or_else(|| String::from("none"), |q| std::format!("{}", q.alias)),
            queryable.is_some_and(|q| q.complete),
            if pair.server.session().state() == State::Open {
                "open"
            } else {
                "other"
            }
        ));
        server_wrote.borrow_mut().clear();
        for (number, call) in run.calls.iter().enumerate() {
            caller_rx
                .borrow_mut()
                .bytes
                .extend(framed(call).iter().copied());
            let moved = run_out(&mut pair);
            let to_server = std::mem::take(&mut *server_wrote.borrow_mut());
            let to_caller = std::mem::take(&mut *caller_wrote.borrow_mut());
            line(&std::format!(
                "called {} {number} moved={} in-flight={} held={} server-wrote={} caller-wrote={}",
                run.name,
                moves(&moved),
                in_flight(&pair),
                held(&pair),
                hex(&to_server),
                hex(&to_caller)
            ));
            if run.forwarded == 0 {
                continue;
            }
            server_rx
                .borrow_mut()
                .bytes
                .extend(framed(&run.answers[number]).iter().copied());
            let moved = run_out(&mut pair);
            let to_caller = std::mem::take(&mut *caller_wrote.borrow_mut());
            line(&std::format!(
                "answered {} {number} moved={} in-flight={} held={} caller-wrote={}",
                run.name,
                moves(&moved),
                in_flight(&pair),
                held(&pair),
                hex(&to_caller)
            ));
        }
        line(&std::format!("ok {}", run.name));
    }
    if let Some(run) = runs.iter().find(|run| run.forwarded != 0) {
        edge_cases(run);
        waiting_server(run);
    }
}

fn settle_pair(pair: &mut Both) -> String {
    let mut moved = Vec::new();
    for _ in 0..4000 {
        let step = pair.step(0).expect("the pair takes the stream");
        if step == Moved::Idle && !pair.server.send_pending() && !pair.caller.send_pending() {
            return moves(&moved);
        }
        if step != Moved::Idle {
            moved.push(step);
        }
    }
    panic!("the pair did not settle");
}

struct Open {
    pair: Both,
    server_rx: Rc<RefCell<Pipe>>,
    caller_rx: Rc<RefCell<Pipe>>,
    server_wrote: Rc<RefCell<Vec<u8>>>,
    caller_wrote: Rc<RefCell<Vec<u8>>>,
    caller_budget: Rc<RefCell<Option<usize>>>,
}

fn open_pair(run: &Run) -> Open {
    let mut server = rig(&run.server, true);
    let mut caller = rig(&run.caller, true);
    server.open(&run.server, "whole");
    caller.open(&run.caller, "whole");
    Open {
        server_rx: server.rx.clone(),
        caller_rx: caller.rx.clone(),
        server_wrote: server.wrote.clone(),
        caller_wrote: caller.wrote.clone(),
        caller_budget: caller.budget.clone(),
        pair: Both::new(server.link, caller.link),
    }
}

impl Open {
    fn declare(&mut self, run: &Run) {
        for declaration in &run.declarations {
            self.server_rx
                .borrow_mut()
                .bytes
                .extend(framed(declaration).iter().copied());
        }
        settle_pair(&mut self.pair);
    }

    fn call(&mut self, run: &Run) {
        self.caller_rx
            .borrow_mut()
            .bytes
            .extend(framed(&run.calls[0]).iter().copied());
        settle_pair(&mut self.pair);
    }
}

/// Three things that change what the pair holds between the step that reads the answer and the step that writes it.
fn edge_cases(run: &Run) {
    // A call before the server declared anything is ended by the core, and the server is written nothing.
    let mut open = open_pair(run);
    open.caller_rx
        .borrow_mut()
        .bytes
        .extend(framed(&run.calls[0]).iter().copied());
    let moved = settle_pair(&mut open.pair);
    line(&std::format!(
        "early {} moved={moved} in-flight={} held={} server-wrote={} caller-wrote={}",
        run.name,
        in_flight(&open.pair),
        held(&open.pair),
        hex(&open.server_wrote.borrow()),
        hex(&open.caller_wrote.borrow())
    ));
    // A second batch behind the answer in the same write.
    let mut open = open_pair(run);
    open.declare(run);
    open.call(run);
    open.caller_wrote.borrow_mut().clear();
    let mut both = framed(&run.answers[0]);
    both.extend(framed(&[0x04]));
    open.server_rx
        .borrow_mut()
        .bytes
        .extend(both.iter().copied());
    let moved = settle_pair(&mut open.pair);
    line(&std::format!(
        "trailing {} fed={} moved={moved} in-flight={} held={} caller-wrote={}",
        run.name,
        hex(&both),
        in_flight(&open.pair),
        held(&open.pair),
        hex(&open.caller_wrote.borrow())
    ));
    // The caller's stream holds a batch of the owner's own when the answer arrives, and a KEEP_ALIVE follows the answer before the
    // stream drains. The answer is kept from the step that read it.
    let mut open = open_pair(run);
    open.declare(run);
    open.call(run);
    open.caller_wrote.borrow_mut().clear();
    *open.caller_budget.borrow_mut() = Some(0);
    let handle = open.pair.caller.handle();
    open.pair
        .caller
        .send_routed(handle, &[0x9A, 0x09, 0x21, 0x0D])
        .expect("the owner's batch waits in the send slot");
    open.server_rx
        .borrow_mut()
        .bytes
        .extend(framed(&run.answers[0]).iter().copied());
    let first = open.pair.step(0).expect("the pair takes the stream");
    let mut fed = framed(&run.answers[0]);
    fed.extend(framed(&[0x04]));
    open.server_rx
        .borrow_mut()
        .bytes
        .extend(framed(&[0x04]).iter().copied());
    *open.caller_budget.borrow_mut() = None;
    let second = open.pair.step(0).expect("the pair takes the stream");
    let rest = settle_pair(&mut open.pair);
    line(&std::format!(
        "stalled {} fed={} first={} second={} rest={rest} held={} caller-wrote={}",
        run.name,
        hex(&fed),
        moves(&[first]),
        moves(&[second]),
        held(&open.pair),
        hex(&open.caller_wrote.borrow())
    ));
}

/// A call that arrives while the server's stream holds a batch of the owner's own waits. The core does not take the call, so it
/// holds nothing in flight, and the call is forwarded once the stream drains.
fn waiting_server(run: &Run) {
    let mut server = rig(&run.server, true);
    let mut caller = rig(&run.caller, true);
    server.open(&run.server, "whole");
    caller.open(&run.caller, "whole");
    let (server_rx, caller_rx) = (server.rx.clone(), caller.rx.clone());
    let (server_wrote, server_budget) = (server.wrote.clone(), server.budget.clone());
    let mut pair = Both::new(server.link, caller.link);
    for declaration in &run.declarations {
        server_rx
            .borrow_mut()
            .bytes
            .extend(framed(declaration).iter().copied());
    }
    settle_pair(&mut pair);
    server_wrote.borrow_mut().clear();
    *server_budget.borrow_mut() = Some(0);
    let handle = pair.server.handle();
    pair.server
        .send_routed(handle, &[0x9A, 0x09, 0x21, 0x0D])
        .expect("the owner's batch waits in the send slot");
    caller_rx
        .borrow_mut()
        .bytes
        .extend(framed(&run.calls[0]).iter().copied());
    let first = pair.step(0).expect("the pair takes the stream");
    let held = pair.core().in_flight();
    *server_budget.borrow_mut() = None;
    let rest = settle_pair(&mut pair);
    line(&std::format!(
        "waiting {} first={} in-flight-then={} rest={rest} server-wrote={}",
        run.name,
        moves(&[first]),
        held.map_or_else(|| String::from("none"), |id| std::format!("{id}")),
        hex(&server_wrote.borrow())
    ));
}

/// A caller id over one byte is refused by the pair as the core refuses it. The session holds an id of 128 to 255 as a 32-bit value,
/// and a byte of that size would read as the start of a longer id in the REQUEST the core reads. The test prints no line.
#[test]
fn a_caller_id_over_one_byte_is_refused() {
    let Some(runs) = runs() else {
        return;
    };
    let Some(run) = runs.iter().find(|run| run.forwarded != 0) else {
        return;
    };
    for id in [[0x80, 0x01], [0xFF, 0x01], [0x80, 0x02]] {
        let mut open = open_pair(run);
        open.declare(run);
        let call = &run.calls[0];
        let at = leb(call, 1).1;
        let mut changed = call[..=at].to_vec();
        changed.extend_from_slice(&id);
        changed.extend_from_slice(&call[at + 2..]);
        open.caller_rx
            .borrow_mut()
            .bytes
            .extend(framed(&changed).iter().copied());
        let mut result = None;
        for _ in 0..40 {
            if let Err(error) = open.pair.step(0) {
                result = Some(error);
                break;
            }
        }
        assert_eq!(
            result,
            Some(PairError::Core(Refusal::IdTooLarge)),
            "a caller id of {id:02x?}"
        );
        assert_eq!(open.pair.core().in_flight(), None, "the core took no call");
        assert!(
            open.server_wrote.borrow().is_empty(),
            "the server was written nothing"
        );
    }
}
