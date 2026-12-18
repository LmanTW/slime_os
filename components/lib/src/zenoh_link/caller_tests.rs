//! Host tests for a client-role link that calls a ROS service.
//!
//! A link with the client role is driven through the handshake of the runs `rmw_zenohd` wrote, through a scripted byte
//! stream. It declares the tokens of the node and of its service client, calls the service with the values of the call the
//! stock server accepted, and takes the reply the router forwarded. The runs reach the test through
//! `ZENOH_RMW_CALLER_RUNS`, one run to a line: its name, the INIT_SYN, the INIT_ACK, the OPEN_ACK, the call and the reply
//! FRAME. The batches the three refusals made on a reply are fed reach it through `ZENOH_RMW_LINK_CALLER_REFUSED`, one to
//! a line: the label, the class and the batch. The `[zenoh-exam] linkcaller` lines are what
//! `scripts/lib/zenoh_rmw_link_caller_exam.py` judges; each is printed after the assertions of its scenario passed. The
//! reply is read from the session, as a call a link serves is, and no line quotes the exam's own bytes.

use super::*;
use crate::zenoh_profile0::session::CallRequest;
use crate::zenoh_profile0::{Message, Network, QueryKey, decode_batch_client};
use std::cell::RefCell;
use std::collections::VecDeque;
use std::rc::Rc;
use std::string::String;
use std::vec::Vec;

const SERVICE_KEY: &str = "0/add_two_ints/example_interfaces::srv::dds_::AddTwoInts_/RIHS01_e118de6bf5eeb66a2491b5bda11202e7b68f198d6f67922cf30364858239c81a";
const NODE_KEY: &str = "@ros2_lv/0/0102030405060708090a0b0c0d0e0f10/0/0/NN/%/%/slime_node";
const CLIENT_KEY: &str = "@ros2_lv/0/0102030405060708090a0b0c0d0e0f10/0/4/SC/%/%/slime_node/%add_two_ints/example_interfaces::srv::dds_::AddTwoInts_/RIHS01_e118de6bf5eeb66a2491b5bda11202e7b68f198d6f67922cf30364858239c81a/::,:,:,:,,";
const ZID: [u8; 16] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];
const LEASE_MS: u64 = 10_000;
const INITIAL_SN: u32 = 7;
/// The payload bound the link and its decoder are declared with. It sits above the 32 bytes a session keeps of a reply, so a
/// reply of 33 bytes passes the decoder and reaches the session's own bound.
const PAYLOAD: usize = 64;
const KEY_BOUND: usize = 253;
const NOTICES: usize = 8;
const NODE_TOKEN: u32 = 10;
const CLIENT_TOKEN: u32 = 14;
/// A batch a peer announces that holds the empty call and not the call of the capture.
const SMALL_PEER_BATCH: u16 = 190;

type CallerLink = LinkOf<Scripted, 514, 1, 2, KEY_BOUND, PAYLOAD, NOTICES, MAX_EVENTS>;

struct Run {
    name: String,
    ack: Vec<u8>,
    open_ack: Vec<u8>,
    call: Vec<u8>,
    reply: Vec<u8>,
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
    std::println!("[zenoh-exam] linkcaller {text}");
}

fn framed(batch: &[u8]) -> Vec<u8> {
    let mut out = (batch.len() as u16).to_le_bytes().to_vec();
    out.extend_from_slice(batch);
    out
}

fn runs() -> Option<Vec<Run>> {
    let record = std::env::var("ZENOH_RMW_CALLER_RUNS").ok()?;
    Some(
        record
            .lines()
            .map(|row| {
                let fields: Vec<&str> = row.split(' ').collect();
                assert_eq!(
                    fields.len(),
                    6,
                    "a run is a name, three handshake batches, a call and a reply"
                );
                Run {
                    name: String::from(fields[0]),
                    ack: unhex(fields[2]),
                    open_ack: unhex(fields[3]),
                    call: unhex(fields[4]),
                    reply: unhex(fields[5]),
                }
            })
            .collect(),
    )
}

/// The batches the three refusals made on a reply are fed: label, class and bytes.
fn refused() -> Vec<(String, String, Vec<u8>)> {
    let record = std::env::var("ZENOH_RMW_LINK_CALLER_REFUSED")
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

/// The values of the captured call, read by the product decoder.
struct Call {
    id: u32,
    timeout_ms: u32,
    sequence: i64,
    timestamp: i64,
    gid: Vec<u8>,
    body: Vec<u8>,
}

impl Call {
    fn request(&self) -> CallRequest<'_> {
        CallRequest {
            id: self.id,
            key: SERVICE_KEY,
            timeout_ms: self.timeout_ms,
            sequence: self.sequence,
            timestamp: self.timestamp,
            gid: &self.gid,
            body: &self.body,
        }
    }
}

fn decoded(batch: &[u8]) -> Call {
    let Ok(Message::Frame(frame)) = decode_batch_client(batch, &params().bounds, false) else {
        panic!("the client decoder takes the captured call");
    };
    let mut calls = frame.messages().filter_map(|network| match network {
        Network::Request {
            id,
            key: QueryKey::Full(key),
            timeout_ms,
            call: Some(call),
            ..
        } => {
            assert_eq!(key, SERVICE_KEY, "the call names the service key");
            let word = |at: usize| {
                i64::from_le_bytes(call.attachment[at..at + 8].try_into().expect("8 bytes"))
            };
            Some(Call {
                id,
                timeout_ms,
                sequence: word(0),
                timestamp: word(8),
                gid: call.attachment[17..].to_vec(),
                body: call.body.to_vec(),
            })
        }
        _ => None,
    });
    let first = calls.next().expect("the captured batch holds one call");
    assert!(calls.next().is_none(), "the captured batch holds one call");
    first
}

struct Rig {
    link: CallerLink,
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
            CallerLink::with_params(io, Role::Connector, &config(), params(), 1).expect("a link");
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

    /// Opens the session: the INIT_SYN, the router's INIT_ACK, the OPEN_SYN and the router's OPEN_ACK, with `ack`.
    fn open_with(&mut self, ack: &[u8], run: &Run, bytewise: bool) {
        let handle = self.link.handle();
        self.link.open(handle, 0).expect("the INIT_SYN is queued");
        self.settle();
        for batch in [ack, &run.open_ack[..]] {
            self.feed(&framed(batch), bytewise);
            self.settle();
        }
        assert_eq!(self.link.session().state(), State::Open);
    }

    fn open(&mut self, run: &Run, bytewise: bool) {
        let ack = run.ack.clone();
        self.open_with(&ack, run, bytewise);
    }

    /// The node token and the token of the service client, each queued and settled in turn.
    fn declare(&mut self) {
        let handle = self.link.handle();
        self.link
            .declare_token(handle, NODE_TOKEN, NODE_KEY)
            .expect("the node token is queued");
        self.settle();
        self.link
            .declare_token(handle, CLIENT_TOKEN, CLIENT_KEY)
            .expect("the client token is queued");
        self.settle();
    }

    fn call(&mut self, call: &Call) -> Result<(), Error> {
        let handle = self.link.handle();
        self.link.call_service(handle, &call.request())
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

/// Prints whether the same call is queued once the cause of a refusal is gone.
fn retried(rig: &mut Rig, label: &str, call: &Call) {
    let before = rig.written().len();
    let result = match rig.call(call) {
        Ok(()) => "queued",
        Err(error) => class(error),
    };
    rig.settle();
    let wrote = rig.written()[before..].to_vec();
    line(&std::format!(
        "retried {label} retry={result} wrote={}",
        hex(&wrote)
    ));
}

fn run_session(run: &Run, mode_name: &str, bytewise: bool) {
    let mut rig = Rig::connector(true);
    rig.open(run, bytewise);
    rig.declare();
    let call = decoded(&run.call);
    rig.call(&call).expect("the call is queued");
    rig.settle();
    line(&std::format!(
        "sent {} {mode_name} {}",
        run.name,
        hex(&rig.written())
    ));
    assert_eq!(rig.link.session().own_request(), Some(call.id));

    // The notices of the handshake and of the tokens are taken first, so what is counted after the reply is what the reply
    // raised.
    let mut drained = 0;
    while rig.link.next_notice().is_some() {
        drained += 1;
    }
    rig.feed(&framed(&run.reply), bytewise);
    rig.settle();
    let sequence = rig
        .link
        .session()
        .reply_sequence()
        .expect("the session holds the reply's sequence number");
    let payload = rig
        .link
        .session()
        .reply_payload()
        .expect("the session holds the reply's payload")
        .to_vec();
    line(&std::format!(
        "reply {} {mode_name} id={} sequence={sequence} payload={}",
        run.name,
        call.id,
        hex(&payload)
    ));
    let mut raised = 0;
    while rig.link.next_notice().is_some() {
        raised += 1;
    }
    line(&std::format!(
        "notices {} {mode_name} drained-before-reply={drained} after-reply={raised}",
        run.name
    ));
    let held = match rig.link.session().own_request() {
        None => String::from("none"),
        Some(id) => std::format!("{id}"),
    };
    line(&std::format!(
        "finished {} {mode_name} request={held}",
        run.name
    ));
    line(&std::format!("ok {}-{mode_name}", run.name));
}

#[test]
fn the_link_caller_exam() {
    let Some(runs) = runs() else {
        return;
    };
    for run in &runs {
        line(&std::format!(
            "fed {} {} {} {}",
            run.name,
            hex(&run.ack),
            hex(&run.open_ack),
            hex(&run.reply)
        ));
        for (mode_name, bytewise) in [("whole", false), ("bytewise", true)] {
            run_session(run, mode_name, bytewise);
        }
    }
    let run = &runs[0];
    let call = decoded(&run.call);
    let replies = refused();

    // A second call in the same session. The first reply is held when the second call goes out, so a call that does not clear
    // what the first reply left behind shows it: the payload and the sequence number are read between the call and its reply.
    let second_reply = unhex(
        &std::env::var("ZENOH_RMW_LINK_CALLER_SECOND").expect("the checker names the second reply"),
    );
    let mut rig = Rig::connector(true);
    rig.open(run, false);
    rig.declare();
    rig.call(&call).expect("the first call is queued");
    rig.settle();
    rig.feed(&framed(&run.reply), false);
    rig.settle();
    assert!(
        rig.link.session().reply_payload().is_some(),
        "the first reply is held"
    );
    let second = Call {
        id: 7,
        timeout_ms: call.timeout_ms,
        sequence: 41,
        timestamp: call.timestamp,
        gid: call.gid.clone(),
        body: call.body.clone(),
    };
    line(&std::format!(
        "second derived from={} id={} sequence={} sum=6",
        run.name,
        second.id,
        second.sequence
    ));
    let before = rig.written().len();
    rig.call(&second).expect("the second call is queued");
    rig.settle();
    let wrote = rig.written()[before..].to_vec();
    line(&std::format!("second sent wrote={}", hex(&wrote)));
    let payload = match rig.link.session().reply_payload() {
        None => "none",
        Some(_) => "held",
    };
    let sequence = match rig.link.session().reply_sequence() {
        None => String::from("none"),
        Some(sequence) => std::format!("{sequence}"),
    };
    line(&std::format!(
        "second cleared reply={payload} sequence={sequence}"
    ));
    rig.feed(&framed(&second_reply), false);
    rig.settle();
    let sequence = rig
        .link
        .session()
        .reply_sequence()
        .expect("the second reply's sequence number is held");
    let payload = rig
        .link
        .session()
        .reply_payload()
        .expect("the second reply's payload is held")
        .to_vec();
    line(&std::format!(
        "second reply id={} sequence={sequence} payload={}",
        second.id,
        hex(&payload)
    ));

    // A call with no client role.
    let mut rig = Rig::connector(false);
    let before = rig.written().len();
    let error = rig
        .call(&call)
        .expect_err("a link with no role calls nothing");
    line(&std::format!(
        "refused call-with-no-client-role {} -",
        class(error)
    ));
    untouched(&mut rig, "call-with-no-client-role", before);

    // A call before the session is open, then the same call once it is.
    let mut rig = Rig::connector(true);
    let before = rig.written().len();
    let error = rig.call(&call).expect_err("the session is not open");
    line(&std::format!(
        "refused call-before-the-session-is-open {} -",
        class(error)
    ));
    untouched(&mut rig, "call-before-the-session-is-open", before);
    rig.open(run, false);
    retried(&mut rig, "call-before-the-session-is-open", &call);

    // A second call while the first is outstanding.
    let mut rig = Rig::connector(true);
    rig.open(run, false);
    rig.declare();
    rig.call(&call).expect("the first call is queued");
    rig.settle();
    let before = rig.written().len();
    let error = rig.call(&call).expect_err("one call is outstanding");
    line(&std::format!(
        "refused call-while-one-is-outstanding {} -",
        class(error)
    ));
    untouched(&mut rig, "call-while-one-is-outstanding", before);
    assert_eq!(rig.link.session().own_request(), Some(call.id));

    // A call while the send slot holds a batch: a stalled stream takes no byte. The slot then holds the token, and once the
    // stream is free it takes that batch and no byte more.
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
    let error = rig.call(&call).expect_err("the send slot is busy");
    line(&std::format!(
        "refused call-while-the-send-slot-is-busy {} -",
        class(error)
    ));
    let before_free = rig.written().len();
    *rig.budget.borrow_mut() = None;
    rig.settle();
    let wrote = rig.written()[before_free..].to_vec();
    line(&std::format!(
        "untouched call-while-the-send-slot-is-busy wrote={}",
        hex(&wrote)
    ));
    retried(&mut rig, "call-while-the-send-slot-is-busy", &call);

    // A call beyond the batch a peer announces: the router's INIT_ACK with its batch size changed, and a buffer lent at full
    // size, so only the peer's bound can refuse the call. A call with an empty body fits, so the retry shows the refusal left
    // no call outstanding.
    let mut small_ack = run.ack.clone();
    let batch_at = 3 + usize::from(small_ack[2] >> 4) + 1 + 1;
    small_ack[batch_at..batch_at + 2].copy_from_slice(&SMALL_PEER_BATCH.to_le_bytes());
    let mut rig = Rig::connector(true);
    rig.open_with(&small_ack, run, false);
    let before = rig.written().len();
    let error = rig
        .call(&call)
        .expect_err("the call does not fit the peer's batch");
    line(&std::format!(
        "refused call-beyond-the-peer-batch {} -",
        class(error)
    ));
    untouched(&mut rig, "call-beyond-the-peer-batch", before);
    assert_eq!(rig.link.session().own_request(), None);
    let empty = Call {
        id: call.id,
        timeout_ms: call.timeout_ms,
        sequence: call.sequence,
        timestamp: call.timestamp,
        gid: call.gid.clone(),
        body: Vec::new(),
    };
    retried(&mut rig, "call-beyond-the-peer-batch", &empty);

    // The three refusals made on a reply the router sent. The session refuses the reply, so the link ends, and the owner is
    // handed no payload.
    for (label, want, batch) in &replies {
        let mut rig = Rig::connector(true);
        rig.open(run, false);
        rig.declare();
        if label != "reply-to-no-call" {
            rig.call(&call).expect("the call is queued");
            rig.settle();
        }
        rig.feed(&framed(batch), false);
        let handle = rig.link.handle();
        // A refusal that never comes is a failure and not a wait: the loop is bounded, as `settle` is.
        let mut refusal = None;
        for _ in 0..4000 {
            match rig.link.pump(handle, 0) {
                Ok(_) => assert!(
                    !rig.link.is_closed(),
                    "{label}: the link closed with no error"
                ),
                Err(error) => {
                    refusal = Some(error);
                    break;
                }
            }
        }
        let error = refusal.unwrap_or_else(|| panic!("{label}: the reply was accepted"));
        let got = class(error);
        assert_eq!(got, want, "{label}: refused as {got}");
        line(&std::format!("refused {label} {want} {}", hex(batch)));
        let reply = match rig.link.session().reply_payload() {
            None => "none",
            Some(_) => "held",
        };
        let state = if rig.link.is_closed() {
            "closed"
        } else {
            "open"
        };
        let sequence = match rig.link.session().reply_sequence() {
            None => String::from("none"),
            Some(sequence) => std::format!("{sequence}"),
        };
        line(&std::format!(
            "closed {label} link={state} reply={reply} sequence={sequence}"
        ));
    }
}
