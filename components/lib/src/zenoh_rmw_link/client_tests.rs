//! Host tests for a graph link with the client role.
//!
//! A graph link with the client role is driven against two runs that `rmw_zenohd` wrote, through a scripted byte
//! stream. The captures reach the test through `ZENOH_RMW_ROUTER_DATA_RUNS`, one run to a line: its name, the
//! INIT_SYN, the INIT_ACK, the OPEN_ACK and the four forwarded FRAMEs, in hex. The `[zenoh-exam] graphclient` lines are
//! what `scripts/lib/zenoh_rmw_graph_client_exam.py` judges; each is printed after the assertions of its scenario
//! passed.

use super::*;
use crate::zenoh_profile0::graph::GraphSessionOf;
use std::cell::RefCell;
use std::collections::VecDeque;
use std::rc::Rc;
use std::string::String;
use std::vec::Vec;

const KEY: &str = "0/chatter/std_msgs::msg::dds_::String_/RIHS01_df668c740482bbd48fb39d76a70dfd4bd59db1288021743503259e948f6b1a18";
const ZID: [u8; 16] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];
const LEASE_MS: u64 = 10_000;
const INITIAL_SN: u32 = 7;
const SUBSCRIPTION: u32 = 1;
const DOMAIN: u64 = 0;
const FRAMED: usize = 512;
const SLOTS: usize = 32;
const KEY_BYTES: usize = 253;
const ENTITIES: usize = 4;
const QUEUE: usize = 8;
const PAYLOAD: usize = 32;

type ClientLink = GraphLinkOf<Scripted, FRAMED, SLOTS, SLOTS, KEY_BYTES, ENTITIES, QUEUE, PAYLOAD>;

/// One captured run: its name, the INIT_ACK and OPEN_ACK of the router, and the FRAMEs it forwarded.
struct Run {
    name: String,
    ack: Vec<u8>,
    open_ack: Vec<u8>,
    forwarded: Vec<Vec<u8>>,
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
    std::println!("[zenoh-exam] graphclient {text}");
}

fn framed(batch: &[u8]) -> Vec<u8> {
    let mut out = (batch.len() as u16).to_le_bytes().to_vec();
    out.extend_from_slice(batch);
    out
}

fn runs() -> Option<Vec<Run>> {
    let record = std::env::var("ZENOH_RMW_ROUTER_DATA_RUNS").ok()?;
    Some(
        record
            .lines()
            .map(|row| {
                let fields: Vec<&str> = row.split(' ').collect();
                assert_eq!(
                    fields.len(),
                    8,
                    "a run is a name, three handshake batches and four frames"
                );
                Run {
                    name: String::from(fields[0]),
                    ack: unhex(fields[2]),
                    open_ack: unhex(fields[3]),
                    forwarded: fields[4..].iter().map(|batch| unhex(batch)).collect(),
                }
            })
            .collect(),
    )
}

// ------------------------------------------------------------------------------------------ the byte stream

#[derive(Default)]
struct Pipe {
    bytes: VecDeque<u8>,
}

/// One end of a scripted stream: it reads what the test feeds it and logs every byte the link writes.
struct Scripted {
    rx: Rc<RefCell<Pipe>>,
    wrote: Rc<RefCell<Vec<u8>>>,
}

impl ByteLink for Scripted {
    fn send(&mut self, buf: &[u8]) -> Result<usize, LinkError> {
        self.wrote.borrow_mut().extend_from_slice(buf);
        Ok(buf.len())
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

fn config(cookie: &'static [u8]) -> Config<'static> {
    Config {
        zid: &ZID,
        lease_ms: LEASE_MS,
        initial_sn: INITIAL_SN,
        cookie,
    }
}

/// A graph link and the stream beneath it.
struct Rig {
    link: ClientLink,
    rx: Rc<RefCell<Pipe>>,
    wrote: Rc<RefCell<Vec<u8>>>,
}

fn params() -> Params {
    Params::GRAPH
}

impl Rig {
    fn plain(role: Role, cookie: &'static [u8]) -> Self {
        let rx = Rc::new(RefCell::new(Pipe::default()));
        let wrote = Rc::new(RefCell::new(Vec::new()));
        let io = Scripted {
            rx: rx.clone(),
            wrote: wrote.clone(),
        };
        let link =
            ClientLink::new(io, role, &config(cookie), params(), DOMAIN, 1).expect("a graph link");
        Self { link, rx, wrote }
    }

    /// A link that takes the client role, or the error it was refused with.
    fn new(role: Role, cookie: &'static [u8]) -> (Self, Result<(), SessionError>) {
        let rig = Self::plain(role, cookie);
        let Self { link, rx, wrote } = rig;
        match link.with_client_role() {
            Ok(link) => (Self { link, rx, wrote }, Ok(())),
            Err(error) => (Self::plain(role, cookie), Err(error)),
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

    fn feed(&mut self, bytes: &[u8]) {
        self.rx.borrow_mut().bytes.extend(bytes.iter().copied());
    }

    fn written(&self) -> Vec<u8> {
        self.wrote.borrow().clone()
    }
}

#[derive(Clone, Copy)]
enum Mode {
    Whole,
    Bytewise,
    Coalesced,
}

const MODES: [(&str, Mode); 3] = [
    ("whole", Mode::Whole),
    ("bytewise", Mode::Bytewise),
    ("coalesced", Mode::Coalesced),
];

/// Writes the forwarded FRAMEs to the link: a batch at a time, a byte at a time, or everything at once.
fn write_frames(rig: &mut Rig, frames: &[Vec<u8>], mode: Mode) {
    match mode {
        Mode::Whole => {
            for frame in frames {
                rig.feed(&framed(frame));
                rig.settle();
            }
        }
        Mode::Bytewise => {
            for frame in frames {
                for byte in framed(frame) {
                    rig.feed(&[byte]);
                    rig.pump();
                }
                rig.settle();
            }
        }
        Mode::Coalesced => {
            let all: Vec<u8> = frames.iter().flat_map(|frame| framed(frame)).collect();
            rig.feed(&all);
            rig.settle();
        }
    }
}

fn text(payload: &[u8]) -> String {
    assert_eq!(
        payload.get(..4),
        Some(&[0x00, 0x01, 0x00, 0x00][..]),
        "a CDR header"
    );
    let length = u32::from_le_bytes(payload[4..8].try_into().expect("a length")) as usize;
    assert_eq!(payload.len(), 8 + length, "a CDR string of its own length");
    String::from_utf8(payload[8..payload.len() - 1].to_vec()).expect("UTF-8 text")
}

fn run_session(run: &Run, mode_name: &str, mode: Mode) {
    let (mut rig, role) = Rig::new(Role::Connector, &[]);
    role.expect("a connector takes the client role");
    assert!(rig.link.session().is_client());
    let handle = rig.link.handle();
    rig.link.open(handle, 0).expect("the INIT_SYN is queued");
    rig.settle();
    rig.feed(&framed(&run.ack));
    rig.settle();
    rig.feed(&framed(&run.open_ack));
    rig.settle();
    assert_eq!(rig.link.session().state(), State::Open);
    rig.link
        .declare_subscriber(handle, SUBSCRIPTION, KEY)
        .expect("the subscription is queued");
    rig.settle();
    write_frames(&mut rig, &run.forwarded, mode);

    let written = rig.written();
    line(&std::format!(
        "sent {} {mode_name} {}",
        run.name,
        hex(&written)
    ));

    let mut delivered = 0usize;
    while let Some(sample) = rig.link.pop_sample() {
        delivered += 1;
        line(&std::format!(
            "sample {} {mode_name} {} {} {} {}",
            run.name,
            sample.subscription,
            sample.sequence,
            sample.timestamp,
            text(sample.payload()).replace(' ', "_")
        ));
    }
    line(&std::format!(
        "pushes {} {mode_name} dropped={}",
        run.name,
        run.forwarded.len() - delivered
    ));

    let before = rig.written().len();
    rig.link.close(handle, 0).expect("a local close");
    rig.settle();
    let wrote = rig.written()[before..].to_vec();
    let samples_left = rig.link.queued();
    let subscription = match rig.link.subscription() {
        Some(id) => std::format!("{id}"),
        None => String::from("none"),
    };
    assert_eq!(rig.link.close_reason(), Some(0));
    line(&std::format!(
        "closed {} {mode_name} reason=0 wrote={} queue={samples_left} subscription={subscription}",
        run.name,
        hex(&wrote)
    ));
    line(&std::format!("ok {}-{mode_name}", run.name));
}

/// What a graph link with the given role writes and reads of the router's INIT_ACK, as the class it is refused with.
fn refusal_of_ack(client: bool, ack: &[u8], whatami: u8) -> &'static str {
    let (mut rig, role) = if client {
        let (rig, role) = Rig::new(Role::Connector, &[]);
        role.expect("a connector takes the client role");
        (rig, ())
    } else {
        (Rig::plain(Role::Connector, &[]), ())
    };
    let () = role;
    let handle = rig.link.handle();
    rig.link.open(handle, 0).expect("the INIT_SYN is queued");
    rig.settle();
    let mut changed = ack.to_vec();
    changed[2] = (changed[2] & !0x03) | whatami;
    rig.feed(&framed(&changed));
    let error = rig
        .link
        .pump(handle, 0)
        .expect_err("the INIT_ACK is refused");
    // A graph link ends on a refusal, as it always did, so the refused INIT_ACK leaves the link closed.
    assert!(rig.link.is_closed());
    error.class()
}

#[test]
fn the_graph_client_exam() {
    let Some(runs) = runs() else {
        return;
    };
    for run in &runs {
        line(&std::format!(
            "fed {} {} {} {}",
            run.name,
            hex(&run.ack),
            hex(&run.open_ack),
            run.forwarded
                .iter()
                .map(|frame| hex(frame))
                .collect::<Vec<_>>()
                .join(" ")
        ));
        for (mode_name, mode) in MODES {
            run_session(run, mode_name, mode);
        }
    }

    let ack = &runs[0].ack;
    line(&std::format!(
        "refused default-graph-link-takes-a-router-ack {}",
        refusal_of_ack(false, ack, 0)
    ));
    line(&std::format!(
        "refused graph-client-takes-a-peer-ack {}",
        refusal_of_ack(true, ack, 1)
    ));
    line(&std::format!(
        "refused graph-client-takes-a-client-ack {}",
        refusal_of_ack(true, ack, 2)
    ));

    // A link built as a listener cannot take the role.
    let (_, role) = Rig::new(Role::Listener, &[0xc0; 8]);
    let error = role.expect_err("a listener takes no client role");
    assert_eq!(error, SessionError::InvalidConfig);
    line("refused graph-client-as-a-listener invalid-config");

    // The session alone: a graph session takes the role as a plain connector does, and a default one has none.
    let session: GraphSessionOf<SLOTS, SLOTS, KEY_BYTES> =
        GraphSessionOf::new(Role::Connector, &config(&[]), params()).expect("a graph session");
    assert!(!session.is_client());
    assert!(session.with_client_role().expect("the role").is_client());
}
