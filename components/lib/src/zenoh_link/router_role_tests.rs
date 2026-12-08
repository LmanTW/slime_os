//! Host tests for a listener link with the router role.
//!
//! A link with the router role is driven with the INIT_SYN that a client wrote to `rmw_zenohd`, through a scripted byte
//! stream, and the bytes it writes are compared with what the router wrote. The captures reach the test through
//! `ZENOH_RMW_ROUTER_RUNS`, one run to a line: its name, the INIT_SYN, the INIT_ACK and the OPEN_ACK in hex. The
//! `[zenoh-exam] linkrouter` lines are what `scripts/lib/zenoh_router_link_exam.py` judges; each is printed after the
//! assertions of its scenario passed.

use super::*;
use crate::zenoh_profile0::session::State;
use std::cell::RefCell;
use std::collections::VecDeque;
use std::rc::Rc;
use std::string::String;
use std::vec::Vec;

/// One captured run: its name, the INIT_SYN the client wrote, and the INIT_ACK and OPEN_ACK of the router.
type Run = (String, Vec<u8>, Vec<u8>, Vec<u8>);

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
    std::println!("[zenoh-exam] linkrouter {text}");
}

fn runs() -> Option<Vec<Run>> {
    let record = std::env::var("ZENOH_RMW_ROUTER_RUNS").ok()?;
    Some(
        record
            .lines()
            .map(|row| {
                let fields: Vec<&str> = row.split(' ').collect();
                assert_eq!(fields.len(), 4, "a run is a name and three batches");
                (
                    String::from(fields[0]),
                    unhex(fields[1]),
                    unhex(fields[2]),
                    unhex(fields[3]),
                )
            })
            .collect(),
    )
}

/// A batch with the 2-byte length prefix a stream carries.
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

/// The lease in milliseconds and the initial sequence number of an OPEN_ACK.
fn open_ack_fields(open_ack: &[u8]) -> (u64, u32) {
    let (lease, at) = leb(open_ack, 1);
    let (initial_sn, _) = leb(open_ack, at);
    let lease_ms = if open_ack[0] & 0x40 != 0 {
        lease * 1000
    } else {
        lease
    };
    (
        lease_ms,
        u32::try_from(initial_sn).expect("a 32-bit sequence number"),
    )
}

/// The ZID and the cookie the router wrote, read from its INIT_ACK.
fn router_identity(ack: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let zid_len = usize::from(ack[2] >> 4) + 1;
    let zid = ack[3..3 + zid_len].to_vec();
    let rest = &ack[3 + zid_len..];
    let cookie_len = usize::from(rest[3]);
    (zid, rest[4..4 + cookie_len].to_vec())
}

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

struct Rig {
    link: Link<Scripted>,
    rx: Rc<RefCell<Pipe>>,
    wrote: Rc<RefCell<Vec<u8>>>,
}

/// A listener link that holds `zid`, `cookie`, `lease_ms` and `initial_sn`, with the router role or without it.
fn rig(zid: &[u8], cookie: &[u8], lease_ms: u64, initial_sn: u32, router: bool) -> Rig {
    let rx = Rc::new(RefCell::new(Pipe::default()));
    let wrote = Rc::new(RefCell::new(Vec::new()));
    let io = Scripted {
        rx: rx.clone(),
        wrote: wrote.clone(),
    };
    let config = Config {
        zid,
        lease_ms,
        initial_sn,
        cookie,
    };
    let link = Link::new(io, Role::Listener, &config, 1).expect("a link");
    let link = if router {
        link.with_router_role().expect("the router role")
    } else {
        link
    };
    Rig { link, rx, wrote }
}

impl Rig {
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

    /// Writes `bytes` to the link whole, or one byte at a time.
    fn feed(&mut self, bytes: &[u8], bytewise: bool) {
        if bytewise {
            for byte in bytes {
                self.rx.borrow_mut().bytes.push_back(*byte);
                self.pump();
            }
        } else {
            self.rx.borrow_mut().bytes.extend(bytes.iter().copied());
        }
        self.settle();
    }

    /// Every byte the link wrote since the last call.
    fn taken(&mut self) -> Vec<u8> {
        std::mem::take(&mut *self.wrote.borrow_mut())
    }
}

const MODES: [(&str, bool); 3] = [("whole", false), ("bytewise", true), ("coalesced", false)];

/// A router link that holds the router's own identity writes the router's bytes, whatever way the stream is fed.
fn handshake_with_the_captured_router(runs: &[Run]) {
    for (name, syn, ack, open_ack) in runs {
        let (_, cookie) = router_identity(ack);
        let mut open_syn = [0u8; 512];
        let length = crate::zenoh_profile0::encode::open_syn(&mut open_syn, 10_000, 7, &cookie)
            .expect("OPEN_SYN");
        let open_syn = open_syn[..length].to_vec();
        line(&std::format!(
            "fed {name} {} {} {} {}",
            hex(syn),
            hex(ack),
            hex(open_ack),
            hex(&open_syn)
        ));
        for (mode, bytewise) in MODES {
            let (zid, cookie) = router_identity(ack);
            let (lease_ms, initial_sn) = open_ack_fields(open_ack);
            let mut rig = rig(&zid, &cookie, lease_ms, initial_sn, true);
            if mode == "coalesced" {
                // Both batches arrive in one write, so the link reads the OPEN_SYN in the pump that wrote the INIT_ACK.
                let mut both = framed(syn);
                both.extend(framed(&open_syn));
                rig.feed(&both, false);
                let written = rig.taken();
                let mut wanted = framed(ack);
                wanted.extend(framed(open_ack));
                assert_eq!(
                    hex(&written),
                    hex(&wanted),
                    "{name} {mode}: the INIT_ACK and the OPEN_ACK"
                );
                line(&std::format!("wrote {name} {mode} {}", hex(&written)));
            } else {
                rig.feed(&framed(syn), bytewise);
                let written = rig.taken();
                assert_eq!(
                    hex(&written),
                    hex(&framed(ack)),
                    "{name} {mode}: the INIT_ACK"
                );
                assert_eq!(rig.link.session().state(), State::AwaitOpenSyn);
                line(&std::format!("wrote {name} {mode} {}", hex(&written)));
                rig.feed(&framed(&open_syn), bytewise);
                let written = rig.taken();
                assert_eq!(
                    hex(&written),
                    hex(&framed(open_ack)),
                    "{name} {mode}: the OPEN_ACK"
                );
                line(&std::format!("wrote {name} {mode} {}", hex(&written)));
            }
            assert_eq!(rig.link.session().state(), State::Open);
            line(&std::format!("opened {name} {mode} state=open"));
        }
    }
}

/// A link with no router role refuses the INIT_SYN of a client, and then writes one CLOSE.
fn a_plain_link_refuses_a_client(runs: &[Run]) {
    let (name, syn, ack, open_ack) = &runs[0];
    let (zid, cookie) = router_identity(ack);
    let (lease_ms, initial_sn) = open_ack_fields(open_ack);
    let mut rig = rig(&zid, &cookie, lease_ms, initial_sn, false);
    rig.rx.borrow_mut().bytes.extend(framed(syn));
    let handle = rig.link.handle();
    let error = rig
        .link
        .pump(handle, 0)
        .expect_err("a plain listener refuses a client");
    let class = match error {
        Error::Session(error) => error.class(),
        other => panic!("{name}: refused as {other:?}"),
    };
    // The session refusal ends the link. The link queues a CLOSE and writes it on the next pump.
    assert!(rig.link.send_pending(), "{name}: the CLOSE is not queued");
    let handle = rig.link.handle();
    let _ = rig.link.pump(handle, 0);
    let wrote = rig.taken();
    assert!(
        !rig.link.send_pending(),
        "{name}: the CLOSE is still queued"
    );
    line(&std::format!(
        "refused plain-link client {class} wrote={} queue={}",
        hex(&wrote),
        u8::from(rig.link.send_pending())
    ));
}

/// The router role is refused on a connector link.
fn the_role_is_refused_on_a_connector() {
    let rx = Rc::new(RefCell::new(Pipe::default()));
    let wrote = Rc::new(RefCell::new(Vec::new()));
    let io = Scripted { rx, wrote };
    let config = Config {
        zid: &[1, 2, 3, 4, 5, 6, 7, 8],
        lease_ms: 10_000,
        initial_sn: 7,
        cookie: &[],
    };
    let link = Link::new(io, Role::Connector, &config, 1).expect("a link");
    let error = match link.with_router_role() {
        Ok(_) => panic!("a connector link takes no router role"),
        Err(error) => error,
    };
    line(&std::format!("refused role connector {}", error.class()));
}

#[test]
fn the_router_link_exam() {
    let Some(runs) = runs() else {
        return;
    };
    assert!(!runs.is_empty(), "the checker handed over no run");
    handshake_with_the_captured_router(&runs);
    a_plain_link_refuses_a_client(&runs);
    the_role_is_refused_on_a_connector();
}
