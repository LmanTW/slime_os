//! Host tests for what a Profile 0 session with the router role writes and reads when it forwards a ROS service call.
//!
//! The runs reach the test through `ZENOH_RMW_ROUTERSESS_RUNS`, one run to a line: its name, then for the server and for the
//! caller its INIT_SYN, the router's INIT_ACK, its OPEN_SYN and the router's OPEN_ACK, then the server's declaration batches and
//! the count of them, then every FRAME the router wrote the server, every FRAME the server answered with, and every FRAME the
//! router wrote the caller, in hex. The refusals reach it through `ZENOH_RMW_ROUTERSESS_REFUSED`, one to a line: the label, the
//! class and the bytes. The test prints one `[zenoh-exam] routersess ...` line for each thing it did, and
//! `scripts/lib/zenoh_rmw_router_session_exam.py` owns what those lines must be.

use super::MAX_BATCH_BYTES;
use super::session::{Config, Event, Params, Role, SessionError, SessionOf, State};
use std::string::String;
use std::vec::Vec;

const KEY_BOUND: usize = 253;
type Wide = SessionOf<1, 2, KEY_BOUND, 4, 1>;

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
    std::println!("[zenoh-exam] routersess {text}");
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

/// One session of a run: the four handshake batches.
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
    /// The declaration batches the server wrote, and the answers it wrote after.
    declarations: Vec<Vec<u8>>,
    answers: Vec<Vec<u8>>,
    /// The FRAMEs the router wrote the server and the caller.
    to_server: Vec<Vec<u8>>,
    to_caller: Vec<Vec<u8>>,
}

fn runs() -> Option<Vec<Run>> {
    let record = std::env::var("ZENOH_RMW_ROUTERSESS_RUNS").ok()?;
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
                    to_server: batches(after + declared + answered, forwarded),
                    to_caller: batches(
                        after + declared + answered + forwarded,
                        fields.len() - (after + declared + answered + forwarded),
                    ),
                }
            })
            .collect(),
    )
}

fn refused_rows() -> Vec<(String, String, Vec<u8>)> {
    let record = std::env::var("ZENOH_RMW_ROUTERSESS_REFUSED")
        .expect("the checker names the refused inputs");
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

fn params() -> Params {
    let mut params = Params::DEMO;
    params.bounds.key = KEY_BOUND;
    params
}

/// A listener built from the router's own INIT_ACK and OPEN_ACK, so it writes the router's bytes and its first FRAME is at the
/// sequence number the router used.
fn listener(side: &Side, router: bool) -> Wide {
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
    let session = Wide::with_params(Role::Listener, &config, params()).expect("a listener");
    if router {
        session.with_router_role().expect("the router role")
    } else {
        session.with_client_admission().expect("client admission")
    }
}

fn open(side: &Side, router: bool) -> Wide {
    let mut session = listener(side, router);
    let mut out = [0u8; MAX_BATCH_BYTES];
    session
        .on_batch(&side.syn, 1, &mut out)
        .expect("the INIT_SYN is taken");
    session
        .on_batch(&side.open_syn, 1, &mut out)
        .expect("the OPEN_SYN is taken");
    assert_eq!(session.state(), State::Open);
    session
}

/// The sequence number a FRAME carries.
fn sequence(frame: &[u8]) -> u64 {
    leb(frame, 1).0
}

/// The message a FRAME holds, from its first header byte on.
fn message(frame: &[u8]) -> &[u8] {
    &frame[leb(frame, 1).1..]
}

fn state_name(state: State) -> &'static str {
    match state {
        State::Idle => "idle",
        State::AwaitInitAck => "await-init-ack",
        State::AwaitOpenSyn => "await-open-syn",
        State::AwaitOpenAck => "await-open-ack",
        State::Open => "open",
        State::Closed => "closed",
    }
}

fn writes_each_frame(runs: &[Run]) {
    for run in runs {
        line(&std::format!(
            "fed {} server={} caller={}",
            run.name,
            hex(&run.server.ack),
            hex(&run.caller.ack)
        ));
        let mut server = open(&run.server, true);
        let mut caller = open(&run.caller, true);
        // The server's own declarations and answers are the server's, and the router's session only reads them.
        for batch in &run.declarations {
            let mut out = [0u8; MAX_BATCH_BYTES];
            server
                .on_batch(batch, 1, &mut out)
                .expect("a declaration of the server is taken");
        }
        if run.to_server.is_empty() {
            let frame = &run.to_caller[0];
            let mut out = [0u8; MAX_BATCH_BYTES];
            let sent = caller
                .send_routed(message(frame), &mut out)
                .expect("the caller's session writes the RESPONSE_FINAL");
            assert_eq!(
                &out[..sent.sent],
                &frame[..],
                "the FRAME the router wrote the caller"
            );
            line(&std::format!(
                "ended {} 0 sn={} frame={}",
                run.name,
                sequence(&out[..sent.sent]),
                hex(&out[..sent.sent])
            ));
            line(&std::format!("ok {}", run.name));
            continue;
        }
        for (number, frame) in run.to_server.iter().enumerate() {
            let mut out = [0u8; MAX_BATCH_BYTES];
            let sent = server
                .send_routed(message(frame), &mut out)
                .expect("the server's session writes the REQUEST");
            assert_eq!(
                &out[..sent.sent],
                &frame[..],
                "the FRAME the router wrote the server"
            );
            line(&std::format!(
                "forwarded {} {number} sn={} frame={}",
                run.name,
                sequence(&out[..sent.sent]),
                hex(&out[..sent.sent])
            ));
            let mut read = [0u8; MAX_BATCH_BYTES];
            let outcome = server
                .on_batch(&run.answers[number], 1, &mut read)
                .expect("the server's answer is taken");
            let mut asked = 0usize;
            let mut finished = 0usize;
            let mut reply_id = 0u32;
            let mut final_id = 0u32;
            let mut delivered: Vec<u8> = Vec::new();
            for event in outcome.events.iter() {
                match *event {
                    Event::ReplyDelivered { request, payload } => {
                        asked += 1;
                        reply_id = request;
                        delivered = payload.to_vec();
                    }
                    Event::QueryFinished { request } => {
                        finished += 1;
                        final_id = request;
                    }
                    _ => {}
                }
            }
            assert_eq!(
                (asked, finished),
                (1, 1),
                "an answer raises one reply and one end"
            );
            let body = message(&run.answers[number]);
            let split = body.len() - 4;
            line(&std::format!(
                "answered {} {number} events={asked}+{finished} reply-id={reply_id} final-id={final_id} payload={} own-request={} forwarded={} response={} final={}",
                run.name,
                hex(&delivered),
                server
                    .own_request()
                    .map_or_else(|| String::from("none"), |id| std::format!("{id}")),
                server
                    .forwarded_request()
                    .map_or_else(|| String::from("none"), |id| std::format!("{id}")),
                hex(&body[..split]),
                hex(&body[split..])
            ));
            let reply = &run.to_caller[number];
            let sent = caller
                .send_routed(message(reply), &mut out)
                .expect("the caller's session writes the reply");
            assert_eq!(
                &out[..sent.sent],
                &reply[..],
                "the FRAME the router wrote the caller"
            );
            line(&std::format!(
                "replied {} {number} sn={} frame={}",
                run.name,
                sequence(&out[..sent.sent]),
                hex(&out[..sent.sent])
            ));
        }
        line(&std::format!("ok {}", run.name));
    }
}

/// A session with the router role that asked a question of its own still takes the end of that question. The end is a stock
/// RESPONSE_FINAL under the id of the request the session wrote with `send_request`, and the session forwarded nothing, so only
/// the forwarded-id check can tell it from an end nobody asked for. The test prints no line, so the exam does not judge it.
fn a_router_that_asked_takes_its_own_end(run: &Run) {
    let mut session = open(&run.server, true);
    let mut out = [0u8; MAX_BATCH_BYTES];
    session
        .send_request(7, super::encode::QueryTarget::Full("k"), 1000, &mut out)
        .expect("the router asks a question of its own");
    assert_eq!(session.own_request(), Some(7));
    // The server's FRAME at the initial sequence number its OPEN_SYN announced, 7, holding a RESPONSE_FINAL under id 7.
    let (_, after_lease) = leb(&run.server.open_syn, 1);
    let (initial_sn, _) = leb(&run.server.open_syn, after_lease);
    let mut frame = std::vec![
        0x25,
        u8::try_from(initial_sn).expect("a one-byte sequence number")
    ];
    frame.extend_from_slice(&[0x9A, 0x07, 0x21, 0x0D]);
    session
        .on_batch(&frame, 1, &mut out)
        .expect("the end of the router's own question is taken");
    assert_eq!(session.own_request(), None, "the end clears the request");
    session
        .send_request(8, super::encode::QueryTarget::Full("k"), 1000, &mut out)
        .expect("a second question is not refused as a request limit");
}

/// An id that does not fit 32 bits is not held as a truncated one. A REQUEST whose id has bits above the low four in its fifth
/// byte is written, because the owner built it, and the session holds no forwarded id for it. The test prints no line, so the
/// exam does not judge it.
fn an_id_over_32_bits_is_not_held(run: &Run) {
    let mut session = open(&run.server, true);
    let mut out = [0u8; MAX_BATCH_BYTES];
    // A REQUEST header, then an id of five bytes whose last byte is 0x7f: its top bits do not fit.
    let message = [0x9C, 0xFF, 0xFF, 0xFF, 0xFF, 0x7F, 0x01];
    session
        .send_routed(&message, &mut out)
        .expect("the owner's message is written as it is");
    assert_eq!(
        session.forwarded_request(),
        None,
        "an id that does not fit 32 bits was held as another id"
    );
    // The largest id that fits, `ff ff ff ff 0f`, is held whole.
    let fits = [0x9C, 0xFF, 0xFF, 0xFF, 0xFF, 0x0F, 0x01];
    session
        .send_routed(&fits, &mut out)
        .expect("the owner's message is written as it is");
    assert_eq!(session.forwarded_request(), Some(u32::MAX));
}

#[test]
fn the_router_session_exam() {
    let Some(runs) = runs() else {
        return;
    };
    assert!(!runs.is_empty(), "the checker handed over no run");
    writes_each_frame(&runs);
    let first = &runs[0];
    a_router_that_asked_takes_its_own_end(first);
    an_id_over_32_bits_is_not_held(first);
    for (label, want, bytes) in refused_rows() {
        let (got, session): (SessionError, Wide) = match label.as_str() {
            "plain-session-cannot-send-a-routed-message" => {
                let mut session = open(&first.server, false);
                let mut out = [0u8; MAX_BATCH_BYTES];
                let error = session
                    .send_routed(&bytes, &mut out)
                    .expect_err("a session with no router role does not forward");
                (error, session)
            }
            "router-cannot-send-before-it-is-open" => {
                let mut session = listener(&first.server, true);
                let mut out = [0u8; MAX_BATCH_BYTES];
                let error = session
                    .send_routed(&bytes, &mut out)
                    .expect_err("a session that is not open writes nothing");
                (error, session)
            }
            "router-cannot-send-an-empty-message" => {
                let mut session = open(&first.server, true);
                let mut out = [0u8; MAX_BATCH_BYTES];
                let error = session
                    .send_routed(&bytes, &mut out)
                    .expect_err("an empty message is not a FRAME");
                (error, session)
            }
            "plain-session-refuses-the-answer-of-a-server" => {
                let mut session = open(&first.server, false);
                let mut out = [0u8; MAX_BATCH_BYTES];
                let error = session
                    .on_batch(&bytes, 1, &mut out)
                    .expect_err("a session with no router role refuses the answer");
                (error, session)
            }
            "router-refuses-an-answer-nobody-forwarded"
            | "router-refuses-an-end-nobody-forwarded" => {
                let mut session = open(&first.server, true);
                let mut out = [0u8; MAX_BATCH_BYTES];
                let error = session
                    .on_batch(&bytes, 1, &mut out)
                    .expect_err("a router takes an answer only to a call it forwarded");
                (error, session)
            }
            "router-refuses-an-answer-with-no-attachment"
            | "router-refuses-an-answer-under-an-unknown-key"
            | "router-refuses-an-answer-under-another-id"
            | "router-refuses-a-second-answer-after-the-end"
            | "router-refuses-an-end-under-another-id" => {
                // The session forwarded the first captured REQUEST, whose id the answer must carry.
                let mut session = open(&first.server, true);
                let mut out = [0u8; MAX_BATCH_BYTES];
                session
                    .send_routed(message(&first.to_server[0]), &mut out)
                    .expect("the REQUEST is forwarded");
                let error = session
                    .on_batch(&bytes, 1, &mut out)
                    .expect_err("a router takes only the answer of the call it forwarded");
                (error, session)
            }
            "plain-session-refuses-an-end-nobody-asked-for" => {
                let mut session = open(&first.server, false);
                let mut out = [0u8; MAX_BATCH_BYTES];
                let error = session
                    .on_batch(&bytes, 1, &mut out)
                    .expect_err("a request nobody made has no end");
                (error, session)
            }
            other => panic!("no refusal named {other}"),
        };
        assert_eq!(got.class(), want, "{label}: refused as {}", got.class());
        line(&std::format!(
            "refused {label} {want} state={} forwarded={} {}",
            state_name(session.state()),
            session
                .forwarded_request()
                .map_or_else(|| String::from("none"), |id| std::format!("{id}")),
            hex(&bytes)
        ));
    }
}
