//! The caller exam: a client-role Profile 0 session calls a ROS service through a router and matches the reply to its call.
//!
//! The runs reach the test through `ZENOH_RMW_CALLER_RUNS`, one run to a line: its name, the INIT_SYN, the INIT_ACK, the
//! OPEN_ACK, the call the caller wrote and the reply FRAME the router forwarded, in hex. The batches the five refusals that
//! are fed bytes get reach it through `ZENOH_RMW_CALLER_REFUSED`, one to a line: the label, the class and the batch. The test
//! prints one `[zenoh-exam] caller ...` line for each thing it did, and `scripts/lib/zenoh_rmw_caller_exam.py` owns what
//! those lines must be. The values of a call come from the captured call, decoded by the product decoder, so the exam can
//! require that the bytes the session writes equal the bytes the stock server accepted.

use crate::zenoh_profile0::session::{CallRequest, Config, Event, Role, SessionError, State};
use crate::zenoh_profile0::{
    MAX_BATCH_BYTES, Message, Network, QueryKey, decode_batch, decode_batch_client,
};
use std::string::String;
use std::vec::Vec;

const ZID: [u8; 16] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];
const LEASE_MS: u64 = 10_000;
const INITIAL_SN: u32 = 7;
const SERVICE_KEY: &str = "0/add_two_ints/example_interfaces::srv::dds_::AddTwoInts_/RIHS01_e118de6bf5eeb66a2491b5bda11202e7b68f198d6f67922cf30364858239c81a";
const NODE_KEY: &str = "@ros2_lv/0/0102030405060708090a0b0c0d0e0f10/0/0/NN/%/%/slime_node";
const CLIENT_KEY: &str = "@ros2_lv/0/0102030405060708090a0b0c0d0e0f10/0/4/SC/%/%/slime_node/%add_two_ints/example_interfaces::srv::dds_::AddTwoInts_/RIHS01_e118de6bf5eeb66a2491b5bda11202e7b68f198d6f67922cf30364858239c81a/::,:,:,:,,";
const NODE_TOKEN: u32 = 10;
const CLIENT_TOKEN: u32 = 14;
const KEY_BOUND: usize = 253;
/// A batch a peer announces that holds neither the call nor the answer to it.
const SMALL_PEER_BATCH: u16 = 180;

fn line(text: &str) {
    std::println!("[zenoh-exam] caller {text}");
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

struct Run {
    name: String,
    ack: Vec<u8>,
    open_ack: Vec<u8>,
    call: Vec<u8>,
    reply: Vec<u8>,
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

/// The batches the five refusals that are fed bytes get: label, class and bytes.
fn refused() -> Vec<(String, String, Vec<u8>)> {
    let record =
        std::env::var("ZENOH_RMW_CALLER_REFUSED").expect("the checker names the refused batches");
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

fn config() -> Config<'static> {
    Config {
        zid: &ZID,
        lease_ms: LEASE_MS,
        initial_sn: INITIAL_SN,
        cookie: &[],
    }
}

type Wide = crate::zenoh_profile0::session::SessionOf<1, 2, KEY_BOUND, 4, 1>;

fn params() -> crate::zenoh_profile0::session::Params {
    let mut params = crate::zenoh_profile0::session::Params::DEMO;
    params.bounds.key = KEY_BOUND;
    params.bounds.payload = 12;
    params
}

fn client() -> Wide {
    Wide::with_params(Role::Connector, &config(), params())
        .expect("a connector")
        .with_client_role()
        .expect("the role")
}

fn feed(session: &mut Wide, batch: &[u8]) -> Result<Vec<u8>, SessionError> {
    let mut out = [0u8; MAX_BATCH_BYTES];
    let outcome = session.on_batch(batch, 1, &mut out)?;
    Ok(out[..outcome.sent].to_vec())
}

fn connect(session: &mut Wide) -> Vec<u8> {
    let mut out = [0u8; MAX_BATCH_BYTES];
    let outcome = session.connect(0, &mut out).expect("connect");
    out[..outcome.sent].to_vec()
}

/// The values of the captured call, read by the product decoder: the request id, the key, the timeout, the body and the
/// three parts of the attachment.
struct Call {
    id: u32,
    timeout_ms: u32,
    sequence: i64,
    timestamp: i64,
    gid: Vec<u8>,
    body: Vec<u8>,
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

fn send_call(session: &mut Wide, call: &Call, out: &mut [u8]) -> Result<usize, SessionError> {
    session
        .send_service_call(
            &CallRequest {
                id: call.id,
                key: SERVICE_KEY,
                timeout_ms: call.timeout_ms,
                sequence: call.sequence,
                timestamp: call.timestamp,
                gid: &call.gid,
                body: &call.body,
            },
            out,
        )
        .map(|outcome| outcome.sent)
}

/// A session opened on the handshake of a run, with no tokens declared.
fn opened(run: &Run) -> Wide {
    let mut session = client();
    connect(&mut session);
    feed(&mut session, &run.ack).expect("the router's INIT_ACK is taken");
    feed(&mut session, &run.open_ack).expect("the router's OPEN_ACK is taken");
    assert_eq!(session.state(), State::Open);
    session
}

#[test]
fn the_caller_exam() {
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
        let mut session = client();
        let syn = connect(&mut session);
        let open_syn = feed(&mut session, &run.ack).expect("the router's INIT_ACK is taken");
        feed(&mut session, &run.open_ack).expect("the router's OPEN_ACK is taken");
        assert_eq!(session.state(), State::Open);
        let mut out = [0u8; MAX_BATCH_BYTES];
        let node = session
            .send_declare_token(NODE_TOKEN, NODE_KEY, &mut out)
            .expect("the node token is declared");
        let node = out[..node.sent].to_vec();
        let service = session
            .send_declare_token(CLIENT_TOKEN, CLIENT_KEY, &mut out)
            .expect("the client token is declared");
        let service = out[..service.sent].to_vec();
        let call = decoded(&run.call);
        let sent = send_call(&mut session, &call, &mut out).expect("the call fits");
        let written = out[..sent].to_vec();
        for (name, bytes) in [
            ("init-syn", &syn),
            ("open-syn", &open_syn),
            ("declare-node-token", &node),
            ("declare-client-token", &service),
            ("call", &written),
        ] {
            line(&std::format!("sent {} {name} {}", run.name, hex(bytes)));
        }
        assert_eq!(session.own_request(), Some(call.id));
        assert_eq!(
            session.reply_sequence(),
            None,
            "a call clears the last reply's sequence number"
        );

        // The router's reply: one FRAME with the RESPONSE and the RESPONSE_FINAL.
        let mut out = [0u8; MAX_BATCH_BYTES];
        let outcome = session
            .on_batch(&run.reply, 2, &mut out)
            .expect("the session takes the reply");
        let mut delivered = None;
        let mut finished = None;
        for event in outcome.events.iter() {
            match *event {
                Event::ReplyDelivered { request, payload } => {
                    assert!(delivered.is_none(), "one reply");
                    delivered = Some((request, payload.to_vec()));
                }
                Event::QueryFinished { request } => {
                    assert!(finished.is_none(), "one end");
                    finished = Some(request);
                }
                _ => panic!("an event the call does not raise"),
            }
        }
        let (request, payload) = delivered.expect("the reply raises ReplyDelivered");
        let sequence = session
            .reply_sequence()
            .expect("the session holds the reply's sequence number");
        line(&std::format!(
            "reply {} id={request} sequence={sequence} payload={}",
            run.name,
            hex(&payload)
        ));
        let finished = finished.expect("the end raises QueryFinished");
        line(&std::format!("finished {} id={finished}", run.name));
        assert_eq!(session.own_request(), None, "the end finishes the call");
        assert_eq!(
            session.reply_sequence(),
            Some(call.sequence),
            "the number outlives the call"
        );
        line(&std::format!("ok {}", run.name));
    }

    let run = &runs[0];
    let call = decoded(&run.call);
    for (label, want, batch) in &refused() {
        let got = match label.as_str() {
            "default-session-refuses-a-reply-with-an-attachment" => decode_batch(batch)
                .map(|_| "accepted")
                .unwrap_or_else(|refusal| refusal.name()),
            "client-session-refuses-a-short-attachment" => {
                decode_batch_client(batch, &params().bounds, false)
                    .map(|_| "accepted")
                    .unwrap_or_else(|refusal| refusal.name())
            }
            "client-session-refuses-a-reply-to-no-call" => {
                let mut idle = opened(run);
                feed(&mut idle, batch)
                    .map(|_| "accepted")
                    .unwrap_or_else(|error| error.class())
            }
            "client-session-refuses-a-reply-to-another-call"
            | "client-session-refuses-a-reply-with-another-sequence" => {
                let mut calling = opened(run);
                let mut out = [0u8; MAX_BATCH_BYTES];
                send_call(&mut calling, &call, &mut out).expect("the call fits");
                let got = feed(&mut calling, batch)
                    .map(|_| "accepted")
                    .unwrap_or_else(|error| error.class());
                assert_eq!(
                    calling.own_request(),
                    Some(call.id),
                    "a refused reply leaves the call outstanding"
                );
                assert_eq!(
                    calling.reply_sequence(),
                    None,
                    "a refused reply leaves no sequence number"
                );
                got
            }
            other => panic!("no refusal named {other}"),
        };
        assert_eq!(got, want, "{label}: refused as {got}");
        line(&std::format!("refused {label} {want} {}", hex(batch)));
    }

    // The exam's batch for a reply to another call changes the id of the RESPONSE and of the RESPONSE_FINAL, and a frame
    // is applied whole, so the final's check refuses it before the RESPONSE's own check matters. This batch changes the
    // id of the RESPONSE alone, so only that check can refuse it. The test asserts it and prints nothing for it.
    let mut only_response = run.reply.clone();
    let mut at = 1;
    while only_response[at] & 0x80 != 0 {
        at += 1;
    }
    at += 1;
    assert_eq!(
        only_response[at] & 0x1F,
        0x1B,
        "the first message is the RESPONSE"
    );
    assert_eq!(usize::from(only_response[at + 1]), call.id as usize);
    only_response[at + 1] = u8::try_from(call.id + 1).expect("a one-byte id");
    let mut calling = opened(run);
    let mut out = [0u8; MAX_BATCH_BYTES];
    send_call(&mut calling, &call, &mut out).expect("the call fits");
    let error = feed(&mut calling, &only_response).expect_err("a reply to another call");
    assert_eq!(error.class(), "unexpected-message");
    assert_eq!(calling.own_request(), Some(call.id));
    assert_eq!(calling.reply_sequence(), None);

    // A call with no client role, a call while one is outstanding, and a call beyond the peer's batch.
    let mut plain = Wide::with_params(Role::Connector, &config(), params()).expect("a connector");
    let mut out = [0u8; MAX_BATCH_BYTES];
    let error = send_call(&mut plain, &call, &mut out).expect_err("no client role, no call");
    line(&std::format!(
        "refused call-with-no-client-role {} -",
        error.class()
    ));

    let mut busy = opened(run);
    send_call(&mut busy, &call, &mut out).expect("the first call fits");
    let before = busy.next_tx_sn();
    let error = send_call(&mut busy, &call, &mut out).expect_err("one call is outstanding");
    assert_eq!(
        busy.next_tx_sn(),
        before,
        "a refused call spends no sequence number"
    );
    assert_eq!(busy.own_request(), Some(call.id), "the first call stays");
    line(&std::format!(
        "refused call-while-one-is-outstanding {} -",
        error.class()
    ));

    // A peer that announces a batch smaller than the call: the router's INIT_ACK with its batch size changed, and a
    // buffer lent at full size, so only the peer's bound can refuse the call.
    let mut small_ack = run.ack.clone();
    let batch_at = 3 + usize::from(small_ack[2] >> 4) + 1 + 1;
    small_ack[batch_at..batch_at + 2].copy_from_slice(&SMALL_PEER_BATCH.to_le_bytes());
    let mut small = client();
    connect(&mut small);
    feed(&mut small, &small_ack).expect("the INIT_ACK is taken");
    feed(&mut small, &run.open_ack).expect("the OPEN_ACK is taken");
    let before = small.next_tx_sn();
    let error = send_call(&mut small, &call, &mut out).expect_err("the call does not fit");
    assert_eq!(
        small.own_request(),
        None,
        "a refused call is not outstanding"
    );
    assert_eq!(
        small.next_tx_sn(),
        before,
        "a refused call spends no sequence number"
    );
    line(&std::format!(
        "refused call-beyond-the-peer-batch {} -",
        error.class()
    ));
}
