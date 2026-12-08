//! The service exam: a client-role Profile 0 session serves a ROS service call that a router forwards.
//!
//! The runs reach the test through `ZENOH_RMW_SERVICE_RUNS`, one run to a line: its name, the INIT_SYN, the INIT_ACK, the
//! OPEN_ACK and the REQUEST FRAME the router forwarded, in hex. The batches the six decoder refusals are fed reach it
//! through `ZENOH_RMW_SERVICE_REFUSED`, one to a line: the label, the class and the batch. The test prints one
//! `[zenoh-exam] service ...` line for each thing it did, and `scripts/lib/zenoh_rmw_service_exam.py` owns what those
//! lines must be. Nothing is read from the lines' own text: every byte a line carries is a byte the session wrote or was
//! fed.

use crate::zenoh_profile0::session::{Config, Event, Role, SessionError, State};
use crate::zenoh_profile0::{MAX_BATCH_BYTES, decode_batch, decode_batch_client};
use std::string::String;
use std::vec::Vec;

const ZID: [u8; 16] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];
const LEASE_MS: u64 = 10_000;
const INITIAL_SN: u32 = 7;
const SERVICE_KEY: &str = "0/add_two_ints/example_interfaces::srv::dds_::AddTwoInts_/RIHS01_e118de6bf5eeb66a2491b5bda11202e7b68f198d6f67922cf30364858239c81a";
const NODE_KEY: &str = "@ros2_lv/0/0102030405060708090a0b0c0d0e0f10/0/0/NN/%/%/slime_node";
const SERVER_KEY: &str = "@ros2_lv/0/0102030405060708090a0b0c0d0e0f10/0/3/SS/%/%/slime_node/%add_two_ints/example_interfaces::srv::dds_::AddTwoInts_/RIHS01_e118de6bf5eeb66a2491b5bda11202e7b68f198d6f67922cf30364858239c81a/::,:,:,:,,";
const QUERYABLE: u32 = 1;
const ALIAS: u32 = 1;
const NODE_TOKEN: u32 = 10;
const SERVER_TOKEN: u32 = 13;
const REPLY_TIMESTAMP: i64 = 1_000_000_000;
const REPLY_GID: [u8; 16] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
const REPLY_PAYLOAD: [u8; 12] = [0, 1, 0, 0, 5, 0, 0, 0, 0, 0, 0, 0];
const KEY_BOUND: usize = 253;
/// A batch a peer announces that holds the declaration of the service and not the answer to a call.
const SMALL_PEER_BATCH: u16 = 180;

fn line(text: &str) {
    std::println!("[zenoh-exam] service {text}");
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
    request: Vec<u8>,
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

/// The batches the six decoder refusals are fed: label, class and bytes.
fn refused() -> Vec<(String, String, Vec<u8>)> {
    let record =
        std::env::var("ZENOH_RMW_SERVICE_REFUSED").expect("the checker names the refused batches");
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
    params.bounds.payload = REPLY_PAYLOAD.len();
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

/// Feeds a REQUEST and returns the request id and the timeout the session reported in its `QueryReceived` event.
fn feed_request(session: &mut Wide, batch: &[u8]) -> Result<(u32, u32), SessionError> {
    let mut out = [0u8; MAX_BATCH_BYTES];
    let outcome = session.on_batch(batch, 1, &mut out)?;
    let mut asked = outcome.events.iter().filter_map(|event| match *event {
        Event::QueryReceived {
            request,
            timeout_ms,
        } => Some((request, timeout_ms)),
        _ => None,
    });
    let first = asked.next().expect("the REQUEST raises QueryReceived");
    assert!(asked.next().is_none(), "one REQUEST raises one event");
    Ok(first)
}

fn connect(session: &mut Wide) -> Vec<u8> {
    let mut out = [0u8; MAX_BATCH_BYTES];
    let outcome = session.connect(0, &mut out).expect("connect");
    out[..outcome.sent].to_vec()
}

/// Everything the session writes before the request, one batch at a time, in the order the exam names.
fn open(session: &mut Wide, run: &Run) -> [Vec<u8>; 5] {
    let syn = connect(session);
    let open_syn = feed(session, &run.ack).expect("the router's INIT_ACK is taken");
    feed(session, &run.open_ack).expect("the router's OPEN_ACK is taken");
    assert_eq!(session.state(), State::Open);
    let mut out = [0u8; MAX_BATCH_BYTES];
    let service = session
        .send_declare_queryable(QUERYABLE, ALIAS, SERVICE_KEY, &mut out)
        .expect("the service is declared");
    let service = out[..service.sent].to_vec();
    let node = session
        .send_declare_token(NODE_TOKEN, NODE_KEY, &mut out)
        .expect("the node token is declared");
    let node = out[..node.sent].to_vec();
    let server = session
        .send_declare_token(SERVER_TOKEN, SERVER_KEY, &mut out)
        .expect("the server token is declared");
    let server = out[..server.sent].to_vec();
    [syn, open_syn, service, node, server]
}

fn class(error: &SessionError) -> &'static str {
    error.class()
}

#[test]
fn the_service_exam() {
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
        let mut session = client();
        let steps = open(&mut session, run);
        for (name, bytes) in [
            "init-syn",
            "open-syn",
            "declare-service",
            "declare-node-token",
            "declare-server-token",
        ]
        .into_iter()
        .zip(steps.iter())
        {
            line(&std::format!("sent {} {name} {}", run.name, hex(bytes)));
        }
        // The session takes the request and reports it. Its sequence number follows the three declarations.
        let (id, timeout_ms) =
            feed_request(&mut session, &run.request).expect("the session takes the REQUEST");
        assert_eq!(session.peer_request(), Some(id));
        let body = session.peer_call().expect("the call has a body").to_vec();
        let attachment = *session
            .peer_attachment()
            .expect("the call has an attachment");
        line(&std::format!(
            "request {} id={id} timeout={timeout_ms} body={} attachment={}",
            run.name,
            hex(&body),
            hex(&attachment)
        ));
        let mut out = [0u8; MAX_BATCH_BYTES];
        let sent = session
            .send_service_answer(
                SERVICE_KEY,
                &ZID,
                REPLY_TIMESTAMP,
                &REPLY_GID,
                &REPLY_PAYLOAD,
                &mut out,
            )
            .expect("the answer fits");
        line(&std::format!(
            "answer {} {}",
            run.name,
            hex(&out[..sent.sent])
        ));
        assert_eq!(
            session.peer_request(),
            None,
            "the answer finishes the request"
        );
        line(&std::format!("ok {}", run.name));
    }

    let rows = refused();
    for (label, want, batch) in &rows {
        let (plain, client_decoder) = (
            decode_batch(batch)
                .map(|_| "accepted")
                .unwrap_or_else(|r| r.name()),
            decode_batch_client(batch, &params().bounds, false)
                .map(|_| "accepted")
                .unwrap_or_else(|r| r.name()),
        );
        let got = if label.starts_with("client-session") {
            client_decoder
        } else {
            plain
        };
        assert_eq!(got, want, "{label}: the decoder refused it as {got}");
        line(&std::format!("refused {label} {want} {}", hex(batch)));
    }

    // A reply with no client role, with no request, and beyond the peer's batch.
    let run = &runs[0];
    let mut plain = Wide::with_params(Role::Connector, &config(), params()).expect("a connector");
    let mut out = [0u8; MAX_BATCH_BYTES];
    let error = plain
        .send_service_answer(
            SERVICE_KEY,
            &ZID,
            REPLY_TIMESTAMP,
            &REPLY_GID,
            &REPLY_PAYLOAD,
            &mut out,
        )
        .expect_err("a session with no client role serves no call");
    line(&std::format!(
        "refused reply-with-no-client-role {} -",
        class(&error)
    ));

    let mut idle = client();
    open(&mut idle, run);
    let error = idle
        .send_service_answer(
            SERVICE_KEY,
            &ZID,
            REPLY_TIMESTAMP,
            &REPLY_GID,
            &REPLY_PAYLOAD,
            &mut out,
        )
        .expect_err("no request is being served");
    line(&std::format!(
        "refused reply-with-no-request {} -",
        class(&error)
    ));

    // A peer that announces a batch smaller than the answer: the router's INIT_ACK with its batch size changed, and a
    // buffer lent at full size, so only the peer's bound can refuse the answer. The batch holds the declaration of the
    // service, which this session declares alone.
    let mut small_ack = run.ack.clone();
    let batch_at = 3 + usize::from(small_ack[2] >> 4) + 1 + 1;
    small_ack[batch_at..batch_at + 2].copy_from_slice(&SMALL_PEER_BATCH.to_le_bytes());
    let mut small = client();
    connect(&mut small);
    feed(&mut small, &small_ack).expect("the INIT_ACK is taken");
    feed(&mut small, &run.open_ack).expect("the OPEN_ACK is taken");
    small
        .send_declare_queryable(QUERYABLE, ALIAS, SERVICE_KEY, &mut out)
        .expect("the declaration fits the peer's batch");
    feed_request(&mut small, &run.request).expect("the session takes the REQUEST");
    let before = small.next_tx_sn();
    let error = small
        .send_service_answer(
            SERVICE_KEY,
            &ZID,
            REPLY_TIMESTAMP,
            &REPLY_GID,
            &REPLY_PAYLOAD,
            &mut out,
        )
        .expect_err("the answer does not fit the peer's batch");
    assert!(
        small.peer_request().is_some(),
        "a refused answer leaves the request"
    );
    assert_eq!(
        small.next_tx_sn(),
        before,
        "a refused answer spends no sequence number"
    );
    line(&std::format!(
        "refused reply-beyond-the-peer-batch {} -",
        class(&error)
    ));
}
