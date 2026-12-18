//! The durability exam: a client-role Profile 0 session answers the history query of a late `transient_local` subscriber.
//!
//! The run reaches the test through `ZENOH_RMW_DURABILITY_RUNS`, one run to a line: its name, the INIT_ACK, the OPEN_ACK and
//! the two REQUEST FRAMEs the router forwarded, in hex. The batches the seven refusals that are fed bytes get reach it through
//! `ZENOH_RMW_DURABILITY_REFUSED`, one to a line: the label, the class and the batch. The test prints one
//! `[zenoh-exam] durability ...` line for each thing it did, and `scripts/lib/zenoh_rmw_durability_exam.py` owns what those
//! lines must be. The cache is the owner's, so its three samples are constants here. The exam requires every byte the
//! session writes for them to equal the bytes the stock publisher wrote.

use crate::zenoh_profile0::encode::HistorySample;
use crate::zenoh_profile0::session::{Config, Event, Role, SessionError, State};
use crate::zenoh_profile0::{
    MAX_BATCH_BYTES, Message, Network, QueryKey, decode_batch, decode_batch_client,
};
use std::string::String;
use std::vec::Vec;

const ZID: [u8; 16] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];
const LEASE_MS: u64 = 10_000;
const INITIAL_SN: u32 = 7;
const KEY_BOUND: usize = 253;
const TOPIC_KEY: &str = "0/durable/std_msgs::msg::dds_::String_/RIHS01_df668c740482bbd48fb39d76a70dfd4bd59db1288021743503259e948f6b1a18";
const HISTORY_KEY: &str = "0/durable/std_msgs::msg::dds_::String_/RIHS01_df668c740482bbd48fb39d76a70dfd4bd59db1288021743503259e948f6b1a18/@adv/pub/7eae5762969384bdc910b6e9a52ae51/21/_";
const TOPIC_ALIAS: u32 = 15;
const HISTORY_ALIAS: u32 = 16;
const QUERYABLE: u32 = 16;
/// The stock publisher's zenoh id, its responder entity and the entity of its sample source.
const PUBLISHER_ZID: [u8; 16] = [
    0x51, 0xae, 0x52, 0x9a, 0x6e, 0x0b, 0x91, 0xdc, 0x4b, 0x38, 0x69, 0x29, 0x76, 0xe5, 0xea, 0x07,
];
const RESPONDER_ENTITY: u8 = 22;
const SOURCE_ENTITY: u8 = 21;
const GID: [u8; 16] = [
    0x1f, 0xbe, 0x43, 0x73, 0xb3, 0xc3, 0xa1, 0x43, 0xf8, 0x6b, 0xa4, 0xcb, 0xb3, 0x23, 0x5f, 0x14,
];
/// The CDR of the string `hello`.
const PAYLOAD: [u8; 14] = [0, 1, 0, 0, 6, 0, 0, 0, 0x68, 0x65, 0x6c, 0x6c, 0x6f, 0];

/// One cached sample: its stamp time, its source sequence number, and the sequence number and time of its attachment.
const CACHE: [(u64, u32, i64, i64); 3] = [
    (7_720_144_823_014_672_912, 6, 7, 1_797_486_288_243_590_631),
    (7_720_144_827_309_427_312, 7, 8, 1_797_486_289_243_540_265),
    (7_720_144_831_604_796_640, 8, 9, 1_797_486_290_243_633_099),
];

fn line(text: &str) {
    std::println!("[zenoh-exam] durability {text}");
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
    requests: [Vec<u8>; 2],
}

fn runs() -> Option<Vec<Run>> {
    let record = std::env::var("ZENOH_RMW_DURABILITY_RUNS").ok()?;
    Some(
        record
            .lines()
            .map(|row| {
                let fields: Vec<&str> = row.split(' ').collect();
                assert_eq!(
                    fields.len(),
                    5,
                    "a run is a name, two handshake batches and two requests"
                );
                Run {
                    name: String::from(fields[0]),
                    ack: unhex(fields[1]),
                    open_ack: unhex(fields[2]),
                    requests: [unhex(fields[3]), unhex(fields[4])],
                }
            })
            .collect(),
    )
}

/// The batches the seven refusals are fed: label, class and bytes.
fn refused() -> Vec<(String, String, Vec<u8>)> {
    let record = std::env::var("ZENOH_RMW_DURABILITY_REFUSED")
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

fn config() -> Config<'static> {
    Config {
        zid: &ZID,
        lease_ms: LEASE_MS,
        initial_sn: INITIAL_SN,
        cookie: &[],
    }
}

type Wide = crate::zenoh_profile0::session::SessionOf<2, 2, KEY_BOUND, 4, 1>;

fn params() -> crate::zenoh_profile0::session::Params {
    let mut params = crate::zenoh_profile0::session::Params::DEMO;
    params.bounds.key = KEY_BOUND;
    params.bounds.payload = PAYLOAD.len();
    params.aliases = 2;
    params
}

fn client() -> Wide {
    Wide::with_params(Role::Connector, &config(), params())
        .expect("a connector")
        .with_client_role()
        .expect("the role")
}

/// What a batch made the session write, and the request ids and timeouts of the queries it raised.
type Fed = (Vec<u8>, Vec<(u32, u32)>);

fn feed(session: &mut Wide, batch: &[u8]) -> Result<Fed, SessionError> {
    let mut out = [0u8; MAX_BATCH_BYTES];
    let outcome = session.on_batch(batch, 1, &mut out)?;
    let asked = outcome
        .events
        .iter()
        .filter_map(|event| match *event {
            Event::QueryReceived {
                request,
                timeout_ms,
            } => Some((request, timeout_ms)),
            _ => None,
        })
        .collect();
    Ok((out[..outcome.sent].to_vec(), asked))
}

fn connect(session: &mut Wide) -> Vec<u8> {
    let mut out = [0u8; MAX_BATCH_BYTES];
    let outcome = session.connect(0, &mut out).expect("connect");
    out[..outcome.sent].to_vec()
}

/// Opens a session on the handshake of a run. It declares the topic alias when `topic` is set, and the history alias and
/// queryable always. Returns the batches it wrote, in the order the exam names.
fn open(session: &mut Wide, run: &Run, topic: bool) -> Vec<(&'static str, Vec<u8>)> {
    let mut steps = Vec::new();
    steps.push(("init-syn", connect(session)));
    let (open_syn, _) = feed(session, &run.ack).expect("the router's INIT_ACK is taken");
    steps.push(("open-syn", open_syn));
    feed(session, &run.open_ack).expect("the router's OPEN_ACK is taken");
    assert_eq!(session.state(), State::Open);
    let mut out = [0u8; MAX_BATCH_BYTES];
    if topic {
        let sent = session
            .send_declare_topic_alias(TOPIC_ALIAS, TOPIC_KEY, &mut out)
            .expect("the topic alias is declared");
        steps.push(("declare-topic-alias", out[..sent.sent].to_vec()));
    }
    let sent = session
        .send_declare_queryable(QUERYABLE, HISTORY_ALIAS, HISTORY_KEY, &mut out)
        .expect("the history queryable is declared");
    steps.push(("declare-history-queryable", out[..sent.sent].to_vec()));
    steps
}

/// The key a captured request names, read by the product decoder and resolved against the two keys this side declared.
fn asked_key(batch: &[u8]) -> String {
    let Ok(Message::Frame(frame)) = decode_batch_client(batch, &params().bounds, false) else {
        panic!("the client decoder takes the captured request");
    };
    let mut keys = frame.messages().filter_map(|network| match network {
        Network::Request {
            key: QueryKey::AliasSuffix(alias, suffix),
            ..
        } => {
            assert_eq!(alias, TOPIC_ALIAS, "the history key names the topic alias");
            Some(std::format!("{TOPIC_KEY}{suffix}"))
        }
        Network::Request {
            key: QueryKey::Alias(alias),
            ..
        } => {
            assert_eq!(
                alias, HISTORY_ALIAS,
                "the direct query names the history alias"
            );
            Some(String::from(HISTORY_KEY))
        }
        _ => None,
    });
    let key = keys.next().expect("the batch holds one request");
    assert!(keys.next().is_none(), "the batch holds one request");
    key
}

fn sample(index: usize) -> HistorySample<'static> {
    let (stamp, source_sequence, sequence, timestamp) = CACHE[index];
    HistorySample {
        key: TOPIC_KEY,
        zid: &PUBLISHER_ZID,
        entity: RESPONDER_ENTITY,
        stamp,
        stamp_zid: &PUBLISHER_ZID,
        source_entity: SOURCE_ENTITY,
        source_sequence,
        sequence,
        timestamp,
        gid: &GID,
        payload: &PAYLOAD,
    }
}

#[test]
fn the_durability_exam() {
    let Some(runs) = runs() else {
        return;
    };
    for run in &runs {
        line(&std::format!(
            "fed {} {} {} {} {}",
            run.name,
            hex(&run.ack),
            hex(&run.open_ack),
            hex(&run.requests[0]),
            hex(&run.requests[1])
        ));
        let mut session = client();
        for (name, bytes) in open(&mut session, run, true) {
            line(&std::format!("sent {} {name} {}", run.name, hex(&bytes)));
        }
        let mut frame_index = 0;
        for request in &run.requests {
            let (_, asked) =
                feed(&mut session, request).expect("the session takes the history query");
            assert_eq!(asked.len(), 1, "one request raises one event");
            let (id, timeout_ms) = asked[0];
            assert_eq!(session.peer_request(), Some(id));
            let parameters = String::from_utf8(
                session
                    .peer_parameters()
                    .expect("the history query holds its parameters")
                    .to_vec(),
            )
            .expect("the parameters are text");
            let timeout = if timeout_ms == u32::MAX {
                String::from("unbounded")
            } else {
                std::format!("{timeout_ms}")
            };
            line(&std::format!(
                "asked {} id={id} key={} parameters={parameters} timeout={timeout}",
                run.name,
                asked_key(request)
            ));
            let mut out = [0u8; MAX_BATCH_BYTES];
            for index in 0..CACHE.len() {
                let sent = session
                    .send_history_sample(&sample(index), &mut out)
                    .expect("the sample fits");
                line(&std::format!(
                    "wrote {} id={id} frame={frame_index} {}",
                    run.name,
                    hex(&out[..sent.sent])
                ));
                frame_index += 1;
                assert_eq!(
                    session.peer_request(),
                    Some(id),
                    "a sample keeps the request open"
                );
            }
            let sent = session.send_response_final(&mut out).expect("the end fits");
            line(&std::format!(
                "wrote {} id={id} frame={frame_index} {}",
                run.name,
                hex(&out[..sent.sent])
            ));
            frame_index += 1;
            assert_eq!(session.peer_request(), None, "the end finishes the request");
            assert_eq!(
                session.peer_parameters(),
                None,
                "the end clears the parameters"
            );
            line(&std::format!("finished {} id={id}", run.name));
        }
        line(&std::format!("ok {}", run.name));
    }

    let run = &runs[0];
    for (label, want, batch) in &refused() {
        let got = match label.as_str() {
            "default-decoder-refuses-the-history-key"
            | "default-decoder-refuses-the-direct-query" => decode_batch(batch)
                .map(|_| "accepted")
                .unwrap_or_else(|refusal| refusal.name()),
            "client-session-refuses-parameters-on-a-service-call"
            | "client-session-refuses-a-long-parameter-string"
            | "client-session-refuses-another-wide-timeout" => {
                decode_batch_client(batch, &params().bounds, false)
                    .map(|_| "accepted")
                    .unwrap_or_else(|refusal| refusal.name())
            }
            "client-session-refuses-an-undeclared-topic-alias" => {
                let mut session = client();
                open(&mut session, run, false);
                feed(&mut session, batch)
                    .map(|_| "accepted")
                    .unwrap_or_else(|error| error.class())
            }
            "client-session-refuses-a-query-that-misses-its-queryable" => {
                let mut session = client();
                open(&mut session, run, true);
                let got = feed(&mut session, batch)
                    .map(|_| "accepted")
                    .unwrap_or_else(|error| error.class());
                assert_eq!(
                    session.peer_request(),
                    None,
                    "a refused query leaves no request open"
                );
                got
            }
            other => panic!("a refusal the test does not know: {other}"),
        };
        assert_eq!(got, want, "{label}: refused as {got}");
        line(&std::format!("refused {label} {want} {}", hex(batch)));
    }

    // An answer with no client role, and with no request.
    let mut out = [0u8; MAX_BATCH_BYTES];
    let mut plain = Wide::with_params(Role::Connector, &config(), params()).expect("a connector");
    let error = plain
        .send_history_sample(&sample(0), &mut out)
        .expect_err("a session with no client role answers no history query");
    line(&std::format!(
        "refused answer-with-no-client-role {} -",
        error.class()
    ));
    let mut idle = client();
    open(&mut idle, run, true);
    let error = idle
        .send_history_sample(&sample(0), &mut out)
        .expect_err("no request is being served");
    line(&std::format!(
        "refused answer-with-no-request {} -",
        error.class()
    ));
}
