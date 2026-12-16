//! The wildcard exam: a Profile 0 session whose parameters admit a peer's `*` and `**` subscriptions.
//!
//! The peer is a listener that declares subscriptions this module writes as raw bytes, because the encoder
//! refuses a wildcard. The session under test is the connector. This module prints one
//! `[zenoh-exam] wildcard ...` line for each scenario, frame, count, Put, fragment run and refusal.
//! `scripts/check/check-zenoh-profile0.py --slice wildcard` owns what those lines must be, and
//! `scripts/lib/zenoh_keyexpr.py` which keys an expression includes.
//!
//! The expressions, keys, names and sizes come from the file `ZENOH_WILDCARD_EXAM`, one row to a line, the
//! group first and the fields after it, separated by tabs. The checker writes the file from a record of
//! `contracts/zenoh-wildcard/v1` and runs this test twice on two files, so this module owns none of them.
//! The scenarios that end a subscription, close the session and fill the peer's table use fixed expressions.

use crate::zenoh_profile0::encode::{self, EncodeError};
use crate::zenoh_profile0::session::{
    Config, Event, Outcome, Params, Role, SessionError, SessionOf,
};
use crate::zenoh_profile0::{Bounds, MAX_BATCH_BYTES, MAX_KEY_BYTES};
use boot_contracts::sha256::Sha256;
use std::string::String;
use std::vec::Vec;

type Wild = SessionOf<1, 3, MAX_KEY_BYTES, 4>;

const PEER_SN: u32 = 7000;
const SESSION_SN: u32 = 9000;
const LEASE_MS: u64 = 10_000;
const GID: [u8; 16] = [
    0xe0, 0xe1, 0xe2, 0xe3, 0xe4, 0xe5, 0xe6, 0xe7, 0xe8, 0xe9, 0xea, 0xeb, 0xec, 0xed, 0xee, 0xef,
];
const PAYLOAD: [u8; 4] = [1, 2, 3, 4];
const FRAGMENT_BATCH: u16 = 256;

const ID_DECLARE: u8 = 30;
const ID_PUSH_FULL: u8 = 29 | 0x20 | 0x40;
const ID_FRAME: u8 = 5 | 0x20;
const ID_FRAGMENT_FINAL: u8 = 6 | 0x20;
const D_KEYEXPR: u8 = 0x20;
const D_SUBSCRIBER: u8 = 2 | 0x20 | 0x40;
const U_SUBSCRIBER: u8 = 3 | 0x80;

#[derive(Clone, Copy)]
enum Arrives {
    Declaration,
    Alias,
    Put,
    FragmentedPut,
}

impl Arrives {
    fn from_text(text: &str) -> Self {
        match text {
            "declaration" => Self::Declaration,
            "alias" => Self::Alias,
            "put" => Self::Put,
            "fragmented-put" => Self::FragmentedPut,
            other => panic!("the exam names no place {other}"),
        }
    }
}

/// The refusals whose input is fixed here, in the order the judge lists them after the ruled ones.
const OTHER_ORDER: [&str; 6] = [
    "own-wildcard-subscription-declared",
    "put-sent-to-a-wildcard-key",
    "wildcard-subscription-over-the-peer-limit",
    "put-after-the-wildcard-subscription-is-undeclared",
    "undeclare-wildcard-with-another-expression",
    "undeclare-unknown-wildcard-id",
];

/// What the checker handed over: each group's rows, as text.
#[derive(Default)]
struct Exam {
    puts: Vec<Vec<String>>,
    overlap: Vec<Vec<String>>,
    ruled: Vec<Vec<String>>,
    defaults: Vec<Vec<String>>,
    scenarios: Vec<Vec<String>>,
    fragment: Vec<Vec<String>>,
}

fn read_exam(path: &std::ffi::OsStr) -> Exam {
    let text = std::fs::read_to_string(path).expect("the exam file is readable");
    let mut exam = Exam::default();
    for row in text.lines() {
        let mut fields = row.split('\t').map(String::from);
        let group = fields.next().expect("a group");
        let fields: Vec<String> = fields.collect();
        match group.as_str() {
            "puts" => exam.puts.push(fields),
            "overlap" => exam.overlap.push(fields),
            "ruled" => exam.ruled.push(fields),
            "defaults" => exam.defaults.push(fields),
            "scenarios" => exam.scenarios.push(fields),
            "fragment" => exam.fragment.push(fields),
            other => panic!("the exam file names no group {other}"),
        }
    }
    exam
}

fn line(kind: &str, text: &str) {
    println!("[zenoh-exam] wildcard {kind} {text}");
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn leb(mut value: u64) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let byte = (value & 0x7f) as u8;
        value >>= 7;
        if value == 0 {
            out.push(byte);
            return out;
        }
        out.push(byte | 0x80);
    }
}

fn prefixed(bytes: &[u8]) -> Vec<u8> {
    let mut out = leb(bytes.len() as u64);
    out.extend_from_slice(bytes);
    out
}

fn frame(sn: u32, message: &[u8]) -> Vec<u8> {
    let mut out = std::vec![ID_FRAME];
    out.extend(leb(u64::from(sn)));
    out.extend_from_slice(message);
    out
}

fn declare_message(id: u32, expression: &str) -> Vec<u8> {
    let mut out = std::vec![ID_DECLARE, D_SUBSCRIBER];
    out.extend(leb(u64::from(id)));
    out.extend(leb(0));
    out.extend(prefixed(expression.as_bytes()));
    out
}

fn keyexpr_message(id: u32, key: &str) -> Vec<u8> {
    let mut out = std::vec![ID_DECLARE, D_KEYEXPR];
    out.extend(leb(u64::from(id)));
    out.extend(leb(0));
    out.extend(prefixed(key.as_bytes()));
    out
}

fn undeclare_by_expression_message(id: u32, expression: &str) -> Vec<u8> {
    let mut body = std::vec![0x01 | 0x02];
    body.extend(leb(0));
    body.extend_from_slice(expression.as_bytes());
    let mut out = std::vec![ID_DECLARE, U_SUBSCRIBER];
    out.extend(leb(u64::from(id)));
    out.push(0x5f);
    out.extend(prefixed(&body));
    out
}

fn undeclare_by_id_message(id: u32) -> Vec<u8> {
    let mut out = std::vec![ID_DECLARE | 0x80, 0x21, 0x08, 0x03];
    out.extend(leb(u64::from(id)));
    out
}

fn attachment(sequence: i64) -> Vec<u8> {
    encode::attachment(sequence, 1000 + sequence, &GID)
        .expect("attachment")
        .to_vec()
}

fn put_message(key: &str, payload: &[u8]) -> Vec<u8> {
    let mut out = std::vec![ID_PUSH_FULL];
    out.extend(leb(0));
    out.extend(prefixed(key.as_bytes()));
    out.extend_from_slice(&[0x81, 0x43]);
    out.extend(prefixed(&attachment(0)));
    out.extend(prefixed(payload));
    out
}

fn fragment_frame(sn: u32, message: &[u8]) -> Vec<u8> {
    let mut out = std::vec![ID_FRAGMENT_FINAL];
    out.extend(leb(u64::from(sn)));
    out.extend_from_slice(message);
    out
}

fn params(wildcards: bool) -> Params {
    Params {
        bounds: Bounds {
            wildcards,
            ..Bounds::DEMO
        },
        local: 1,
        per_side: 2,
        events: 4,
        ..Params::DEMO
    }
}

fn heap_params() -> Params {
    Params {
        bounds: Bounds {
            batch: usize::from(FRAGMENT_BATCH) - 2,
            key: MAX_KEY_BYTES,
            payload: 1024,
            wildcards: true,
        },
        announced: FRAGMENT_BATCH,
        fragments: true,
        timeout_ms: 5000,
        message_limit: 2048,
        ..params(true)
    }
}

fn peer_config() -> Config<'static> {
    Config {
        zid: &[0xb2; 8],
        lease_ms: LEASE_MS,
        initial_sn: PEER_SN,
        cookie: &[0xc0; 32],
    }
}

fn session_config() -> Config<'static> {
    Config {
        zid: &[0xa1; 8],
        lease_ms: LEASE_MS,
        initial_sn: SESSION_SN,
        cookie: &[],
    }
}

fn names(outcome: &Outcome<'_, 4>) -> Vec<String> {
    outcome
        .events
        .iter()
        .map(|event| match *event {
            Event::HandshakeComplete => "handshake".to_string(),
            Event::SubscriberDeclared { id } => format!("declared {id}"),
            Event::SubscriberUndeclared { id } => format!("undeclared {id}"),
            Event::Closed { .. } => "closed".to_string(),
            _ => "other".to_string(),
        })
        .collect()
}

fn feed(
    session: &mut Wild,
    batch: &[u8],
    now_ms: u64,
) -> Result<(Vec<u8>, Vec<String>), SessionError> {
    let mut out = [0u8; MAX_BATCH_BYTES];
    let mut cell = [0u8; 2048];
    let outcome = session.on_batch_with(batch, now_ms, &mut out, &mut cell)?;
    Ok((outcome.batch(&out).to_vec(), names(&outcome)))
}

fn feed_ok(session: &mut Wild, batch: &[u8], now_ms: u64) -> (Vec<u8>, Vec<String>) {
    feed(session, batch, now_ms).expect("the session takes the batch")
}

/// A connector, the session under test, and the listener it talks to, both open.
fn open(params: Params) -> (Wild, Wild) {
    let mut a = Wild::with_params(Role::Connector, &session_config(), params).expect("connector");
    let mut b = Wild::with_params(Role::Listener, &peer_config(), params).expect("listener");
    let mut out = [0u8; MAX_BATCH_BYTES];
    let syn = a.connect(0, &mut out).expect("connect");
    let init_syn = syn.batch(&out).to_vec();
    let (init_ack, _) = feed_ok(&mut b, &init_syn, 1);
    let (open_syn, _) = feed_ok(&mut a, &init_ack, 2);
    let (open_ack, events) = feed_ok(&mut b, &open_syn, 3);
    assert_eq!(events, ["handshake"]);
    let (_, events) = feed_ok(&mut a, &open_ack, 4);
    assert_eq!(events, ["handshake"]);
    assert!(a.is_open() && b.is_open());
    (a, b)
}

/// The peer declares subscriber `id` on `expression`, as raw bytes at the sequence number `a` expects.
fn declare(
    a: &mut Wild,
    id: u32,
    expression: &str,
) -> (Vec<u8>, Result<Vec<String>, SessionError>) {
    let batch = frame(a.expected_rx_sn(), &declare_message(id, expression));
    let result = feed(a, &batch, 5).map(|(reply, events)| {
        assert!(reply.is_empty());
        events
    });
    (batch, result)
}

fn declare_ok(a: &mut Wild, id: u32, expression: &str) -> Vec<u8> {
    let (batch, result) = declare(a, id, expression);
    assert_eq!(result.expect("declaration"), [format!("declared {id}")]);
    batch
}

fn put_to(a: &mut Wild, key: &str, sequence: i64) -> Result<Vec<u8>, SessionError> {
    let mut out = [0u8; MAX_BATCH_BYTES];
    let outcome = a.send_put(key, &attachment(sequence), &PAYLOAD, &mut out)?;
    Ok(outcome.batch(&out).to_vec())
}

fn class(error: SessionError) -> &'static str {
    match error {
        SessionError::SubscriberLimit => "subscriber-limit",
        SessionError::UndeclaredKey => "undeclared-key",
        SessionError::UnknownSubscriber => "unknown-subscriber",
        SessionError::Encode(EncodeError::WildcardKey) => "wildcard-key",
        SessionError::Decode(refusal) => refusal.name(),
        other => panic!("a refusal the exam does not name: {other:?}"),
    }
}

type Refusals = Vec<(String, &'static str)>;

fn refused<T>(seen: &mut Refusals, name: &str, result: Result<T, SessionError>) {
    let error = match result {
        Ok(_) => panic!("{name} was accepted"),
        Err(error) => error,
    };
    seen.push((name.to_string(), class(error)));
}

fn held(label: &str, session: &Wild) {
    line("held", &format!("{label} {}", session.subscribers()));
}

fn pattern(size: usize) -> Vec<u8> {
    (0..size)
        .map(|index| ((index * 7 + 1) % 251) as u8)
        .collect()
}

fn ruled(seen: &mut Refusals, exam: &Exam) {
    for row in &exam.ruled {
        let (name, arrives, expression) = (&row[0], Arrives::from_text(&row[1]), row[2].as_str());
        match arrives {
            Arrives::Declaration => {
                let (mut a, _b) = open(params(true));
                refused(seen, name, declare(&mut a, 1, expression).1);
            }
            Arrives::Alias => {
                let (mut a, _b) = open(params(true));
                let batch = frame(a.expected_rx_sn(), &keyexpr_message(1, expression));
                refused(seen, name, feed(&mut a, &batch, 5));
            }
            Arrives::Put => {
                let (mut a, _b) = open(params(true));
                let batch = frame(a.expected_rx_sn(), &put_message(expression, &PAYLOAD));
                refused(seen, name, feed(&mut a, &batch, 5));
            }
            Arrives::FragmentedPut => {
                let (mut a, _b) = open(heap_params());
                let batch = fragment_frame(a.expected_rx_sn(), &put_message(expression, &PAYLOAD));
                refused(seen, name, feed(&mut a, &batch, 5));
            }
        }
    }
}

#[test]
fn the_wildcard_exam() {
    let Some(path) = std::env::var_os("ZENOH_WILDCARD_EXAM") else {
        return;
    };
    let exam = read_exam(&path);
    let mut seen: Refusals = Vec::new();
    let mut frames: Vec<(String, Vec<u8>)> = Vec::new();
    let scenario_ok = [
        "peer-declares-star-subscription",
        "peer-declares-double-star-subscription",
    ];

    // A subscription, and a Put to a key it includes.
    for (index, row) in exam.scenarios.iter().enumerate() {
        let (name, expression, key) = (&row[0], row[1].as_str(), row[2].as_str());
        let (mut a, _b) = open(params(true));
        frames.push((format!("declare-{name}"), declare_ok(&mut a, 1, expression)));
        if index == 0 {
            held("declared-star", &a);
        }
        frames.push((format!("put-{name}"), put_to(&mut a, key, 0).expect("put")));
        line("ok", scenario_ok[index]);
    }

    // One expression and one key, many times over.
    let mut verdicts = Vec::new();
    for row in &exam.puts {
        let (expression, key) = (row[0].as_str(), row[1].as_str());
        let (mut a, _b) = open(params(true));
        declare_ok(&mut a, 1, expression);
        let verdict = match put_to(&mut a, key, 0) {
            Ok(batch) => {
                assert!(!batch.is_empty());
                "sent"
            }
            Err(SessionError::UndeclaredKey) => "undeclared-key",
            Err(other) => panic!("a Put to {key} under {expression}: {other:?}"),
        };
        verdicts.push(format!("{expression} {key} {verdict}"));
    }
    line("ok", "put-is-sent-when-the-expression-includes-the-key");

    // Two subscriptions that both include a key: one Put goes out.
    let mut sent_lines = Vec::new();
    for row in &exam.overlap {
        let (first, second, key) = (row[0].as_str(), row[1].as_str(), row[2].as_str());
        let (mut a, _b) = open(params(true));
        declare_ok(&mut a, 1, first);
        declare_ok(&mut a, 2, second);
        held("declared-exact-and-star", &a);
        let sent = match put_to(&mut a, key, 0) {
            Ok(batch) => usize::from(!batch.is_empty()),
            Err(SessionError::UndeclaredKey) => 0,
            Err(other) => panic!("the overlapping Put: {other:?}"),
        };
        sent_lines.push(format!("overlap-put {first} {second} {sent}"));
    }
    line("ok", "exact-and-wildcard-subscriptions-send-one-put");

    // The peer ends one of two wildcard subscriptions by its id.
    let (mut a, _b) = open(params(true));
    declare_ok(&mut a, 1, "demo/*/value");
    declare_ok(&mut a, 2, "demo/b/**");
    let batch = frame(a.expected_rx_sn(), &undeclare_by_id_message(1));
    assert_eq!(feed_ok(&mut a, &batch, 6).1, ["undeclared 1"]);
    held("undeclared-star-by-id", &a);
    put_to(&mut a, "demo/b/x", 1).expect("the other subscription still routes");
    refused(
        &mut seen,
        "put-after-the-wildcard-subscription-is-undeclared",
        put_to(&mut a, "demo/a/value", 2),
    );
    line("ok", "undeclare-by-id-ends-the-wildcard-subscription");

    // The peer ends one of two by naming its expression.
    let (mut a, _b) = open(params(true));
    declare_ok(&mut a, 1, "demo/*/value");
    declare_ok(&mut a, 2, "demo/b/**");
    let batch = frame(
        a.expected_rx_sn(),
        &undeclare_by_expression_message(1, "demo/*/value"),
    );
    assert_eq!(feed_ok(&mut a, &batch, 6).1, ["undeclared 1"]);
    held("undeclared-star-by-expression", &a);
    line(
        "ok",
        "undeclare-by-expression-ends-the-wildcard-subscription",
    );

    // A Put in fragments under a wildcard subscription.
    let mut fragment_lines = Vec::new();
    for row in &exam.fragment {
        let (expression, key) = (row[0].as_str(), row[1].as_str());
        let size: usize = row[2].parse().expect("a payload size");
        let (mut a, _b) = open(heap_params());
        declare_ok(&mut a, 1, expression);
        let payload = pattern(size);
        let mut digest = Sha256::new();
        let mut count = 0;
        let mut at = 0;
        loop {
            let mut out = [0u8; MAX_BATCH_BYTES];
            let (outcome, next) = a
                .send_put_fragment(key, &attachment(0), &payload, at, &mut out)
                .expect("fragment");
            digest.update(outcome.batch(&out));
            count += 1;
            match next {
                Some(resume) => at = resume,
                None => break,
            }
        }
        fragment_lines.push(format!("{key} {count} {}", hex(&digest.finalize())));
    }
    line("ok", "fragmented-put-is-sent-under-a-wildcard-subscription");

    // The peer closes.
    let (mut a, mut b) = open(params(true));
    declare_ok(&mut a, 1, "demo/*/value");
    declare_ok(&mut a, 2, "demo/**");
    let mut out = [0u8; MAX_BATCH_BYTES];
    let close = b.close(0, &mut out).expect("close");
    let batch = close.batch(&out).to_vec();
    assert_eq!(feed_ok(&mut a, &batch, 7).1, ["closed"]);
    held("closed", &a);
    line("ok", "close-releases-the-wildcard-subscriptions");

    // The default parameters refuse every wildcard.
    let mut defaults = Vec::new();
    for row in &exam.defaults {
        let (name, expression) = (row[0].as_str(), row[1].as_str());
        let (mut a, _b) = open(params(false));
        let error = declare(&mut a, 1, expression).1.expect_err(name);
        defaults.push(format!("{name} {expression} {}", class(error)));
    }
    line("ok", "default-params-refuse-every-wildcard");

    // Refusals with the opt-in set.
    ruled(&mut seen, &exam);
    let (mut a, _b) = open(params(true));
    let mut out = [0u8; MAX_BATCH_BYTES];
    refused(
        &mut seen,
        "own-wildcard-subscription-declared",
        a.send_declare_subscriber(1, "demo/*", &mut out),
    );
    let (mut a, _b) = open(params(true));
    declare_ok(&mut a, 1, "demo/**");
    refused(
        &mut seen,
        "put-sent-to-a-wildcard-key",
        put_to(&mut a, "demo/*", 0),
    );
    let (mut a, _b) = open(params(true));
    declare_ok(&mut a, 1, "demo/*/value");
    declare_ok(&mut a, 2, "demo/**");
    refused(
        &mut seen,
        "wildcard-subscription-over-the-peer-limit",
        declare(&mut a, 3, "demo/b/*").1,
    );
    let (mut a, _b) = open(params(true));
    declare_ok(&mut a, 1, "demo/*/value");
    let batch = frame(
        a.expected_rx_sn(),
        &undeclare_by_expression_message(1, "demo/**"),
    );
    refused(
        &mut seen,
        "undeclare-wildcard-with-another-expression",
        feed(&mut a, &batch, 6),
    );
    let (mut a, _b) = open(params(true));
    let batch = frame(a.expected_rx_sn(), &undeclare_by_id_message(9));
    refused(
        &mut seen,
        "undeclare-unknown-wildcard-id",
        feed(&mut a, &batch, 6),
    );

    for (name, bytes) in &frames {
        line("frame", &format!("{name} {}", hex(bytes)));
    }
    for verdict in &verdicts {
        line("put", verdict);
    }
    for sent in &sent_lines {
        line("sent", sent);
    }
    for fragments in &fragment_lines {
        line("fragments", fragments);
    }
    assert_eq!(
        seen.len(),
        exam.ruled.len() + OTHER_ORDER.len(),
        "every refusal ran once"
    );
    for row in &exam.ruled {
        let (_, class) = seen
            .iter()
            .find(|(seen_name, _)| *seen_name == row[0])
            .unwrap_or_else(|| panic!("{} did not run", row[0]));
        line("refused", &format!("{} {class}", row[0]));
    }
    for name in OTHER_ORDER {
        let (_, class) = seen
            .iter()
            .find(|(seen_name, _)| seen_name == name)
            .unwrap_or_else(|| panic!("{name} did not run"));
        line("refused", &format!("{name} {class}"));
    }
    for default in defaults {
        line("default-refused", &default);
    }
}
