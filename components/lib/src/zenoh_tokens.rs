//! The peer-tokens exam: Profile 0 against the token declarations and withdrawals a peer writes.
//!
//! The frames come from `scripts/lib/zenoh_tokens_exam.py` through `ZENOH_TOKENS_FRAMES`, one `decode` or `refuse`
//! row to a line, and this module owns no byte of them. It decodes each frame, prints the values it read, drives
//! the session through the scenarios the judge names, and prints the class of each refusal. `scripts/check/
//! check-zenoh-profile0.py --slice tokens` owns what those lines must be.

use crate::zenoh_profile0::session::{Config, Event, MAX_PEER_TOKENS, Role, Session, SessionError};
use crate::zenoh_profile0::{Message, Network, decode_batch};
use std::string::String;
use std::vec::Vec;

const FRAMES_VARIABLE: &str = "ZENOH_TOKENS_FRAMES";

fn line(text: &str) {
    println!("[zenoh-exam] tokens {text}");
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).expect("hex"))
        .collect()
}

/// The rows the judge handed over: `(kind, name, frame)`.
fn handed_off() -> Vec<(String, String, Vec<u8>)> {
    let Some(rows) = std::env::var_os(FRAMES_VARIABLE) else {
        return Vec::new();
    };
    rows.to_str()
        .expect("the hand-off is text")
        .lines()
        .map(|row| {
            let mut fields = row.split_whitespace();
            let kind = fields.next().expect("a kind").to_string();
            let name = fields.next().expect("a name").to_string();
            let frame = unhex(fields.next().expect("a frame"));
            (kind, name, frame)
        })
        .collect()
}

/// The values a decoder read from the frame, in the form the judge builds them: a token by id and key, a
/// withdrawal by id.
fn summary(batch: &[u8]) -> String {
    let Message::Frame(frame) = decode_batch(batch).expect("an accepted frame") else {
        panic!("not a frame");
    };
    let mut messages = frame.messages();
    let first = messages.next().expect("one message");
    assert!(messages.next().is_none(), "one message to a frame");
    match first {
        Network::DeclareToken { id, key, .. } => format!("token:id={id},key={key}"),
        Network::UndeclareToken { id } => format!("untoken:id={id}"),
        other => panic!("not a token message: {other:?}"),
    }
}

fn open_listener() -> Session {
    let mut connector = Session::new(
        Role::Connector,
        &Config {
            zid: &[0xa1; 8],
            lease_ms: 10_000,
            initial_sn: 0,
            cookie: &[],
        },
    )
    .expect("connector");
    let cookie: [u8; 32] = core::array::from_fn(|at| 0xc0 + at as u8);
    let mut listener = Session::new(
        Role::Listener,
        &Config {
            zid: &[0xb2; 8],
            lease_ms: 10_000,
            initial_sn: 7000,
            cookie: &cookie,
        },
    )
    .expect("listener");
    let mut out = [0u8; 512];
    let sent = connector.connect(0, &mut out).expect("connect").sent;
    let syn = out[..sent].to_vec();
    let sent = listener.on_batch(&syn, 1, &mut out).expect("syn").sent;
    let ack = out[..sent].to_vec();
    let sent = connector.on_batch(&ack, 2, &mut out).expect("ack").sent;
    let open = out[..sent].to_vec();
    listener.on_batch(&open, 3, &mut out).expect("open");
    listener
}

/// Feeds `batch` to the session and returns the events it raised as `(declared, id)` pairs, or the error.
fn feed(session: &mut Session, batch: &[u8]) -> Result<Vec<(bool, u32)>, SessionError> {
    let mut out = [0u8; 512];
    let outcome = session.on_batch(batch, 10, &mut out)?;
    Ok(outcome
        .events
        .iter()
        .map(|event| match *event {
            Event::TokenDeclared { id } => (true, id),
            Event::TokenUndeclared { id } => (false, id),
            ref other => panic!("an event the exam does not name: {other:?}"),
        })
        .collect())
}

/// A frame at sequence number `sn` holding the bytes in `messages`.
fn frame(sn: u8, messages: &[Vec<u8>]) -> Vec<u8> {
    let mut out = std::vec![0x25, sn];
    for message in messages {
        out.extend_from_slice(message);
    }
    out
}

/// The body of a plain token declaration under `id` and a key of `a`, `b`, ... one byte long.
fn token(id: u8, key: &str) -> Vec<u8> {
    let mut out = std::vec![0x1e, 0x66, id, 0x00, key.len() as u8];
    out.extend_from_slice(key.as_bytes());
    out
}

fn untoken(id: u8) -> Vec<u8> {
    std::vec![0x1e, 0x87, id, 0x5f, 0x02, 0x00, 0x00]
}

fn tokens_snapshot(session: &Session) -> (u32, usize) {
    (session.expected_rx_sn(), session.peer_tokens())
}

fn token_held_by_id() {
    let mut session = open_listener();
    let declared = feed(&mut session, &frame(0, &[token(1, "a/b")])).expect("declared");
    assert_eq!(declared, [(true, 1)]);
    assert_eq!(session.peer_tokens(), 1);
    let again = feed(&mut session, &frame(1, &[untoken(1)])).expect("withdrawn");
    assert_eq!(again, [(false, 1)]);
    assert_eq!(session.peer_tokens(), 0);
    line("ok token-held-by-id");
}

fn refused_frame_undoes_its_declarations() {
    let mut session = open_listener();
    feed(&mut session, &frame(0, &[token(2, "a/b")])).expect("one token");
    let before = tokens_snapshot(&session);
    let bad = frame(1, &[token(3, "c/d"), untoken(2), untoken(9)]);
    let error = feed(&mut session, &bad).expect_err("the last withdrawal is not held");
    assert_eq!(error, SessionError::UnknownDeclaration);
    assert_eq!(
        tokens_snapshot(&session),
        before,
        "a refused frame changed the session"
    );
    feed(&mut session, &frame(1, &[untoken(2)])).expect("token 2 is held again");
    assert_eq!(session.peer_tokens(), 0);
    line("ok refused-frame-undoes-its-declarations");
}

fn close_forgets_declarations() {
    let mut session = open_listener();
    feed(&mut session, &frame(0, &[token(1, "a/b"), token(2, "c/d")])).expect("two tokens");
    assert_eq!(session.peer_tokens(), MAX_PEER_TOKENS);
    let mut out = [0u8; 512];
    session.close(0, &mut out).expect("close");
    assert_eq!(session.peer_tokens(), 0);
    line("ok close-forgets-declarations");
}

/// The three refusals only the session can draw, each against a session in the state it needs.
fn session_refusals() {
    let mut full = open_listener();
    let held: Vec<Vec<u8>> = (1..=MAX_PEER_TOKENS as u8)
        .map(|id| token(id, "a/b"))
        .collect();
    feed(&mut full, &frame(0, &held)).expect("up to the limit");
    let before = tokens_snapshot(&full);
    let error = feed(&mut full, &frame(1, &[token(9, "c/d")])).expect_err("past the limit");
    assert_eq!(tokens_snapshot(&full), before);
    line(&format!("refused token-past-the-limit {}", error.class()));

    let mut once = open_listener();
    feed(&mut once, &frame(0, &[token(1, "a/b")])).expect("one token");
    let before = tokens_snapshot(&once);
    let error = feed(&mut once, &frame(1, &[token(1, "c/d")])).expect_err("a held id");
    assert_eq!(tokens_snapshot(&once), before);
    line(&format!("refused token-under-a-held-id {}", error.class()));

    let mut empty = open_listener();
    let before = tokens_snapshot(&empty);
    let error = feed(&mut empty, &frame(0, &[untoken(4)])).expect_err("not held");
    assert_eq!(tokens_snapshot(&empty), before);
    line(&format!(
        "refused undeclare-token-not-held {}",
        error.class()
    ));
}

#[test]
fn the_peer_tokens_exam() {
    let rows = handed_off();
    for (kind, name, bytes) in &rows {
        if kind == "decode" {
            line(&format!("decoded {name} {}", summary(bytes)));
        }
    }
    token_held_by_id();
    refused_frame_undoes_its_declarations();
    close_forgets_declarations();
    for (kind, name, bytes) in &rows {
        if kind == "refuse" {
            let error = decode_batch(bytes).expect_err(name);
            line(&format!("refused {name} {}", error.name()));
        }
    }
    session_refusals();
}
