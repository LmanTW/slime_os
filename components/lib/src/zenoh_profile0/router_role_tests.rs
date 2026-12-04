//! Host tests for the Profile 0 router role.
//!
//! A listener with the router role is driven with the INIT_SYN that a client wrote to `rmw_zenohd`, and what it writes is
//! compared with what the router wrote. The captures reach the test through `ZENOH_RMW_ROUTER_RUNS`, one run to a line: its
//! name, the INIT_SYN, the INIT_ACK and the OPEN_ACK in hex. The `[zenoh-exam] router` lines are what
//! `scripts/lib/zenoh_router_exam.py` judges; each is printed after the assertions of its scenario passed.

use super::session::{Config, MAX_EVENTS, Params, Role, Session, SessionError, SessionOf, State};
use super::{Bounds, MAX_BATCH_BYTES, MAX_KEY_BYTES, decode_batch_client, encode};
use std::string::String;
use std::vec::Vec;

const ZID: [u8; 16] = [0xB2; 16];
const COOKIE: [u8; 49] = [0xC0; 49];
const PEER_ZID: [u8; 8] = [1, 2, 3, 4, 5, 6, 7, 8];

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
    std::println!("[zenoh-exam] router {text}");
}

/// One captured run: its name, the INIT_SYN the client wrote, and the INIT_ACK and OPEN_ACK of the router.
type Run = (String, Vec<u8>, Vec<u8>, Vec<u8>);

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

/// A Zenoh variable-length integer at `at`, and the offset after it.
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

fn class(error: &SessionError) -> &'static str {
    error.class()
}

fn config<'a>(zid: &'a [u8], cookie: &'a [u8], lease_ms: u64, initial_sn: u32) -> Config<'a> {
    Config {
        zid,
        lease_ms,
        initial_sn,
        cookie,
    }
}

fn router_listener<'a>(zid: &'a [u8], cookie: &'a [u8], lease_ms: u64, initial_sn: u32) -> Session {
    Session::new(Role::Listener, &config(zid, cookie, lease_ms, initial_sn))
        .expect("listener")
        .with_router_role()
        .expect("router role")
}

fn plain_listener() -> Session {
    Session::new(Role::Listener, &config(&ZID, &COOKIE, 60_000, 0)).expect("listener")
}

fn feed(session: &mut Session, batch: &[u8]) -> Result<Vec<u8>, SessionError> {
    let mut out = [0u8; MAX_BATCH_BYTES];
    let outcome = session.on_batch(batch, 1, &mut out)?;
    Ok(out[..outcome.sent].to_vec())
}

/// An INIT_SYN of a client's form, with the low two bits of the packed byte set to `whatami`.
fn syn_as(whatami: u8) -> Vec<u8> {
    let mut out = [0u8; MAX_BATCH_BYTES];
    let length = encode::init_syn_client(&mut out, &PEER_ZID, 512).expect("INIT_SYN");
    out[2] = (out[2] & !0x03) | whatami;
    out[..length].to_vec()
}

/// A router listener that holds the router's own ZID, cookie, lease and sequence number writes the router's bytes.
fn handshake_with_the_captured_router(runs: &[Run]) {
    for (name, syn, ack, open_ack) in runs {
        let (zid, cookie) = router_identity(ack);
        let (lease_ms, initial_sn) = open_ack_fields(open_ack);
        let mut session = router_listener(&zid, &cookie, lease_ms, initial_sn);
        line(&std::format!(
            "fed {name} {} {} {}",
            hex(syn),
            hex(ack),
            hex(open_ack)
        ));
        let written = feed(&mut session, syn).expect("the INIT_SYN of a client is taken");
        assert_eq!(
            hex(&written),
            hex(ack),
            "{name}: the INIT_ACK differs from the router's"
        );
        assert_eq!(session.state(), State::AwaitOpenSyn);
        line(&std::format!("init-ack {name} {}", hex(&written)));
        // The client of the capture wrote an OPEN_SYN of a 10 s lease and initial sequence number 7 that echoes the cookie.
        let mut out = [0u8; MAX_BATCH_BYTES];
        let length = encode::open_syn(&mut out, 10_000, 7, &cookie).expect("OPEN_SYN");
        let reply = feed(&mut session, &out[..length]).expect("the OPEN_SYN is taken");
        assert_eq!(
            hex(&reply),
            hex(open_ack),
            "{name}: the OPEN_ACK differs from the router's"
        );
        assert_eq!(session.state(), State::Open);
        line(&std::format!(
            "open-ack {name} {} {}",
            hex(&out[..length]),
            hex(&reply)
        ));
        line(&std::format!(
            "opened {name} state={}",
            state_name(session.state())
        ));
    }
}

/// A router listener answers a peer and a client alike, as a router.
fn answers_a_peer_and_a_client() {
    for (label, whatami) in [("peer", 1u8), ("client", 2u8)] {
        let mut session = router_listener(&ZID, &COOKIE, 60_000, 0);
        let written = feed(&mut session, &syn_as(whatami)).expect("the INIT_SYN is taken");
        decode_batch_client(&written, &Bounds::DEMO, false).expect("a router's INIT_ACK");
        assert_eq!(
            written[2] & 0x03,
            0,
            "{label}: the INIT_ACK does not announce a router"
        );
        line(&std::format!(
            "answers {label} {} {}",
            hex(&syn_as(whatami)),
            hex(&written)
        ));
    }
}

/// A listener with no router role writes what it wrote before, and refuses a client and a router.
fn plain_listener_is_unchanged() {
    let mut session = plain_listener();
    let written = feed(&mut session, &syn_as(1)).expect("a peer's INIT_SYN is taken");
    assert_eq!(written[2] & 0x03, 1, "a plain listener announces a peer");
    line(&std::format!(
        "default-ack peer {} {}",
        hex(&syn_as(1)),
        hex(&written)
    ));
    for (label, whatami) in [("client", 2u8), ("router", 0u8)] {
        let mut session = plain_listener();
        let error = feed(&mut session, &syn_as(whatami)).expect_err("a plain listener refuses it");
        line(&std::format!(
            "refused plain-listener {label} {} state={}",
            class(&error),
            state_name(session.state())
        ));
    }
}

/// The role is refused on a connector and on a listener that has read an INIT_SYN.
fn the_role_is_refused_late() {
    let connector =
        Session::new(Role::Connector, &config(&ZID, &[], 10_000, 7)).expect("connector");
    let error = connector
        .with_router_role()
        .expect_err("a connector is not a router");
    line(&std::format!("refused role connector {}", class(&error)));
    let mut started = plain_listener();
    feed(&mut started, &syn_as(1)).expect("INIT_ACK");
    let error = started
        .with_router_role()
        .expect_err("a listener that has read cannot take the role");
    line(&std::format!(
        "refused role after-init-syn {}",
        class(&error)
    ));
}

/// A client-role connector opens a session with a router listener, through the handshake the two write to each other.
fn a_client_connector_opens_with_a_router() {
    let mut router = router_listener(&ZID, &COOKIE, 60_000, 0);
    let mut client = Session::new(Role::Connector, &config(&PEER_ZID, &[], 10_000, 7))
        .expect("connector")
        .with_client_role()
        .expect("client role");
    let mut out = [0u8; MAX_BATCH_BYTES];
    let length = client.connect(1, &mut out).expect("INIT_SYN").sent;
    let init_ack = feed(&mut router, &out[..length]).expect("INIT_ACK");
    let open_syn = feed(&mut client, &init_ack).expect("OPEN_SYN");
    let open_ack = feed(&mut router, &open_syn).expect("OPEN_ACK");
    feed(&mut client, &open_ack).expect("the client opens");
    line(&std::format!(
        "paired client={} router={}",
        state_name(client.state()),
        state_name(router.state())
    ));
}

/// A router listener that holds two runs writes an INIT_ACK with no QoS extension, so its lanes do not hold.
#[test]
fn a_router_listener_with_two_runs_does_not_claim_the_lanes() {
    type Two = SessionOf<1, 2, MAX_KEY_BYTES, MAX_EVENTS, 2>;
    let mut router = Two::with_lanes(
        Role::Listener,
        &config(&ZID, &COOKIE, 60_000, 0),
        Params::DEMO,
        2,
    )
    .expect("listener")
    .with_router_role()
    .expect("router role");
    let mut out = [0u8; MAX_BATCH_BYTES];
    let length = encode::init_syn_client_qos(&mut out, &PEER_ZID, 512).expect("INIT_SYN");
    let offer = out[..length].to_vec();
    let mut reply = [0u8; MAX_BATCH_BYTES];
    let sent = router
        .on_batch(&offer, 1, &mut reply)
        .expect("INIT_ACK")
        .sent;
    let written = reply[..sent].to_vec();
    let mut bare = [0u8; MAX_BATCH_BYTES];
    let length = encode::init_ack_router(&mut bare, &ZID, Params::DEMO.announced, &COOKIE)
        .expect("INIT_ACK");
    assert_eq!(written, bare[..length], "the INIT_ACK carries an extension");
    assert!(
        !router.lanes(),
        "the lanes hold on an offer the INIT_ACK did not accept"
    );
}

#[test]
fn the_router_exam() {
    let Some(runs) = runs() else {
        return;
    };
    assert!(!runs.is_empty(), "the checker handed over no run");
    handshake_with_the_captured_router(&runs);
    answers_a_peer_and_a_client();
    plain_listener_is_unchanged();
    the_role_is_refused_late();
    a_client_connector_opens_with_a_router();
}
