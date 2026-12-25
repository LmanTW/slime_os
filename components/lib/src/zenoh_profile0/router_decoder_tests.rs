//! Host tests for what a Profile 0 session with the router role reads of a ROS service: the queryable a server declared
//! complete, and the call a caller made.
//!
//! The runs reach the test through `ZENOH_RMW_ROUTERDEC_RUNS`, one run to a line: its name, the number of declaration batches
//! the server wrote, the server's INIT_SYN, the router's INIT_ACK to it, the server's OPEN_SYN, the router's OPEN_ACK and its
//! declaration batches and the FRAME that withdraws its queryable, then the same four batches for the caller and each call
//! batch, all in hex. The batches the refusals are fed reach it through
//! `ZENOH_RMW_ROUTERDEC_REFUSED`, one to a line: the label, the class and the batch. The test prints one
//! `[zenoh-exam] routerdec ...` line for each thing it did, and `scripts/lib/zenoh_rmw_router_decoder_exam.py` owns what
//! those lines must be.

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
    std::println!("[zenoh-exam] routerdec {text}");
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

/// One session of a run: the four handshake batches and the batches it wrote afterwards.
struct Side {
    syn: Vec<u8>,
    ack: Vec<u8>,
    open_syn: Vec<u8>,
    open_ack: Vec<u8>,
    batches: Vec<Vec<u8>>,
}

struct Run {
    name: String,
    server: Side,
    caller: Side,
}

impl Run {
    /// Whether the first declaration of the server carries the info extension, read from its bytes.
    fn complete_queryable(&self) -> bool {
        self.server.batches[0].ends_with(&[0x21, 0x01])
    }
}

fn runs() -> Option<Vec<Run>> {
    let record = std::env::var("ZENOH_RMW_ROUTERDEC_RUNS").ok()?;
    Some(
        record
            .lines()
            .map(|row| {
                let fields: Vec<&str> = row.split(' ').collect();
                let declared: usize = fields[1].parse().expect("a count of declarations");
                let side = |at: usize, count: usize| Side {
                    syn: unhex(fields[at]),
                    ack: unhex(fields[at + 1]),
                    open_syn: unhex(fields[at + 2]),
                    open_ack: unhex(fields[at + 3]),
                    batches: fields[at + 4..at + 4 + count]
                        .iter()
                        .map(|f| unhex(f))
                        .collect(),
                };
                Run {
                    name: String::from(fields[0]),
                    server: side(2, declared + 1),
                    caller: side(7 + declared, fields.len() - (11 + declared)),
                }
            })
            .collect(),
    )
}

fn refused_rows() -> Vec<(String, String, Vec<u8>)> {
    let record = std::env::var("ZENOH_RMW_ROUTERDEC_REFUSED")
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

fn params() -> Params {
    let mut params = Params::DEMO;
    params.bounds.key = KEY_BOUND;
    params
}

/// A listener built from the router's own INIT_ACK and OPEN_ACK, so it writes the router's bytes.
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
        // A session that admits clients and has no router role, so the handshake of a client reaches the form under test.
        session.with_client_admission().expect("client admission")
    }
}

/// A request the session reported: its id and its timeout.
type Asked = (u32, u32);

/// What a batch made the session do: what it wrote and the requests it reported.
fn feed(session: &mut Wide, batch: &[u8]) -> Result<(Vec<u8>, Vec<Asked>), SessionError> {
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

fn open(side: &Side, router: bool) -> Wide {
    let mut session = listener(side, router);
    let (written, _) = feed(&mut session, &side.syn).expect("the INIT_SYN is taken");
    if router {
        assert_eq!(
            hex(&written),
            hex(&side.ack),
            "the INIT_ACK differs from the router's"
        );
    }
    let (written, _) = feed(&mut session, &side.open_syn).expect("the OPEN_SYN is taken");
    if router {
        assert_eq!(
            hex(&written),
            hex(&side.open_ack),
            "the OPEN_ACK differs from the router's"
        );
    }
    assert_eq!(session.state(), State::Open);
    session
}

fn route(session: &Wide) -> String {
    let (alias, complete) = session.peer_queryable_route();
    std::format!(
        "alias={} complete={}",
        alias.map_or_else(|| String::from("none"), |alias| std::format!("{alias}")),
        yes(complete)
    )
}

fn yes(flag: bool) -> &'static str {
    if flag { "yes" } else { "no" }
}

fn reads_the_runs(runs: &[Run]) {
    for run in runs {
        line(&std::format!(
            "fed {} server={} caller={}",
            run.name,
            hex(&run.server.ack),
            hex(&run.caller.ack)
        ));
        let mut server = open(&run.server, true);
        let (withdrawal, declarations) = run
            .server
            .batches
            .split_last()
            .expect("the server's batches");
        for (number, batch) in declarations.iter().enumerate() {
            feed(&mut server, batch).expect("a declaration of the server is taken");
            if number == 0 {
                line(&std::format!("queryable {} {}", run.name, route(&server)));
            }
        }
        feed(&mut server, withdrawal).expect("the withdrawal of the queryable is taken");
        assert_eq!(server.peer_queryable(), None, "the queryable is withdrawn");
        line(&std::format!(
            "withdrawn {} batch={} {}",
            run.name,
            hex(withdrawal),
            route(&server)
        ));
        if !run.complete_queryable() {
            // The same declaration, read by a session with no router role, which refuses the info extension and takes this form.
            let mut plain = open(&run.server, false);
            feed(&mut plain, &declarations[0])
                .expect("a plain session takes a queryable with no extension");
            line(&std::format!(
                "plain-queryable {} {}",
                run.name,
                route(&plain)
            ));
        }
        let mut caller = open(&run.caller, true);
        for (number, batch) in run.caller.batches.iter().enumerate() {
            let (_, asked) = feed(&mut caller, batch).expect("the call of the caller is taken");
            assert_eq!(asked.len(), 1, "one call raises one QueryReceived");
            let passed_on = caller.peer_passed_on().expect("the call is held").to_vec();
            line(&std::format!(
                "call {} {number} id={} timeout={} passed-on={}",
                run.name,
                asked[0].0,
                asked[0].1,
                hex(&passed_on)
            ));
            assert_eq!(caller.peer_request(), Some(asked[0].0));
            caller
                .release_routed_call()
                .expect("the router lets the call go");
            assert!(
                caller.peer_passed_on().is_none(),
                "a released call holds nothing"
            );
            line(&std::format!("released {} {number} request=none", run.name));
        }
        line(&std::format!("ok {}", run.name));
    }
}

/// A FRAME that holds a call and then a message the session refuses is undone whole: no call, no bytes and no request stay
/// held. The message is a RESPONSE_FINAL for a request this session never made. The test prints no line, so the exam does not
/// judge it, and a failed assertion fails the slice.
fn a_refused_frame_leaves_no_call(run: &Run) {
    let mut session = open(&run.caller, true);
    let mut batch = run.caller.batches[0].clone();
    batch.extend_from_slice(&[0x9A, 0x63, 0x21, 0x0D]);
    assert!(batch.len() <= MAX_BATCH_BYTES, "the frame fits a batch");
    feed(&mut session, &batch).expect_err("a response for a request nobody made");
    assert_eq!(
        session.peer_request(),
        None,
        "the refused frame left a call"
    );
    assert!(
        session.peer_passed_on().is_none(),
        "the refused frame left the bytes of a call"
    );
    // The same call, alone, is then taken: the refused frame took no sequence number either.
    let (_, asked) = feed(&mut session, &run.caller.batches[0]).expect("the call alone is taken");
    assert_eq!(
        asked.len(),
        1,
        "the call is taken once the refused frame is undone"
    );
}

/// A FRAME that fills the journal before a call, so the call's two journal entries do not both fit, is refused before the
/// call changes anything. The session has 16 alias slots, so 15 declarations take 15 journal slots. The test prints nothing.
fn a_full_journal_refuses_the_call(run: &Run) {
    type Many = SessionOf<16, 2, KEY_BOUND, 4, 1>;
    let side = &run.caller;
    let mut session = {
        // The listener of `listener`, built with 16 alias slots in place of the one the exam uses.
        let zid_len = usize::from(side.ack[2] >> 4) + 1;
        let zid = side.ack[3..3 + zid_len].to_vec();
        let rest = &side.ack[3 + zid_len..];
        let cookie = rest[4..4 + usize::from(rest[3])].to_vec();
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
        let mut many = params();
        many.aliases = 16;
        Many::with_params(Role::Listener, &config, many)
            .expect("a listener")
            .with_router_role()
            .expect("the router role")
    };
    let mut out = [0u8; MAX_BATCH_BYTES];
    session
        .on_batch(&side.syn, 1, &mut out)
        .expect("the INIT_SYN is taken");
    session
        .on_batch(&side.open_syn, 1, &mut out)
        .expect("the OPEN_SYN is taken");
    assert_eq!(session.state(), State::Open);
    let call = &run.caller.batches[0];
    let (_, after_sn) = leb(call, 1);
    let mut batch = call[..after_sn].to_vec();
    for id in 1..=15u8 {
        // DECLARE with the network QoS, then a key alias `id` for the key "k<id>".
        batch.extend_from_slice(&[0x9E, 0x21, 0x08, 0x20, id, 0x00, 2, b'k', b'a' + id]);
    }
    batch.extend_from_slice(&call[after_sn..]);
    batch.extend_from_slice(&[0x9A, 0x63, 0x21, 0x0D]);
    assert!(batch.len() <= MAX_BATCH_BYTES, "the frame fits a batch");
    session
        .on_batch(&batch, 1, &mut out)
        .expect_err("a response for a request nobody made");
    assert_eq!(
        session.peer_request(),
        None,
        "the refused frame left a call"
    );
    assert!(
        session.peer_passed_on().is_none(),
        "the refused frame left the bytes of a call"
    );
}

#[test]
fn the_router_decoder_exam() {
    let Some(runs) = runs() else {
        return;
    };
    assert!(!runs.is_empty(), "the checker handed over no run");
    reads_the_runs(&runs);
    let first = &runs[0];
    a_refused_frame_leaves_no_call(first);
    a_full_journal_refuses_the_call(first);
    for (label, want, batch) in refused_rows() {
        let got = match label.as_str() {
            "plain-session-refuses-the-complete-queryable" => {
                let mut session = open(&first.server, false);
                feed(&mut session, &batch).expect_err("a plain session refuses the info extension")
            }
            "plain-session-refuses-the-service-request" => {
                let mut session = open(&first.caller, false);
                feed(&mut session, &batch).expect_err("a plain session refuses the service form")
            }
            "router-refuses-another-queryable-extension" => {
                let mut session = open(&first.server, true);
                feed(&mut session, &batch).expect_err("a router reads the one info extension only")
            }
            "router-refuses-another-extension-header"
            | "router-refuses-a-call-under-an-unknown-alias" => {
                let side = if label == "router-refuses-another-extension-header" {
                    &first.server
                } else {
                    &first.caller
                };
                let mut session = open(side, true);
                feed(&mut session, &batch).expect_err("the router reads what it was built to read")
            }
            "router-refuses-a-second-call" => {
                let mut session = open(&first.caller, true);
                feed(&mut session, &first.caller.batches[0]).expect("the first call");
                feed(&mut session, &batch).expect_err("a call is held")
            }
            "router-refuses-a-release-with-no-call" => {
                let mut session = open(&first.caller, true);
                session.release_routed_call().expect_err("no call is held")
            }
            "plain-session-refuses-a-release" => {
                let mut session = open(&first.caller, false);
                session.release_routed_call().expect_err("no router role")
            }
            "client-session-refuses-a-call-with-no-queryable" => {
                // A client-role session reads the service form, and still needs a queryable of its own to take a call.
                let zid = [1u8; 16];
                let config = Config {
                    zid: &zid,
                    lease_ms: 10_000,
                    initial_sn: 7,
                    cookie: &[],
                };
                let mut session = Wide::with_params(Role::Connector, &config, params())
                    .expect("a connector")
                    .with_client_role()
                    .expect("the client role");
                let mut out = [0u8; MAX_BATCH_BYTES];
                session.connect(0, &mut out).expect("connect");
                feed(&mut session, &first.server.ack).expect("the router's INIT_ACK is taken");
                feed(&mut session, &first.server.open_ack).expect("the router's OPEN_ACK is taken");
                assert_eq!(session.state(), State::Open);
                feed(&mut session, &batch).expect_err("a call with no queryable of its own")
            }
            other => panic!("no refusal named {other}"),
        };
        assert_eq!(got.class(), want, "{label}: refused as {}", got.class());
        line(&std::format!("refused {label} {want} {}", hex(&batch)));
    }
}
