//! The liveliness exam: tokens, an INTEREST for tokens and the client role of a Profile 0 session.
//!
//! This module drives a listener and a connector and prints one `[zenoh-exam] liveliness ...` line for each
//! scenario, frame, count and refusal. `scripts/check/check-zenoh-profile0.py --slice liveliness` owns what
//! those lines must be, and `scripts/lib/zenoh_liveliness_exam.py` the bytes and the classes.

use crate::zenoh_profile0::encode::{self, EncodeError, FrameEncoder};
use crate::zenoh_profile0::session::{
    Config, Event, Outcome, Params, Role, SessionError, SessionOf, State,
};
use crate::zenoh_profile0::{
    Admit, InterestMode, MAX_BATCH_BYTES, MAX_KEY_BYTES, Mapping, Message, Refusal, WhatAmI,
    decode_batch_admitting,
};
use std::vec::Vec;

/// Two tokens for each side, so the table holds four.
type Live = SessionOf<1, 2, MAX_KEY_BYTES, 4, 4>;
/// A session whose parameters declare no token, as the first release's do.
type Plain = SessionOf<1, 2, MAX_KEY_BYTES, 4, 0>;

const LISTENER_SN: u32 = 7000;
const CONNECTOR_SN: u32 = 9000;
const LEASE_MS: u64 = 10_000;
const KEY: &str = "@/liveliness/slime/node";
const KEY_SECOND: &str = "@/liveliness/slime/second";
const ZID: [u8; 4] = [0x11, 0x22, 0x33, 0x44];

fn line(kind: &str, text: &str) {
    println!("[zenoh-exam] liveliness {kind} {text}");
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

const ADMIT_ALL: Admit = Admit {
    clients: true,
    liveliness: true,
};

fn params(admit: Admit, whatami: WhatAmI) -> Params {
    Params {
        local: 1,
        per_side: 1,
        events: 4,
        tokens: 2,
        admit,
        whatami,
        ..Params::DEMO
    }
}

fn listener_config() -> Config<'static> {
    Config {
        zid: &[0xb2; 8],
        lease_ms: LEASE_MS,
        initial_sn: LISTENER_SN,
        cookie: &[0xc0; 32],
    }
}

fn connector_config() -> Config<'static> {
    Config {
        zid: &[0xa1; 8],
        lease_ms: LEASE_MS,
        initial_sn: CONNECTOR_SN,
        cookie: &[],
    }
}

/// What a batch raised, owned so it outlives the buffer.
#[derive(Debug, PartialEq, Eq)]
enum Ev {
    Handshake,
    Declared(u32),
    Undeclared(u32),
    Closed,
}

fn owned(outcome: &Outcome<'_, 4>) -> Vec<Ev> {
    outcome
        .events
        .iter()
        .map(|event| match *event {
            Event::HandshakeComplete => Ev::Handshake,
            Event::TokenDeclared { id } => Ev::Declared(id),
            Event::TokenUndeclared { id } => Ev::Undeclared(id),
            Event::Closed { .. } => Ev::Closed,
            other => panic!("the liveliness exam raised {other:?}"),
        })
        .collect()
}

/// Feeds `batch` to `session`; returns what it sent and the events it raised.
fn feed<const S: usize, const T: usize>(
    session: &mut SessionOf<1, S, MAX_KEY_BYTES, 4, T>,
    batch: &[u8],
    now_ms: u64,
) -> Result<(Vec<u8>, Vec<Ev>), SessionError> {
    let mut out = [0u8; MAX_BATCH_BYTES];
    let outcome = session.on_batch(batch, now_ms, &mut out)?;
    Ok((outcome.batch(&out).to_vec(), owned(&outcome)))
}

fn feed_ok<const S: usize, const T: usize>(
    session: &mut SessionOf<1, S, MAX_KEY_BYTES, 4, T>,
    batch: &[u8],
    now_ms: u64,
) -> (Vec<u8>, Vec<Ev>) {
    feed(session, batch, now_ms).expect("the session takes the batch")
}

/// Opens a connector and a listener through the whole handshake.
fn open(listener: Params, connector: Params) -> (Live, Live) {
    let mut a =
        Live::with_params(Role::Connector, &connector_config(), connector).expect("connector");
    let mut b = Live::with_params(Role::Listener, &listener_config(), listener).expect("listener");
    let mut out = [0u8; MAX_BATCH_BYTES];
    let syn = a.connect(0, &mut out).expect("connect");
    let init_syn = syn.batch(&out).to_vec();
    let (init_ack, _) = feed_ok(&mut b, &init_syn, 1);
    let (open_syn, _) = feed_ok(&mut a, &init_ack, 2);
    let (open_ack, events) = feed_ok(&mut b, &open_syn, 3);
    assert_eq!(events, [Ev::Handshake]);
    let (_, events) = feed_ok(&mut a, &open_ack, 4);
    assert_eq!(events, [Ev::Handshake]);
    assert!(a.is_open() && b.is_open());
    (a, b)
}

fn pair() -> (Live, Live) {
    open(
        params(ADMIT_ALL, WhatAmI::Peer),
        params(ADMIT_ALL, WhatAmI::Peer),
    )
}

fn sent<const S: usize, const T: usize>(
    session: &mut SessionOf<1, S, MAX_KEY_BYTES, 4, T>,
    build: impl FnOnce(
        &mut SessionOf<1, S, MAX_KEY_BYTES, 4, T>,
        &mut [u8],
    ) -> Result<Outcome<'static, 4>, SessionError>,
) -> Result<Vec<u8>, SessionError> {
    let mut out = [0u8; MAX_BATCH_BYTES];
    let outcome = build(session, &mut out)?;
    Ok(outcome.batch(&out).to_vec())
}

fn declare(listener: &mut Live, id: u32, key: &str) -> Result<Vec<u8>, SessionError> {
    sent(listener, |session, out| {
        session.send_declare_token(id, key, out)
    })
}

fn undeclare(listener: &mut Live, id: u32, key: &str) -> Result<Vec<u8>, SessionError> {
    sent(listener, |session, out| {
        session.send_undeclare_token(id, key, out)
    })
}

fn interest(connector: &mut Live, id: u32, mode: InterestMode) -> Vec<u8> {
    sent(connector, |session, out| {
        session.send_interest(id, mode, out)
    })
    .expect("interest")
}

/// The tokens `session` holds: the ones it declared and the ones its peer did.
fn held(label: &str, session: &Live) {
    let (own, peer) = session.tokens();
    line("held", &format!("{label} {own} {peer}"));
}

fn class(error: SessionError) -> &'static str {
    match error {
        SessionError::TokenLimit => "token-limit",
        SessionError::UnknownToken => "unknown-token",
        SessionError::InvalidConfig => "invalid-config",
        SessionError::NotOpen => "not-open",
        SessionError::Decode(refusal) => refusal.name(),
        SessionError::Encode(EncodeError::WildcardKey) => "wildcard-keyexpr",
        SessionError::Encode(EncodeError::KeyTooLong) => "over-bound",
        other => panic!("a refusal the exam does not name: {other:?}"),
    }
}

type Refusals = Vec<(String, &'static str)>;

fn refused<T>(seen: &mut Refusals, name: &str, result: Result<T, SessionError>) {
    match result {
        Ok(_) => panic!("{name} was accepted"),
        Err(error) => seen.push((name.to_string(), class(error))),
    }
}

/// A FRAME of the given network messages, written by the encoder, at sequence number `sn`.
fn frame_of(sn: u32, build: impl FnOnce(&mut FrameEncoder<'_>)) -> Vec<u8> {
    let mut out = [0u8; MAX_BATCH_BYTES];
    let mut frame = FrameEncoder::new(&mut out, sn).expect("frame");
    build(&mut frame);
    let length = frame.finish().expect("finish");
    out[..length].to_vec()
}

fn init_syn_as(role: WhatAmI) -> Vec<u8> {
    let mut out = [0u8; MAX_BATCH_BYTES];
    let length = encode::init_syn_as(&mut out, &ZID, 512, role).expect("init");
    out[..length].to_vec()
}

#[test]
fn the_liveliness_exam() {
    let mut seen = Refusals::new();
    let mut now = 10;
    let mut tick = || {
        now += 1;
        now
    };

    // One: a declared token reaches the peer in the frame the reference writes.
    let (mut connector, mut listener) = pair();
    let frame = declare(&mut listener, 1, KEY).expect("declaration");
    line("frame", &format!("declare-token-1 {}", hex(&frame)));
    let (reply, events) = feed_ok(&mut connector, &frame, tick());
    assert!(reply.is_empty());
    assert_eq!(events, [Ev::Declared(1)]);
    held("declared-one", &listener);
    line("ok", "declare-token-reaches-the-peer");

    // The same id again and a third token are over the table.
    refused(
        &mut seen,
        "token-declared-twice-under-one-id",
        declare(&mut listener, 1, KEY_SECOND),
    );
    declare(&mut listener, 2, KEY_SECOND).expect("the second token fits");
    let spent = listener.next_tx_sn();
    refused(
        &mut seen,
        "token-declared-beyond-the-table",
        declare(&mut listener, 3, KEY),
    );
    assert_eq!(
        listener.next_tx_sn(),
        spent,
        "a refused token spends no sequence number"
    );
    // A key the encoder refuses is judged on a listener with room, so the table cannot answer first.
    let (_, mut roomy) = pair();
    refused(
        &mut seen,
        "token-with-a-wildcard-key",
        declare(&mut roomy, 9, "@/liveliness/*"),
    );
    let long = "k".repeat(MAX_KEY_BYTES + 1);
    refused(
        &mut seen,
        "token-key-over-the-bound",
        declare(&mut roomy, 9, &long),
    );

    // Two: the peer declares and undeclares a token. The connector's frame is built by the encoder.
    let (mut connector, mut listener) = pair();
    let frame = frame_of(CONNECTOR_SN, |frame| {
        frame
            .declare_token(5, Mapping::Sender, KEY, None)
            .expect("token");
    });
    let (_, events) = feed_ok(&mut listener, &frame, tick());
    assert_eq!(events, [Ev::Declared(5)]);
    assert_eq!(listener.peer_token_key(5), Some(KEY));
    held("peer-declared-one", &listener);
    // The same id again, and a third token, are the peer's overrun, so both are refused whole.
    let again = frame_of(CONNECTOR_SN + 1, |frame| {
        frame
            .declare_token(5, Mapping::Sender, KEY_SECOND, None)
            .expect("token");
    });
    refused(
        &mut seen,
        "peer-token-repeated-id",
        feed(&mut listener, &again, tick()),
    );
    let two = frame_of(CONNECTOR_SN + 1, |frame| {
        frame
            .declare_token(6, Mapping::Sender, KEY_SECOND, None)
            .expect("token");
        frame
            .declare_token(7, Mapping::Sender, KEY, None)
            .expect("token");
    });
    refused(
        &mut seen,
        "peer-token-beyond-the-table",
        feed(&mut listener, &two, tick()),
    );
    assert_eq!(
        listener.tokens().1,
        1,
        "a refused frame changed no token: the first of its two was undone"
    );
    let unknown = frame_of(CONNECTOR_SN + 1, |frame| {
        frame
            .undeclare_token(8, Mapping::Sender, KEY)
            .expect("undeclare");
    });
    refused(
        &mut seen,
        "peer-undeclares-unknown-token",
        feed(&mut listener, &unknown, tick()),
    );
    let drop_it = frame_of(CONNECTOR_SN + 1, |frame| {
        frame
            .undeclare_token(5, Mapping::Sender, KEY)
            .expect("undeclare");
    });
    let (_, events) = feed_ok(&mut listener, &drop_it, tick());
    assert_eq!(events, [Ev::Undeclared(5)]);
    held("peer-undeclared-it", &listener);
    line("ok", "peer-declares-and-undeclares-a-token");

    // Three: this side undeclares a token it declared, and the frame is the reference's.
    let (mut connector, mut listener) = pair();
    let frame = declare(&mut listener, 1, KEY).expect("declaration");
    feed_ok(&mut connector, &frame, tick());
    let frame = undeclare(&mut listener, 1, KEY).expect("undeclaration");
    line("frame", &format!("undeclare-token-1 {}", hex(&frame)));
    let (_, events) = feed_ok(&mut connector, &frame, tick());
    assert_eq!(events, [Ev::Undeclared(1)]);
    held("undeclared-one", &listener);
    refused(
        &mut seen,
        "undeclare-unknown-token",
        undeclare(&mut listener, 4, KEY),
    );
    line("ok", "undeclare-token-by-id");

    // Four: an INTEREST in tokens, current, is answered with each token and then a DeclareFinal.
    let (mut connector, mut listener) = pair();
    for (id, key) in [(1, KEY), (2, KEY_SECOND)] {
        let frame = declare(&mut listener, id, key).expect("declaration");
        feed_ok(&mut connector, &frame, tick());
    }
    let ask = interest(&mut connector, 7, InterestMode::Current);
    let (answer, events) = feed_ok(&mut listener, &ask, tick());
    assert!(events.is_empty());
    line("frame", &format!("answer-current-interest-7 {}", hex(&answer)));
    line("ok", "interest-current-answers-tokens-then-final");

    // Five: a Future interest asks for later declarations only, so nothing is answered now.
    let ask = interest(&mut connector, 8, InterestMode::Future);
    let (answer, _) = feed_ok(&mut listener, &ask, tick());
    assert!(answer.is_empty(), "a Future interest is answered with nothing");
    line("ok", "interest-future-answers-no-final");

    // Six: CurrentFuture answers the current ones like Current does. A listener of its own keeps the answer's
    // sequence number where the reference writes it.
    let (mut connector, mut listener) = pair();
    for (id, key) in [(1, KEY), (2, KEY_SECOND)] {
        let frame = declare(&mut listener, id, key).expect("declaration");
        feed_ok(&mut connector, &frame, tick());
    }
    let ask = interest(&mut connector, 8, InterestMode::CurrentFuture);
    let (answer, _) = feed_ok(&mut listener, &ask, tick());
    line("frame", &format!("answer-current-future-interest-8 {}", hex(&answer)));
    line("ok", "interest-current-future-answers-then-final");

    // Seven: an INTEREST with no tokens is answered with the DeclareFinal alone, and Final ends an interest.
    let (mut connector, mut listener) = pair();
    let ask = interest(&mut connector, 9, InterestMode::Current);
    let (answer, _) = feed_ok(&mut listener, &ask, tick());
    line("frame", &format!("answer-empty-interest-9 {}", hex(&answer)));
    let end = interest(&mut connector, 9, InterestMode::Final);
    let (answer, _) = feed_ok(&mut listener, &end, tick());
    assert!(answer.is_empty(), "a Final interest is answered with nothing");
    line("ok", "interest-final-ends-an-interest");

    // A frame the session refuses leaves every token as it was: its first two tokens fit, the third does not,
    // and the two are undone.
    let (mut connector, mut listener) = pair();
    let frame = declare(&mut listener, 1, KEY).expect("declaration");
    feed_ok(&mut connector, &frame, tick());
    let three = frame_of(CONNECTOR_SN, |frame| {
        for (id, key) in [(6, KEY), (7, KEY_SECOND), (8, "@/liveliness/slime/third")] {
            frame
                .declare_token(id, Mapping::Sender, key, None)
                .expect("token");
        }
    });
    let before = listener.next_tx_sn();
    assert!(feed(&mut listener, &three, tick()).is_err());
    assert_eq!(listener.tokens(), (1, 0), "no token of the refused frame stays");
    assert_eq!(listener.next_tx_sn(), before);
    held("frame-refused", &listener);
    line("ok", "refused-frame-changes-no-token");

    // Refused interests. Each is a frame the connector's encoder cannot write, so the bytes are built by hand
    // from the reference's layout: header, id, options.
    let (_, mut listener) = pair();
    let hand = |sn: u32, body: &[u8]| {
        let mut out = vec![0x25];
        let mut rest = sn;
        loop {
            let low = (rest & 0x7F) as u8;
            rest >>= 7;
            if rest == 0 {
                out.push(low);
                break;
            }
            out.push(low | 0x80);
        }
        out.extend_from_slice(body);
        out
    };
    for (name, body) in [
        ("interest-in-subscribers", [0x39, 0x07, 0x02].as_slice()),
        ("interest-in-queryables", [0x39, 0x07, 0x04].as_slice()),
        ("interest-in-key-expressions", [0x39, 0x07, 0x01].as_slice()),
        ("interest-restricted-to-a-key", [0x39, 0x07, 0x18, 0x00, 0x01, b'a'].as_slice()),
        ("interest-in-tokens-and-subscribers", [0x39, 0x07, 0x0a].as_slice()),
        ("interest-with-an-extension", [0xb9, 0x07, 0x08, 0x01].as_slice()),
    ] {
        let batch = hand(CONNECTOR_SN, body);
        refused(&mut seen, name, feed(&mut listener, &batch, tick()));
    }

    // Eight: closing releases every token, on both counts.
    let (mut connector, mut listener) = pair();
    let frame = declare(&mut listener, 1, KEY).expect("declaration");
    feed_ok(&mut connector, &frame, tick());
    let frame = frame_of(CONNECTOR_SN, |frame| {
        frame
            .declare_token(5, Mapping::Sender, KEY, None)
            .expect("token");
    });
    feed_ok(&mut listener, &frame, tick());
    let mut out = [0u8; MAX_BATCH_BYTES];
    let close = listener.close(0, &mut out).expect("close");
    let batch = close.batch(&out).to_vec();
    let (_, events) = feed_ok(&mut connector, &batch, tick());
    assert_eq!(events, [Ev::Closed]);
    assert_eq!(listener.state(), State::Closed);
    held("closed", &listener);
    line("ok", "close-releases-every-token");
    // A declaration before the session is open is refused.
    let mut idle =
        Live::with_params(Role::Listener, &listener_config(), params(ADMIT_ALL, WhatAmI::Peer))
            .expect("listener");
    refused(&mut seen, "token-before-open", declare(&mut idle, 1, KEY));

    // Nine: a Client announces itself in its INIT_SYN, which the reference reproduces byte for byte.
    let mut client = Live::with_params(
        Role::Connector,
        &Config { zid: &ZID, ..connector_config() },
        Params { announced: 512, ..params(ADMIT_ALL, WhatAmI::Client) },
    )
    .expect("a client connects");
    let mut out = [0u8; MAX_BATCH_BYTES];
    let syn = client.connect(0, &mut out).expect("connect");
    let client_init = syn.batch(&out).to_vec();
    assert_eq!(client_init, init_syn_as(WhatAmI::Client));
    line("frame", &format!("client-init-syn {}", hex(&client_init)));
    line("ok", "client-sends-a-client-init");

    // Ten: a listener that admits clients takes the INIT_SYN and answers as a peer; one that does not refuses it.
    let mut admits = Live::with_params(
        Role::Listener,
        &listener_config(),
        params(ADMIT_ALL, WhatAmI::Peer),
    )
    .expect("listener");
    let body = &client_init;
    let decoded = decode_batch_admitting(body, &crate::zenoh_profile0::Bounds::DEMO, ADMIT_ALL);
    assert!(matches!(decoded, Ok(Message::InitSynClient { .. })));
    let (ack, _) = feed_ok(&mut admits, body, tick());
    assert!(!ack.is_empty(), "the listener answers a client with an INIT_ACK");
    assert_eq!(admits.state(), State::AwaitOpenSyn);
    line("ok", "listener-admits-a-client-when-configured");
    let mut closed = Live::with_params(
        Role::Listener,
        &listener_config(),
        params(
            Admit {
                clients: false,
                liveliness: true,
            },
            WhatAmI::Peer,
        ),
    )
    .expect("listener");
    refused(
        &mut seen,
        "client-init-to-a-listener-that-admits-none",
        feed(&mut closed, body, tick()),
    );
    let router = {
        let mut bytes = init_syn_as(WhatAmI::Client);
        bytes[2] &= !0x03;
        bytes
    };
    refused(
        &mut seen,
        "router-init-to-a-listener",
        feed(&mut admits, &router, tick()),
    );
    let reserved = {
        let mut bytes = init_syn_as(WhatAmI::Client);
        bytes[2] |= 0x03;
        bytes
    };
    refused(
        &mut seen,
        "reserved-role-init",
        feed(&mut admits, &reserved, tick()),
    );
    // A Client never answers, so an INIT_ACK that names one is refused by a connector.
    let mut waiting =
        Live::with_params(Role::Connector, &connector_config(), params(ADMIT_ALL, WhatAmI::Peer))
            .expect("connector");
    let mut out = [0u8; MAX_BATCH_BYTES];
    waiting.connect(0, &mut out).expect("connect");
    let ack_as_router = {
        let mut ack = [0u8; MAX_BATCH_BYTES];
        let length = encode::init_ack(&mut ack, &ZID, 512, &[1; 4]).expect("ack");
        let mut bytes = ack[..length].to_vec();
        bytes[2] &= !0x03;
        bytes
    };
    refused(
        &mut seen,
        "router-init-ack-to-a-connector",
        feed(&mut waiting, &ack_as_router, tick()),
    );
    refused(
        &mut seen,
        "client-as-a-listener",
        Live::with_params(
            Role::Listener,
            &listener_config(),
            params(ADMIT_ALL, WhatAmI::Client),
        )
        .map(|_| ()),
    );

    // Eleven: with the first release's parameters nothing changes: no token, no interest, no client.
    let mut plain_listener =
        Plain::with_params(Role::Listener, &listener_config(), Params::DEMO).expect("listener");
    let plain_declare = frame_of(CONNECTOR_SN, |frame| {
        frame
            .declare_token(1, Mapping::Sender, KEY, None)
            .expect("token");
    });
    let mut plain_connector =
        Plain::with_params(Role::Connector, &connector_config(), Params::DEMO).expect("connector");
    let mut out = [0u8; MAX_BATCH_BYTES];
    let syn = plain_connector.connect(0, &mut out).expect("connect");
    let (ack, _) = feed_ok(&mut plain_listener, syn.batch(&out), 1);
    let (open_syn, _) = feed_ok(&mut plain_connector, &ack, 2);
    let (open_ack, _) = feed_ok(&mut plain_listener, &open_syn, 3);
    feed_ok(&mut plain_connector, &open_ack, 4);
    let result = feed(&mut plain_listener, &plain_declare, 5);
    assert_eq!(
        result.map(|_| ()),
        Err(SessionError::Decode(Refusal::UnsupportedMessage))
    );
    let result = feed(&mut plain_listener, &client_init, 6);
    assert!(result.is_err());
    assert_eq!(plain_listener.tokens(), (0, 0));
    line("ok", "default-configuration-unchanged");

    // The refusals, in the exam's order.
    let order = [
        "token-declared-twice-under-one-id",
        "token-declared-beyond-the-table",
        "peer-token-repeated-id",
        "peer-token-beyond-the-table",
        "undeclare-unknown-token",
        "peer-undeclares-unknown-token",
        "token-with-a-wildcard-key",
        "token-key-over-the-bound",
        "token-before-open",
        "interest-in-subscribers",
        "interest-in-queryables",
        "interest-in-key-expressions",
        "interest-restricted-to-a-key",
        "interest-with-an-extension",
        "interest-in-tokens-and-subscribers",
        "router-init-to-a-listener",
        "client-init-to-a-listener-that-admits-none",
        "router-init-ack-to-a-connector",
        "reserved-role-init",
        "client-as-a-listener",
    ];
    assert_eq!(seen.len(), order.len(), "every refusal ran exactly once");
    for name in order {
        let (_, class) = seen
            .iter()
            .find(|(seen_name, _)| seen_name == name)
            .unwrap_or_else(|| panic!("{name} did not run"));
        line("refused", &format!("{name} {class}"));
    }
}
