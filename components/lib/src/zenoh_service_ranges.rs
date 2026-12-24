//! The ranges exam: the Zenoh service core stores a sample in a cell of an arena the caller lends. The test builds the core
//! twice, over a session whose payload bound is 12 bytes and over one whose bound is 1024, and prints one
//! `[zenoh-exam] serviceranges ...` line for each thing it did. `scripts/lib/zenoh_service_ranges_exam.py` owns what
//! those lines must be: it writes each payload from a seed, and compares what a holder took by length and digest.

use crate::zenoh_profile0::limits::{DEMO, LARGE};
use crate::zenoh_profile0::session::{Config, Params, Role, SessionOf};
use crate::zenoh_service::{Core, Item, Peer, Row, ServiceError};
use boot_contracts::sha256::digest;
use std::string::String;
use std::vec::Vec;

const KEY: &str = "0/slime_ranges/k1";
const GID: [u8; 16] = [0xe0; 16];
/// A core of three holders, four ring slots and two rows. The holder `a` publishes and subscribes, and `b` subscribes.
type Ranged = Core<'static, 3, 4, 2>;
const PUBLISHER: usize = 0;
const READER: usize = 1;
const SHORT: usize = 5;

fn line(text: &str) {
    println!("[zenoh-exam] serviceranges {text}");
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// The payload of a sample: no two seeds share a prefix, so a core that keeps the wrong bytes shows. The judge writes the
/// same bytes from the same rule.
fn pattern(seed: i64, length: usize) -> Vec<u8> {
    (0..length)
        .map(|index| ((seed as usize * 37 + index * 11) % 251) as u8)
        .collect()
}

fn rows() -> [Row<'static>; 2] {
    [
        Row {
            holder: 0,
            key: KEY,
            publish: true,
            subscribe: true,
        },
        Row {
            holder: 1,
            key: KEY,
            publish: false,
            subscribe: true,
        },
    ]
}

/// Opens the service, a listener, against a connector declared the same way. The batches go from one to the other as
/// bodies, with no stream length, because the session reads a body.
fn open<const K: usize, const S: usize, const B: usize, const E: usize>(
    params: Params,
) -> SessionOf<K, S, B, E> {
    let service_config = Config {
        zid: &[0xb2; 8],
        lease_ms: 10_000,
        initial_sn: 7000,
        cookie: &[0xc0; 32],
    };
    let peer_config = Config {
        zid: &[0xa1; 8],
        lease_ms: 10_000,
        initial_sn: 9000,
        cookie: &[],
    };
    let mut service = SessionOf::<K, S, B, E>::with_params(Role::Listener, &service_config, params)
        .expect("service");
    let mut peer =
        SessionOf::<K, S, B, E>::with_params(Role::Connector, &peer_config, params).expect("peer");
    let mut out = vec![0u8; params.announced as usize];
    let syn = peer
        .connect(0, &mut out)
        .expect("connect")
        .batch(&out)
        .to_vec();
    let ack = service
        .on_batch(&syn, 1, &mut out)
        .expect("init ack")
        .batch(&out)
        .to_vec();
    let open_syn = peer
        .on_batch(&ack, 2, &mut out)
        .expect("open syn")
        .batch(&out)
        .to_vec();
    let open_ack = service
        .on_batch(&open_syn, 3, &mut out)
        .expect("open ack")
        .batch(&out)
        .to_vec();
    peer.on_batch(&open_ack, 4, &mut out).expect("open");
    assert!(service.is_open() && peer.is_open());
    service
}

fn class(error: ServiceError) -> &'static str {
    match error {
        ServiceError::TooLarge => "too-large",
        ServiceError::InvalidGrants => "invalid-grants",
        ServiceError::ArenaTooSmall => "arena-too-small",
        other => panic!("a refusal the exam does not name: {other:?}"),
    }
}

fn refused<T: core::fmt::Debug>(name: &str, config: &str, outcome: Result<T, ServiceError>) {
    let error = outcome.expect_err(name);
    line(&format!("refused {config} {name} {}", class(error)));
}

/// What a holder took, one line for each sample. The payload is read from the arena the core stored it in.
fn delivered(
    config: &str,
    phase: &str,
    core: &mut Ranged,
    arena: &[u8],
    holder: usize,
    name: &str,
) {
    let Some(Item::Sample(sample)) = core.take(holder).expect("a declared holder") else {
        panic!("a sample in {phase}")
    };
    let body = sample.payload(arena);
    assert_eq!(
        body,
        pattern(sample.sequence, body.len()).as_slice(),
        "a payload carries the bytes its sequence names"
    );
    line(&format!(
        "delivered {config} {phase} {name} {} {} {}",
        sample.sequence,
        body.len(),
        hex(&digest(body))
    ));
}

fn publish<const K: usize, const S: usize, const B: usize, const E: usize>(
    core: &mut Ranged,
    service: &mut SessionOf<K, S, B, E>,
    arena: &mut [u8],
    sequence: i64,
    payload: &[u8],
) -> Result<crate::zenoh_service::Published, ServiceError> {
    let mut out = vec![0u8; 2048];
    core.publish(
        service,
        PUBLISHER,
        KEY,
        sequence,
        1000 + sequence,
        payload,
        &mut out,
        arena,
    )
}

/// One core: a cell of `cell` bytes, which is the session's payload bound.
fn run<const K: usize, const S: usize, const B: usize, const E: usize>(
    name: &str,
    cell: usize,
    params: Params,
) {
    let mut service = open::<K, S, B, E>(params);
    let mut core = Ranged::new(&rows(), GID, &params).expect("the honest grants");
    assert_eq!(core.cell(), cell);
    let mut arena = vec![0u8; core.arena_bytes()];
    line(&format!("config {name} 3 4 {cell}"));
    line(&format!("size {name} {}", core::mem::size_of::<Ranged>()));

    // One publication that fills its cell reaches both subscribers intact.
    let full = pattern(1, cell);
    let published =
        publish(&mut core, &mut service, &mut arena, 1, &full).expect("a granted publication");
    assert_eq!(published.peer, Peer::NotSubscribed);
    assert_eq!(published.reached, 2);
    delivered(name, "full", &mut core, &arena, PUBLISHER, "a");
    delivered(name, "full", &mut core, &arena, READER, "b");
    line(&format!(
        "ok {name} a-sample-fills-its-cell-and-reaches-every-subscriber"
    ));

    // Six publications reach a ring of four that nobody takes from. A short sample is stored over the cell of a long one.
    for (sequence, length) in [
        (3, cell),
        (4, SHORT),
        (5, cell),
        (6, SHORT),
        (7, SHORT),
        (8, cell),
    ] {
        publish(
            &mut core,
            &mut service,
            &mut arena,
            sequence,
            &pattern(sequence, length),
        )
        .expect("a granted publication");
    }
    let (held, lost) = core.held(READER).unwrap();
    line(&format!("held {name} wrapped b {held} {lost}"));

    // The refusals run while the reader's ring is full and untaken, so a call that stored anything before it was refused
    // would change the count the next line prints.
    refused(
        "publish-payload-one-over-the-cell",
        name,
        publish(
            &mut core,
            &mut service,
            &mut arena,
            9,
            &pattern(9, cell + 1),
        ),
    );
    refused(
        "core-cell-differs-from-the-session",
        name,
        Ranged::with_cell(&rows(), GID, &params, cell - 1),
    );
    let short = core.arena_bytes() - 1;
    refused(
        "arena-one-byte-short",
        name,
        publish(
            &mut core,
            &mut service,
            &mut arena[..short],
            9,
            &pattern(9, SHORT),
        ),
    );
    let (held, lost) = core.held(READER).unwrap();
    line(&format!("held {name} after-refusals b {held} {lost}"));
    line(&format!(
        "ok {name} the-core-refuses-what-its-arena-cannot-hold"
    ));

    // The first take reports the loss and clears it, and the four that follow are the newest samples, whole.
    let Some(Item::Lost { count }) = core.take(READER).unwrap() else {
        panic!("the first take reports the loss")
    };
    line(&format!("lost {name} b {count}"));
    for _ in 0..4 {
        delivered(name, "wrapped", &mut core, &arena, READER, "b");
    }
    assert!(core.take(READER).unwrap().is_none());
    line(&format!(
        "ok {name} a-full-ring-keeps-the-newest-samples-intact"
    ));
    line(&format!(
        "ok {name} a-short-sample-over-a-long-one-leaks-nothing"
    ));
}

/// Both cores, then the claim the arena exists for.
pub fn the_exam() {
    let small = Params::from_limits(&DEMO);
    run::<1, 2, 129, 4>("small", 12, small);
    let large = Params::from_limits(&LARGE);
    run::<4, 5, 129, 4>("large", 1024, large);
    line("ok the-size-of-the-core-does-not-depend-on-the-cell");
}

#[test]
fn the_ranges_exam() {
    the_exam();
}
