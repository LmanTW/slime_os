//! The v2 server exam: a real core over a heap-mode link takes an inbound Put in fragments from a peer, a holder takes
//! the sample through the version 2 server in one request or two, publishes one in one request or two, and speaks
//! version 1. The test prints one
//! `[zenoh-exam] serverv2 ...` line for each thing it did. `scripts/lib/zenoh_server_v2_exam.py` owns what those lines
//! must be: it writes each request and completion with `struct` from the version 2 layout, and each payload from a seed.

use super::{STAGE_BYTES, ServerV2};
use crate::zenoh_link::{Error as LinkError, LinkHandle, LinkOf, Notice};
use crate::zenoh_profile0::encode;
use crate::zenoh_profile0::limits::HEAP;
use crate::zenoh_profile0::session::{Config, Params, Role};
use crate::zenoh_service::exam::{Exam, GID, HOLDERS, KEYS, hex, rows};
use crate::zenoh_service::{Item, OverLink, Settled};
use crate::zenoh_service_link::pair::{Io, Pipe};
use crate::zenoh_service_server::{Answer, Server};
use boot_contracts::sha256::digest;
use slime_proto::zenoh_service_client_v2 as wire;
use slime_proto::zenoh_service_client_v2_wire::WireServiceRequestV2;
use std::cell::RefCell;
use std::rc::Rc;
use std::string::String;
use std::vec::Vec;

type HeapLink = LinkOf<Io, 2048, 4, 5, 129, 0, 8, 4>;

const PAGE: usize = 4096;
const BUFFER: u32 = 8176;

fn line(text: &str) {
    println!("[zenoh-exam] serverv2 {text}");
}

/// The payload of a Put: no two seeds share a prefix, so a server that keeps the wrong bytes shows. The judge writes the
/// same bytes from the same rule.
fn pattern(seed: i64, length: usize) -> Vec<u8> {
    (0..length)
        .map(|index| ((seed as usize * 37 + index * 11) % 251) as u8)
        .collect()
}

fn config(zid: &'static [u8], cookie: &'static [u8], initial_sn: u32) -> Config<'static> {
    Config {
        zid,
        lease_ms: 10_000,
        initial_sn,
        cookie,
    }
}

fn request(op: i64, chunk: u16, total: u32) -> [u8; 32] {
    publish_request(op, 0, chunk, 0, total)
}

fn publish_request(op: i64, row: u16, chunk: u16, sequence: i64, total: u32) -> [u8; 32] {
    WireServiceRequestV2 {
        magic: wire::SERVICE_MAGIC as u32,
        version: wire::FORMAT_VERSION as u16,
        op: op as u8,
        flags: 0,
        row,
        chunk,
        sequence,
        total,
        reserved: [0; 8],
    }
    .encode()
}

pub struct Rig {
    svc: HeapLink,
    far: HeapLink,
    hs: LinkHandle,
    hf: LinkHandle,
    now: u64,
    heap: Vec<u8>,
    far_heap: Vec<u8>,
    core: Exam<'static>,
    arena: Vec<u8>,
    over: OverLink<'static>,
    server: ServerV2<3>,
    old: Server<3>,
    stages: Vec<Vec<u8>>,
    clock: i64,
    tick: u64,
}

impl Rig {
    pub fn open() -> Self {
        let service = Params {
            local: 3,
            per_side: 2,
            ..Params::from_limits(&HEAP)
        };
        let peer = Params {
            local: 2,
            per_side: 3,
            ..Params::from_limits(&HEAP)
        };
        let ab = Rc::new(RefCell::new(Pipe::default()));
        let ba = Rc::new(RefCell::new(Pipe::default()));
        let mut svc = HeapLink::with_params(
            Io {
                rx: ab.clone(),
                tx: ba.clone(),
            },
            Role::Listener,
            &config(&[0xb2; 8], &[0xc0; 32], 7000),
            service,
            1,
        )
        .expect("service link");
        let mut far = HeapLink::with_params(
            Io { rx: ba, tx: ab },
            Role::Connector,
            &config(&[0xa1; 8], b"", 9000),
            peer,
            1,
        )
        .expect("peer link");
        let (hs, hf) = (svc.handle(), far.handle());
        far.open(hf, 0).expect("open");
        for t in 1..=12u64 {
            far.pump(hf, t).expect("pump the peer");
            svc.pump(hs, t).expect("pump the service");
            if far.is_open() && svc.is_open() {
                break;
            }
        }
        assert!(far.is_open() && svc.is_open(), "the handshake");
        let core = Exam::new(&rows(), GID, &service).expect("a core for a heap link");
        let arena = std::vec![0u8; core.arena_bytes()];
        Self {
            svc,
            far,
            hs,
            hf,
            now: 12,
            heap: std::vec![0u8; service.message_limit],
            far_heap: std::vec![0u8; peer.message_limit],
            core,
            arena,
            over: OverLink::new(),
            server: ServerV2::new(),
            old: Server::new(),
            stages: (0..3).map(|_| std::vec![0u8; STAGE_BYTES]).collect(),
            clock: 100,
            tick: 0,
        }
    }

    fn step(&mut self) {
        self.now += 1;
        self.far
            .pump_with(self.hf, self.now, &mut self.far_heap)
            .expect("pump the peer");
        self.svc
            .pump_with(self.hs, self.now, &mut self.heap)
            .expect("pump the service");
    }

    fn rounds(&mut self, count: usize) {
        for _ in 0..count {
            self.step();
        }
    }

    fn declare(&mut self) {
        for id in 1..=2u16 {
            assert!(
                self.over
                    .declare_next(&mut self.core, &mut self.svc, self.hs)
                    .expect("queues")
            );
            loop {
                self.step();
                match self
                    .over
                    .settle(&mut self.core, &self.svc, &mut self.arena)
                    .expect("settle")
                {
                    Settled::Declared { id: done } => {
                        assert_eq!(done, id);
                        break;
                    }
                    Settled::Waiting => {}
                    other => panic!("a declaration settled as {other:?}"),
                }
            }
        }
        for (id, key) in [(1u32, KEYS[0]), (2, KEYS[1])] {
            self.far
                .declare_subscriber(self.hf, id, key)
                .expect("the peer declares");
            self.rounds(3);
        }
        while self.svc.next_notice().is_some() {}
    }

    /// The peer sends a Put of `length` bytes on `key` with `seed` as its sequence, and the core routes it.
    fn put(&mut self, key: &str, seed: i64, length: usize) -> usize {
        let payload = pattern(seed, length);
        let attachment = encode::attachment(seed, 1000 + seed, &GID).expect("attachment");
        let mut parts = 0;
        match self.far.publish(self.hf, key, &attachment, &payload) {
            Ok(()) => {
                self.rounds(3);
                parts = 1;
            }
            Err(LinkError::NeedsFragments) => {
                let mut at = 0;
                loop {
                    let next = self
                        .far
                        .publish_part(self.hf, key, &attachment, &payload, at)
                        .expect("fragment");
                    parts += 1;
                    self.step();
                    match next {
                        Some(resume) => at = resume,
                        None => break,
                    }
                }
                self.rounds(3);
            }
            Err(other) => panic!("a Put of {length} bytes: {other:?}"),
        }
        let routed = self
            .core
            .drain_notices_with(&mut self.svc, &self.heap, &mut self.arena)
            .expect("drain");
        assert_eq!(routed, 1, "the Put is routed once");
        parts
    }

    fn ask(&mut self, holder: usize, sent: &[u8]) -> (Answer, Vec<u8>) {
        self.ask_with(holder, sent, &[])
    }

    /// A request with the payload the holder wrote to the data page. A publication of a first chunk and a last chunk
    /// carries one payload for each request.
    fn ask_with(&mut self, holder: usize, sent: &[u8], payload: &[u8]) -> (Answer, Vec<u8>) {
        self.tick += 1;
        let mut page = std::vec![0u8; PAGE];
        let answer = self.server.request(
            &mut self.core,
            &mut self.over,
            &mut self.svc,
            self.hs,
            holder,
            sent,
            payload,
            &mut page,
            &mut self.stages[holder],
            &mut self.arena,
            &mut self.heap,
            self.clock,
            self.now + self.tick,
        );
        (answer, page)
    }
}

fn say(words: &str, sent: &[u8], answer: &Answer, page: &[u8]) {
    let used = &page[..answer.page_len];
    line(&format!(
        "{words} request {} completion {} page {} {}",
        hex(sent),
        hex(&answer.completion),
        answer.page_len,
        hex(&digest(used))
    ));
}

/// Takes a sample of `length` bytes as holder `holder` does, and says each request. Returns how many it took.
fn take(rig: &mut Rig, holder: usize, label: &str, total: u32) -> usize {
    let mut taken = 0;
    for chunk in 0..2u16 {
        let sent = request(wire::OP_TAKE, chunk, total);
        let (answer, page) = rig.ask(holder, &sent);
        say(&format!("take {label} {chunk}"), &sent, &answer, &page);
        taken += 1;
        let flags = u32::from_le_bytes(answer.completion[20..24].try_into().expect("four bytes"));
        if flags & wire::FLAG_MORE as u32 == 0 {
            break;
        }
    }
    taken
}

fn one(rig: &mut Rig, holder: usize, words: &str, sent: [u8; 32]) {
    let (answer, page) = rig.ask(holder, &sent);
    say(words, &sent, &answer, &page);
}

/// What the peer's own link reported for the last Put the service sent it: the length and digest of the payload it joined in
/// its own heap, and the sequence of the attachment. The peer is the independent witness of what left the service.
fn peer_received(rig: &mut Rig) -> String {
    let mut found = String::from("none");
    // The last fragment may still be on its way: pump both links a few more rounds, each time reading what the peer's link
    // reports, and stop when it has joined a sample or the rounds are spent.
    for _ in 0..8 {
        rig.step();
        while let Some(notice) = rig.far.next_notice() {
            if let Notice::SampleStored(sample) = notice {
                let body = sample.payload(&rig.far_heap);
                found = format!(
                    "{} {} sequence {}",
                    body.len(),
                    hex(&digest(body)),
                    sample.sequence
                );
            }
        }
        if found != "none" {
            return found;
        }
    }
    while let Some(notice) = rig.far.next_notice() {
        if let Notice::SampleStored(sample) = notice {
            let body = sample.payload(&rig.far_heap);
            found = format!(
                "{} {} sequence {}",
                body.len(),
                hex(&digest(body)),
                sample.sequence
            );
        }
    }
    found
}

/// What `holder` has at the head of its ring, read from the core and not from a server's answer.
fn delivered(rig: &mut Rig, name: &str, holder: usize) {
    let seen = match rig.core.take(holder).expect("a declared holder") {
        Some(Item::Sample(sample)) => {
            let body = sample.payload(&rig.arena);
            format!(
                "sequence {} length {} digest {}",
                sample.sequence,
                body.len(),
                hex(&digest(body))
            )
        }
        Some(Item::Lost { .. }) => String::from("loss"),
        None => String::from("none"),
    };
    line(&format!("version-one {name} delivered {holder} {seen}"));
}

/// One chunk of a publication by `holder` on row `row`, with the bytes the holder wrote to the page.
fn chunk(
    rig: &mut Rig,
    words: &str,
    holder: usize,
    row: u16,
    index: u16,
    sequence: i64,
    total: usize,
    bytes: &[u8],
) -> Answer {
    let sent = publish_request(wire::OP_PUBLISH, row, index, sequence, total as u32);
    let (answer, page) = rig.ask_with(holder, &sent, bytes);
    say(words, &sent, &answer, &page);
    // A refused chunk leaves nothing staged, and a line says so for each refusal.
    if let Some(name) = words.strip_prefix("refused ") {
        line(&format!(
            "staged after-{name} {}",
            rig.server.staged(holder)
        ));
    }
    answer
}

/// Publishes `length` bytes as holder `holder` does, one request for each chunk, and returns how many it sent.
fn publish_sample(rig: &mut Rig, holder: usize, row: u16, sequence: i64, length: usize) -> usize {
    let payload = pattern(sequence, length);
    let first = length.min(4080);
    let mut sent = 1;
    chunk(
        rig,
        &format!("publish {length} 0"),
        holder,
        row,
        0,
        sequence,
        length,
        &payload[..first],
    );
    if length > first {
        chunk(
            rig,
            &format!("publish {length} 1"),
            holder,
            row,
            1,
            sequence,
            length,
            &payload[first..],
        );
        sent = 2;
    }
    line(&format!(
        "publish {length} requests {sent} rounds {}",
        rig.server.rounds()
    ));
    rig.clock += 1;
    rig.rounds(3);
    sent
}

pub fn publish_run(rig: &mut Rig) {
    // Holder a publishes on the first key. The peer subscribes to it, so a long sample leaves as fragments. Both holders
    // subscribe it too, so each takes the sample, and the peer reports what it received.
    let _ = peer_received(rig);
    for (index, length) in [4usize, 4080, 4081, 8176].into_iter().enumerate() {
        let seed = 20 + index as i64;
        publish_sample(rig, 0, 0, seed, length);
        let held = (
            rig.core.held(0).expect("holder a").0,
            rig.core.held(1).expect("holder b").0,
        );
        line(&format!("publish {length} held {} {}", held.0, held.1));
        let peer = peer_received(rig);
        line(&format!("publish {length} peer {peer}"));
        take(rig, 0, &format!("publish-{length}-holder-0"), BUFFER);
        take(rig, 1, &format!("publish-{length}-holder-1"), BUFFER);
    }

    // A first chunk alone reaches nobody, and the second completes the sample.
    let before = (
        rig.core.held(0).expect("holder a").0,
        rig.core.held(1).expect("holder b").0,
    );
    let payload = pattern(30, 8176);
    chunk(rig, "half 0", 0, 0, 0, 30, 8176, &payload[..4080]);
    line(&format!(
        "half held {} {} staged {}",
        rig.core.held(0).expect("holder a").0 - before.0,
        rig.core.held(1).expect("holder b").0 - before.1,
        rig.server.staged(0)
    ));
    chunk(rig, "half 1", 0, 0, 1, 30, 8176, &payload[4080..]);
    rig.clock += 1;
    line(&format!(
        "half after {} {} staged {}",
        rig.core.held(0).expect("holder a").0 - before.0,
        rig.core.held(1).expect("holder b").0 - before.1,
        rig.server.staged(0)
    ));
    rig.rounds(3);
    let peer = peer_received(rig);
    line(&format!("half peer {peer}"));
    take(rig, 0, "half-holder-0", BUFFER);
    take(rig, 1, "half-holder-1", BUFFER);

    // A chunk the server cannot take in order is malformed and drops what was staged. Each refusal has its own sequence, so no
    // two lines of the exam are the same bytes.
    let p = pattern(31, 8176);
    chunk(
        rig,
        "refused second-without-first",
        0,
        0,
        1,
        31,
        8176,
        &p[4080..],
    );
    chunk(rig, "setup first", 0, 0, 0, 40, 8176, &p[..4080]);
    chunk(rig, "refused repeated-first", 0, 0, 0, 40, 8176, &p[..4080]);
    chunk(rig, "setup first", 0, 0, 0, 41, 8176, &p[..4080]);
    chunk(
        rig,
        "refused another-sequence",
        0,
        0,
        1,
        42,
        8176,
        &p[4080..],
    );
    chunk(rig, "setup first", 0, 0, 0, 43, 8176, &p[..4080]);
    chunk(
        rig,
        "refused another-total",
        0,
        0,
        1,
        43,
        8100,
        &p[4080..8100],
    );
    chunk(rig, "setup first", 0, 0, 0, 44, 8176, &p[..4080]);
    chunk(rig, "refused another-row", 0, 1, 1, 44, 8176, &p[4080..]);
    chunk(rig, "setup first", 0, 0, 0, 45, 8176, &p[..4080]);
    chunk(
        rig,
        "refused short-second",
        0,
        0,
        1,
        45,
        8176,
        &p[4080..8000],
    );
    chunk(rig, "refused third-chunk", 0, 0, 2, 45, 8176, &p[4080..]);
    chunk(
        rig,
        "refused first-too-short",
        0,
        0,
        0,
        46,
        8176,
        &p[..4079],
    );
    chunk(
        rig,
        "refused total-over-two-chunks",
        0,
        0,
        0,
        47,
        8177,
        &p[..4080],
    );
    chunk(rig, "refused row-the-holder-lacks", 0, 9, 0, 48, 4, &p[..4]);
    chunk(
        rig,
        "refused row-it-may-not-publish",
        1,
        0,
        0,
        49,
        4,
        &p[..4],
    );
    line(&format!(
        "refused after-all held {} staged {}",
        rig.core.held(1).expect("holder b").0,
        rig.server.staged(0)
    ));

    // A holder lost with a first chunk staged drops it, and its session is refused from then on.
    chunk(rig, "setup first", 0, 0, 0, 33, 8176, &p[..4080]);
    line(&format!("lose before staged {}", rig.server.staged(0)));
    rig.server.lose(0);
    line(&format!("lose after staged {}", rig.server.staged(0)));
    chunk(rig, "refused after-lose", 0, 0, 1, 33, 8176, &p[4080..]);
}

/// A request of version 1, written as its holder writes it.
fn old_request(op: i64, row: u16, sequence: i64) -> [u8; 32] {
    slime_proto::zenoh_service_client_wire::WireServiceRequest {
        magic: slime_proto::zenoh_service_client::SERVICE_MAGIC as u32,
        version: 1,
        op: op as u8,
        flags: 0,
        row,
        reserved: [0; 2],
        sequence,
        reserved2: [0; 12],
    }
    .encode()
}

/// Sends one request of version 1 to the version 1 server of `one` and to the version 2 server of `two`, in the same
/// state, and prints what each answered: the completion and the digest of the page bytes it wrote.
fn same(
    one: &mut Rig,
    two: &mut Rig,
    name: &str,
    holder: usize,
    sent: [u8; 32],
    payload: &[u8],
    room: usize,
) {
    let mut a = std::vec![0u8; room];
    let mut b = std::vec![0u8; room];
    one.tick += 1;
    let left = one.old.request(
        &mut one.core,
        &mut one.over,
        &mut one.svc,
        one.hs,
        holder,
        &sent,
        payload,
        &mut a,
        &mut one.arena,
        one.clock,
        one.now + one.tick,
    );
    two.tick += 1;
    let right = two.server.request(
        &mut two.core,
        &mut two.over,
        &mut two.svc,
        two.hs,
        holder,
        &sent,
        payload,
        &mut b,
        &mut two.stages[holder],
        &mut two.arena,
        &mut two.heap,
        two.clock,
        two.now + two.tick,
    );
    line(&format!(
        "version-one {name} v1 completion {} page {} {} v2 completion {} page {} {}",
        hex(&left.completion),
        left.page_len,
        hex(&digest(&a[..left.page_len])),
        hex(&right.completion),
        right.page_len,
        hex(&digest(&b[..right.page_len]))
    ));
    if i64::from(sent[6]) == wire::OP_PUBLISH {
        one.clock += 1;
        two.clock += 1;
    }
}

pub fn compat() {
    let (mut one, mut two) = (Rig::open(), Rig::open());
    one.declare();
    two.declare();
    for holder in [0usize, 1] {
        let sent = old_request(wire::OP_ATTACH, 0, 0);
        let a = one.old.control(&one.core, holder, &sent);
        let b = two.server.control(&two.core, holder, &sent);
        line(&format!(
            "version-one attach {holder} v1 completion {} v2 completion {}",
            hex(&a.completion),
            hex(&b.completion)
        ));
    }
    same(
        &mut one,
        &mut two,
        "publish-3",
        0,
        old_request(wire::OP_PUBLISH, 0, 5),
        &[1, 2, 3],
        64,
    );
    same(
        &mut one,
        &mut two,
        "take-sample",
        1,
        old_request(wire::OP_TAKE, 0, 0),
        &[],
        4096,
    );
    same(
        &mut one,
        &mut two,
        "take-empty",
        1,
        old_request(wire::OP_TAKE, 0, 0),
        &[],
        4096,
    );
    // A publication above one frame leaves as fragments. The version 1 server pumps the link with no heap, so on a link that
    // reassembles it is refused as a closed link, and the version 2 server serves it. Version 2 then holds a sample that
    // version 1 does not, and holder 1 takes it so both rigs are in one state again.
    // Holder 0 subscribes the key it publishes on, so the earlier publication is still at its head. Drain it in both services,
    // and read what the peer holds from it, so the lines below name the sample of the publication of 4080 bytes.
    while one.core.take(0).expect("holder a").is_some() {}
    while two.core.take(0).expect("holder a").is_some() {}
    let _ = peer_received(&mut two);
    same(
        &mut one,
        &mut two,
        "publish-4080",
        0,
        old_request(wire::OP_PUBLISH, 0, 6),
        &pattern(6, 4080),
        64,
    );
    two.rounds(3);
    let held = one.core.held(1).expect("holder b");
    line(&format!(
        "version-one publish-4080 v1 held {} {}",
        held.0, held.1
    ));
    let peer = peer_received(&mut two);
    line(&format!("version-one publish-4080 v2 peer {peer}"));
    // The sample the version 2 server sent is at holder 1, and at holder 0, which published it and subscribes it too.
    delivered(&mut two, "publish-4080", 0);
    delivered(&mut two, "publish-4080", 1);
    assert_eq!(
        two.core.held(1).expect("holder b"),
        one.core.held(1).expect("holder b")
    );
    same(
        &mut one,
        &mut two,
        "publish-10",
        0,
        old_request(wire::OP_PUBLISH, 0, 7),
        &pattern(7, 10),
        64,
    );
    same(
        &mut one,
        &mut two,
        "take-too-small",
        1,
        old_request(wire::OP_TAKE, 0, 0),
        &[],
        20,
    );
    assert_eq!(
        one.core.held(1).expect("holder b").0,
        1,
        "a take whose page is too small leaves the sample"
    );
    assert_eq!(two.core.held(1).expect("holder b").0, 1);
    same(
        &mut one,
        &mut two,
        "take-after-too-small",
        1,
        old_request(wire::OP_TAKE, 0, 0),
        &[],
        4096,
    );
    same(
        &mut one,
        &mut two,
        "publish-no-row",
        0,
        old_request(wire::OP_PUBLISH, 9, 8),
        &[1, 2, 3],
        64,
    );
    same(
        &mut one,
        &mut two,
        "publish-not-granted",
        1,
        old_request(wire::OP_PUBLISH, 0, 8),
        &[1, 2, 3],
        64,
    );
    same(
        &mut one,
        &mut two,
        "take-with-a-sequence",
        1,
        old_request(wire::OP_TAKE, 0, 4),
        &[],
        4096,
    );
    same(
        &mut one,
        &mut two,
        "unsupported-op",
        1,
        old_request(9, 0, 0),
        &[],
        64,
    );
    // A holder of version 1 writes at most 4080 bytes to its page. A request that names more is outside its protocol, and the
    // version 2 server refuses it as malformed. The version 1 server never meets one, so there is nothing to compare.
    let (answer, _) = two.ask_with(0, &old_request(wire::OP_PUBLISH, 0, 9), &pattern(9, 4081));
    line(&format!(
        "version-one publish-over-the-page v2 completion {}",
        hex(&answer.completion)
    ));
}

pub fn run() {
    let mut rig = Rig::open();
    rig.declare();
    line(&format!("config {} {}", rig.core.cell(), HOLDERS.len()));
    for holder in [0usize, 1] {
        let sent = attach();
        let answer = rig.server.control(&rig.core, holder, &sent);
        say(&format!("attach {holder}"), &sent, &answer, &[]);
    }

    // A sample takes one request when it fits the first chunk, and two when it does not.
    for (index, length) in [4usize, 4080, 4081, 8176].into_iter().enumerate() {
        let seed = index as i64 + 1;
        let parts = rig.put(KEYS[0], seed, length);
        line(&format!("put {length} fragmented {}", parts > 1));
        // Holder a holds the same sample, and drains it so only holder b's ring is read below.
        let _ = rig.core.take(0);
        let took = take(&mut rig, 1, &format!("{length}"), BUFFER);
        line(&format!("took {length} requests {took}"));
    }

    // Another holder's publications between the two chunks cannot evict the half-taken sample.
    rig.put(KEYS[0], 5, 8176);
    let _ = rig.core.take(0);
    let sent = request(wire::OP_TAKE, 0, BUFFER);
    let (answer, page) = rig.ask(1, &sent);
    say("midway 0", &sent, &answer, &page);
    for seed in 6..=10 {
        rig.put(KEYS[0], seed, 4);
    }
    let (held, lost) = rig.core.held(1).expect("holder b");
    line(&format!("midway held {held} {lost}"));
    let sent = request(wire::OP_TAKE, 1, BUFFER);
    let (answer, page) = rig.ask(1, &sent);
    say("midway 1", &sent, &answer, &page);
    // The ring still tells the holder what it lost, and the samples it kept.
    let sent = request(wire::OP_TAKE, 0, BUFFER);
    let (answer, page) = rig.ask(1, &sent);
    say("midway after-loss", &sent, &answer, &page);
    while rig.core.take(1).expect("holder b").is_some() {}
    let _ = rig.core.take(0);
    while rig.core.take(0).expect("holder a").is_some() {}

    // A buffer too small for the next sample leaves it in the ring, and the next take with a big enough one gets it.
    rig.put(KEYS[0], 11, 8176);
    let _ = rig.core.take(0);
    let sent = request(wire::OP_TAKE, 0, 4080);
    let (answer, page) = rig.ask(1, &sent);
    say("small-buffer 0", &sent, &answer, &page);
    line(&format!(
        "small-buffer held {}",
        rig.core.held(1).expect("b").0
    ));
    take(&mut rig, 1, "small-buffer-retry", BUFFER);

    // A chunk the server cannot take in order is malformed and ends the partial sample.
    one(
        &mut rig,
        1,
        "refused second-without-first",
        request(wire::OP_TAKE, 1, BUFFER),
    );
    rig.put(KEYS[0], 12, 8176);
    let _ = rig.core.take(0);
    one(
        &mut rig,
        1,
        "setup first",
        request(wire::OP_TAKE, 0, BUFFER),
    );
    one(
        &mut rig,
        1,
        "refused repeated-first",
        request(wire::OP_TAKE, 0, BUFFER),
    );
    line(&format!("midway after-repeat {}", rig.server.midway(1)));
    rig.put(KEYS[0], 13, 8176);
    let _ = rig.core.take(0);
    one(
        &mut rig,
        1,
        "setup first",
        request(wire::OP_TAKE, 0, BUFFER),
    );
    one(
        &mut rig,
        1,
        "refused second-with-another-total",
        request(wire::OP_TAKE, 1, 4081 + 4000),
    );
    line(&format!("midway after-total {}", rig.server.midway(1)));
    rig.put(KEYS[0], 14, 8176);
    let _ = rig.core.take(0);
    one(
        &mut rig,
        1,
        "setup first",
        request(wire::OP_TAKE, 0, BUFFER),
    );
    one(
        &mut rig,
        1,
        "refused third-chunk",
        request(wire::OP_TAKE, 2, BUFFER),
    );
    line(&format!("midway after-third {}", rig.server.midway(1)));

    // A publication by a holder with no grant on the row is refused and changes nothing.
    one(
        &mut rig,
        1,
        "refused publish-no-grant",
        request(wire::OP_PUBLISH, 0, 0),
    );
    let mut old = request(wire::OP_TAKE, 0, 0);
    old[4..6].copy_from_slice(&1u16.to_le_bytes());
    one(&mut rig, 1, "version-one-take", old);

    // A holder that stops halfway is lost, and its half-taken sample goes with it.
    rig.put(KEYS[0], 15, 8176);
    let _ = rig.core.take(0);
    one(
        &mut rig,
        1,
        "setup first",
        request(wire::OP_TAKE, 0, BUFFER),
    );
    line(&format!("midway before-lose {}", rig.server.midway(1)));
    rig.server.lose(1);
    line(&format!("midway after-lose {}", rig.server.midway(1)));
    one(
        &mut rig,
        1,
        "refused after-lose",
        request(wire::OP_TAKE, 1, BUFFER),
    );
    let _: String = String::new();
    let mut fresh = Rig::open();
    fresh.declare();
    for holder in [0usize, 1] {
        let sent = attach();
        let answer = fresh.server.control(&fresh.core, holder, &sent);
        say(&format!("attach {holder}"), &sent, &answer, &[]);
    }
    // `declare` made the peer subscribe to both keys, so a publication on the first is sent as well as delivered.
    publish_run(&mut fresh);
    compat();
}

/// A take and a publication of one holder share its stage, so the chunk 0 of one that needs it ends the other. The judge
/// reads no line of this: the checker runs `the_server_v2_exam` alone, and this test asserts the rule itself.
pub fn stage_is_shared() {
    let mut rig = Rig::open();
    rig.declare();
    for holder in [0usize, 1] {
        let _ = rig.server.control(&rig.core, holder, &attach());
    }
    let p = pattern(60, 8176);

    // A take half done, then a publication begins: both end, and the take's second chunk is refused with no page.
    rig.put(KEYS[0], 60, 8176);
    one(
        &mut rig,
        0,
        "shared take",
        request(wire::OP_TAKE, 0, BUFFER),
    );
    assert!(rig.server.midway(0), "the take is half done");
    chunk(&mut rig, "shared publish", 0, 0, 0, 61, 8176, &p[..4080]);
    assert!(!rig.server.midway(0), "the publication ended the take");
    assert!(!rig.server.staged(0), "the publication did not begin");
    let (answer, _) = rig.ask(0, &request(wire::OP_TAKE, 1, BUFFER));
    assert_eq!(answer.page_len, 0, "no rest of the taken sample is served");

    // A publication half done, then a take that needs the stage: both end, and the sample stays in the ring.
    chunk(&mut rig, "shared publish", 0, 0, 0, 62, 8176, &p[..4080]);
    assert!(rig.server.staged(0), "the publication is half done");
    rig.put(KEYS[0], 63, 8176);
    one(
        &mut rig,
        0,
        "shared take",
        request(wire::OP_TAKE, 0, BUFFER),
    );
    assert!(!rig.server.staged(0), "the take ended the publication");
    assert!(!rig.server.midway(0), "the take did not begin");
    assert!(
        matches!(rig.core.peek(0), Ok(Some(Item::Sample(_)))),
        "the sample is still in the ring"
    );
    one(
        &mut rig,
        0,
        "shared take",
        request(wire::OP_TAKE, 0, BUFFER),
    );
    assert!(rig.server.midway(0), "a take after the refusal begins");
}

fn attach() -> [u8; 32] {
    request(wire::OP_ATTACH, 0, 0)
}
