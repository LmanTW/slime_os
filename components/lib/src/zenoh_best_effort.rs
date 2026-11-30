//! The best-effort exam: a Profile 0 link sends a publication on the best-effort lane of its priority.
//!
//! A connector and a listener are joined through a scripted stream, once with the QoS unit extension offered by both
//! and once without. The exam publishes with `Link::publish_best_effort`, reads each frame the link queued back
//! through the lane decoder, and prints one `[zenoh-exam] besteffort ...` line for each scenario, frame, count and
//! refusal. `scripts/check/check-zenoh-profile0.py --slice best-effort` owns what those lines must be, and
//! `scripts/lib/zenoh_best_effort_exam.py` the bytes, the counts and the classes.

use crate::zenoh_link::{ByteLink, Error, LinkError, LinkHandle, LinkOf, Published};
use crate::zenoh_profile0::lane::{Lane, decode_lane_frame};
use crate::zenoh_profile0::limits::HEAP;
use crate::zenoh_profile0::priority_queue::PriorityQueue;
use crate::zenoh_profile0::session::{Config, MAX_EVENTS, Params, Role, SessionError};
use crate::zenoh_profile0::{
    Bounds, MAX_BATCH_BYTES, MAX_KEY_BYTES, MAX_PAYLOAD_BYTES, Network, Qos, STREAM_LENGTH_BYTES,
    encode, frame_of,
};
use std::cell::RefCell;
use std::collections::VecDeque;
use std::rc::Rc;
use std::string::String;
use std::vec::Vec;

const KEY: &str = "0/slime_demo/counter/slime_demo_msgs::msg::dds_::Counter_/RIHS01_a82fd5ffcb96d0a197a5ad3680d1c4e6ba43a962928ecd592fb565eb8129595b";
const GID: [u8; 16] = [
    0xe0, 0xe1, 0xe2, 0xe3, 0xe4, 0xe5, 0xe6, 0xe7, 0xe8, 0xe9, 0xea, 0xeb, 0xec, 0xed, 0xee, 0xef,
];
const PAYLOAD: [u8; 12] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
/// The number the connector's OPEN announces: every lane it sends counts from it.
const FIRST_SN: u32 = 9000;
const FRAMED: usize = STREAM_LENGTH_BYTES + MAX_BATCH_BYTES;
const NOTICES: usize = 2 * MAX_EVENTS;

type Node<const R: usize> =
    LinkOf<Scripted, FRAMED, 1, 2, MAX_KEY_BYTES, MAX_PAYLOAD_BYTES, NOTICES, MAX_EVENTS, R>;
/// A link that fragments, built from the heap configuration with 2 runs.
type Heap = LinkOf<Scripted, 2048, 4, 5, 129, 0, 8, 4, 2>;
type Queue = PriorityQueue<2, MAX_KEY_BYTES, MAX_PAYLOAD_BYTES>;

fn line(kind: &str, text: &str) {
    println!("[zenoh-exam] besteffort {kind} {text}");
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// The attachment of a publication: its sequence number tells the publications apart.
fn attachment(sequence: i64) -> [u8; 33] {
    encode::attachment(sequence, 1000 + sequence, &GID).expect("attachment")
}

fn qos(priority: u8, block: bool) -> Qos {
    Qos::new(priority, block, false).expect("qos")
}

#[derive(Default)]
struct Pipe {
    bytes: VecDeque<u8>,
}

/// One end of a scripted stream: it reads `rx` and writes `tx`.
struct Scripted {
    rx: Rc<RefCell<Pipe>>,
    tx: Rc<RefCell<Pipe>>,
}

impl ByteLink for Scripted {
    fn send(&mut self, buf: &[u8]) -> Result<usize, LinkError> {
        self.tx.borrow_mut().bytes.extend(buf.iter());
        Ok(buf.len())
    }

    fn recv(&mut self, buf: &mut [u8]) -> Result<usize, LinkError> {
        let mut pipe = self.rx.borrow_mut();
        let take = buf.len().min(pipe.bytes.len());
        for (slot, byte) in buf.iter_mut().zip(pipe.bytes.drain(..take)) {
            *slot = byte;
        }
        Ok(take)
    }

    fn eof(&self) -> bool {
        false
    }
}

fn config(zid: &[u8], cookie: &[u8], initial_sn: u32) -> Config<'static> {
    Config {
        zid: Vec::leak(zid.to_vec()),
        lease_ms: 600_000,
        initial_sn,
        cookie: Vec::leak(cookie.to_vec()),
    }
}

/// The two ends of a stream joined through `R` runs each: 2 or more makes both offer the QoS unit extension.
fn ends() -> (Scripted, Scripted) {
    let to_peer = Rc::new(RefCell::new(Pipe::default()));
    let to_ours = Rc::new(RefCell::new(Pipe::default()));
    (
        Scripted {
            rx: to_ours.clone(),
            tx: to_peer.clone(),
        },
        Scripted {
            rx: to_peer,
            tx: to_ours,
        },
    )
}

/// A connector that publishes and a listener that declared the demo key, both open.
struct Rig<const R: usize> {
    ours: Node<R>,
    handle: LinkHandle,
    peer: Node<R>,
    peer_handle: LinkHandle,
    now: u64,
}

impl<const R: usize> Rig<R> {
    fn new() -> Self {
        let (ours_io, peer_io) = ends();
        let ours = Node::<R>::with_lanes(
            ours_io,
            Role::Connector,
            &config(&[0xa1, 0xa2], b"", FIRST_SN),
            Params::DEMO,
            R,
            1,
        )
        .expect("connector");
        let peer = Node::<R>::with_lanes(
            peer_io,
            Role::Listener,
            &config(&[0xb1, 0xb2], b"cookie-b", 100),
            Params::DEMO,
            R,
            1,
        )
        .expect("listener");
        let (handle, peer_handle) = (ours.handle(), peer.handle());
        let mut rig = Self {
            ours,
            handle,
            peer,
            peer_handle,
            now: 0,
        };
        rig.ours.open(rig.handle, 0).expect("open");
        rig.settle();
        assert!(rig.ours.is_open() && rig.peer.is_open(), "handshake");
        assert_eq!(rig.ours.session().lanes(), R >= 2);
        rig.peer
            .declare_subscriber(rig.peer_handle, 1, KEY)
            .expect("declare");
        rig.settle();
        assert_eq!(rig.ours.session().peer_subscriber_key(), Some(KEY));
        rig
    }

    /// Pumps both ends until neither moves a byte or reads a batch, and takes the notices they raised.
    fn settle(&mut self) {
        for _ in 0..400 {
            self.now += 1;
            let a = self.ours.pump(self.handle, self.now).expect("our pump");
            let b = self
                .peer
                .pump(self.peer_handle, self.now)
                .expect("peer pump");
            while self.peer.next_notice().is_some() {}
            while self.ours.next_notice().is_some() {}
            let quiet = a.batches + b.batches + a.sent_bytes + b.sent_bytes == 0
                && !self.ours.send_pending()
                && !self.peer.send_pending();
            if quiet {
                return;
            }
        }
        panic!("the pair did not settle");
    }

    fn best_effort(&mut self, sequence: i64, stated: Qos) -> Result<Published, Error> {
        let handle = self.handle;
        self.ours
            .publish_best_effort(handle, KEY, &attachment(sequence), &PAYLOAD, stated)
    }

    /// Sends one reliable publication on the lane of its priority, through a queue.
    fn reliable(&mut self, sequence: i64, stated: Qos) {
        let mut queue = Queue::new();
        queue
            .push(KEY, &attachment(sequence), &PAYLOAD, stated)
            .expect("queued");
        let handle = self.handle;
        assert_eq!(
            self.ours.drain(handle, &mut queue),
            Ok(Some(stated.priority()))
        );
    }
}

/// What the link queued last, read back through the lane decoder: the lane, the sequence number, the attachment
/// sequence and the QoS of its one PUSH, and its bytes.
fn last_frame<const R: usize>(link: &Node<R>) -> (Lane, u32, i64, Qos, Vec<u8>) {
    let batch = link.last_sent_batch();
    let header = decode_lane_frame(batch).expect("the last queued batch is a frame");
    let frame = frame_of(header.sn, header.body, &Bounds::DEMO, false).expect("the frame's body");
    let mut messages = frame.messages();
    let Some(Network::PushPut {
        qos, attachment, ..
    }) = messages.next()
    else {
        panic!("the last queued batch is not a push");
    };
    assert!(messages.next().is_none(), "one message in each FRAME");
    (
        header.lane,
        header.sn,
        attachment.sequence,
        qos,
        batch.to_vec(),
    )
}

/// Checks the frame the link queued last: it is on the lane `(priority, reliable)`, carries the number `sn`, the
/// attachment sequence `sequence` and the QoS it was published with. It prints the frame and flushes it.
fn frame_is<const R: usize>(
    rig: &mut Rig<R>,
    name: &str,
    reliable: bool,
    sn: u32,
    sequence: i64,
    stated: Qos,
) {
    let (lane, number, seen, qos, bytes) = last_frame(&rig.ours);
    assert_eq!(
        lane,
        Lane {
            priority: stated.priority(),
            reliable
        },
        "{name}"
    );
    assert_eq!((number, seen, qos), (sn, sequence, stated), "{name}");
    line(
        "frame",
        &format!("{name} {} {sn} {}", stated.priority(), hex(&bytes)),
    );
    rig.settle();
}

fn class(error: Error) -> &'static str {
    match error {
        Error::SendBusy => "send-busy",
        Error::SendAfterClose => "send-after-close",
        Error::NeedsFragments => "needs-fragments",
        Error::Session(refused) => refused.class(),
        other => panic!("a refusal the exam does not name: {other:?}"),
    }
}

/// A heap link joined to a heap listener, both with 2 runs, so the pair has lanes and fragments.
fn heap_rig() -> (Heap, LinkHandle) {
    let (ours_io, peer_io) = ends();
    let params = || Params::from_limits(&HEAP);
    let mut ours = Heap::with_lanes(
        ours_io,
        Role::Connector,
        &config(&[0xa1, 0xa2], b"", FIRST_SN),
        params(),
        2,
        1,
    )
    .expect("connector");
    let mut peer = Heap::with_lanes(
        peer_io,
        Role::Listener,
        &config(&[0xb1, 0xb2], b"cookie-b", 100),
        params(),
        2,
        1,
    )
    .expect("listener");
    let (handle, peer_handle) = (ours.handle(), peer.handle());
    let mut now = 0;
    let mut settle = |ours: &mut Heap, peer: &mut Heap| {
        for _ in 0..400 {
            now += 1;
            let a = ours.pump(handle, now).expect("our pump");
            let b = peer.pump(peer_handle, now).expect("peer pump");
            while peer.next_notice().is_some() {}
            while ours.next_notice().is_some() {}
            if a.batches + b.batches + a.sent_bytes + b.sent_bytes == 0
                && !ours.send_pending()
                && !peer.send_pending()
            {
                return;
            }
        }
        panic!("the pair did not settle");
    };
    ours.open(handle, 0).expect("open");
    settle(&mut ours, &mut peer);
    assert!(ours.session().lanes() && ours.session().params().fragments);
    peer.declare_subscriber(peer_handle, 1, KEY)
        .expect("declare");
    settle(&mut ours, &mut peer);
    assert_eq!(ours.session().peer_subscriber_key(), Some(KEY));
    (ours, handle)
}

/// A link that has not finished its handshake has not met its peer's INIT, so it answers `not-open`: only an open
/// link without lanes answers `unexpected-message`.
#[test]
fn a_link_that_is_not_open_yet_is_refused_as_not_open() {
    let (io, _peer) = ends();
    let mut link = Node::<2>::with_lanes(
        io,
        Role::Connector,
        &config(&[0xa1, 0xa2], b"", FIRST_SN),
        Params::DEMO,
        2,
        1,
    )
    .expect("connector");
    let handle = link.handle();
    link.open(handle, 0).expect("open");
    link.pump(handle, 1).expect("pump");
    assert!(!link.is_open() && !link.send_pending());
    assert_eq!(
        link.publish_best_effort(handle, KEY, &attachment(1), &PAYLOAD, qos(2, false)),
        Err(Error::Session(SessionError::NotOpen))
    );
}

#[test]
fn the_best_effort_exam() {
    let mut rig = Rig::<2>::new();

    // One: a best-effort publication is a FRAME of lane (priority, best-effort), the header of the reliable lane with
    // its flag clear. Priority 5 has no extension and any other the mandatory one, and each lane counts from the
    // number the connector's OPEN gave.
    assert_eq!(rig.best_effort(1, qos(2, false)), Ok(Published::Queued));
    frame_is(
        &mut rig,
        "be-lane-2-first",
        false,
        FIRST_SN,
        1,
        qos(2, false),
    );
    line("ok", "best-effort-lane-header");

    // Two: the lane counts on, and another best-effort lane counts from the start.
    assert_eq!(rig.best_effort(2, qos(2, true)), Ok(Published::Queued));
    frame_is(
        &mut rig,
        "be-lane-2-second",
        false,
        FIRST_SN + 1,
        2,
        qos(2, true),
    );
    assert_eq!(rig.best_effort(3, qos(5, false)), Ok(Published::Queued));
    frame_is(&mut rig, "be-lane-5", false, FIRST_SN, 3, qos(5, false));
    line("ok", "best-effort-lanes-count-apart");

    // Three: the reliable lane of priority 2 did not move. Its first frame still carries the number the OPEN gave,
    // and the listener took every frame on the lane it was sent on.
    rig.reliable(4, qos(2, false));
    frame_is(
        &mut rig,
        "reliable-lane-2",
        true,
        FIRST_SN,
        4,
        qos(2, false),
    );
    let listener = rig.peer.session();
    let next = |priority, reliable| listener.lane_next(Lane { priority, reliable });
    assert_eq!(
        (next(2, false), next(5, false), next(2, true)),
        (FIRST_SN + 2, FIRST_SN + 1, FIRST_SN + 1),
        "the listener counted each lane apart"
    );
    line("ok", "reliable-lane-unmoved");

    // Four: with the slot busy a Drop publication is discarded and counted, a Block one is refused and leaves the
    // count, and neither spends a number. A reliable publication on the default lane holds the slot.
    let handle = rig.handle;
    rig.ours
        .publish(handle, KEY, &attachment(5), &PAYLOAD)
        .expect("a publication that holds the slot");
    assert!(rig.ours.send_pending());
    let held = rig.ours.last_sent_batch().to_vec();
    assert_eq!(rig.best_effort(7, qos(2, false)), Ok(Published::Dropped));
    assert_eq!(rig.ours.last_sent_batch(), &held[..]);
    line(
        "count",
        &format!("best-effort-drops-after-a-busy-drop {}", rig.ours.dropped()),
    );
    let busy = rig
        .best_effort(8, qos(2, true))
        .expect_err("a busy slot refuses Block");
    assert_eq!(rig.ours.last_sent_batch(), &held[..]);
    line(
        "count",
        &format!(
            "best-effort-drops-after-a-busy-block {}",
            rig.ours.dropped()
        ),
    );
    line(
        "refused",
        &format!("best-effort-block-on-a-busy-slot {}", class(busy)),
    );
    rig.settle();
    assert_eq!(rig.best_effort(6, qos(2, false)), Ok(Published::Queued));
    frame_is(
        &mut rig,
        "be-lane-2-after-a-drop",
        false,
        FIRST_SN + 2,
        6,
        qos(2, false),
    );
    line("ok", "drop-spends-no-number");

    // Five: a link whose peer did not offer the extension refuses a best-effort publication, whether the slot is
    // busy or not, writes nothing and spends no number.
    let mut single = Rig::<1>::new();
    let spent = single.ours.session().next_tx_sn();
    let refused = single
        .best_effort(1, qos(2, false))
        .expect_err("a link without lanes refuses");
    assert!(!single.ours.send_pending());
    assert_eq!(single.ours.session().next_tx_sn(), spent);
    let handle = single.handle;
    single
        .ours
        .publish(handle, KEY, &attachment(2), &PAYLOAD)
        .expect("a publication that holds the slot");
    let spent = single.ours.session().next_tx_sn();
    let held = single.ours.last_sent_batch().to_vec();
    assert_eq!(
        single.best_effort(3, qos(2, false)),
        Err(refused),
        "a busy slot does not change the refusal"
    );
    assert_eq!(single.ours.dropped(), 0);
    assert_eq!(single.ours.session().next_tx_sn(), spent);
    assert_eq!(single.ours.last_sent_batch(), &held[..]);
    line(
        "refused",
        &format!("best-effort-without-lanes {}", class(refused)),
    );
    line("ok", "a-link-without-lanes-refuses");

    refusals(rig);
}

/// The refusals `publish_best_effort` keeps from `publish`, and the Put that needs fragments.
fn refusals(mut rig: Rig<2>) {
    rig.settle();
    let handle = rig.handle;
    rig.ours.close(handle, 0).expect("close");
    let closed = rig
        .best_effort(9, qos(2, false))
        .expect_err("a closed link refuses a publication");
    line(
        "refused",
        &format!("best-effort-after-close {}", class(closed)),
    );

    // A Put too large for one FRAME is refused whole, writes nothing and spends no number, on the lane or not.
    let (mut heap, handle) = heap_rig();
    let big = std::vec![0xa5u8; 3000];
    let sent = heap.last_sent_batch().to_vec();
    let refused = heap
        .publish_best_effort(handle, KEY, &attachment(1), &big, qos(2, false))
        .expect_err("a Put that needs fragments is refused");
    assert_eq!(refused, Error::NeedsFragments);
    assert!(!heap.send_pending());
    assert_eq!(heap.last_sent_batch(), &sent[..]);
    // The lane still counts from the OPEN number: a Put that fits goes out as the first frame of the lane.
    assert_eq!(
        heap.publish_best_effort(handle, KEY, &attachment(2), &PAYLOAD, qos(2, false)),
        Ok(Published::Queued)
    );
    let batch = heap.last_sent_batch();
    let header = decode_lane_frame(batch).expect("a lane frame");
    assert_eq!(
        (header.lane.reliable, header.lane.priority, header.sn),
        (false, 2, FIRST_SN)
    );
    line(
        "refused",
        &format!("best-effort-needs-fragments {}", class(refused)),
    );
}
