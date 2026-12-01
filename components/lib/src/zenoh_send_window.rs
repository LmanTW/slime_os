//! The send window exam: a Profile 0 link holds up to `W` framed batches for send.
//!
//! The stream is scripted: it records every byte it takes and takes at most `budget` more. The exam publishes more
//! frames than the stream takes, reads back what the stream took, and prints one `[zenoh-exam] sendwindow ...` line
//! for each scenario, frame, order, count and refusal.

use crate::zenoh_link::{ByteLink, Error, LinkError, LinkHandle, LinkOf, Published};
use crate::zenoh_profile0::priority_queue::PriorityQueue;
use crate::zenoh_profile0::session::{Config, MAX_EVENTS, Params, Role};
use crate::zenoh_profile0::{
    MAX_BATCH_BYTES, MAX_KEY_BYTES, MAX_PAYLOAD_BYTES, Message, Qos, STREAM_LENGTH_BYTES,
    decode_batch, encode,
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
const FIRST_SN: u32 = 9000;
const FRAMED: usize = STREAM_LENGTH_BYTES + MAX_BATCH_BYTES;
const NOTICES: usize = 2 * MAX_EVENTS;

type Node<const W: usize> =
    LinkOf<Scripted, FRAMED, 1, 2, MAX_KEY_BYTES, MAX_PAYLOAD_BYTES, NOTICES, MAX_EVENTS, 1, W>;

fn line(kind: &str, text: &str) {
    println!("[zenoh-exam] sendwindow {kind} {text}");
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn attachment(sequence: i64) -> [u8; 33] {
    encode::attachment(sequence, 1000 + sequence, &GID).expect("attachment")
}

#[derive(Default)]
struct Pipe {
    bytes: VecDeque<u8>,
}

/// One end of a scripted stream. It copies every byte it takes into `log`, and takes at most `budget` more.
struct Scripted {
    rx: Rc<RefCell<Pipe>>,
    tx: Rc<RefCell<Pipe>>,
    budget: Rc<RefCell<Option<usize>>>,
    log: Rc<RefCell<Vec<u8>>>,
}

impl ByteLink for Scripted {
    fn send(&mut self, buf: &[u8]) -> Result<usize, LinkError> {
        let left = *self.budget.borrow();
        let take = left.map_or(buf.len(), |left| left.min(buf.len()));
        if let Some(left) = left {
            *self.budget.borrow_mut() = Some(left - take);
        }
        self.tx.borrow_mut().bytes.extend(buf.iter().take(take));
        self.log.borrow_mut().extend(buf.iter().take(take));
        Ok(take)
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

struct Rig<const W: usize> {
    ours: Node<W>,
    handle: LinkHandle,
    peer: Node<W>,
    peer_handle: LinkHandle,
    budget: Rc<RefCell<Option<usize>>>,
    log: Rc<RefCell<Vec<u8>>>,
    now: u64,
}

impl<const W: usize> Rig<W> {
    fn new() -> Self {
        let to_peer = Rc::new(RefCell::new(Pipe::default()));
        let to_ours = Rc::new(RefCell::new(Pipe::default()));
        let budget = Rc::new(RefCell::new(None));
        let log = Rc::new(RefCell::new(Vec::new()));
        let ours = Node::<W>::with_params(
            Scripted {
                rx: to_ours.clone(),
                tx: to_peer.clone(),
                budget: budget.clone(),
                log: log.clone(),
            },
            Role::Connector,
            &config(&[0xa1, 0xa2], b"", FIRST_SN),
            Params::DEMO,
            1,
        )
        .expect("connector");
        let peer = Node::<W>::with_params(
            Scripted {
                rx: to_peer,
                tx: to_ours,
                budget: Rc::new(RefCell::new(None)),
                log: Rc::new(RefCell::new(Vec::new())),
            },
            Role::Listener,
            &config(&[0xb1, 0xb2], b"cookie-b", 100),
            Params::DEMO,
            1,
        )
        .expect("listener");
        let (handle, peer_handle) = (ours.handle(), peer.handle());
        let mut rig = Self {
            ours,
            handle,
            peer,
            peer_handle,
            budget,
            log,
            now: 0,
        };
        rig.ours.open(rig.handle, 0).expect("open");
        rig.settle();
        assert!(rig.ours.is_open() && rig.peer.is_open(), "handshake");
        rig.peer
            .declare_subscriber(rig.peer_handle, 1, KEY)
            .expect("declare");
        rig.settle();
        assert_eq!(rig.ours.session().peer_subscriber_key(), Some(KEY));
        rig.log.borrow_mut().clear();
        rig
    }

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
            if a.batches + b.batches + a.sent_bytes + b.sent_bytes == 0
                && !self.ours.send_pending()
                && !self.peer.send_pending()
            {
                return;
            }
        }
        panic!("the pair did not settle");
    }

    fn publish(&mut self, sequence: i64, qos: Qos) -> Result<Published, Error> {
        let handle = self.handle;
        self.ours
            .publish_qos(handle, KEY, &attachment(sequence), &PAYLOAD, qos)
    }

    /// Pumps our end alone, so the listener does not read what the stream took.
    fn pump_ours(&mut self) {
        self.now += 1;
        self.ours.pump(self.handle, self.now).expect("our pump");
    }

    /// The batches the stream took whole, in order, read back from its log.
    fn stream(&self) -> Vec<Vec<u8>> {
        let log = self.log.borrow();
        let mut out = Vec::new();
        let mut at = 0;
        while at + STREAM_LENGTH_BYTES <= log.len() {
            let len = usize::from(u16::from_le_bytes([log[at], log[at + 1]]));
            if at + STREAM_LENGTH_BYTES + len > log.len() {
                break;
            }
            out.push(log[at + STREAM_LENGTH_BYTES..at + STREAM_LENGTH_BYTES + len].to_vec());
            at += STREAM_LENGTH_BYTES + len;
        }
        out
    }
}

fn sn_of(batch: &[u8]) -> u32 {
    let Ok(Message::Frame(frame)) = decode_batch(batch) else {
        panic!("a batch that is not a frame");
    };
    frame.sn
}

fn class(error: Error) -> &'static str {
    match error {
        Error::SendBusy => "send-busy",
        other => panic!("a refusal the exam does not name: {other:?}"),
    }
}

#[test]
fn the_send_window_exam() {
    // One: a window of 1 is the link as it is. A second publication finds the one slot full.
    let mut one = Rig::<1>::new();
    *one.budget.borrow_mut() = Some(0);
    assert_eq!(one.publish(10, Qos::default()), Ok(Published::Queued));
    assert_eq!(one.ours.send_free(), 0);
    assert_eq!(one.publish(11, Qos::default()), Ok(Published::Dropped));
    assert!(one.stream().is_empty(), "the stream took nothing yet");
    let tapped = one.ours.last_sent_batch().to_vec();
    // The frame is read from the stream, as every other frame is: the slot holds the bytes the stream takes.
    *one.budget.borrow_mut() = None;
    one.pump_ours();
    let taken = one.stream();
    assert_eq!(taken.len(), 1, "the stream took exactly one frame");
    let first = &taken[0];
    assert_eq!(first, &tapped, "the slot held the batch the link framed");
    line(
        "frame",
        &format!("w1-first {} {}", sn_of(first), hex(first)),
    );
    line(
        "count",
        &format!(
            "window-of-one-drops-after-a-full-drop {}",
            one.ours.dropped()
        ),
    );
    line("ok", "window-of-one-is-the-link-today");

    // Two: a window of 2 holds two frames the stream has taken none of, and frames leave in the order they were framed.
    let mut rig = Rig::<2>::new();
    *rig.budget.borrow_mut() = Some(0);
    assert_eq!(rig.publish(1, Qos::default()), Ok(Published::Queued));
    assert_eq!(rig.ours.send_free(), 1);
    assert_eq!(rig.publish(2, Qos::default()), Ok(Published::Queued));
    assert_eq!(rig.ours.send_free(), 0);
    assert!(rig.stream().is_empty(), "the stream took nothing");
    line("ok", "window-holds-frames-in-order");

    // Three: with the window full a Drop publication is discarded and counted, and a Block one is refused.
    assert_eq!(rig.publish(3, Qos::default()), Ok(Published::Dropped));
    line(
        "count",
        &format!("window-drops-after-a-full-drop {}", rig.ours.dropped()),
    );
    let block = Qos::new(2, true, false).expect("qos");
    let refused = rig
        .publish(4, block)
        .expect_err("a full window refuses Block");
    line(
        "count",
        &format!("window-drops-after-a-full-block {}", rig.ours.dropped()),
    );
    line(
        "refused",
        &format!("block-on-a-full-window {}", class(refused)),
    );
    line("ok", "full-window-drops-or-refuses");

    // Four: publish, drain and close keep what they do for a busy slot.
    let handle = rig.handle;
    let publish = rig
        .ours
        .publish(handle, KEY, &attachment(5), &PAYLOAD)
        .expect_err("publish refuses a full window");
    line(
        "refused",
        &format!("publish-on-a-full-window {}", class(publish)),
    );
    let mut queue = PriorityQueue::<2, MAX_KEY_BYTES, MAX_PAYLOAD_BYTES>::new();
    queue
        .push(KEY, &attachment(6), &PAYLOAD, Qos::default())
        .expect("queued");
    let drain = rig
        .ours
        .drain(handle, &mut queue)
        .expect_err("drain refuses a full window");
    assert_eq!(queue.len(), 1, "the publication stays queued");
    line(
        "refused",
        &format!("drain-on-a-full-window {}", class(drain)),
    );
    line(
        "count",
        &format!("queue-held-after-a-refused-drain {}", queue.len()),
    );
    let close = rig
        .ours
        .close(handle, 0)
        .expect_err("close refuses a full window");
    assert!(!rig.ours.is_closed());
    line(
        "refused",
        &format!("close-on-a-full-window {}", class(close)),
    );
    line(
        "count",
        &format!(
            "closed-after-a-refused-close {}",
            u8::from(rig.ours.is_closed())
        ),
    );
    line("ok", "publish-drain-and-close-keep-send-busy");

    // Five: a slot frees only when the stream has taken the last byte of its frame. Ten bytes of the first leave the
    // window full, exactly the first frame frees one slot, and the rest frees the other. The frames differ only in
    // their sequence number and attachment, whose encodings have the same length, so the two batches are as long as
    // the last one queued.
    let framed = STREAM_LENGTH_BYTES + rig.ours.last_sent_batch().len();
    *rig.budget.borrow_mut() = Some(10);
    rig.pump_ours();
    assert_eq!(rig.ours.send_free(), 0);
    line(
        "count",
        &format!("free-slots-after-a-partial-flush {}", rig.ours.send_free()),
    );
    *rig.budget.borrow_mut() = Some(framed - 10);
    rig.pump_ours();
    assert_eq!(
        rig.stream().len(),
        1,
        "the stream took exactly the first frame"
    );
    assert_eq!(rig.ours.send_free(), 1);
    line(
        "count",
        &format!("free-slots-after-the-first-frame {}", rig.ours.send_free()),
    );
    *rig.budget.borrow_mut() = None;
    rig.pump_ours();
    assert_eq!(rig.ours.send_free(), 2);
    line(
        "count",
        &format!("free-slots-after-a-whole-flush {}", rig.ours.send_free()),
    );
    line("ok", "a-slot-frees-when-the-stream-took-its-last-byte");

    // Six: the stream took the two frames in the order they were framed, and the discarded publications spent no
    // number: the next frame carries the number after the second.
    assert_eq!(rig.publish(7, Qos::default()), Ok(Published::Queued));
    rig.pump_ours();
    let taken = rig.stream();
    let order: Vec<u32> = taken.iter().map(|batch| sn_of(batch)).collect();
    assert_eq!(order, [FIRST_SN, FIRST_SN + 1, FIRST_SN + 2]);
    for (name, batch) in [("w2-first", 0), ("w2-second", 1), ("w2-after-a-discard", 2)]
        .into_iter()
        .map(|(name, at)| (name, &taken[at]))
    {
        line("frame", &format!("{name} {} {}", sn_of(batch), hex(batch)));
    }
    line(
        "order",
        &format!(
            "stream-order {}",
            order
                .iter()
                .map(u32::to_string)
                .collect::<Vec<_>>()
                .join(",")
        ),
    );
    line("ok", "a-discard-spends-no-number");
}
