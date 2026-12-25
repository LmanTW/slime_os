//! The receive exam: the Zenoh service core takes a joined sample from a heap-mode link. The test opens a service over a
//! link that reassembles fragments, lends that link a heap of exactly one message cell, and sends a Put in fragments from a
//! peer for each of two keys. It prints one `[zenoh-exam] servicereceive ...` line for each thing it did.
//! `scripts/lib/zenoh_service_receive_exam.py` owns what those lines must be: it writes each payload from a seed, and
//! compares what each holder took by length and digest.

use crate::zenoh_link::{Error as LinkError, LinkHandle, LinkOf};
use crate::zenoh_profile0::encode;
use crate::zenoh_profile0::limits::HEAP;
use crate::zenoh_profile0::session::{Config, Params, Role};
use crate::zenoh_service::exam::{Exam, GID, HOLDERS, KEYS, hex, rows};
use crate::zenoh_service::{Item, OverLink, ServiceError, Settled};
use crate::zenoh_service_link::pair::{Io, Pipe};
use boot_contracts::sha256::digest;
use std::cell::RefCell;
use std::rc::Rc;
use std::string::String;
use std::vec::Vec;

/// A link that reassembles fragments: 2048-byte batches, four aliases, five subscriptions, 129-byte keys, no payload in a
/// notice, and eight notices.
type HeapLink = LinkOf<Io, 2048, 4, 5, 129, 0, 8, 4>;

const LENGTH: usize = 3000;

fn line(text: &str) {
    println!("[zenoh-exam] servicereceive {text}");
}

/// The payload of a Put: no two seeds share a prefix, so a core that keeps the wrong bytes shows. The judge writes the same
/// bytes from the same rule.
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

/// What a holder took: the subscription, the sequence and the payload read from the arena.
type Taken = (u16, i64, Vec<u8>);

struct Rig {
    svc: HeapLink,
    far: HeapLink,
    hs: LinkHandle,
    hf: LinkHandle,
    now: u64,
    /// The heap the service's link joins fragments in: exactly one message cell.
    heap: Vec<u8>,
    core: Exam<'static>,
    arena: Vec<u8>,
    over: OverLink<'static>,
}

impl Rig {
    /// A service over a heap-mode link and a peer, both open. The core declares two subscriptions and takes the peer's two.
    fn open() -> Self {
        // `from_limits` lets a side declare one subscription and take four. The service declares three and takes two, and
        // the peer the reverse, so each link's table holds five slots.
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
        let core = Exam::new(&rows(), GID, &service)
            .expect("a core for a session that reassembles fragments");
        let arena = std::vec![0u8; core.arena_bytes()];
        Self {
            svc,
            far,
            hs,
            hf,
            now: 12,
            heap: std::vec![0u8; service.message_limit],
            core,
            arena,
            over: OverLink::new(),
        }
    }

    /// One round of both links. The service reads with the heap it was lent.
    fn step(&mut self) {
        self.now += 1;
        self.far.pump(self.hf, self.now).expect("pump the peer");
        self.svc
            .pump_with(self.hs, self.now, &mut self.heap)
            .expect("pump the service");
    }

    fn rounds(&mut self, count: usize) {
        for _ in 0..count {
            self.step();
        }
    }

    /// Declares each subscription of the core through the link, and the peer declares the two keys it takes.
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

    /// The peer sends a Put on `key` in fragments, and returns how many fragments it took.
    fn put(&mut self, key: &str, sequence: i64) -> usize {
        let payload = pattern(sequence, LENGTH);
        let attachment = encode::attachment(sequence, 1000 + sequence, &GID).expect("attachment");
        match self.far.publish(self.hf, key, &attachment, &payload) {
            Err(LinkError::NeedsFragments) => {}
            other => panic!("a Put of {LENGTH} bytes did not need fragments: {other:?}"),
        }
        let mut at = 0;
        let mut parts = 0;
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
        parts
    }

    /// Takes the notices of the link with the heap it was lent, and returns how many samples the core routed.
    fn drain(&mut self) -> usize {
        self.core
            .drain_notices_with(&mut self.svc, &self.heap, &mut self.arena)
            .expect("drain")
    }

    fn take_all(&mut self, holder: usize) -> Vec<Taken> {
        let mut out = Vec::new();
        while let Some(item) = self.core.take(holder).expect("a declared holder") {
            let Item::Sample(sample) = item else {
                panic!("an unexpected loss for holder {holder}")
            };
            out.push((
                sample.subscription,
                sample.sequence,
                sample.payload(&self.arena).to_vec(),
            ));
        }
        out
    }

    fn held(&self, label: &str, holder: usize) {
        let (samples, lost) = self.core.held(holder).expect("a declared holder");
        line(&format!(
            "held {label} {} {samples} {lost}",
            HOLDERS[holder]
        ));
    }
}

fn the_exam() {
    let mut rig = Rig::open();
    line(&format!(
        "config {} {} {}",
        rig.core.cell(),
        HOLDERS.len(),
        4
    ));
    line("ok a-session-that-reassembles-fragments-is-accepted");
    rig.declare();
    // The second Put is joined into the one cell of the heap after the core took the first notice, so the first sample
    // survives only if the core copied it into the arena.
    for (index, (name, key)) in [("k0", KEYS[0]), ("k1", KEYS[1])].into_iter().enumerate() {
        let parts = rig.put(key, index as i64 + 1);
        line(&format!("fragments {name} {parts}"));
        let routed = rig.drain();
        assert_eq!(routed, 1, "the Put on {name} is routed once");
        line(&format!("routed {name} {routed}"));
    }
    let taken: Vec<Vec<Taken>> = (0..HOLDERS.len())
        .map(|holder| rig.take_all(holder))
        .collect();
    // The holders with a subscribe row on a key take its sample, and no other holder takes one.
    assert_eq!(taken[0].len(), 2, "holder a subscribes to both keys");
    assert_eq!(taken[1].len(), 1, "holder b subscribes to k0");
    assert_eq!(taken[2].len(), 1, "holder c subscribes to k1");
    for (name, subscription, sequence, holders) in
        [("k0", 1u16, 1i64, [0usize, 1]), ("k1", 2, 2, [0, 2])]
    {
        for holder in holders {
            let (got_subscription, got_sequence, payload) = taken[holder]
                .iter()
                .find(|(found, _, _)| *found == subscription)
                .expect("the holder took the sample of its subscription");
            // The assertions state what the judge compares.
            assert_eq!(*got_subscription, subscription);
            assert_eq!(*got_sequence, sequence);
            assert_eq!(payload, &pattern(sequence, LENGTH), "the joined payload");
            line(&format!(
                "delivered {name} {} {got_subscription} {got_sequence} {} {}",
                HOLDERS[holder],
                payload.len(),
                hex(&digest(payload))
            ));
        }
    }
    line("ok a-joined-sample-reaches-every-subscribed-holder");
    line("ok a-sample-survives-the-link-reusing-its-heap-cell");
    // A sample joined into the full heap is not routed when the core is lent an empty heap, and the notice is still taken.
    rig.put(KEYS[0], 3);
    let routed = rig
        .core
        .drain_notices_with(&mut rig.svc, &[], &mut rig.arena)
        .expect("drain with an empty heap");
    line(&format!("routed short-heap {routed}"));
    rig.held("short-heap", 0);
    assert!(rig.svc.next_notice().is_none(), "the notice was taken");
    line("ok a-heap-that-does-not-cover-a-sample-routes-nothing");
    // A publication above the whole-frame size is refused, and no ring changes.
    let refused = rig
        .over
        .publish(
            &mut rig.core,
            &mut rig.svc,
            rig.hs,
            0,
            KEYS[0],
            9,
            1009,
            &pattern(9, LENGTH),
            &mut rig.arena,
        )
        .expect_err("a publication above the frame");
    let class: String = match refused {
        ServiceError::Link(LinkError::NeedsFragments) => "link-needs-fragments".into(),
        other => panic!("a refusal the exam does not name: {other:?}"),
    };
    line(&format!("refused publish-above-the-frame {class}"));
    rig.held("after-refusal", 0);
    line("ok a-publication-above-the-frame-is-refused-and-changes-nothing");
}

#[test]
fn the_service_receive_exam() {
    the_exam();
}
