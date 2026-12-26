//! The send exam: the Zenoh service core sends a publication above the whole-frame size as fragments. The test opens a
//! service over a link that reassembles fragments and a peer that has declared a subscriber on one key. The core starts a
//! publication of 3000 bytes with `publish_large` and queues each later fragment with `advance`. It prints one
//! `[zenoh-exam] servicesend ...` line for each thing it did. `scripts/lib/zenoh_service_send_exam.py` owns what those
//! lines must be: it writes the payload from a seed, and compares what the peer joined and what each holder took by length
//! and digest.

use crate::zenoh_link::{Error as LinkError, LinkHandle, LinkOf, Notice};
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
/// The most rounds a run is given, so a core that never finishes fails the test and does not hang it.
const BOUND: usize = 64;

fn line(text: &str) {
    println!("[zenoh-exam] servicesend {text}");
}

/// The payload of a publication: no two seeds share a prefix, so a core that sends the wrong bytes shows. The judge writes
/// the same bytes from the same rule.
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

fn class(error: ServiceError) -> &'static str {
    match error {
        ServiceError::Busy => "busy",
        ServiceError::NotGranted => "not-granted",
        ServiceError::TooLarge => "too-large",
        ServiceError::Link(LinkError::SendAfterClose) => "link-closed",
        other => panic!("a refusal the exam does not name: {other:?}"),
    }
}

struct Rig {
    svc: HeapLink,
    far: HeapLink,
    hs: LinkHandle,
    hf: LinkHandle,
    now: u64,
    svc_heap: Vec<u8>,
    far_heap: Vec<u8>,
    core: Exam<'static>,
    arena: Vec<u8>,
    over: OverLink<'static>,
}

impl Rig {
    /// A service over a heap-mode link and a peer, both open, with the peer's subscriber declared on `KEYS[0]`.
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
        let mut svc_heap = std::vec![0u8; service.message_limit];
        let mut far_heap = std::vec![0u8; peer.message_limit];
        far.open(hf, 0).expect("open");
        for t in 1..=12u64 {
            far.pump_with(hf, t, &mut far_heap).expect("pump the peer");
            svc.pump_with(hs, t, &mut svc_heap)
                .expect("pump the service");
            if far.is_open() && svc.is_open() {
                break;
            }
        }
        assert!(far.is_open() && svc.is_open(), "the handshake");
        let core = Exam::new(&rows(), GID, &service).expect("a core for a heap session");
        let arena = std::vec![0u8; core.arena_bytes()];
        let mut rig = Self {
            svc,
            far,
            hs,
            hf,
            now: 12,
            svc_heap,
            far_heap,
            core,
            arena,
            over: OverLink::new(),
        };
        rig.far
            .declare_subscriber(rig.hf, 1, KEYS[0])
            .expect("the peer declares");
        for _ in 0..3 {
            rig.step();
        }
        while rig.svc.next_notice().is_some() {}
        while rig.far.next_notice().is_some() {}
        rig
    }

    /// One round of both links, the service first so what it queued reaches the peer. Returns the bytes the service wrote.
    fn step(&mut self) -> usize {
        self.now += 1;
        let sent = self
            .svc
            .pump_with(self.hs, self.now, &mut self.svc_heap)
            .expect("pump the service")
            .sent_bytes;
        self.far
            .pump_with(self.hf, self.now, &mut self.far_heap)
            .expect("pump the peer");
        sent
    }

    fn held(&self, holder: usize) -> (usize, u32) {
        self.core.held(holder).expect("a declared holder")
    }

    fn held_line(&self, label: &str, holder: usize) -> String {
        let (samples, lost) = self.held(holder);
        format!("held {label} {} {samples} {lost}", HOLDERS[holder])
    }
}

fn the_exam() {
    let mut rig = Rig::open();
    let mut out: Vec<String> = Vec::new();
    out.push(format!(
        "config {} {} {}",
        rig.core.cell(),
        HOLDERS.len(),
        4
    ));

    // A publication of 3000 bytes does not fit one frame: `publish` refuses it, and `publish_large` sends it in fragments.
    let sequence = 1i64;
    let payload = pattern(sequence, LENGTH);
    let refused = rig
        .over
        .publish(
            &mut rig.core,
            &mut rig.svc,
            rig.hs,
            0,
            KEYS[0],
            sequence,
            1000 + sequence,
            &payload,
            &mut rig.arena,
        )
        .expect_err("publish refuses a payload above the frame");
    assert_eq!(
        refused,
        ServiceError::Link(LinkError::NeedsFragments),
        "publish keeps refusing"
    );
    let started = rig
        .over
        .publish_large(
            &mut rig.core,
            &mut rig.svc,
            rig.hs,
            0,
            KEYS[0],
            sequence,
            1000 + sequence,
            &payload,
            &mut rig.arena,
        )
        .expect("the first fragment is queued");
    assert!(
        started.is_none(),
        "the peer declared the key, so fragments wait"
    );
    let mut fragments = 0usize;
    let mut waiting = 0usize;
    let mut before_last: Vec<String> = Vec::new();
    // The first fragment leaves, and one is still to go. `settle` says waiting and leaves the run and the core as they
    // were, because only `advance` queues a fragment. A `settle` that dropped the run here would free the core with the
    // publication half sent.
    if rig.step() > 0 {
        let looked = rig
            .over
            .settle(&mut rig.core, &rig.svc, &mut rig.arena)
            .expect("settle");
        assert_eq!(
            looked,
            Settled::Waiting,
            "settle with fragments still to go"
        );
        assert!(!rig.over.is_idle(), "settle kept the run");
        let again = rig
            .over
            .publish_large(
                &mut rig.core,
                &mut rig.svc,
                rig.hs,
                0,
                KEYS[0],
                sequence + 100,
                1000 + sequence + 100,
                &payload,
                &mut rig.arena,
            )
            .expect_err("the core is still busy with the run");
        assert_eq!(class(again), "busy", "settle freed the core");
        fragments += 1;
    }
    let reached = 'run: {
        for _ in 0..BOUND {
            if rig.step() > 0 {
                fragments += 1;
            }
            match rig
                .over
                .advance(&mut rig.core, &mut rig.svc, rig.hs, &mut rig.arena)
                .expect("advance")
            {
                Settled::Waiting => {
                    waiting += 1;
                    // The last fragment may be queued and not yet flushed: no ring holds the sample yet.
                    before_last = (0..2).map(|h| rig.held_line("before-last", h)).collect();
                }
                Settled::Published { reached } => break 'run reached,
                other => panic!("advance settled as {other:?}"),
            }
        }
        panic!("the publication did not finish in {BOUND} rounds");
    };
    assert!(
        fragments >= 2,
        "the publication went out in {fragments} fragments"
    );
    out.push(format!("fragments k0 {fragments}"));
    out.push(format!("waiting k0 {waiting}"));
    out.extend(before_last);

    // The peer joined the message: one stored sample with the payload the core sent.
    for _ in 0..3 {
        rig.step();
    }
    let Some(Notice::SampleStored(stored)) = rig.far.next_notice() else {
        panic!("the peer did not join the publication");
    };
    let joined = stored.payload(&rig.far_heap).to_vec();
    assert_eq!(stored.sequence, sequence);
    assert_eq!(joined, payload, "the joined payload");
    out.push(format!(
        "peer k0 {} {} {}",
        stored.sequence,
        joined.len(),
        hex(&digest(&joined))
    ));

    // The local copies reached the holders with a subscribe row on the key, and no others.
    for (holder, name) in HOLDERS.iter().enumerate() {
        let mut taken = Vec::new();
        while let Some(item) = rig.core.take(holder).expect("a declared holder") {
            let Item::Sample(sample) = item else {
                panic!("an unexpected loss for holder {holder}")
            };
            taken.push((
                sample.subscription,
                sample.sequence,
                sample.payload(&rig.arena).to_vec(),
            ));
        }
        if holder < 2 {
            assert_eq!(taken.len(), 1, "holder {} took one sample", name);
            let (subscription, got, held) = &taken[0];
            assert_eq!(held, &payload, "the copy of holder {}", name);
            out.push(format!(
                "delivered k0 {} {subscription} {got} {} {}",
                name,
                held.len(),
                hex(&digest(held))
            ));
        } else {
            assert!(taken.is_empty(), "holder {} has no row on k0", name);
        }
    }
    out.push(format!("reached k0 {reached}"));
    out.push("ok a-large-publication-is-sent-in-fragments".into());
    out.push("ok the-peer-joins-what-the-core-sent".into());
    out.push("ok local-copies-wait-for-the-last-fragment".into());

    // The refusals. The call refuses an ungranted key and a payload above the cell while nothing waits, and a second
    // publication while fragments wait.
    let second = 2i64;
    let ungranted = rig
        .over
        .publish_large(
            &mut rig.core,
            &mut rig.svc,
            rig.hs,
            1,
            KEYS[0],
            second,
            1000 + second,
            &pattern(second, LENGTH),
            &mut rig.arena,
        )
        .expect_err("holder b has no row that publishes k0");
    let cell = rig.core.cell();
    let too_large = rig
        .over
        .publish_large(
            &mut rig.core,
            &mut rig.svc,
            rig.hs,
            0,
            KEYS[0],
            second,
            1000 + second,
            &pattern(second, cell + 1),
            &mut rig.arena,
        )
        .expect_err("a payload one byte over the cell");
    let again = pattern(second, LENGTH);
    rig.over
        .publish_large(
            &mut rig.core,
            &mut rig.svc,
            rig.hs,
            0,
            KEYS[0],
            second,
            1000 + second,
            &again,
            &mut rig.arena,
        )
        .expect("the second publication starts");
    // The first fragment leaves, so the link's send slot is free and the second is still to go. A second publication now
    // would restart the message from its first byte, and only the core's own check refuses it.
    let sent = rig.step();
    assert!(sent > 0, "the first fragment of the second run left");
    let busy = rig
        .over
        .publish_large(
            &mut rig.core,
            &mut rig.svc,
            rig.hs,
            0,
            KEYS[0],
            second + 1,
            1000 + second + 1,
            &again,
            &mut rig.arena,
        )
        .expect_err("a publication while fragments wait");
    out.push(format!("refused while-fragments-wait {}", class(busy)));
    out.push(format!("refused ungranted-key {}", class(ungranted)));
    out.push(format!(
        "refused payload-over-the-cell {}",
        class(too_large)
    ));
    out.extend((0..2).map(|h| rig.held_line("after-refusal", h)));
    out.push("ok the-call-refuses-what-publish-refuses".into());

    // The link closes with fragments still to send: the first fragment left, and `advance` finds the link closed.
    rig.svc.close(rig.hs, 0).expect("the link closes");
    let closed = rig
        .over
        .advance(&mut rig.core, &mut rig.svc, rig.hs, &mut rig.arena)
        .expect_err("advance on a closed link");
    // The run is gone and the core is free. The link's CLOSE still waits in its send slot, and `publish_large` checks the slot
    // first, as `publish` does, so the slot is flushed. A new publication is then refused for the closed link, and only a
    // core that kept its own flag would still say busy.
    assert!(rig.over.is_idle(), "the run was dropped");
    rig.svc
        .pump_with(rig.hs, rig.now + 1, &mut rig.svc_heap)
        .expect("the service flushes its CLOSE");
    assert!(!rig.svc.send_pending(), "the CLOSE left the send slot");
    let after = rig
        .over
        .publish_large(
            &mut rig.core,
            &mut rig.svc,
            rig.hs,
            0,
            KEYS[0],
            second + 2,
            1000 + second + 2,
            &again,
            &mut rig.arena,
        )
        .expect_err("a publication on a closed link");
    assert_eq!(class(after), "link-closed", "the core was left busy");
    // The whole run takes as many fragments as the first, because it carries the same number of bytes.
    out.push(format!("fragments closed {fragments}"));
    out.push(format!("refused link-closed-mid-run {}", class(closed)));
    out.extend((0..2).map(|h| rig.held_line("after-close", h)));
    out.push("ok a-closed-link-drops-the-waiting-copies".into());

    for text in out {
        line(&text);
    }
}

#[test]
fn the_service_send_exam() {
    the_exam();
}
