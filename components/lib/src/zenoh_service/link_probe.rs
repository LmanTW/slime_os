//! Throwaway: the service core over a scripted byte stream.
use super::exam::{params, rows, Exam, GID, KEYS};
use super::over_link::Settled;
use super::{Core, ServiceError};
use crate::zenoh_link::{ByteLink, LinkError, LinkOf};
use crate::zenoh_profile0::session::{Config, Params, Role};
use std::cell::RefCell;
use std::collections::VecDeque;
use std::rc::Rc;

#[derive(Default)]
struct Pipe {
    bytes: VecDeque<u8>,
}
struct Io {
    rx: Rc<RefCell<Pipe>>,
    tx: Rc<RefCell<Pipe>>,
}
impl ByteLink for Io {
    fn send(&mut self, buf: &[u8]) -> Result<usize, LinkError> {
        self.tx.borrow_mut().bytes.extend(buf.iter());
        Ok(buf.len())
    }
    fn recv(&mut self, buf: &mut [u8]) -> Result<usize, LinkError> {
        let mut pipe = self.rx.borrow_mut();
        let mut n = 0;
        while n < buf.len() {
            match pipe.bytes.pop_front() {
                Some(b) => {
                    buf[n] = b;
                    n += 1;
                }
                None => break,
            }
        }
        Ok(n)
    }
    fn eof(&self) -> bool {
        false
    }
}

// The service's link: 5 slots (3 own + the peer's 2), 12-byte payload, 8 notices.
type Svc = LinkOf<Io, 514, 1, 5, 129, 12, 8, 4>;
// The peer's link: it takes 3 of the service's and declares 2 of its own.
type Far = LinkOf<Io, 514, 1, 5, 129, 12, 8, 4>;

fn cfg(zid: &'static [u8], cookie: &'static [u8], sn: u32) -> Config<'static> {
    Config { zid, lease_ms: 10_000, initial_sn: sn, cookie }
}

pub fn pair() -> (Svc, Far, crate::zenoh_link::LinkHandle, crate::zenoh_link::LinkHandle) {
    let ab = Rc::new(RefCell::new(Pipe::default()));
    let ba = Rc::new(RefCell::new(Pipe::default()));
    let service_params = params();
    let peer_params = Params { local: 2, per_side: 3, ..params() };
    let mut svc = Svc::with_params(Io { rx: ab.clone(), tx: ba.clone() }, Role::Listener, &cfg(&[0xb2; 8], &[0xc0; 32], 7000), service_params, 1).expect("service");
    let mut far = Far::with_params(Io { rx: ba, tx: ab }, Role::Connector, &cfg(&[0xa1; 8], b"", 9000), peer_params, 1).expect("peer");
    let (hs, hf) = (svc.handle(), far.handle());
    far.open(hf, 0).expect("open");
    for t in 1..=12u64 {
        far.pump(hf, t).expect("pump far");
        svc.pump(hs, t).expect("pump svc");
        if far.is_open() && svc.is_open() {
            break;
        }
    }
    assert!(far.is_open() && svc.is_open());
    (svc, far, hs, hf)
}

fn declare_all(core: &mut Exam<'_>, svc: &mut Svc, far: &mut Far, hs: crate::zenoh_link::LinkHandle, hf: crate::zenoh_link::LinkHandle, now: &mut u64) {
    while core.declare_next_over(svc, hs).expect("queues") {
        *now += 1;
        svc.pump(hs, *now).expect("pump svc");
        far.pump(hf, *now).expect("pump far");
        core.settle(svc).expect("settle");
    }
}

/// The peer declares k1 and k3 so the service may send to them.
fn peer_declares(svc: &mut Svc, far: &mut Far, hs: crate::zenoh_link::LinkHandle, hf: crate::zenoh_link::LinkHandle, now: &mut u64) {
    for (id, key) in [(1u32, KEYS[0]), (2, KEYS[2])] {
        far.declare_subscriber(hf, id, key).expect("peer declares");
        for _ in 0..3 {
            *now += 1;
            far.pump(hf, *now).expect("pump far");
            svc.pump(hs, *now).expect("pump svc");
        }
    }
    while svc.next_notice().is_some() {}
}

#[test]
fn probe_publish_over_a_link() {
    let (mut svc, mut far, hs, hf) = pair();
    let mut core = Exam::new(&rows(), GID, &params()).expect("grants");
    let mut now = 20u64;
    declare_all(&mut core, &mut svc, &mut far, hs, hf, &mut now);
    println!("PROBE declared {}", core.declared());
    // 1. before the peer declares k1: not subscribed, delivered at once
    let r = core.publish_over(&mut svc, hs, 0, KEYS[0], 99, 1099, &[99, 2, 3]);
    println!("PROBE 1 publish before peer declares -> {r:?}; a holds {:?} b holds {:?}", core.held(0), core.held(1));
    peer_declares(&mut svc, &mut far, hs, hf, &mut now);
    // 2. after: queued, nothing delivered yet
    let r = core.publish_over(&mut svc, hs, 0, KEYS[0], 100, 1100, &[100, 2, 3]);
    println!("PROBE 2 publish after peer declares -> {r:?}; a holds {:?} (should be unchanged) ", core.held(0));
    // 3. a second publish while one waits
    let r2 = core.publish_over(&mut svc, hs, 1, KEYS[2], 101, 1101, &[101, 2, 3]);
    println!("PROBE 3 second publish while the first waits -> {r2:?}");
    println!("PROBE   settle before pump -> {:?}", core.settle(&svc));
    now += 1;
    svc.pump(hs, now).expect("pump svc");
    far.pump(hf, now).expect("pump far");
    println!("PROBE 4 settle after pump -> {:?}; a holds {:?} b holds {:?}", core.settle(&svc), core.held(0), core.held(1));
    let mut got = 0;
    while far.next_notice().is_some() { got += 1; }
    println!("PROBE   far saw {got} notices");
}

// A stream that accepts every byte the link offers, and fails on the next read once armed.
struct FailAfterSend {
    inner: Io,
    armed: Rc<RefCell<bool>>,
    sent_since_armed: bool,
}
impl ByteLink for FailAfterSend {
    fn send(&mut self, buf: &[u8]) -> Result<usize, LinkError> {
        if *self.armed.borrow() {
            self.sent_since_armed = true;
        }
        self.inner.send(buf)
    }
    fn recv(&mut self, buf: &mut [u8]) -> Result<usize, LinkError> {
        if self.sent_since_armed {
            return Err(LinkError::Reset);
        }
        self.inner.recv(buf)
    }
    fn eof(&self) -> bool {
        false
    }
}

#[test]
fn probe_stream_that_accepts_then_fails() {
    type FSvc = LinkOf<FailAfterSend, 514, 1, 5, 129, 12, 8, 4>;
    let ab = Rc::new(RefCell::new(Pipe::default()));
    let ba = Rc::new(RefCell::new(Pipe::default()));
    let armed = Rc::new(RefCell::new(false));
    let peer_params = Params { local: 2, per_side: 3, ..params() };
    let mut svc = FSvc::with_params(
        FailAfterSend { inner: Io { rx: ab.clone(), tx: ba.clone() }, armed: armed.clone(), sent_since_armed: false },
        Role::Listener,
        &cfg(&[0xb2; 8], &[0xc0; 32], 7000),
        params(),
        1,
    )
    .expect("service");
    let mut far = Far::with_params(Io { rx: ba, tx: ab }, Role::Connector, &cfg(&[0xa1; 8], b"", 9000), peer_params, 1).expect("peer");
    let (hs, hf) = (svc.handle(), far.handle());
    far.open(hf, 0).expect("open");
    let mut now = 0u64;
    for _ in 0..12 {
        now += 1;
        far.pump(hf, now).ok();
        svc.pump(hs, now).ok();
        if far.is_open() && svc.is_open() {
            break;
        }
    }
    assert!(svc.is_open() && far.is_open());
    // declare through the service's link, then let the peer declare k1 so a publication is sent
    let mut core = Exam::new(&rows(), GID, &params()).expect("grants");
    while core.declare_next_over(&mut svc, hs).expect("queues") {
        now += 1;
        svc.pump(hs, now).expect("pump svc");
        far.pump(hf, now).expect("pump far");
        core.settle(&svc).expect("settle");
    }
    far.declare_subscriber(hf, 1, KEYS[0]).expect("peer declares");
    for _ in 0..3 {
        now += 1;
        far.pump(hf, now).expect("pump far");
        svc.pump(hs, now).expect("pump svc");
    }
    while svc.next_notice().is_some() {}
    // arm the failure, then publish
    *armed.borrow_mut() = true;
    let queued = core.publish_over(&mut svc, hs, 0, KEYS[0], 100, 1100, &[100, 2, 3]);
    println!("PROBE publish -> {queued:?}; a holds {:?}", core.held(0));
    now += 1;
    let pumped = svc.pump(hs, now);
    println!("PROBE pump -> {pumped:?}; link closed={}", svc.is_closed());
    let settled = core.settle(&svc);
    println!("PROBE settle -> {settled:?}; a holds {:?} b holds {:?}", core.held(0), core.held(1));
    let peer_got = { let mut n = 0; while let Some(x) = far.next_notice() { if matches!(x, crate::zenoh_link::Notice::SampleDelivered(_)) { n += 1; } } n };
    now += 1;
    far.pump(hf, now).ok();
    let mut peer_got2 = 0;
    while let Some(x) = far.next_notice() { if matches!(x, crate::zenoh_link::Notice::SampleDelivered(_)) { peer_got2 += 1; } }
    println!("PROBE the peer received {} samples", peer_got + peer_got2);
}

fn put_to_service(far: &mut Far, hf: crate::zenoh_link::LinkHandle, key: &str, sequence: i64) -> Result<(), crate::zenoh_link::Error> {
    let att = crate::zenoh_profile0::encode::attachment(sequence, 2000 + sequence, &GID).expect("attachment");
    far.publish(hf, key, &att, &[sequence as u8, 2, 3])
}

#[test]
fn probe_receive_and_queue() {
    let (mut svc, mut far, hs, hf) = pair();
    let mut core = Exam::new(&rows(), GID, &params()).expect("grants");
    let mut now = 20u64;
    declare_all(&mut core, &mut svc, &mut far, hs, hf, &mut now);
    // the peer sends one Put on k1 and one on k2: k1 reaches a and b, k2 reaches a and c
    for (key, seq) in [(KEYS[0], 10i64), (KEYS[1], 11)] {
        put_to_service(&mut far, hf, key, seq).expect("peer queues");
        for _ in 0..3 {
            now += 1;
            far.pump(hf, now).expect("pump far");
            svc.pump(hs, now).expect("pump svc");
        }
    }
    let routed = core.drain_notices(&mut svc);
    println!("PROBE routed {routed}; a={:?} b={:?} c={:?}", core.held(0), core.held(1), core.held(2));
    let Some(super::Item::Sample(first)) = core.take(0).unwrap() else { panic!("a sample") };
    let Some(super::Item::Sample(second)) = core.take(0).unwrap() else { panic!("a sample") };
    println!("PROBE a took (sub {}, seq {}) then (sub {}, seq {})", first.subscription, first.sequence, second.subscription, second.sequence);
    // now flood: the peer sends 20 Puts on k1 and the service does NOT drain notices, to see the queue stall
    let mut queued = 0;
    for seq in 100..120i64 {
        if put_to_service(&mut far, hf, KEYS[0], seq).is_ok() {
            queued += 1;
        }
        for _ in 0..2 {
            now += 1;
            far.pump(hf, now).ok();
            svc.pump(hs, now).ok();
        }
    }
    println!("PROBE flood: peer queued {queued}; service notices queued {}", svc.notices_queued());
    let routed = core.drain_notices(&mut svc);
    println!("PROBE then drained {routed}; a holds {:?}", core.held(0));
    for _ in 0..20 {
        now += 1;
        far.pump(hf, now).ok();
        svc.pump(hs, now).ok();
        core.drain_notices(&mut svc);
    }
    println!("PROBE after catching up: a holds {:?}  (ring has 4 slots)", core.held(0));
}
