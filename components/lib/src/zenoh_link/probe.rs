//! Throwaway: what does the link do with the workload the service core has? Nothing here is kept.
use super::*;
use crate::zenoh_profile0::encode;
use crate::zenoh_profile0::session::{Config, Params, Role};
use std::cell::RefCell;
use std::collections::VecDeque;
use std::rc::Rc;
use std::vec::Vec;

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

fn cfg(zid: &'static [u8], cookie: &'static [u8], sn: u32) -> Config<'static> {
    Config { zid, lease_ms: 10_000, initial_sn: sn, cookie }
}

const KEYS: [&str; 3] = ["0/slime_demo/a", "0/slime_demo/b", "0/slime_demo/c"];

#[test]
fn probe_link_with_three_own_subscriptions() {
    // 5 slots: the listener declares up to 3 of its own and takes 2 of the peer's.
    type L = LinkOf<Io, 514, 1, 5, 129, 12, 8, 4>;
    let p = Params { local: 3, per_side: 2, events: 4, ..Params::DEMO };
    let q = Params { local: 2, per_side: 3, events: 4, ..Params::DEMO };
    let ab = Rc::new(RefCell::new(Pipe::default()));
    let ba = Rc::new(RefCell::new(Pipe::default()));
    let mut a = L::with_params(Io { rx: ba.clone(), tx: ab.clone() }, Role::Connector, &cfg(&[0xa1; 8], b"", 9000), q, 1).expect("connector");
    let mut b = L::with_params(Io { rx: ab.clone(), tx: ba.clone() }, Role::Listener, &cfg(&[0xb2; 8], &[0xc0; 32], 7000), p, 1).expect("listener");
    let (ha, hb) = (a.handle(), b.handle());
    a.open(ha, 0).expect("open");
    for t in 1..=12u64 {
        a.pump(ha, t).expect("pump a");
        b.pump(hb, t).expect("pump b");
        if a.is_open() && b.is_open() {
            break;
        }
    }
    println!("PROBE open a={} b={}", a.is_open(), b.is_open());
    // The listener declares three subscriptions through the link, one batch at a time.
    for (i, key) in KEYS.iter().enumerate() {
        match b.declare_subscriber(hb, (i + 1) as u32, key) {
            Ok(()) => println!("PROBE declare {} queued", i + 1),
            Err(e) => println!("PROBE declare {} refused: {e:?}", i + 1),
        }
        // does a second declaration need a pump in between?
        let second = b.declare_subscriber(hb, 99, "0/slime_demo/zz");
        println!("PROBE   immediately again -> {second:?}");
        for t in 20..30u64 {
            b.pump(hb, t + i as u64 * 10).expect("pump b");
            a.pump(ha, t + i as u64 * 10).expect("pump a");
        }
    }
    let mut seen = Vec::new();
    while let Some(n) = a.next_notice() {
        seen.push(format!("{n:?}"));
    }
    println!("PROBE a notices: {}", seen.join(" | "));
    // the connector takes the declarations; now it publishes to each key and the listener's notices show
    println!("PROBE a sees peer subscriber id: {:?}", a.session().peer_subscriber_id());
    for (i, key) in KEYS.iter().enumerate() {
        let att = encode::attachment(i as i64, 1000, &[0xe0; 16]).expect("attachment");
        println!("PROBE publish {} -> {:?}", i, a.publish(ha, key, &att, &[i as u8, 2, 3]));
        for t in 100..110u64 {
            a.pump(ha, t + i as u64 * 20).expect("pump a");
            b.pump(hb, t + i as u64 * 20).expect("pump b");
        }
    }
    let mut got = Vec::new();
    while let Some(n) = b.next_notice() {
        got.push(format!("{n:?}"));
    }
    println!("PROBE b notices: {}", got.join(" | "));
}

#[test]
fn probe_stack_use() {
    type L = LinkOf<Io, 514, 1, 5, 129, 12, 8, 4>;
    println!("PROBE size_of link {}", core::mem::size_of::<L>());
    println!("PROBE size_of session {}", core::mem::size_of::<crate::zenoh_profile0::session::SessionOf<1, 5, 129, 4>>());
    println!("PROBE size_of notice {}", core::mem::size_of::<Notice<12>>());
}
