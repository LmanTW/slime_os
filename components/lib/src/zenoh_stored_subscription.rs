//! The stored subscription exam: a session that reassembles fragments reports a joined Put as a stored sample that names
//! the subscription that matched. The test declares two subscriptions on ids that are not their position, sends a Put in
//! fragments for each key, once with the key in full and once by an alias the peer declared, and prints one
//! `[zenoh-exam] storedsub ...` line for each thing it did. `scripts/lib/zenoh_stored_subscription_exam.py` owns what those
//! lines must be: it writes each payload from a seed, and compares what the session stored by length and digest.

use crate::zenoh_profile0::encode;
use crate::zenoh_profile0::fragment::tests as codec;
use crate::zenoh_profile0::limits::HEAP;
use crate::zenoh_profile0::session::{Config, Event, Params, Role, SessionError, SessionOf};
use boot_contracts::sha256::digest;
use std::string::String;
use std::vec::Vec;

/// Four aliases, and four subscribers of the peer's and two of ours in six slots, as `Params` below declares.
type Heap = SessionOf<4, 6, 129, 4, 1>;

const KEY_A: &str = "0/slime_stored/a";
const KEY_B: &str = "0/slime_stored/b";
const KEY_NONE: &str = "0/slime_stored/none";
/// The ids the test declares. Neither is 1 or 2, so a session that reports a position or a constant is not mistaken for one
/// that reports the subscription.
const ID_A: u32 = 7;
const ID_B: u32 = 9;
const LENGTH: usize = 3000;
const BATCH: usize = 2048;

fn line(text: &str) {
    println!("[zenoh-exam] storedsub {text}");
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// The payload of a Put: no two seeds share a prefix, so a join that keeps the wrong bytes shows. The judge writes the same
/// bytes from the same rule.
fn pattern(seed: i64, length: usize) -> Vec<u8> {
    (0..length)
        .map(|index| ((seed as usize * 37 + index * 11) % 251) as u8)
        .collect()
}

/// A PUSH with a Put: `header` is 0x7d for a key in full and 0x5d for an alias the peer declared.
fn put(header: u8, scope: u32, key: Option<&str>, sequence: i64, payload: &[u8]) -> Vec<u8> {
    let mut out = std::vec![header];
    out.extend(codec::leb(u64::from(scope)));
    if let Some(key) = key {
        out.extend(codec::leb(key.len() as u64));
        out.extend(key.as_bytes());
    }
    out.extend([0x81, 0x43, 33]);
    out.extend(encode::attachment(sequence, 1000 + sequence, &codec::GID).expect("attachment"));
    out.extend(codec::leb(payload.len() as u64));
    out.extend(payload);
    out
}

fn frame(sn: u32, messages: &[Vec<u8>]) -> Vec<u8> {
    let mut out = std::vec![0x25];
    out.extend(codec::leb(u64::from(sn)));
    for message in messages {
        out.extend(message);
    }
    out
}

fn declare_alias(id: u32, key: &str) -> Vec<u8> {
    let mut out = std::vec![0x1e, 0x20];
    out.extend(codec::leb(u64::from(id)));
    out.push(0);
    out.extend(codec::leb(key.len() as u64));
    out.extend(key.as_bytes());
    out
}

fn class(error: &SessionError) -> String {
    match error {
        SessionError::Decode(refusal) => refusal.name().into(),
        SessionError::Fragment(error) => error.class().into(),
        SessionError::UndeclaredKey => "undeclared-key".into(),
        other => std::format!("{other:?}"),
    }
}

/// What the receiver reported for one Put sent in fragments: how many fragments it took, and either the stored sample
/// or the class that refused it.
struct Run {
    fragments: usize,
    stored: Vec<(u32, i64, Vec<u8>)>,
    refused: Option<String>,
}

struct Pair {
    receiver: Heap,
    cell: Vec<u8>,
    now: u64,
}

impl Pair {
    /// A connector and a listener over the `heap` limits, open, with the listener's two subscriptions declared. The listener
    /// is the receiver under test.
    fn open() -> Self {
        // `from_limits` lets a side declare one subscription. The exam declares two.
        let params = Params {
            local: 2,
            ..Params::from_limits(&HEAP)
        };
        let mut sender = Heap::with_params(
            Role::Connector,
            &Config {
                zid: &[0xa1; 8],
                lease_ms: 4_000_000_000,
                initial_sn: 100,
                cookie: &[],
            },
            params,
        )
        .expect("connector");
        let cookie = [0xc0u8; 8];
        let mut receiver = Heap::with_params(
            Role::Listener,
            &Config {
                zid: &[0xb2; 8],
                lease_ms: 4_000_000_000,
                initial_sn: 200,
                cookie: &cookie,
            },
            params,
        )
        .expect("listener");
        let mut out = std::vec![0u8; BATCH + 64];
        let syn = sender
            .connect(0, &mut out)
            .expect("connect")
            .batch(&out)
            .to_vec();
        let ack = receiver
            .on_batch(&syn, 1, &mut out)
            .expect("init syn")
            .batch(&out)
            .to_vec();
        let open_syn = sender
            .on_batch(&ack, 2, &mut out)
            .expect("init ack")
            .batch(&out)
            .to_vec();
        let open_ack = receiver
            .on_batch(&open_syn, 3, &mut out)
            .expect("open syn")
            .batch(&out)
            .to_vec();
        sender.on_batch(&open_ack, 4, &mut out).expect("open ack");
        let mut pair = Self {
            cell: std::vec![0u8; params.message_limit],
            receiver,
            now: 5,
        };
        for (id, key) in [(ID_A, KEY_A), (ID_B, KEY_B)] {
            pair.receiver
                .send_declare_subscriber(id, key, &mut out)
                .expect("declare a subscription");
        }
        pair
    }

    fn next_sn(&self) -> u32 {
        self.receiver.expected_rx_sn()
    }

    fn deliver(&mut self, body: &[u8]) -> Result<Vec<(u32, i64, Vec<u8>)>, SessionError> {
        let mut out = std::vec![0u8; BATCH + 64];
        self.now += 1;
        let outcome = self
            .receiver
            .on_batch_with(body, self.now, &mut out, &mut self.cell)?;
        let mut stored = Vec::new();
        for event in outcome.events.iter() {
            if let Event::SampleStored {
                subscription,
                sequence,
                offset,
                len,
                ..
            } = *event
            {
                let payload = self.cell.get(offset..offset + len).unwrap_or(&[]).to_vec();
                stored.push((subscription, sequence, payload));
            }
        }
        Ok(stored)
    }

    /// The peer declares its alias `id` for `key`, as a stock peer does.
    fn alias(&mut self, id: u32, key: &str) {
        let sn = self.next_sn();
        self.deliver(&frame(sn, &[declare_alias(id, key)]))
            .expect("the alias is declared");
    }

    /// Sends `message` in fragments, one batch each, and reports what the receiver did.
    fn send(&mut self, message: &[u8]) -> Run {
        let bodies = codec::split(message, BATCH, self.next_sn());
        let mut stored = Vec::new();
        for body in &bodies {
            match self.deliver(body) {
                Ok(found) => stored.extend(found),
                Err(error) => {
                    return Run {
                        fragments: bodies.len(),
                        stored,
                        refused: Some(class(&error)),
                    };
                }
            }
        }
        Run {
            fragments: bodies.len(),
            stored,
            refused: None,
        }
    }
}

fn the_exam() {
    let mut pair = Pair::open();
    line(&std::format!("declared a {ID_A}"));
    line(&std::format!("declared b {ID_B}"));
    // The alias of each key is declared once. The alias `1` stands for `a`, `2` for `b`, and `3` for a key nobody subscribed.
    pair.alias(1, KEY_A);
    pair.alias(2, KEY_B);
    pair.alias(3, KEY_NONE);
    let mut sequence = 0;
    for (path, header) in [("full", 0x7du8), ("aliased", 0x5d)] {
        for (name, key, alias, id) in [("a", KEY_A, 1, ID_A), ("b", KEY_B, 2, ID_B)] {
            sequence += 1;
            let payload = pattern(sequence, LENGTH);
            let message = if header == 0x7d {
                put(header, 0, Some(key), sequence, &payload)
            } else {
                put(header, alias, None, sequence, &payload)
            };
            let run = pair.send(&message);
            line(&std::format!("fragments {path} {name} {}", run.fragments));
            assert_eq!(run.refused, None, "the Put for {name} on the {path} path");
            assert_eq!(
                run.stored.len(),
                1,
                "one stored sample for {name} on the {path} path"
            );
            let (subscription, got, held) = &run.stored[0];
            assert_eq!(*got, sequence);
            assert_eq!(held, &payload, "the joined payload");
            // The id the session reports is the one the test declared. The assertion states what the judge compares.
            assert_eq!(
                *subscription, id,
                "the subscription for {name} on the {path} path"
            );
            line(&std::format!(
                "stored {path} {name} {subscription} {got} {} {}",
                held.len(),
                hex(&digest(held))
            ));
        }
    }
    line("ok a-joined-sample-names-its-subscription");
    line("ok an-aliased-joined-sample-names-its-subscription");
    let mut leftover = 0;
    for (path, header, scope, key) in [
        ("full", 0x7du8, 0, Some(KEY_NONE)),
        ("aliased", 0x5d, 3, None),
    ] {
        sequence += 1;
        let message = put(header, scope, key, sequence, &pattern(sequence, LENGTH));
        let run = pair.send(&message);
        let refused = run.refused.expect("a Put for an undeclared key is refused");
        line(&std::format!("refused {path} undeclared-key {refused}"));
        leftover += run.stored.len() + usize::from(pair.receiver.reassembling());
    }
    line(&std::format!("leftover {leftover}"));
    line("ok a-joined-sample-for-an-undeclared-key-stores-nothing");
}

#[test]
fn the_stored_subscription_exam() {
    the_exam();
}
