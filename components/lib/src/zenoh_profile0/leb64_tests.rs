//! Host tests for the 64-bit time of a Put.
//!
//! The writer is driven through `history_response`, whose put carries the stamp, and the decoders through a forwarded Put.
//! `ZENOH_RMW_LEB64_WRITES` holds one `label value` per line and `ZENOH_RMW_LEB64_READS` one `label batch` per line, the batch
//! in hex. The `[zenoh-exam] leb64` lines are what `scripts/lib/zenoh_rmw_leb64_exam.py` judges.

use super::encode::{FrameEncoder, HistorySample};
use super::graph::decode_graph_batch;
use super::{Bounds, MAX_BATCH_BYTES, decode_batch_client};
use std::string::String;
use std::vec::Vec;

const RESPONDER: [u8; 4] = [0x51, 0xae, 0x52, 0x9a];

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut out = String::new();
    for byte in bytes {
        write!(out, "{byte:02x}").expect("a string takes the digits");
    }
    out
}

fn unhex(text: &str) -> Vec<u8> {
    assert!(text.len().is_multiple_of(2), "an odd number of hex digits");
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).expect("hex digits"))
        .collect()
}

fn line(text: &str) {
    std::println!("[zenoh-exam] leb64 {text}");
}

fn rows(name: &str) -> Vec<(String, String)> {
    let record = std::env::var(name).unwrap_or_default();
    record
        .lines()
        .filter(|row| !row.is_empty())
        .map(|row| {
            let (label, rest) = row.split_once(' ').expect("a label and a field");
            (label.into(), rest.into())
        })
        .collect()
}

fn sample(stamp: u64) -> HistorySample<'static> {
    HistorySample {
        key: "0/topic",
        zid: &RESPONDER,
        entity: 3,
        stamp,
        stamp_zid: &RESPONDER,
        source_entity: 4,
        source_sequence: 6,
        sequence: 7,
        timestamp: 8,
        gid: &[1; 16],
        payload: &[0, 1, 0, 0],
    }
}

#[test]
fn the_leb64_exam() {
    let writes = rows("ZENOH_RMW_LEB64_WRITES");
    let reads = rows("ZENOH_RMW_LEB64_READS");
    if writes.is_empty() || reads.is_empty() {
        return;
    }
    for (label, value) in &writes {
        let stamp: u64 = value.parse().expect("a 64-bit value");
        let mut out = [0u8; MAX_BATCH_BYTES];
        let mut frame = FrameEncoder::new(&mut out, 1).expect("a frame");
        frame
            .history_response(1, &sample(stamp))
            .expect("a history response");
        let length = frame.finish().expect("a finished frame");
        line(&std::format!("wrote {label} {}", hex(&out[..length])));
    }
    for decoder in ["client", "graph"] {
        for (label, batch) in &reads {
            let batch = unhex(batch);
            let got = match decoder {
                "client" => decode_batch_client(&batch, &Bounds::DEMO, false).map(|_| ()),
                _ => decode_graph_batch(&batch, &Bounds::DEMO).map(|_| ()),
            };
            let verdict = match got {
                Ok(()) => "accepted",
                Err(refusal) => refusal.name(),
            };
            line(&std::format!("read {decoder} {label} {verdict}"));
        }
    }
}
