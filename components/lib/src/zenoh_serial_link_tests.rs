// Host test for the serial adapter. Each `[zenoh-exam] zlink` line is printed after its assertions passed, and
// `scripts/lib/zenoh_serial_link_exam.py` judges them against `scripts/lib/zserial_wire.py`.

use crate::zenoh_link::Link;
use crate::zenoh_profile0::session::{Config, Role};
use crate::zenoh_serial::decode;
use std::collections::VecDeque;
use std::string::String;
use std::vec::Vec;

fn line(text: &str) {
    println!("[zenoh-exam] zlink {text}");
}

fn hex(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return String::from("-");
    }
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// The data of each batch: `scripts/lib/zenoh_serial_link_exam.py` calls it `payload`.
fn payload(length: usize) -> Vec<u8> {
    (0..length).map(|index| ((index * 37 + 5) % 256) as u8).collect()
}

fn framed(data: &[u8]) -> Vec<u8> {
    let mut out = [0u8; MAX_WIRE];
    let length = encode(data, &mut out).expect("frame");
    out[..length].to_vec()
}

/// A batch behind its 2-byte length, as the link writes it.
fn with_length(batch: &[u8]) -> Vec<u8> {
    let mut stream = (batch.len() as u16).to_le_bytes().to_vec();
    stream.extend_from_slice(batch);
    stream
}

/// How a scripted device behaves for one run.
#[derive(Clone, Copy, PartialEq)]
enum Fault {
    None,
    WriteNoDevice,
    WriteError,
    WriteBadReply,
    ReadNoDevice,
    ReadError,
    ReadBadReply,
}

/// Wraps a link's stream and records every byte the link hands to `send`.
struct Tap<L: ByteLink> {
    inner: L,
    sent: Vec<u8>,
}

impl<L: ByteLink> ByteLink for Tap<L> {
    fn send(&mut self, buf: &[u8]) -> Result<usize, LinkError> {
        let took = self.inner.send(buf)?;
        self.sent.extend_from_slice(&buf[..took]);
        Ok(took)
    }

    fn recv(&mut self, buf: &mut [u8]) -> Result<usize, LinkError> {
        self.inner.recv(buf)
    }

    fn eof(&self) -> bool {
        self.inner.eof()
    }
}

struct Scripted {
    /// Every byte a write took, in order.
    written: Vec<u8>,
    /// The bytes the next reads return.
    ready: VecDeque<u8>,
    /// The most bytes one write takes.
    take: usize,
    /// The most bytes one read returns.
    reads: usize,
    fault: Fault,
}

impl Scripted {
    fn new(take: usize, reads: usize, fault: Fault) -> Self {
        Self { written: Vec::new(), ready: VecDeque::new(), take, reads, fault }
    }
}

impl Device for Scripted {
    fn write(&mut self, bytes: &[u8]) -> Result<usize, DeviceError> {
        match self.fault {
            Fault::WriteNoDevice => return Err(DeviceError::NoDevice),
            Fault::WriteError => return Err(DeviceError::Fault),
            Fault::WriteBadReply => return Err(DeviceError::BadReply),
            _ => {}
        }
        let count = bytes.len().min(self.take);
        self.written.extend_from_slice(&bytes[..count]);
        Ok(count)
    }

    fn read(&mut self, out: &mut [u8]) -> Result<usize, DeviceError> {
        match self.fault {
            Fault::ReadNoDevice => return Err(DeviceError::NoDevice),
            Fault::ReadError => return Err(DeviceError::Fault),
            Fault::ReadBadReply => return Err(DeviceError::BadReply),
            _ => {}
        }
        let count = out.len().min(self.reads).min(self.ready.len());
        for slot in out.iter_mut().take(count) {
            *slot = self.ready.pop_front().expect("ready");
        }
        Ok(count)
    }
}

/// The ways the link's stream arrives, and how many bytes the device takes in one write.
const MODES: [(&str, usize, bool); 3] = [("whole-52", 52, false), ("whole-7", 7, false), ("bytewise-52", 52, true)];

/// Runs one batch through the adapter in a mode and returns the bytes the device saw.
fn run_send(batch: &[u8], take: usize, bytewise: bool) -> Vec<u8> {
    let mut link = SerialLink::new(Scripted::new(take, READ_MAX, Fault::None));
    let stream = with_length(batch);
    let mut at = 0;
    while at < stream.len() {
        let end = if bytewise { at + 1 } else { stream.len() };
        let took = link.send(&stream[at..end]).expect("send");
        at += took;
        // The link calls `recv` on every pump, which writes what a short device write left.
        let mut sink = [0u8; 4];
        let _ = link.recv(&mut sink).expect("recv");
        if took == 0 && !link.write_pending() {
            panic!("the adapter took no byte and holds no frame");
        }
    }
    while link.write_pending() {
        let mut sink = [0u8; 4];
        let before = link.device().written.len();
        let _ = link.recv(&mut sink).expect("recv");
        assert!(link.device().written.len() > before, "the device stalled");
    }
    link.device().written.clone()
}

/// Feeds `stream` through the adapter, `reads` bytes per device read, and returns the link's stream, the drops and the batches.
fn run_recv(stream: &[u8], reads: usize) -> (Vec<u8>, u32, usize) {
    let mut link = SerialLink::new(Scripted::new(52, reads, Fault::None));
    link.device_mut().ready.extend(stream.iter().copied());
    let mut out = Vec::new();
    let mut batches = 0;
    let mut idle = 0;
    // The link reads in chunks of 64 bytes and treats `Ok(0)` as would-block.
    while idle < 2 {
        let mut chunk = [0u8; 64];
        let got = link.recv(&mut chunk).expect("recv");
        if got == 0 {
            idle += 1;
            continue;
        }
        idle = 0;
        out.extend_from_slice(&chunk[..got]);
    }
    // Count the batches by walking the length prefixes.
    let mut at = 0;
    while at + 2 <= out.len() {
        let length = usize::from(u16::from_le_bytes([out[at], out[at + 1]]));
        at += 2 + length;
        batches += 1;
    }
    (out, link.dropped(), batches)
}

fn stream_bytes(name: &str) -> Vec<u8> {
    let good = framed(&[0x11, 0x22, 0x00, 0x33]);
    let other = framed(&[0x00, 0x11, 0x00]);
    let mut bad_crc = good.clone();
    let at = bad_crc.len() - 2;
    bad_crc[at] ^= 0x01;
    let largest = framed(&payload(MAX_DATA));
    match name {
        "one-frame" => good,
        "two-in-one-read" => [good, other].concat(),
        "bad-crc-then-good" => [bad_crc, good].concat(),
        "garbage-then-frame" => [std::vec![0x07, 0x07, 0x00], good].concat(),
        "overrun-then-frame" => [std::vec![1u8; 1600], std::vec![0u8], good].concat(),
        "largest-frame" => largest,
        "largest-then-small" => [largest, good].concat(),
        "empty-frame-then-good" => [framed(&[]), good].concat(),
        other => panic!("unknown stream {other}"),
    }
}

const STREAMS: [&str; 8] = [
    "one-frame",
    "two-in-one-read",
    "bad-crc-then-good",
    "garbage-then-frame",
    "overrun-then-frame",
    "largest-frame",
    "largest-then-small",
    "empty-frame-then-good",
];

const BATCHES: [(&str, usize); 7] = [("b1", 1), ("b51", 51), ("b52", 52), ("b53", 53), ("b160", 160), ("b512", 512), ("b1500", 1500)];

fn failing(fault: Fault, write: bool) -> bool {
    let mut link = SerialLink::new(Scripted::new(52, READ_MAX, fault));
    let result = if write {
        link.send(&with_length(&[1, 2, 3])).map(|_| 0)
    } else {
        let mut buf = [0u8; 8];
        link.recv(&mut buf)
    };
    matches!(result, Err(LinkError::Reset))
}

#[test]
fn the_link_exam() {
    for (name, length) in BATCHES {
        let batch = payload(length);
        let expected = framed(&batch);
        for (mode, take, bytewise) in MODES {
            let seen = run_send(&batch, take, bytewise);
            assert_eq!(seen, expected, "send {name} {mode}");
            line(&format!("send {name} {mode} {}", hex(&seen)));
        }
    }

    for name in STREAMS {
        let stream = stream_bytes(name);
        for reads in [1, 48] {
            let (link, dropped, batches) = run_recv(&stream, reads);
            line(&format!("recv {name} {reads} {batches} {dropped} {}", hex(&link)));
        }
    }

    // A write the device takes in part: it takes 7 bytes at a time and the frame comes out whole.
    let batch = payload(53);
    let seen = run_send(&batch, 7, false);
    assert_eq!(seen, framed(&batch));
    line(&format!("device write-timeout-partial {}", hex(&seen)));

    for (name, fault, write) in [
        ("write-no-device", Fault::WriteNoDevice, true),
        ("write-device-error", Fault::WriteError, true),
        ("write-bad-reply", Fault::WriteBadReply, true),
        ("read-no-device", Fault::ReadNoDevice, false),
        ("read-device-error", Fault::ReadError, false),
        ("read-bad-reply", Fault::ReadBadReply, false),
    ] {
        assert!(failing(fault, write), "{name} did not reset the link");
        line(&format!("device {name} err reset"));
    }
    let mut idle = SerialLink::new(Scripted::new(52, READ_MAX, Fault::None));
    let mut buf = [0u8; 8];
    assert_eq!(idle.recv(&mut buf), Ok(0));
    line("device read-empty ok 0");
    assert!(!idle.eof());
    line("device eof false");

    for (name, prefix) in [("prefix-over-1500", 1501u16), ("prefix-zero", 0u16)] {
        let mut link = SerialLink::new(Scripted::new(52, READ_MAX, Fault::None));
        let mut stream = prefix.to_le_bytes().to_vec();
        stream.extend_from_slice(&[0xaa; 8]);
        assert_eq!(link.send(&stream), Err(LinkError::Reset), "{name}");
        let seen = link.device().written.clone();
        assert!(seen.is_empty(), "{name} wrote {} bytes", seen.len());
        line(&format!("limit {name} err reset {}", hex(&seen)));
    }

    let config = Config { zid: &(1..=16).collect::<Vec<u8>>(), lease_ms: 600_000, initial_sn: 0, cookie: b"" };
    let mut link = Link::new(
        Tap { inner: SerialLink::new(Scripted::new(52, READ_MAX, Fault::None)), sent: Vec::new() },
        Role::Connector,
        &config,
        1,
    )
    .expect("connector");
    let handle = link.handle();
    link.open(handle, 0).expect("open");
    link.pump(handle, 0).expect("pump");
    while link.io().inner.write_pending() {
        link.pump(handle, 1).expect("pump");
    }
    let wire = link.io().inner.device().written.clone();
    let mut data = [0u8; MAX_DATA];
    let length = decode(&wire, &mut data).expect("one frame");
    assert_eq!(&data[..length], &link.io().sent[LENGTH_BYTES..], "the frame holds what the link sent");
    line(&format!("link connector-first-send {} {}", hex(&wire), hex(&link.io().sent)));
}
