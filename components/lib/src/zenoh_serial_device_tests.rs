// Host test for the serial device binding. Each `[zenoh-exam] zdev` line is printed from what the peer saw and what the binding
// returned, and `scripts/lib/zenoh_serial_device_exam.py` judges them against the layout of `contracts/serial-device/v2`.

use crate::pl011_serve::{Answer, Port, serve};
use crate::zenoh_link::{ByteLink, Link};
use crate::zenoh_profile0::session::{Config, Role};
use crate::zenoh_serial::{MAX_WIRE, encode};
use crate::zenoh_serial_link::SerialLink;
use slime_proto::serial_device_v2 as v2;
use slime_proto::serial_device_v2::{REPLY_LEN, REQUEST_LEN};
use std::collections::VecDeque;
use std::string::String;
use std::vec::Vec;

fn line(text: &str) {
    println!("[zenoh-exam] zdev {text}");
}

fn hex(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return String::from("-");
    }
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// The data of each write and each reply: `scripts/lib/zenoh_serial_device_exam.py` calls it `data`.
fn data(length: usize) -> Vec<u8> {
    (0..length).map(|index| ((index * 37 + 5) % 256) as u8).collect()
}

fn status_of(name: &str) -> i32 {
    match name {
        "ok" => v2::STATUS_OK,
        "timeout" => v2::STATUS_TIMEOUT,
        "no-device" => v2::STATUS_NO_DEVICE,
        "device-error" => v2::STATUS_DEVICE_ERROR,
        "bad-length" => v2::STATUS_BAD_LENGTH,
        "bad-op" => v2::STATUS_BAD_OP,
        "malformed" => v2::STATUS_MALFORMED,
        other => panic!("unknown status {other}"),
    }
}

fn kind(error: DeviceError) -> &'static str {
    match error {
        DeviceError::NoDevice => "no-device",
        DeviceError::Fault => "fault",
        DeviceError::BadReply => "bad-reply",
    }
}

fn shown_write(result: Result<usize, DeviceError>) -> String {
    match result {
        Ok(count) => format!("ok {count}"),
        Err(error) => format!("err {}", kind(error)),
    }
}

/// What the scripted peer answers.
#[derive(Clone, Copy)]
enum Script {
    Silent,
    BadMagic,
    Status(i32, u16),
}

struct Scripted {
    script: Script,
    seen: Vec<[u8; REQUEST_LEN]>,
}

impl Scripted {
    fn new(script: Script) -> Self {
        Self { script, seen: Vec::new() }
    }
}

impl Peer for Scripted {
    fn call(&mut self, request: &[u8; REQUEST_LEN]) -> Option<[u8; REPLY_LEN]> {
        self.seen.push(*request);
        let (magic, status, count) = match self.script {
            Script::Silent => return None,
            Script::BadMagic => (SERIAL_MAGIC ^ 1, v2::STATUS_OK, 0),
            Script::Status(status, count) => (SERIAL_MAGIC, status, count),
        };
        let mut body = [0u8; MAX_READ];
        if request[v2::OFF_REQUEST_OP] == OP_READ && status == v2::STATUS_OK {
            let moved = usize::from(count).min(MAX_READ);
            body[..moved].copy_from_slice(&data(moved));
        }
        Some(
            WireSerialReply {
                magic,
                version: FORMAT_VERSION,
                count,
                status,
                detail: 0,
                data: body,
            }
            .encode(),
        )
    }
}

fn write_case(name: &str, length: usize, script: Script) {
    let mut device = SerialDevice::new(Scripted::new(script));
    let result = device.write(&data(length));
    let seen = &device.peer().seen;
    assert_eq!(seen.len(), 1, "write {name} sent {} requests", seen.len());
    line(&format!("write {name} {} {}", hex(&seen[0]), shown_write(result)));
}

fn read_case(name: &str, length: usize, script: Script) {
    let mut device = SerialDevice::new(Scripted::new(script));
    let mut out = std::vec![0u8; length];
    let result = device.read(&mut out);
    let seen = &device.peer().seen;
    assert_eq!(seen.len(), 1, "read {name} sent {} requests", seen.len());
    let shown = match result {
        Ok(count) => format!("ok {}", hex(&out[..count])),
        Err(error) => format!("err {}", kind(error)),
    };
    line(&format!("read {name} {} {shown}", hex(&seen[0])));
}

/// The port a request is served from: it keeps what a write put on the line and holds the bytes a read returns.
#[derive(Default)]
struct Fake {
    written: Vec<u8>,
    ready: VecDeque<u8>,
}

impl Port for Fake {
    fn write(&mut self, bytes: &[u8]) -> Result<(), usize> {
        self.written.extend_from_slice(bytes);
        Ok(())
    }

    fn read(&mut self, out: &mut [u8]) -> (usize, usize) {
        let count = out.len().min(self.ready.len());
        for slot in out.iter_mut().take(count) {
            *slot = self.ready.pop_front().expect("ready");
        }
        (count, 0)
    }

    fn flags(&self) -> u32 {
        0x80
    }
}

/// A peer that runs the real `pl011_serve::serve` over a fake port, or over no device.
struct Served {
    port: Option<Fake>,
}

impl Peer for Served {
    fn call(&mut self, request: &[u8; REQUEST_LEN]) -> Option<[u8; REPLY_LEN]> {
        let Answer::V2(reply) = serve(self.port.as_mut(), request) else {
            return None;
        };
        Some(reply.encode())
    }
}

#[test]
fn the_device_exam() {
    for (name, length, status, count) in [
        ("w1", 1, "ok", 1),
        ("w51", 51, "ok", 51),
        ("w52", 52, "ok", 52),
        ("partial-3of10", 10, "timeout", 3),
        ("timeout-0of4", 4, "timeout", 0),
        ("status-no-device", 4, "no-device", 0),
        ("status-device-error", 4, "device-error", 0),
        ("status-bad-length", 4, "bad-length", 0),
        ("status-bad-op", 4, "bad-op", 0),
        ("status-malformed", 4, "malformed", 0),
        ("count-over-length", 4, "ok", 5),
        ("count-short-of-ok", 4, "ok", 3),
        ("timeout-count-over-length", 10, "timeout", 11),
    ] {
        write_case(name, length, Script::Status(status_of(status), count));
    }
    write_case("no-reply", 4, Script::Silent);
    write_case("bad-magic", 4, Script::BadMagic);

    let mut idle = SerialDevice::new(Scripted::new(Script::Silent));
    assert_eq!(idle.write(&[]), Ok(0));
    assert!(idle.peer().seen.is_empty(), "an empty write sent a request");
    line("write empty - ok 0");

    for (name, length, status, count) in [
        ("r1", 1, "ok", 1),
        ("r16", 16, "ok", 16),
        ("r48", 48, "ok", 48),
        ("r64-capped", 64, "ok", 48),
        ("read-empty", 16, "ok", 0),
        ("status-no-device", 16, "no-device", 0),
        ("status-device-error", 16, "device-error", 0),
        ("status-bad-length", 16, "bad-length", 0),
        ("status-bad-op", 16, "bad-op", 0),
        ("status-timeout", 16, "timeout", 0),
        ("status-malformed", 16, "malformed", 0),
        ("count-over-length", 16, "ok", 17),
    ] {
        read_case(name, length, Script::Status(status_of(status), count));
    }
    read_case("no-reply", 16, Script::Silent);
    read_case("bad-magic", 16, Script::BadMagic);

    let mut none = [0u8; 0];
    assert_eq!(idle.read(&mut none), Ok(0));
    assert!(idle.peer().seen.is_empty(), "an empty read sent a request");
    line("read zero-buffer - ok -");

    let zid: Vec<u8> = (1..=16).collect();
    let config = Config { zid: &zid, lease_ms: 600_000, initial_sn: 0, cookie: b"" };
    let served = Served { port: Some(Fake::default()) };
    let mut link = Link::new(SerialLink::new(SerialDevice::new(served)), Role::Connector, &config, 1)
        .expect("connector");
    let handle = link.handle();
    link.open(handle, 0).expect("open");
    link.pump(handle, 0).expect("pump");
    while link.io().write_pending() {
        link.pump(handle, 1).expect("pump");
    }
    let port = link.io().device().peer().port.as_ref().expect("port");
    line(&format!("end connector-first-send {}", hex(&port.written)));

    let mut frame = [0u8; MAX_WIRE];
    let length = encode(&data(160), &mut frame).expect("frame");
    let mut port = Fake::default();
    port.ready.extend(frame[..length].iter().copied());
    let mut receiver = SerialLink::new(SerialDevice::new(Served { port: Some(port) }));
    let mut stream = Vec::new();
    let mut idle_reads = 0;
    while idle_reads < 2 {
        let mut chunk = [0u8; 64];
        let got = receiver.recv(&mut chunk).expect("recv");
        if got == 0 {
            idle_reads += 1;
            continue;
        }
        idle_reads = 0;
        stream.extend_from_slice(&chunk[..got]);
    }
    line(&format!("end recv-b160 {}", hex(&stream)));

    let mut absent = SerialDevice::new(Served { port: None });
    line(&format!("end no-port-write {}", shown_write(absent.write(&[1, 2, 3]))));
    let mut buffer = [0u8; 16];
    line(&format!("end no-port-read {}", shown_write(absent.read(&mut buffer))));
}
