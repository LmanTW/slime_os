//! The nine cases of the serial probe, over any peer that answers `serial-device` v2.
//!
//! The probe component owns the endpoints and the clock. This module owns the
//! requests, the judgement of each reply, and the line each case prints, so the
//! host tests run the same cases against the real `pl011_serve::serve`. Each
//! line names the status the peer answered. A peer that answers something else
//! shows in the line, and the gate that reads the lines refuses it.

use slime_proto::serial_device_v2::{
    FORMAT_VERSION, MAX_READ, OP_READ, OP_WRITE, REPLY_LEN, REQUEST_LEN, SERIAL_MAGIC,
    STATUS_BAD_LENGTH, STATUS_BAD_OP, STATUS_DEVICE_ERROR, STATUS_MALFORMED, STATUS_NO_DEVICE,
    STATUS_OK, STATUS_TIMEOUT, WireSerialReply, WireSerialRequest,
};
use slime_proto::valid_serial_v2_reply;

/// The bytes the host end must receive first: twelve, then four.
pub const FIRST_WRITE: &[u8; 12] = b"SLIME SERIAL";
pub const SECOND_WRITE: [u8; 4] = [0xa5, 0x5a, 0x0f, 0xf0];
/// The burst the gate sends, and the most one read asks for.
pub const BURST: usize = 24;
pub const READ_CHUNK: usize = 16;
/// Cases the probe runs, and how many of them are refusals.
pub const CASES: usize = 9;

/// One end of the serial protocol: a call that returns the reply or nothing.
pub trait Peer {
    fn call(&mut self, request: &[u8; REQUEST_LEN]) -> Option<[u8; REPLY_LEN]>;
}

/// The probe's output sink, one finished line at a time.
pub trait Sink {
    fn line(&mut self, bytes: &[u8]);
}

/// How the probe ended: the lines it printed carry the detail.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Outcome {
    pub cases: usize,
    pub refused: usize,
}

/// The status name a line carries.
pub fn status_name(status: i32) -> &'static [u8] {
    match status {
        STATUS_OK => b"ok",
        STATUS_BAD_LENGTH => b"bad-length",
        STATUS_BAD_OP => b"bad-op",
        STATUS_NO_DEVICE => b"no-device",
        STATUS_DEVICE_ERROR => b"device-error",
        STATUS_TIMEOUT => b"timeout",
        STATUS_MALFORMED => b"malformed",
        _ => b"bad-reply",
    }
}

fn request(op: u8, length: u16, payload: &[u8]) -> WireSerialRequest {
    let mut body = [0u8; 52];
    body[..payload.len()].copy_from_slice(payload);
    WireSerialRequest {
        magic: SERIAL_MAGIC,
        version: FORMAT_VERSION,
        op,
        flags: 0,
        length,
        reserved: [0; 2],
        payload: body,
    }
}

/// Send `request`. A missing or invalid reply is `bad-reply` with no data.
fn ask<P: Peer>(peer: &mut P, request: WireSerialRequest) -> WireSerialReply {
    peer.call(&request.encode())
        .and_then(|bytes| WireSerialReply::decode(&bytes))
        .filter(valid_serial_v2_reply)
        .unwrap_or(WireSerialReply {
            magic: SERIAL_MAGIC,
            version: FORMAT_VERSION,
            count: 0,
            status: i32::MIN,
            detail: 0,
            data: [0; MAX_READ],
        })
}

/// A line under construction.
struct Line {
    bytes: [u8; 160],
    len: usize,
}

impl Line {
    fn new(tag: &[u8]) -> Self {
        let mut line = Self {
            bytes: [0; 160],
            len: 0,
        };
        line.text(b"[serial-probe] ");
        line.text(tag);
        line
    }
    fn text(&mut self, part: &[u8]) -> &mut Self {
        let take = part.len().min(self.bytes.len() - self.len);
        self.bytes[self.len..self.len + take].copy_from_slice(&part[..take]);
        self.len += take;
        self
    }
    fn decimal(&mut self, mut value: u64) -> &mut Self {
        let mut digits = [0u8; 20];
        let mut at = digits.len();
        loop {
            at -= 1;
            digits[at] = b'0' + (value % 10) as u8;
            value /= 10;
            if value == 0 {
                break;
            }
        }
        self.text(&digits[at..])
    }
    fn hex(&mut self, data: &[u8]) -> &mut Self {
        for byte in data {
            self.text(&[b"0123456789abcdef"[(byte >> 4) as usize]]);
            self.text(&[b"0123456789abcdef"[(byte & 15) as usize]]);
        }
        self
    }
    fn emit<S: Sink>(&self, sink: &mut S) {
        sink.line(&self.bytes[..self.len]);
    }
}

/// Run the nine cases. `now` is a monotonic tick counter and `wait` is how many
/// ticks the burst read may poll before it gives up.
pub fn run<P: Peer, Q: Peer, S: Sink>(
    pl011: &mut P,
    noport: &mut Q,
    sink: &mut S,
    now: &mut impl FnMut() -> u64,
    wait: u64,
) -> Outcome {
    let mut cases = 0;
    let mut refused = 0;

    let reply = ask(pl011, request(OP_READ, READ_CHUNK as u16, &[]));
    Line::new(b"empty read status=")
        .text(status_name(reply.status))
        .text(b" bytes=")
        .decimal(u64::from(reply.count))
        .emit(sink);
    cases += 1;

    let reply = ask(
        pl011,
        request(OP_WRITE, FIRST_WRITE.len() as u16, FIRST_WRITE),
    );
    Line::new(b"write status=")
        .text(status_name(reply.status))
        .text(b" bytes=")
        .decimal(u64::from(reply.count))
        .emit(sink);
    cases += 1;

    Line::new(b"awaiting host bytes").emit(sink);
    let mut burst = [0u8; BURST];
    let mut got = 0;
    let mut reads = 0;
    let deadline = now().saturating_add(wait);
    while got < BURST && now() < deadline {
        let want = READ_CHUNK.min(BURST - got);
        let reply = ask(pl011, request(OP_READ, want as u16, &[]));
        let count = (reply.count as usize).min(want);
        if reply.status == STATUS_OK && count > 0 {
            burst[got..got + count].copy_from_slice(&reply.data[..count]);
            got += count;
            reads += 1;
        }
    }
    Line::new(b"read bytes=")
        .decimal(got as u64)
        .text(b" reads=")
        .decimal(reads)
        .text(b" data=")
        .hex(&burst[..got])
        .emit(sink);
    cases += 1;

    let refusals: [(&[u8], WireSerialRequest, i32); 3] = [
        (
            b"bad-op refused status=",
            request(9, 1, b"x"),
            STATUS_BAD_OP,
        ),
        (
            b"bad-length refused status=",
            request(OP_READ, (MAX_READ + 1) as u16, &[]),
            STATUS_BAD_LENGTH,
        ),
        (
            b"malformed refused status=",
            {
                let mut bad = request(OP_WRITE, 1, b"x");
                bad.reserved = [1, 0];
                bad
            },
            STATUS_MALFORMED,
        ),
    ];
    for (tag, bad, expected) in refusals {
        let reply = ask(pl011, bad);
        Line::new(tag).text(status_name(reply.status)).emit(sink);
        cases += 1;
        if reply.status == expected {
            refused += 1;
        }
    }

    let reply = ask(
        pl011,
        request(OP_WRITE, SECOND_WRITE.len() as u16, &SECOND_WRITE),
    );
    Line::new(b"write after refusals status=")
        .text(status_name(reply.status))
        .text(b" bytes=")
        .decimal(u64::from(reply.count))
        .emit(sink);
    cases += 1;

    let reply = ask(noport, request(OP_WRITE, 1, b"x"));
    Line::new(b"no-port write status=")
        .text(status_name(reply.status))
        .emit(sink);
    cases += 1;
    if reply.status == STATUS_NO_DEVICE {
        refused += 1;
    }
    let reply = ask(noport, request(OP_READ, READ_CHUNK as u16, &[]));
    Line::new(b"no-port read status=")
        .text(status_name(reply.status))
        .emit(sink);
    cases += 1;
    if reply.status == STATUS_NO_DEVICE {
        refused += 1;
    }

    Line::new(b"serial probe complete cases=")
        .decimal(cases as u64)
        .text(b" refused=")
        .decimal(refused as u64)
        .emit(sink);
    Outcome { cases, refused }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pl011_serve::{Answer, Port, serve};
    use std::cell::Cell;
    use std::rc::Rc;
    use std::string::String;
    use std::vec::Vec;

    /// A PL011 that records writes. Its receive FIFO stays empty until the
    /// probe has printed its awaiting line, as the gate sends the burst only
    /// once it sees that line.
    struct Fake {
        written: Vec<u8>,
        ready: Vec<u8>,
        armed: Rc<Cell<bool>>,
    }

    impl Port for Fake {
        fn write(&mut self, bytes: &[u8]) -> Result<(), usize> {
            self.written.extend_from_slice(bytes);
            Ok(())
        }
        fn read(&mut self, out: &mut [u8]) -> (usize, usize) {
            if !self.armed.get() {
                return (0, 0);
            }
            let count = out.len().min(self.ready.len());
            out[..count].copy_from_slice(&self.ready[..count]);
            self.ready.drain(..count);
            (count, 0)
        }
        fn flags(&self) -> u32 {
            0x80
        }
    }

    /// A peer that runs the real `serve` over a fake port, or over no device.
    struct Served<'a> {
        port: Option<&'a mut Fake>,
    }

    impl Peer for Served<'_> {
        fn call(&mut self, request: &[u8; REQUEST_LEN]) -> Option<[u8; REPLY_LEN]> {
            let Answer::V2(reply) = serve(self.port.as_deref_mut(), request) else {
                return None;
            };
            Some(reply.encode())
        }
    }

    /// The lines printed, and the signal that releases the host's burst.
    struct Lines {
        text: Vec<String>,
        armed: Rc<Cell<bool>>,
    }

    impl Sink for Lines {
        fn line(&mut self, bytes: &[u8]) {
            if bytes == b"[serial-probe] awaiting host bytes" {
                self.armed.set(true);
            }
            self.text.push(String::from_utf8(bytes.to_vec()).unwrap());
        }
    }

    fn rig(burst: Vec<u8>) -> (Fake, Lines) {
        let armed = Rc::new(Cell::new(false));
        (
            Fake {
                written: Vec::new(),
                ready: burst,
                armed: armed.clone(),
            },
            Lines {
                text: Vec::new(),
                armed,
            },
        )
    }

    fn clock() -> impl FnMut() -> u64 {
        let mut ticks = 0;
        move || {
            ticks += 1;
            ticks
        }
    }

    fn run_with(burst: Vec<u8>, wait: u64) -> (Fake, Lines, Outcome) {
        let (mut fake, mut lines) = rig(burst);
        let outcome = run(
            &mut Served {
                port: Some(&mut fake),
            },
            &mut Served { port: None },
            &mut lines,
            &mut clock(),
            wait,
        );
        (fake, lines, outcome)
    }

    #[test]
    fn the_nine_cases_print_the_lines_the_gate_reads_in_order() {
        let (_, lines, outcome) = run_with((1..=24).collect(), 10_000);
        assert_eq!(
            outcome,
            Outcome {
                cases: 9,
                refused: 5
            }
        );
        assert_eq!(
            &lines.text[..3],
            &[
                "[serial-probe] empty read status=ok bytes=0",
                "[serial-probe] write status=ok bytes=12",
                "[serial-probe] awaiting host bytes",
            ]
        );
        assert!(lines.text[3].starts_with("[serial-probe] read bytes=24 reads="));
        assert!(lines.text[3].ends_with(" data=0102030405060708090a0b0c0d0e0f101112131415161718"));
        assert_eq!(
            &lines.text[4..],
            &[
                "[serial-probe] bad-op refused status=bad-op",
                "[serial-probe] bad-length refused status=bad-length",
                "[serial-probe] malformed refused status=malformed",
                "[serial-probe] write after refusals status=ok bytes=4",
                "[serial-probe] no-port write status=no-device",
                "[serial-probe] no-port read status=no-device",
                "[serial-probe] serial probe complete cases=9 refused=5",
            ]
        );
    }

    #[test]
    fn the_host_end_receives_the_twelve_bytes_then_the_four() {
        let (fake, _, _) = run_with(Vec::new(), 50);
        let mut want = FIRST_WRITE.to_vec();
        want.extend_from_slice(&SECOND_WRITE);
        assert_eq!(fake.written, want);
    }

    #[test]
    fn a_burst_over_one_fifo_is_joined_from_two_reads() {
        let (_, lines, _) = run_with((1..=24).collect(), 10_000);
        assert!(
            lines.text[3].starts_with("[serial-probe] read bytes=24 reads=2 data="),
            "{}",
            lines.text[3]
        );
    }

    #[test]
    fn a_burst_that_never_completes_gives_up_at_the_deadline_with_what_it_has() {
        let (_, lines, outcome) = run_with(vec![1, 2, 3], 200);
        assert_eq!(
            lines.text[3],
            "[serial-probe] read bytes=3 reads=1 data=010203"
        );
        assert_eq!(outcome.cases, 9);
    }

    #[test]
    fn a_peer_that_never_answers_shows_bad_reply_and_counts_no_refusal() {
        struct Dead;
        impl Peer for Dead {
            fn call(&mut self, _: &[u8; REQUEST_LEN]) -> Option<[u8; REPLY_LEN]> {
                None
            }
        }
        let (_, mut lines) = rig(Vec::new());
        let outcome = run(&mut Dead, &mut Dead, &mut lines, &mut clock(), 20);
        assert!(
            lines
                .text
                .iter()
                .any(|line| line.contains("write status=bad-reply"))
        );
        assert_eq!(
            outcome,
            Outcome {
                cases: 9,
                refused: 0
            }
        );
    }
}
