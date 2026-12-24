//! The serial link node: a Zenoh connector link over the second serial port that opens a session and closes it.
//!
//! The node holds a [`SerialLink`] over a [`SerialDevice`] over a [`Peer`]. A component supplies the peer over its endpoint call to
//! the PL011 driver. The node writes the INIT_SYN, reads the INIT_ACK, writes the OPEN_SYN, reads the OPEN_ACK, and then writes a
//! session CLOSE. It prints one line for each step and publishes nothing.
//!
//! The link announces the demo batch of 512 bytes. The session uses the ZID `0102..10`, a lease of 10 seconds and the first
//! sequence number 0. `scripts/lib/zenoh_serial_acceptor.py` requires exactly these values from the frames the node writes.

use crate::pl011_probe::Peer;
use crate::zenoh_link::{Link, Notice};
use crate::zenoh_profile0::session::{Config, Role};
use crate::zenoh_serial_device::SerialDevice;
use crate::zenoh_serial_link::SerialLink;

/// The node's identity on the line: the bytes 1 to 16.
pub const ZID: [u8; 16] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];
/// The silence after which the node ends the session, in milliseconds.
pub const LEASE_MS: u64 = 10_000;
/// The milliseconds after which the node gives up and fails.
pub const DEADLINE_MS: u64 = 30_000;
/// The reason the node writes in its CLOSE.
pub const CLOSE_REASON: u8 = 0;
/// The pumps the node gives the link to flush its CLOSE before it stops.
pub const CLOSE_PUMPS: usize = 4096;

/// What the node reports, one value for each line it prints.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    /// The session is open.
    Open,
    /// The node queued its CLOSE.
    Closing,
}

/// Why the node stopped before it closed the session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failure {
    /// The link refused its configuration.
    Config,
    /// The link refused a call.
    Link,
    /// The session did not open or close before the deadline.
    Deadline,
}

impl Failure {
    pub const fn reason(self) -> &'static [u8] {
        match self {
            Self::Config => b"session config",
            Self::Link => b"link",
            Self::Deadline => b"deadline",
        }
    }
}

type NodeLink<P> = Link<SerialLink<SerialDevice<P>>>;

/// Runs the node to the end of its session. `now` returns the milliseconds since the node began. `report` receives each step as it
/// happens. `idle` is called between pumps and gives up the processor.
pub fn run<P: Peer>(
    peer: P,
    mut now: impl FnMut() -> u64,
    mut report: impl FnMut(Step),
    mut idle: impl FnMut(),
) -> Result<(), Failure> {
    let config = Config {
        zid: &ZID,
        lease_ms: LEASE_MS,
        initial_sn: 0,
        cookie: b"",
    };
    let device = SerialDevice::new(peer);
    let mut link: NodeLink<P> = Link::new(SerialLink::new(device), Role::Connector, &config, 1)
        .map_err(|_| Failure::Config)?;
    let handle = link.handle();
    link.open(handle, now()).map_err(|_| Failure::Link)?;
    let mut closing = false;
    loop {
        let at = now();
        if at >= DEADLINE_MS {
            return Err(Failure::Deadline);
        }
        link.pump(handle, at).map_err(|_| Failure::Link)?;
        while let Some(notice) = link.next_notice() {
            if matches!(notice, Notice::HandshakeComplete) {
                report(Step::Open);
            }
        }
        if link.is_open() && !closing && !link.send_pending() {
            link.close(handle, CLOSE_REASON)
                .map_err(|_| Failure::Link)?;
            closing = true;
            report(Step::Closing);
        }
        if closing {
            return flush(&mut link, handle, &mut now, &mut idle);
        }
        idle();
    }
}

/// Pumps until the link has handed the CLOSE to the device and the device has taken the last byte of it.
fn flush<P: Peer>(
    link: &mut NodeLink<P>,
    handle: crate::zenoh_link::LinkHandle,
    now: &mut impl FnMut() -> u64,
    idle: &mut impl FnMut(),
) -> Result<(), Failure> {
    for _ in 0..CLOSE_PUMPS {
        let at = now();
        if at >= DEADLINE_MS {
            return Err(Failure::Deadline);
        }
        link.pump(handle, at).map_err(|_| Failure::Link)?;
        if !link.send_pending() && !link.io().write_pending() {
            return Ok(());
        }
        // A closed link does not call `recv`, so the node finishes a part-written frame itself.
        let mut sink = [0u8; 0];
        let _ = crate::zenoh_link::ByteLink::recv(link.io_mut(), &mut sink);
        idle();
    }
    Err(Failure::Deadline)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::zenoh_serial::{MAX_DATA, MAX_WIRE, Receiver, encode};
    use slime_proto::serial_device_v2 as v2;
    use std::vec::Vec;

    /// A peer that plays the acceptor over `serial-device` v2: it keeps what the node wrote and answers with the frames it is given.
    struct Wire {
        written: Vec<u8>,
        ready: std::collections::VecDeque<u8>,
        answers: Vec<Vec<u8>>,
        seen: usize,
        receiver: Receiver,
    }

    impl Wire {
        fn new(answers: Vec<Vec<u8>>) -> Self {
            Self {
                written: Vec::new(),
                ready: Default::default(),
                answers,
                seen: 0,
                receiver: Receiver::new(),
            }
        }
    }

    impl Peer for Wire {
        fn call(&mut self, request: &[u8; v2::REQUEST_LEN]) -> Option<[u8; v2::REPLY_LEN]> {
            let request = v2::WireSerialRequest::decode(request)?;
            let mut data = [0u8; v2::MAX_READ];
            let mut count = 0usize;
            if request.op == v2::OP_WRITE {
                let length = usize::from(request.length);
                self.written.extend_from_slice(&request.payload[..length]);
                count = length;
                // Each frame the node completes is answered with the next scripted frame.
                let mut frames = 0;
                self.receiver
                    .push(&request.payload[..length], |_| frames += 1);
                for _ in 0..frames {
                    if let Some(answer) = self.answers.get(self.seen) {
                        self.ready.extend(answer.iter().copied());
                    }
                    self.seen += 1;
                }
            } else {
                let want = usize::from(request.length).min(v2::MAX_READ);
                while count < want {
                    match self.ready.pop_front() {
                        Some(byte) => {
                            data[count] = byte;
                            count += 1;
                        }
                        None => break,
                    }
                }
            }
            Some(
                v2::WireSerialReply {
                    magic: v2::SERIAL_MAGIC,
                    version: v2::FORMAT_VERSION,
                    count: count as u16,
                    status: v2::STATUS_OK,
                    detail: 0,
                    data: if request.op == v2::OP_READ {
                        data
                    } else {
                        [0; v2::MAX_READ]
                    },
                }
                .encode(),
            )
        }
    }

    fn framed(bytes: &[u8]) -> Vec<u8> {
        let mut out = [0u8; MAX_WIRE];
        let length = encode(bytes, &mut out).expect("frame");
        out[..length].to_vec()
    }

    // The acceptor's two answers: the INIT_ACK of a 512-byte batch with the cookie 1..8, and the OPEN_ACK of a 10-second lease.
    const INIT_ACK: [u8; 31] = [
        0x61, 0x09, 0xf1, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x8b, 0x8c,
        0x8d, 0x8e, 0x8f, 0x90, 0x0a, 0x00, 0x02, 0x08, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08,
    ];
    const OPEN_ACK: [u8; 3] = [0x62, 0x0a, 0x64];

    #[test]
    fn the_node_opens_and_closes_one_session() {
        assert!(INIT_ACK.len() <= MAX_DATA);
        let wire = Wire::new(std::vec![framed(&INIT_ACK), framed(&OPEN_ACK)]);
        let mut steps = Vec::new();
        let mut tick = 0u64;
        let mut written = Vec::new();
        let result = {
            // The peer is moved into the node, so the test reads its log through a shared cell.
            let shared = std::rc::Rc::new(std::cell::RefCell::new(wire));
            struct Shared(std::rc::Rc<std::cell::RefCell<Wire>>);
            impl Peer for Shared {
                fn call(&mut self, request: &[u8; v2::REQUEST_LEN]) -> Option<[u8; v2::REPLY_LEN]> {
                    self.0.borrow_mut().call(request)
                }
            }
            let outcome = run(
                Shared(shared.clone()),
                || {
                    tick += 1;
                    tick
                },
                |step| steps.push(step),
                || {},
            );
            written.extend_from_slice(&shared.borrow().written);
            outcome
        };
        assert_eq!(result, Ok(()));
        assert_eq!(steps, std::vec![Step::Open, Step::Closing]);
        let mut expected = Vec::new();
        expected.extend(framed(&[
            0x41, 0x09, 0xf1, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b,
            0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x0a, 0x00, 0x02,
        ]));
        expected.extend(framed(&[0x42, 0x0a, 0x00, 0x08, 1, 2, 3, 4, 5, 6, 7, 8]));
        expected.extend(framed(&[0x23, 0x00]));
        assert_eq!(written, expected);
    }
}
