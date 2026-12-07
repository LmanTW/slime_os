//! Answer one `serial-device` request from a bound port, or refuse it.
//!
//! Both serial drivers call this module: the PL011 driver and the 16550 driver.
//!
//! The same function serves a v1 write and a v2 write or read, over a port the
//! caller owns through the [`Port`] trait. A request with no device behind it
//! answers `no-device` before the operation or the length is judged, so a
//! driver bound to an ordinal the platform did not inventory gives one uniform
//! answer to every caller.

use slime_proto::serial_device::{self as v1, WireSerialReply as ReplyV1, WireSerialRequest};
use slime_proto::serial_device_v2::{
    self as v2, WireSerialReply as ReplyV2, WireSerialRequest as RequestV2,
};
use slime_proto::{valid_serial_request, valid_serial_v2_request};

/// The port a request is served from.
pub trait Port {
    /// Put `bytes` on the line. `Err` carries the bytes written before a timeout.
    fn write(&mut self, bytes: &[u8]) -> Result<(), usize>;
    /// Copy up to `out.len()` bytes that are ready now. Returns the count and
    /// how many of those bytes carried a line error. The reply reports the
    /// count only: the contract defines no field for the errors.
    fn read(&mut self, out: &mut [u8]) -> (usize, usize);
    /// The port's status flags, reported as the reply detail.
    fn flags(&self) -> u32;
}

/// A reply in the version the request named.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Answer {
    V1(ReplyV1),
    V2(ReplyV2),
}

impl Answer {
    /// Write the reply as it goes on the wire into `out`, and return its length.
    pub fn encode(self, out: &mut [u8; v2::REPLY_LEN]) -> usize {
        match self {
            Answer::V1(reply) => {
                let bytes = reply.encode();
                out[..bytes.len()].copy_from_slice(&bytes);
                bytes.len()
            }
            Answer::V2(reply) => {
                *out = reply.encode();
                v2::REPLY_LEN
            }
        }
    }
}

/// Serve one request. `port` is `None` when the driver has no device.
pub fn serve<P: Port>(port: Option<&mut P>, bytes: &[u8]) -> Answer {
    let version = bytes
        .get(4..6)
        .map(|word| u16::from_le_bytes([word[0], word[1]]));
    if version == Some(v1::FORMAT_VERSION) {
        return Answer::V1(serve_v1(port, bytes));
    }
    Answer::V2(serve_v2(port, bytes))
}

fn serve_v1<P: Port>(port: Option<&mut P>, bytes: &[u8]) -> ReplyV1 {
    let Some(request) = WireSerialRequest::decode(bytes).filter(|request| {
        request.magic == v1::SERIAL_MAGIC && request.version == v1::FORMAT_VERSION
    }) else {
        return reply_v1(v1::STATUS_MALFORMED, 0, 0);
    };
    let Some(port) = port else {
        return reply_v1(v1::STATUS_NO_DEVICE, 0, 0);
    };
    if request.op != v1::OP_WRITE {
        return reply_v1(v1::STATUS_BAD_OP, 0, 0);
    }
    let length = request.length as usize;
    if !(1..=v1::MAX_PAYLOAD).contains(&length) {
        return reply_v1(v1::STATUS_BAD_LENGTH, 0, 0);
    }
    if !valid_serial_request(&request) {
        return reply_v1(v1::STATUS_MALFORMED, 0, 0);
    }
    match port.write(&request.payload[..length]) {
        Ok(()) => reply_v1(v1::STATUS_OK, length as u16, port.flags()),
        Err(written) => reply_v1(v1::STATUS_TIMEOUT, written as u16, port.flags()),
    }
}

fn serve_v2<P: Port>(port: Option<&mut P>, bytes: &[u8]) -> ReplyV2 {
    let Some(request) = RequestV2::decode(bytes).filter(|request| {
        request.magic == v2::SERIAL_MAGIC && request.version == v2::FORMAT_VERSION
    }) else {
        return reply_v2(v2::STATUS_MALFORMED, 0, 0, &[]);
    };
    let Some(port) = port else {
        return reply_v2(v2::STATUS_NO_DEVICE, 0, 0, &[]);
    };
    if request.op != v2::OP_WRITE && request.op != v2::OP_READ {
        return reply_v2(v2::STATUS_BAD_OP, 0, 0, &[]);
    }
    let length = request.length as usize;
    let limit = if request.op == v2::OP_WRITE {
        v2::MAX_PAYLOAD
    } else {
        v2::MAX_READ
    };
    if !(1..=limit).contains(&length) {
        return reply_v2(v2::STATUS_BAD_LENGTH, 0, 0, &[]);
    }
    if !valid_serial_v2_request(&request) {
        return reply_v2(v2::STATUS_MALFORMED, 0, 0, &[]);
    }
    if request.op == v2::OP_WRITE {
        return match port.write(&request.payload[..length]) {
            Ok(()) => reply_v2(v2::STATUS_OK, length as u16, port.flags(), &[]),
            Err(written) => reply_v2(v2::STATUS_TIMEOUT, written as u16, port.flags(), &[]),
        };
    }
    let mut data = [0u8; v2::MAX_READ];
    let (count, _) = port.read(&mut data[..length]);
    reply_v2(v2::STATUS_OK, count as u16, port.flags(), &data[..count])
}

fn reply_v1(status: i32, bytes_written: u16, detail: u32) -> ReplyV1 {
    ReplyV1 {
        magic: v1::SERIAL_MAGIC,
        version: v1::FORMAT_VERSION,
        bytes_written,
        status,
        detail,
    }
}

fn reply_v2(status: i32, count: u16, detail: u32, data: &[u8]) -> ReplyV2 {
    let mut reply = ReplyV2 {
        magic: v2::SERIAL_MAGIC,
        version: v2::FORMAT_VERSION,
        count,
        status,
        detail,
        data: [0; v2::MAX_READ],
    };
    reply.data[..data.len()].copy_from_slice(data);
    reply
}

#[cfg(test)]
mod tests {
    use super::*;
    use slime_proto::valid_serial_v2_reply;
    use std::vec::Vec;

    /// A port that records writes and serves scripted reads.
    #[derive(Default)]
    struct Fake {
        written: Vec<u8>,
        ready: Vec<u8>,
        timeout_after: Option<usize>,
    }

    impl Port for Fake {
        fn write(&mut self, bytes: &[u8]) -> Result<(), usize> {
            if let Some(after) = self.timeout_after {
                let take = after.min(bytes.len());
                self.written.extend_from_slice(&bytes[..take]);
                return Err(take);
            }
            self.written.extend_from_slice(bytes);
            Ok(())
        }
        fn read(&mut self, out: &mut [u8]) -> (usize, usize) {
            let count = out.len().min(self.ready.len());
            out[..count].copy_from_slice(&self.ready[..count]);
            self.ready.drain(..count);
            (count, 0)
        }
        fn flags(&self) -> u32 {
            0x10
        }
    }

    fn request_v2(op: u8, length: u16, payload: &[u8]) -> [u8; v2::REQUEST_LEN] {
        let mut body = [0u8; 52];
        body[..payload.len()].copy_from_slice(payload);
        RequestV2 {
            magic: v2::SERIAL_MAGIC,
            version: v2::FORMAT_VERSION,
            op,
            flags: 0,
            length,
            reserved: [0; 2],
            payload: body,
        }
        .encode()
    }

    fn request_v1(op: u8, length: u16, payload: &[u8]) -> [u8; v1::REQUEST_LEN] {
        let mut body = [0u8; 52];
        body[..payload.len()].copy_from_slice(payload);
        WireSerialRequest {
            magic: v1::SERIAL_MAGIC,
            version: v1::FORMAT_VERSION,
            op,
            flags: 0,
            length,
            reserved: [0; 2],
            payload: body,
        }
        .encode()
    }

    fn v2_reply(answer: Answer) -> ReplyV2 {
        match answer {
            Answer::V2(reply) => reply,
            Answer::V1(_) => panic!("expected a v2 reply"),
        }
    }

    #[test]
    fn a_v2_write_reaches_the_port_and_replies_ok() {
        let mut port = Fake::default();
        let reply = v2_reply(serve(Some(&mut port), &request_v2(v2::OP_WRITE, 3, b"abc")));
        assert_eq!((reply.status, reply.count), (v2::STATUS_OK, 3));
        assert_eq!(port.written, b"abc");
        assert!(valid_serial_v2_reply(&reply));
    }

    #[test]
    fn a_v2_read_returns_what_is_ready_up_to_the_length() {
        let mut port = Fake {
            ready: (1..=10).collect(),
            ..Default::default()
        };
        let reply = v2_reply(serve(Some(&mut port), &request_v2(v2::OP_READ, 4, &[])));
        assert_eq!((reply.status, reply.count), (v2::STATUS_OK, 4));
        assert_eq!(&reply.data[..4], &[1, 2, 3, 4]);
        assert!(reply.data[4..].iter().all(|byte| *byte == 0));
        assert_eq!(port.ready.len(), 6);
        assert!(valid_serial_v2_reply(&reply));
    }

    #[test]
    fn a_v2_reply_detail_is_the_ports_flags_and_nothing_else() {
        let mut port = Fake {
            ready: vec![1, 2],
            ..Default::default()
        };
        let reply = v2_reply(serve(Some(&mut port), &request_v2(v2::OP_READ, 2, &[])));
        assert_eq!(reply.detail, port.flags());
    }

    #[test]
    fn a_v2_read_of_an_empty_port_answers_ok_with_zero_bytes() {
        let mut port = Fake::default();
        let reply = v2_reply(serve(Some(&mut port), &request_v2(v2::OP_READ, 48, &[])));
        assert_eq!((reply.status, reply.count), (v2::STATUS_OK, 0));
        assert!(valid_serial_v2_reply(&reply));
    }

    #[test]
    fn a_v2_write_that_times_out_reports_the_bytes_it_took() {
        let mut port = Fake {
            timeout_after: Some(2),
            ..Default::default()
        };
        let reply = v2_reply(serve(
            Some(&mut port),
            &request_v2(v2::OP_WRITE, 5, b"abcde"),
        ));
        assert_eq!((reply.status, reply.count), (v2::STATUS_TIMEOUT, 2));
        assert!(valid_serial_v2_reply(&reply));
    }

    #[test]
    fn no_device_is_answered_before_the_operation_is_judged() {
        for op in [0u8, 1, 2, 9] {
            let reply = v2_reply(serve::<Fake>(None, &request_v2(op, 1, b"x")));
            assert_eq!(reply.status, v2::STATUS_NO_DEVICE, "op {op}");
            assert_eq!(reply.count, 0);
            assert!(valid_serial_v2_reply(&reply));
        }
    }

    #[test]
    fn no_device_is_answered_before_the_length_is_judged() {
        let reply = v2_reply(serve::<Fake>(None, &request_v2(v2::OP_READ, 0, &[])));
        assert_eq!(reply.status, v2::STATUS_NO_DEVICE);
        let reply = v2_reply(serve::<Fake>(None, &request_v2(v2::OP_READ, 49, &[])));
        assert_eq!(reply.status, v2::STATUS_NO_DEVICE);
    }

    #[test]
    fn a_v1_write_with_no_device_answers_no_device_in_v1() {
        let answer = serve::<Fake>(None, &request_v1(v1::OP_WRITE, 2, b"hi"));
        let Answer::V1(reply) = answer else {
            panic!("expected a v1 reply")
        };
        assert_eq!(reply.status, v1::STATUS_NO_DEVICE);
    }

    #[test]
    fn a_v1_write_reaches_the_port() {
        let mut port = Fake::default();
        let answer = serve(Some(&mut port), &request_v1(v1::OP_WRITE, 2, b"hi"));
        let Answer::V1(reply) = answer else {
            panic!("expected a v1 reply")
        };
        assert_eq!((reply.status, reply.bytes_written), (v1::STATUS_OK, 2));
        assert_eq!(port.written, b"hi");
    }

    #[test]
    fn a_v2_request_with_a_bad_operation_or_length_is_refused_with_a_port() {
        let mut port = Fake::default();
        let reply = v2_reply(serve(Some(&mut port), &request_v2(9, 1, b"x")));
        assert_eq!(reply.status, v2::STATUS_BAD_OP);
        let reply = v2_reply(serve(Some(&mut port), &request_v2(v2::OP_READ, 49, &[])));
        assert_eq!(reply.status, v2::STATUS_BAD_LENGTH);
        let reply = v2_reply(serve(Some(&mut port), &request_v2(v2::OP_WRITE, 53, b"x")));
        assert_eq!(reply.status, v2::STATUS_BAD_LENGTH);
        assert!(port.written.is_empty());
    }

    #[test]
    fn a_non_zero_reserved_field_is_malformed_and_the_next_write_still_works() {
        let mut port = Fake::default();
        let mut bytes = request_v2(v2::OP_WRITE, 1, b"x");
        bytes[v2::OFF_REQUEST_RESERVED] = 1;
        let reply = v2_reply(serve(Some(&mut port), &bytes));
        assert_eq!(reply.status, v2::STATUS_MALFORMED);
        let reply = v2_reply(serve(Some(&mut port), &request_v2(v2::OP_WRITE, 1, b"y")));
        assert_eq!(reply.status, v2::STATUS_OK);
        assert_eq!(port.written, b"y");
    }

    #[test]
    fn a_short_or_foreign_message_is_malformed() {
        let mut port = Fake::default();
        let reply = v2_reply(serve(Some(&mut port), &[1, 2, 3]));
        assert_eq!(reply.status, v2::STATUS_MALFORMED);
        let mut bytes = request_v2(v2::OP_WRITE, 1, b"x");
        bytes[0] ^= 0xff;
        let reply = v2_reply(serve(Some(&mut port), &bytes));
        assert_eq!(reply.status, v2::STATUS_MALFORMED);
    }
}
