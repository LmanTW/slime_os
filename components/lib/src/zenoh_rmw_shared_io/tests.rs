//! Host tests for the shared transport.
//!
//! One scripted transport serves two connections, and a `Wire` for each is the connection of a stream. The test prints one
//! `[zenoh-exam] sharedio ...` line for each thing it did, and `scripts/lib/zenoh_rmw_shared_io_exam.py` owns what those lines must be.
//! The adapter for the network service's own `NetworkIo` needs `component-runtime` and a service, so no host test reaches it. Its
//! only logic, the reduction of a service reply, is `reply_from`, which this test does reach.

use super::*;
use crate::zenoh_link::ByteLink;
use crate::zenoh_node::Stream;
use std::collections::VecDeque;
use std::string::String;
use std::vec::Vec;

fn line(text: &str) {
    std::println!("[zenoh-exam] sharedio {text}");
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut out = String::new();
    for byte in bytes {
        write!(out, "{byte:02x}").expect("a string takes the digits");
    }
    if out.is_empty() {
        String::from("-")
    } else {
        out
    }
}

/// One connection of the scripted transport: what it will read, what it was written, and whether it is reset.
#[derive(Default)]
struct Slot {
    to_read: VecDeque<u8>,
    written: Vec<u8>,
    reset: bool,
    end: bool,
    /// A read that moves bytes also carries the end flag, as a service may answer.
    flag_data: bool,
}

/// A transport that serves several connections by index, and logs which connection each operation named.
#[derive(Default)]
struct Scripted {
    slots: [Slot; 2],
    log: Vec<String>,
}

impl Transport for Scripted {
    type Conn = usize;

    fn send(&mut self, conn: &usize, bytes: &[u8]) -> Result<Reply, LinkError> {
        self.log.push(std::format!("send {conn}"));
        let slot = &mut self.slots[*conn];
        if slot.reset {
            return Ok(reply_from(false, net::STATUS_RESET, 0, 0));
        }
        slot.written.extend_from_slice(bytes);
        Ok(reply_from(true, net::STATUS_SUCCESS, bytes.len() as u64, 0))
    }

    fn recv(&mut self, conn: &usize, bytes: &mut [u8]) -> Result<Reply, LinkError> {
        self.log.push(std::format!("recv {conn}"));
        let slot = &mut self.slots[*conn];
        if slot.reset {
            return Ok(reply_from(false, net::STATUS_RESET, 0, 0));
        }
        let mut count = 0;
        while count < bytes.len() {
            match slot.to_read.pop_front() {
                Some(byte) => {
                    bytes[count] = byte;
                    count += 1;
                }
                None => break,
            }
        }
        if count == 0 && slot.end {
            return Ok(reply_from(
                true,
                net::STATUS_SUCCESS,
                0,
                net::FLAG_END_OF_STREAM,
            ));
        }
        if count == 0 {
            return Ok(reply_from(false, net::STATUS_WOULD_BLOCK, 0, 0));
        }
        let flag = if slot.flag_data {
            net::FLAG_END_OF_STREAM
        } else {
            0
        };
        Ok(reply_from(true, net::STATUS_SUCCESS, count as u64, flag))
    }
}

fn flags(reply: &Reply) -> String {
    std::format!(
        "success={} status={} moved={} end={}",
        reply.success,
        reply.status,
        reply.transferred,
        reply.end_of_stream
    )
}

#[test]
fn the_shared_io_exam() {
    let Ok(payload) = std::env::var("ZENOH_RMW_SHAREDIO_BYTES") else {
        return;
    };
    let fields: Vec<&str> = payload.split(' ').collect();
    let unhex = |text: &str| -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(&text[at..at + 2], 16).expect("hex digits"))
            .collect()
    };
    let (first, second) = (unhex(fields[0]), unhex(fields[1]));

    // Two connections of one transport carry different bytes, and each stream reads only its own.
    let shared = Shared::new(Scripted::default());
    {
        let mut inner = shared.inner.borrow_mut();
        inner.slots[0].to_read.extend(first.iter().copied());
        inner.slots[1].to_read.extend(second.iter().copied());
    }
    let (conn_a, conn_b) = (0usize, 1usize);
    let mut a = Stream::new(shared.wire(&conn_a));
    let mut b = Stream::new(shared.wire(&conn_b));
    let mut buffer = [0u8; 1024];
    let moved = b.recv(&mut buffer).expect("the second connection reads");
    line(&std::format!(
        "read second moved={moved} bytes={}",
        hex(&buffer[..moved])
    ));
    let moved = a.recv(&mut buffer).expect("the first connection reads");
    line(&std::format!(
        "read first moved={moved} bytes={}",
        hex(&buffer[..moved])
    ));
    let moved = a.send(&second).expect("the first connection writes");
    line(&std::format!("wrote first moved={moved}"));
    let moved = b.send(&first).expect("the second connection writes");
    line(&std::format!("wrote second moved={moved}"));
    {
        let inner = shared.inner.borrow();
        line(&std::format!(
            "carried first={} second={}",
            hex(&inner.slots[0].written),
            hex(&inner.slots[1].written)
        ));
        line(&std::format!("order {}", inner.log.join(",")));
    }

    // A connection that has nothing to read answers would-block, which moves nothing and is not an error.
    let moved = a
        .recv(&mut buffer)
        .expect("an empty connection is not an error");
    line(&std::format!("idle first moved={moved}"));

    // A reply that moved bytes and carries the end flag is data, and it does not end the stream.
    {
        let mut inner = shared.inner.borrow_mut();
        inner.slots[0].to_read.extend([1u8, 2, 3]);
        inner.slots[0].flag_data = true;
    }
    let moved = a.recv(&mut buffer).expect("data is not an end");
    shared.inner.borrow_mut().slots[0].flag_data = false;
    line(&std::format!("flagged first moved={moved} eof={}", a.eof()));

    // One connection's reset ends its stream and nothing else.
    shared.inner.borrow_mut().slots[0].reset = true;
    let first_result = a.send(&first);
    let second_result = b.send(&second);
    line(&std::format!(
        "reset first={} second={}",
        first_result.map_or_else(
            |error| std::format!("{error:?}"),
            |moved| std::format!("moved {moved}")
        ),
        second_result.map_or_else(
            |error| std::format!("{error:?}"),
            |moved| std::format!("moved {moved}")
        )
    ));

    // The end of one stream is that stream's own.
    shared.inner.borrow_mut().slots[1].end = true;
    let moved = b.recv(&mut buffer).expect("the end is not an error");
    line(&std::format!(
        "end second moved={moved} eof={} first-eof={}",
        b.eof(),
        a.eof()
    ));

    // A borrow held across an operation ends the stream and does not panic.
    let guard = shared.inner.borrow_mut();
    let refused = b.send(&second);
    let unread = b.recv(&mut buffer);
    drop(guard);
    line(&std::format!(
        "held send={} recv={}",
        refused.map_or_else(
            |error| std::format!("{error:?}"),
            |moved| std::format!("moved {moved}")
        ),
        unread.map_or_else(
            |error| std::format!("{error:?}"),
            |moved| std::format!("moved {moved}")
        )
    ));
    let moved = b.send(&second).expect("the borrow is free again");
    line(&std::format!("freed moved={moved}"));

    // The reduction of a service reply is the one piece of the network service's adapter that the host reaches.
    for (label, success, status, transferred, flag) in [
        ("sent", true, net::STATUS_SUCCESS, 5u64, 0u32),
        ("blocked", false, net::STATUS_WOULD_BLOCK, 0, 0),
        ("reset", false, net::STATUS_RESET, 0, 0),
        (
            "ended",
            true,
            net::STATUS_SUCCESS,
            0,
            net::FLAG_END_OF_STREAM,
        ),
        ("flagged-with-bytes", true, net::STATUS_SUCCESS, 3, 1),
        ("flagged-and-more", true, net::STATUS_SUCCESS, 0, 3),
        ("flagged-and-reset", false, net::STATUS_RESET, 0, 1),
    ] {
        line(&std::format!(
            "reply {label} flags={flag} {}",
            flags(&reply_from(success, status, transferred, flag))
        ));
    }
}
