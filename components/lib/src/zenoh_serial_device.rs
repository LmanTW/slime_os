//! A [`Device`] over `serial-device` v2: each call of the serial adapter is one request, and each reply is the call's result.
//!
//! The binding is generic over a [`Peer`], which takes a 64-byte request and returns a 64-byte reply. A component supplies a peer
//! over its endpoint call. The host test supplies a scripted peer, and a peer that runs `pl011_serve::serve` over a fake port.
//!
//! A write of 1 to 52 bytes is one OP_WRITE request. A timeout reply is a prefix, so it is a count and not an error. A read into
//! a buffer is one OP_READ request whose length is the buffer, capped at 48. A call with no byte sends no request.
//!
//! A reply of no-device is [`DeviceError::NoDevice`]. Every other refusal, and a read that times out, is [`DeviceError::Fault`].
//! A missing reply, a reply that is not a valid v2 reply, and a count the request could not have moved are
//! [`DeviceError::BadReply`]. The binding never waits and never retries.
//! `scripts/lib/zenoh_serial_device_exam.py` judges what the test prints.

use crate::pl011_probe::Peer;
use crate::zenoh_serial_link::{Device, DeviceError};
use slime_proto::serial_device_v2::{
    FORMAT_VERSION, MAX_PAYLOAD, MAX_READ, OP_READ, OP_WRITE, SERIAL_MAGIC, STATUS_NO_DEVICE,
    STATUS_OK, STATUS_TIMEOUT, WireSerialReply, WireSerialRequest,
};
use slime_proto::valid_serial_v2_reply;

/// The serial adapter's device, reached through one peer.
pub struct SerialDevice<P: Peer> {
    peer: P,
}

impl<P: Peer> SerialDevice<P> {
    pub const fn new(peer: P) -> Self {
        Self { peer }
    }

    pub const fn peer(&self) -> &P {
        &self.peer
    }

    /// Sends one request and returns the reply, or [`DeviceError::BadReply`] when the peer answers nothing valid.
    fn ask(
        &mut self,
        op: u8,
        length: usize,
        payload: &[u8],
    ) -> Result<WireSerialReply, DeviceError> {
        let mut body = [0u8; MAX_PAYLOAD];
        body[..payload.len()].copy_from_slice(payload);
        let request = WireSerialRequest {
            magic: SERIAL_MAGIC,
            version: FORMAT_VERSION,
            op,
            flags: 0,
            length: length as u16,
            reserved: [0; 2],
            payload: body,
        };
        let bytes = self
            .peer
            .call(&request.encode())
            .ok_or(DeviceError::BadReply)?;
        WireSerialReply::decode(&bytes)
            .filter(valid_serial_v2_reply)
            .ok_or(DeviceError::BadReply)
    }
}

fn refusal(status: i32) -> DeviceError {
    if status == STATUS_NO_DEVICE {
        DeviceError::NoDevice
    } else {
        DeviceError::Fault
    }
}

impl<P: Peer> Device for SerialDevice<P> {
    fn write(&mut self, bytes: &[u8]) -> Result<usize, DeviceError> {
        if bytes.is_empty() {
            return Ok(0);
        }
        let length = bytes.len().min(MAX_PAYLOAD);
        let reply = self.ask(OP_WRITE, length, &bytes[..length])?;
        let count = usize::from(reply.count);
        match reply.status {
            STATUS_OK if count == length => Ok(count),
            STATUS_TIMEOUT if count <= length => Ok(count),
            STATUS_OK | STATUS_TIMEOUT => Err(DeviceError::BadReply),
            status => Err(refusal(status)),
        }
    }

    fn read(&mut self, out: &mut [u8]) -> Result<usize, DeviceError> {
        if out.is_empty() {
            return Ok(0);
        }
        let length = out.len().min(MAX_READ);
        let reply = self.ask(OP_READ, length, &[])?;
        let count = usize::from(reply.count);
        match reply.status {
            STATUS_OK if count <= length => {
                out[..count].copy_from_slice(&reply.data[..count]);
                Ok(count)
            }
            STATUS_OK => Err(DeviceError::BadReply),
            status => Err(refusal(status)),
        }
    }
}

// The exam's test sits at the foot of this module, so its name is `zenoh_serial_device::the_device_exam`, the one the judge pins.
#[cfg(test)]
include!("zenoh_serial_device_tests.rs");
