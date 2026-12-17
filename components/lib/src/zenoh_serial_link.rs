//! A [`ByteLink`] over a serial device that frames each Zenoh batch as one z-serial frame.
//!
//! A [`LinkOf`](crate::zenoh_link::LinkOf) reads and writes a stream whose batches carry a 2-byte little-endian length. A serial
//! line carries one z-serial frame for each batch and no length. This adapter sits between them. It strips the length from each
//! batch the link sends and writes the frame to the device in writes of at most [`WRITE_MAX`] bytes. It reads frames back in
//! reads of at most [`READ_MAX`] bytes, runs the [`Receiver`] of `zenoh_serial`, and restores the length on each frame it
//! delivers.
//!
//! The device is a trait, and the exam's test device implements it. A later item implements it over the driver's endpoint. A
//! device failure resets the link. A frame with no data is dropped and counted, because the link reads a zero length as an empty
//! batch and ends. The adapter holds no receive ring: it feeds the receiver from the device's last reply and reads again only
//! when that reply is spent and the link has taken the last frame.
//!
//! The adapter takes a whole batch before it writes a byte, so a prefix of 0 or above [`MAX_DATA`] resets the link with nothing
//! on the device. The frame it has built may outlast one call when the device takes part of it. The link treats a batch as sent
//! once `send` accepts its last byte, and it does not call `send` again for it, so [`recv`](ByteLink::recv) also writes what is
//! left of the frame. An open link calls `recv` on every pump. A closed link and a link whose framer is full do not, so while
//! [`write_pending`](SerialLink::write_pending) is true the owner calls `recv` with an empty buffer until it is false.
//! `scripts/lib/zenoh_serial_link_exam.py` judges what the test prints.

use crate::zenoh_link::{ByteLink, LinkError};
use crate::zenoh_serial::{MAX_DATA, MAX_WIRE, Receiver, encode};

/// The most bytes one device write takes: the payload of `serial-device` v2.
pub const WRITE_MAX: usize = 52;
/// The most bytes one device read returns: the data of `serial-device` v2.
pub const READ_MAX: usize = 48;
const LENGTH_BYTES: usize = 2;
const SENTINEL: u8 = 0;

/// Why a device call failed. Each variant resets the link.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeviceError {
    /// No device is behind the port.
    NoDevice,
    /// The device reported a fault.
    Fault,
    /// The reply was not a valid `serial-device` v2 reply.
    BadReply,
}

/// The serial device the adapter calls. It takes at most [`WRITE_MAX`] bytes in a write and returns at most [`READ_MAX`] in a
/// read.
pub trait Device {
    /// Writes a prefix of `bytes` and returns how many it took. `Ok(0)` means it took none.
    fn write(&mut self, bytes: &[u8]) -> Result<usize, DeviceError>;
    /// Reads the bytes ready now into `out` and returns how many. `Ok(0)` means none are ready.
    fn read(&mut self, out: &mut [u8]) -> Result<usize, DeviceError>;
}

/// The adapter over one device.
pub struct SerialLink<D: Device> {
    device: D,
    receiver: Receiver,
    /// The frame being written and how much of it the device has taken. `wire_len` is 0 when no frame is pending.
    wire: [u8; MAX_WIRE],
    wire_len: usize,
    wire_sent: usize,
    /// The length prefix and the batch being collected from the link's stream.
    prefix: [u8; LENGTH_BYTES],
    prefix_len: usize,
    batch: [u8; MAX_DATA],
    batch_len: usize,
    batch_want: usize,
    /// The last reply of the device, and how much of it the receiver has taken.
    reply: [u8; READ_MAX],
    reply_len: usize,
    reply_pos: usize,
    /// The frame the receiver delivered, behind its length, and how much of it the link has read.
    inbound: [u8; LENGTH_BYTES + MAX_DATA],
    inbound_len: usize,
    inbound_read: usize,
    /// Frames with no data, which the adapter drops itself.
    empty: u32,
    failed: bool,
}

impl<D: Device> SerialLink<D> {
    pub const fn new(device: D) -> Self {
        Self {
            device,
            receiver: Receiver::new(),
            wire: [0; MAX_WIRE],
            wire_len: 0,
            wire_sent: 0,
            prefix: [0; LENGTH_BYTES],
            prefix_len: 0,
            batch: [0; MAX_DATA],
            batch_len: 0,
            batch_want: 0,
            reply: [0; READ_MAX],
            reply_len: 0,
            reply_pos: 0,
            inbound: [0; LENGTH_BYTES + MAX_DATA],
            inbound_len: 0,
            inbound_read: 0,
            empty: 0,
            failed: false,
        }
    }

    /// The frames dropped so far: the receiver's drops, and the frames that carried no data.
    pub const fn dropped(&self) -> u32 {
        self.empty + self.receiver.dropped()
    }

    /// Whether part of a frame is still waiting for the device.
    pub const fn write_pending(&self) -> bool {
        self.wire_len != 0
    }

    pub const fn device(&self) -> &D {
        &self.device
    }

    pub fn device_mut(&mut self) -> &mut D {
        &mut self.device
    }

    fn reset(&mut self) -> LinkError {
        self.failed = true;
        LinkError::Reset
    }

    /// Writes what is left of the pending frame, at most [`WRITE_MAX`] bytes at a time, until the device takes none.
    fn flush(&mut self) -> Result<(), LinkError> {
        while self.wire_sent < self.wire_len {
            let end = (self.wire_sent + WRITE_MAX).min(self.wire_len);
            let took = match self.device.write(&self.wire[self.wire_sent..end]) {
                Ok(took) => took.min(end - self.wire_sent),
                Err(_) => return Err(self.reset()),
            };
            if took == 0 {
                return Ok(());
            }
            self.wire_sent += took;
        }
        self.wire_len = 0;
        self.wire_sent = 0;
        Ok(())
    }

    /// Takes the next frame from the device into `inbound`, or leaves `inbound` empty when the device has none ready.
    fn fill(&mut self) -> Result<(), LinkError> {
        while self.inbound_read >= self.inbound_len {
            if self.reply_pos >= self.reply_len {
                let got = match self.device.read(&mut self.reply) {
                    Ok(got) => got.min(READ_MAX),
                    Err(_) => return Err(self.reset()),
                };
                if got == 0 {
                    return Ok(());
                }
                self.reply_len = got;
                self.reply_pos = 0;
            }
            // Feed up to the first sentinel: a frame ends there, so one push delivers at most one frame.
            let rest = &self.reply[self.reply_pos..self.reply_len];
            let end = rest
                .iter()
                .position(|byte| *byte == SENTINEL)
                .map_or(rest.len(), |at| at + 1);
            self.receiver.push(&rest[..end], |data| {
                if data.is_empty() {
                    self.empty += 1;
                } else {
                    self.inbound[..LENGTH_BYTES]
                        .copy_from_slice(&(data.len() as u16).to_le_bytes());
                    self.inbound[LENGTH_BYTES..LENGTH_BYTES + data.len()].copy_from_slice(data);
                    self.inbound_len = LENGTH_BYTES + data.len();
                    self.inbound_read = 0;
                }
            });
            self.reply_pos += end;
        }
        Ok(())
    }
}

impl<D: Device> ByteLink for SerialLink<D> {
    fn send(&mut self, buf: &[u8]) -> Result<usize, LinkError> {
        if self.failed {
            return Err(LinkError::Reset);
        }
        // A frame still in `wire` goes first, and no new batch is accepted until the device has taken it.
        if self.wire_len != 0 {
            self.flush()?;
            if self.wire_len != 0 {
                return Ok(0);
            }
        }
        let mut taken = 0;
        while taken < buf.len() {
            if self.prefix_len < LENGTH_BYTES {
                self.prefix[self.prefix_len] = buf[taken];
                self.prefix_len += 1;
                taken += 1;
                if self.prefix_len == LENGTH_BYTES {
                    let want = usize::from(u16::from_le_bytes(self.prefix));
                    if want == 0 || want > MAX_DATA {
                        return Err(self.reset());
                    }
                    self.batch_want = want;
                    self.batch_len = 0;
                }
                continue;
            }
            let copy = (self.batch_want - self.batch_len).min(buf.len() - taken);
            self.batch[self.batch_len..self.batch_len + copy]
                .copy_from_slice(&buf[taken..taken + copy]);
            self.batch_len += copy;
            taken += copy;
            if self.batch_len == self.batch_want {
                self.prefix_len = 0;
                match encode(&self.batch[..self.batch_len], &mut self.wire) {
                    Ok(length) => {
                        self.wire_len = length;
                        self.wire_sent = 0;
                    }
                    Err(_) => return Err(self.reset()),
                }
                self.flush()?;
                if self.wire_len != 0 {
                    return Ok(taken);
                }
            }
        }
        Ok(taken)
    }

    fn recv(&mut self, buf: &mut [u8]) -> Result<usize, LinkError> {
        if self.failed {
            return Err(LinkError::Reset);
        }
        if self.wire_len != 0 {
            self.flush()?;
        }
        self.fill()?;
        let take = (self.inbound_len - self.inbound_read).min(buf.len());
        buf[..take].copy_from_slice(&self.inbound[self.inbound_read..self.inbound_read + take]);
        self.inbound_read += take;
        Ok(take)
    }

    fn eof(&self) -> bool {
        false
    }
}

// The exam's test sits at the foot of this module, so its name is `zenoh_serial_link::the_link_exam`, the one the judge pins.
#[cfg(test)]
include!("zenoh_serial_link_tests.rs");
