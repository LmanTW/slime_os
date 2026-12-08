//! The SCOUT and HELLO datagrams of Zenoh scouting.
//!
//! A SCOUT asks which nodes are on a group. A HELLO names a node: its role, its ZID and the locators it listens on. Both sit
//! outside a session, so this codec shares nothing with [`crate::zenoh_profile0`] but its refusal classes. It opens no socket,
//! joins no group and reads no clock. Nothing here makes a node answer a SCOUT or connect to a locator a HELLO names: a locator
//! is text the sender chose, and it grants nothing.
//!
//! The wire records belong to eclipse-zenoh wire version `0x09`. The codec is stricter than the stock peer, which answered a
//! SCOUT with a trailing byte, an extension, a reserved header bit, a version other than 9, a ZID length with no ZID and a ZID
//! that ends in a zero byte. Each is refused here with a class from `contracts/zenoh-profile/v1`. Nothing allocates, and a
//! decoded message borrows from the datagram.

use crate::zenoh_profile0::Refusal;
use slime_proto::zenoh_profile as p;

#[cfg(test)]
#[path = "zenoh_scouting/tests.rs"]
mod tests;

/// The longest datagram read or written.
pub const MAX_DATAGRAM_BYTES: usize = 512;
/// The most locators a HELLO names.
pub const MAX_LOCATORS: usize = 4;
/// The longest locator, in bytes.
pub const MAX_LOCATOR_BYTES: usize = 64;
/// The longest ZID, in bytes.
pub const MAX_ZID_BYTES: usize = p::MAX_ZID_BYTES;
/// The only version byte read or written.
pub const VERSION: u8 = 9;

const _: () = assert!(p::PROTOCOL_VERSION == 9);

const ID_MASK: u8 = 0x1F;
const ID_SCOUT: u8 = 0x01;
const ID_HELLO: u8 = 0x02;
const FLAG_Z: u8 = 0x80;
const FLAG_RESERVED: u8 = 0x40;
const FLAG_L: u8 = 0x20;
const FLAG_I: u8 = 0x08;
const WHAT_MASK: u8 = 0x07;
const WHATAMI_MASK: u8 = 0x03;
const HELLO_RESERVED_FLAGS: u8 = 0x0C;

/// The locators of one HELLO, in wire order, each borrowed from the datagram.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Locators<'a> {
    items: [&'a str; MAX_LOCATORS],
    count: usize,
}

impl<'a> Locators<'a> {
    pub const EMPTY: Self = Self {
        items: [""; MAX_LOCATORS],
        count: 0,
    };

    pub fn as_slice(&self) -> &[&'a str] {
        &self.items[..self.count]
    }
}

/// A scouting message. A SCOUT's `what` is a bitmap of the roles it asks for: 1 router, 2 peer, 4 client. A HELLO's `whatami` is
/// a number: 0 router, 1 peer, 2 client. The two do not share an encoding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Message<'a> {
    Scout {
        what: u8,
        zid: Option<&'a [u8]>,
    },
    Hello {
        whatami: u8,
        zid: &'a [u8],
        locators: Locators<'a>,
    },
}

/// Whether a node of role `whatami` answers a SCOUT that asks for `what`: the role's own bit must be set.
pub const fn answers(what: u8, whatami: u8) -> bool {
    whatami <= p::WHATAMI_CLIENT as u8 && what & (1 << whatami) != 0
}

struct Reader<'a> {
    data: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, count: usize) -> Result<&'a [u8], Refusal> {
        let end = self.at.checked_add(count).ok_or(Refusal::Truncated)?;
        let chunk = self.data.get(self.at..end).ok_or(Refusal::Truncated)?;
        self.at = end;
        Ok(chunk)
    }

    fn u8(&mut self) -> Result<u8, Refusal> {
        let byte = *self.data.get(self.at).ok_or(Refusal::Truncated)?;
        self.at += 1;
        Ok(byte)
    }

    /// A canonical LEB128 unsigned integer. It is a count or a length, so a value that does not fit 32 bits is over the bound
    /// of 4 locators or 64 bytes, and is refused as `over-bound`.
    fn leb(&mut self) -> Result<u32, Refusal> {
        let mut value: u64 = 0;
        for count in 0..5u32 {
            let byte = self.u8()?;
            let low = byte & 0x7F;
            value |= u64::from(low) << (7 * count);
            if byte & 0x80 == 0 {
                if count > 0 && low == 0 {
                    return Err(Refusal::Leb128Noncanonical);
                }
                return u32::try_from(value).map_err(|_| Refusal::OverBound);
            }
        }
        Err(Refusal::Leb128Overflow)
    }
}

/// A ZID as it goes on the wire: 1 to 16 bytes, and not ending in a zero byte, which upstream normalises away.
fn wire_zid(zid: &[u8]) -> Result<&[u8], Refusal> {
    if zid.len() > MAX_ZID_BYTES {
        return Err(Refusal::OverBound);
    }
    match zid.last() {
        None | Some(0) => Err(Refusal::MalformedMessage),
        Some(_) => Ok(zid),
    }
}

fn zid_length_bits(zid: &[u8]) -> Result<u8, Refusal> {
    u8::try_from(zid.len() - 1).map_err(|_| Refusal::OverBound)
}

/// Reads one datagram. Every length is checked against its bound before any byte is taken, and a refusal names its class.
pub fn decode(datagram: &[u8]) -> Result<Message<'_>, Refusal> {
    let Some(&header) = datagram.first() else {
        return Err(Refusal::EmptyBatch);
    };
    if datagram.len() > MAX_DATAGRAM_BYTES {
        return Err(Refusal::OverBound);
    }
    let kind = header & ID_MASK;
    if kind != ID_SCOUT && kind != ID_HELLO {
        return Err(Refusal::UnsupportedMessage);
    }
    if header & FLAG_Z != 0 {
        return Err(Refusal::UnsupportedExtension);
    }
    if header & FLAG_RESERVED != 0 || (kind == ID_SCOUT && header & FLAG_L != 0) {
        return Err(Refusal::MalformedMessage);
    }
    let mut reader = Reader {
        data: datagram,
        at: 1,
    };
    let version = reader.u8()?;
    let flags = reader.u8()?;
    if version != VERSION {
        return Err(Refusal::UnsupportedVersion);
    }
    let message = if kind == ID_SCOUT {
        let zid = if flags & FLAG_I != 0 {
            Some(read_zid(&mut reader, flags)?)
        } else if flags >> 4 != 0 {
            return Err(Refusal::MalformedMessage);
        } else {
            None
        };
        Message::Scout {
            what: flags & WHAT_MASK,
            zid,
        }
    } else {
        if flags & WHATAMI_MASK == WHATAMI_MASK {
            return Err(Refusal::UnsupportedWhatami);
        }
        if flags & HELLO_RESERVED_FLAGS != 0 {
            return Err(Refusal::MalformedMessage);
        }
        let zid = read_zid(&mut reader, flags)?;
        let locators = if header & FLAG_L != 0 {
            read_locators(&mut reader)?
        } else {
            Locators::EMPTY
        };
        Message::Hello {
            whatami: flags & WHATAMI_MASK,
            zid,
            locators,
        }
    };
    if reader.at != datagram.len() {
        return Err(Refusal::TrailingBytes);
    }
    Ok(message)
}

fn read_zid<'a>(reader: &mut Reader<'a>, flags: u8) -> Result<&'a [u8], Refusal> {
    let zid = reader.take(1 + usize::from(flags >> 4))?;
    if zid.last() == Some(&0) {
        return Err(Refusal::MalformedMessage);
    }
    Ok(zid)
}

fn read_locators<'a>(reader: &mut Reader<'a>) -> Result<Locators<'a>, Refusal> {
    let count = usize::try_from(reader.leb()?).map_err(|_| Refusal::OverBound)?;
    if count == 0 {
        return Err(Refusal::MalformedMessage);
    }
    if count > MAX_LOCATORS {
        return Err(Refusal::OverBound);
    }
    let mut locators = Locators::EMPTY;
    for slot in 0..count {
        let length = usize::try_from(reader.leb()?).map_err(|_| Refusal::OverBound)?;
        if length == 0 {
            return Err(Refusal::MalformedMessage);
        }
        if length > MAX_LOCATOR_BYTES {
            return Err(Refusal::OverBound);
        }
        let text =
            core::str::from_utf8(reader.take(length)?).map_err(|_| Refusal::MalformedMessage)?;
        locators.items[slot] = text;
    }
    locators.count = count;
    Ok(locators)
}

/// Writes a SCOUT for the roles in `what` and returns its length. A ZID, when given, names the sender.
pub fn encode_scout(out: &mut [u8], what: u8, zid: Option<&[u8]>) -> Result<usize, Refusal> {
    if what > WHAT_MASK {
        return Err(Refusal::MalformedMessage);
    }
    let mut flags = what;
    let body: &[u8] = match zid {
        Some(zid) => {
            let zid = wire_zid(zid)?;
            flags |= FLAG_I | (zid_length_bits(zid)? << 4);
            zid
        }
        None => &[],
    };
    let total = 3 + body.len();
    let dst = out.get_mut(..total).ok_or(Refusal::OverBound)?;
    dst[0] = ID_SCOUT;
    dst[1] = VERSION;
    dst[2] = flags;
    dst[3..].copy_from_slice(body);
    Ok(total)
}

/// Writes a HELLO for a node of role `whatami` and returns its length. `locators` are written in the order given.
pub fn encode_hello(
    out: &mut [u8],
    whatami: u8,
    zid: &[u8],
    locators: &[&str],
) -> Result<usize, Refusal> {
    if u32::from(whatami) > p::WHATAMI_CLIENT {
        return Err(Refusal::UnsupportedWhatami);
    }
    if locators.len() > MAX_LOCATORS
        || locators
            .iter()
            .any(|locator| locator.len() > MAX_LOCATOR_BYTES)
    {
        return Err(Refusal::OverBound);
    }
    let zid = wire_zid(zid)?;
    if locators.iter().any(|locator| locator.is_empty()) {
        return Err(Refusal::MalformedMessage);
    }
    // A count of at most four and a length of at most 64 are each one LEB128 byte.
    let listed: usize = if locators.is_empty() {
        0
    } else {
        1 + locators
            .iter()
            .map(|locator| 1 + locator.len())
            .sum::<usize>()
    };
    let total = 3 + zid.len() + listed;
    let dst = out.get_mut(..total).ok_or(Refusal::OverBound)?;
    dst[0] = ID_HELLO | if locators.is_empty() { 0 } else { FLAG_L };
    dst[1] = VERSION;
    dst[2] = whatami | (zid_length_bits(zid)? << 4);
    let mut at = 3;
    dst[at..at + zid.len()].copy_from_slice(zid);
    at += zid.len();
    if !locators.is_empty() {
        dst[at] = u8::try_from(locators.len()).map_err(|_| Refusal::OverBound)?;
        at += 1;
        for locator in locators {
            dst[at] = u8::try_from(locator.len()).map_err(|_| Refusal::OverBound)?;
            at += 1;
            dst[at..at + locator.len()].copy_from_slice(locator.as_bytes());
            at += locator.len();
        }
    }
    Ok(total)
}
