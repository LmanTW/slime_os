//! The link-state body of a Zenoh OAM message, the gossip of a stock peer or router.
//!
//! After the handshake, an eclipse-zenoh node tells its neighbour which nodes it knows. Each telling is an OAM of id 1 whose
//! body lists link-state records: a node id, a sequence number, the node's ZID and role, the locators it listens on, and the ids
//! of the nodes it links to. The session accepts that OAM and ignores its body. This module reads and writes the body and does
//! nothing more. It keeps no routing table, sends nothing and reads no clock. A locator in a record is text the sender chose,
//! and it grants nothing.
//!
//! The wire records belong to eclipse-zenoh 1.0.0. The codec is stricter than the stock reader as the upstream source reads: that
//! reader ignores an option bit it does not name and accepts a body with no record. This codec refuses both. It also refuses a ZID
//! that ends in a zero byte, as the Profile 0 decoder does. Every refusal is a class of `contracts/zenoh-profile/v1`. Nothing
//! allocates, and a decoded record borrows from the body.

use crate::zenoh_profile0::Refusal;

#[cfg(test)]
#[path = "zenoh_linkstate/tests.rs"]
mod tests;

/// The longest body, read or written.
pub const MAX_BODY_BYTES: usize = 512;
/// The most records in a body.
pub const MAX_RECORDS: usize = 8;
/// The most links in a record.
pub const MAX_LINKS: usize = 8;
/// The most locators in a record.
pub const MAX_LOCATORS: usize = 4;
/// The longest locator, in bytes.
pub const MAX_LOCATOR_BYTES: usize = 64;
/// The longest ZID, in bytes.
pub const MAX_ZID_BYTES: usize = 16;
/// The largest node id, sequence number or link: they are read as 32-bit numbers.
pub const MAX_VALUE: u64 = u32::MAX as u64;

/// The `whatami` byte of a record: 1 router, 2 peer, 4 client. A HELLO carries another encoding.
pub const ROLE_ROUTER: u8 = 1;
pub const ROLE_PEER: u8 = 2;
pub const ROLE_CLIENT: u8 = 4;

const OPT_PID: u32 = 1;
const OPT_WAI: u32 = 2;
const OPT_LOC: u32 = 4;
const OPT_MASK: u32 = OPT_PID | OPT_WAI | OPT_LOC;

/// The locators of one record, in wire order. `new` refuses more than 4 of them, one over 64 bytes and an empty one.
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

    pub fn new(items: &[&'a str]) -> Result<Self, Refusal> {
        if items.len() > MAX_LOCATORS || items.iter().any(|item| item.len() > MAX_LOCATOR_BYTES) {
            return Err(Refusal::OverBound);
        }
        if items.iter().any(|item| item.is_empty()) {
            return Err(Refusal::MalformedMessage);
        }
        let mut out = Self::EMPTY;
        out.items[..items.len()].copy_from_slice(items);
        out.count = items.len();
        Ok(out)
    }

    pub fn as_slice(&self) -> &[&'a str] {
        &self.items[..self.count]
    }
}

/// The ids of the nodes one record links to. `new` refuses more than 8 of them and one above 32 bits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Links {
    items: [u32; MAX_LINKS],
    count: usize,
}

impl Links {
    pub const EMPTY: Self = Self {
        items: [0; MAX_LINKS],
        count: 0,
    };

    pub fn new(items: &[u64]) -> Result<Self, Refusal> {
        if items.len() > MAX_LINKS || items.iter().any(|&item| item > MAX_VALUE) {
            return Err(Refusal::OverBound);
        }
        let mut out = Self::EMPTY;
        for (slot, &item) in out.items.iter_mut().zip(items) {
            *slot = u32::try_from(item).map_err(|_| Refusal::OverBound)?;
        }
        out.count = items.len();
        Ok(out)
    }

    pub fn as_slice(&self) -> &[u32] {
        &self.items[..self.count]
    }
}

/// One link-state record. An absent ZID, role or locator list is `None`, and an empty locator list is `Some` with no item.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Record<'a> {
    pub psid: u64,
    pub sn: u64,
    pub zid: Option<&'a [u8]>,
    pub role: Option<u8>,
    pub locators: Option<Locators<'a>>,
    pub links: Links,
}

impl Record<'_> {
    const EMPTY: Self = Self {
        psid: 0,
        sn: 0,
        zid: None,
        role: None,
        locators: None,
        links: Links::EMPTY,
    };
}

/// The records of one body.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Body<'a> {
    records: [Record<'a>; MAX_RECORDS],
    count: usize,
}

impl<'a> Body<'a> {
    pub fn records(&self) -> &[Record<'a>] {
        &self.records[..self.count]
    }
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

    /// A canonical LEB128 unsigned integer of up to 5 bytes. A value above 32 bits is over every bound this module holds.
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

    fn length(&mut self) -> Result<usize, Refusal> {
        usize::try_from(self.leb()?).map_err(|_| Refusal::OverBound)
    }
}

/// Reads one link-state body. Every count and length is checked against its bound before the bytes it names are taken.
pub fn decode(body: &[u8]) -> Result<Body<'_>, Refusal> {
    if body.len() > MAX_BODY_BYTES {
        return Err(Refusal::OverBound);
    }
    let mut reader = Reader { data: body, at: 0 };
    let count = reader.length()?;
    if count == 0 {
        return Err(Refusal::MalformedMessage);
    }
    if count > MAX_RECORDS {
        return Err(Refusal::OverBound);
    }
    let mut out = Body {
        records: [Record::EMPTY; MAX_RECORDS],
        count,
    };
    for slot in 0..count {
        out.records[slot] = read_record(&mut reader)?;
    }
    if reader.at != body.len() {
        return Err(Refusal::TrailingBytes);
    }
    Ok(out)
}

fn read_record<'a>(reader: &mut Reader<'a>) -> Result<Record<'a>, Refusal> {
    let options = reader.leb()?;
    if options & !OPT_MASK != 0 {
        return Err(Refusal::MalformedMessage);
    }
    let psid = u64::from(reader.leb()?);
    let sn = u64::from(reader.leb()?);
    let zid = if options & OPT_PID != 0 {
        let length = reader.length()?;
        if length == 0 {
            return Err(Refusal::MalformedMessage);
        }
        if length > MAX_ZID_BYTES {
            return Err(Refusal::OverBound);
        }
        let zid = reader.take(length)?;
        if zid.last() == Some(&0) {
            return Err(Refusal::MalformedMessage);
        }
        Some(zid)
    } else {
        None
    };
    let role = if options & OPT_WAI != 0 {
        match reader.u8()? {
            byte @ (ROLE_ROUTER | ROLE_PEER | ROLE_CLIENT) => Some(byte),
            _ => return Err(Refusal::UnsupportedWhatami),
        }
    } else {
        None
    };
    let locators = if options & OPT_LOC != 0 {
        Some(read_locators(reader)?)
    } else {
        None
    };
    let linked = reader.length()?;
    if linked > MAX_LINKS {
        return Err(Refusal::OverBound);
    }
    let mut links = Links::EMPTY;
    for slot in 0..linked {
        links.items[slot] = reader.leb()?;
    }
    links.count = linked;
    Ok(Record {
        psid,
        sn,
        zid,
        role,
        locators,
        links,
    })
}

fn read_locators<'a>(reader: &mut Reader<'a>) -> Result<Locators<'a>, Refusal> {
    let listed = reader.length()?;
    if listed > MAX_LOCATORS {
        return Err(Refusal::OverBound);
    }
    let mut locators = Locators::EMPTY;
    for slot in 0..listed {
        let length = reader.length()?;
        if length == 0 {
            return Err(Refusal::MalformedMessage);
        }
        if length > MAX_LOCATOR_BYTES {
            return Err(Refusal::OverBound);
        }
        locators.items[slot] =
            core::str::from_utf8(reader.take(length)?).map_err(|_| Refusal::MalformedMessage)?;
    }
    locators.count = listed;
    Ok(locators)
}

struct Writer<'a> {
    out: &'a mut [u8],
    at: usize,
    limit: usize,
}

impl Writer<'_> {
    fn put(&mut self, bytes: &[u8]) -> Result<(), Refusal> {
        let end = self.at + bytes.len();
        if end > self.limit {
            return Err(Refusal::OverBound);
        }
        self.out[self.at..end].copy_from_slice(bytes);
        self.at = end;
        Ok(())
    }

    fn leb(&mut self, mut value: u64) -> Result<(), Refusal> {
        loop {
            let low = (value & 0x7F) as u8;
            value >>= 7;
            if value == 0 {
                return self.put(&[low]);
            }
            self.put(&[low | 0x80])?;
        }
    }
}

/// Writes a link-state body for `records` into `out` and returns its length. A body over 512 bytes is refused.
///
/// The encoder writes as it checks. It refuses with the class of the first fault it reaches, in record order, so a body that
/// passes 512 bytes before a later record's own fault is `over-bound`, not that fault.
pub fn encode(out: &mut [u8], records: &[Record<'_>]) -> Result<usize, Refusal> {
    if records.is_empty() {
        return Err(Refusal::MalformedMessage);
    }
    if records.len() > MAX_RECORDS {
        return Err(Refusal::OverBound);
    }
    let limit = out.len().min(MAX_BODY_BYTES);
    let mut writer = Writer { out, at: 0, limit };
    writer.leb(records.len() as u64)?;
    for record in records {
        write_record(&mut writer, record)?;
    }
    Ok(writer.at)
}

fn write_record(writer: &mut Writer<'_>, record: &Record<'_>) -> Result<(), Refusal> {
    if record.psid > MAX_VALUE || record.sn > MAX_VALUE {
        return Err(Refusal::OverBound);
    }
    let mut options = 0;
    if record.zid.is_some() {
        options |= OPT_PID;
    }
    if record.role.is_some() {
        options |= OPT_WAI;
    }
    if record.locators.is_some() {
        options |= OPT_LOC;
    }
    writer.leb(u64::from(options))?;
    writer.leb(record.psid)?;
    writer.leb(record.sn)?;
    if let Some(zid) = record.zid {
        if zid.len() > MAX_ZID_BYTES {
            return Err(Refusal::OverBound);
        }
        if zid.last().is_none_or(|&last| last == 0) {
            return Err(Refusal::MalformedMessage);
        }
        writer.leb(zid.len() as u64)?;
        writer.put(zid)?;
    }
    if let Some(role) = record.role {
        if !matches!(role, ROLE_ROUTER | ROLE_PEER | ROLE_CLIENT) {
            return Err(Refusal::UnsupportedWhatami);
        }
        writer.put(&[role])?;
    }
    if let Some(locators) = record.locators {
        writer.leb(locators.as_slice().len() as u64)?;
        for locator in locators.as_slice() {
            writer.leb(locator.len() as u64)?;
            writer.put(locator.as_bytes())?;
        }
    }
    writer.leb(record.links.as_slice().len() as u64)?;
    for &link in record.links.as_slice() {
        writer.leb(u64::from(link))?;
    }
    Ok(())
}
