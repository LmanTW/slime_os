"""Read the usbmon capture QEMU writes for one USB device (`-device ...,pcap=`).

The capture is a little-endian pcap file of link type 220
(LINKTYPE_USB_LINUX_MMAPPED): each record is a 64-byte usbmon header and the
bytes QEMU kept of the transfer's data. QEMU 11.0.1 keeps at most
`DATA_KEPT` data bytes of one transfer (hw/usb/pcap.c), so `length` can exceed
`len(data)`. The format is externally specified; Slime OS owns no part of it,
so it is read by its standard layout.
"""

from __future__ import annotations

import struct
from collections.abc import Callable
from dataclasses import dataclass
from typing import NoReturn

PCAP_MAGIC = 0xA1B2C3D4
LINKTYPE_USB_LINUX_MMAPPED = 220
USBMON = struct.Struct("<QBBBBHbbqiiII8siiII")
PCAP_HEADER = struct.Struct("<IHHiIII")
PCAP_RECORD = struct.Struct("<IIII")
# usbmon transfer types.
XFER_INTERRUPT = 1
XFER_CONTROL = 2
XFER_BULK = 3
# The data bytes QEMU 11.0.1 keeps of one transfer.
DATA_KEPT = 256

Refuse = Callable[[str], NoReturn]


@dataclass(frozen=True)
class CaptureRecord:
    """One usbmon record: a submission (`S`) or a completion (`C`)."""

    kind: str
    xfer_type: int
    epnum: int
    devnum: int
    flag_setup: int
    status: int
    length: int
    setup: bytes
    data: bytes


def parse_capture(blob: bytes, types: frozenset[int], refuse: Refuse) -> list[CaptureRecord]:
    """Every record of the capture, refusing a malformed file or a transfer type outside `types`."""
    if len(blob) < PCAP_HEADER.size:
        refuse("the device capture has no pcap header")
    magic, major, minor, _zone, _sigfigs, _snaplen, network = PCAP_HEADER.unpack_from(blob, 0)
    if (magic, major, minor, network) != (PCAP_MAGIC, 2, 4, LINKTYPE_USB_LINUX_MMAPPED):
        refuse(f"the device capture is not a little-endian usbmon pcap: {magic:#x} {major}.{minor} link {network}")
    records: list[CaptureRecord] = []
    offset = PCAP_HEADER.size
    while offset < len(blob):
        if offset + PCAP_RECORD.size + USBMON.size > len(blob):
            refuse(f"the device capture ends inside a record at byte {offset}")
        _sec, _usec, included, _original = PCAP_RECORD.unpack_from(blob, offset)
        offset += PCAP_RECORD.size
        if included < USBMON.size or offset + included > len(blob):
            refuse(f"capture record at byte {offset} claims {included} bytes")
        fields = USBMON.unpack_from(blob, offset)
        kind = chr(fields[1])
        xfer_type, epnum, devnum, flag_setup = fields[2], fields[3], fields[4], fields[6]
        status, length, captured, setup = fields[10], fields[11], fields[12], fields[13]
        if kind not in ("S", "C"):
            refuse(f"capture record at byte {offset} is of kind {kind!r}, neither a submission nor a completion")
        if xfer_type not in types:
            refuse(f"the device capture holds a transfer of type {xfer_type}, outside {sorted(types)}")
        if captured != included:
            refuse(f"capture record at byte {offset} disagrees on its own length")
        data = blob[offset + USBMON.size : offset + included]
        if len(data) > length or len(data) > DATA_KEPT:
            refuse(f"capture record at byte {offset} keeps {len(data)} bytes of a {length}-byte transfer")
        records.append(CaptureRecord(kind, xfer_type, epnum, devnum, flag_setup, status, length, setup, data))
        offset += included
    return records


def record_offset(blob: bytes, record: int) -> int:
    """The byte offset of record `record`'s usbmon header, for controls that edit a capture."""
    offset = PCAP_HEADER.size
    for _ in range(record):
        _sec, _usec, included, _original = PCAP_RECORD.unpack_from(blob, offset)
        offset += PCAP_RECORD.size + included
    return offset + PCAP_RECORD.size


def record_count(blob: bytes) -> int:
    count, offset = 0, PCAP_HEADER.size
    while offset < len(blob):
        _sec, _usec, included, _original = PCAP_RECORD.unpack_from(blob, offset)
        offset += PCAP_RECORD.size + included
        count += 1
    return count


def edit_record(blob: bytes, record: int, change: Callable[[bytearray, int], None]) -> bytes:
    """A copy of `blob` with `change(copy, header_offset)` applied to record `record`."""
    copy = bytearray(blob)
    change(copy, record_offset(blob, record))
    return bytes(copy)


def drop_record(blob: bytes, record: int) -> bytes:
    start = record_offset(blob, record) - PCAP_RECORD.size
    _sec, _usec, included, _original = PCAP_RECORD.unpack_from(blob, start)
    return blob[:start] + blob[start + PCAP_RECORD.size + included :]


def swap_records(blob: bytes, first: int, second: int) -> bytes:
    """A copy of `blob` with records `first` and `second` (first < second) exchanged."""
    spans = []
    for record in (first, second):
        start = record_offset(blob, record) - PCAP_RECORD.size
        _sec, _usec, included, _original = PCAP_RECORD.unpack_from(blob, start)
        spans.append((start, start + PCAP_RECORD.size + included))
    (a0, a1), (b0, b1) = spans
    return blob[:a0] + blob[b0:b1] + blob[a1:b0] + blob[a0:a1] + blob[b1:]
