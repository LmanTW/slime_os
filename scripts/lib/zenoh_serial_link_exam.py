"""Judge the serial ByteLink against the z-serial reference.

A `LinkOf` reads and writes a stream whose batches carry a 2-byte little-endian length. A serial line carries one z-serial frame
for each batch and no length. The adapter under test sits between them. It strips the length from each batch it sends. It writes
the frame to the second serial port in the 52-byte writes of `serial-device` v2. It reads frames back in the 48-byte reads of
that contract. It restores the length on each frame it delivers.

The Rust test under the module path `zenoh_serial_link::` prints one `[zenoh-exam] zlink ...` line for each thing it did. This
module owns what those lines must be. Nothing here reads the Rust of the adapter.

* Each batch reaches the device as the frame `zserial_wire` writes. The stream may be fed in whole or by byte, and the device
  may take few bytes per write.
* Each frame the device returns reaches the link as the batch with its length restored, however the reads cut it. A frame that
  does not decode, a run with no sentinel and a frame with no data are dropped and counted, each once.
* A device that is absent, failed or answers wrongly resets the link. A write the device took in part loses and repeats no byte.
* A prefix that names no data or more than 1500 bytes is refused, and the device receives no byte of that batch.
* The first batch a real link writes over the adapter is one frame. Its data is the INIT_SYN that `zenoh_links_exam` derives for
  the connector, and the stream the link wrote is that INIT_SYN behind its length.

The expectation is derived from `zserial_wire`, which reproduces every stock frame before it is used. The judge is trusted only
after it refuses a corrupted transcript, so the controls run before the test does.
"""

from __future__ import annotations

import re

import zenoh_links_exam as links
import zserial_wire as wire
from harness import ROOT

LIB = "components/lib/src/lib.rs"
ITEM = ROOT / ".tasks" / "items" / "zenoh-serial-bytelink.zt"
FACTS = (("serial-link-module", LIB, r"^pub mod zenoh_serial_link;$", "pub mod zenoh_serial_link;"),)

# The data of each batch is `payload(n)`. Its zero bytes sit on COBS block edges once the batch reaches 160 bytes.
BATCHES = (("b1", 1), ("b51", 51), ("b52", 52), ("b53", 53), ("b160", 160), ("b512", 512), ("b1500", 1500))
# How the test feeds the stream and how many bytes the device takes in one write.
MODES = ("whole-52", "whole-7", "bytewise-52")
# The size of each device read.
READS = (1, 48)


def payload(length: int) -> bytes:
    return bytes((index * 37 + 5) % 256 for index in range(length))


_GOOD = wire.encode(bytes([0x11, 0x22, 0x00, 0x33]))
_OTHER = wire.encode(bytes([0x00, 0x11, 0x00]))
_BAD_CRC = bytearray(_GOOD)
_BAD_CRC[-2] ^= 0x01
_LARGEST = wire.encode(payload(wire.MAX_DATA))
_EMPTY = wire.encode(b"")
# Name and the bytes the device returns.
STREAMS = (
    ("one-frame", _GOOD),
    ("two-in-one-read", _GOOD + _OTHER),
    ("bad-crc-then-good", bytes(_BAD_CRC) + _GOOD),
    ("garbage-then-frame", b"\x07\x07\x00" + _GOOD),
    ("overrun-then-frame", bytes([1]) * 1600 + b"\x00" + _GOOD),
    ("largest-frame", _LARGEST),
    ("largest-then-small", _LARGEST + _GOOD),
    ("empty-frame-then-good", _EMPTY + _GOOD),
)

DEVICE_LINES = (
    "device write-no-device err reset",
    "device write-device-error err reset",
    "device write-bad-reply err reset",
    "device read-no-device err reset",
    "device read-device-error err reset",
    "device read-bad-reply err reset",
    "device read-empty ok 0",
    "device eof false",
)
# A limit line ends with the bytes the device received, `-` for none. A bad prefix is refused before any byte is written.
LIMIT_LINES = ("limit prefix-over-1500 err reset -", "limit prefix-zero err reset -")
# The batch the test connector announces: the first release's, 512 bytes. A real link writes the INIT_SYN of `links`, with its ZID.
LINK_BATCH = 512


class LinkError(Exception):
    pass


def _need(condition: bool, message: str) -> None:
    if not condition:
        raise LinkError(message)


def read_file(path: str) -> str:
    try:
        return (ROOT / path).read_text(encoding="utf-8")
    except OSError as error:
        raise LinkError(f"{path} cannot be read: {error}") from error


def check_facts() -> int:
    for name, path, pattern, _example in FACTS:
        _need(re.search(pattern, read_file(path), re.MULTILINE) is not None, f"{name}: {path} does not match {pattern}")
    return len(FACTS)


def _hex(data: bytes) -> str:
    return data.hex() if data else "-"


def link_stream(batch: bytes) -> bytes:
    """The form the link reads and writes: the batch behind its 2-byte little-endian length."""
    return len(batch).to_bytes(2, "little") + batch


def receive_expectation(stream: bytes) -> tuple[int, int, bytes]:
    """(batches delivered, frames dropped, the link stream) for bytes the device returns.

    The reference receiver delivers a frame with no data as data of length 0. The adapter must not: the link refuses a zero
    length as an empty batch and ends, so the adapter drops that frame and counts it once.
    """
    delivered, dropped = wire.stream([stream])
    kept = [data for data in delivered if data]
    dropped += len(delivered) - len(kept)
    return len(kept), dropped, b"".join(link_stream(data) for data in kept)


def reference_syn() -> bytes:
    """The INIT_SYN a connector link writes first: the reference of the `links` exam, announcing `LINK_BATCH`."""
    return links.init_syn_bytes(LINK_BATCH)


def _honest_link_line() -> str:
    batch = reference_syn()
    return f"link connector-first-send {wire.encode(batch).hex()} {link_stream(batch).hex()}"


def good_lines(streams: tuple = STREAMS) -> list[str]:
    """What an honest run prints: the writer, the reader, the device failures, the prefix limits and the link."""
    out: list[str] = []
    for name, length in BATCHES:
        frame = wire.encode(payload(length)).hex()
        for mode in MODES:
            out.append(f"send {name} {mode} {frame}")
    for name, stream in streams:
        count, dropped, link = receive_expectation(stream)
        for reads in READS:
            out.append(f"recv {name} {reads} {count} {dropped} {_hex(link)}")
    out.append(f"device write-timeout-partial {wire.encode(payload(53)).hex()}")
    out.extend(DEVICE_LINES)
    out.extend(LIMIT_LINES)
    out.append(_honest_link_line())
    return out


def judge(lines: list[str], streams: tuple = STREAMS) -> int:
    """Returns the number of lines that hold. Any line that does not raises, naming it."""
    expected = good_lines(streams)
    _need(len(lines) == len(expected), f"zlink: the test printed {len(lines)} lines, the exam requires {len(expected)}")
    for index, (line, want) in enumerate(zip(lines, expected, strict=True)):
        _need(line == want, f"zlink: line {index} is {line[:90]!r}, the exam requires {want[:90]!r}")
    return len(expected)


def fact_controls() -> int:
    refused = 0
    for name, _path, pattern, example in FACTS:
        _need(re.search(pattern, example, re.MULTILINE) is not None, f"{name}: its example does not match its own pattern")
        _need(re.search(pattern, "pub mod zenoh_serial_link_other;", re.MULTILINE) is None, f"{name}: its pattern matches another module")
        _need(re.search(pattern, "pub mod zenoh_serial;", re.MULTILINE) is None, f"{name}: its pattern matches the framer module")
        refused += 1
    return refused


def _refused(label: str, lines: list[str]) -> int:
    try:
        judge(lines)
    except LinkError:
        return 1
    raise LinkError(f"control: the judge accepted {label}")


def _flip(hexed: str, index: int = 0) -> str:
    digit = "0" if hexed[index] != "0" else "1"
    return hexed[:index] + digit + hexed[index + 1 :]


def _mutations(line: str) -> list[tuple[str, str]]:
    """Each way to make one honest line false, by what the line claims."""
    fields = line.split()
    kind = fields[0]
    if kind == "send":
        return [("one nibble of the frame changed", " ".join([*fields[:3], _flip(fields[3], len(fields[3]) // 2)]))]
    if kind == "recv":
        name, reads, count, dropped, link = fields[1:6]
        changes = [
            ("one more batch delivered", f"recv {name} {reads} {int(count) + 1} {dropped} {link}"),
            ("one more drop", f"recv {name} {reads} {count} {int(dropped) + 1} {link}"),
            ("one fewer drop", f"recv {name} {reads} {count} {max(int(dropped) - 1, 0) if int(dropped) else 5} {link}"),
            ("a different read size", f"recv {name} {reads} {count} {dropped} {link}".replace(f" {reads} ", " 7 ", 1)),
        ]
        if link != "-":
            changes.append(("one nibble of the stream changed", f"recv {name} {reads} {count} {dropped} {_flip(link, len(link) // 2)}"))
            changes.append(("the stream without its length prefix", f"recv {name} {reads} {count} {dropped} {link[4:] or '-'}"))
        else:
            changes.append(("a stream where nothing was delivered", f"recv {name} {reads} {count} {dropped} 0000"))
        return changes
    if kind == "device" and fields[1] == "write-timeout-partial":
        return [("one nibble of the frame changed", f"device write-timeout-partial {_flip(fields[2], len(fields[2]) // 2)}")]
    if kind == "device":
        swaps = {"reset": "closed", "0": "1", "false": "true"}
        last = fields[-1]
        changed = [*fields[:-1], swaps[last]]
        return [(f"{fields[1]} reported as {swaps[last]}", " ".join(changed))]
    if kind == "limit":
        return [
            ("a refusal reported as ok", f"limit {fields[1]} ok -"),
            ("a refusal reported as closed", f"limit {fields[1]} err closed -"),
            ("a refusal after one byte reached the device", f"limit {fields[1]} err reset 00"),
            ("a refusal after a frame reached the device", f"limit {fields[1]} err reset {wire.encode(b'x').hex()}"),
        ]
    if kind == "link":
        batch = bytes.fromhex(fields[2])
        stream = bytes.fromhex(fields[3])
        flipped = bytearray(stream)
        flipped[0] ^= 0x01
        constant = payload(30)
        return [
            ("one nibble of the frame changed", f"link connector-first-send {_flip(fields[2], len(fields[2]) // 2)} {fields[3]}"),
            ("a stream whose length names another size", f"link connector-first-send {fields[2]} {bytes(flipped).hex()}"),
            ("a frame that holds the length prefix", f"link connector-first-send {wire.encode(stream).hex()} {fields[3]}"),
            ("a stream with no batch", f"link connector-first-send {wire.encode(b'').hex()} 0000"),
            ("a frame the stream does not carry", f"link connector-first-send {wire.encode(batch[:-1] + bytes([batch[-1] ^ 1])).hex()} {fields[3]}"),
            ("a self-consistent pair for a constant and no link", f"link connector-first-send {wire.encode(constant).hex()} {link_stream(constant).hex()}"),
            ("a self-consistent pair for the INIT_SYN of another batch", f"link connector-first-send {wire.encode(links.init_syn_bytes(1500)).hex()} {link_stream(links.init_syn_bytes(1500)).hex()}"),
            ("a stream that holds the INIT_SYN without its length", f"link connector-first-send {fields[2]} {fields[2]}"),
        ]
    raise LinkError(f"control: the line {line[:40]!r} has no mutation")


def transcript_controls() -> int:
    good = good_lines()
    _need(judge(good) == len(good), "control: an honest transcript was not judged in full")
    refused = 0
    for index in range(len(good)):
        refused += _refused(f"line {index} missing", good[:index] + good[index + 1 :])
        refused += _refused(f"line {index} repeated", good[: index + 1] + good[index:])
    for index, line in enumerate(good):
        for label, changed_line in _mutations(line):
            changed = [*good]
            changed[index] = changed_line
            refused += _refused(f"line {index} with {label}", changed)
    empty = next(i for i, line in enumerate(good) if line.startswith("recv empty-frame-then-good 1 "))
    changed = [*good]
    changed[empty] = "recv empty-frame-then-good 1 2 0 0000" + changed[empty].split()[-1]
    refused += _refused("an empty frame passed to the link as a zero length", changed)
    for label, lines in (
        ("an empty transcript", []),
        ("a transcript of one honest line", good[:1]),
        ("a transcript with a line from another marker", [*good[:-1], "zserial limit write-1501 refused size"]),
        ("a transcript with an empty line", [*good[:-1], ""]),
        ("the framer's transcript", ["frame empty 00 0001"]),
    ):
        refused += _refused(label, lines)
    return refused


def _refused_with(label: str, streams: tuple) -> int:
    """Honest lines for another scenario set: the judge holds the pinned set, so it must refuse them."""
    try:
        judge(good_lines(streams))
    except LinkError:
        return 1
    raise LinkError(f"control: the judge accepted {label}")


def stream_controls() -> int:
    """A scenario set that differs from the pinned one is a different exam, so the judge refuses it."""
    refused = 0
    refused += _refused_with("a scenario set with one scenario fewer", STREAMS[:-1])
    refused += _refused_with("a scenario set with an extra scenario", (*STREAMS, ("extra", _GOOD + _GOOD)))
    refused += _refused_with("a scenario with other bytes", (("one-frame", _OTHER), *STREAMS[1:]))
    return refused


def all_controls() -> int:
    return transcript_controls() + stream_controls() + fact_controls()


def item_pins() -> tuple[int, int]:
    """The case and control counts the item's acceptance fixes, or (0, 0) when the item is not in `.tasks/items`."""
    if not ITEM.is_file():
        return 0, 0
    text = ITEM.read_text(encoding="utf-8")
    cases = re.search(r'h\.count "casesObserved" (\d+)', text)
    refused = re.search(r'h\.count "negativeControlsRefused" (\d+)', text)
    return (int(cases.group(1)) if cases else 0, int(refused.group(1)) if refused else 0)
