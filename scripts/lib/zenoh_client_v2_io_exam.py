"""Judge the chunked Zenoh service client adapter from what the Rust test prints.

The adapter (`components/lib/src/zenoh_service_client_v2.rs`) speaks the protocol of
`contracts/zenoh-service-client/v2` over one explicitly provisioned IO0 ring. It moves one sample of up to 8176
bytes in at most two chunks of the 4096-byte data page. The Rust test `the_client_exam` plays the service's end of the
ring and the control endpoint with a scripted stand-in runtime, and prints one `[zenoh-exam] clientv2io ...` line for
each thing the adapter did. This module owns what those lines must be, and nothing here reads the Rust:

* the bytes of every request the adapter wrote, which `struct` writes again from the v2 schema's layout, with the
  chunk index and the total each chunk of one sample carries;
* the IO0 slice each chunk used: its offset, its length, its direction and the lease it named;
* the payload bytes each chunk moved, by its first and last four bytes, from a fixed pattern;
* each refusal, by name and class, and what the adapter did with the session afterwards: a service refusal between
  two chunks stops the sample and keeps the session, an answer outside the protocol poisons it;
* the loans: an answer outside the protocol returns both, and every loan imported on a failed attach is returned once.

Like the other judges it is trusted only after it refuses a mutation of an honest transcript.
"""

from __future__ import annotations

import re

import zenoh_client_v2_exam as schema
import zenoh_client_v2_wire_exam as wire_exam
from harness import ROOT

OP = {"attach": 1, "publish": 2, "take": 3, "detach": 4, "abort": 5}
PUBLISH_ROW = 2
PUBLISH_SEQUENCE = -7
TAKE_ROW, TAKE_SEQUENCE, TAKE_TIMESTAMP = 1, 41, -9
LOSS = 16
HEADER_BYTES = 16
STATUS_DENIED, STATUS_TOO_LARGE, STATUS_LINK_CLOSED, STATUS_SUCCESS = -1, -4, -5, 0
REACHED = 2
# The largest sample and the two chunk sizes, from the schema and held here so a change to either shows.
MAX_PAYLOAD = 8176
FIRST_CHUNK = 4080
LATER_CHUNK = 4096
# The size of the take buffer the main cases use, and the small one the first case uses.
FULL_BUFFER = 8176
SMALL_BUFFER = 16

DIRECTION_NONE, DIRECTION_DEVICE_READ, DIRECTION_DEVICE_WRITE = 0, 1, 2
DATA_BUFFER, DATA_LEASE = 3, 4

PUBLISH_SIZES = (0, 1, 4080, 4081, 8176)
TAKE_SIZES = (4, 4080, 4081, 8176)


class ClientIoError(Exception):
    pass


def _need(condition: bool, message: str) -> None:
    if not condition:
        raise ClientIoError(message)


def pattern(count: int) -> bytes:
    """The payload every case uses: a byte that depends on its place, so a shifted or repeated chunk changes it."""
    return bytes((index * 7 + 3) & 0xFF for index in range(count))


def edge(data: bytes) -> str:
    """The first and the last four bytes of a payload, which is what a line prints of it."""
    return "none" if not data else f"{data[:4].hex()}-{data[-4:].hex()}"


def plan(total: int) -> list[int]:
    """The payload length of each chunk of a sample of `total` bytes. A sample of no bytes is one empty chunk."""
    if total == 0:
        return [0]
    out, left = [], total
    for index in range(2):
        size = min(left, FIRST_CHUNK if index == 0 else LATER_CHUNK)
        out.append(size)
        left -= size
        if left == 0:
            return out
    raise ClientIoError(f"clientv2io: {total} bytes need more than two chunks")


def request_bytes(op: int, row: int = 0, sequence: int = 0, chunk: int = 0, total: int = 0, text: str | None = None) -> bytes:
    """A request, written with `struct` from the v2 schema's layout and nothing generated."""
    values = {
        "magic": schema.PINNED["serviceMagic"], "version": 2, "op": op, "flags": 0, "row": row, "chunk": chunk,
        "sequence": sequence, "total": total, "reserved": bytes(8),
    }
    return wire_exam.pack("ServiceRequest", values, text=text)


def _loan_cases() -> list[str]:
    out = ["clientv2io loan honest valid"]
    for name in ("wrong-magic", "wrong-version", "wrong-role", "reserved0-set", "reserved-set", "wrong-length", "zero-buffer", "zero-lease"):
        out.append(f"clientv2io loan {name} refused")
    out.append("clientv2io loan data-role checked")
    return out


ATTACH_REFUSALS = (
    ("one-endpoint-for-both", "BadRequest"),
    ("an-unaligned-ring-base", "BadRequest"),
    ("an-unaligned-data-base", "BadRequest"),
    ("the-same-base-twice", "BadRequest"),
    ("a-zero-ring-base", "BadRequest"),
    ("a-ring-base-that-wraps", "BadRequest"),
)
ATTACH_FAILURES = (
    ("data-before-ring", "Malformed", 0),
    ("one-buffer-for-both", "Malformed", 2),
    ("one-lease-for-both", "Malformed", 2),
    ("no-rows", "Malformed", 2),
    ("more-rows-than-the-index-holds", "Malformed", 2),
    ("an-attach-the-service-refused", "Setup", 0),
    ("no-attach-answer", "Lost", 2),
    ("the-data-loan-never-arrives", "Lost", 1),
    ("no-loans-at-all", "Lost", 0),
)
PUBLISH_MALFORMED = (
    "a-first-chunk-without-the-more-flag", "the-more-flag-on-the-last-chunk", "a-reach-count-on-a-first-chunk",
    "a-completion-for-another-chunk", "a-short-transfer-in-the-first-chunk", "a-short-transfer-in-the-last-chunk",
    "a-completion-for-another-row", "an-unknown-flag", "a-wrong-magic", "a-wrong-version",
)
TAKE_MALFORMED = (
    "a-first-chunk-without-the-more-flag", "the-more-flag-on-a-sample-of-one-chunk", "the-more-flag-on-the-last-chunk",
    "a-second-chunk-for-another-chunk-index", "a-second-chunk-that-changes-the-length", "a-second-chunk-that-fails",
    "a-sample-longer-than-the-buffer", "a-sample-longer-than-two-chunks", "a-second-chunk-whose-transfer-does-not-match",
    "a-first-chunk-whose-transfer-does-not-match", "a-sample-from-a-row-the-holder-lacks", "a-loss-of-zero",
    "an-empty-ring-with-a-row", "a-take-failure-carrying-a-count", "a-take-with-a-wrong-magic",
    "a-take-with-a-wrong-version", "a-flag-on-an-empty-take",
)
REFUSED_BEFORE_PUBLISH = (
    ("row-past-the-holders-rows", "BadRequest"),
    ("payload-over-two-chunks", "BadRequest"),
    ("take-buffer-over-two-chunks", "BadRequest"),
)


def _publish_lines(size: int, text: str | None) -> list[str]:
    payload = pattern(size)
    chunks = plan(size)
    out = [f"clientv2io publish {size} reply {STATUS_SUCCESS} {REACHED} true chunks {len(chunks)}"]
    start = 0
    for index, length in enumerate(chunks):
        request = request_bytes(OP["publish"], PUBLISH_ROW, PUBLISH_SEQUENCE, index, size, text)
        out.append(f"clientv2io publish {size} chunk {index} request {request.hex()}")
        direction = DIRECTION_NONE if length == 0 else DIRECTION_DEVICE_READ
        buffer, lease = (0, 0) if length == 0 else (DATA_BUFFER, DATA_LEASE)
        out.append(f"clientv2io publish {size} chunk {index} slice 0 {length} {direction} {buffer} {lease}")
        start += length
    # The test places the service's completions before the call, so it sees the data page only after the call. The page
    # then holds the last chunk. The bytes of an earlier chunk are not observed.
    start = sum(chunks[:-1])
    out.append(f"clientv2io publish {size} page {edge(payload[start : start + chunks[-1]])}")
    return out


def page_bytes() -> bytes:
    """The data page a take reads: a fixed pattern with the 16-byte sample header over its start."""
    header = wire_exam.pack("SampleHeader", {"sequence": TAKE_SEQUENCE, "timestamp": TAKE_TIMESTAMP})
    return header + pattern(LATER_CHUNK)[HEADER_BYTES:]


def taken_payload(size: int) -> bytes:
    """What a take of a sample of `size` bytes returns when every chunk is read from `page_bytes`. Chunk 0 skips the
    header. Chunk 1 starts at the page's first byte, so a take that skipped the header twice would differ."""
    page = page_bytes()
    first = page[HEADER_BYTES : HEADER_BYTES + min(size, FIRST_CHUNK)]
    later = page[: size - FIRST_CHUNK] if size > FIRST_CHUNK else b""
    return first + later


def _take_lines(size: int, buffer: int, label: str, text: str | None) -> list[str]:
    chunks = plan(size)
    out = [f"clientv2io take {label} sample {size} {TAKE_ROW} {TAKE_SEQUENCE} {TAKE_TIMESTAMP} chunks {len(chunks)} payload {edge(taken_payload(size))}"]
    for index, _length in enumerate(chunks):
        request = request_bytes(OP["take"], 0, 0, index, buffer, text)
        capacity = (HEADER_BYTES if index == 0 else 0) + min(buffer - (0 if index == 0 else FIRST_CHUNK), FIRST_CHUNK if index == 0 else LATER_CHUNK)
        out.append(f"clientv2io take {label} chunk {index} request {request.hex()}")
        out.append(f"clientv2io take {label} chunk {index} slice 0 {capacity} {DIRECTION_DEVICE_WRITE} {DATA_BUFFER} {DATA_LEASE}")
    return out


def good_lines(text: str | None = None) -> list[str]:
    """The honest transcript, in the order the Rust test prints it, for the layouts in `text`."""
    out = _loan_cases()
    for name, error in ATTACH_REFUSALS:
        out.append(f"clientv2io attach-refused {name} {error}")
    for name, error, returned in ATTACH_FAILURES:
        out.append(f"clientv2io attach-refused {name} {error} returns {returned}")
    out.append("clientv2io attach-refused unformatted-ring Malformed returns 2")
    out.append("clientv2io attach rows 3 imports 2")
    out.append(f"clientv2io attach request {request_bytes(OP['attach'], text=text).hex()}")
    for size in PUBLISH_SIZES:
        out.extend(_publish_lines(size, text))
    # A service refusal stops the sample. The session stays usable, and no later chunk is sent.
    out.append(f"clientv2io publish stopped first-chunk-refused {STATUS_DENIED} sent 1 usable")
    out.append(f"clientv2io publish stopped second-chunk-refused {STATUS_LINK_CLOSED} sent 2 usable")
    out.append(f"clientv2io publish stopped after-a-refusal {STATUS_SUCCESS} usable")
    for size in TAKE_SIZES:
        out.extend(_take_lines(size, FULL_BUFFER, "full-buffer", text))
    out.extend(_take_lines(4, SMALL_BUFFER, "small-buffer", text))
    out.append(f"clientv2io take loss {LOSS} requests 1")
    out.append("clientv2io take none requests 1")
    out.append(f"clientv2io take stopped too-large {STATUS_TOO_LARGE} item none requests 1 usable")
    for name, error in REFUSED_BEFORE_PUBLISH:
        out.append(f"clientv2io refused {name} {error}")
    out.append(f"clientv2io take largest-buffer {STATUS_SUCCESS}")
    out.append(f"clientv2io status {STATUS_DENIED} {STATUS_LINK_CLOSED} {STATUS_SUCCESS}")
    for name in PUBLISH_MALFORMED:
        out.append(f"clientv2io malformed publish {name} Malformed true 2")
    for name in TAKE_MALFORMED:
        out.append(f"clientv2io malformed take {name} Malformed true 2")
    out.append("clientv2io lost publish-first-chunk Lost true 2")
    out.append("clientv2io lost publish-second-chunk Lost true 2")
    out.append("clientv2io lost take-second-chunk Lost true 2")
    out.append("clientv2io lost later-requests Lost")
    out.append("clientv2io teardown detach ok returns 2 before-send [2] sent 1 unread 0")
    out.append(f"clientv2io teardown request {request_bytes(OP['detach'], text=text).hex()}")
    out.append("clientv2io teardown abort ok returns 2 before-send [2] sent 1 unread 0")
    out.append(f"clientv2io teardown request {request_bytes(OP['abort'], text=text).hex()}")
    out.append("clientv2io teardown unacknowledged Lost returns 2")
    out.append("clientv2io teardown wrong-acknowledgement Malformed")
    out.append("clientv2io poisoned finish Lost")
    out.append("clientv2io poisoned abort ok")
    out.append("clientv2io ok every-chunk-is-bounded-and-every-answer-is-checked")
    return out


def shapes() -> dict[str, set[int]]:
    found: dict[str, set[int]] = {}
    for line in good_lines():
        fields = line.split()
        found.setdefault(fields[1], set()).add(len(fields))
    return found


REFUSAL_KINDS = ("clientv2io refused ", "clientv2io attach-refused ", "clientv2io malformed ", "clientv2io lost ")


def judge(lines: list[str], text: str | None = None) -> tuple[int, int]:
    """Check a transcript against the exam for the layouts in `text`; returns (cases, refusals)."""
    known = shapes()
    for line in lines:
        fields = line.split()
        _need(fields[:1] == ["clientv2io"], f"clientv2io: a record that is not a clientv2io exam line: {line!r}")
        _need(len(fields) > 1 and fields[1] in known, f"clientv2io: unrecognised line: {line}")
        _need(len(fields) in known[fields[1]], f"clientv2io: a {fields[1]} line has {len(fields)} fields: {line}")
    wanted = good_lines(text)
    for index, (seen, want) in enumerate(zip(lines, wanted, strict=False)):
        _need(seen == want, f"clientv2io line {index + 1} is {seen!r}, the exam requires {want!r}")
    if len(lines) < len(wanted):
        raise ClientIoError(f"clientv2io: the transcript stops after {len(lines)} of {len(wanted)} lines; the next is {wanted[len(lines)]!r}")
    if len(lines) > len(wanted):
        raise ClientIoError(f"clientv2io: {len(lines) - len(wanted)} lines beyond the exam, the first {lines[len(wanted)]!r}")
    refusals = sum(1 for line in lines if line.startswith(REFUSAL_KINDS))
    return len(lines) - refusals, refusals


def _change_last(line: str) -> str:
    head, last = line.rsplit(" ", 1)
    if re.fullmatch(r"[0-9a-f]+", last) and len(last) > 4:
        return f"{head} {last[:-1]}{'0' if last[-1] != '0' else '1'}"
    return f"{head} {last}x"


def _label(index: int, line: str) -> str:
    return f"line {index + 1} ({line[11:64]})"


def transcript_mutations() -> list[tuple[str, list[str]]]:
    good = good_lines()
    out: list[tuple[str, list[str]]] = [
        ("an empty transcript", []),
        ("a line that is not a clientv2io exam line", [*good, "service ok static-declaration-at-open"]),
        ("an unrecognised kind of line", [*good, "clientv2io dropped request"]),
        ("a line with an extra field", [*good[:-1], good[-1] + " extra"]),
        ("a line repeated", [*good, good[-1]]),
        ("the last line missing", good[:-1]),
        ("the first two lines swapped", [good[1], good[0], *good[2:]]),
    ]
    for index, line in enumerate(good):
        out.append((f"{_label(index, line)} missing", good[:index] + good[index + 1 :]))
    for index, line in enumerate(good):
        out.append((f"{_label(index, line)} with its last field changed", [*good[:index], _change_last(line), *good[index + 1 :]]))
    return out


def transcript_controls() -> int:
    good = good_lines()
    judge(good)
    refused = 0
    for label, lines in transcript_mutations():
        if lines == good:
            raise ClientIoError(f"control: {label} did not change the transcript")
        try:
            judge(lines)
        except ClientIoError:
            refused += 1
            continue
        raise ClientIoError(f"control: the clientv2io judge accepted {label}")
    return refused


def _swap_chunk_lines() -> list[tuple[str, list[str]]]:
    """Controls for what a chunk must carry that a changed last field of a line does not reach."""
    good = good_lines()

    def at(prefix: str) -> int:
        return next(index for index, line in enumerate(good) if line.startswith(prefix))

    out: list[tuple[str, list[str]]] = []
    first, second = at("clientv2io publish 8176 chunk 0 request"), at("clientv2io publish 8176 chunk 1 request")
    out.append(("the two chunk requests of a sample sent in the other order", [*good[:first], good[second], good[first + 1], good[first], *good[second + 1 :]]))
    # A second chunk that repeats chunk 0's index and nothing else.
    out.append(("a second chunk that repeats the index of the first", [*good[:second], f"{good[second].rsplit(' ', 1)[0]} {good[first].rsplit(' ', 1)[1]}", *good[second + 1 :]]))
    # A second chunk whose total is the length of the chunk and not of the sample.
    short = request_bytes(OP["publish"], PUBLISH_ROW, PUBLISH_SEQUENCE, 1, LATER_CHUNK).hex()
    out.append(("a second chunk that states its own length as the total", [*good[:second], f"clientv2io publish 8176 chunk 1 request {short}", *good[second + 1 :]]))
    # A first chunk that carries all the bytes the page holds past the header.
    slice_at = at("clientv2io publish 8176 chunk 0 slice")
    out.append(("a first chunk of 4096 bytes, which a take header would not leave", [*good[:slice_at], good[slice_at].replace(" 0 4080 ", " 0 4096 "), *good[slice_at + 1 :]]))
    take_slice = at("clientv2io take full-buffer chunk 0 slice")
    out.append(("a take whose first chunk leaves no room for the header", [*good[:take_slice], good[take_slice].replace(" 0 4096 ", " 0 4080 "), *good[take_slice + 1 :]]))
    return out


def chunk_controls() -> int:
    good = good_lines()
    refused = 0
    for label, lines in _swap_chunk_lines():
        if lines == good:
            raise ClientIoError(f"control: {label} did not change the transcript")
        try:
            judge(lines)
        except ClientIoError:
            refused += 1
            continue
        raise ClientIoError(f"control: the clientv2io judge accepted {label}")
    return refused


def reference_controls() -> int:
    """The request bytes come from the v2 schema's layout. For each corrupted layout of the request, the transcript an
    adapter of the real layout prints is refused, because the judge now requires the bytes of the corrupted one."""
    text = schema.SCHEMA.read_text(encoding="utf-8")
    honest = good_lines()
    refused = 0
    edits = [
        ("the request chunk narrowed", '{ name = "chunk"; width = 2; signed = false; byteArray = false; };\n  { name = "sequence"', '{ name = "chunk"; width = 1; signed = false; byteArray = false; };\n  { name = "pad"; width = 1; signed = false; byteArray = true; };\n  { name = "sequence"'),
        ("the request sequence made unsigned", '{ name = "sequence"; width = 8; signed = true; byteArray = false; };\n  { name = "total"', '{ name = "sequence"; width = 8; signed = false; byteArray = false; };\n  { name = "total"'),
        ("the request chunk and row swapped", '{ name = "row"; width = 2; signed = false; byteArray = false; };\n  { name = "chunk"; width = 2; signed = false; byteArray = false; };\n  { name = "sequence"', '{ name = "chunk"; width = 2; signed = false; byteArray = false; };\n  { name = "row"; width = 2; signed = false; byteArray = false; };\n  { name = "sequence"'),
        ("the request total and sequence swapped", '{ name = "sequence"; width = 8; signed = true; byteArray = false; };\n  { name = "total"; width = 4; signed = false; byteArray = false; };', '{ name = "total"; width = 4; signed = false; byteArray = false; };\n  { name = "sequence"; width = 8; signed = true; byteArray = false; };'),
        ("the request total narrowed to two bytes", '{ name = "total"; width = 4; signed = false; byteArray = false; };\n  { name = "reserved"; width = 8;', '{ name = "total"; width = 2; signed = false; byteArray = false; };\n  { name = "reserved"; width = 10;'),
    ]
    for label, old, new in edits:
        block = re.search(r"^requestLayout :: List WireField = \{\n(.*?)^\};", text, re.M | re.S)
        if block is None or block.group(0).count(old) != 1:
            raise ClientIoError(f"control: {label} anchor is not in requestLayout exactly once")
        mutated = text.replace(block.group(0), block.group(0).replace(old, new, 1))
        try:
            judge(honest, mutated)
        except (ClientIoError, wire_exam.WireError, KeyError):
            refused += 1
            continue
        raise ClientIoError(f"control: the clientv2io judge accepted the honest transcript under a schema with {label}")
    return refused


LIB = ROOT / "components" / "lib" / "src" / "lib.rs"
EXPORT_CFG = '#[cfg(feature = "component-runtime")]'
EXPORT_MOD = "pub mod zenoh_service_client_v2;"


def check_export_text(text: str) -> None:
    """The product crate exports the adapter. The integration test compiles the adapter by path, so it passes without
    this export. The pair of lines must stand alone at the start of its lines, the attribute directly above the
    module and no other attribute above that. No block comment may appear in the file, and no inline module may open
    at the top level."""
    lines = text.splitlines()
    _need("/*" not in text, "clientv2io: lib.rs holds a block comment, which could hide the export")
    at = [index for index, line in enumerate(lines) if line == EXPORT_MOD]
    _need(len(at) == 1, f"clientv2io: lib.rs holds {len(at)} lines `{EXPORT_MOD}`, the export needs exactly one")
    index = at[0]
    _need(index >= 2 and lines[index - 1] == EXPORT_CFG, f"clientv2io: the line above the export is not `{EXPORT_CFG}`")
    _need(not lines[index - 2].lstrip().startswith("#["), "clientv2io: another attribute stands above the export's attribute")
    wrappers = [line for line in lines if re.match(r"^(pub(\([a-z]+\))? )?mod \w+ *\{", line)]
    if wrappers:
        raise ClientIoError(f"clientv2io: lib.rs opens an inline module at the top level: {wrappers[0]!r}")


def check_export() -> None:
    _need(LIB.is_file(), f"clientv2io: {LIB.relative_to(ROOT)} does not exist")
    check_export_text(LIB.read_text(encoding="utf-8"))


_HONEST_LIB = "\n".join([
    "#![cfg_attr(not(test), no_std)]", "", "pub mod zenoh_service;", EXPORT_CFG, EXPORT_MOD, "#[cfg(test)]", "mod zenoh_service_link;", "",
])


def export_controls() -> int:
    check_export_text(_HONEST_LIB)
    edits = [
        ("the export removed", _HONEST_LIB.replace(EXPORT_MOD + "\n", "")),
        ("the attribute removed", _HONEST_LIB.replace(EXPORT_CFG + "\n" + EXPORT_MOD, EXPORT_MOD)),
        ("another feature in the attribute", _HONEST_LIB.replace(EXPORT_CFG, '#[cfg(feature = "heap")]')),
        ("the attribute negated", _HONEST_LIB.replace(EXPORT_CFG, '#[cfg(not(feature = "component-runtime"))]')),
        ("a test-only attribute", _HONEST_LIB.replace(EXPORT_CFG, "#[cfg(test)]")),
        ("an attribute that is never true above the pair", _HONEST_LIB.replace(EXPORT_CFG, "#[cfg(any())]\n" + EXPORT_CFG)),
        ("the export commented out", _HONEST_LIB.replace(EXPORT_MOD, "// " + EXPORT_MOD)),
        ("the pair inside a block comment", _HONEST_LIB.replace(EXPORT_CFG, "/*\n" + EXPORT_CFG).replace(EXPORT_MOD, EXPORT_MOD + "\n*/")),
        ("the export indented", _HONEST_LIB.replace(EXPORT_MOD, "    " + EXPORT_MOD)),
        ("the pair inside an inline module", _HONEST_LIB.replace(EXPORT_CFG, "mod hidden {\n" + EXPORT_CFG).replace(EXPORT_MOD, EXPORT_MOD + "\n}")),
        ("a private module", _HONEST_LIB.replace(EXPORT_MOD, "mod zenoh_service_client_v2;")),
        ("the version 1 module in its place", _HONEST_LIB.replace(EXPORT_MOD, "pub mod zenoh_service_client;")),
        ("the export twice", _HONEST_LIB.replace(EXPORT_MOD, EXPORT_MOD + "\n" + EXPORT_CFG + "\n" + EXPORT_MOD)),
        ("an empty file", ""),
    ]
    refused = 0
    for label, text in edits:
        if text == _HONEST_LIB:
            raise ClientIoError(f"control: {label} did not change the file")
        try:
            check_export_text(text)
        except ClientIoError:
            refused += 1
            continue
        raise ClientIoError(f"control: the export check accepted {label}")
    return refused


def all_controls() -> int:
    return transcript_controls() + chunk_controls() + reference_controls() + export_controls()


def check_sizes() -> None:
    """The sizes this exam holds equal the schema's, so a schema that moves one leaves the exam refused."""
    found = schema.v1.constants(schema.SCHEMA.read_text(encoding="utf-8"))
    held = {"maxSamplePayloadBytes": MAX_PAYLOAD, "firstChunkBytes": FIRST_CHUNK, "laterChunkBytes": LATER_CHUNK, "maxChunks": 2, "sampleHeaderBytes": HEADER_BYTES}
    for name, value in held.items():
        _need(found.get(name) == value, f"clientv2io: {name} is {found.get(name)} in the schema and {value} in the exam")


PINNED_CASES = 122
PINNED_CONTROLS = 275
