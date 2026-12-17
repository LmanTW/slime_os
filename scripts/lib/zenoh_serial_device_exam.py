"""Judge the binding of the serial adapter's device to `serial-device` v2.

The adapter `SerialLink` calls a `Device` that writes at most 52 bytes and reads at most 48. The binding turns each call into one
`serial-device` v2 request and turns the driver's reply into the call's result. It sits over a peer that answers one 64-byte request
with one 64-byte reply.

The Rust test under the module path `zenoh_serial_device::` prints one `[zenoh-exam] zdev ...` line for each thing it did. This module
owns what those lines must be. The request bytes come from the layout of `contracts/serial-device/v2`, and nothing here reads the Rust
of the binding.

* A write is one OP_WRITE request that carries the bytes. The result is the count the driver took, and a timeout reply is a prefix.
* A read is one OP_READ request whose length is the buffer, capped at 48. The result is the bytes the driver returned.
* A buffer of no byte sends no request.
* A reply of no-device is a missing device. Every other refusal, and a read that times out, is a device fault.
* A missing reply, a reply of another protocol, and a count that the request could not have moved are a bad reply.
* A link over the binding and a peer that runs `pl011_serve::serve` writes the INIT_SYN frame to the port and delivers a frame it reads.
  `serve` with no port answers no-device, and the binding reports it for a write and for a read. No line shows that the test's peer
  calls `serve`, so the item lists that as unobserved.

The judge is trusted only after it refuses a corrupted transcript, so the controls run before the test does.
"""

from __future__ import annotations

import re
import struct

import zenoh_serial_link_exam as link_exam
import zserial_wire as wire
from harness import ROOT

LIB = "components/lib/src/lib.rs"
SCHEMA = "contracts/serial-device/v2/schema.zt"
GEN = "contracts/serial-device/v2/gen_rust.zt"
ITEM = ROOT / ".tasks" / "items" / "zenoh-serial-device-bind.zt"
FACTS = (("serial-device-module", LIB, r"^pub mod zenoh_serial_device;$", "pub mod zenoh_serial_device;"),)

STATUS = {"ok": 0, "bad-length": -1, "bad-op": -2, "no-device": -3, "device-error": -4, "timeout": -5, "malformed": -6}


class DeviceError(Exception):
    pass


def _need(condition: bool, message: str) -> None:
    if not condition:
        raise DeviceError(message)


def read_file(path: str) -> str:
    try:
        return (ROOT / path).read_text(encoding="utf-8")
    except OSError as error:
        raise DeviceError(f"{path} cannot be read: {error}") from error


def _contract(path: str, name: str) -> int:
    match = re.search(rf"^{name} :: Int = (\d+);", read_file(path), re.MULTILINE)
    _need(match is not None, f"{path} holds no `{name}`")
    return int(match.group(1))


MAGIC = _contract(GEN, "magic")
VERSION = _contract(SCHEMA, "formatVersion")
MAX_WRITE = _contract(SCHEMA, "maxPayload")
MAX_READ = _contract(SCHEMA, "maxRead")
OP_WRITE = _contract(SCHEMA, "opWrite")
OP_READ = _contract(SCHEMA, "opRead")


def data(length: int) -> bytes:
    return bytes((index * 37 + 5) % 256 for index in range(length))


def request(op: int, length: int, payload: bytes) -> bytes:
    """The 64 bytes the contract's layout gives a request: magic, version, op, flags, length, 2 reserved, 52 of payload."""
    return struct.pack("<IHBBH2s52s", MAGIC, VERSION, op, 0, length, b"\0\0", payload.ljust(MAX_WRITE, b"\0"))


def _hex(value: bytes) -> str:
    return value.hex() if value else "-"


# (name, bytes handed to write, reply status, count the reply carries, result)
WRITES = (
    ("w1", 1, "ok", 1, "ok 1"),
    ("w51", 51, "ok", 51, "ok 51"),
    ("w52", 52, "ok", 52, "ok 52"),
    ("partial-3of10", 10, "timeout", 3, "ok 3"),
    ("timeout-0of4", 4, "timeout", 0, "ok 0"),
    ("status-no-device", 4, "no-device", 0, "err no-device"),
    ("status-device-error", 4, "device-error", 0, "err fault"),
    ("status-bad-length", 4, "bad-length", 0, "err fault"),
    ("status-bad-op", 4, "bad-op", 0, "err fault"),
    ("status-malformed", 4, "malformed", 0, "err fault"),
    ("count-over-length", 4, "ok", 5, "err bad-reply"),
    ("count-short-of-ok", 4, "ok", 3, "err bad-reply"),
    ("timeout-count-over-length", 10, "timeout", 11, "err bad-reply"),
)
# The reply is not a valid v2 reply: a missing reply, and a reply of another protocol.
WRITE_BAD = (("no-reply", "err bad-reply"), ("bad-magic", "err bad-reply"))
# (name, buffer length, reply status, count, result kind)
READS = (
    ("r1", 1, "ok", 1),
    ("r16", 16, "ok", 16),
    ("r48", 48, "ok", 48),
    ("r64-capped", 64, "ok", 48),
    ("read-empty", 16, "ok", 0),
)
READ_ERRORS = (
    ("status-no-device", 16, "no-device", "err no-device"),
    ("status-device-error", 16, "device-error", "err fault"),
    ("status-bad-length", 16, "bad-length", "err fault"),
    ("status-bad-op", 16, "bad-op", "err fault"),
    ("status-timeout", 16, "timeout", "err fault"),
    ("status-malformed", 16, "malformed", "err fault"),
    ("count-over-length", 16, "ok", "err bad-reply"),
)
READ_BAD = (("no-reply", "err bad-reply"), ("bad-magic", "err bad-reply"))
RECV_BATCH = 160


def write_line(name: str, length: int, result: str) -> str:
    return f"write {name} {_hex(request(OP_WRITE, length, data(length)))} {result}"


def read_line(name: str, asked: int, result: str) -> str:
    return f"read {name} {_hex(request(OP_READ, asked, b''))} {result}"


def good_lines() -> list[str]:
    """What an honest run prints: the writes, the reads, the zero-length calls and the two end-to-end lines."""
    out: list[str] = []
    for name, length, _status, _count, result in WRITES:
        out.append(write_line(name, length, result))
    for name, result in WRITE_BAD:
        out.append(write_line(name, 4, result))
    out.append("write empty - ok 0")
    for name, asked, _status, count in READS:
        cap = min(asked, MAX_READ)
        out.append(read_line(name, cap, f"ok {_hex(data(count))}"))
    for name, asked, _status, result in READ_ERRORS:
        out.append(read_line(name, asked, result))
    for name, result in READ_BAD:
        out.append(read_line(name, 16, result))
    out.append("read zero-buffer - ok -")
    batch = link_exam.reference_syn()
    out.append(f"end connector-first-send {wire.encode(batch).hex()}")
    out.append(f"end recv-b{RECV_BATCH} {link_exam.link_stream(link_exam.payload(RECV_BATCH)).hex()}")
    out.append("end no-port-write err no-device")
    out.append("end no-port-read err no-device")
    return out


def judge(lines: list[str]) -> int:
    """Returns the number of lines that hold. Any line that does not raises, naming it."""
    expected = good_lines()
    _need(len(lines) == len(expected), f"zdev: the test printed {len(lines)} lines, the exam requires {len(expected)}")
    for index, (line, want) in enumerate(zip(lines, expected, strict=True)):
        _need(line == want, f"zdev: line {index} is {line[:90]!r}, the exam requires {want[:90]!r}")
    return len(expected)


def check_facts() -> int:
    for name, path, pattern, _example in FACTS:
        _need(re.search(pattern, read_file(path), re.MULTILINE) is not None, f"{name}: {path} does not match {pattern}")
    return len(FACTS)


def fact_controls() -> int:
    refused = 0
    for name, _path, pattern, example in FACTS:
        _need(re.search(pattern, example, re.MULTILINE) is not None, f"{name}: its example does not match its own pattern")
        _need(re.search(pattern, "pub mod zenoh_serial_device_other;", re.MULTILINE) is None, f"{name}: its pattern matches another module")
        _need(re.search(pattern, "pub mod zenoh_serial_link;", re.MULTILINE) is None, f"{name}: its pattern matches the adapter module")
        refused += 1
    return refused


def _refused(label: str, lines: list[str]) -> int:
    try:
        judge(lines)
    except DeviceError:
        return 1
    raise DeviceError(f"control: the judge accepted {label}")


def _flip(hexed: str, index: int) -> str:
    digit = "0" if hexed[index] != "0" else "1"
    return hexed[:index] + digit + hexed[index + 1 :]


def _result_mutations(kind: str, name: str, req: str, result: str) -> list[tuple[str, str]]:
    head = f"{kind} {name} {req}"
    fields = result.split()
    if fields[0] == "err":
        other = "fault" if fields[1] != "fault" else "no-device"
        return [("an error reported as ok", f"{head} ok 0"), (f"{fields[1]} reported as {other}", f"{head} err {other}")]
    if kind == "write":
        return [("a count one higher", f"{head} ok {int(fields[1]) + 1}"), ("an ok reported as an error", f"{head} err fault")]
    changed = _flip(fields[1], 0) if fields[1] != "-" else "00"
    return [("other bytes returned", f"{head} ok {changed}"), ("an ok reported as an error", f"{head} err fault")]


def _mutations(line: str) -> list[tuple[str, str]]:
    """Each way to make one honest line false, by what the line claims."""
    fields = line.split()
    kind = fields[0]
    if kind in ("write", "read"):
        name, req, result = fields[1], fields[2], " ".join(fields[3:])
        changes = _result_mutations(kind, name, req, result)
        if req == "-":
            sample = _hex(request(OP_WRITE if kind == "write" else OP_READ, 1, b"\x01" if kind == "write" else b""))
            changes.append(("a request where none belongs", f"{kind} {name} {sample} {result}"))
        else:
            changes.append(("one nibble of the payload changed", f"{kind} {name} {_flip(req, len(req) - 2)} {result}"))
            changes.append(("the length field changed", f"{kind} {name} {_flip(req, 16)} {result}"))
            changes.append(("the opcode changed", f"{kind} {name} {_flip(req, 12)} {result}"))
            changes.append(("the magic changed", f"{kind} {name} {_flip(req, 0)} {result}"))
            changes.append(("no request sent", f"{kind} {name} - {result}"))
        return changes
    if kind == "end" and fields[2] == "err":
        other = "fault" if fields[3] != "fault" else "no-device"
        return [("an error reported as ok", f"end {fields[1]} ok"), (f"{fields[3]} reported as {other}", f"end {fields[1]} err {other}")]
    if kind == "end":
        return [("one nibble of the stream changed", f"end {fields[1]} {_flip(fields[2], len(fields[2]) // 2)}"),
                ("the stream cut short", f"end {fields[1]} {fields[2][:-2]}")]
    raise DeviceError(f"control: the line {line[:40]!r} has no mutation")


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
    for label, lines in (
        ("an empty transcript", []),
        ("a transcript of one honest line", good[:1]),
        ("a transcript with a line from another marker", [*good[:-1], "limit prefix-zero err reset -"]),
        ("a transcript with an empty line", [*good[:-1], ""]),
        ("the adapter's transcript", link_exam.good_lines()),
    ):
        refused += _refused(label, lines)
    return refused


def contract_preconditions() -> None:
    """The judge reads its numbers from the contract, so the contract's own values must be the ones the layout needs.
    These checks refuse no input, so they are not counted as controls."""
    _need((MAX_WRITE, MAX_READ, OP_WRITE, OP_READ, VERSION) == (52, 48, 1, 2, 2), "control: the contract's numbers are not the ones this exam was written for")
    _need(len(request(OP_WRITE, 1, b"x")) == 64, "control: a request is not 64 bytes")
    _need(request(OP_READ, 8, b"") != request(OP_WRITE, 8, b""), "control: a read request equals a write request")


def all_controls() -> int:
    contract_preconditions()
    return transcript_controls() + fact_controls()


def item_pins() -> tuple[int, int]:
    """The case and control counts the item's acceptance fixes, or (0, 0) when the item is not in `.tasks/items`."""
    if not ITEM.is_file():
        return 0, 0
    text = ITEM.read_text(encoding="utf-8")
    cases = re.search(r'h\.count "casesObserved" (\d+)', text)
    refused = re.search(r'h\.count "negativeControlsRefused" (\d+)', text)
    return (int(cases.group(1)) if cases else 0, int(refused.group(1)) if refused else 0)
