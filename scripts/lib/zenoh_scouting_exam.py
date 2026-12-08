"""Judge the Zenoh scouting codec from what the Rust test prints.

Zenoh scouting is two datagram messages that sit outside the session: a SCOUT asks who is on the group, and a HELLO names a
node, its role and the locators it listens on. A stock eclipse-zenoh 1.0.0 peer sent and answered them on 224.0.0.224 port 7446.
`zenoh_scouting_capture` holds those bytes. This exam judges a pure codec for them: no socket, no group, no clock, no session.

The Rust test `zenoh_scouting::tests::the_scouting_exam` reads the captures from `ZENOH_SCOUTING_CAPTURES`, one row to a line,
and prints one `[zenoh-exam] scouting ...` line for each thing it did. This module builds the whole transcript from the captured
bytes and a reference codec written here, and the Rust must print it, line for line:

* the capture the test was fed, one line for each row, so the transcript binds what the Rust fed;
* each SCOUT a stock peer wrote, decoded, and the bytes our encoder writes for the decoded values, equal to the stock bytes;
* each HELLO a stock peer answered with, decoded (the ZID, the role and the locators in wire order), and the bytes our encoder
  writes for the decoded values, equal to the stock bytes;
* each datagram sent to a stock peer, decoded or refused with a class, beside what the stock peer did with it;
* the eight values of a SCOUT's `what`, and whether a peer would answer each, beside what the stock peer did;
* the widest SCOUT and HELLO the bounds admit, thirteen HELLOs the codec refuses and four inputs the encoder refuses.

The codec is stricter than the stock peer on purpose. The stock peer answered a SCOUT with a trailing byte, an extension, a
version of 0 or 255, a reserved header bit and a ZID that ends in a zero byte. The codec refuses each of them with a class of the
Profile 0 vocabulary, and the transcript says so on the line of that datagram. The stock peer stayed silent for a ZID of zero, a
short ZID, a truncated SCOUT, an empty datagram and a HELLO. The codec refuses the first four and decodes the HELLO, which is not
a question. Whether a node answers a SCOUT is the role bit alone: no socket, group or reply is part of this item.
Like the other judges, this one is trusted only after it refuses a mutation of an honest transcript.
"""

from __future__ import annotations

import re

import zenoh_scouting_capture as capture
import zenoh_wire
from harness import ROOT

ITEM = ROOT / ".tasks" / "items" / "zenoh-scouting-codec.zt"

ID_SCOUT, ID_HELLO = 1, 2
FLAG_Z = 0x80
FLAG_RESERVED = 0x40
FLAG_L = 0x20
FLAG_I = 0x08
VERSION = zenoh_wire.PROTOCOL_VERSION

WHATAMI_ROUTER, WHATAMI_PEER, WHATAMI_CLIENT = 0, 1, 2
# A SCOUT's `what` is a bitmap of the roles it asks for, and a HELLO's `whatami` is a number. The two do not share an encoding.
WHAT_BIT = {WHATAMI_ROUTER: 1, WHATAMI_PEER: 2, WHATAMI_CLIENT: 4}

MAX_DATAGRAM = 512
MAX_LOCATORS = 4
MAX_LOCATOR_BYTES = 64
MAX_ZID_BYTES = 16

# Hand-built HELLOs the stock peer was not asked about: (label, hex, class). The Rust test prints the label and the class.
HELLO_REFUSALS = (
    ("hello-reserved-whatami", "220903aa", "unsupported-whatami"),
    ("hello-zid-ends-in-zero", "02090100", "malformed-message"),
    ("hello-reserved-flag-bit", "020905aa", "malformed-message"),
    ("hello-trailing-byte", "020901aa00", "trailing-bytes"),
    ("hello-extension", "820901aa00", "unsupported-extension"),
    ("hello-locator-flag-without-locators", "220901aa00", "malformed-message"),
    ("hello-locator-count-noncanonical", "220901aa8100", "leb128-noncanonical"),
    ("hello-locator-empty", "220901aa0100", "malformed-message"),
    ("hello-locator-truncated", "220901aa010474", "truncated"),
    ("hello-locator-not-utf8", "220901aa0101ff", "malformed-message"),
    ("hello-five-locators", "220901aa05" + "0161" * 5, "over-bound"),
    ("hello-locator-65-bytes", "220901aa0141" + "61" * 65, "over-bound"),
    ("hello-datagram-513-bytes", "020901aa" + "00" * 509, "over-bound"),
)

# Inputs our encoder refuses: (label, kind, role value, ZID, locators, class). The Rust test is fed each one as a row.
ENCODE_REFUSALS = (
    ("scout-zid-17-bytes", "scout", 7, bytes(range(1, 18)), (), "over-bound"),
    ("scout-zid-ends-in-zero", "scout", 7, bytes([1, 0]), (), "malformed-message"),
    ("hello-five-locators", "hello", WHATAMI_PEER, b"\x01", ("a",) * 5, "over-bound"),
    ("hello-locator-65-bytes", "hello", WHATAMI_PEER, b"\x01", ("a" * 65,), "over-bound"),
)

# The widest messages the bounds admit: (kind, role value, ZID, locators). The Rust test writes each and reads it back.
WIDEST = (
    ("scout", 7, bytes(range(1, 17)), ()),
    ("hello", WHATAMI_ROUTER, bytes(range(1, 17)), tuple("l" * MAX_LOCATOR_BYTES for _ in range(MAX_LOCATORS))),
)


class ScoutingExamError(Exception):
    pass


def _need(condition: bool, message: str) -> None:
    if not condition:
        raise ScoutingExamError(message)


def hexed(data: bytes) -> str:
    return data.hex() if data else "-"


def _row_zid(zid: bytes) -> str:
    return hexed(zid)


def _row_locators(locators: tuple[str, ...]) -> str:
    return ",".join(locators) or "-"


def encode_rows() -> list[str]:
    """The rows that feed the Rust test what the encoder must write and refuse."""
    rows = [f"widest {kind} {value} {_row_zid(zid)} {_row_locators(locators)}" for kind, value, zid, locators in WIDEST]
    rows += [f"encode {label} {kind} {value} {_row_zid(zid)} {_row_locators(locators)}" for label, kind, value, zid, locators, _cls in ENCODE_REFUSALS]
    return rows


def rows() -> str:
    """Every row the Rust test reads from `ZENOH_SCOUTING_CAPTURES`: the stock captures, then the hostile HELLOs and the encoder cases."""
    hostile = [f"hostile {label} {data}" for label, data, _cls in HELLO_REFUSALS]
    return "\n".join([capture.rows(), *encode_rows(), *hostile])


# ------------------------------------------------------------------------------------------- the reference codec


class Refused(Exception):
    def __init__(self, cls: str) -> None:
        super().__init__(cls)
        self.cls = cls


def _wire_zid(zid: bytes) -> bytes:
    if len(zid) > MAX_ZID_BYTES:
        raise Refused("over-bound")
    if not zid or zid[-1] == 0:
        raise Refused("malformed-message")
    return zid


def encode_scout(what: int, zid: bytes | None = None, version: int = VERSION) -> bytes:
    flags = what & 7
    body = b""
    if zid is not None:
        body = _wire_zid(zid)
        flags |= FLAG_I | ((len(zid) - 1) << 4)
    return bytes([ID_SCOUT, version, flags]) + body


def encode_hello(whatami: int, zid: bytes, locators: tuple[str, ...] = (), version: int = VERSION) -> bytes:
    if len(locators) > MAX_LOCATORS or any(len(item.encode()) > MAX_LOCATOR_BYTES for item in locators):
        raise Refused("over-bound")
    out = bytes([ID_HELLO | (FLAG_L if locators else 0), version, whatami | ((len(_wire_zid(zid)) - 1) << 4)]) + _wire_zid(zid)
    if locators:
        out += zenoh_wire.leb128(len(locators)) + b"".join(zenoh_wire.prefixed(item.encode()) for item in locators)
    return out


class _Reader:
    def __init__(self, data: bytes, at: int) -> None:
        self.data, self.at = data, at

    def take(self, count: int) -> bytes:
        if self.at + count > len(self.data):
            raise Refused("truncated")
        out = self.data[self.at : self.at + count]
        self.at += count
        return out

    def leb(self) -> int:
        start = self.at
        try:
            value, self.at = zenoh_wire.read_leb128(self.data, self.at)
        except zenoh_wire.WireError as error:
            raise Refused("truncated" if "truncated" in str(error) else "leb128-overflow") from error
        if self.at - start != len(zenoh_wire.leb128(value)):
            raise Refused("leb128-noncanonical")
        return value


def decode(data: bytes) -> tuple:
    """('scout', version, what, zid or None) or ('hello', version, whatami, zid, locators); raises Refused with a class."""
    if not data:
        raise Refused("empty-batch")
    if len(data) > MAX_DATAGRAM:
        raise Refused("over-bound")
    header = data[0]
    kind = header & 0x1F
    if kind not in (ID_SCOUT, ID_HELLO):
        raise Refused("unsupported-message")
    if header & FLAG_Z:
        raise Refused("unsupported-extension")
    if header & FLAG_RESERVED or (kind == ID_SCOUT and header & FLAG_L):
        raise Refused("malformed-message")
    reader = _Reader(data, 1)
    version, flags = reader.take(1)[0], reader.take(1)[0]
    if version != VERSION:
        raise Refused("unsupported-version")
    if kind == ID_SCOUT:
        zid = None
        if flags & FLAG_I:
            zid = reader.take(1 + (flags >> 4))
            if zid[-1] == 0:
                raise Refused("malformed-message")
        elif flags >> 4:
            raise Refused("malformed-message")
        message: tuple = ("scout", version, flags & 7, zid)
    else:
        if flags & 3 == 3:
            raise Refused("unsupported-whatami")
        if flags & 0x0C:
            raise Refused("malformed-message")
        zid = reader.take(1 + (flags >> 4))
        if zid[-1] == 0:
            raise Refused("malformed-message")
        locators: list[str] = []
        if header & FLAG_L:
            count = reader.leb()
            if count == 0:
                raise Refused("malformed-message")
            if count > MAX_LOCATORS:
                raise Refused("over-bound")
            for _ in range(count):
                length = reader.leb()
                if length == 0:
                    raise Refused("malformed-message")
                if length > MAX_LOCATOR_BYTES:
                    raise Refused("over-bound")
                try:
                    locators.append(reader.take(length).decode())
                except UnicodeDecodeError as error:
                    raise Refused("malformed-message") from error
        message = ("hello", version, flags & 3, zid, tuple(locators))
    if reader.at != len(data):
        raise Refused("trailing-bytes")
    return message


def answers(what: int, role: int) -> bool:
    return bool(what & WHAT_BIT[role])


# ----------------------------------------------------------------------------------------------- the captures


def _captured(name: str, data: str) -> tuple:
    """A captured datagram, decoded. A capture the reference refuses is a corrupt capture, not a refusal case."""
    try:
        return decode(bytes.fromhex(data))
    except Refused as refusal:
        raise ScoutingExamError(f"{name}: the capture is refused as {refusal.cls}") from refusal


def check_captures() -> None:
    """What the captures say, so the transcript is about the stock peer and not about the exam's own bytes."""
    _need(len(capture.SCOUTS) == 2 and len(capture.HELLOS) == 3, "the item fixes 2 SCOUTs and 3 HELLOs")
    _need(len(capture.INPUTS) == 19 and len(capture.MATCH_PEER) == 8, "the item fixes 19 inputs and 8 values of `what`")
    for name, data, what in capture.SCOUTS:
        message = _captured(name, data)
        _need(message[0] == "scout" and message[2] == what and message[3] is None, f"{name}: not a SCOUT for what {what} without a ZID")
        _need(encode_scout(what) == bytes.fromhex(data), f"{name}: the reference encoder does not write the stock SCOUT")
    for name, printed, data, locators in capture.HELLOS:
        message = _captured(name, data)
        _need(message[0] == "hello" and message[2] == WHATAMI_PEER, f"{name}: not a peer HELLO")
        _need(message[3] == bytes.fromhex(printed)[::-1], f"{name}: the HELLO's ZID is not the printed ZID reversed")
        _need(message[4] == tuple(locators), f"{name}: the HELLO's locators are not the captured ones in wire order")
        _need(encode_hello(WHATAMI_PEER, message[3], message[4]) == bytes.fromhex(data), f"{name}: the reference encoder does not write the stock HELLO")
    _need(len({row[2] for row in capture.HELLOS}) == 3, "two HELLOs are the same bytes")
    names = [row[0] for row in capture.INPUTS]
    _need(len(set(names)) == len(names), "two inputs share a name")
    for name, data, stock in capture.INPUTS:
        _need(stock in ("answered", "silent"), f"{name}: the stock peer's reply is neither answered nor silent")
        try:
            message = decode(bytes.fromhex(data))
        except Refused:
            continue
        if message[0] == "scout":
            _need((stock == "answered") == answers(message[2], WHATAMI_PEER), f"{name}: the stock peer's reply disagrees with the role bit")
        else:
            _need(stock == "silent", f"{name}: the stock peer answered a HELLO")
    _need([what for what, _ in capture.MATCH_PEER] == list(range(8)), "the values of `what` are not 0 to 7 in order")
    for what, stock in capture.MATCH_PEER:
        _need(stock in ("answered", "silent"), f"what {what}: the stock peer's reply is neither answered nor silent")
        _need((stock == "answered") == answers(what, WHATAMI_PEER), f"what {what}: the stock peer's reply disagrees with the role bit")


# -------------------------------------------------------------------------------------------- the transcript


def _decoded_text(message: tuple) -> str:
    if message[0] == "scout":
        return f"scout version={message[1]} what={message[2]} zid={hexed(message[3] or b'')}"
    return f"hello version={message[1]} whatami={message[2]} zid={hexed(message[3])} locators={','.join(message[4]) or '-'}"


def good_lines() -> list[str]:
    check_captures()
    lines = [f"scouting fed {row}" for row in rows().splitlines()]
    for name, data, _what in capture.SCOUTS:
        lines.append(f"scouting scout {name} {data} {_decoded_text(decode(bytes.fromhex(data)))}")
        lines.append(f"scouting scout-encoded {name} {data}")
    for name, _printed, data, _locators in capture.HELLOS:
        lines.append(f"scouting hello {name} {data} {_decoded_text(decode(bytes.fromhex(data)))}")
        lines.append(f"scouting hello-encoded {name} {data}")
    for name, data, stock in capture.INPUTS:
        try:
            message = decode(bytes.fromhex(data))
        except Refused as refusal:
            lines.append(f"scouting refused input {name} {hexed(bytes.fromhex(data))} {refusal.cls} stock={stock}")
        else:
            lines.append(f"scouting input {name} {data} {_decoded_text(message)} stock={stock}")
    for what, stock in capture.MATCH_PEER:
        lines.append(f"scouting answers what={what} peer={'answers' if answers(what, WHATAMI_PEER) else 'silent'} stock={stock}")
    for kind, value, zid, locators in WIDEST:
        data = encode_scout(value, zid) if kind == "scout" else encode_hello(value, zid, locators)
        lines.append(f"scouting widest {kind} {value} {_row_zid(zid)} {_row_locators(locators)} {data.hex()} {_decoded_text(decode(data))}")
    for label, data, cls in HELLO_REFUSALS:
        lines.append(f"scouting refused hello {label} {data} {cls}")
    for label, kind, value, zid, locators, cls in ENCODE_REFUSALS:
        lines.append(f"scouting refused encode {label} {kind} {value} {_row_zid(zid)} {_row_locators(locators)} {cls}")
    return lines


def judge(lines: list[str]) -> tuple[int, int]:
    """The printed transcript must equal the one built here, line for line. Returns (cases, refusals)."""
    wanted = good_lines()
    first = next((i for i, (got, want) in enumerate(zip(lines, wanted, strict=False)) if got != want), min(len(lines), len(wanted)))
    _need(
        lines == wanted,
        f"scouting: {len(lines)} lines, the exam builds {len(wanted)}; the first difference is at line {first}: "
        f"{(lines[first] if first < len(lines) else 'none')[:80]!r} against {(wanted[first] if first < len(wanted) else 'none')[:80]!r}",
    )
    refusals = sum(1 for line in wanted if line.startswith("scouting refused "))
    return len(wanted) - refusals, refusals


# ------------------------------------------------------------------------------------------------ the controls


def reference_controls() -> int:
    """Corrupt the captures and require the reference check to refuse each for the reason named."""
    check_captures()
    saved = (capture.SCOUTS, capture.HELLOS, capture.INPUTS, capture.MATCH_PEER)
    scouts, hellos, inputs, match = saved

    def flip(text: str) -> str:
        return text[:-1] + ("0" if text[-1] != "0" else "1")

    def with_input(name: str, stock: str) -> tuple:
        return tuple((n, d, stock if n == name else s) for n, d, s in inputs)

    hello = hellos[0]
    cases: list[tuple[str, tuple, str]] = [
        ("a SCOUT that asks for another role", ((scouts[0][0], scouts[0][1], 7), scouts[1]), "not a SCOUT for what 7", 0),
        ("a SCOUT with a trailing byte", ((scouts[0][0], scouts[0][1] + "00", 3), scouts[1]), "refused as trailing-bytes", 0),
        ("a SCOUT of another version", ((scouts[0][0], "0108" + scouts[0][1][4:], 3), scouts[1]), "refused as unsupported-version", 0),
        ("one SCOUT only", scouts[:1], "the item fixes 2 SCOUTs", 0),
        ("a HELLO whose ZID is the printed ZID", ((hello[0], bytes.fromhex(hello[1])[::-1].hex(), hello[2], hello[3]), *hellos[1:]), "printed ZID reversed", 1),
        ("a HELLO with its locators reversed", ((hello[0], hello[1], hello[2], hello[3][::-1] + ("tcp/127.0.0.1:1",)), *hellos[1:]), "not the captured ones", 1),
        ("a HELLO from a router", ((hello[0], hello[1], hello[2][:4] + "f0" + hello[2][6:], hello[3]), *hellos[1:]), "not a peer HELLO", 1),
        ("a HELLO with a changed last byte", ((hello[0], hello[1], hello[2][:-2] + flip(hello[2][-2:]), hello[3]), *hellos[1:]), "not the captured ones", 1),
        ("a HELLO captured twice", (hellos[0], (hellos[1][0], *hellos[0][1:]), hellos[2]), "two HELLOs are the same bytes", 1),
        ("two inputs with one name", (*inputs[:-1], (inputs[0][0], *inputs[-1][1:])), "share a name", 2),
        ("eighteen inputs", inputs[:-1], "19 inputs", 2),
        ("a SCOUT for nobody that the stock peer answered", with_input("scout-nobody", "answered"), "disagrees with the role bit", 2),
        ("a SCOUT for peers that the stock peer ignored", with_input("scout-any", "silent"), "disagrees with the role bit", 2),
        ("a HELLO that the stock peer answered", with_input("hello-to-peer", "answered"), "answered a HELLO", 2),
        ("a reply that is neither answered nor silent", with_input("scout-any", "maybe"), "neither answered nor silent", 2),
        ("a value of `what` that skips one", ((0, "silent"), (2, "answered"), *match[2:]), "not 0 to 7 in order", 3),
        ("a SCOUT for clients that the stock peer answered", ((0, "silent"), (1, "silent"), (2, "answered"), (3, "answered"), (4, "answered"), *match[5:]), "what 4", 3),
        ("a value of `what` with no reply", (*match[:7], (7, "")), "neither answered nor silent", 3),
    ]
    refused = 0
    try:
        for label, replacement, reason, slot in cases:
            current = [scouts, hellos, inputs, match]
            current[slot] = replacement
            capture.SCOUTS, capture.HELLOS, capture.INPUTS, capture.MATCH_PEER = current
            try:
                check_captures()
            except (ScoutingExamError, IndexError, ValueError, Refused) as error:
                _need(isinstance(error, ScoutingExamError) and reason in str(error), f"control: {label} was refused for another reason: {error!r}")
                refused += 1
                continue
            raise ScoutingExamError(f"control: the reference check accepted {label}")
    finally:
        capture.SCOUTS, capture.HELLOS, capture.INPUTS, capture.MATCH_PEER = saved
    return refused


def codec_controls() -> int:
    """The reference codec refuses what the item says it refuses, with the class the item names."""
    refused = 0
    for label, data, cls in HELLO_REFUSALS:
        try:
            decode(bytes.fromhex(data))
        except Refused as refusal:
            _need(refusal.cls == cls, f"control: {label} is refused as {refusal.cls}, the exam says {cls}")
            refused += 1
            continue
        raise ScoutingExamError(f"control: the reference codec accepted {label}")
    for label, kind, value, zid, locators, cls in ENCODE_REFUSALS:
        try:
            encode_scout(value, zid) if kind == "scout" else encode_hello(value, zid, locators)
        except Refused as refusal:
            _need(refusal.cls == cls, f"control: encoding {label} is refused as {refusal.cls}, the exam says {cls}")
            refused += 1
            continue
        raise ScoutingExamError(f"control: the reference encoder accepted {label}")
    return refused


def transcript_mutations() -> list[tuple[str, list[str]]]:
    good = good_lines()
    kinds = ("fed", "scout", "scout-encoded", "hello", "hello-encoded", "input", "answers", "widest", "refused")
    where = {kind: [i for i, line in enumerate(good) if line.split(" ")[1] == kind] for kind in kinds}

    def swapped(first: int, second: int) -> list[str]:
        out = list(good)
        out[first], out[second] = out[second], out[first]
        return out

    def replaced(index: int, old: str, new: str) -> list[str]:
        return [good[i].replace(old, new, 1) if i == index else good[i] for i in range(len(good))]

    def line_of(kind: str, name: str) -> int:
        return next(i for i in where[kind] if f" {name} " in good[i])

    out: list[tuple[str, list[str]]] = [
        ("an empty transcript", []),
        ("a line that is not a scouting line", [*good, "router ok something"]),
        ("a line repeated", [*good, good[0]]),
        ("a line with a doubled space", [good[0].replace(" ", "  ", 1), *good[1:]]),
        ("a line with trailing space", [good[0] + " ", *good[1:]]),
        ("the first two lines swapped", swapped(0, 1)),
        ("the first and last lines swapped", swapped(0, len(good) - 1)),
        ("a feed line moved after the first decode", swapped(where["fed"][0], where["scout"][0])),
        ("the two SCOUTs swapped", swapped(where["scout"][0], where["scout"][1])),
        ("two refusals swapped", swapped(where["refused"][0], where["refused"][1])),
        ("a refusal moved ahead of the decodes", swapped(where["scout"][0], where["refused"][0])),
    ]
    for index, line in enumerate(good):
        out.append((f"line {index} missing ({line[:44]})", [*good[:index], *good[index + 1 :]]))
    for kind in kinds:
        for index in where[kind]:
            fields = good[index].split(" ")
            changed = fields[-1][:-1] + ("0" if fields[-1][-1] != "0" else "1")
            out.append((f"{kind} line {index} with a changed last field", [*good[:index], " ".join([*fields[:-1], changed]), *good[index + 1 :]]))
    out += [
        ("a trailing byte accepted", replaced(line_of("refused", "scout-trailing-byte"), "refused input", "input")),
        ("an extension accepted", replaced(line_of("refused", "scout-extension"), "refused input", "input")),
        ("a version 0 SCOUT accepted", replaced(line_of("refused", "scout-version-0"), "refused input", "input")),
        ("a ZID of zero accepted", replaced(line_of("refused", "scout-zid-all-zero"), "refused input", "input")),
        ("a SCOUT for nobody refused", replaced(line_of("input", "scout-nobody"), "scouting input", "scouting refused input")),
        ("a HELLO to a peer refused", replaced(line_of("input", "hello-to-peer"), "scouting input", "scouting refused input")),
        ("a peer that answers a SCOUT for clients", replaced(where["answers"][4], "peer=silent", "peer=answers")),
        ("a peer that ignores a SCOUT for peers", replaced(where["answers"][2], "peer=answers", "peer=silent")),
        ("a HELLO refusal reported as another class", replaced(line_of("refused", "hello-trailing-byte"), "trailing-bytes", "malformed-message")),
        ("an encoder refusal reported as another class", replaced(line_of("refused", "scout-zid-17-bytes"), "over-bound", "truncated")),
        ("a capture the test was not given", replaced(where["fed"][0], capture.SCOUTS[0][1], capture.SCOUTS[1][1])),
        ("a hostile HELLO refused on other bytes", replaced(line_of("refused", "hello-trailing-byte"), HELLO_REFUSALS[3][1], HELLO_REFUSALS[4][1])),
        ("a hostile HELLO the test was not given", replaced(next(i for i in where["fed"] if " hostile hello-extension " in good[i]), HELLO_REFUSALS[4][1], HELLO_REFUSALS[3][1])),
        ("an encoder case the test was not given", replaced(next(i for i in where["fed"] if " encode hello-five-locators " in good[i]), "a,a,a,a,a", "a,a,a,a")),
        ("a widest HELLO written with three locators", replaced(where["widest"][1], "l" * MAX_LOCATOR_BYTES + ",", "")),
        ("a widest SCOUT that was not read back", replaced(where["widest"][0], " zid=0102", " zid=0103")),
    ]
    return out


def transcript_controls() -> int:
    good = good_lines()
    cases, refusals = judge(good)
    _need((cases + refusals, refusals) == (PINNED_CASES, PINNED_REFUSALS), f"scouting: the honest transcript is {cases + refusals} cases and {refusals} refusals")
    refused = 0
    seen: dict[tuple[str, ...], str] = {}
    for label, lines in transcript_mutations():
        if lines == good:
            raise ScoutingExamError(f"control: {label} did not change the transcript")
        _need(tuple(lines) not in seen, f"control: {label} repeats {seen.get(tuple(lines))}")
        seen[tuple(lines)] = label
        try:
            judge(lines)
        except ScoutingExamError:
            refused += 1
            continue
        raise ScoutingExamError(f"control: the scouting judge accepted {label}")
    return refused


def all_controls() -> int:
    return transcript_controls() + reference_controls() + codec_controls()


# What the item fixes, held here as well so the gate stays correct after the item is closed and moved to
# .tasks/terminal. While the item is open its stored predicates are compared with these. Both are exact.
PINNED_CASES = 107
PINNED_REFUSALS = 29
PINNED_CONTROLS = 276


def item_pins() -> tuple[int, int]:
    """The case and control counts the item's acceptances fix, or (0, 0) when the item is not in `.tasks/items`."""
    if not ITEM.is_file():
        return 0, 0
    text = ITEM.read_text(encoding="utf-8")
    cases = re.search(r'h\.count "casesObserved" (\d+)', text)
    controls = re.search(r'h\.count "negativeControlsRefused" (\d+)', text)
    return (int(cases.group(1)) if cases else 0, int(controls.group(1)) if controls else 0)
