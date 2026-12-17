"""Judge the Zenoh link-state codec from what the Rust test prints.

A stock eclipse-zenoh 1.0.0 peer or router gossips with OAM messages of id 1. The body of one is a list of link-state records:
a node id, a sequence number, the node's ZID, its role, the locators it listens on, and the ids of the nodes it links to.
`zenoh_linkstate_capture` holds 21 such bodies from four runs of stock nodes. This exam judges a pure codec for the body. The
codec opens no socket, keeps no routing table and sends nothing.

The Rust test `zenoh_linkstate::tests::the_linkstate_exam` reads its input from `ZENOH_LINKSTATE_CAPTURES`, one row to a line, and
prints one `[zenoh-exam] linkstate ...` line for each thing it did. `rows` builds that input: the node and body rows of the
capture, the hostile bodies, the encoder inputs and the three widest bodies. This module builds the whole transcript from the
captured bytes and a reference codec written here, and the Rust must print it, line for line:

* every row the test was fed, so the transcript binds what the Rust fed;
* each captured body, decoded to records, with each record's node named from the ZIDs the test was fed, and the bytes the
  encoder writes for those records, which equal the stock bytes;
* the three widest bodies the bounds admit, written and read back;
* each hostile body the codec refuses, with its bytes and its class, and each encoder input it refuses, with its fields.

A record is written as `psid|sn|zid|role|locators|links`. The ZID is hex or `-`. The role is the byte 1, 2 or 4 or `-`. The
locators are `-` when the record names none, `~` when it names an empty list, or a comma-separated list. The links are a
comma-separated list or `-`. A decoded record ends with `@` and the index of the node it names, or `@-` when it holds no ZID.

The codec is stricter than the stock reader on purpose, and the item says where. The stock reader ignores an option bit it does
not know. The codec refuses it. Whether the stock reader accepts a body with no record, or a ZID that ends in a zero byte, was
read from its source and not observed, and the exam pins no stock answer for either.
Like the other judges, this one is trusted only after it refuses a mutation of an honest transcript.
"""

from __future__ import annotations

import re

import zenoh_linkstate_capture as capture
import zenoh_wire
from harness import ROOT

ITEM = ROOT / ".tasks" / "items" / "zenoh-linkstate-codec.zt"

OPT_PID, OPT_WAI, OPT_LOC = 1, 2, 4
OPT_MASK = OPT_PID | OPT_WAI | OPT_LOC
ROLES = (1, 2, 4)

MAX_BODY = 512
MAX_RECORDS = 8
MAX_LINKS = 8
MAX_LOCATORS = 4
MAX_LOCATOR_BYTES = 64
MAX_ZID_BYTES = 16
MAX_VALUE = 0xFFFF_FFFF

Record = tuple  # (psid, sn, zid bytes or None, role or None, locators tuple or None, links tuple)


class LinkstateExamError(Exception):
    pass


def _need(condition: bool, message: str) -> None:
    if not condition:
        raise LinkstateExamError(message)


def hexed(data: bytes) -> str:
    return data.hex() if data else "-"


# ------------------------------------------------------------------------------------------- the reference codec


class Refused(Exception):
    def __init__(self, cls: str) -> None:
        super().__init__(cls)
        self.cls = cls


class _Reader:
    def __init__(self, data: bytes) -> None:
        self.data, self.at = data, 0

    def take(self, count: int) -> bytes:
        if self.at + count > len(self.data):
            raise Refused("truncated")
        out = self.data[self.at : self.at + count]
        self.at += count
        return out

    def u8(self) -> int:
        return self.take(1)[0]

    def leb(self) -> int:
        """A canonical LEB128 of at most 5 bytes that fits 32 bits. A fifth byte that continues never ends."""
        value = 0
        for index in range(5):
            byte = self.u8()
            low = byte & 0x7F
            value |= low << (7 * index)
            if not byte & 0x80:
                if index > 0 and low == 0:
                    raise Refused("leb128-noncanonical")
                if value > MAX_VALUE:
                    raise Refused("over-bound")
                return value
        raise Refused("leb128-overflow")


def decode(body: bytes) -> tuple[Record, ...]:
    """The records of one link-state body; raises Refused with a class of the Profile 0 vocabulary."""
    if len(body) > MAX_BODY:
        raise Refused("over-bound")
    reader = _Reader(body)
    count = reader.leb()
    if count == 0:
        raise Refused("malformed-message")
    if count > MAX_RECORDS:
        raise Refused("over-bound")
    records: list[Record] = []
    for _ in range(count):
        options = reader.leb()
        if options & ~OPT_MASK:
            raise Refused("malformed-message")
        psid, sn = reader.leb(), reader.leb()
        zid = role = locators = None
        if options & OPT_PID:
            length = reader.leb()
            if length == 0:
                raise Refused("malformed-message")
            if length > MAX_ZID_BYTES:
                raise Refused("over-bound")
            zid = reader.take(length)
            if zid[-1] == 0:
                raise Refused("malformed-message")
        if options & OPT_WAI:
            role = reader.u8()
            if role not in ROLES:
                raise Refused("unsupported-whatami")
        if options & OPT_LOC:
            listed = reader.leb()
            if listed > MAX_LOCATORS:
                raise Refused("over-bound")
            items: list[str] = []
            for _ in range(listed):
                length = reader.leb()
                if length == 0:
                    raise Refused("malformed-message")
                if length > MAX_LOCATOR_BYTES:
                    raise Refused("over-bound")
                try:
                    items.append(reader.take(length).decode())
                except UnicodeDecodeError as error:
                    raise Refused("malformed-message") from error
            locators = tuple(items)
        linked = reader.leb()
        if linked > MAX_LINKS:
            raise Refused("over-bound")
        links = tuple(reader.leb() for _ in range(linked))
        records.append((psid, sn, zid, role, locators, links))
    if reader.at != len(body):
        raise Refused("trailing-bytes")
    return tuple(records)


def encode(records: tuple[Record, ...]) -> bytes:
    """The body for `records`; raises Refused with a class when a record or the whole is out of bound."""
    if not records:
        raise Refused("malformed-message")
    if len(records) > MAX_RECORDS:
        raise Refused("over-bound")
    out = zenoh_wire.leb128(len(records))
    for psid, sn, zid, role, locators, links in records:
        if psid > MAX_VALUE or sn > MAX_VALUE or any(link > MAX_VALUE for link in links):
            raise Refused("over-bound")
        options = (OPT_PID if zid is not None else 0) | (OPT_WAI if role is not None else 0) | (OPT_LOC if locators is not None else 0)
        out += zenoh_wire.leb128(options) + zenoh_wire.leb128(psid) + zenoh_wire.leb128(sn)
        if zid is not None:
            if len(zid) > MAX_ZID_BYTES:
                raise Refused("over-bound")
            if not zid or zid[-1] == 0:
                raise Refused("malformed-message")
            out += zenoh_wire.prefixed(zid)
        if role is not None:
            if role not in ROLES:
                raise Refused("unsupported-whatami")
            out += bytes([role])
        if locators is not None:
            if len(locators) > MAX_LOCATORS or any(len(item.encode()) > MAX_LOCATOR_BYTES for item in locators):
                raise Refused("over-bound")
            if any(not item for item in locators):
                raise Refused("malformed-message")
            out += zenoh_wire.leb128(len(locators)) + b"".join(zenoh_wire.prefixed(item.encode()) for item in locators)
        if len(links) > MAX_LINKS:
            raise Refused("over-bound")
        out += zenoh_wire.leb128(len(links)) + b"".join(zenoh_wire.leb128(link) for link in links)
    if len(out) > MAX_BODY:
        raise Refused("over-bound")
    return out


def record_text(record: Record) -> str:
    psid, sn, zid, role, locators, links = record
    place = "-" if locators is None else ("~" if not locators else ",".join(locators))
    return "|".join((str(psid), str(sn), hexed(zid or b""), "-" if role is None else str(role), place, ",".join(map(str, links)) or "-"))


def records_text(records: tuple[Record, ...]) -> str:
    return ";".join(record_text(record) for record in records)


# ------------------------------------------------------------------------------------------ hostile and encoder inputs

# (label, body as hex, class). The Rust test is fed each one as a row and prints the bytes it refused.
HOSTILE = (
    ("body-count-only", "01", "truncated"),
    ("body-no-records", "00", "malformed-message"),
    ("body-nine-records", "09", "over-bound"),
    ("body-count-noncanonical", "8100", "leb128-noncanonical"),
    ("body-count-never-ends", "ffffffffff", "leb128-overflow"),
    ("body-count-over-32-bits", "ffffffff7f", "over-bound"),
    ("body-513-bytes", "01" + "00" * 512, "over-bound"),
    ("record-options-noncanonical", "018000000000", "leb128-noncanonical"),
    ("record-reserved-option-bit", "0108000000", "malformed-message"),
    ("record-psid-over-32-bits", "0100" + "8080808010" + "0000", "over-bound"),
    ("record-sn-over-32-bits", "010000" + "8080808010" + "00", "over-bound"),
    ("record-zid-length-0", "010100000000", "malformed-message"),
    ("record-zid-17-bytes", "0101000011" + "01" * 17 + "00", "over-bound"),
    ("record-zid-ends-in-zero", "01010000010000", "malformed-message"),
    ("record-zid-truncated", "0101000010aa", "truncated"),
    ("record-role-3", "0103000001aa0300", "unsupported-whatami"),
    ("record-role-0", "0103000001aa0000", "unsupported-whatami"),
    ("record-five-locators", "0104000005" + "0161" * 5 + "00", "over-bound"),
    ("record-locator-empty", "010400000100" + "00", "malformed-message"),
    ("record-locator-65-bytes", "010400000141" + "61" * 65 + "00", "over-bound"),
    ("record-locator-not-utf8", "010400000101ff00", "malformed-message"),
    ("record-locator-truncated", "0104000001046161", "truncated"),
    ("record-nine-links", "0100000009" + "00" * 9, "over-bound"),
    ("record-link-over-32-bits", "010000" + "00" + "01" + "8080808010", "over-bound"),
    ("record-trailing-byte", "010000000000", "trailing-bytes"),
    ("record-second-missing", "0200000000", "truncated"),
)

LONG_ZID = bytes(range(1, 17))
FULL_RECORD: Record = (MAX_VALUE, MAX_VALUE, LONG_ZID, 1, tuple("l" * MAX_LOCATOR_BYTES for _ in range(MAX_LOCATORS)), (MAX_VALUE,) * MAX_LINKS)
SMALL_RECORD: Record = (0, 0, LONG_ZID, 2, None, (1,))
# A second record that brings a body with FULL_RECORD to exactly 512 bytes, and one byte more: the two sides of the body bound.
EDGE_LOCATORS = ("l" * 26, "m" * MAX_LOCATOR_BYTES, "n" * MAX_LOCATOR_BYTES)
EDGE_512: Record = (0, 0, LONG_ZID, 2, EDGE_LOCATORS, ())
EDGE_513: Record = (0, 0, LONG_ZID, 2, ("l" * 27, *EDGE_LOCATORS[1:]), ())

# Records the encoder refuses: (label, records, class).
ENCODE_REFUSALS = (
    ("encode-no-record", (), "malformed-message"),
    ("encode-nine-records", (SMALL_RECORD,) * 9, "over-bound"),
    ("encode-zid-17-bytes", ((0, 0, bytes(range(1, 18)), 2, None, ()),), "over-bound"),
    ("encode-zid-ends-in-zero", ((0, 0, bytes([1, 0]), 2, None, ()),), "malformed-message"),
    ("encode-role-3", ((0, 0, b"\x01", 3, None, ()),), "unsupported-whatami"),
    ("encode-five-locators", ((0, 0, None, None, ("a",) * 5, ()),), "over-bound"),
    ("encode-locator-65-bytes", ((0, 0, None, None, ("a" * 65,), ()),), "over-bound"),
    ("encode-nine-links", ((0, 0, None, None, None, (1,) * 9),), "over-bound"),
    ("encode-value-over-32-bits", ((MAX_VALUE + 1, 0, None, None, None, ()),), "over-bound"),
    ("encode-sn-over-32-bits", ((0, MAX_VALUE + 1, None, None, None, ()),), "over-bound"),
    ("encode-body-over-512-bytes", (FULL_RECORD, FULL_RECORD), "over-bound"),
    ("encode-body-513-bytes", (FULL_RECORD, EDGE_513), "over-bound"),
)

# The three widest bodies the bounds admit: (label, records).
WIDEST = (
    ("widest-record", (FULL_RECORD,)),
    ("widest-list", (SMALL_RECORD,) * MAX_RECORDS),
    ("widest-body-512-bytes", (FULL_RECORD, EDGE_512)),
)


def rows() -> str:
    """Every row the Rust test reads from `ZENOH_LINKSTATE_CAPTURES`: the capture, then the hostile and encoder inputs."""
    out = [capture.rows()]
    out += [f"hostile {label} {data}" for label, data, _cls in HOSTILE]
    out += [f"encode {label} {records_text(records) or '-'}" for label, records, _cls in ENCODE_REFUSALS]
    out += [f"widest {label} {records_text(records)}" for label, records in WIDEST]
    return "\n".join(out)


# ----------------------------------------------------------------------------------------------- the captures


def node_of(scenario: str, record: Record) -> int | None:
    """The index of the node a record names: the ZID reversed is the printed ZID. The caller compares the role."""
    zid = record[2]
    if zid is None:
        return None
    wanted = zid[::-1].hex().rjust(32, "0")
    found = [i for i, (printed, _role) in enumerate(capture.NODES[scenario]) if printed == wanted]
    _need(len(found) == 1, f"{scenario}: a ZID that is no node of the scenario, or one that names two")
    return found[0]


def _captured(scenario: str, index: int, data: str) -> tuple[Record, ...]:
    try:
        return decode(bytes.fromhex(data))
    except Refused as refusal:
        raise LinkstateExamError(f"{scenario} body {index}: the capture is refused as {refusal.cls}") from refusal


def check_captures() -> None:
    """What the captures say, so the transcript is about the stock nodes and not about the exam's own bytes."""
    _need(len(capture.BODIES) == 21 and len(capture.NODES) == 4 and sum(len(v) for v in capture.NODES.values()) == 11, "the item fixes 21 bodies, 4 scenarios and 11 nodes")
    seen_zids: set[str] = set()
    for scenario, nodes in capture.NODES.items():
        for printed, role in nodes:
            _need(re.fullmatch(r"[0-9a-f]{32}", printed) is not None, f"{scenario}: a printed ZID that is not 32 hex digits")
            _need(role in ROLES, f"{scenario}: a node role that is not 1, 2 or 4")
            _need(printed not in seen_zids, "two nodes share a ZID")
            seen_zids.add(printed)
    keys = [(scenario, link, data) for scenario, link, data in capture.BODIES]
    _need(len(set(keys)) == len(keys), "a body repeats on one link of one scenario")
    counters: dict[str, int] = {}
    for scenario, _link, data in capture.BODIES:
        _need(scenario in capture.NODES, f"{scenario}: a body of a scenario with no nodes")
        index = counters.get(scenario, 0)
        counters[scenario] = index + 1
        records = _captured(scenario, index, data)
        _need(encode(records) == bytes.fromhex(data), f"{scenario} body {index}: the reference encoder does not write the stock body")
        for record in records:
            node_of(scenario, record)
        for record in records:
            if record[2] is not None and record[3] is not None:
                _need(record[3] == capture.NODES[scenario][node_of(scenario, record)][1], f"{scenario} body {index}: the role byte differs from the node")


# -------------------------------------------------------------------------------------------- the transcript


def _decoded(scenario: str, records: tuple[Record, ...]) -> str:
    return ";".join(f"{record_text(record)}@{'-' if (node := node_of(scenario, record)) is None else node}" for record in records)


def good_lines() -> list[str]:
    check_captures()
    lines = [f"linkstate fed {row}" for row in rows().splitlines()]
    counters: dict[str, int] = {}
    for scenario, link, data in capture.BODIES:
        index = counters.get(scenario, 0)
        counters[scenario] = index + 1
        records = decode(bytes.fromhex(data))
        lines.append(f"linkstate body {scenario} {index} {link} {data} {_decoded(scenario, records)}")
        lines.append(f"linkstate body-encoded {scenario} {index} {encode(records).hex()}")
    for label, records in WIDEST:
        data = encode(records)
        lines.append(f"linkstate widest {label} {records_text(records)} {data.hex()} {records_text(decode(data))}")
    for label, data, cls in HOSTILE:
        lines.append(f"linkstate refused body {label} {data} {cls}")
    for label, records, cls in ENCODE_REFUSALS:
        lines.append(f"linkstate refused encode {label} {records_text(records) or '-'} {cls}")
    return lines


def judge(lines: list[str]) -> tuple[int, int]:
    """The printed transcript must equal the one built here, line for line. Returns (cases, refusals)."""
    wanted = good_lines()
    first = next((i for i, (got, want) in enumerate(zip(lines, wanted, strict=False)) if got != want), min(len(lines), len(wanted)))
    _need(
        lines == wanted,
        f"linkstate: {len(lines)} lines, the exam builds {len(wanted)}; the first difference is at line {first}: "
        f"{(lines[first] if first < len(lines) else 'none')[:80]!r} against {(wanted[first] if first < len(wanted) else 'none')[:80]!r}",
    )
    refusals = sum(1 for line in wanted if line.startswith("linkstate refused "))
    return len(wanted) - refusals, refusals


# ------------------------------------------------------------------------------------------------ the controls


def reference_controls() -> int:
    """Corrupt the captures and require the reference check to refuse each for the reason named."""
    check_captures()
    saved_bodies, saved_nodes = capture.BODIES, capture.NODES
    bodies, nodes = saved_bodies, saved_nodes
    first = bodies[0]
    scenario0 = first[0]

    def flip(text: str) -> str:
        return text[:-1] + ("0" if text[-1] != "0" else "1")

    def with_nodes(name: str, replaced: tuple) -> dict:
        return {**nodes, name: replaced}

    pad_first = nodes[scenario0][0]
    cases: list[tuple[str, tuple, dict, str]] = [
        ("a body with a trailing byte", ((first[0], first[1], first[2] + "00"), *bodies[1:]), nodes, "refused as trailing-bytes"),
        ("a body that stops short", ((first[0], first[1], first[2][:-2]), *bodies[1:]), nodes, "refused as"),
        ("a body that names no node", ((first[0], first[1], first[2][:10] + ("0" if first[2][10] != "0" else "1") + first[2][11:]), *bodies[1:]), nodes, "a ZID that is no node"),
        ("a node role that differs from its records", bodies, with_nodes(scenario0, ((pad_first[0], 4), *nodes[scenario0][1:])), "the role byte differs from the node"),
        ("a node role that is not a role", bodies, with_nodes(scenario0, ((pad_first[0], 3), *nodes[scenario0][1:])), "a node role that is not 1, 2 or 4"),
        ("a printed ZID of 31 digits", bodies, with_nodes(scenario0, ((pad_first[0][1:], pad_first[1]), *nodes[scenario0][1:])), "not 32 hex digits"),
        ("two nodes with one ZID", bodies, with_nodes(scenario0, (pad_first, pad_first, *nodes[scenario0][2:])), "two nodes share a ZID"),
        ("one body fewer", bodies[:-1], nodes, "the item fixes 21 bodies"),
        ("one node fewer", bodies, with_nodes(scenario0, nodes[scenario0][:-1]), "the item fixes 21 bodies"),
        ("a body repeated on one link", (*bodies[:-1], bodies[0]), nodes, "a body repeats"),
        ("a body of a scenario with no nodes", ((("elsewhere",) + first[1:]), *bodies[1:]), nodes, "a scenario with no nodes"),
    ]
    refused = 0
    try:
        for label, replacement_bodies, replacement_nodes, reason in cases:
            capture.BODIES, capture.NODES = replacement_bodies, replacement_nodes
            try:
                check_captures()
            except (LinkstateExamError, IndexError, ValueError, KeyError) as error:
                _need(isinstance(error, LinkstateExamError) and reason in str(error), f"control: {label} was refused for another reason: {error!r}")
                refused += 1
                continue
            raise LinkstateExamError(f"control: the reference check accepted {label}")
        # The reference decoder is canonical, so no corrupted capture decodes and then fails to re-encode. Swap in an encoder that
        # drops a byte, so the line that holds the encoder to the stock bytes is reached.
        capture.BODIES, capture.NODES = saved_bodies, saved_nodes
        real = globals()["encode"]
        globals()["encode"] = lambda records: real(records)[:-1]
        try:
            check_captures()
        except LinkstateExamError as error:
            _need("does not write the stock body" in str(error), f"control: a broken encoder was refused for another reason: {error!r}")
            refused += 1
        else:
            raise LinkstateExamError("control: the reference check accepted an encoder that drops a byte")
        finally:
            globals()["encode"] = real
    finally:
        capture.BODIES, capture.NODES = saved_bodies, saved_nodes
    return refused


def codec_controls() -> int:
    """The reference codec refuses what the item says it refuses, with the class the item names."""
    refused = 0
    for label, data, cls in HOSTILE:
        try:
            decode(bytes.fromhex(data))
        except Refused as refusal:
            _need(refusal.cls == cls, f"control: {label} is refused as {refusal.cls}, the exam says {cls}")
            refused += 1
            continue
        raise LinkstateExamError(f"control: the reference codec accepted {label}")
    for label, records, cls in ENCODE_REFUSALS:
        try:
            encode(records)
        except Refused as refusal:
            _need(refusal.cls == cls, f"control: encoding {label} is refused as {refusal.cls}, the exam says {cls}")
            refused += 1
            continue
        raise LinkstateExamError(f"control: the reference encoder accepted {label}")
    for label, records in WIDEST:
        _need(decode(encode(records)) == records, f"control: {label} is not read back as written")
    return refused


def transcript_mutations() -> list[tuple[str, list[str]]]:
    good = good_lines()
    kinds = ("fed", "body", "body-encoded", "widest", "refused")
    where = {kind: [i for i, line in enumerate(good) if line.split(" ")[1] == kind] for kind in kinds}

    def swapped(first: int, second: int) -> list[str]:
        out = list(good)
        out[first], out[second] = out[second], out[first]
        return out

    def replaced(index: int, old: str, new: str) -> list[str]:
        return [good[i].replace(old, new, 1) if i == index else good[i] for i in range(len(good))]

    def first_at(index: int, other) -> list[str]:
        """The line at `index` with the node index after its first `@` changed."""
        line = re.sub(r"@(\d+|-)", lambda m: "@" + other(m.group(1)), good[index], count=1)
        return [line if i == index else good[i] for i in range(len(good))]

    def read_back_changed(index: int) -> list[str]:
        """The line at `index` with the records it read back changed, and the bytes and the fed input left as they were."""
        fields = good[index].split(" ")
        fields[-1] = fields[-1].replace(str(MAX_VALUE), str(MAX_VALUE - 1), 1)
        return [" ".join(fields) if i == index else good[i] for i in range(len(good))]

    def line_of(kind: str, name: str) -> int:
        return next(i for i in where[kind] if f" {name} " in good[i])

    multi = next(i for i in where["body"] if ";" in good[i] and "@-" not in good[i])
    out: list[tuple[str, list[str]]] = [
        ("an empty transcript", []),
        ("a line that is not a linkstate line", [*good, "scouting ok something"]),
        ("a line repeated", [*good, good[0]]),
        ("a line with a doubled space", [good[0].replace(" ", "  ", 1), *good[1:]]),
        ("a line with trailing space", [good[0] + " ", *good[1:]]),
        ("the first two lines swapped", swapped(0, 1)),
        ("the first and last lines swapped", swapped(0, len(good) - 1)),
        ("a feed line moved after the first body", swapped(where["fed"][0], where["body"][0])),
        ("two bodies swapped", swapped(where["body"][0], where["body"][2])),
        ("two refusals swapped", swapped(where["refused"][0], where["refused"][1])),
        ("a refusal moved ahead of the bodies", swapped(where["body"][0], where["refused"][0])),
    ]
    for index, line in enumerate(good):
        out.append((f"line {index} missing ({line[:44]})", [*good[:index], *good[index + 1 :]]))
    for kind in kinds:
        for index in where[kind]:
            fields = good[index].split(" ")
            changed = fields[-1][:-1] + ("0" if fields[-1][-1] != "0" else "1")
            out.append((f"{kind} line {index} with a changed last field", [*good[:index], " ".join([*fields[:-1], changed]), *good[index + 1 :]]))
    out += [
        ("a record that names the wrong node", first_at(multi, lambda n: "0" if n != "0" else "1")),
        ("a record with a ZID that names no node", first_at(multi, lambda n: "-")),
        ("an empty locator list reported as no locators", replaced(next(i for i in where["body"] if "|~|" in good[i]), "|~|", "|-|")),
        ("no locators reported as an empty list", replaced(next(i for i in where["body"] if "|-|" in good[i] and "|~|" not in good[i]), "|-|", "|~|")),
        ("a hostile body refused as another class", replaced(line_of("refused", "record-trailing-byte"), "trailing-bytes", "malformed-message")),
        ("a hostile body refused on other bytes", replaced(line_of("refused", "record-trailing-byte"), "010000000000", "010000000001")),
        ("a hostile body the test was not given", replaced(next(i for i in where["fed"] if " hostile record-nine-links " in good[i]), "0100000009", "0100000008")),
        ("an encoder input refused as another class", replaced(line_of("refused", "encode-nine-links"), "over-bound", "truncated")),
        ("an encoder input the test was not given", replaced(next(i for i in where["fed"] if " encode encode-zid-17-bytes " in good[i]), "0102030405060708090a0b0c0d0e0f1011", "0102030405060708090a0b0c0d0e0f10")),
        ("a widest body that was not read back", read_back_changed(where["widest"][0])),
        ("a refused body reported as accepted", [good[i] if i != line_of("refused", "record-trailing-byte") else "linkstate body hostile 0 >B 010000000000 0|0|-|-|-|-@-" for i in range(len(good))]),
        ("a body decoded with a record fewer", replaced(multi, ";", ";;")),
    ]
    return out


def transcript_controls() -> int:
    good = good_lines()
    cases, refusals = judge(good)
    _need((cases + refusals, refusals) == (PINNED_CASES, PINNED_REFUSALS), f"linkstate: the honest transcript is {cases + refusals} cases and {refusals} refusals")
    refused = 0
    seen: dict[tuple[str, ...], str] = {}
    for label, lines in transcript_mutations():
        if lines == good:
            raise LinkstateExamError(f"control: {label} did not change the transcript")
        _need(tuple(lines) not in seen, f"control: {label} repeats {seen.get(tuple(lines))}")
        seen[tuple(lines)] = label
        try:
            judge(lines)
        except LinkstateExamError:
            refused += 1
            continue
        raise LinkstateExamError(f"control: the linkstate judge accepted {label}")
    return refused


def all_controls() -> int:
    return transcript_controls() + reference_controls() + codec_controls()


# What the item fixes, held here as well so the gate stays correct after the item is closed and moved to
# .tasks/terminal. While the item is open its stored predicates are compared with these. Both are exact.
PINNED_CASES = 156
PINNED_REFUSALS = 38
PINNED_CONTROLS = 385


def item_pins() -> tuple[int, int]:
    """The case and control counts the item's acceptances fix, or (0, 0) when the item is not in `.tasks/items`."""
    if not ITEM.is_file():
        return 0, 0
    text = ITEM.read_text(encoding="utf-8")
    cases = re.search(r'h\.count "casesObserved" (\d+)', text)
    controls = re.search(r'h\.count "negativeControlsRefused" (\d+)', text)
    return (int(cases.group(1)) if cases else 0, int(controls.group(1)) if controls else 0)
