"""Judge how a Profile 0 codec reads and writes the 64-bit time of a Put, from what the Rust tests print.

A Put's timestamp starts with a 64-bit unsigned integer. The real `zenoh-codec` 1.0.0 writes it in at most 9 bytes, and its ninth
byte carries 8 bits. A standard LEB128 takes 10 bytes for a value of 2^63 and above. The codec read the standard form, so it
read no 9-byte form that a stock peer writes for a value of 2^63 and above. A router stamps a Put with a hybrid logical clock
time that reaches 2^63 in January 2038, and the captured stamp is 7710881841417541488, which is 9 bytes. This exam judges the 9-byte form.

The Rust tests under `zenoh_profile0::leb64_tests` print one `[zenoh-exam] leb64 ...` line for each thing they did, and this
module builds the whole transcript. The Rust must print it, line for line:

* `wrote`: the batch `history_response` writes for a reply stamped with each value. The exam builds the batch from
  `zenoh_rmw_leb64_data`, which holds the bytes the real writer produced for each value;
* `read`: what the decoder of a client-role session and the decoder of a graph session do with a forwarded Put whose stamp is
  each byte string. The decoders read the stamp and drop it, so the line judges where the integer ends and which form is
  refused, and not the value.

The profile is stricter than the real reader. The real reader takes `8100` as 1 and `808080808080808000` as 0. The profile refuses
both as `leb128-noncanonical`. It reads 9 bytes at most, so the standard 10-byte form of a large value is refused: the tenth
byte reads as the length of the Put's ID, and the decoder refuses what follows. Like the other judges, this one is trusted only
after it refuses a mutation of an honest transcript.
"""

from __future__ import annotations

import re

import zenoh_rmw_leb64_data as data
import zenoh_wire
from harness import ROOT

ITEM = ROOT / ".tasks" / "items" / "zenoh-rmw-leb64.zt"

KIND = "leb64"
DECODERS = ("client", "graph")

# What the Rust history sample holds, apart from the stamp.
REQUEST_ID = 1
KEY = "0/topic"
RESPONDER = bytes([0x51, 0xAE, 0x52, 0x9A])
ENTITY = 3
SOURCE_ENTITY = 4
SOURCE_SEQUENCE = 6
SEQUENCE = 7
TIMESTAMP = 8
GID = bytes([1] * 16)
PAYLOAD = bytes([0, 1, 0, 0])
FRAME_SN = 1
# The 16-byte Put ID of a forwarded Put. Its bytes are not an attachment header, so a reader that ends the stamp one byte late
# leaves the decoder on a byte it refuses.
PUT_ID = bytes([0x44] * 16)

ID_RESPONSE, FLAG_N, FLAG_M, FLAG_Z = 0x1B, 0x20, 0x40, 0x80
EXT_QOS, QOS_QUERY, EXT_RESPONDER, EXT_SOURCE_INFO, EXT_ATTACHMENT = 0x21, 0x0D, 0x43, 0xC1, 0x43
PUT_WITH_TIMESTAMP = 0xA1
ACCEPTED = "accepted"

# The byte strings fed to the readers that the real writer did not produce. The label, the stamp, and the class the profile
# refuses it as. The ten-byte form is `ffffffffffffffffff01` in the data file, and a short stamp ends the batch.
READ_REFUSALS = (
    ("ninth-byte-zero", bytes.fromhex(data.READS[2][1]), "leb128-noncanonical"),
    ("padded-one", bytes.fromhex(data.READS[3][1]), "leb128-noncanonical"),
    ("ten-bytes-of-u64-max", bytes.fromhex(data.READS[1][1]), "unsupported-extension"),
    ("stamp-cut-short", bytes.fromhex("808080"), "truncated"),
)


class Leb64ExamError(Exception):
    pass


def _need(condition: bool, message: str) -> None:
    if not condition:
        raise Leb64ExamError(message)


# ------------------------------------------------------------------------------------------ the real codec, modelled


def zenoh_write(value: int) -> bytes:
    """`WCodec<u64>` of zenoh-codec 1.0.0: seven bits to a byte with the continuation bit, and at most 9 bytes, the ninth
    carrying the 8 bits that are left."""
    out = bytearray()
    while len(out) < 8 and value & ~0x7F:
        out.append((value & 0x7F) | 0x80)
        value >>= 7
    out.append(value & 0xFF)
    return bytes(out)


def zenoh_read(raw: bytes) -> tuple[int, int]:
    """`RCodec<u64>` of zenoh-codec 1.0.0: the value and the bytes it leaves unread. It takes a padded form."""
    value = shift = at = 0
    byte = raw[at]
    at += 1
    while byte & 0x80 and shift != 56:
        value |= (byte & 0x7F) << shift
        byte = raw[at]
        at += 1
        shift += 7
    value |= byte << shift
    return value, len(raw) - at


def check_data() -> None:
    """What the real codec's bytes say, so the transcript is about the codec and not about the exam's own model."""
    _need(len(data.WRITES) == 9, f"{len(data.WRITES)} writes, the data file holds 9")
    labels = [label for label, _value, _raw in data.WRITES]
    _need(len(set(labels)) == len(labels), "two writes with one label")
    for label, value, raw in data.WRITES:
        _need(0 <= value < 1 << 64, f"write {label}: a value that is not 64 bits")
        _need(zenoh_write(value).hex() == raw, f"write {label}: the model of the real writer gives {zenoh_write(value).hex()}, the data holds {raw}")
        _need(zenoh_read(bytes.fromhex(raw)) == (value, 0), f"write {label}: the model of the real reader does not read the bytes back")
    _need(max(len(raw) for _l, _v, raw in data.WRITES) == 18, "no write takes 9 bytes")
    _need(any(value >> 63 for _l, value, _r in data.WRITES), "no write is 2^63 or more")
    _need(any(value == (1 << 56) - 1 for _l, value, _r in data.WRITES) and any(value == 1 << 56 for _l, value, _r in data.WRITES), "the 8 and 9 byte boundary is not held")
    for label, raw, value, left in data.READS:
        _need(zenoh_read(bytes.fromhex(raw)) == (value, left), f"read {label}: the model of the real reader gives {zenoh_read(bytes.fromhex(raw))}")


# ------------------------------------------------------------------------------------------------ the built bytes


def _leb(value: int) -> bytes:
    return zenoh_wire.leb128(value)


def reply_batch(stamp: bytes) -> bytes:
    """The FRAME `history_response` writes: a RESPONSE to the history query whose put carries the stamp and its ID."""
    zid_code = bytes([(len(RESPONDER) - 1) << 4])
    message = bytes([ID_RESPONSE | FLAG_N | FLAG_M | FLAG_Z]) + _leb(REQUEST_ID) + bytes([0]) + zenoh_wire.prefixed(KEY.encode())
    message += bytes([EXT_QOS | 0x80, QOS_QUERY, EXT_RESPONDER]) + _leb(len(RESPONDER) + 2) + zid_code + RESPONDER + bytes([ENTITY])
    message += bytes([0x04, 0x01 | 0x20 | FLAG_Z]) + stamp + zenoh_wire.prefixed(RESPONDER)
    message += bytes([EXT_SOURCE_INFO]) + _leb(len(RESPONDER) + 2 + len(_leb(SOURCE_SEQUENCE))) + zid_code + RESPONDER + bytes([SOURCE_ENTITY]) + _leb(SOURCE_SEQUENCE)
    message += bytes([EXT_ATTACHMENT]) + zenoh_wire.prefixed(zenoh_wire.attachment(SEQUENCE, TIMESTAMP, GID)) + zenoh_wire.prefixed(PAYLOAD)
    return zenoh_wire.frame(FRAME_SN, message)


def forwarded_batch(stamp: bytes) -> bytes:
    """The FRAME a router forwards: a PUSH of one key whose PUT carries the stamp, a 16-byte ID and the attachment."""
    push = bytes([zenoh_wire.ID_PUSH | FLAG_N | FLAG_M]) + bytes([0]) + zenoh_wire.prefixed(KEY.encode())
    put = bytes([PUT_WITH_TIMESTAMP]) + stamp + zenoh_wire.prefixed(PUT_ID)
    put += bytes([EXT_ATTACHMENT]) + zenoh_wire.prefixed(zenoh_wire.attachment(SEQUENCE, TIMESTAMP, GID)) + zenoh_wire.prefixed(PAYLOAD)
    return zenoh_wire.frame(FRAME_SN, push + put)


def hexed(raw: bytes) -> str:
    return raw.hex() if raw else "-"


def read_rows() -> tuple[tuple[str, bytes], ...]:
    """(label, forwarded batch) for every stamp the readers are fed, in the order the transcript lists them."""
    rows = [(label, forwarded_batch(bytes.fromhex(raw))) for label, _value, raw in data.WRITES]
    # A stamp cut short ends the batch inside the integer, so it has no ID and no attachment.
    for label, stamp, _cls in READ_REFUSALS:
        batch = forwarded_batch(stamp)
        if label == "stamp-cut-short":
            batch = zenoh_wire.frame(FRAME_SN, bytes([zenoh_wire.ID_PUSH | FLAG_N | FLAG_M, 0]) + zenoh_wire.prefixed(KEY.encode()) + bytes([PUT_WITH_TIMESTAMP]) + stamp)
        rows.append((label, batch))
    return tuple(rows)


def expected_read(label: str) -> str:
    for refused, _stamp, cls in READ_REFUSALS:
        if refused == label:
            return cls
    return ACCEPTED


# -------------------------------------------------------------------------------------------------- the transcript


def good_lines() -> list[str]:
    lines = [f"{KIND} wrote {label} {hexed(reply_batch(bytes.fromhex(raw)))}" for label, _value, raw in data.WRITES]
    for decoder in DECODERS:
        for label, _batch in read_rows():
            lines.append(f"{KIND} read {decoder} {label} {expected_read(label)}")
    return lines


def judge(lines: list[str]) -> tuple[int, int]:
    """The printed transcript must equal the one built here, line for line. Returns (cases, refusals)."""
    wanted = good_lines()
    for line in lines:
        _need(line.startswith(f"{KIND} "), f"{KIND}: a record that is not a leb64 exam line: {line!r}")
        _need(line == line.strip() and "  " not in line, f"{KIND}: a line with stray spaces: {line!r}")
    missing = [line for line in wanted if line not in lines]
    extra = [line for line in lines if line not in wanted]
    _need(not missing, f"{KIND} lines missing: {[m[:90] for m in missing[:3]]}")
    _need(not extra, f"{KIND} lines the exam does not build: {[e[:90] for e in extra[:3]]}")
    _need(len(lines) == len(wanted), f"{KIND}: {len(lines)} lines, the exam builds {len(wanted)}; a line is repeated")
    _need(lines == wanted, f"{KIND}: the lines are not in the order the exam runs them")
    refusals = sum(1 for line in wanted if line.startswith(f"{KIND} read ") and not line.endswith(f" {ACCEPTED}"))
    return len(wanted) - refusals, refusals


# ------------------------------------------------------------------------------------------------ the controls


def reference_controls() -> int:
    """The data corrupted in turn: each corruption must be refused by `check_data` for the reason named."""
    check_data()
    saved = (data.WRITES, data.READS)
    writes, reads = data.WRITES, data.READS

    def write_with(index: int, value=None, raw=None):
        label, old_value, old_raw = writes[index]
        return (*writes[:index], (label, old_value if value is None else value, old_raw if raw is None else raw), *writes[index + 1 :])

    cases = [
        ("a write of 2^63 in the standard 10 bytes", {"WRITES": write_with(6, raw="80808080808080808001")}, "model of the real writer"),
        ("a write of 2^56 in the 8 bytes of the value below it", {"WRITES": write_with(4, raw="ffffffffffffff7f")}, "model of the real writer"),
        ("a write of u64 max with a ninth byte of 7f", {"WRITES": write_with(7, raw="ffffffffffffffff7f")}, "model of the real writer"),
        ("a write whose value is not the bytes'", {"WRITES": write_with(8, value=7_710_000_000_000_000_001)}, "model of the real writer"),
        ("a write of a value over 64 bits", {"WRITES": write_with(7, value=1 << 64)}, "not 64 bits"),
        ("a write dropped", {"WRITES": writes[:-1]}, "the data file holds 9"),
        ("two writes with one label", {"WRITES": (*writes[:8], (writes[0][0], writes[8][1], writes[8][2]))}, "one label"),
        ("a write list with no value of 2^63 or more", {"WRITES": tuple((name, value, raw) if not value >> 63 else (name, 5, "05") for name, value, raw in writes)}, "2\\^63 or more"),
        ("a read of the padded form that left a byte", {"READS": (*reads[:3], (reads[3][0], reads[3][1], reads[3][2], 1))}, "read padded-one"),
        ("a read of the ten bytes that left none", {"READS": (reads[0], (reads[1][0], reads[1][1], reads[1][2], 0), *reads[2:])}, "read ten-bytes"),
        ("a read of the ninth byte zero as another value", {"READS": (*reads[:2], (reads[2][0], reads[2][1], 5, 0), reads[3])}, "read ninth-byte-zero"),
    ]
    refused = 0
    seen: dict[tuple, str] = {}
    try:
        for label, changes, reason in cases:
            for name, value in changes.items():
                setattr(data, name, value)
            record = (data.WRITES, data.READS)
            if record in seen:
                raise Leb64ExamError(f"control: {label} equals {seen[record]}")
            seen[record] = label
            try:
                check_data()
            except (Leb64ExamError, IndexError, ValueError) as error:
                _need(isinstance(error, Leb64ExamError) and re.search(reason, str(error)) is not None, f"control: {label} was refused for another reason: {error!r}")
                refused += 1
                continue
            finally:
                data.WRITES, data.READS = saved
            raise Leb64ExamError(f"control: the reference check accepted {label}")
    finally:
        data.WRITES, data.READS = saved
    return refused


def transcript_mutations() -> list[tuple[str, list[str]]]:
    good = good_lines()

    def swapped(first: int, second: int) -> list[str]:
        out = list(good)
        out[first], out[second] = out[second], out[first]
        return out

    def replaced(index: int, text: str) -> list[str]:
        return [text if i == index else line for i, line in enumerate(good)]

    def at(prefix: str) -> int:
        return next(i for i, line in enumerate(good) if line.startswith(prefix))

    writes = [i for i, line in enumerate(good) if line.startswith(f"{KIND} wrote ")]
    out: list[tuple[str, list[str]]] = [
        ("an empty transcript", []),
        ("a line that is not a leb64 exam line", [*good, "graphtoken ok interest-1-whole"]),
        ("a line repeated", [*good, good[0]]),
        ("a line with a doubled space", [good[0].replace(" ", "  ", 1), *good[1:]]),
        ("a line with trailing space", [good[0] + " ", *good[1:]]),
        ("the first two lines swapped", swapped(0, 1)),
        ("the first and last lines swapped", swapped(0, len(good) - 1)),
        ("the first write moved behind the first read", swapped(writes[0], writes[-1] + 1)),
    ]
    for index, line in enumerate(good):
        out.append((f"line {index} missing ({line[:44]})", [*good[:index], *good[index + 1 :]]))
    for index in writes:
        last = good[index].split(" ")[-1]
        changed = last[:-1] + ("0" if last[-1] != "0" else "1")
        out.append((f"write line {index} with a changed last digit", replaced(index, good[index][: -len(last)] + changed)))
    nine = at(f"{KIND} wrote two-to-the-63 ")
    top = at(f"{KIND} wrote u64-max ")
    low = at(f"{KIND} wrote nine-bytes-min ")
    below = at(f"{KIND} wrote eight-bytes-max ")
    stamp = lambda label: bytes.fromhex(next(raw for name, _v, raw in data.WRITES if name == label))
    standard_63 = bytes.fromhex("80808080808080808001")
    out += [
        ("a write of 2^63 in the standard 10 bytes", replaced(nine, good[nine].replace(reply_batch(stamp("two-to-the-63")).hex(), reply_batch(standard_63).hex(), 1))),
        ("a write of u64 max in the standard 10 bytes", replaced(top, good[top].replace(reply_batch(stamp("u64-max")).hex(), reply_batch(bytes.fromhex("ffffffffffffffffff01")).hex(), 1))),
        ("a write of 2^56 in 8 bytes", replaced(low, good[low].replace(reply_batch(stamp("nine-bytes-min")).hex(), reply_batch(stamp("eight-bytes-max")).hex(), 1))),
        ("a write of 2^56-1 in 9 bytes", replaced(below, good[below].replace(reply_batch(stamp("eight-bytes-max")).hex(), reply_batch(stamp("nine-bytes-min")).hex(), 1))),
        ("a write whose ninth byte carries 7 bits", replaced(top, good[top].replace(reply_batch(stamp("u64-max")).hex(), reply_batch(bytes.fromhex("ffffffffffffffff7f")).hex(), 1))),
    ]
    reads = [i for i, line in enumerate(good) if line.startswith(f"{KIND} read ")]
    for index in reads:
        fields = good[index].split(" ")
        if fields[-1] == ACCEPTED:
            out.append((f"read line {index} turned into malformed-message", replaced(index, " ".join([*fields[:-1], "malformed-message"]))))
    for decoder in DECODERS:
        for label, _stamp, cls in READ_REFUSALS:
            index = at(f"{KIND} read {decoder} {label} ")
            wrong = "leb128-overflow" if cls != "leb128-overflow" else "truncated"
            out.append((f"the {decoder} decoder's {label} refusal reported as {wrong}", replaced(index, good[index].replace(f" {cls}", f" {wrong}", 1))))
    for decoder in DECODERS:
        index = at(f"{KIND} read {decoder} two-to-the-63 ")
        out.append((f"the {decoder} decoder that refuses 2^63", replaced(index, good[index].replace(ACCEPTED, "truncated", 1))))
        index = at(f"{KIND} read {decoder} u64-max ")
        out.append((f"the {decoder} decoder that refuses u64 max as an overflow", replaced(index, good[index].replace(ACCEPTED, "leb128-overflow", 1))))
        index = at(f"{KIND} read {decoder} ten-bytes-of-u64-max ")
        out.append((f"the {decoder} decoder that takes the standard 10 bytes", replaced(index, good[index].replace("unsupported-extension", ACCEPTED, 1))))
        index = at(f"{KIND} read {decoder} padded-one ")
        out.append((f"the {decoder} decoder that takes a padded stamp", replaced(index, good[index].replace("leb128-noncanonical", ACCEPTED, 1))))
        index = at(f"{KIND} read {decoder} ninth-byte-zero ")
        out.append((f"the {decoder} decoder that takes a ninth byte of zero", replaced(index, good[index].replace("leb128-noncanonical", ACCEPTED, 1))))
    first_client = at(f"{KIND} read client ")
    first_graph = at(f"{KIND} read graph ")
    out.append(("the client and graph reads swapped", swapped(first_client, first_graph)))
    return out


def transcript_controls() -> int:
    good = good_lines()
    cases, refusals = judge(good)
    _need((cases, refusals) == (PINNED_CASES - PINNED_REFUSALS, PINNED_REFUSALS), f"{KIND}: the honest transcript is {cases} cases and {refusals} refusals")
    refused = 0
    seen: dict[tuple[str, ...], str] = {}
    for label, lines in transcript_mutations():
        if lines == good:
            raise Leb64ExamError(f"control: {label} did not change the transcript")
        if tuple(lines) in seen:
            raise Leb64ExamError(f"control: {label} equals {seen[tuple(lines)]}")
        seen[tuple(lines)] = label
        try:
            judge(lines)
        except Leb64ExamError:
            refused += 1
            continue
        raise Leb64ExamError(f"control: the leb64 judge accepted {label}")
    return refused


def all_controls() -> int:
    return transcript_controls() + reference_controls()


# What the item fixes, held here as well so the gate stays correct after the item is closed and moved to
# .tasks/terminal. While the item is open its stored predicates are compared with these. Both are exact.
PINNED_CASES = 35
PINNED_REFUSALS = 8
PINNED_CONTROLS = 105


def item_pins() -> tuple[int, int]:
    """The case and control counts the item's acceptances fix, or (0, 0) when the item is not in `.tasks/items`."""
    if not ITEM.is_file():
        return 0, 0
    text = ITEM.read_text(encoding="utf-8")
    cases = re.search(r'h\.count "casesObserved" (\d+)', text)
    controls = re.search(r'h\.count "negativeControlsRefused" (\d+)', text)
    return (int(cases.group(1)) if cases else 0, int(controls.group(1)) if controls else 0)
