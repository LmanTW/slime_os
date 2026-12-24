"""Judge `contracts/zenoh-service-client/v2`: the client protocol that moves one sample in chunks.

Version 2 keeps the data page at 4096 bytes and moves a sample of up to 8176 bytes in at most two chunks. This
module reads the schema as text and derives every fact. Each fact is checked against a value from another
contract or against version 1, so the schema cannot agree with itself and still be wrong:

* the record layouts add up to the sizes of version 1 and fit the IO0 payloads;
* chunk 0 and the sample header fill one data page, a later chunk fills one data page, and the chunks together
  hold exactly `maxChunks * dataBytes - sampleHeaderBytes` bytes, which is the 16 bytes of the header less than
  two pages;
* the new fields `chunk` and `total` are wide enough for the largest sample and sit where version 1 holds
  reserved bytes, so every other field keeps its offset;
* the largest payload is within the grants contract's sample limit;
* the chunk plan of a sample, derived from the constants, cuts each length the same way a holder must.

The judge is trusted only after it refuses a corrupted copy of the schema for each fact.
"""

from __future__ import annotations

import re

import zenoh_client_exam as v1
from harness import ROOT

SCHEMA = ROOT / "contracts" / "zenoh-service-client" / "v2" / "schema.zt"
V1_SCHEMA = v1.SCHEMA
GENERATED = ROOT / "components" / "proto" / "src" / "zenoh_service_client_v2.rs"


class ChunkError(Exception):
    pass


def _need(condition: bool, message: str) -> None:
    if not condition:
        raise ChunkError(message)


def _guard(call, *args):
    try:
        return call(*args)
    except v1.ClientError as error:
        raise ChunkError(str(error).replace("client:", "client-v2:", 1)) from error


PINNED = {
    "formatVersion": 2,
    "serviceMagic": int.from_bytes(b"ZSVC", "little"),
    "queueSlots": 4,
    "ringPages": 1,
    "dataPages": 1,
    "ringBytes": 4096,
    "dataBytes": 4096,
    "statusSuccess": 0,
    "maxChunks": 2,
    "firstChunkBytes": 4080,
    "laterChunkBytes": 4096,
    "maxSamplePayloadBytes": 8176,
    "flagPeerSent": 1,
    "flagMore": 2,
}

LAYOUT_PINS = {
    "ServiceRequest": [
        ("magic", 4, False, False), ("version", 2, False, False), ("op", 1, False, False), ("flags", 1, False, False),
        ("row", 2, False, False), ("chunk", 2, False, False), ("sequence", 8, True, False), ("total", 4, False, False),
        ("reserved", 8, False, True),
    ],
    "ServiceCompletion": [
        ("magic", 4, False, False), ("version", 2, False, False), ("op", 1, False, False), ("item", 1, False, False),
        ("status", 4, True, False), ("row", 2, False, False), ("chunk", 2, False, False), ("length", 4, False, False),
        ("flags", 4, False, False),
    ],
    "SampleHeader": v1.LAYOUT_PINS["SampleHeader"],
    "ServiceLoan": v1.LAYOUT_PINS["ServiceLoan"],
}
FLAGS = ("flagPeerSent", "flagMore")
CARRIED_BY = (
    ("operations", v1.OPERATIONS, "requestLayout", "op"),
    ("completion operations", v1.OPERATIONS, "completionLayout", "op"),
    ("items", v1.ITEMS, "completionLayout", "item"),
    ("statuses", v1.STATUSES, "completionLayout", "status"),
    ("loan roles", v1.ROLES, "loanLayout", "role"),
    ("flags", FLAGS, "completionLayout", "flags"),
)
# Fields version 1 states by name. Each keeps its offset, width and sign in version 2. A field of version 1 that is
# named `reserved` or `reserved2` may be reused.
KEPT = {
    "requestLayout": ("magic", "version", "op", "flags", "row", "sequence"),
    "completionLayout": ("magic", "version", "op", "item", "status", "row", "length", "flags"),
    "sampleHeaderLayout": ("sequence", "timestamp"),
    "loanLayout": ("magic", "version", "role", "buffer", "lease", "length"),
}
# The fields version 2 places in what version 1 holds as reserved bytes.
ADDED = {"requestLayout": ("chunk", "total"), "completionLayout": ("chunk",)}


def offsets(fields: list[tuple[str, int, bool, bool]]) -> dict[str, tuple[int, int, bool]]:
    out: dict[str, tuple[int, int, bool]] = {}
    at = 0
    for name, width, signed, _array in fields:
        out[name] = (at, width, signed)
        at += width
    return out


def chunk_plan(total: int, found: dict[str, int]) -> list[int]:
    """The payload length of each chunk of a sample of `total` bytes, or ChunkError when no plan holds it."""
    _need(0 < total <= found["maxSamplePayloadBytes"], f"client-v2: a sample of {total} bytes is outside 1..{found['maxSamplePayloadBytes']}")
    plan = []
    left = total
    for index in range(found["maxChunks"]):
        size = min(left, found["firstChunkBytes"] if index == 0 else found["laterChunkBytes"])
        plan.append(size)
        left -= size
        if left == 0:
            return plan
    raise ChunkError(f"client-v2: {total} bytes need more than {found['maxChunks']} chunks")


def facts(text: str | None = None) -> list[str]:
    """Every fact the schema states, one line each; raises `ChunkError` for the first that does not hold."""
    text = SCHEMA.read_text(encoding="utf-8") if text is None else text
    found = _guard(v1.constants, text)
    old_text = V1_SCHEMA.read_text(encoding="utf-8")
    out: list[str] = []
    for name in (*PINNED, *v1.OPERATIONS, *v1.STATUSES, *v1.ITEMS, *v1.ROLES, *FLAGS, "knownCompletionFlags", "maxRows", "requestBytes", "completionBytes", "loanBytes", "sampleHeaderBytes"):
        _need(name in found, f"client-v2: the schema does not state {name}")
    request_limit, completion_limit = _guard(v1.io_limits)
    sizes: dict[str, int] = {}
    pinned_layouts: list = []
    for record, (layout_name, size_name) in v1.LAYOUTS.items():
        fields = _guard(v1.layout, text, layout_name)
        declared = _guard(v1._constant, found, size_name)
        _need(sum(width for _, width, _, _ in fields) == declared, f"client-v2: {layout_name} does not add up to {size_name}")
        names = [name for name, *_ in fields]
        _need(names == _guard(v1.record_fields, text, record), f"client-v2: {layout_name} does not list the fields of {record} in order")
        _need(len(set(names)) == len(names) and all(width > 0 for _, width, _, _ in fields), f"client-v2: {layout_name} repeats a field or has one of no width")
        for field, _width, signed, array in fields:
            _need(not any(word in field.lower() for word in v1.FORBIDDEN_FIELDS), f"client-v2: {layout_name} has a field named {field}, which names what the endpoint decides")
            _need((array and not signed) if field.startswith("reserved") else not array, f"client-v2: {field} in {layout_name} breaks the reserved rule")
        _need(declared == _guard(v1._constant, v1.constants(old_text), size_name), f"client-v2: {size_name} differs from version 1")
        sizes[size_name] = declared
        pinned_layouts.append((record, layout_name, fields))
        out.append(f"layout {record} {declared}")
    _need(sizes["requestBytes"] <= request_limit and sizes["completionBytes"] <= completion_limit, "client-v2: a record exceeds the IO0 payload")
    out.append(f"fits-io0 {sizes['requestBytes']} {sizes['completionBytes']}")
    request = offsets(_guard(v1.layout, text, "requestLayout"))
    completion = offsets(_guard(v1.layout, text, "completionLayout"))
    _need(request["chunk"][1] == completion["chunk"][1], "client-v2: the request and the completion carry the chunk in different widths")
    _need(found["maxChunks"] - 1 <= 256 ** request["chunk"][1] - 1, "client-v2: the chunk index does not hold the last chunk")
    _need(found["maxSamplePayloadBytes"] <= 256 ** request["total"][1] - 1, "client-v2: the request total does not hold the largest sample")
    _need(found["maxSamplePayloadBytes"] <= 256 ** completion["length"][1] - 1, "client-v2: the completion length does not hold the largest sample")
    out.append(f"fields chunk {request['chunk'][1]} total {request['total'][1]}")
    for layout_name, kept in KEPT.items():
        new = offsets(_guard(v1.layout, text, layout_name))
        old = offsets(_guard(v1.layout, old_text, layout_name))
        for field in kept:
            _need(new.get(field) == old.get(field), f"client-v2: {field} in {layout_name} moved or changed from version 1")
        for field in ADDED.get(layout_name, ()):
            start, width, _ = new[field]
            _need(any(s <= start and start + width <= s + w and name.startswith("reserved") for name, (s, w, _g) in old.items()), f"client-v2: {field} in {layout_name} does not sit in reserved bytes of version 1")
    out.append("offsets kept from version 1")
    _need(found["firstChunkBytes"] == found["dataBytes"] - found["sampleHeaderBytes"], "client-v2: chunk 0 and the sample header do not fill the data page")
    _need(found["laterChunkBytes"] == found["dataBytes"], "client-v2: a later chunk does not fill the data page")
    _need(found["maxSamplePayloadBytes"] == found["firstChunkBytes"] + (found["maxChunks"] - 1) * found["laterChunkBytes"], "client-v2: the largest payload is not the sum of the chunks")
    _need(found["maxSamplePayloadBytes"] == found["maxChunks"] * found["dataBytes"] - found["sampleHeaderBytes"], "client-v2: the largest payload is not the pages less the header")
    _need(found["maxSamplePayloadBytes"] <= _guard(v1.grants_sample_limit), "client-v2: the largest payload exceeds what the grants contract allows")
    out.append(f"chunks {found['maxChunks']} {found['firstChunkBytes']} {found['laterChunkBytes']} {found['maxSamplePayloadBytes']}")
    for label, names in (("operations", v1.OPERATIONS), ("statuses", v1.STATUSES), ("items", v1.ITEMS), ("loan roles", v1.ROLES), ("flags", FLAGS)):
        _need(len({_guard(v1._constant, found, name) for name in names}) == len(names), f"client-v2: two {label} share a value")
        out.append(f"distinct {label} {len(names)}")
    _need(all(found[name] > 0 for name in v1.OPERATIONS) and all(found[name] < 0 for name in v1.STATUSES[1:]), "client-v2: an operation is not positive or a failure is not negative")
    _need(found["itemNone"] == 0 and found["itemSample"] > 0 and found["itemLoss"] > 0, "client-v2: the items are not none, then two positive values")
    out.append("signs operations statuses items")
    for _label, names, layout_name, field_name in CARRIED_BY:
        _, width, signed = offsets(_guard(v1.layout, text, layout_name))[field_name]
        low, high = (-(1 << (8 * width - 1)), (1 << (8 * width - 1)) - 1) if signed else (0, (1 << (8 * width)) - 1)
        for name in names:
            _need(low <= found[name] <= high, f"client-v2: {name} does not fit the {field_name} field of {layout_name}")
    out.append("fits-fields " + " ".join(label.replace(" ", "-") for label, *_ in CARRIED_BY))
    _need(all(found[name] > 0 and found[name] & (found[name] - 1) == 0 for name in FLAGS), "client-v2: a flag is not one bit")
    _need(found["knownCompletionFlags"] == sum(found[name] for name in FLAGS), "client-v2: knownCompletionFlags is not the sum of the flags")
    out.append("flags known")
    _need(0 < found["maxRows"] == 256 ** request["row"][1] - 1 and completion["row"][1] == request["row"][1], "client-v2: maxRows is not what the row index holds")
    out.append(f"rows {found['maxRows']}")
    for total, expected in ((1, [1]), (4080, [4080]), (4081, [4080, 1]), (8176, [4080, 4096])):
        _need(chunk_plan(total, found) == expected, f"client-v2: a sample of {total} bytes is not cut as {expected}")
    out.append("plan 1 4080 4081 8176")
    # The pins come last, so a control that breaks a derived rule is refused by that rule and not by its pin.
    for record, layout_name, fields in pinned_layouts:
        _need(fields == LAYOUT_PINS[record], f"client-v2: {layout_name} differs from the pinned layout of {record}")
    for name, wanted in PINNED.items():
        _need(found.get(name) == wanted, f"client-v2: {name} is {found.get(name)}, this version requires {wanted}")
        out.append(f"constant {name} {wanted}")
    return out


def _edit(old: str, new: str, count: int = 1):
    def apply(text: str) -> str:
        _need(text.count(old) == count, f"control: {old!r} found {text.count(old)} times, expected {count}")
        return text.replace(old, new)

    return apply


def _both(*edits):
    def apply(text: str) -> str:
        for edit in edits:
            text = edit(text)
        return text

    return apply


FLAGS_LINE = '  { name = "flags"; width = 1; signed = false; byteArray = false; };\n'
REQ_ROW = FLAGS_LINE + '  { name = "row"; width = 2; signed = false; byteArray = false; };\n  { name = "chunk"; width = 2; signed = false; byteArray = false; };\n'
REQ_TOTAL = '  { name = "total"; width = 4; signed = false; byteArray = false; };\n  { name = "reserved"; width = 8; signed = false; byteArray = true; };\n'
CMP_CHUNK = '  { name = "chunk"; width = 2; signed = false; byteArray = false; };\n  { name = "length"; width = 4; signed = false; byteArray = false; };\n  { name = "flags"; width = 4;'


def mutations() -> list[tuple[str, object]]:
    pinned = [(f"{name} changed", _edit(f"{name} :: Int = {value};", f"{name} :: Int = {value + 1};")) for name, value in PINNED.items() if name != "statusSuccess"]
    pinned.append(("statusSuccess made nonzero", _edit("statusSuccess :: Int = 0;", "statusSuccess :: Int = 1;")))
    return [
        *pinned,
        ("the largest payload kept at the version 1 value", _edit("maxSamplePayloadBytes :: Int = 8176;", "maxSamplePayloadBytes :: Int = 4080;")),
        ("chunk 0 that ignores the header", _both(_edit("firstChunkBytes :: Int = 4080;", "firstChunkBytes :: Int = 4096;"), _edit("maxSamplePayloadBytes :: Int = 8176;", "maxSamplePayloadBytes :: Int = 8192;"))),
        ("a later chunk that leaves the page unfilled", _both(_edit("laterChunkBytes :: Int = 4096;", "laterChunkBytes :: Int = 4080;"), _edit("maxSamplePayloadBytes :: Int = 8176;", "maxSamplePayloadBytes :: Int = 8160;"))),
        ("three chunks with the largest payload kept", _edit("maxChunks :: Int = 2;", "maxChunks :: Int = 3;")),
        ("a largest payload past the grants limit", _both(_edit("maxChunks :: Int = 2;", "maxChunks :: Int = 257;"), _edit("maxSamplePayloadBytes :: Int = 8176;", "maxSamplePayloadBytes :: Int = 1052656;"))),
        ("a request size that the layout does not add up to", _edit("requestBytes :: Int = 32;", "requestBytes :: Int = 33;")),
        ("a completion size that the layout does not add up to", _edit("completionBytes :: Int = 24;", "completionBytes :: Int = 23;")),
        ("a sample header size that the layout does not add up to", _edit("sampleHeaderBytes :: Int = 16;", "sampleHeaderBytes :: Int = 17;")),
        ("a loan size that the layout does not add up to", _edit("loanBytes :: Int = 64;", "loanBytes :: Int = 65;")),
        ("a request layout that drops the chunk", _edit(REQ_ROW, FLAGS_LINE + '  { name = "row"; width = 2; signed = false; byteArray = false; };\n  { name = "reserved0"; width = 2; signed = false; byteArray = true; };\n')),
        ("a request chunk that is a byte", _both(_edit(REQ_ROW, FLAGS_LINE + '  { name = "row"; width = 2; signed = false; byteArray = false; };\n  { name = "chunk"; width = 1; signed = false; byteArray = false; };\n'), _edit(REQ_TOTAL, '  { name = "total"; width = 4; signed = false; byteArray = false; };\n  { name = "reserved"; width = 9; signed = false; byteArray = true; };\n'))),
        ("a request total that is one byte", _edit(REQ_TOTAL, '  { name = "total"; width = 1; signed = false; byteArray = false; };\n  { name = "reserved"; width = 11; signed = false; byteArray = true; };\n')),
        ("a request total that is signed", _edit('{ name = "total"; width = 4; signed = false;', '{ name = "total"; width = 4; signed = true;')),
        ("the request total moved before the sequence", _edit('  { name = "sequence"; width = 8; signed = true; byteArray = false; };\n  { name = "total"; width = 4; signed = false; byteArray = false; };\n', '  { name = "total"; width = 4; signed = false; byteArray = false; };\n  { name = "sequence"; width = 8; signed = true; byteArray = false; };\n')),
        ("the request row moved", _edit('  { name = "flags"; width = 1; signed = false; byteArray = false; };\n  { name = "row"; width = 2; signed = false; byteArray = false; };\n  { name = "chunk"; width = 2; signed = false; byteArray = false; };', '  { name = "flags"; width = 1; signed = false; byteArray = false; };\n  { name = "chunk"; width = 2; signed = false; byteArray = false; };\n  { name = "row"; width = 2; signed = false; byteArray = false; };')),
        ("a completion chunk narrower than the request chunk", _edit(CMP_CHUNK, '  { name = "chunk"; width = 1; signed = false; byteArray = false; };\n  { name = "length"; width = 5; signed = false; byteArray = false; };\n  { name = "flags"; width = 4;')),
        ("a completion length of two bytes", _edit('{ name = "length"; width = 4; signed = false; byteArray = false; };\n  { name = "flags"; width = 4;', '{ name = "length"; width = 2; signed = false; byteArray = false; };\n  { name = "flags"; width = 6;')),
        ("a request field that names a key", _both(_edit('{ name = "total"; width = 4;', '{ name = "key"; width = 4;'), _edit("  total : Int;", "  key : Int;"))),
        ("a request field that names a holder", _both(_edit('{ name = "total"; width = 4;', '{ name = "holder"; width = 4;'), _edit("  total : Int;", "  holder : Int;"))),
        ("a request sequence that is unsigned", _edit('{ name = "sequence"; width = 8; signed = true; byteArray = false; };\n  { name = "total"', '{ name = "sequence"; width = 8; signed = false; byteArray = false; };\n  { name = "total"')),
        ("a completion status that is unsigned", _edit('{ name = "status"; width = 4; signed = true;', '{ name = "status"; width = 4; signed = false;')),
        ("a reserved field that is not a byte array", _edit('{ name = "reserved"; width = 8; signed = false; byteArray = true; };\n};\n\ncompletionLayout', '{ name = "reserved"; width = 8; signed = false; byteArray = false; };\n};\n\ncompletionLayout')),
        ("the chunk commented out of the request type", _edit("  row : Int;\n  chunk : Int;\n  sequence : Int;", "  row : Int;\n  -- chunk : Int;\n  sequence : Int;")),
        ("a Text field added to the request type", _edit("  reserved : Int;\n};\n\n-- For a take, `length`", "  reserved : Int;\n  key : Text;\n};\n\n-- For a take, `length`")),
        ("a row limit past the row index", _edit("maxRows :: Int = 65535;", "maxRows :: Int = 65536;")),
        ("two operations that share a value", _edit("opTake :: Int = 3;", "opTake :: Int = 2;")),
        ("an operation of zero", _edit("opAttach :: Int = 1;", "opAttach :: Int = 0;")),
        ("two statuses that share a value", _edit("statusTooLarge :: Int = -4;", "statusTooLarge :: Int = -3;")),
        ("a failure status that is positive", _edit("statusLinkClosed :: Int = -5;", "statusLinkClosed :: Int = 5;")),
        ("two items that share a value", _edit("itemLoss :: Int = 2;", "itemLoss :: Int = 1;")),
        ("an item of none that is not zero", _edit("itemNone :: Int = 0;", "itemNone :: Int = 3;")),
        ("two loan roles that share a value", _edit("loanRoleData :: Int = 2;", "loanRoleData :: Int = 1;")),
        ("a more flag that shares the peer flag", _both(_edit("flagMore :: Int = 2;", "flagMore :: Int = 1;"), _edit("knownCompletionFlags :: Int = 3;", "knownCompletionFlags :: Int = 2;"))),
        ("a more flag of two bits", _both(_edit("flagMore :: Int = 2;", "flagMore :: Int = 6;"), _edit("knownCompletionFlags :: Int = 3;", "knownCompletionFlags :: Int = 7;"))),
        ("known flags that are not the flags", _edit("knownCompletionFlags :: Int = 3;", "knownCompletionFlags :: Int = 1;")),
        ("an operation that does not fit the op field", _edit("opDetach :: Int = 4;", "opDetach :: Int = 256;")),
        ("a status below the signed 4-byte field", _edit("statusLinkClosed :: Int = -5;", "statusLinkClosed :: Int = -2147483649;")),
        ("a constant stated twice", lambda t: t + "opTake :: Int = 9;\n"),
        ("a constant commented out", _edit("maxChunks :: Int = 2;", "-- maxChunks :: Int = 2;")),
        ("a layout missing", _edit("sampleHeaderLayout :: List WireField = {", "sampleHeaderLayoutGone :: List WireField = {")),
        ("a layout line that is not a field", _edit('  { name = "timestamp"; width = 8; signed = true; byteArray = false; };\n};', '  { name = "timestamp"; width = 8; signed = true; byteArray = false; }\n};')),
        ("a magic in the byte order the codec does not write", _edit("serviceMagic :: Int = 1129730906;", "serviceMagic :: Int = 1515411011;")),
    ]


def plan_controls() -> int:
    """A sample the protocol cannot move is refused, and the largest is not."""
    found = _guard(v1.constants, SCHEMA.read_text(encoding="utf-8"))
    refused = 0
    for label, total in (("a sample of no bytes", 0), ("a sample of one byte over the largest", found["maxSamplePayloadBytes"] + 1), ("a sample of two pages", 2 * found["dataBytes"])):
        try:
            chunk_plan(total, found)
        except ChunkError:
            refused += 1
            continue
        raise ChunkError(f"control: the chunk plan moved {label}")
    chunk_plan(found["maxSamplePayloadBytes"], found)
    wrong = dict(found, maxChunks=1)
    try:
        chunk_plan(found["maxSamplePayloadBytes"], wrong)
    except ChunkError:
        refused += 1
    else:
        raise ChunkError("control: the chunk plan cut the largest sample into one chunk")
    return refused


def schema_controls() -> int:
    honest = SCHEMA.read_text(encoding="utf-8")
    facts(honest)
    refused = 0
    for label, apply in mutations():
        changed = apply(honest)
        if changed == honest:
            raise ChunkError(f"control: {label} did not change the schema")
        try:
            facts(changed)
        except ChunkError as error:
            if str(error).startswith("control:"):
                raise
            refused += 1
            continue
        raise ChunkError(f"control: the chunk judge accepted {label}")
    return refused


def _rust_name(name: str) -> str:
    return re.sub(r"(?<!^)(?=[A-Z])", "_", name).upper()


GENERATED_HEADER = (
    "// @generated by scripts/generate/generate-zenoh-service-client-v2-bindings.py; do not edit.\n"
    "// Source contract: contracts/zenoh-service-client/v2/schema.zt\n"
)


def render_bindings(text: str | None = None) -> str:
    """The generated Rust constants file: every integer constant of the schema, in the schema's order."""
    text = SCHEMA.read_text(encoding="utf-8") if text is None else text
    return GENERATED_HEADER + "\n" + "".join(f"pub const {_rust_name(name)}: i64 = {value};\n" for name, value in _guard(v1.constants, text).items())


def check_generated_text(text: str, name: str) -> int:
    expected = render_bindings()
    if text != expected:
        seen, wanted = text.splitlines(keepends=True), expected.splitlines(keepends=True)
        for number in range(max(len(seen), len(wanted))):
            have = seen[number] if number < len(seen) else ""
            want = wanted[number] if number < len(wanted) else ""
            if have != want:
                raise ChunkError(f"{name} differs from the generator's output at line {number + 1}: has {have.rstrip()[:60]!r}, wants {want.rstrip()[:60]!r}")
        raise ChunkError(f"{name} differs from the generator's output")
    return expected.count("pub const ")


def check_generated() -> int:
    """The Rust file the implementation commits is the generator's output."""
    if not GENERATED.is_file():
        raise ChunkError(f"{GENERATED.relative_to(ROOT)} does not exist; the v2 bindings have not landed")
    try:
        text = GENERATED.read_bytes().decode("utf-8")
    except UnicodeDecodeError as error:
        raise ChunkError(f"{GENERATED.name} is not UTF-8 text") from error
    return check_generated_text(text, GENERATED.name)


def generated_controls() -> int:
    honest = render_bindings()
    check_generated_text(honest, "honest")
    lines = honest.splitlines(keepends=True)
    edits = [
        ("a constant's value changed", honest.replace("MAX_SAMPLE_PAYLOAD_BYTES: i64 = 8176", "MAX_SAMPLE_PAYLOAD_BYTES: i64 = 4080")),
        ("a constant removed", "".join(line for line in lines if "FIRST_CHUNK_BYTES" not in line)),
        ("a constant added", honest + "pub const EXTRA: i64 = 1;\n"),
        ("two constants swapped", "".join(lines[:3] + [lines[4], lines[3]] + lines[5:])),
        ("a type changed", honest.replace(": i64 =", ": u32 =", 1)),
        ("the header removed", "".join(lines[2:])),
        ("a comment appended", honest + "// a comment\n"),
        ("a line ending changed to CRLF", honest.replace("\n", "\r\n")),
        ("the trailing newline removed", honest.rstrip("\n")),
        ("an empty file", ""),
    ]
    refused = 0
    for label, text in edits:
        if text == honest:
            raise ChunkError(f"control: {label} did not change the generated text")
        try:
            check_generated_text(text, "mutated")
        except ChunkError:
            refused += 1
            continue
        raise ChunkError(f"control: the chunk judge accepted a generated file with {label}")
    return refused


def all_controls() -> int:
    return schema_controls() + plan_controls() + generated_controls()


# What the admitted item fixes. Both counts are exact, and the checker pins them as well.
PINNED_CASES = 32
PINNED_CONTROLS = 70
