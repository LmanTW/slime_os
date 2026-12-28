"""Judge the version 2 server half of the Zenoh service client protocol from what the Rust test prints.

`zenoh_service_server_v2.rs` answers the holder's chunked requests. It takes a take in one request or two, stages the first
chunk of a publication and sends the sample after the last, and answers a request of version 1 as version 1. The test
`zenoh_service_server_v2::tests::the_server_v2_exam` runs it over a real core and a link that reassembles fragments, with a
peer that sends real fragmented Puts, and prints one `[zenoh-exam] serverv2 ...` line for each answer. This module owns what
those lines must be, and nothing here reads the Rust:

* every request and every completion, written with `struct` from the version 2 layout, and from the version 1 layout for a
  holder of version 1;
* every payload, written from a seed, and the digest of every page the server wrote;
* the rule that no completion the exam lists is one the version 2 adapter would refuse, restated here from the protocol;
* which chunks the server refuses, by status, and that a refused chunk drops what was staged;
* that a request of version 1 gets the bytes the version 1 server gives, except the one publication that needs fragments,
  which the version 1 server refuses on a link that reassembles and the version 2 server serves;
* that a publication of 8176 bytes leaves in no more pump rounds than the bound.

Like the other judges it is trusted only after it refuses a mutation of an honest transcript, and no two of its controls are
the same corruption.
"""

from __future__ import annotations

import hashlib
import math
import re

import zenoh_client_v2_exam as schema
import zenoh_client_v2_wire_exam as wire_exam
import zenoh_server_exam as v1
from harness import ROOT

TEST = "zenoh_service_server_v2::tests::the_server_v2_exam"
LINE = re.compile(r"\[zenoh-exam\] (serverv2 .*)$")
KIND = "serverv2"

OP = {"attach": 1, "publish": 2, "take": 3, "detach": 4, "abort": 5}
OK, DENIED, MALFORMED, UNSUPPORTED, TOO_LARGE, LINK_CLOSED = 0, -1, -2, -3, -4, -5
ITEM_NONE, ITEM_SAMPLE, ITEM_LOSS = 0, 1, 2
FLAG_PEER_SENT, FLAG_MORE = 1, 2
MAGIC = schema.PINNED["serviceMagic"]

# The sizes the protocol states, held here so a change to the schema shows. `check_sizes` compares them.
FIRST = 4080
LATER = 4096
MAX_SAMPLE = 8176
HEADER = 16
BUFFER = MAX_SAMPLE
# The test's link: batches of 2048 bytes, so a Put of more bytes than that cannot leave in one frame. The server pumps and
# advances at most this many times for one publication.
FRAME = 2048
PUMP_BOUND = 8
# The test's core: three holders, a ring of four, a cell of 16384 bytes. Holders 0 and 1 hold two rows each and both
# subscribe the first key, so a publication on it reaches two holders and the peer.
CELL = 16384
HOLDERS = 3
RING = 4
REACHED = 2
ROWS_OF = {0: 2, 1: 2}


class ServerV2ExamError(Exception):
    pass


def _need(condition: bool, message: str) -> None:
    if not condition:
        raise ServerV2ExamError(message)


def check_sizes() -> None:
    """The sizes this exam holds equal the schema's, so a schema that moves one leaves the exam refused."""
    found = schema._guard(schema.v1.constants, schema.SCHEMA.read_text(encoding="utf-8"))
    held = {"firstChunkBytes": FIRST, "laterChunkBytes": LATER, "maxSamplePayloadBytes": MAX_SAMPLE, "sampleHeaderBytes": HEADER}
    for name, value in held.items():
        _need(found.get(name) == value, f"serverv2: {name} is {found.get(name)} in the schema and {value} in the exam")


def pattern(seed: int, length: int) -> bytes:
    """The payload of a sample: no two seeds share a prefix, so a server that keeps the wrong bytes shows."""
    return bytes((seed * 37 + index * 11) % 251 for index in range(length))


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def req(op: int, row: int = 0, chunk: int = 0, sequence: int = 0, total: int = 0, text: str | None = None, **change: object) -> bytes:
    values: dict[str, object] = {
        "magic": MAGIC, "version": 2, "op": op, "flags": 0, "row": row, "chunk": chunk, "sequence": sequence, "total": total,
        "reserved": bytes(8),
    }
    values.update(change)
    return wire_exam.pack("ServiceRequest", values, text=text)


def comp(op: int, status: int = OK, item: int = ITEM_NONE, row: int = 0, chunk: int = 0, length: int = 0, flags: int = 0, text: str | None = None) -> bytes:
    values = {
        "magic": MAGIC, "version": 2, "op": op, "item": item, "status": status, "row": row, "chunk": chunk, "length": length,
        "flags": flags,
    }
    return wire_exam.pack("ServiceCompletion", values, text=text)


def header(sequence: int, timestamp: int, text: str | None = None) -> bytes:
    return wire_exam.pack("SampleHeader", {"sequence": sequence, "timestamp": timestamp}, text=text)


def _unpack(data: bytes, layout_name: str, text: str | None) -> dict[str, int]:
    text = schema.SCHEMA.read_text(encoding="utf-8") if text is None else text
    out: dict[str, int] = {}
    at = 0
    for name, width, signed, array in wire_exam.v1.layout(text, layout_name):
        part = data[at : at + width]
        at += width
        out[name] = int.from_bytes(part, "little", signed=signed and not array) if not array else int.from_bytes(part, "little")
    _need(at == len(data), f"serverv2: {layout_name} is {at} bytes and the record is {len(data)}")
    return out


def accepts(reply: bytes, sent: bytes, text: str | None = None) -> bool:
    """Whether the version 2 adapter takes this completion as the answer to this request. This restates the protocol's rules
    and does not read the adapter: the magic and version, the operation and the chunk echoed, only the known flags, a status
    in the set, a publication that echoes its row, a failure that carries nothing but its status, the more flag on every
    chunk but the last, and a second chunk of a sample that is the same sample."""
    c = _unpack(reply, "completionLayout", text)
    r = _unpack(sent, "requestLayout", text)
    op = r["op"]
    if c["magic"] != MAGIC or c["version"] != 2 or c["op"] != op or c["chunk"] != r["chunk"]:
        return False
    if c["flags"] & ~(FLAG_PEER_SENT | FLAG_MORE) or not LINK_CLOSED <= c["status"] <= OK:
        return False
    if op == OP["publish"] and c["row"] != r["row"]:
        return False
    if c["status"] != OK:
        return c["item"] == ITEM_NONE and c["length"] == 0 and c["flags"] == 0
    more = bool(c["flags"] & FLAG_MORE)
    if op == OP["publish"]:
        last = r["chunk"] == 1 or r["total"] <= FIRST
        if c["item"] != ITEM_NONE or more == last:
            return False
        return last or (c["length"] == 0 and not c["flags"] & FLAG_PEER_SENT)
    if op == OP["take"]:
        if c["flags"] & FLAG_PEER_SENT or c["item"] not in (ITEM_NONE, ITEM_SAMPLE, ITEM_LOSS):
            return False
        if c["item"] == ITEM_NONE:
            return c["flags"] == 0 and c["row"] == 0 and c["length"] == 0
        if c["item"] == ITEM_LOSS:
            return c["flags"] == 0 and c["row"] == 0 and c["length"] > 0
        if c["row"] >= max(ROWS_OF.values()):
            return False
        if r["chunk"] == 0:
            return c["length"] <= r["total"] and more == (c["length"] > FIRST)
        return not more and c["length"] > FIRST
    return c["item"] == ITEM_NONE and c["flags"] == 0 and c["row"] == 0 and (op == OP["attach"] or c["length"] == 0)


def say(words: str, sent: bytes, reply: bytes, page: bytes = b"", text: str | None = None) -> str:
    _need(accepts(reply, sent, text), f"the exam lists a completion the adapter would refuse: {words}")
    return f"{KIND} {words} request {sent.hex()} completion {reply.hex()} page {len(page)} {digest(page)}"


def say_old(words: str, sent: bytes, reply: bytes, page: bytes = b"") -> str:
    """A line for a holder of version 1: the request and the completion are written from the version 1 layout."""
    asked = v1.unpack_request(sent)["row"] if v1.unpack_request(sent)["op"] == OP["publish"] else None
    _need(v1.client_accepts(reply, v1.unpack_request(sent)["op"], None, asked), f"the exam lists a completion a version 1 adapter would refuse: {words}")
    return f"{KIND} {words} request {sent.hex()} completion {reply.hex()} page {len(page)} {digest(page)}"


def take_lines(label: str, length: int, seed: int, timestamp: int, text: str | None) -> list[str]:
    """The lines of a holder that takes a sample of `length` bytes: one request when it fits the first chunk, two when not."""
    body = pattern(seed, length)
    first = min(length, FIRST)
    more = length > FIRST
    sent = req(OP["take"], chunk=0, total=BUFFER, text=text)
    reply = comp(OP["take"], item=ITEM_SAMPLE, row=0, chunk=0, length=length, flags=FLAG_MORE if more else 0, text=text)
    out = [say(f"take {label} 0", sent, reply, header(seed, timestamp, text) + body[:first], text)]
    if more:
        sent = req(OP["take"], chunk=1, total=BUFFER, text=text)
        reply = comp(OP["take"], item=ITEM_SAMPLE, row=0, chunk=1, length=length, text=text)
        out.append(say(f"take {label} 1", sent, reply, body[FIRST:], text))
    return out


def fragmented(length: int) -> bool:
    """Whether a Put of `length` bytes cannot leave in one batch of the test's link, whatever its key and attachment."""
    return length > FRAME


def good_lines(text: str | None = None) -> list[str]:
    """The honest transcript, in the order the Rust test prints it, for the layouts in `text`."""
    out: list[str] = []
    take = OP["take"]
    publish = OP["publish"]

    def one(words: str, sent: bytes, reply: bytes, page: bytes = b"") -> None:
        out.append(say(words, sent, reply, page, text))

    def attach_lines() -> None:
        for holder, rows in ROWS_OF.items():
            sent = req(OP["attach"], text=text)
            one(f"attach {holder}", sent, comp(OP["attach"], length=rows, text=text))

    out.append(f"{KIND} config {CELL} {HOLDERS}")
    attach_lines()

    # A sample takes one request when it fits the first chunk and two when it does not. The peer sends it as a real Put.
    for index, length in enumerate((4, 4080, 4081, MAX_SAMPLE)):
        seed = index + 1
        out.append(f"{KIND} put {length} fragmented {str(fragmented(length)).lower()}")
        out.extend(take_lines(str(length), length, seed, 1000 + seed, text))
        out.append(f"{KIND} took {length} requests {2 if length > FIRST else 1}")

    # Another holder's publications between the two chunks cannot evict the half-taken sample. A ring of four holds the five
    # small samples as four and a loss.
    body = pattern(5, MAX_SAMPLE)
    sent = req(take, total=BUFFER, text=text)
    one("midway 0", sent, comp(take, item=ITEM_SAMPLE, length=MAX_SAMPLE, flags=FLAG_MORE, text=text), header(5, 1005, text) + body[:FIRST])
    out.append(f"{KIND} midway held {RING} {5 - RING}")
    sent = req(take, chunk=1, total=BUFFER, text=text)
    one("midway 1", sent, comp(take, item=ITEM_SAMPLE, chunk=1, length=MAX_SAMPLE, text=text), body[FIRST:])
    sent = req(take, total=BUFFER, text=text)
    one("midway after-loss", sent, comp(take, item=ITEM_LOSS, length=5 - RING, text=text))

    # A buffer too small for the next sample leaves it in the ring, and a take with a big enough one gets it.
    sent = req(take, total=FIRST, text=text)
    one("small-buffer 0", sent, comp(take, TOO_LARGE, text=text))
    out.append(f"{KIND} small-buffer held 1")
    out.extend(take_lines("small-buffer-retry", MAX_SAMPLE, 11, 1011, text))

    # A chunk the server cannot take in order is malformed and ends the partial sample.
    one("refused second-without-first", req(take, chunk=1, total=BUFFER, text=text), comp(take, MALFORMED, chunk=1, text=text))

    def setup(seed: int) -> None:
        sent = req(take, total=BUFFER, text=text)
        one("setup first", sent, comp(take, item=ITEM_SAMPLE, length=MAX_SAMPLE, flags=FLAG_MORE, text=text), header(seed, 1000 + seed, text) + pattern(seed, MAX_SAMPLE)[:FIRST])

    setup(12)
    one("refused repeated-first", req(take, total=BUFFER, text=text), comp(take, MALFORMED, text=text))
    out.append(f"{KIND} midway after-repeat false")
    setup(13)
    one("refused second-with-another-total", req(take, chunk=1, total=4081 + 4000, text=text), comp(take, MALFORMED, chunk=1, text=text))
    out.append(f"{KIND} midway after-total false")
    setup(14)
    one("refused third-chunk", req(take, chunk=2, total=BUFFER, text=text), comp(take, MALFORMED, chunk=2, text=text))
    out.append(f"{KIND} midway after-third false")

    # A publication names a row the holder may publish on. Holder 1 has only a row it subscribes.
    one("refused publish-no-grant", req(publish, text=text), comp(publish, DENIED, text=text))
    # A request of version 1 is answered in version 1.
    old_take = v1.request(take)
    out.append(say_old("version-one-take", old_take, v1.completion(take)))

    # A holder that stops halfway is lost, and its half-taken sample goes with it.
    setup(15)
    out.append(f"{KIND} midway before-lose true")
    out.append(f"{KIND} midway after-lose false")
    one("refused after-lose", req(take, chunk=1, total=BUFFER, text=text), comp(take, DENIED, chunk=1, text=text))

    # A fresh service. The peer subscribes both keys, so a publication on the first reaches two holders and is sent.
    attach_lines()
    clock = 100
    for index, length in enumerate((4, 4080, 4081, MAX_SAMPLE)):
        seed = 20 + index
        body = pattern(seed, length)
        first = min(length, FIRST)
        two = length > FIRST
        sent = req(publish, chunk=0, sequence=seed, total=length, text=text)
        if two:
            one(f"publish {length} 0", sent, comp(publish, chunk=0, flags=FLAG_MORE, text=text))
            sent = req(publish, chunk=1, sequence=seed, total=length, text=text)
            one(f"publish {length} 1", sent, comp(publish, chunk=1, length=REACHED, flags=FLAG_PEER_SENT, text=text))
        else:
            one(f"publish {length} 0", sent, comp(publish, length=REACHED, flags=FLAG_PEER_SENT, text=text))
        # The rounds a publication takes are judged against a rule, and the line carries the count the test saw.
        out.append(f"{KIND} publish {length} requests {2 if two else 1} rounds {{rounds:{length}}}")
        # Both holders subscribe the key, so the sample is in both rings. The peer's own link reports what it joined: the length
        # and digest of the payload and the sequence of the attachment. These are the independent witnesses of a delivery.
        out.append(f"{KIND} publish {length} held 1 1")
        out.append(f"{KIND} publish {length} peer {length} {digest(body)} sequence {seed}")
        for holder in (0, 1):
            out.extend(take_lines(f"publish-{length}-holder-{holder}", length, seed, clock, text))
        clock += 1
        del first

    # A first chunk alone reaches nobody, and the second completes the sample.
    seed = 30
    one("half 0", req(publish, sequence=seed, total=MAX_SAMPLE, text=text), comp(publish, flags=FLAG_MORE, text=text))
    out.append(f"{KIND} half held 0 0 staged true")
    one("half 1", req(publish, chunk=1, sequence=seed, total=MAX_SAMPLE, text=text), comp(publish, chunk=1, length=REACHED, flags=FLAG_PEER_SENT, text=text))
    out.append(f"{KIND} half after 1 1 staged false")
    out.append(f"{KIND} half peer {MAX_SAMPLE} {digest(pattern(seed, MAX_SAMPLE))} sequence {seed}")
    for holder in (0, 1):
        out.extend(take_lines(f"half-holder-{holder}", MAX_SAMPLE, seed, clock, text))

    # A chunk the server cannot take in order is malformed and drops what was staged.
    def chunk(words: str, row: int, index: int, sequence: int, total: int, status: int, answer_row: int | None = None) -> None:
        sent = req(publish, row=row, chunk=index, sequence=sequence, total=total, text=text)
        shown = row if answer_row is None else answer_row
        if status == OK:
            reply = comp(publish, row=shown, chunk=index, flags=FLAG_MORE, text=text)
        else:
            reply = comp(publish, status, row=shown, chunk=index, text=text)
        one(words, sent, reply)
        # A refused chunk leaves nothing staged, and a line says so for each refusal.
        if words.startswith("refused "):
            out.append(f"{KIND} staged after-{words[len('refused '):]} false")

    # Each refusal has its own sequence, so no two lines of the exam are the same bytes.
    chunk("refused second-without-first", 0, 1, 31, MAX_SAMPLE, MALFORMED)
    chunk("setup first", 0, 0, 40, MAX_SAMPLE, OK)
    chunk("refused repeated-first", 0, 0, 40, MAX_SAMPLE, MALFORMED)
    chunk("setup first", 0, 0, 41, MAX_SAMPLE, OK)
    chunk("refused another-sequence", 0, 1, 42, MAX_SAMPLE, MALFORMED)
    chunk("setup first", 0, 0, 43, MAX_SAMPLE, OK)
    chunk("refused another-total", 0, 1, 43, 8100, MALFORMED)
    chunk("setup first", 0, 0, 44, MAX_SAMPLE, OK)
    chunk("refused another-row", 1, 1, 44, MAX_SAMPLE, DENIED)
    chunk("setup first", 0, 0, 45, MAX_SAMPLE, OK)
    chunk("refused short-second", 0, 1, 45, MAX_SAMPLE, MALFORMED)
    chunk("refused third-chunk", 0, 2, 45, MAX_SAMPLE, MALFORMED)
    chunk("refused first-too-short", 0, 0, 46, MAX_SAMPLE, MALFORMED)
    chunk("refused total-over-two-chunks", 0, 0, 47, MAX_SAMPLE + 1, MALFORMED)
    chunk("refused row-the-holder-lacks", 9, 0, 48, 4, MALFORMED)
    chunk("refused row-it-may-not-publish", 0, 0, 49, 4, DENIED)
    out.append(f"{KIND} refused after-all held 0 staged false")
    chunk("setup first", 0, 0, 33, MAX_SAMPLE, OK)
    out.append(f"{KIND} lose before staged true")
    out.append(f"{KIND} lose after staged false")
    chunk("refused after-lose", 0, 1, 33, MAX_SAMPLE, DENIED)

    out.extend(compat_lines())
    return out


def compat_lines() -> list[str]:
    """What a holder of version 1 is answered. Both servers see the same request in the same state, and each answer is
    written from the version 1 layout. They are the same bytes in every case but one."""
    out: list[str] = []
    p, t = OP["publish"], OP["take"]

    def both(name: str, sent: bytes, one: bytes, two: bytes, page_one: bytes = b"", page_two: bytes | None = None) -> None:
        page_two = page_one if page_two is None else page_two
        _need(v1.client_accepts(one, v1.unpack_request(sent)["op"], None, v1.unpack_request(sent)["row"] if v1.unpack_request(sent)["op"] == p else None), f"a version 1 adapter would refuse {name}")
        _need(v1.client_accepts(two, v1.unpack_request(sent)["op"], None, v1.unpack_request(sent)["row"] if v1.unpack_request(sent)["op"] == p else None), f"a version 1 adapter would refuse {name}")
        out.append(
            f"{KIND} version-one {name} v1 completion {one.hex()} page {len(page_one)} {digest(page_one)} "
            f"v2 completion {two.hex()} page {len(page_two)} {digest(page_two)}"
        )

    for holder, rows in ROWS_OF.items():
        reply = v1.completion(OP["attach"], length=rows)
        out.append(f"{KIND} version-one attach {holder} v1 completion {reply.hex()} v2 completion {reply.hex()}")
    stored = v1.completion(p, row=0, length=REACHED, flags=FLAG_PEER_SENT)
    both("publish-3", v1.request(p, 0, 5), stored, stored)
    page = header(5, 100) + bytes([1, 2, 3])
    reply = v1.completion(t, item=ITEM_SAMPLE, row=0, length=3)
    both("take-sample", v1.request(t), reply, reply, page)
    reply = v1.completion(t)
    both("take-empty", v1.request(t), reply, reply)
    # A publication above one frame leaves as fragments. The version 1 server pumps the link with no heap, so on a link that
    # reassembles it is refused as a closed link. The version 2 server pumps with the heap it is lent and serves it.
    both("publish-4080", v1.request(p, 0, 6), v1.completion(p, LINK_CLOSED, row=0), stored)
    # The version 1 server delivered it to nobody. The version 2 server delivered it to both holders, and the peer joined the
    # same payload. Each reader is independent of the server's own completion.
    body = pattern(6, 4080)
    out.append(f"{KIND} version-one publish-4080 v1 held 0 0")
    out.append(f"{KIND} version-one publish-4080 v2 peer 4080 {digest(body)} sequence 6")
    for holder in (0, 1):
        out.append(f"{KIND} version-one publish-4080 delivered {holder} sequence 6 length 4080 digest {digest(body)}")
    both("publish-10", v1.request(p, 0, 7), stored, stored)
    reply = v1.completion(t, TOO_LARGE)
    both("take-too-small", v1.request(t), reply, reply)
    page = header(7, 102) + pattern(7, 10)
    reply = v1.completion(t, item=ITEM_SAMPLE, row=0, length=10)
    both("take-after-too-small", v1.request(t), reply, reply, page)
    reply = v1.completion(p, MALFORMED, row=9)
    both("publish-no-row", v1.request(p, 9, 8), reply, reply)
    reply = v1.completion(p, DENIED, row=0)
    both("publish-not-granted", v1.request(p, 0, 8), reply, reply)
    reply = v1.completion(t, MALFORMED)
    both("take-with-a-sequence", v1.request(t, 0, 4), reply, reply)
    reply = v1.completion(9, UNSUPPORTED)
    both("unsupported-op", v1.request(9), reply, reply)
    # A holder of version 1 writes at most 4080 bytes to its page. A request that names more is outside its protocol.
    reply = v1.completion(p, MALFORMED, row=0)
    out.append(f"{KIND} version-one publish-over-the-page v2 completion {reply.hex()}")
    return out


def _rounds_ok(length: int, rounds: str) -> bool:
    if not rounds.isdecimal():
        return False
    value = int(rounds)
    if not fragmented(length):
        return value == 1
    return math.ceil(length / FRAME) <= value <= PUMP_BOUND


def shapes() -> dict[str, set[int]]:
    """The field counts each kind of line has in the honest transcript. A line of another count is not a line of the exam."""
    found: dict[str, set[int]] = {}
    for line in good_lines():
        fields = line.split()
        found.setdefault(fields[1], set()).add(len(fields))
    return found


def _with_rounds(wanted: list[str], seen: list[str]) -> list[str]:
    """The expected lines with each `rounds` placeholder given the count the test saw, which must satisfy the rule."""
    out = []
    for index, want in enumerate(wanted):
        match = re.fullmatch(rf"({KIND} publish (\d+) requests \d+ rounds )\{{rounds:\d+\}}", want)
        if match is None:
            out.append(want)
            continue
        length = int(match.group(2))
        got = seen[index].split()[-1] if index < len(seen) else ""
        _need(_rounds_ok(length, got), f"serverv2: a publication of {length} bytes took {got!r} pump rounds, the rule is 1 for one frame and ceil(length/{FRAME}) to {PUMP_BOUND} for more")
        out.append(f"{match.group(1)}{got}")
    return out


# The only lines that may appear twice: the two holders attach once in each of the two services the exam builds.
REPEATED = {f"{KIND} attach 0", f"{KIND} attach 1"}


def check_distinct(lines: list[str]) -> None:
    """No line of the exam is the same bytes as another, apart from the attaches of the second service. A judge that reads in
    order would still catch a moved line, but two equal lines would let one be checked by position alone."""
    seen: dict[str, int] = {}
    for index, line in enumerate(lines):
        key = line
        if key in seen and not any(line.startswith(prefix + " request") for prefix in REPEATED):
            raise ServerV2ExamError(f"serverv2: line {index + 1} repeats line {seen[key] + 1}: {line[:80]!r}")
        seen.setdefault(key, index)


def judge(lines: list[str], text: str | None = None) -> tuple[int, int]:
    """Check a transcript against the exam for the layouts in `text`; returns (cases, refusals). A refusal is a line that
    names a refusal."""
    known = shapes()
    for line in lines:
        fields = line.split()
        _need(fields[:1] == [KIND], f"serverv2: a record that is not a {KIND} exam line: {line!r}")
        _need(len(fields) > 1 and fields[1] in known, f"serverv2: unrecognised line: {line}")
        _need(len(fields) in known[fields[1]], f"serverv2: a {fields[1]} line has {len(fields)} fields: {line}")
    check_distinct(good_lines(text))
    wanted = _with_rounds(good_lines(text), lines)
    for index, (seen, want) in enumerate(zip(lines, wanted, strict=False)):
        _need(seen == want, f"serverv2 line {index + 1} is {seen!r}, the exam requires {want!r}")
    if len(lines) < len(wanted):
        raise ServerV2ExamError(f"serverv2: the transcript stops after {len(lines)} of {len(wanted)} lines; the next is {wanted[len(lines)]!r}")
    if len(lines) > len(wanted):
        raise ServerV2ExamError(f"serverv2: {len(lines) - len(wanted)} lines beyond the exam, the first {lines[len(wanted)]!r}")
    refusals = sum(1 for line in lines if line.startswith(f"{KIND} refused "))
    declarations = sum(1 for line in lines if line.startswith(f"{KIND} config "))
    return len(lines) - declarations - refusals, refusals


def honest_run() -> list[str]:
    """The honest transcript as a run prints it: each rounds placeholder holds a count the rule allows."""
    out = []
    for line in good_lines():
        match = re.fullmatch(rf"({KIND} publish (\d+) requests \d+ rounds )\{{rounds:\d+\}}", line)
        if match is None:
            out.append(line)
            continue
        length = int(match.group(2))
        out.append(f"{match.group(1)}{1 if not fragmented(length) else math.ceil(length / FRAME) + 1}")
    return out


def _change_last(line: str) -> str:
    head, last = line.rsplit(" ", 1)
    if re.fullmatch(r"[0-9a-f]+", last) and len(last) > 4:
        return f"{head} {last[:-1]}{'0' if last[-1] != '0' else '1'}"
    return f"{head} {last}x"


def transcript_mutations() -> list[tuple[str, list[str]]]:
    good = honest_run()
    out: list[tuple[str, list[str]]] = [
        ("an empty transcript", []),
        ("a line that is not a serverv2 exam line", [*good, "server ok static-declaration-at-open"]),
        ("an unrecognised kind of line", [*good, f"{KIND} dropped request"]),
        ("a line with an extra field", [*good[:-1], good[-1] + " extra"]),
        ("a line repeated", [*good, good[-1]]),
        ("the first two lines swapped", [good[1], good[0], *good[2:]]),
    ]
    for index, line in enumerate(good):
        label = f"line {index + 1} ({line[9:56]})"
        out.append((f"{label} missing", good[:index] + good[index + 1 :]))
        out.append((f"{label} with its last field changed", [*good[:index], _change_last(line), *good[index + 1 :]]))
    return out


def _distinct(items: list[tuple[str, object]], what: str) -> None:
    """No two controls are the same corruption: a count of controls is a count of different inputs."""
    seen: dict[str, str] = {}
    for label, item in items:
        key = repr(item)
        _need(key not in seen, f"control: {label} and {seen.get(key)} are the same {what}")
        seen[key] = label


def transcript_controls() -> int:
    good = honest_run()
    judge(good)
    mutations = transcript_mutations()
    _distinct([(label, lines) for label, lines in mutations], "transcript")
    refused = 0
    for label, lines in mutations:
        _need(lines != good, f"control: {label} did not change the transcript")
        try:
            judge(lines)
        except ServerV2ExamError as error:
            _need(not str(error).startswith("control:"), str(error))
            refused += 1
            continue
        raise ServerV2ExamError(f"control: the serverv2 judge accepted {label}")
    return refused


def rule_controls() -> int:
    """Edits to one line of the honest transcript. The first three break a rule the judge states: how many pump rounds a
    publication may take. The other ten change a fact the transcript fixes, such as whether a Put fragmented or how many
    requests a sample took, and are refused because the line is not the expected line. The label of each says which."""
    good = honest_run()

    def at(prefix: str) -> int:
        return next(index for index, line in enumerate(good) if line.startswith(prefix))

    def edit(prefix: str, old: str, new: str) -> list[str]:
        index = at(prefix)
        _need(old in good[index], f"control: {old!r} is not in {good[index][:60]!r}")
        return [*good[:index], good[index].replace(old, new, 1), *good[index + 1 :]]

    def rounds(length: int) -> str:
        return good[at(f"{KIND} publish {length} requests")].split()[-1]

    cases = [
        ("a publication of 8176 bytes that took more rounds than the bound", edit(f"{KIND} publish 8176 requests", f"rounds {rounds(8176)}", f"rounds {PUMP_BOUND + 1}"), "pump rounds"),
        ("a publication of 8176 bytes that took fewer rounds than its fragments", edit(f"{KIND} publish 8176 requests", f"rounds {rounds(8176)}", "rounds 3"), "pump rounds"),
        ("a publication of 4 bytes that took two rounds", edit(f"{KIND} publish 4 requests", "rounds 1", "rounds 2"), "pump rounds"),
        ("a Put of 4080 bytes that the line says did not fragment", edit(f"{KIND} put 4080 fragmented", "fragmented true", "fragmented false"), "the exam requires"),
        ("a Put of 4 bytes that the line says did fragment", edit(f"{KIND} put 4 fragmented", "fragmented false", "fragmented true"), "the exam requires"),
        ("a publication of 8176 bytes that the line says took one request", edit(f"{KIND} publish 8176 requests", "requests 2", "requests 1"), "the exam requires"),
        ("a take of 8176 bytes that the line says took one request", edit(f"{KIND} took 8176 requests", "requests 2", "requests 1"), "the exam requires"),
        ("a ring that the line says holds five of five", edit(f"{KIND} midway held", f"held {RING} {5 - RING}", "held 5 0"), "the exam requires"),
        ("a refused chunk that the line says leaves the sample staged", edit(f"{KIND} staged after-repeated-first", "false", "true"), "the exam requires"),
        ("a lost holder that the line says keeps its staged chunk", edit(f"{KIND} lose after", "staged false", "staged true"), "the exam requires"),
        ("a publication of 8176 bytes that the peer says it received as one chunk", edit(f"{KIND} publish 8176 peer", "peer 8176", "peer 4080"), "the exam requires"),
        ("a publication of 8176 bytes that the second holder says it never received", edit(f"{KIND} publish 8176 held", "held 1 1", "held 1 0"), "the exam requires"),
        ("a short second chunk that the line says keeps the first staged", edit(f"{KIND} staged after-short-second", "false", "true"), "the exam requires"),
    ]
    _distinct([(label, lines) for label, lines, _ in cases], "transcript")
    refused = 0
    for label, lines, phrase in cases:
        _need(lines != good, f"control: {label} did not change the transcript")
        try:
            judge(lines)
        except ServerV2ExamError as error:
            _need(phrase in str(error), f"control: {label} was refused, but not as its label says: {error}")
            refused += 1
            continue
        raise ServerV2ExamError(f"control: the serverv2 judge accepted {label}")
    return refused


def acceptance_controls() -> int:
    """The adapter's rules refuse a completion that breaks one of them, and accept the honest one."""
    p, t = OP["publish"], OP["take"]
    first = req(p, sequence=1, total=MAX_SAMPLE)
    second = req(p, chunk=1, sequence=1, total=MAX_SAMPLE)
    single = req(p, sequence=1, total=4)
    take0 = req(t, total=BUFFER)
    take1 = req(t, chunk=1, total=BUFFER)
    _need(accepts(comp(p, flags=FLAG_MORE), first), "control: an honest first publish chunk was refused")
    _need(accepts(comp(p, chunk=1, length=2, flags=FLAG_PEER_SENT), second), "control: an honest last publish chunk was refused")
    _need(accepts(comp(p, length=2, flags=FLAG_PEER_SENT), single), "control: an honest single publish chunk was refused")
    _need(accepts(comp(t, item=ITEM_SAMPLE, length=8176, flags=FLAG_MORE), take0), "control: an honest first take chunk was refused")
    _need(accepts(comp(t, item=ITEM_SAMPLE, chunk=1, length=8176), take1), "control: an honest second take chunk was refused")
    cases = [
        ("a first publish chunk without the more flag", comp(p, flags=0), first),
        ("a last publish chunk with the more flag", comp(p, chunk=1, length=2, flags=FLAG_MORE), second),
        ("a single publish chunk with the more flag", comp(p, flags=FLAG_MORE), single),
        ("a first publish chunk that reached a holder", comp(p, length=2, flags=FLAG_MORE), first),
        ("a first publish chunk that was sent to the peer", comp(p, flags=FLAG_MORE | FLAG_PEER_SENT), first),
        ("a completion for another chunk", comp(p, chunk=1, length=2, flags=FLAG_PEER_SENT), single),
        ("a publish completion for another row", comp(p, row=1, flags=FLAG_MORE), first),
        ("a publish failure that carries a length", comp(p, DENIED, length=1), first),
        ("a failure that carries the more flag", comp(p, DENIED, flags=FLAG_MORE), first),
        ("an unknown flag", comp(p, length=2, flags=4), single),
        ("a status below the set", comp(p, -6), first),
        ("a wrong version", comp(p, flags=FLAG_MORE).replace((2).to_bytes(2, "little"), (3).to_bytes(2, "little"), 1), first),
        ("a first take chunk of a long sample without the more flag", comp(t, item=ITEM_SAMPLE, length=8176), take0),
        ("a first take chunk of a short sample with the more flag", comp(t, item=ITEM_SAMPLE, length=4, flags=FLAG_MORE), take0),
        ("a second take chunk with the more flag", comp(t, item=ITEM_SAMPLE, chunk=1, length=8176, flags=FLAG_MORE), take1),
        ("a second take chunk of a sample that fits the first", comp(t, item=ITEM_SAMPLE, chunk=1, length=4), take1),
        ("a take sample longer than the buffer", comp(t, item=ITEM_SAMPLE, length=8176, flags=FLAG_MORE), req(t, total=4080)),
        ("a take sample from a row the holder lacks", comp(t, item=ITEM_SAMPLE, row=2, length=4), take0),
        ("a loss of no samples", comp(t, item=ITEM_LOSS), take0),
        ("an empty take that carries a length", comp(t, length=1), take0),
        ("a take that carries the peer flag", comp(t, flags=FLAG_PEER_SENT), take0),
    ]
    _distinct([(label, (data, sent)) for label, data, sent in cases], "completion")
    refused = 0
    for label, data, sent in cases:
        _need(not accepts(data, sent), f"control: the adapter's rules accepted {label}")
        refused += 1
    return refused


def reference_controls() -> int:
    """The bytes come from the schema's layout. For each corrupted layout, the transcript of a server of the real layout is
    refused because the judge now requires the bytes of the corrupted one. Each edit changes bytes the exam compares, so none
    is refused by the packer's argument check."""
    text = schema.SCHEMA.read_text(encoding="utf-8")
    honest = honest_run()
    request_fields = '{ name = "row"; width = 2; signed = false; byteArray = false; };\n  { name = "chunk"; width = 2; signed = false; byteArray = false; };'
    edits = [
        ("the completion chunk and length swapped", "completionLayout", '{ name = "chunk"; width = 2; signed = false; byteArray = false; };\n  { name = "length"; width = 4; signed = false; byteArray = false; };', '{ name = "length"; width = 4; signed = false; byteArray = false; };\n  { name = "chunk"; width = 2; signed = false; byteArray = false; };'),
        ("the completion length and flags swapped", "completionLayout", '{ name = "length"; width = 4; signed = false; byteArray = false; };\n  { name = "flags"; width = 4; signed = false; byteArray = false; };', '{ name = "flags"; width = 4; signed = false; byteArray = false; };\n  { name = "length"; width = 4; signed = false; byteArray = false; };'),
        ("the completion row and chunk swapped", "completionLayout", '{ name = "row"; width = 2; signed = false; byteArray = false; };\n  { name = "chunk"; width = 2; signed = false; byteArray = false; };', '{ name = "chunk"; width = 2; signed = false; byteArray = false; };\n  { name = "row"; width = 2; signed = false; byteArray = false; };'),
        ("the request row and chunk swapped", "requestLayout", request_fields, '{ name = "chunk"; width = 2; signed = false; byteArray = false; };\n  { name = "row"; width = 2; signed = false; byteArray = false; };'),
        ("the request total and its padding swapped", "requestLayout", '{ name = "total"; width = 4; signed = false; byteArray = false; };\n  { name = "reserved"; width = 8; signed = false; byteArray = true; };', '{ name = "reserved"; width = 8; signed = false; byteArray = true; };\n  { name = "total"; width = 4; signed = false; byteArray = false; };'),
        ("the sample header sequence and timestamp swapped", "sampleHeaderLayout", '{ name = "sequence"; width = 8; signed = true; byteArray = false; };\n  { name = "timestamp"; width = 8; signed = true; byteArray = false; };', '{ name = "timestamp"; width = 8; signed = true; byteArray = false; };\n  { name = "sequence"; width = 8; signed = true; byteArray = false; };'),
    ]
    mutated_texts = []
    for label, layout_name, old, new in edits:
        block = re.search(rf"^{layout_name} :: List WireField = \{{\n(.*?)^\}};", text, re.M | re.S)
        _need(block is not None and block.group(0).count(old) == 1, f"control: {label} anchor is not in {layout_name} exactly once")
        mutated_texts.append((label, text.replace(block.group(0), block.group(0).replace(old, new, 1))))
    _distinct(mutated_texts, "schema")
    refused = 0
    for label, mutated in mutated_texts:
        _need(good_lines(mutated) != good_lines(), f"control: {label} did not change the bytes the exam compares")
        try:
            judge(honest, mutated)
        except wire_exam.WireError as error:
            raise ServerV2ExamError(f"control: {label} was refused by the packer, not by a compared byte: {error}") from error
        except ServerV2ExamError as error:
            _need(str(error).startswith("serverv2 line"), f"control: {label} was refused for another reason: {error}")
            refused += 1
            continue
        raise ServerV2ExamError(f"control: the serverv2 judge accepted the honest transcript under a schema with {label}")
    return refused


LIB = ROOT / "components" / "lib" / "src" / "lib.rs"
EXPORT_MOD = "pub mod zenoh_service_server_v2;"


def check_export_text(text: str) -> None:
    """The product crate exports the version 2 server once, as a line of its own with no attribute above it. A block comment
    could hide it and an inline module could wrap it, so neither may appear."""
    lines = text.splitlines()
    _need(not any("/*" in line.split("//", 1)[0] for line in lines), "serverv2: lib.rs holds a block comment, which could hide the export")
    at = [index for index, line in enumerate(lines) if line == EXPORT_MOD]
    _need(len(at) == 1, f"serverv2: lib.rs holds {len(at)} lines `{EXPORT_MOD}`, the export needs exactly one")
    _need(at[0] >= 1 and not lines[at[0] - 1].lstrip().startswith("#["), "serverv2: an attribute stands directly above the export")
    wrappers = [line for line in lines if re.match(r"^(pub(\([a-z]+\))? )?mod \w+ *\{", line)]
    _need(not wrappers, f"serverv2: lib.rs opens an inline module at the top level: {wrappers[:1]!r}")


def check_export() -> None:
    _need(LIB.is_file(), f"serverv2: {LIB.relative_to(ROOT)} does not exist")
    check_export_text(LIB.read_text(encoding="utf-8"))


_HONEST_LIB = "\n".join(["#![no_std]", "", "pub mod zenoh_service;", "pub mod zenoh_service_server;", EXPORT_MOD, "pub mod zenoh_service_server_roster;", ""])


def export_controls() -> int:
    check_export_text(_HONEST_LIB)
    edits = [
        ("the export removed", _HONEST_LIB.replace(EXPORT_MOD + "\n", "")),
        ("the export commented out", _HONEST_LIB.replace(EXPORT_MOD, "// " + EXPORT_MOD)),
        ("the export in a block comment", _HONEST_LIB.replace(EXPORT_MOD, "/* " + EXPORT_MOD + " */")),
        ("the export under a cfg attribute", _HONEST_LIB.replace(EXPORT_MOD, "#[cfg(test)]\n" + EXPORT_MOD)),
        ("the export under a never-true attribute", _HONEST_LIB.replace(EXPORT_MOD, "#[cfg(any())]\n" + EXPORT_MOD)),
        ("the export indented", _HONEST_LIB.replace(EXPORT_MOD, "    " + EXPORT_MOD)),
        ("the export in an inline module", _HONEST_LIB.replace(EXPORT_MOD, "mod hidden {\n" + EXPORT_MOD + "\n}")),
        ("a private module", _HONEST_LIB.replace(EXPORT_MOD, "mod zenoh_service_server_v2;")),
        ("another module name", _HONEST_LIB.replace(EXPORT_MOD, "pub mod zenoh_service_server_v2s;")),
        ("the export under a doc attribute", _HONEST_LIB.replace(EXPORT_MOD, '#[doc = "x"]\n' + EXPORT_MOD)),
        ("the export twice", _HONEST_LIB.replace(EXPORT_MOD, EXPORT_MOD + "\n" + EXPORT_MOD)),
        ("an empty file", ""),
    ]
    _distinct(edits, "file")
    refused = 0
    for label, text in edits:
        _need(text != _HONEST_LIB, f"control: {label} did not change the file")
        try:
            check_export_text(text)
        except ServerV2ExamError:
            refused += 1
            continue
        raise ServerV2ExamError(f"control: the export check accepted {label}")
    return refused


def all_controls() -> int:
    return transcript_controls() + rule_controls() + acceptance_controls() + reference_controls() + export_controls()


def exam_lines(stdout: str) -> list[str]:
    return [match.group(1).strip() for line in stdout.splitlines() if (match := LINE.search(line))]


PINNED_CASES = 0
PINNED_CONTROLS = 0
