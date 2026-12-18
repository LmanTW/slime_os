"""Judge a client-role Profile 0 session that answers a late subscriber's history query, from what the Rust test prints.

A ROS 2 publisher with `transient_local` durability keeps its last samples, and `rmw_zenoh_cpp` serves them to a late
subscriber as a Zenoh query. The publisher declares the topic key as an alias and a queryable on
`<topic>/@adv/pub/<zid>/<entity>/_` as another. The subscriber asks twice. The first query is the alias of the topic key
with the suffix `/@adv/**`. The second is the alias of the queryable. Each request has the target extension 1 and a timeout
of the largest 64-bit value. Its query body has consolidation `None` and the parameters `_max=3;_anyke`. The publisher
answers each request with one RESPONSE for each cached sample, then a RESPONSE_FINAL. The plain decoder refuses both
requests. This exam judges the opt-in that changes that, behind the client role, and the refusals that stay.

The Rust test `zenoh_rmw_durability::the_durability_exam` drives a client-role connector against the capture in
`zenoh_rmw_durability_data`. In that capture `rmw_zenohd` forwarded the queries to a stock publisher while a stock
`ros2 topic echo` started late. It prints one `[zenoh-exam] durability ...` line for each thing it did. This module builds
the whole transcript from the captured bytes and `zenoh_wire`. The Rust must print that transcript, line for line:

* the four batches the session wrote before the requests: the client INIT_SYN and the OPEN_SYN that echoes the router's
  cookie. Then come the declaration of the topic alias, and the declaration of the history alias and its queryable;
* what the session reported of each captured REQUEST: its id, its key, its parameters and that its timeout has no bound;
* the FRAMEs the session wrote in answer: one RESPONSE for each cached sample, then one RESPONSE_FINAL;
* eight refusals, each with the class it is refused as.

The router's bytes are the OPEN_ACK and the two REQUEST FRAMEs. The INIT_ACK is borrowed from the service capture. The
exam builds the declarations and the RESPONSE messages from named values and requires each to equal the message the stock
publisher wrote. Like the other judges, this one is trusted only after it refuses a mutation of an honest transcript.
"""

from __future__ import annotations

import re

import zenoh_rmw_durability_data as data
import zenoh_rmw_router_link_exam as link
import zenoh_wire
from harness import ROOT

ITEM = ROOT / ".tasks" / "items" / "zenoh-rmw-durability.zt"

KIND = "durability"
ID_REQUEST = 0x1C
ID_RESPONSE = 0x1B
ID_RESPONSE_FINAL = 0x1A
EXT_QOS = 0x21
QOS_QUERY = 0x0D
EXT_RESPONDER = 0x43
EXT_SOURCE_INFO = 0xC1
EXT_ATTACHMENT = 0x43
TARGET_ALL = 1
PARAMETERS = b"_max=3;_anyke"
TOPIC_ALIAS = 15
ALIAS = 16
QUERYABLE_ID = 16
INITIAL_SN = 7
STEPS = ("init-syn", "open-syn", "declare-topic-alias", "declare-history-queryable")
ANSWER_SN = INITIAL_SN + 2
WIDE_TIMEOUT = bytes([0xFF]) * 9
PARAMETER_BOUND = 64
# The ZID of the stock publisher in the text of its history key: the 16 bytes in reverse order, with the leading zero dropped.
ZID_TEXT = "7eae5762969384bdc910b6e9a52ae51"
FORWARD_TEXT = "51ae529a6e0b91dc4b38692976e5ea0"
EXT_INFO = bytes([0x21, 0x01])
ID_DECLARE = zenoh_wire.ID_DECLARE

# (label, class). The first six are refused by the decoder or by the session on a batch the exam builds
# (`refused_batches`), and the Rust test prints its bytes, so the judge compares the input and not only the label. The last
# two are refused by a call and have no batch. A label that starts with `client-session` is read by a session with the
# client role, and any other by the plain decoder.
REFUSALS = (
    ("default-decoder-refuses-the-history-key", "wildcard-keyexpr"),
    ("default-decoder-refuses-the-direct-query", "unsupported-extension"),
    ("client-session-refuses-parameters-on-a-service-call", "unsupported-message"),
    ("client-session-refuses-a-long-parameter-string", "over-bound"),
    ("client-session-refuses-another-wide-timeout", "leb128-overflow"),
    ("client-session-refuses-an-undeclared-topic-alias", "invalid-keyexpr"),
    ("client-session-refuses-a-query-that-misses-its-queryable", "undeclared-key"),
    ("answer-with-no-client-role", "invalid-config"),
    ("answer-with-no-request", "unexpected-message"),
)
WIRE_REFUSALS = len(REFUSALS) - 2


class DurabilityExamError(Exception):
    pass


def _need(condition: bool, message: str) -> None:
    if not condition:
        raise DurabilityExamError(message)


def hexed(raw: bytes) -> str:
    return raw.hex() if raw else "-"


def _leb(raw: bytes, at: int) -> tuple[int, int]:
    try:
        return zenoh_wire.read_leb128(raw, at)
    except Exception as error:  # a malformed capture is the exam's refusal, not a crash
        raise DurabilityExamError(f"a captured LEB128 that does not parse: {error}") from error


def _leb64(raw: bytes, at: int) -> tuple[int, int]:
    value = shift = 0
    for count in range(10):
        _need(at < len(raw), "a truncated 64-bit integer")
        byte = raw[at]
        at += 1
        value |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return value, at
        shift += 7
        _need(count < 9, "a 64-bit integer of more than ten bytes")
    raise DurabilityExamError("a 64-bit integer that does not end")


def leb64(value: int) -> bytes:
    out = bytearray()
    while True:
        low = value & 0x7F
        value >>= 7
        if value:
            out.append(low | 0x80)
        else:
            out.append(low)
            return bytes(out)


# ------------------------------------------------------------------------------------------ the captured bytes


def frame_messages(batch: bytes) -> tuple[int, bytes]:
    """The sequence number and the messages of a FRAME the capture holds."""
    _need(bool(batch) and batch[0] & 0x1F == zenoh_wire.ID_FRAME, "a batch that is not a FRAME")
    sn, at = _leb(batch, 1)
    _need(not batch[0] & zenoh_wire.FLAG_Z, "a FRAME with an extension")
    return sn, batch[at:]


def parse_request(batch: bytes) -> dict:
    """The REQUEST FRAME the router forwarded: its id, key, target, timeout bytes, consolidation and parameters."""
    sn, body = frame_messages(batch)
    header = body[0]
    _need(header & 0x1F == ID_REQUEST and header & zenoh_wire.FLAG_Z, "a request that is not a REQUEST with extensions")
    request_id, at = _leb(body, 1)
    scope, at = _leb(body, at)
    suffix = b""
    if header & zenoh_wire.FLAG_N:
        length, at = _leb(body, at)
        suffix = body[at : at + length]
        at += length
    _need(body[at : at + 2] == bytes([EXT_QOS | 0x80, QOS_QUERY]), "a request with no QoS extension")
    at += 2
    _need(body[at] == 0xB4, "a request with no target extension")
    target, at = _leb(body, at + 1)
    _need(body[at] == 0x26, "a request with no timeout extension")
    timeout = body[at + 1 : at + 10]
    at += 10
    _need(body[at] == ID_QUERY | 0x20 | 0x40, "a query body that is not consolidation and parameters")
    consolidation = body[at + 1]
    length, at = _leb(body, at + 2)
    parameters = body[at : at + length]
    _need(at + length == len(body), "bytes after the query parameters")
    return {
        "sn": sn,
        "id": request_id,
        "scope": scope,
        "suffix": suffix,
        "named": bool(header & zenoh_wire.FLAG_N),
        "target": target,
        "timeout": timeout,
        "consolidation": consolidation,
        "parameters": parameters,
    }


ID_QUERY = 0x03


def build_request(sn: int, request_id: int, scope: int, suffix: bytes | None, target: int, timeout: bytes, parameters: bytes) -> bytes:
    """A REQUEST FRAME in the form the router forwarded."""
    header = ID_REQUEST | zenoh_wire.FLAG_Z | (zenoh_wire.FLAG_N if suffix is not None else 0)
    out = bytes([zenoh_wire.ID_FRAME | zenoh_wire.FLAG_R]) + zenoh_wire.leb128(sn)
    out += bytes([header]) + zenoh_wire.leb128(request_id) + zenoh_wire.leb128(scope)
    if suffix is not None:
        out += zenoh_wire.prefixed(suffix)
    out += bytes([EXT_QOS | 0x80, QOS_QUERY, 0xB4]) + zenoh_wire.leb128(target) + bytes([0x26]) + timeout
    out += bytes([ID_QUERY | 0x20 | 0x40, 1]) + zenoh_wire.prefixed(parameters)
    return out


def parse_response(message: bytes) -> tuple[dict, int]:
    """One RESPONSE the publisher wrote for a cached sample, and the offset after it."""
    _need(message[0] == ID_RESPONSE | zenoh_wire.FLAG_N | zenoh_wire.FLAG_M | zenoh_wire.FLAG_Z, "a reply that is not a named RESPONSE")
    request_id, at = _leb(message, 1)
    _need(message[at] == 0, "a reply under a key alias")
    length, at = _leb(message, at + 1)
    key = message[at : at + length].decode()
    at += length
    _need(message[at : at + 2] == bytes([EXT_QOS | 0x80, QOS_QUERY]), "a reply with no QoS extension")
    _need(message[at + 2] == EXT_RESPONDER, "a reply with no responder extension")
    length, at = _leb(message, at + 3)
    responder = message[at : at + length]
    at += length
    _need(message[at : at + 2] == bytes([0x04, 0x01 | 0x20 | zenoh_wire.FLAG_Z]), "a reply whose put does not carry a timestamp")
    stamp, at = _leb64(message, at + 2)
    length, at = _leb(message, at)
    stamp_zid = message[at : at + length]
    at += length
    _need(message[at] == EXT_SOURCE_INFO, "a put with no source-info extension")
    length, at = _leb(message, at + 1)
    source = message[at : at + length]
    at += length
    _need(message[at] == EXT_ATTACHMENT, "a put with no attachment")
    length, at = _leb(message, at + 1)
    attachment = message[at : at + length]
    _need(len(attachment) == zenoh_wire.ATTACHMENT_BYTES, "an attachment that is not 33 bytes")
    at += length
    length, at = _leb(message, at)
    payload = message[at : at + length]
    at += length
    return (
        {
            "id": request_id,
            "key": key,
            "responder": responder,
            "stamp": stamp,
            "stamp_zid": stamp_zid,
            "source": source,
            "attachment": attachment,
            "sequence": int.from_bytes(attachment[:8], "little", signed=True),
            "payload": payload,
        },
        at,
    )


def build_response(fields: dict) -> bytes:
    out = bytes([ID_RESPONSE | zenoh_wire.FLAG_N | zenoh_wire.FLAG_M | zenoh_wire.FLAG_Z]) + zenoh_wire.leb128(fields["id"]) + bytes([0])
    out += zenoh_wire.prefixed(fields["key"].encode()) + bytes([EXT_QOS | 0x80, QOS_QUERY, EXT_RESPONDER])
    out += zenoh_wire.prefixed(fields["responder"])
    out += bytes([0x04, 0x01 | 0x20 | zenoh_wire.FLAG_Z]) + leb64(fields["stamp"]) + zenoh_wire.prefixed(fields["stamp_zid"])
    out += bytes([EXT_SOURCE_INFO]) + zenoh_wire.prefixed(fields["source"])
    out += bytes([EXT_ATTACHMENT]) + zenoh_wire.prefixed(fields["attachment"]) + zenoh_wire.prefixed(fields["payload"])
    return out


def build_final(request_id: int) -> bytes:
    return bytes([ID_RESPONSE_FINAL | zenoh_wire.FLAG_Z]) + zenoh_wire.leb128(request_id) + bytes([EXT_QOS, QOS_QUERY])


def split_replies() -> tuple[list[dict], list[bytes]]:
    """Every RESPONSE and every RESPONSE_FINAL of the captured answers, in order, as fields and as message bytes."""
    responses: list[dict] = []
    messages: list[bytes] = []
    for batch in data.REPLIES:
        _sn, body = frame_messages(bytes.fromhex(batch))
        at = 0
        while at < len(body):
            if body[at] & 0x1F == ID_RESPONSE:
                fields, end = parse_response(body[at:])
                responses.append(fields)
                messages.append(body[at : at + end])
                at += end
            else:
                _need(body[at] == ID_RESPONSE_FINAL | zenoh_wire.FLAG_Z, "a message that is neither a RESPONSE nor a RESPONSE_FINAL")
                request_id, after = _leb(body, at + 1)
                _need(body[after : after + 2] == bytes([EXT_QOS, QOS_QUERY]), "a RESPONSE_FINAL with no QoS extension")
                messages.append(body[at : after + 2])
                at = after + 2
                responses.append({"final": request_id})
    return responses, messages


def declared(batch: bytes) -> dict:
    """The messages of a stock publisher's declaration FRAME that the exam compares: the key aliases, the queryable and
    the token. A stock FRAME carries one extension of two bytes after its sequence number, and a message after the last
    one the exam names, an INTEREST, is not read."""
    _need(batch[0] == zenoh_wire.ID_FRAME | zenoh_wire.FLAG_R | zenoh_wire.FLAG_Z, "a declaration batch that is not a reliable FRAME with an extension")
    _sn, at = _leb(batch, 1)
    at += 2
    out: dict = {}
    while at < len(batch) and batch[at] == ID_DECLARE | zenoh_wire.FLAG_Z:
        start = at
        _need(batch[at + 1 : at + 3] == zenoh_wire.QOS_DECLARE, "a declaration with no QoS extension")
        kind = batch[at + 3]
        ident, at = _leb(batch, at + 4)
        scope, at = _leb(batch, at)
        if kind == zenoh_wire.FLAG_N:
            length, at = _leb(batch, at)
            out["alias", ident] = (batch[start : at + length], batch[at : at + length].decode())
            at += length
        elif kind == 0x04 | zenoh_wire.FLAG_M:
            out["queryable", ident] = (batch[start:at], scope)
        else:
            break
    return out


def topic_alias_message() -> bytes:
    return bytes([ID_DECLARE | zenoh_wire.FLAG_Z]) + zenoh_wire.QOS_DECLARE + bytes([zenoh_wire.FLAG_N, TOPIC_ALIAS, 0]) + zenoh_wire.prefixed(data.TOPIC_KEY.encode())


def history_alias_message() -> bytes:
    return bytes([ID_DECLARE | zenoh_wire.FLAG_Z]) + zenoh_wire.QOS_DECLARE + bytes([zenoh_wire.FLAG_N, ALIAS, 0]) + zenoh_wire.prefixed(queryable_key().encode())


def queryable_message() -> bytes:
    """The queryable in the form a client-role session writes it, with the info extension a router needs to forward to it."""
    return bytes([ID_DECLARE | zenoh_wire.FLAG_Z]) + zenoh_wire.QOS_DECLARE + bytes([0x04 | zenoh_wire.FLAG_M | zenoh_wire.FLAG_Z, QUERYABLE_ID, ALIAS]) + EXT_INFO


def queryable_key() -> str:
    """The key the stock publisher declared its history queryable on, read from its own declaration."""
    return declared(bytes.fromhex(data.DECLARES[1]))["alias", ALIAS][1]


def check_capture() -> None:
    """What the capture says, so the transcript is about the router and the stock publisher and not about the exam's bytes."""
    _need(len(data.REQUESTS) == 2 and len(data.REPLIES) == 3 and len(data.DECLARES) == 2, "the capture is not two requests, three reply FRAMEs and two declaration FRAMEs")
    ack, open_ack = bytes.fromhex(data.INIT_ACK), bytes.fromhex(data.OPEN_ACK)
    _need(ack[2] & 3 == 0, "the router did not announce whatami 0")
    _need(open_ack[0] & 0x1F == 0x02 and open_ack[0] & 0x20 != 0, "the last handshake batch is not an OPEN_ACK")
    asked = [parse_request(bytes.fromhex(raw)) for raw in data.REQUESTS]
    _need(_leb(open_ack, 2)[0] == asked[0]["sn"], "the OPEN_ACK's sequence number is not the first request's")
    _need(asked[1]["sn"] == asked[0]["sn"] + 1, "the requests are not in consecutive FRAMEs")
    for request in asked:
        _need(request["target"] == TARGET_ALL, "a request whose target is not 1")
        _need(request["timeout"] == WIDE_TIMEOUT, "a request whose timeout is not the largest 64-bit value")
        _need(request["consolidation"] == 1, "a request whose consolidation is not None")
        _need(request["parameters"] == PARAMETERS, "a request whose parameters are not _max=3;_anyke")
        _need(request["id"] in (1, 2), "a request id that is not 1 or 2")
    _need(asked[0]["named"] and asked[0]["scope"] == TOPIC_ALIAS and asked[0]["suffix"] == b"/@adv/**", "the first request is not the topic alias with the history suffix")
    _need(not asked[1]["named"] and asked[1]["scope"] == ALIAS, "the second request is not on the queryable's alias")
    first, second = declared(bytes.fromhex(data.DECLARES[0])), declared(bytes.fromhex(data.DECLARES[1]))
    _need(first.get(("alias", TOPIC_ALIAS), (b"", ""))[1] == data.TOPIC_KEY, "the stock publisher's first declaration is not the topic alias")
    _need(("alias", ALIAS) in second and ("queryable", QUERYABLE_ID) in second, "the stock publisher's second declaration holds no alias and queryable")
    _need(second["queryable", QUERYABLE_ID][1] == ALIAS, "the stock publisher's queryable is not on its history alias")
    _need(first["alias", TOPIC_ALIAS][0] == topic_alias_message(), "the topic alias the exam builds is not the stock publisher's")
    _need(second["alias", ALIAS][0] == history_alias_message(), "the history alias the exam builds is not the stock publisher's")
    mine = queryable_message()
    _need(mine[6:] == EXT_INFO and mine[:3] + bytes([mine[3] & 0x7F]) + mine[4:6] == second["queryable", QUERYABLE_ID][0], "the queryable the exam builds is not the stock publisher's with the info extension")
    responses, messages = split_replies()
    own_zid = next(fields for fields in responses if "final" not in fields)["responder"][1:17]
    _need(queryable_key() == f"{data.TOPIC_KEY}/@adv/pub/{own_zid[::-1].hex().lstrip('0')}/21/_", "the history key does not name the responder's ZID, reversed, and entity 21")
    finals = [fields["final"] for fields in responses if "final" in fields]
    samples = [fields for fields in responses if "final" not in fields]
    _need(finals == [1, 2], f"the RESPONSE_FINALs end requests {finals}, the capture needs 1 and 2")
    _need(len(samples) == 2 * data.DEPTH, f"{len(samples)} RESPONSE messages, a depth of {data.DEPTH} answers two requests")
    for request in (1, 2):
        own = [fields for fields in samples if fields["id"] == request]
        _need([fields["sequence"] for fields in own] == [7, 8, 9], f"request {request}: the attachments' sequence numbers are not 7, 8 and 9")
        _need(all(fields["key"] == data.TOPIC_KEY and fields["payload"] == data.PAYLOAD for fields in own), f"request {request}: a reply under another key or with another payload")
        _need(all(fields["stamp_zid"] == fields["responder"][1:17] for fields in own), f"request {request}: a put stamped by another ZID")
    _need([fields["stamp"] for fields in samples[:3]] == [fields["stamp"] for fields in samples[3:]], "the two answers do not repeat the same samples")
    index = 0
    for fields, message in zip(responses, messages, strict=True):
        rebuilt = build_final(fields["final"]) if "final" in fields else build_response(fields)
        _need(rebuilt == message, f"message {index}: the message the exam builds is not the message the publisher wrote")
        index += 1


# ---------------------------------------------------------------------------------------- the bytes it writes


def written(step: str, ack_hex: str) -> bytes:
    if step == "init-syn":
        return link.client_syn()
    if step == "open-syn":
        return link.open_syn(bytes.fromhex(ack_hex))
    if step == "declare-topic-alias":
        return zenoh_wire.frame(INITIAL_SN, topic_alias_message())
    if step == "declare-history-queryable":
        return zenoh_wire.frame(INITIAL_SN + 1, history_alias_message(), queryable_message())
    raise DurabilityExamError(f"no step named {step}")


def answer_frames() -> list[bytes]:
    """The FRAMEs the session writes for the two requests: one RESPONSE for each sample, then one RESPONSE_FINAL."""
    _responses, messages = split_replies()
    return [zenoh_wire.frame(ANSWER_SN + index, message) for index, message in enumerate(messages)]


def asked_key(request: dict) -> str:
    """The key a captured request names once its alias is resolved."""
    if request["named"]:
        return data.TOPIC_KEY + request["suffix"].decode()
    return queryable_key()


def refused_batches() -> tuple[tuple[str, str, bytes], ...]:
    """(label, class, batch) for the six refusals fed bytes. Each batch keeps every part the check it names needs and
    breaks only that part, so no other check can refuse it first. The three that change a request build it on the direct
    query, which names no suffix, so its key is not refused before the extension under judgment."""
    first = parse_request(bytes.fromhex(data.REQUESTS[0]))
    direct = parse_request(bytes.fromhex(data.REQUESTS[1]))
    args = (direct["sn"], direct["id"], direct["scope"], None)
    long_parameters = bytes(PARAMETER_BOUND + 1)
    other_timeout = bytes([0xFF]) * 8 + bytes([0x7F])
    return (
        ("default-decoder-refuses-the-history-key", "wildcard-keyexpr", bytes.fromhex(data.REQUESTS[0])),
        ("default-decoder-refuses-the-direct-query", "unsupported-extension", bytes.fromhex(data.REQUESTS[1])),
        # Target 2 is the service form, so the request takes the service path, which refuses the parameters flag.
        ("client-session-refuses-parameters-on-a-service-call", "unsupported-message", build_request(*args, 2, zenoh_wire.leb128(600_000), direct["parameters"])),
        ("client-session-refuses-a-long-parameter-string", "over-bound", build_request(*args, TARGET_ALL, direct["timeout"], long_parameters)),
        ("client-session-refuses-another-wide-timeout", "leb128-overflow", build_request(*args, TARGET_ALL, other_timeout, direct["parameters"])),
        # The history key's request, fed to a session that declared its queryable and no topic alias.
        ("client-session-refuses-an-undeclared-topic-alias", "invalid-keyexpr", bytes.fromhex(data.REQUESTS[0])),
        # The first query with another suffix, fed to a session that declared the topic alias and its queryable. The planned
        # decoder admits the wildcard form, so this reaches the session's comparison, which no captured query fails.
        ("client-session-refuses-a-query-that-misses-its-queryable", "undeclared-key", build_request(first["sn"], first["id"], first["scope"], b"/@other/**", TARGET_ALL, first["timeout"], first["parameters"])),
    )


# -------------------------------------------------------------------------------------------- the transcript


def good_lines() -> list[str]:
    check_capture()
    name = "durable-1"
    ack, open_ack = data.INIT_ACK, data.OPEN_ACK
    lines = [f"{KIND} fed {name} {ack} {open_ack} {data.REQUESTS[0]} {data.REQUESTS[1]}"]
    for step in STEPS:
        lines.append(f"{KIND} sent {name} {step} {hexed(written(step, ack))}")
    for raw in data.REQUESTS:
        request = parse_request(bytes.fromhex(raw))
        lines.append(f"{KIND} asked {name} id={request['id']} key={asked_key(request)} parameters={request['parameters'].decode()} timeout=unbounded")
        responses, _messages = split_replies()
        for frame_index, frame in enumerate(answer_frames()):
            owner = [fields for fields in responses][frame_index]
            if ("final" in owner and owner["final"] != request["id"]) or ("final" not in owner and owner["id"] != request["id"]):
                continue
            lines.append(f"{KIND} wrote {name} id={request['id']} frame={frame_index} {frame.hex()}")
        lines.append(f"{KIND} finished {name} id={request['id']}")
    lines.append(f"{KIND} ok {name}")
    batches = {label: batch for label, _cls, batch in refused_batches()}
    for refused, cls in REFUSALS:
        lines.append(f"{KIND} refused {refused} {cls} {hexed(batches.get(refused, b''))}")
    return lines


def judge(lines: list[str]) -> tuple[int, int]:
    """The printed transcript must equal the one built here, line for line. Returns (cases, refusals)."""
    wanted = good_lines()
    for line in lines:
        _need(line.startswith(f"{KIND} "), f"{KIND}: a record that is not a durability exam line: {line!r}")
        _need(line == line.strip() and "  " not in line, f"{KIND}: a line with stray spaces: {line!r}")
    missing = [line for line in wanted if line not in lines]
    extra = [line for line in lines if line not in wanted]
    _need(not missing, f"{KIND} lines missing: {[m[:90] for m in missing[:3]]}")
    _need(not extra, f"{KIND} lines the exam does not build: {[e[:90] for e in extra[:3]]}")
    _need(len(lines) == len(wanted), f"{KIND}: {len(lines)} lines, the exam builds {len(wanted)}; a line is repeated")
    _need(lines == wanted, f"{KIND}: the lines are not in the order the exam runs them")
    refusals = sum(1 for line in wanted if line.startswith(f"{KIND} refused "))
    return len(wanted) - refusals, refusals


# ------------------------------------------------------------------------------------------------ the controls


def nth_replaced(text: str, old: str, new: str, index: int) -> str:
    """`text` with the `index`th occurrence of `old` replaced, counting from 0."""
    at = -1
    for _ in range(index + 1):
        at = text.index(old, at + 1)
    return text[:at] + new + text[at + len(old) :]


def reference_controls() -> int:
    """The capture corrupted in turn: each corruption must be refused by `check_capture` for the reason named."""
    check_capture()
    saved = (data.INIT_ACK, data.OPEN_ACK, data.REQUESTS, data.REPLIES, data.DECLARES, data.DEPTH, data.PAYLOAD)

    def flip(raw: str, at: int, value: int) -> str:
        buf = bytes.fromhex(raw)
        return (buf[:at] + bytes([value]) + buf[at + 1 :]).hex()

    first, second = data.REQUESTS
    replies = data.REPLIES
    request_target = bytes.fromhex(first).index(bytes([0xB4, 1])) + 1
    request_timeout = bytes.fromhex(first).index(bytes([0x26, 0xFF])) + 2
    cases = [
        ("a request whose target is 2", {"REQUESTS": (flip(first, request_target, 2), second)}, "target is not 1"),
        ("a request whose timeout is bounded", {"REQUESTS": (flip(first, request_timeout, 0x7F), second)}, "largest 64-bit"),
        ("a request whose parameters ask for 4", {"REQUESTS": (first.replace("5f6d61783d33", "5f6d61783d34"), second)}, "_max=3"),
        ("a request that is not a REQUEST", {"REQUESTS": (flip(first, bytes.fromhex(first).index(bytes([0xBC])), 0x9D), second)}, "not a REQUEST"),
        ("a second request that repeats the first", {"REQUESTS": (first, first)}, "consecutive FRAMEs"),
        ("an OPEN_ACK of another sequence number", {"OPEN_ACK": flip(data.OPEN_ACK, 2, bytes.fromhex(data.OPEN_ACK)[2] ^ 1)}, "first request's"),
        ("a topic alias that is another number", {"DECLARES": (flip(data.DECLARES[0], bytes.fromhex(data.DECLARES[0]).index(bytes([0x20, 0x0F, 0x00])) + 1, 0x0E), data.DECLARES[1])}, "topic alias"),
        ("a history key whose ZID ends in another digit", {"DECLARES": (data.DECLARES[0], data.DECLARES[1].replace(ZID_TEXT.encode().hex(), ZID_TEXT[:-1].encode().hex() + "38", 1))}, "history alias|history key"),
        ("a history key with the ZID in forward order", {"DECLARES": (data.DECLARES[0], data.DECLARES[1].replace(ZID_TEXT.encode().hex(), FORWARD_TEXT.encode().hex(), 1))}, "history alias|history key"),
        ("a queryable on another alias", {"DECLARES": (data.DECLARES[0], flip(data.DECLARES[1], bytes.fromhex(data.DECLARES[1]).index(bytes([0x44, 0x10, 0x10])) + 2, 0x11))}, "queryable"),
        ("one request only", {"REQUESTS": (first,)}, "two requests"),
        ("two reply FRAMEs only", {"REPLIES": replies[:2]}, "three reply FRAMEs"),
        ("the last FRAME dropped", {"REPLIES": (replies[0], replies[1], replies[1])}, "RESPONSE_FINALs"),
        ("a reply under another sequence number", {"REPLIES": (flip(replies[0], bytes.fromhex(replies[0]).index(bytes([0x43, 0x21])) + 2, 5), *replies[1:])}, "sequence numbers|build is not"),
        ("a reply with another payload", {"REPLIES": (replies[0].replace("68656c6c6f", "68656c6c70", 1), *replies[1:])}, "another payload"),
        ("a depth of 2", {"DEPTH": 2}, "depth"),
        ("a router that announced whatami 1", {"INIT_ACK": flip(data.INIT_ACK, 2, bytes.fromhex(data.INIT_ACK)[2] & ~3 | 1)}, "whatami 0"),
        ("a last handshake batch that is not an OPEN_ACK", {"OPEN_ACK": flip(data.OPEN_ACK, 0, 0x01)}, "OPEN_ACK"),
        ("a reply stamped by another ZID", {"REPLIES": (nth_replaced(replies[0], "51ae529a6e0b91dc4b38692976e5ea07", "51ae529a6e0b91dc4b38692976e5ea08", 1), *replies[1:])}, "another ZID|build is not"),
        ("a request with no parameters flag", {"REQUESTS": (flip(first, bytes.fromhex(first).index(bytes([0x63, 1])), 0x23), second)}, "parameters"),
    ]
    refused = 0
    try:
        for label, changes, reason in cases:
            for name, value in changes.items():
                setattr(data, name, value)
            try:
                check_capture()
            except (DurabilityExamError, IndexError, ValueError) as error:
                _need(isinstance(error, DurabilityExamError) and re.search(reason, str(error)) is not None, f"control: {label} was refused for another reason: {error!r}")
                refused += 1
                continue
            finally:
                data.INIT_ACK, data.OPEN_ACK, data.REQUESTS, data.REPLIES, data.DECLARES, data.DEPTH, data.PAYLOAD = saved
            raise DurabilityExamError(f"control: the reference check accepted {label}")
    finally:
        data.INIT_ACK, data.OPEN_ACK, data.REQUESTS, data.REPLIES, data.DECLARES, data.DEPTH, data.PAYLOAD = saved
    return refused


def transcript_mutations() -> list[tuple[str, list[str]]]:
    good = good_lines()

    def swapped(first: int, second: int) -> list[str]:
        out = list(good)
        out[first], out[second] = out[second], out[first]
        return out

    def replaced(index: int, text: str) -> list[str]:
        return [text if i == index else line for i, line in enumerate(good)]

    kinds = {
        kind: [i for i, line in enumerate(good) if line.startswith(f"{KIND} {kind} ")]
        for kind in ("fed", "sent", "asked", "wrote", "finished", "ok", "refused")
    }
    out: list[tuple[str, list[str]]] = [
        ("an empty transcript", []),
        ("a line that is not a durability exam line", [*good, "service ok service-1"]),
        ("a line repeated", [*good, good[0]]),
        ("a line with a doubled space", [good[1].replace(" ", "  ", 1), *good[:1], *good[2:]]),
        ("a line with trailing space", [good[1] + " ", *good[:1], *good[2:]]),
        ("the first two lines swapped", swapped(0, 1)),
        ("the first and last lines swapped", swapped(0, len(good) - 1)),
        ("two sent lines swapped", swapped(kinds["sent"][0], kinds["sent"][1])),
        ("two replies swapped", swapped(kinds["wrote"][0], kinds["wrote"][1])),
        ("the first request's answer moved after the second request", swapped(kinds["wrote"][3], kinds["asked"][1])),
        ("the first two refusals swapped", swapped(kinds["refused"][0], kinds["refused"][1])),
        ("a refusal moved ahead of the run", swapped(kinds["fed"][0], kinds["refused"][0])),
    ]
    for index, line in enumerate(good):
        out.append((f"line {index} missing ({line[:44]})", [*good[:index], *good[index + 1 :]]))
    for kind in ("fed", "sent", "wrote"):
        for index in kinds[kind][:8]:
            fields = good[index].split(" ")
            last = fields[-1]
            changed = last[:-1] + ("0" if last[-1] != "0" else "1")
            out.append((f"{kind} line {index} with a changed last field", [*good[:index], " ".join([*fields[:-1], changed]), *good[index + 1 :]]))
    classes = sorted({line.split(" ")[3] for line in good if line.startswith(f"{KIND} refused ")})
    for cls in classes:
        index = next(i for i in kinds["refused"] if good[i].split(" ")[3] == cls)
        other = next(c for c in classes if c != cls)
        out.append((f"the {good[index].split(' ')[2]} refusal reported as {other}", replaced(index, good[index].replace(f" {cls}", f" {other}", 1))))
    for index in kinds["asked"]:
        out.append((f"line {index} with a bounded timeout", replaced(index, good[index].replace("timeout=unbounded", "timeout=600000"))))
        out.append((f"line {index} with other parameters", replaced(index, good[index].replace("_max=3", "_max=4"))))
    out.append(("a request that finished under another id", replaced(kinds["finished"][0], good[kinds["finished"][0]].replace("id=1", "id=2", 1))))
    out.append(("a request that never finished", [line for line in good if not line.startswith(f"{KIND} finished ")]))
    out.append(("the cached samples answered in reverse", [*good[: kinds["wrote"][0]], good[kinds["wrote"][2]], good[kinds["wrote"][1]], good[kinds["wrote"][0]], *good[kinds["wrote"][2] + 1 :]]))
    out.append(("a request answered by two samples", [line for i, line in enumerate(good) if i != kinds["wrote"][2]]))
    for index in kinds["refused"][:WIRE_REFUSALS]:
        fields = good[index].split(" ")
        out.append((f"the {fields[2]} refusal with no class and no input bytes", [*good[:index], " ".join([*fields[:3], "-"]), *good[index + 1 :]]))
    history_key = next(i for i in kinds["refused"] if " default-decoder-refuses-the-history-key " in good[i])
    direct_query = next(i for i in kinds["refused"] if " default-decoder-refuses-the-direct-query " in good[i])
    out.append(("the history-key refusal fed the direct query", replaced(history_key, good[history_key].rsplit(" ", 1)[0] + " " + good[direct_query].rsplit(" ", 1)[1])))
    misses = next(i for i in kinds["refused"] if " client-session-refuses-a-query-that-misses-its-queryable " in good[i])
    out.append(("the missed-queryable refusal fed the history key itself", replaced(misses, good[misses].rsplit(" ", 1)[0] + " " + good[history_key].rsplit(" ", 1)[1])))
    out.append(("the missed-queryable refusal fed a suffix that includes the queryable", replaced(misses, good[misses].replace(b"/@other/**".hex(), b"/@adv/**".hex().ljust(len(b"/@other/**".hex()), "0")))))
    out.append(("the direct-query refusal fed the history key", replaced(direct_query, good[direct_query].rsplit(" ", 1)[0] + " " + good[history_key].rsplit(" ", 1)[1])))
    for index in kinds["asked"]:
        out.append((f"line {index} with the key of the other request", replaced(index, good[index].replace("key=", "key=x", 1))))
    out.append(("the two asked lines with their keys swapped", [*good[: kinds["asked"][0]], good[kinds["asked"][0]].replace(good[kinds["asked"][0]].split(" ")[4], good[kinds["asked"][1]].split(" ")[4]), *good[kinds["asked"][0] + 1 :]]))
    return out


def transcript_controls() -> int:
    good = good_lines()
    cases, refusals = judge(good)
    _need((cases, refusals) == (PINNED_CASES - PINNED_REFUSALS, PINNED_REFUSALS), f"{KIND}: the honest transcript is {cases} cases and {refusals} refusals")
    refused = 0
    for label, lines in transcript_mutations():
        if lines == good:
            raise DurabilityExamError(f"control: {label} did not change the transcript")
        try:
            judge(lines)
        except DurabilityExamError:
            refused += 1
            continue
        raise DurabilityExamError(f"control: the durability judge accepted {label}")
    return refused


def all_controls() -> int:
    return transcript_controls() + reference_controls()


# What the item fixes, held here as well so the gate stays correct after the item is closed and moved to
# .tasks/terminal. While the item is open its stored predicates are compared with these. Both are exact.
PINNED_CASES = 27
PINNED_REFUSALS = len(REFUSALS)
PINNED_CONTROLS = 103


def item_pins() -> tuple[int, int]:
    """The case and control counts the item's acceptances fix, or (0, 0) when the item is not in `.tasks/items`."""
    if not ITEM.is_file():
        return 0, 0
    text = ITEM.read_text(encoding="utf-8")
    cases = re.search(r'h\.count "casesObserved" (\d+)', text)
    controls = re.search(r'h\.count "negativeControlsRefused" (\d+)', text)
    return (int(cases.group(1)) if cases else 0, int(controls.group(1)) if controls else 0)
