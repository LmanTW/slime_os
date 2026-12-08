"""Judge a client-role Profile 0 session that serves a ROS service from what the Rust test prints.

A ROS 2 service call over `rmw_zenoh_cpp` is a Zenoh query. The caller sends a REQUEST with a mandatory target, a timeout,
a query body and a 33-byte attachment. The server answers with a RESPONSE whose put carries the attachment, then a
RESPONSE_FINAL. The plain session refuses the REQUEST at its target and declares a queryable without the info extension
a router needs before it forwards such a request. This exam judges the opt-in that changes that, behind the client
role, and the refusals that stay.

The Rust test `zenoh_rmw_service::the_service_exam` drives a client-role connector against the two runs of
`zenoh_rmw_service_data`, which `rmw_zenohd` wrote while a stock `add_two_ints_client` called a service a host script
declared. It prints one `[zenoh-exam] service ...` line for each thing it did. This module builds the whole transcript
from the captured bytes and `zenoh_wire`, and the Rust must print it, line for line:

* the five batches the session wrote before the request: the client INIT_SYN, the OPEN_SYN that echoes the router's cookie,
  the declaration of the service key alias and of the queryable with the info extension, and the tokens of the node and
  of its service server;
* what the session reported of the captured REQUEST: its id, its timeout, its body and its attachment;
* the one FRAME the session wrote in answer: a RESPONSE whose put carries an attachment, then a RESPONSE_FINAL;
* nine refusals, each with the class it is refused as.

The router's bytes are the INIT_ACK, the OPEN_ACK and the REQUEST. The session's own are not fixtures. Like the other judges,
this one is trusted only after it refuses a mutation of an honest transcript.
"""

from __future__ import annotations

import re

import zenoh_rmw_entity_exam as entity
import zenoh_rmw_router_link_exam as link
import zenoh_rmw_service_data as data
import zenoh_rmw_token_exam as token
import zenoh_wire
from harness import ROOT

ITEM = ROOT / ".tasks" / "items" / "zenoh-rmw-service.zt"

KIND = "service"
ID_REQUEST = 0x1C
ID_RESPONSE = 0x1B
ID_RESPONSE_FINAL = 0x1A
EXT_QOS = 0x21
QOS_QUERY = 0x0D
EXT_RESPONDER = 0x43
EXT_ATTACHMENT = 0x43
EXT_INFO = bytes([0x21, 0x01])
TARGET_ALL_COMPLETE = 2
CONSOLIDATION_NONE = 1
TIMEOUT_MS = 600_000
REPLY_TIMESTAMP = 1_000_000_000
REPLY_GID = bytes(range(16))
REPLY_PAYLOAD = bytes([0, 1, 0, 0]) + data.RESULT.to_bytes(8, "little", signed=True)
INITIAL_SN = data.SERVER_INITIAL_SN
# The batches written before the request: the declaration of the service and of two tokens.
DECLARED = ("declare-service", "declare-node-token", "declare-server-token")
ANSWER_SN = INITIAL_SN + len(DECLARED)

# (label, class). The first six are refused by the decoder: the exam builds the batch each is fed (`refused_batches`) and
# the Rust test prints its bytes, so the judge compares the input and not only the label. The last three are refused by a
# call and have no batch.
REFUSALS = (
    ("default-session-refuses-the-service-request", "unsupported-extension"),
    ("client-session-refuses-another-target", "unsupported-extension"),
    ("default-session-refuses-a-query-extension", "unsupported-extension"),
    ("default-session-refuses-consolidation-none", "unsupported-message"),
    ("default-session-refuses-a-put-with-an-attachment", "unsupported-message"),
    ("client-session-refuses-a-short-attachment", "malformed-message"),
    ("reply-with-no-client-role", "invalid-config"),
    ("reply-with-no-request", "unexpected-message"),
    ("reply-beyond-the-peer-batch", "encode"),
)
WIRE_REFUSALS = len(REFUSALS) - 3

# The derived row: the first capture's request with another request id and another sequence number, so a reply that
# repeats a constant is refused. It is built here, not captured, and the transcript names it so.
DERIVED_NAME = "service-3-derived"
DERIVED_ID = 7
DERIVED_SEQUENCE = 41


class ServiceExamError(Exception):
    pass


def _need(condition: bool, message: str) -> None:
    if not condition:
        raise ServiceExamError(message)


def hexed(raw: bytes) -> str:
    return raw.hex() if raw else "-"


# ------------------------------------------------------------------------------------------ the captured request


def _leb(raw: bytes, at: int) -> tuple[int, int]:
    try:
        return zenoh_wire.read_leb128(raw, at)
    except Exception as error:  # a malformed capture is the exam's refusal, not a crash
        raise ServiceExamError(f"a captured LEB128 that does not parse: {error}") from error


def parse_request(batch: bytes) -> dict:
    """The REQUEST FRAME the router forwarded: its id, alias, target, timeout, consolidation, body and attachment."""
    _need(bool(batch) and batch[0] == zenoh_wire.ID_FRAME | zenoh_wire.FLAG_R, "a forwarded batch that is not a reliable FRAME")
    sn, at = _leb(batch, 1)
    header = batch[at]
    at += 1
    _need(header & 0x1F == ID_REQUEST, "a forwarded message that is not a REQUEST")
    _need(header & zenoh_wire.FLAG_Z != 0 and header & zenoh_wire.FLAG_N == 0 and header & zenoh_wire.FLAG_M == 0, "a REQUEST that does not name the receiver's alias with extensions")
    request_id, at = _leb(batch, at)
    alias, at = _leb(batch, at)
    found: dict = {"sn": sn, "id": request_id, "alias": alias, "target": None, "timeout": None}
    while True:
        ext = batch[at]
        at += 1
        value, at = _leb(batch, at)
        number = ext & 0x0F
        if number == 4:
            found["target"] = value
        elif number == 6:
            found["timeout"] = value
        if not ext & 0x80:
            break
    query = batch[at]
    at += 1
    _need(query & 0x1F == 0x03 and query & 0x20 != 0 and query & 0x80 != 0, "a query that is not the consolidation form with extensions")
    found["consolidation"] = batch[at]
    at += 1
    found["body"] = found["attachment"] = None
    while True:
        ext = batch[at]
        at += 1
        length, at = _leb(batch, at)
        chunk = batch[at : at + length]
        at += length
        if ext & 0x0F == 3:
            found["body"] = chunk
        elif ext & 0x0F == 5:
            found["attachment"] = chunk
        if not ext & 0x80:
            break
    _need(at == len(batch), "bytes after the query's last extension")
    return found


def check_runs() -> None:
    """What the captures say, so the transcript is about the router and not about the exam's own bytes."""
    _need(len(data.RUNS) == 2, f"{len(data.RUNS)} router runs, the item says 2")
    for name, syn, ack, open_ack, forwarded in data.RUNS:
        sent, got, done, request = (bytes.fromhex(item) for item in (syn, ack, open_ack, forwarded))
        _need(sent == link.client_syn() or sent == zenoh_wire.init_as(zenoh_wire.WHATAMI_CLIENT, data.SERVER_ZID, data.SERVER_BATCH), f"{name}: the INIT_SYN is not the client form")
        _need(got[2] & 3 == 0, f"{name}: the router did not announce whatami 0")
        _need(done[0] & 0x1F == 0x02 and done[0] & 0x20 != 0, f"{name}: the last handshake batch is not an OPEN_ACK")
        _, at = zenoh_wire.read_leb128(done, 1)
        first_sn, _ = zenoh_wire.read_leb128(done, at)
        parsed = parse_request(request)
        _need(parsed["sn"] == first_sn, f"{name}: the REQUEST does not follow the OPEN_ACK's sequence number")
        _need(parsed["id"] == 1 and parsed["alias"] == data.ALIAS, f"{name}: the REQUEST is not request 1 on the service alias")
        _need(parsed["target"] == TARGET_ALL_COMPLETE, f"{name}: the target is not AllComplete")
        _need(parsed["timeout"] == TIMEOUT_MS, f"{name}: the timeout is not 600000 ms")
        _need(parsed["consolidation"] == CONSOLIDATION_NONE, f"{name}: the consolidation is not None")
        _need(parsed["body"] is not None and len(parsed["body"]) == 21, f"{name}: the query body is not 21 bytes")
        _need(parsed["attachment"] is not None and len(parsed["attachment"]) == zenoh_wire.ATTACHMENT_BYTES, f"{name}: the attachment is not 33 bytes")
        arguments = parsed["body"][5:]
        _need(int.from_bytes(arguments[:8], "little", signed=True) == data.FIRST_ARGUMENT and int.from_bytes(arguments[8:16], "little", signed=True) == data.SECOND_ARGUMENT, f"{name}: the body does not hold a = 2 and b = 3")
    _need(data.RUNS[0][2] != data.RUNS[1][2], "the two runs carry the same cookie")
    derived = parse_request(bytes.fromhex(derived_run()[4]))
    captured = [parse_request(bytes.fromhex(run[4])) for run in data.RUNS]
    sequence = int.from_bytes(derived["attachment"][:8], "little", signed=True)
    _need(derived["id"] == DERIVED_ID and derived["id"] not in {c["id"] for c in captured}, "the derived request id is a captured one")
    _need(sequence == DERIVED_SEQUENCE and sequence not in {int.from_bytes(c["attachment"][:8], "little", signed=True) for c in captured}, "the derived sequence number is a captured one")


def build_request(sn: int, request_id: int, alias: int, target: int | None, body: bytes, attachment: bytes, consolidation: int = CONSOLIDATION_NONE, query_extensions: bool = True) -> bytes:
    """A REQUEST FRAME in the form the router forwarded. `target` of None drops the target extension, so the request reaches
    the query body, and `query_extensions` False drops the body and the attachment."""
    out = bytes([zenoh_wire.ID_FRAME | zenoh_wire.FLAG_R]) + zenoh_wire.leb128(sn)
    out += bytes([ID_REQUEST | zenoh_wire.FLAG_Z]) + zenoh_wire.leb128(request_id) + zenoh_wire.leb128(alias)
    out += bytes([EXT_QOS | 0x80, QOS_QUERY])
    if target is not None:
        out += bytes([0xB4]) + zenoh_wire.leb128(target)
    out += bytes([0x26]) + zenoh_wire.leb128(TIMEOUT_MS)
    out += bytes([0x03 | 0x20 | (0x80 if query_extensions else 0), consolidation])
    if query_extensions:
        out += bytes([0xC3]) + zenoh_wire.prefixed(body) + bytes([0x45]) + zenoh_wire.prefixed(attachment)
    return out


def derived_run() -> tuple[str, str, str, str, str]:
    """The first capture with its request rewritten under another id and another attachment sequence number."""
    name, syn, ack, open_ack, forwarded = data.RUNS[0]
    first = parse_request(bytes.fromhex(forwarded))
    attachment = DERIVED_SEQUENCE.to_bytes(8, "little", signed=True) + first["attachment"][8:]
    request = build_request(first["sn"], DERIVED_ID, first["alias"], first["target"], first["body"], attachment)
    return (DERIVED_NAME, syn, ack, open_ack, request.hex())


def all_runs() -> tuple[tuple[str, str, str, str, str], ...]:
    return (*data.RUNS, derived_run())


def refused_batches() -> tuple[tuple[str, str, bytes], ...]:
    """(label, class, batch) for the six refusals the decoder makes. Each batch keeps every part the check it names needs
    and breaks only that part, so no other check can refuse it first."""
    first = parse_request(bytes.fromhex(data.RUNS[0][4]))
    args = (first["sn"], first["id"], first["alias"])
    body, attachment = first["body"], first["attachment"]
    answer = answer_frame(first)
    return (
        ("default-session-refuses-the-service-request", "unsupported-extension", bytes.fromhex(data.RUNS[0][4])),
        ("client-session-refuses-another-target", "unsupported-extension", build_request(*args, 1, body, attachment)),
        # No target extension, so the decoder reaches the query body, whose extension flag is the check under judgment.
        ("default-session-refuses-a-query-extension", "unsupported-extension", build_request(*args, None, body, attachment)),
        # No target and no query extensions, so only the consolidation is refused.
        ("default-session-refuses-consolidation-none", "unsupported-message", build_request(*args, None, b"", b"", query_extensions=False)),
        # A RESPONSE whose put is `0x81`, fed to a session that asked nothing, so only the decoder can refuse it.
        ("default-session-refuses-a-put-with-an-attachment", "unsupported-message", answer),
        ("client-session-refuses-a-short-attachment", "malformed-message", build_request(*args, TARGET_ALL_COMPLETE, body, attachment[:-1])),
    )


# ---------------------------------------------------------------------------------------- the bytes it writes


def declare_service_frame() -> bytes:
    alias = bytes([zenoh_wire.ID_DECLARE | zenoh_wire.FLAG_Z]) + zenoh_wire.QOS_DECLARE + bytes([zenoh_wire.FLAG_N, data.ALIAS, 0]) + zenoh_wire.prefixed(data.SERVICE_KEY.encode())
    queryable = bytes([zenoh_wire.ID_DECLARE | zenoh_wire.FLAG_Z]) + zenoh_wire.QOS_DECLARE + bytes([0x04 | zenoh_wire.FLAG_M | zenoh_wire.FLAG_Z, data.QUERYABLE_ID, data.ALIAS]) + EXT_INFO
    return zenoh_wire.frame(INITIAL_SN, alias, queryable)


def token_frame(number: int, ident: int) -> bytes:
    return zenoh_wire.frame(INITIAL_SN + number, token.declare_bytes(ident, entity.keys()[ident]))


def written(step: str, ack_hex: str) -> bytes:
    if step == "init-syn":
        return link.client_syn()
    if step == "open-syn":
        return link.open_syn(bytes.fromhex(ack_hex))
    if step == "declare-service":
        return declare_service_frame()
    if step == "declare-node-token":
        return token_frame(1, entity.NODE_ID)
    if step == "declare-server-token":
        return token_frame(2, entity.SERVER_ID)
    raise ServiceExamError(f"no step named {step}")


STEPS = ("init-syn", "open-syn", *DECLARED)


def reply_attachment(request_attachment: bytes) -> bytes:
    sequence = int.from_bytes(request_attachment[:8], "little", signed=True)
    return zenoh_wire.attachment(sequence, REPLY_TIMESTAMP, REPLY_GID)


def answer_frame(request: dict) -> bytes:
    responder = bytes([0xF0]) + data.SERVER_ZID + bytes([2])
    response = (
        bytes([ID_RESPONSE | zenoh_wire.FLAG_N | zenoh_wire.FLAG_M | zenoh_wire.FLAG_Z])
        + zenoh_wire.leb128(request["id"])
        + zenoh_wire.leb128(0)
        + zenoh_wire.prefixed(data.SERVICE_KEY.encode())
        + bytes([EXT_QOS | 0x80, QOS_QUERY, EXT_RESPONDER])
        + zenoh_wire.prefixed(responder)
        + bytes([0x04, 0x01 | zenoh_wire.FLAG_Z, EXT_ATTACHMENT])
        + zenoh_wire.prefixed(reply_attachment(request["attachment"]))
        + zenoh_wire.prefixed(REPLY_PAYLOAD)
    )
    final = bytes([ID_RESPONSE_FINAL | zenoh_wire.FLAG_Z]) + zenoh_wire.leb128(request["id"]) + bytes([EXT_QOS, QOS_QUERY])
    return zenoh_wire.frame(ANSWER_SN, response, final)


# -------------------------------------------------------------------------------------------- the transcript


def good_lines() -> list[str]:
    check_runs()
    lines: list[str] = []
    for name, _syn, ack, open_ack, forwarded in all_runs():
        lines.append(f"{KIND} fed {name} {ack} {open_ack} {forwarded}")
        for step in STEPS:
            lines.append(f"{KIND} sent {name} {step} {hexed(written(step, ack))}")
        request = parse_request(bytes.fromhex(forwarded))
        lines.append(f"{KIND} request {name} id={request['id']} timeout={request['timeout']} body={request['body'].hex()} attachment={request['attachment'].hex()}")
        lines.append(f"{KIND} answer {name} {hexed(answer_frame(request))}")
        lines.append(f"{KIND} ok {name}")
    batches = {label: batch for label, _cls, batch in refused_batches()}
    for refused, cls in REFUSALS:
        lines.append(f"{KIND} refused {refused} {cls} {hexed(batches.get(refused, b''))}")
    return lines


def judge(lines: list[str]) -> tuple[int, int]:
    """The printed transcript must equal the one built here, line for line. Returns (cases, refusals)."""
    wanted = good_lines()
    for line in lines:
        _need(line.startswith(f"{KIND} "), f"{KIND}: a record that is not a service exam line: {line!r}")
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


def reference_controls() -> int:
    """The captures corrupted in turn: each corruption must be refused by `check_runs` for the reason named."""
    check_runs()
    saved = data.RUNS
    name, syn, ack, open_ack, request = saved[0]

    def request_with(change) -> tuple:
        return ((name, syn, ack, open_ack, change(bytes.fromhex(request)).hex()), saved[1])

    def flip(raw: bytes, at: int, value: int) -> bytes:
        return raw[:at] + bytes([value]) + raw[at + 1 :]

    parsed = parse_request(bytes.fromhex(request))
    body_at = bytes.fromhex(request).index(parsed["body"])
    cases = [
        ("a REQUEST with another target", request_with(lambda b: flip(b, b.index(bytes([0xB4, 0x02])) + 1, 1)), "not AllComplete"),
        ("a REQUEST with a timeout of 0", request_with(lambda b: b.replace(bytes([0x26]) + zenoh_wire.leb128(TIMEOUT_MS), bytes([0x26, 0x00]), 1)), "600000"),
        ("a REQUEST with the stock consolidation", request_with(lambda b: flip(b, b.index(bytes([0xA3, 0x01])) + 1, 3)), "not None"),
        ("a REQUEST whose body holds other arguments", request_with(lambda b: flip(b, body_at + 5, 9)), "a = 2 and b = 3"),
        ("a REQUEST with a short attachment", request_with(lambda b: b[:-1]), "bytes after|33 bytes|does not parse"),
        ("a REQUEST that skips a sequence number", request_with(lambda b: flip(b, 1, b[1] ^ 1)), "OPEN_ACK's sequence number"),
        ("a REQUEST on another request id", request_with(lambda b: flip(b, b.index(bytes([0x9C])) + 1, 2)), "request 1"),
        ("one run only", (saved[0],), "the item says 2"),
        ("the same run twice", (saved[0], (saved[1][0], *saved[0][1:])), "the same cookie"),
        ("a server INIT_SYN written as a peer", (((name, zenoh_wire.init(data.SERVER_ZID, batch=data.SERVER_BATCH).hex(), ack, open_ack, request)), saved[1]), "not the client form"),
    ]
    refused = 0
    try:
        for label, runs, reason in cases:
            data.RUNS = tuple(runs)
            try:
                check_runs()
            except (ServiceExamError, IndexError, ValueError) as error:
                _need(isinstance(error, ServiceExamError) and re.search(reason, str(error)) is not None, f"control: {label} was refused for another reason: {error!r}")
                refused += 1
                continue
            raise ServiceExamError(f"control: the reference check accepted {label}")
    finally:
        data.RUNS = saved
    return refused


def transcript_mutations() -> list[tuple[str, list[str]]]:
    good = good_lines()

    def swapped(first: int, second: int) -> list[str]:
        out = list(good)
        out[first], out[second] = out[second], out[first]
        return out

    kinds = {
        kind: [i for i, line in enumerate(good) if line.startswith(f"{KIND} {kind} ")]
        for kind in ("fed", "sent", "request", "answer", "ok", "refused")
    }
    out: list[tuple[str, list[str]]] = [
        ("an empty transcript", []),
        ("a line that is not a service exam line", [*good, "routerlink ok router-1-whole"]),
        ("a line repeated", [*good, good[0]]),
        ("a line with a doubled space", [good[1].replace(" ", "  ", 1), *good[:1], *good[2:]]),
        ("a line with trailing space", [good[1] + " ", *good[:1], *good[2:]]),
        ("the first two lines swapped", swapped(0, 1)),
        ("the first and last lines swapped", swapped(0, len(good) - 1)),
        ("two sent lines swapped", swapped(kinds["sent"][0], kinds["sent"][1])),
        ("the answer moved ahead of the request", swapped(kinds["request"][0], kinds["answer"][0])),
        ("the first two refusals swapped", swapped(kinds["refused"][0], kinds["refused"][1])),
        ("a refusal moved ahead of the runs", swapped(kinds["fed"][0], kinds["refused"][0])),
    ]
    for index, line in enumerate(good):
        out.append((f"line {index} missing ({line[:44]})", [*good[:index], *good[index + 1 :]]))
    for kind in ("fed", "sent", "request", "answer"):
        for index in kinds[kind][:8]:
            fields = good[index].split(" ")
            last = fields[-1]
            changed = last[:-1] + ("0" if last[-1] != "0" else "1")
            out.append((f"{kind} line {index} with a changed last field", [*good[:index], " ".join([*fields[:-1], changed]), *good[index + 1 :]]))
    classes = sorted({line.split(" ")[3] for line in good if line.startswith(f"{KIND} refused ")})
    for cls in classes:
        index = next(i for i in kinds["refused"] if good[i].split(" ")[3] == cls)
        other = next(c for c in classes if c != cls)
        out.append((f"the {good[index].split(' ')[2]} refusal reported as {other}", [*good[:index], good[index].replace(f" {cls}", f" {other}", 1), *good[index + 1 :]]))
    first_declare = kinds["sent"][2]
    out.append(("a queryable declared without the info extension", [good[i].replace("2101", "", 1) if i == first_declare else good[i] for i in range(len(good))]))
    out.append(("a queryable declared as complete=0", [good[i].replace(EXT_INFO.hex(), "2100", 1) if i == first_declare else good[i] for i in range(len(good))]))
    out.append(("an answer whose put has no attachment", [good[i].replace("8143", "01", 1) if i == kinds["answer"][0] else good[i] for i in range(len(good))]))
    out.append(("an answer on another request id", [good[i].replace("fb01", "fb02", 1) if i == kinds["answer"][0] else good[i] for i in range(len(good))]))
    out.append(("a reply that repeats another sequence number", [good[i].replace("0100000000000000" + "00ca9a3b", "0200000000000000" + "00ca9a3b", 1) if i == kinds["answer"][0] else good[i] for i in range(len(good))]))
    out.append(("an answer with no RESPONSE_FINAL", [good[i][: -len("9a01210d")] if i == kinds["answer"][0] else good[i] for i in range(len(good))]))
    derived_answer = next(i for i in kinds["answer"] if good[i].split(" ")[2] == DERIVED_NAME)
    captured_answer = good[kinds["answer"][0]].split(" ")[3]
    out.append(("the derived request answered with the first capture's reply", [good[i].replace(good[i].split(" ")[3], captured_answer, 1) if i == derived_answer else good[i] for i in range(len(good))]))
    out.append(("the derived request answered under the first capture's request id", [good[i].replace(f"fb{DERIVED_ID:02x}", "fb01", 1) if i == derived_answer else good[i] for i in range(len(good))]))
    for index in kinds["refused"][:WIRE_REFUSALS]:
        fields = good[index].split(" ")
        out.append((f"the {fields[2]} refusal with no input bytes", [*good[:index], " ".join([*fields[:3], "-"]), *good[index + 1 :]]))
    query_extension = next(i for i in kinds["refused"] if " default-session-refuses-a-query-extension " in good[i])
    captured_request = data.RUNS[0][4]
    out.append(("the query-extension refusal fed the captured request, which the target refuses first", [good[i].rsplit(" ", 1)[0] + " " + captured_request if i == query_extension else good[i] for i in range(len(good))]))
    out.append(("the query-extension refusal with its bytes dropped", [good[i].rsplit(" ", 1)[0] + " -" if i == query_extension else good[i] for i in range(len(good))]))
    out.append(("the REQUEST's attachment reported as the body", [good[i].replace("attachment=", "attachmentx=", 1) if i == kinds["request"][0] else good[i] for i in range(len(good))]))
    return out


def transcript_controls() -> int:
    good = good_lines()
    cases, refusals = judge(good)
    _need((cases, refusals) == (PINNED_CASES - PINNED_REFUSALS, PINNED_REFUSALS), f"{KIND}: the honest transcript is {cases} cases and {refusals} refusals")
    refused = 0
    for label, lines in transcript_mutations():
        if lines == good:
            raise ServiceExamError(f"control: {label} did not change the transcript")
        try:
            judge(lines)
        except ServiceExamError:
            refused += 1
            continue
        raise ServiceExamError(f"control: the service judge accepted {label}")
    return refused


def all_controls() -> int:
    return transcript_controls() + reference_controls()


# What the item fixes, held here as well so the gate stays correct after the item is closed and moved to
# .tasks/terminal. While the item is open its stored predicates are compared with these. Both are exact.
PINNED_CASES = 36
PINNED_REFUSALS = len(REFUSALS)
PINNED_CONTROLS = 97


def item_pins() -> tuple[int, int]:
    """The case and control counts the item's acceptances fix, or (0, 0) when the item is not in `.tasks/items`."""
    if not ITEM.is_file():
        return 0, 0
    text = ITEM.read_text(encoding="utf-8")
    cases = re.search(r'h\.count "casesObserved" (\d+)', text)
    controls = re.search(r'h\.count "negativeControlsRefused" (\d+)', text)
    return (int(cases.group(1)) if cases else 0, int(controls.group(1)) if controls else 0)
