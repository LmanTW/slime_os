"""Judge a client-role Profile 0 session that calls a ROS service, from what the Rust test prints.

A ROS 2 service call over `rmw_zenoh_cpp` is a Zenoh query. The caller writes a REQUEST with a mandatory target, a timeout,
a query body and a 33-byte attachment. The server answers with a RESPONSE whose put carries an attachment that repeats the
call's sequence number, then a RESPONSE_FINAL. The plain session writes a REQUEST for the latest value only, and refuses a
put with an attachment. This exam judges the opt-in that changes that, behind the client role, and the refusals that stay.

The Rust test `zenoh_rmw_caller::the_caller_exam` drives a client-role connector against the three runs of
`zenoh_rmw_service_client_data`, which `rmw_zenohd` wrote while a host script called the service of a stock
`add_two_ints_server`. It prints one `[zenoh-exam] caller ...` line for each thing it did. This module builds the whole
transcript from the captured bytes and `zenoh_wire`, and the Rust must print it, line for line:

* the five batches the session wrote: the client INIT_SYN, the OPEN_SYN that echoes the router's cookie, the tokens of the
  node and of its service client, and the FRAME with the call;
* what the session reported of the router's reply: the request id, the attachment's sequence number and the payload, then
  that the call finished;
* eight refusals, each with the class it is refused as.

The router's bytes are the INIT_ACK, the OPEN_ACK and the reply. The caller's own are not fixtures, but the stock server
accepted them, so this exam builds the call from named values and requires it to equal the captured bytes. Like the other
judges, this one is trusted only after it refuses a mutation of an honest transcript.
"""

from __future__ import annotations

import re

import zenoh_rmw_entity_exam as entity
import zenoh_rmw_router_link_exam as link
import zenoh_rmw_service_client_data as data
import zenoh_rmw_token_exam as token
import zenoh_wire
from harness import ROOT

ITEM = ROOT / ".tasks" / "items" / "zenoh-rmw-caller.zt"

KIND = "caller"
ID_REQUEST = 0x1C
ID_RESPONSE = 0x1B
ID_RESPONSE_FINAL = 0x1A
EXT_QOS = 0x21
QOS_QUERY = 0x0D
EXT_RESPONDER = 0x43
EXT_ATTACHMENT = 0x43
TARGET_ALL_COMPLETE = 2
CONSOLIDATION_NONE = 1
INITIAL_SN = data.CALLER_INITIAL_SN
# The batches written before the call: the two tokens. The call follows them.
DECLARED = ("declare-node-token", "declare-client-token")
CALL_SN = INITIAL_SN + len(DECLARED)
STEPS = ("init-syn", "open-syn", *DECLARED, "call")

# (label, class). The first five are refused by the decoder or by the session on a batch the exam builds
# (`refused_batches`), and the Rust test prints its bytes, so the judge compares the input and not only the label. The last
# three are refused by a call and have no batch.
REFUSALS = (
    ("default-session-refuses-a-reply-with-an-attachment", "unsupported-message"),
    ("client-session-refuses-a-reply-to-no-call", "unexpected-message"),
    ("client-session-refuses-a-reply-to-another-call", "unexpected-message"),
    ("client-session-refuses-a-reply-with-another-sequence", "unexpected-message"),
    ("client-session-refuses-a-short-attachment", "malformed-message"),
    ("call-with-no-client-role", "invalid-config"),
    ("call-while-one-is-outstanding", "request-limit"),
    ("call-beyond-the-peer-batch", "encode"),
)
WIRE_REFUSALS = len(REFUSALS) - 3


class CallerExamError(Exception):
    pass


def _need(condition: bool, message: str) -> None:
    if not condition:
        raise CallerExamError(message)


def hexed(raw: bytes) -> str:
    return raw.hex() if raw else "-"


def _leb(raw: bytes, at: int) -> tuple[int, int]:
    try:
        return zenoh_wire.read_leb128(raw, at)
    except Exception as error:  # a malformed capture is the exam's refusal, not a crash
        raise CallerExamError(f"a captured LEB128 that does not parse: {error}") from error


# ------------------------------------------------------------------------------------------ the captured bytes


def parse_call(batch: bytes) -> dict:
    """The call FRAME the caller wrote: its sequence number, request id, body and the parts of its attachment."""
    _need(bool(batch) and batch[0] == zenoh_wire.ID_FRAME | zenoh_wire.FLAG_R, "a call batch that is not a reliable FRAME")
    sn, at = _leb(batch, 1)
    _need(batch[at] == ID_REQUEST | zenoh_wire.FLAG_N | zenoh_wire.FLAG_M | zenoh_wire.FLAG_Z, "a call that is not a named REQUEST with extensions")
    request_id, at = _leb(batch, at + 1)
    alias, at = _leb(batch, at)
    length, at = _leb(batch, at)
    key = batch[at : at + length].decode()
    at += length
    marker = bytes([0xC3])
    body_at = batch.index(marker, at)
    size, after = _leb(batch, body_at + 1)
    body = batch[after : after + size]
    attachment_at = after + size
    _need(batch[attachment_at : attachment_at + 2] == bytes([0x45, 0x21]), "a call whose attachment does not follow the body")
    attachment = batch[attachment_at + 2 :]
    _need(len(attachment) == zenoh_wire.ATTACHMENT_BYTES, "a call whose attachment is not 33 bytes")
    return {
        "sn": sn,
        "id": request_id,
        "alias": alias,
        "key": key,
        "body": body,
        "attachment": attachment,
        "sequence": int.from_bytes(attachment[:8], "little", signed=True),
        "timestamp": int.from_bytes(attachment[8:16], "little", signed=True),
        "gid": attachment[17:],
    }


def build_call(sn: int, request_id: int, key: str, sequence: int, timestamp: int, gid: bytes, body: bytes) -> bytes:
    """The call FRAME in the form the stock server accepted: a named REQUEST under the sender's mapping."""
    attachment = zenoh_wire.attachment(sequence, timestamp, gid)
    out = zenoh_wire.ID_FRAME | zenoh_wire.FLAG_R
    head = bytes([out]) + zenoh_wire.leb128(sn)
    head += bytes([ID_REQUEST | zenoh_wire.FLAG_N | zenoh_wire.FLAG_M | zenoh_wire.FLAG_Z]) + zenoh_wire.leb128(request_id) + zenoh_wire.leb128(0)
    head += zenoh_wire.prefixed(key.encode())
    head += bytes([EXT_QOS | 0x80, QOS_QUERY, 0xB4]) + zenoh_wire.leb128(TARGET_ALL_COMPLETE)
    head += bytes([0x26]) + zenoh_wire.leb128(data.TIMEOUT_MS)
    head += bytes([0x03 | 0x20 | 0x80, CONSOLIDATION_NONE])
    head += bytes([0xC3]) + zenoh_wire.prefixed(body) + bytes([0x45]) + zenoh_wire.prefixed(attachment)
    return head


def parse_reply(batch: bytes) -> dict:
    """The reply FRAME the router forwarded: a RESPONSE whose put carries an attachment, then a RESPONSE_FINAL."""
    _need(bool(batch) and batch[0] == zenoh_wire.ID_FRAME | zenoh_wire.FLAG_R, "a reply batch that is not a reliable FRAME")
    sn, at = _leb(batch, 1)
    _need(batch[at] == ID_RESPONSE | zenoh_wire.FLAG_N | zenoh_wire.FLAG_M | zenoh_wire.FLAG_Z, "a reply that is not a named RESPONSE with extensions")
    request_id, at = _leb(batch, at + 1)
    _need(batch[at] == 0, "a reply under a key alias")
    length, at = _leb(batch, at + 1)
    key = batch[at : at + length].decode()
    at += length
    _need(batch[at : at + 2] == bytes([EXT_QOS | 0x80, QOS_QUERY]), "a reply with no QoS extension")
    at += 2
    _need(batch[at] == EXT_RESPONDER, "a reply with no responder extension")
    size, at = _leb(batch, at + 1)
    responder = batch[at : at + size]
    at += size
    _need(batch[at : at + 4] == bytes([0x04, 0x81, EXT_ATTACHMENT, 0x21]), "a reply whose put does not carry an attachment")
    attachment = batch[at + 4 : at + 4 + zenoh_wire.ATTACHMENT_BYTES]
    at += 4 + zenoh_wire.ATTACHMENT_BYTES
    size, at = _leb(batch, at)
    payload = batch[at : at + size]
    at += size
    _need(at < len(batch) and batch[at] == ID_RESPONSE_FINAL | zenoh_wire.FLAG_Z, "a reply with no RESPONSE_FINAL")
    final_id, at = _leb(batch, at + 1)
    _need(batch[at : at + 2] == bytes([EXT_QOS, QOS_QUERY]) and at + 2 == len(batch), "bytes after the RESPONSE_FINAL's QoS extension")
    _need(final_id == request_id, "a RESPONSE_FINAL that ends another request")
    return {
        "sn": sn,
        "id": request_id,
        "key": key,
        "responder": responder,
        "attachment": attachment,
        "sequence": int.from_bytes(attachment[:8], "little", signed=True),
        "payload": payload,
    }


def build_reply(sn: int, request_id: int, key: str, responder: bytes, attachment: bytes, payload: bytes, final_id: int | None = None) -> bytes:
    out = bytes([zenoh_wire.ID_FRAME | zenoh_wire.FLAG_R]) + zenoh_wire.leb128(sn)
    out += bytes([ID_RESPONSE | zenoh_wire.FLAG_N | zenoh_wire.FLAG_M | zenoh_wire.FLAG_Z]) + zenoh_wire.leb128(request_id) + bytes([0])
    out += zenoh_wire.prefixed(key.encode())
    out += bytes([EXT_QOS | 0x80, QOS_QUERY, EXT_RESPONDER]) + zenoh_wire.prefixed(responder)
    out += bytes([0x04, 0x81, EXT_ATTACHMENT]) + zenoh_wire.prefixed(attachment) + zenoh_wire.prefixed(payload)
    out += bytes([ID_RESPONSE_FINAL | zenoh_wire.FLAG_Z]) + zenoh_wire.leb128(request_id if final_id is None else final_id) + bytes([EXT_QOS, QOS_QUERY])
    return out


def check_runs() -> None:
    """What the captures say, so the transcript is about the router and the stock server and not about the exam's bytes."""
    _need(len(data.RUNS) == 3, f"{len(data.RUNS)} router runs, the item says 3")
    ids = []
    for name, syn, ack, open_ack, call, reply in data.RUNS:
        sent, got, done, written, forwarded = (bytes.fromhex(item) for item in (syn, ack, open_ack, call, reply))
        _need(sent == link.client_syn() or sent == zenoh_wire.init_as(zenoh_wire.WHATAMI_CLIENT, data.CALLER_ZID, data.CALLER_BATCH), f"{name}: the INIT_SYN is not the client form")
        _need(got[2] & 3 == 0, f"{name}: the router did not announce whatami 0")
        _need(done[0] & 0x1F == 0x02 and done[0] & 0x20 != 0, f"{name}: the last handshake batch is not an OPEN_ACK")
        parsed = parse_call(written)
        _need(parsed["sn"] == CALL_SN, f"{name}: the call is not the frame after the two tokens")
        _need(parsed["key"] == data.SERVICE_KEY, f"{name}: the call is not under the service key")
        _need(parsed["body"][5:21] == data.FIRST_ARGUMENT.to_bytes(8, "little") + data.SECOND_ARGUMENT.to_bytes(8, "little"), f"{name}: the body does not hold a = 2 and b = 3")
        rebuilt = build_call(parsed["sn"], parsed["id"], parsed["key"], parsed["sequence"], parsed["timestamp"], parsed["gid"], parsed["body"])
        _need(rebuilt == written, f"{name}: the call the exam builds is not the call the stock server accepted")
        reply_fields = parse_reply(forwarded)
        _need(reply_fields["id"] == parsed["id"], f"{name}: the reply does not repeat the request id")
        _need(reply_fields["sequence"] == parsed["sequence"], f"{name}: the reply does not repeat the attachment's sequence number")
        _need(reply_fields["key"] == data.SERVICE_KEY, f"{name}: the reply is not under the service key")
        _need(reply_fields["payload"] == bytes([0, 1, 0, 0]) + data.RESULT.to_bytes(8, "little"), f"{name}: the payload is not the sum 5")
        rebuilt_reply = build_reply(reply_fields["sn"], reply_fields["id"], reply_fields["key"], reply_fields["responder"], reply_fields["attachment"], reply_fields["payload"])
        _need(rebuilt_reply == forwarded, f"{name}: the reply the exam builds is not the reply the router forwarded")
        ids.append((parsed["id"], parsed["sequence"]))
    _need(data.RUNS[0][2] != data.RUNS[1][2], "the two runs carry the same cookie")
    _need(len(set(ids)) == 2 and ids[0] == ids[1] and ids[2] != ids[0], f"the runs' ids and sequence numbers are {ids}, the item needs one repeated pair and one other")
    _need(ids[2][0] != ids[2][1], "the third run's id equals its sequence number, so a reply that repeats one for the other passes")


# ---------------------------------------------------------------------------------------- the bytes it writes


def token_frame(number: int, ident: int) -> bytes:
    return zenoh_wire.frame(INITIAL_SN + number, token.declare_bytes(ident, entity.keys()[ident]))


def written(step: str, ack_hex: str, call_hex: str) -> bytes:
    if step == "init-syn":
        return link.client_syn()
    if step == "open-syn":
        return link.open_syn(bytes.fromhex(ack_hex))
    if step == "declare-node-token":
        return token_frame(0, entity.NODE_ID)
    if step == "declare-client-token":
        return token_frame(1, entity.CLIENT_ID)
    if step == "call":
        parsed = parse_call(bytes.fromhex(call_hex))
        return build_call(CALL_SN, parsed["id"], data.SERVICE_KEY, parsed["sequence"], parsed["timestamp"], parsed["gid"], parsed["body"])
    raise CallerExamError(f"no step named {step}")


def refused_batches() -> tuple[tuple[str, str, bytes], ...]:
    """(label, class, batch) for the five refusals fed bytes. Each batch keeps every part the check it names needs and
    breaks only that part, so no other check can refuse it first. The first call of the first run is the call in flight
    for the refusals that need one."""
    reply = parse_reply(bytes.fromhex(data.RUNS[0][5]))
    args = (reply["sn"], reply["id"], reply["key"], reply["responder"])
    other_attachment = (reply["sequence"] + 1).to_bytes(8, "little", signed=True) + reply["attachment"][8:]
    return (
        ("default-session-refuses-a-reply-with-an-attachment", "unsupported-message", bytes.fromhex(data.RUNS[0][5])),
        ("client-session-refuses-a-reply-to-no-call", "unexpected-message", bytes.fromhex(data.RUNS[0][5])),
        ("client-session-refuses-a-reply-to-another-call", "unexpected-message", build_reply(reply["sn"], reply["id"] + 1, reply["key"], reply["responder"], reply["attachment"], reply["payload"])),
        ("client-session-refuses-a-reply-with-another-sequence", "unexpected-message", build_reply(*args, other_attachment, reply["payload"])),
        ("client-session-refuses-a-short-attachment", "malformed-message", build_reply(*args, reply["attachment"][:-1], reply["payload"])),
    )


# -------------------------------------------------------------------------------------------- the transcript


def good_lines() -> list[str]:
    check_runs()
    lines: list[str] = []
    for name, _syn, ack, open_ack, call, reply in data.RUNS:
        lines.append(f"{KIND} fed {name} {ack} {open_ack} {reply}")
        for step in STEPS:
            lines.append(f"{KIND} sent {name} {step} {hexed(written(step, ack, call))}")
        parsed = parse_call(bytes.fromhex(call))
        fields = parse_reply(bytes.fromhex(reply))
        lines.append(f"{KIND} reply {name} id={fields['id']} sequence={fields['sequence']} payload={fields['payload'].hex()}")
        lines.append(f"{KIND} finished {name} id={parsed['id']}")
        lines.append(f"{KIND} ok {name}")
    batches = {label: batch for label, _cls, batch in refused_batches()}
    for refused, cls in REFUSALS:
        lines.append(f"{KIND} refused {refused} {cls} {hexed(batches.get(refused, b''))}")
    return lines


def judge(lines: list[str]) -> tuple[int, int]:
    """The printed transcript must equal the one built here, line for line. Returns (cases, refusals)."""
    wanted = good_lines()
    for line in lines:
        _need(line.startswith(f"{KIND} "), f"{KIND}: a record that is not a caller exam line: {line!r}")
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
    name, syn, ack, open_ack, call, reply = saved[0]

    def with_run(index: int, **changes) -> tuple:
        fields = dict(zip(("name", "syn", "ack", "open_ack", "call", "reply"), saved[index], strict=True))
        fields.update(changes)
        out = list(saved)
        out[index] = tuple(fields[key] for key in ("name", "syn", "ack", "open_ack", "call", "reply"))
        return tuple(out)

    def flip(raw: str, at: int, value: int) -> str:
        buf = bytes.fromhex(raw)
        return (buf[:at] + bytes([value]) + buf[at + 1 :]).hex()

    parsed_reply = parse_reply(bytes.fromhex(reply))
    cases = [
        ("a reply that repeats another request id", with_run(0, reply=build_reply(parsed_reply["sn"], parsed_reply["id"] + 1, parsed_reply["key"], parsed_reply["responder"], parsed_reply["attachment"], parsed_reply["payload"]).hex()), "request id|ends another"),
        ("a reply that repeats another sequence number", with_run(0, reply=build_reply(parsed_reply["sn"], parsed_reply["id"], parsed_reply["key"], parsed_reply["responder"], (9).to_bytes(8, "little") + parsed_reply["attachment"][8:], parsed_reply["payload"]).hex()), "sequence number"),
        ("a reply with another sum", with_run(0, reply=build_reply(parsed_reply["sn"], parsed_reply["id"], parsed_reply["key"], parsed_reply["responder"], parsed_reply["attachment"], bytes([0, 1, 0, 0, 6, 0, 0, 0, 0, 0, 0, 0])).hex()), "sum 5"),
        ("a reply whose put has no attachment", with_run(0, reply=flip(reply, bytes.fromhex(reply).index(bytes([0x04, 0x81, EXT_ATTACHMENT, 0x21])) + 1, 0x01)), "carry an attachment"),
        ("a reply with no RESPONSE_FINAL", with_run(0, reply=reply[: -len("9a01210d")]), "RESPONSE_FINAL"),
        ("a call with another target", with_run(0, call=flip(call, bytes.fromhex(call).index(bytes([0xB4, 0x02])) + 1, 1)), "accepted"),
        ("a call with a short attachment", with_run(0, call=call[:-2]), "33 bytes|does not parse"),
        ("a call that skips a sequence number", with_run(0, call=flip(call, 1, bytes.fromhex(call)[1] ^ 1)), "after the two tokens"),
        ("a call under another key", with_run(0, call=call.replace(data.SERVICE_KEY.encode().hex(), data.SERVICE_KEY.replace("add_two", "add_too").encode().hex(), 1)), "service key"),
        ("a call whose body holds other arguments", with_run(0, call=flip(call, bytes.fromhex(call).index(bytes([0x00, 0x00, 0x01, 0x00, 0x00, 0x02])) + 5, 9)), "a = 2 and b = 3|accepted"),
        ("one run only", saved[:1], "the item says 3"),
        ("the same run three times", (saved[0], saved[0], saved[0]), "the same cookie"),
        ("three runs with one id and sequence pair", (saved[0], saved[1], saved[1]), "repeated pair|one other"),
        ("a caller INIT_SYN written as a peer", with_run(0, syn=zenoh_wire.init(data.CALLER_ZID, batch=data.CALLER_BATCH).hex()), "not the client form"),
        ("a router that announced whatami 1", with_run(0, ack=flip(ack, 2, bytes.fromhex(ack)[2] & ~3 | 1)), "whatami 0"),
        ("a last handshake batch that is not an OPEN_ACK", with_run(0, open_ack=flip(open_ack, 0, 0x01)), "OPEN_ACK"),
    ]
    refused = 0
    try:
        for label, runs, reason in cases:
            data.RUNS = tuple(runs)
            try:
                check_runs()
            except (CallerExamError, IndexError, ValueError) as error:
                _need(isinstance(error, CallerExamError) and re.search(reason, str(error)) is not None, f"control: {label} was refused for another reason: {error!r}")
                refused += 1
                continue
            raise CallerExamError(f"control: the reference check accepted {label}")
    finally:
        data.RUNS = saved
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
        for kind in ("fed", "sent", "reply", "finished", "ok", "refused")
    }
    out: list[tuple[str, list[str]]] = [
        ("an empty transcript", []),
        ("a line that is not a caller exam line", [*good, "service ok service-1"]),
        ("a line repeated", [*good, good[0]]),
        ("a line with a doubled space", [good[1].replace(" ", "  ", 1), *good[:1], *good[2:]]),
        ("a line with trailing space", [good[1] + " ", *good[:1], *good[2:]]),
        ("the first two lines swapped", swapped(0, 1)),
        ("the first and last lines swapped", swapped(0, len(good) - 1)),
        ("two sent lines swapped", swapped(kinds["sent"][0], kinds["sent"][1])),
        ("the reply moved ahead of the call", swapped(kinds["sent"][4], kinds["reply"][0])),
        ("the first two refusals swapped", swapped(kinds["refused"][0], kinds["refused"][1])),
        ("a refusal moved ahead of the runs", swapped(kinds["fed"][0], kinds["refused"][0])),
    ]
    for index, line in enumerate(good):
        out.append((f"line {index} missing ({line[:44]})", [*good[:index], *good[index + 1 :]]))
    for kind in ("fed", "sent", "reply"):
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
    call_lines = [i for i in kinds["sent"] if good[i].split(" ")[3] == "call"]
    out.append(("a call without the target extension", replaced(call_lines[0], good[call_lines[0]].replace("b402", "", 1))))
    out.append(("a call with no attachment", replaced(call_lines[0], good[call_lines[0]][: good[call_lines[0]].rindex("4521")])))
    out.append(("a call at another sequence number", replaced(call_lines[0], good[call_lines[0]].replace("2509", "250a", 1))))
    out.append(("a client token declared as a server token", replaced(kinds["sent"][3], good[kinds["sent"][3]].replace("2f53432f", "2f53532f", 1))))
    third = [i for i in kinds["reply"] if good[i].split(" ")[2] == data.RUNS[2][0]][0]
    first = kinds["reply"][0]
    out.append(("the third call's reply reported with the first call's id", replaced(third, good[third].replace("id=7", "id=1", 1))))
    out.append(("the third call's reply reported with the first call's sequence number", replaced(third, good[third].replace("sequence=41", "sequence=1", 1))))
    out.append(("a reply reported with another payload", replaced(first, good[first].replace("05000000", "06000000", 1))))
    out.append(("a reply reported with the id as the sequence number", replaced(third, good[third].replace("id=7 sequence=41", "id=41 sequence=7", 1))))
    out.append(("a call that never finished", [line for line in good if not line.startswith(f"{KIND} finished ")]))
    out.append(("a call that finished under another id", replaced(kinds["finished"][2], good[kinds["finished"][2]].replace("id=7", "id=1", 1))))
    for index in kinds["refused"][:WIRE_REFUSALS]:
        fields = good[index].split(" ")
        out.append((f"the {fields[2]} refusal with no class and no input bytes", [*good[:index], " ".join([*fields[:3], "-"]), *good[index + 1 :]]))
    to_no_call = next(i for i in kinds["refused"] if " client-session-refuses-a-reply-to-no-call " in good[i])
    out.append(("the no-call refusal fed a reply to another call", replaced(to_no_call, good[to_no_call].rsplit(" ", 1)[0] + " " + refused_batches()[2][2].hex())))
    out.append(("the no-call refusal with its bytes dropped", replaced(to_no_call, good[to_no_call].rsplit(" ", 1)[0] + " -")))
    return out


def transcript_controls() -> int:
    good = good_lines()
    cases, refusals = judge(good)
    _need((cases, refusals) == (PINNED_CASES - PINNED_REFUSALS, PINNED_REFUSALS), f"{KIND}: the honest transcript is {cases} cases and {refusals} refusals")
    refused = 0
    for label, lines in transcript_mutations():
        if lines == good:
            raise CallerExamError(f"control: {label} did not change the transcript")
        try:
            judge(lines)
        except CallerExamError:
            refused += 1
            continue
        raise CallerExamError(f"control: the caller judge accepted {label}")
    return refused


def all_controls() -> int:
    return transcript_controls() + reference_controls()


# What the item fixes, held here as well so the gate stays correct after the item is closed and moved to
# .tasks/terminal. While the item is open its stored predicates are compared with these. Both are exact.
PINNED_CASES = 35
PINNED_REFUSALS = len(REFUSALS)
PINNED_CONTROLS = 99


def item_pins() -> tuple[int, int]:
    """The case and control counts the item's acceptances fix, or (0, 0) when the item is not in `.tasks/items`."""
    if not ITEM.is_file():
        return 0, 0
    text = ITEM.read_text(encoding="utf-8")
    cases = re.search(r'h\.count "casesObserved" (\d+)', text)
    controls = re.search(r'h\.count "negativeControlsRefused" (\d+)', text)
    return (int(cases.group(1)) if cases else 0, int(controls.group(1)) if controls else 0)
