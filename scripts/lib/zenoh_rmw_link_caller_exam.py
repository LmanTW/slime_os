"""Judge a client-role link that calls a ROS service, from what the Rust test prints.

The session calls a service (`zenoh-rmw-caller`) and a link serves one (`zenoh-rmw-service-link`), and no link makes a call, so
no owner of a link can call a service. This exam judges the call that changes that: a link with the client role queues the
call, and the owner reads the reply from the session after a pump, as it reads a call it serves. The link raises no notice for a
reply, so `Notice` gains no variant.

The Rust tests under `zenoh_link::caller_tests` drive a client-role link through the handshake of the three runs of
`zenoh_rmw_service_client_data`, which `rmw_zenohd` wrote while a host script called the service of a stock
`add_two_ints_server`, through a scripted byte stream, fed in two ways. The link declares the tokens of the node and of its
service client, calls the service, and takes the reply the router forwarded. They print one `[zenoh-exam] linkcaller ...`
line for each thing they did. This module builds the whole transcript from the captured bytes and the caller exam's builders,
and the Rust must print it, line for line:

* the bytes the link wrote: the client INIT_SYN, the OPEN_SYN that echoes the router's cookie, the tokens of the node and of its
  service client, and the call, each behind its stream length, and equal to the call the stock server accepted;
* what the session held of the reply after the link pumped it: the request id, the sequence number and the payload, and that the
  call had finished, with the count of notices the link raised, which is none;
* eight refusals, each with the class it is refused as, the stream it left untouched, and what it left behind.

The router and the stock server are not in this exam. The captures are the three runs the caller exam holds. Like the other
judges, this one is trusted only after it refuses a mutation of an honest transcript.
"""

from __future__ import annotations

import re

import zenoh_rmw_caller_exam as caller
import zenoh_wire
from harness import ROOT

ITEM = ROOT / ".tasks" / "items" / "zenoh-rmw-link-caller.zt"

KIND = "linkcaller"
MODES = ("whole", "bytewise")
data = caller.data

# (label, class). Each is refused before the link writes a byte of its own.
REFUSALS = (
    ("call-with-no-client-role", "invalid-config"),
    ("call-before-the-session-is-open", "not-open"),
    ("call-while-one-is-outstanding", "request-limit"),
    ("call-while-the-send-slot-is-busy", "send-busy"),
    ("call-beyond-the-peer-batch", "encode"),
    ("reply-to-no-call", "unexpected-message"),
    ("reply-with-another-sequence", "unexpected-message"),
    ("reply-over-the-payload-bound", "over-bound"),
)
BUSY = "call-while-the-send-slot-is-busy"
# The refusals after which the stream is shown to have taken no byte of the refusal's own.
UNTOUCHED = (
    "call-with-no-client-role",
    "call-before-the-session-is-open",
    "call-while-one-is-outstanding",
    "call-beyond-the-peer-batch",
)
# The refusals after which the same call is queued once the cause is gone.
RETRIED = ("call-before-the-session-is-open", "call-while-the-send-slot-is-busy", "call-beyond-the-peer-batch")
# Where each retry lands, and what it carries: (sequence number of the frame, whether the body is the call's own). The first two
# retry the same call the refusal turned away. The third cannot: a peer's batch is fixed at the handshake, so the cause never goes,
# and the retry is a call whose body is empty, which fits.
RETRY_AT = {
    "call-before-the-session-is-open": (7, True),
    "call-while-the-send-slot-is-busy": (8, True),
    "call-beyond-the-peer-batch": (7, False),
}
# The refusals made on a reply the router sent: the session refuses it, and a refusal of a received batch closes the link.
CLOSES = ("reply-to-no-call", "reply-with-another-sequence", "reply-over-the-payload-bound")
# The payload bound the session keeps, and a payload one byte over it.
REPLY_BOUND = 32
# A second call in the same session, derived from the first run: another request id and sequence number, and a reply whose sum is
# 6 and not 5, so a payload left over from the first reply is told from the second. No capture holds two calls in one session.
SECOND_ID = 7
SECOND_SEQUENCE = 41
SECOND_PAYLOAD = bytes([0, 1, 0, 0]) + (6).to_bytes(8, "little")
# The notices the owner drains before the reply: the handshake completing is the only one the link raises, since a call raises none
# and a token raises none for its own side. A test that drains nothing prints 0, and one that drains a notice for the call prints more.
DRAINED_BEFORE_REPLY = 1


class LinkCallerExamError(Exception):
    pass


def _need(condition: bool, message: str) -> None:
    if not condition:
        raise LinkCallerExamError(message)


def hexed(data_bytes: bytes) -> str:
    return data_bytes.hex() if data_bytes else "-"


def framed(batch: bytes) -> bytes:
    return zenoh_wire.stream(batch)


def check_runs() -> None:
    try:
        caller.check_runs()
    except caller.CallerExamError as error:
        raise LinkCallerExamError(str(error)) from error


def written_bytes(ack_hex: str, call_hex: str) -> bytes:
    """Everything the link wrote: the handshake, the two tokens and the call, behind stream lengths."""
    return b"".join(framed(caller.written(step, ack_hex, call_hex)) for step in caller.STEPS)


def reply_line(reply_hex: str) -> str:
    fields = caller.parse_reply(bytes.fromhex(reply_hex))
    return f"id={fields['id']} sequence={fields['sequence']} payload={fields['payload'].hex()}"


def oversized_reply() -> bytes:
    """The first run's reply with a payload one byte over the bound the session keeps, under the call's own id and sequence number."""
    fields = caller.parse_reply(bytes.fromhex(data.RUNS[0][5]))
    return caller.build_reply(fields["sn"], fields["id"], fields["key"], fields["responder"], fields["attachment"], bytes(REPLY_BOUND + 1))


def other_sequence_reply() -> bytes:
    fields = caller.parse_reply(bytes.fromhex(data.RUNS[0][5]))
    other = (fields["sequence"] + 1).to_bytes(8, "little", signed=True) + fields["attachment"][8:]
    return caller.build_reply(fields["sn"], fields["id"], fields["key"], fields["responder"], other, fields["payload"])


def retry_bytes(label: str) -> bytes:
    """The frame the retry writes, behind its stream length: the first run's call at the sequence number the retry lands on, with
    its own body or with none."""
    first = caller.parse_call(bytes.fromhex(data.RUNS[0][4]))
    at, same = RETRY_AT[label]
    body = first["body"] if same else b""
    return framed(caller.build_call(at, first["id"], data.SERVICE_KEY, first["sequence"], first["timestamp"], first["gid"], body))


def second_call_bytes() -> bytes:
    """The second call the link writes, behind its stream length: the first run's call under another id and sequence number, at
    the sequence number after the first call's."""
    first = caller.parse_call(bytes.fromhex(data.RUNS[0][4]))
    return framed(caller.build_call(caller.CALL_SN + 1, SECOND_ID, data.SERVICE_KEY, SECOND_SEQUENCE, first["timestamp"], first["gid"], first["body"]))


def second_reply() -> bytes:
    """The router's reply to that call: the first run's reply under the second call's id and sequence number, at the sequence number
    after the first reply's."""
    fields = caller.parse_reply(bytes.fromhex(data.RUNS[0][5]))
    attachment = SECOND_SEQUENCE.to_bytes(8, "little", signed=True) + fields["attachment"][8:]
    return caller.build_reply(fields["sn"] + 1, SECOND_ID, fields["key"], fields["responder"], attachment, SECOND_PAYLOAD)


def refused_replies() -> tuple[tuple[str, str, bytes], ...]:
    """(label, class, batch) for the three refusals made on a reply the router sent."""
    first = bytes.fromhex(data.RUNS[0][5])
    return (
        ("reply-to-no-call", "unexpected-message", first),
        ("reply-with-another-sequence", "unexpected-message", other_sequence_reply()),
        ("reply-over-the-payload-bound", "over-bound", oversized_reply()),
    )


# -------------------------------------------------------------------------------------------- the transcript


def good_lines() -> list[str]:
    check_runs()
    lines: list[str] = []
    for name, _syn, ack, open_ack, call, reply in data.RUNS:
        lines.append(f"{KIND} fed {name} {ack} {open_ack} {reply}")
        for mode in MODES:
            lines.append(f"{KIND} sent {name} {mode} {hexed(written_bytes(ack, call))}")
            lines.append(f"{KIND} reply {name} {mode} {reply_line(reply)}")
            lines.append(f"{KIND} notices {name} {mode} drained-before-reply={DRAINED_BEFORE_REPLY} after-reply=0")
            lines.append(f"{KIND} finished {name} {mode} request=none")
            lines.append(f"{KIND} ok {name}-{mode}")
    lines.append(f"{KIND} second derived from={data.RUNS[0][0]} id={SECOND_ID} sequence={SECOND_SEQUENCE} sum=6")
    lines.append(f"{KIND} second sent wrote={hexed(second_call_bytes())}")
    lines.append("linkcaller second cleared reply=none sequence=none")
    lines.append(f"{KIND} second reply id={SECOND_ID} sequence={SECOND_SEQUENCE} payload={SECOND_PAYLOAD.hex()}")
    batches = {label: batch for label, _cls, batch in refused_replies()}
    for refused, cls in REFUSALS:
        lines.append(f"{KIND} refused {refused} {cls} {hexed(batches.get(refused, b''))}")
        if refused in UNTOUCHED:
            lines.append(f"{KIND} untouched {refused} wrote=none")
        if refused == BUSY:
            lines.append(f"{KIND} untouched {refused} wrote={hexed(busy_filler())}")
        if refused in RETRIED:
            lines.append(f"{KIND} retried {refused} retry=queued wrote={hexed(retry_bytes(refused))}")
        if refused in CLOSES:
            lines.append(f"{KIND} closed {refused} link=closed reply=none sequence=none")
    return lines


def busy_filler() -> bytes:
    """The batch the busy refusal left waiting in the send slot: the node token, behind its stream length."""
    return framed(zenoh_wire.frame(caller.INITIAL_SN, caller.token_frame(0, caller.entity.NODE_ID)[len(zenoh_wire.frame(caller.INITIAL_SN)) :]))


def judge(lines: list[str]) -> tuple[int, int]:
    """The printed transcript must equal the one built here, line for line. Returns (cases, refusals)."""
    wanted = good_lines()
    for line in lines:
        _need(line.startswith(f"{KIND} "), f"{KIND}: a record that is not a link caller exam line: {line!r}")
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
    """The capture controls of the caller exam, which this exam builds on. The link's bytes have transcript controls only."""
    try:
        return caller.reference_controls()
    except caller.CallerExamError as error:
        raise LinkCallerExamError(f"control: the capture controls failed: {error}") from error


def transcript_mutations() -> list[tuple[str, list[str]]]:
    good = good_lines()

    def swapped(first: int, second: int) -> list[str]:
        out = list(good)
        out[first], out[second] = out[second], out[first]
        return out

    def replaced(index: int, text: str) -> list[str]:
        return [text if i == index else line for i, line in enumerate(good)]

    kinds = {kind: [i for i, line in enumerate(good) if line.startswith(f"{KIND} {kind} ")] for kind in ("fed", "sent", "reply", "notices", "finished", "ok", "second", "refused", "untouched", "retried", "closed")}
    out: list[tuple[str, list[str]]] = [
        ("an empty transcript", []),
        ("a line that is not a link caller exam line", [*good, "caller ok client-1"]),
        ("a line repeated", [*good, good[0]]),
        ("a line with a doubled space", [good[1].replace(" ", "  ", 1), good[0], *good[2:]]),
        ("a line with trailing space", [good[1] + " ", good[0], *good[2:]]),
        ("the first two lines swapped", swapped(0, 1)),
        ("the first and last lines swapped", swapped(0, len(good) - 1)),
        ("two modes of one run swapped", swapped(kinds["sent"][0], kinds["sent"][1])),
        ("the reply moved ahead of the call", swapped(kinds["sent"][0], kinds["reply"][0])),
        ("the first two refusals swapped", swapped(kinds["refused"][0], kinds["refused"][1])),
        ("a refusal moved ahead of the runs", swapped(kinds["fed"][0], kinds["refused"][0])),
    ]
    for index, line in enumerate(good):
        out.append((f"line {index} missing ({line[:44]})", [*good[:index], *good[index + 1 :]]))
    for kind in ("fed", "sent", "reply", "second"):
        for index in kinds[kind]:
            fields = good[index].split(" ")
            last = fields[-1]
            changed = last[:-1] + ("0" if last[-1] != "0" else "1")
            out.append((f"{kind} line {index} with a changed last field", [*good[:index], " ".join([*fields[:-1], changed]), *good[index + 1 :]]))
    classes = sorted({line.split(" ")[3] for line in good if line.startswith(f"{KIND} refused ")})
    for cls in classes:
        index = next(i for i in kinds["refused"] if good[i].split(" ")[3] == cls)
        other = next(c for c in classes if c != cls)
        out.append((f"the {good[index].split(' ')[2]} refusal reported as {other}", replaced(index, good[index].replace(f" {cls}", f" {other}", 1))))

    none_lines = [i for i in kinds["untouched"] if good[i].endswith("wrote=none")]
    busy_line = next(i for i in kinds["untouched"] if f" {BUSY} " in good[i])
    second_derived = next(i for i in kinds["second"] if good[i].startswith(f"{KIND} second derived "))
    second_sent = next(i for i in kinds["second"] if good[i].startswith(f"{KIND} second sent "))
    second_cleared = next(i for i in kinds["second"] if good[i].startswith(f"{KIND} second cleared "))
    second_reply_line = next(i for i in kinds["second"] if good[i].startswith(f"{KIND} second reply "))
    retry_before_open = next(i for i in kinds["retried"] if " call-before-the-session-is-open " in good[i])
    retry_busy = next(i for i in kinds["retried"] if f" {BUSY} " in good[i])
    retry_small = next(i for i in kinds["retried"] if " call-beyond-the-peer-batch " in good[i])
    first_call_fields = caller.parse_call(bytes.fromhex(data.RUNS[0][4]))
    own_body_retry = framed(caller.build_call(7, first_call_fields["id"], data.SERVICE_KEY, first_call_fields["sequence"], first_call_fields["timestamp"], first_call_fields["gid"], first_call_fields["body"]))
    first_ack, first_call = data.RUNS[0][2], data.RUNS[0][4]
    sent = hexed(written_bytes(first_ack, first_call))
    sent_line = kinds["sent"][0]
    node = framed(caller.written("declare-node-token", first_ack, first_call)).hex()
    client = framed(caller.written("declare-client-token", first_ack, first_call)).hex()
    call = framed(caller.written("call", first_ack, first_call)).hex()

    def sent_with(change) -> list[str]:
        return replaced(sent_line, good[sent_line].replace(sent, change(sent), 1))

    reply_line_index = kinds["reply"][0]
    third_reply = next(i for i in kinds["reply"] if f" {data.RUNS[2][0]} " in good[i])
    out += [
        ("a call without the target extension", sent_with(lambda s: s.replace(call, call.replace("b402", "", 1), 1))),
        ("a call with no attachment", sent_with(lambda s: s.replace(call, call[: call.rindex("4521")], 1))),
        ("a call written before the tokens", sent_with(lambda s: s.replace(node + client + call, call + node + client, 1))),
        ("the client token written before the node token", sent_with(lambda s: s.replace(node + client, client + node, 1))),
        ("a client token declared as a server token", sent_with(lambda s: s.replace(client, client.replace("2f53432f", "2f53532f", 1), 1))),
        ("a call at the sequence number of the last token", sent_with(lambda s: s.replace(call, call.replace(f"25{caller.CALL_SN:02x}", f"25{caller.CALL_SN - 1:02x}", 1), 1))),
        ("a reply reported with another id", replaced(reply_line_index, good[reply_line_index].replace("id=1", "id=2", 1))),
        ("the third reply reported with the first call's id", replaced(third_reply, good[third_reply].replace("id=7", "id=1", 1))),
        ("the third reply reported with the first call's sequence number", replaced(third_reply, good[third_reply].replace("sequence=41", "sequence=1", 1))),
        ("the third reply reported with the id as the sequence number", replaced(third_reply, good[third_reply].replace("id=7 sequence=41", "id=41 sequence=7", 1))),
        ("a reply reported with another payload", replaced(reply_line_index, good[reply_line_index].replace("05000000", "06000000", 1))),
        ("a reply cut to a shorter payload", replaced(reply_line_index, good[reply_line_index].rsplit("payload=", 1)[0] + "payload=000100000500")),
        ("a refused reply that left a sequence number", replaced(kinds["closed"][1], good[kinds["closed"][1]].replace("sequence=none", "sequence=41", 1))),
        ("an oversized reply that left a sequence number", replaced(kinds["closed"][2], good[kinds["closed"][2]].replace("sequence=none", "sequence=1", 1))),
        ("a reply to no call that left a sequence number", replaced(kinds["closed"][0], good[kinds["closed"][0]].replace("sequence=none", "sequence=1", 1))),
        ("the second call derived from another run", replaced(second_derived, good[second_derived].replace(f"from={data.RUNS[0][0]}", f"from={data.RUNS[1][0]}", 1))),
        ("the second call derived with the first call's numbers", replaced(second_derived, good[second_derived].replace(f"id={SECOND_ID} sequence={SECOND_SEQUENCE}", "id=1 sequence=1", 1))),
        ("a reply taken with no notice drained before it", replaced(kinds["notices"][0], good[kinds["notices"][0]].replace(f"drained-before-reply={DRAINED_BEFORE_REPLY}", "drained-before-reply=0", 1))),
        ("a reply taken after more notices than the handshake", replaced(kinds["notices"][1], good[kinds["notices"][1]].replace(f"drained-before-reply={DRAINED_BEFORE_REPLY}", "drained-before-reply=2", 1))),
        ("a payload left over after the second call", replaced(second_cleared, good[second_cleared].replace("reply=none", "reply=held", 1))),
        ("a sequence number left over after the second call", replaced(second_cleared, good[second_cleared].replace("sequence=none", "sequence=1", 1))),
        ("the second reply reported with the first call's id", replaced(second_reply_line, good[second_reply_line].replace(f"id={SECOND_ID}", "id=1", 1))),
        ("the second reply reported with the first call's sequence number", replaced(second_reply_line, good[second_reply_line].replace(f"sequence={SECOND_SEQUENCE}", "sequence=1", 1))),
        ("the second reply reported with the first reply's payload", replaced(second_reply_line, good[second_reply_line].replace(SECOND_PAYLOAD.hex(), "000100000500000000000000", 1))),
        ("the second call written at the first call's sequence number", replaced(second_sent, good[second_sent].replace("250afc", "2509fc", 1))),
        ("the second call written with the first call's id", replaced(second_sent, good[second_sent].replace("fc0700", "fc0100", 1))),
        ("a link that raised a notice for the reply", replaced(kinds["notices"][0], good[kinds["notices"][0]].replace("after-reply=0", "after-reply=1", 1))),
        ("a link that raised a notice only in bytewise mode", replaced(kinds["notices"][1], good[kinds["notices"][1]].replace("after-reply=0", "after-reply=1", 1))),
        ("a call that stayed outstanding after its reply", replaced(kinds["finished"][0], good[kinds["finished"][0]].replace("request=none", "request=1", 1))),
        ("a refusal that wrote bytes", replaced(none_lines[0], good[none_lines[0]].replace("wrote=none", "wrote=d4", 1))),
        ("the last refusal that wrote bytes", replaced(none_lines[-1], good[none_lines[-1]].replace("wrote=none", "wrote=d4", 1))),
        ("a busy call that left a byte behind the held batch", replaced(busy_line, good[busy_line] + "d4")),
        ("a busy call that took the held batch away", replaced(busy_line, good[busy_line].rsplit("=", 1)[0] + "=-")),
        ("a retry before the session opened that wrote another sequence number", replaced(retry_before_open, good[retry_before_open].replace("2507", "2508", 1))),
        ("a retry before the session opened that lost its attachment", replaced(retry_before_open, good[retry_before_open].rsplit("4521", 1)[0])),
        ("a busy retry that wrote another sequence number", replaced(retry_busy, good[retry_busy].replace("2508", "2507", 1))),
        ("a busy retry that lost its attachment", replaced(retry_busy, good[retry_busy].rsplit("4521", 1)[0])),
        ("a retry beyond the peer batch that wrote the call's own body", replaced(retry_small, good[retry_small].rsplit("wrote=", 1)[0] + "wrote=" + own_body_retry.hex())),
        ("a retry beyond the peer batch that wrote nothing", replaced(retry_small, good[retry_small].rsplit("wrote=", 1)[0] + "wrote=-")),
        ("a call refused before the session opened that kept the request", replaced(kinds["retried"][0], good[kinds["retried"][0]].replace("retry=queued", "retry=request-limit", 1))),
        ("a busy call that kept the request", replaced(kinds["retried"][1], good[kinds["retried"][1]].replace("retry=queued", "retry=request-limit", 1))),
        ("a call beyond the peer batch that kept the request", replaced(kinds["retried"][2], good[kinds["retried"][2]].replace("retry=queued", "retry=request-limit", 1))),
        ("a refused reply that left the link open", replaced(kinds["closed"][0], good[kinds["closed"][0]].replace("link=closed", "link=open", 1))),
        ("an oversized reply that left the link open", replaced(kinds["closed"][2], good[kinds["closed"][2]].replace("link=closed", "link=open", 1))),
        ("an oversized reply that handed the owner a payload", replaced(kinds["closed"][2], good[kinds["closed"][2]].replace("reply=none", "reply=cut", 1))),
        ("a reply with another sequence that handed the owner a payload", replaced(kinds["closed"][1], good[kinds["closed"][1]].replace("reply=none", "reply=held", 1))),
        ("the no-call refusal fed the oversized reply", replaced(kinds["refused"][5], good[kinds["refused"][5]].rsplit(" ", 1)[0] + " " + oversized_reply().hex())),
        ("the oversized refusal fed the honest reply", replaced(kinds["refused"][7], good[kinds["refused"][7]].rsplit(" ", 1)[0] + " " + data.RUNS[0][5])),
        ("the oversized refusal with its bytes dropped", replaced(kinds["refused"][7], good[kinds["refused"][7]].rsplit(" ", 1)[0] + " -")),
    ]
    return out


def transcript_controls() -> int:
    good = good_lines()
    cases, refusals = judge(good)
    _need((cases, refusals) == (PINNED_CASES - PINNED_REFUSALS, PINNED_REFUSALS), f"{KIND}: the honest transcript is {cases} cases and {refusals} refusals")
    refused = 0
    seen: dict[tuple[str, ...], str] = {}
    for label, lines in transcript_mutations():
        if lines == good:
            raise LinkCallerExamError(f"control: {label} did not change the transcript")
        if tuple(lines) in seen:
            raise LinkCallerExamError(f"control: {label} equals {seen[tuple(lines)]}")
        seen[tuple(lines)] = label
        try:
            judge(lines)
        except LinkCallerExamError:
            refused += 1
            continue
        raise LinkCallerExamError(f"control: the link caller judge accepted {label}")
    return refused


def all_controls() -> int:
    return transcript_controls() + reference_controls()


# What the item fixes, held here as well so the gate stays correct after the item is closed and moved to
# .tasks/terminal. While the item is open its stored predicates are compared with these. Both are exact.
PINNED_CASES = 56
PINNED_REFUSALS = len(REFUSALS)
PINNED_CONTROLS = 158


def item_pins() -> tuple[int, int]:
    """The case and control counts the item's acceptances fix, or (0, 0) when the item is not in `.tasks/items`."""
    if not ITEM.is_file():
        return 0, 0
    text = ITEM.read_text(encoding="utf-8")
    cases = re.search(r'h\.count "casesObserved" (\d+)', text)
    controls = re.search(r'h\.count "negativeControlsRefused" (\d+)', text)
    return (int(cases.group(1)) if cases else 0, int(controls.group(1)) if controls else 0)
