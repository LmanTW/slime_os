"""Judge a client-role link that answers a late subscriber's history query, from what the Rust test prints.

The session answers a history query (`zenoh-rmw-durability`). The link ignores query events and has no call that declares a
topic alias, queues a cached sample or ends a request. So no owner of a link can serve a late subscriber. This exam judges the
three calls that change that. A client-role link queues the declaration of the topic alias, one RESPONSE for each cached sample
the owner passes, and the end of the request. The owner reads the query from the session after a pump, as it reads a token
set. So the link raises no notice for a query.

The Rust tests under `zenoh_link::durability_tests` drive a client-role link through the handshake and the two REQUEST frames of
the capture in `zenoh_rmw_durability_data`. The link runs over a scripted byte stream, fed in two ways. The tests print one
`[zenoh-exam] durabilitylink ...` line for each thing they did. This module builds the whole transcript from the captured bytes
and the session exam's builders, and the Rust must print it, line for line:

* the bytes the link wrote before the first request, each behind its stream length. They are the client INIT_SYN and the
  OPEN_SYN that echoes the router's cookie. Two declarations follow: the topic alias, then the history alias and its queryable;
* what the session held of each REQUEST after the link pumped it: the id and the parameter string, and that the link raised
  no notice for it;
* the bytes the link wrote in answer to each request, one FRAME for each cached sample and one for the end. The session then
  held no request;
* seven refusals, each with the class it is refused as, and what each left behind.

The link serves one request at a time, as the session does. The second REQUEST is fed after the first is ended. In the capture
the publisher ended the first request 0.24 ms before the second reached it, so this order is the captured one. A second request
that arrives while the first is open is not judged. The router is not in this exam, and neither is a stock ROS node. Like the
other judges, this one is trusted only after it refuses a mutation of an honest transcript.
"""

from __future__ import annotations

import re

import zenoh_rmw_durability_exam as dx
import zenoh_rmw_entity_exam as entity
import zenoh_rmw_token_exam as token
import zenoh_wire
from harness import ROOT

ITEM = ROOT / ".tasks" / "items" / "zenoh-rmw-durability-link.zt"

KIND = "durabilitylink"
MODES = ("whole", "bytewise")
NAME = "durable-1"

# (label, class). Each is refused by the link before it writes a byte.
REFUSALS = (
    ("sample-with-no-client-role", "invalid-config"),
    ("sample-before-any-request", "unexpected-message"),
    ("end-before-any-request", "unexpected-message"),
    ("topic-alias-before-the-session-is-open", "not-open"),
    ("sample-while-the-send-slot-is-busy", "send-busy"),
    ("topic-alias-with-a-key-over-the-bound", "over-bound"),
    ("sample-with-an-entity-id-over-0x7f", "encode"),
)
BUSY_SAMPLE = "sample-while-the-send-slot-is-busy"
# The refusals after which the stream is shown to have taken no byte.
UNTOUCHED = (
    "sample-with-no-client-role",
    "sample-before-any-request",
    "end-before-any-request",
    "topic-alias-before-the-session-is-open",
    "topic-alias-with-a-key-over-the-bound",
    "sample-with-an-entity-id-over-0x7f",
)
# The three after which the same call is queued. A declaration is queued once the cause is gone or the refused key took no
# alias slot. A sample is queued once the send slot is free, at the next sequence number and with every byte of the first try.
RETRIED = ("topic-alias-before-the-session-is-open", "topic-alias-with-a-key-over-the-bound", BUSY_SAMPLE)
# The two after which the request is still held.
KEPT = (BUSY_SAMPLE, "sample-with-an-entity-id-over-0x7f")
# The busy refusal leaves a token waiting in the send slot. It is the token declared after the topic alias and the queryable, so
# it takes the next sequence number, and the id the test gave it is the node's plus one.
BUSY_FILLER = (2, entity.NODE_ID + 1)


class DurabilityLinkExamError(Exception):
    pass


def _need(condition: bool, message: str) -> None:
    if not condition:
        raise DurabilityLinkExamError(message)


def hexed(data: bytes) -> str:
    return data.hex() if data else "-"


def framed(batch: bytes) -> bytes:
    return zenoh_wire.stream(batch)


def check_capture() -> None:
    try:
        dx.check_capture()
    except dx.DurabilityExamError as error:
        raise DurabilityLinkExamError(str(error)) from error


def filler_bytes() -> bytes:
    """The batch the busy refusal left waiting in the send slot: a node token under the id the test gave it, behind its stream length."""
    number, ident = BUSY_FILLER
    return framed(zenoh_wire.frame(dx.INITIAL_SN + number, token.declare_bytes(ident, entity.keys()[entity.NODE_ID])))


def before_request(ack_hex: str) -> bytes:
    """Everything the link wrote before the first request: the handshake and the two declarations, behind stream lengths."""
    return b"".join(framed(dx.written(step, ack_hex)) for step in dx.STEPS)


def first_sample_bytes() -> bytes:
    """What the busy sample writes once the send slot is free: the first cached sample of the first request, behind its stream
    length. The filler token already took the sequence number the first answer frame has, so the retry takes the next one. The
    refused try spent no sequence number, so the retry writes the bytes the first try would have, one number later."""
    _responses, messages = dx.split_replies()
    return framed(zenoh_wire.frame(dx.ANSWER_SN + 1, messages[0]))


def answer_bytes(request_id: int) -> bytes:
    """What the link wrote for the request `request_id`: one FRAME for each cached sample, then one for the end."""
    responses, _messages = dx.split_replies()
    frames = dx.answer_frames()
    picked = [frames[at] for at, owner in enumerate(responses) if owner.get("final", owner.get("id")) == request_id]
    _need(len(picked) == dx.data.DEPTH + 1, f"request {request_id}: {len(picked)} frames, a depth of {dx.data.DEPTH} and one end")
    return b"".join(framed(frame) for frame in picked)


# -------------------------------------------------------------------------------------------- the transcript


def good_lines() -> list[str]:
    check_capture()
    lines: list[str] = []
    ack, open_ack = dx.data.INIT_ACK, dx.data.OPEN_ACK
    requests = [dx.parse_request(bytes.fromhex(raw)) for raw in dx.data.REQUESTS]
    lines.append(f"{KIND} fed {NAME} {ack} {open_ack} {dx.data.REQUESTS[0]} {dx.data.REQUESTS[1]}")
    for mode in MODES:
        lines.append(f"{KIND} sent {NAME} {mode} {hexed(before_request(ack))}")
        for request in requests:
            lines.append(f"{KIND} request {NAME} {mode} id={request['id']} parameters={request['parameters'].decode()}")
            lines.append(f"{KIND} notices {NAME} {mode} id={request['id']} after-request=0")
            lines.append(f"{KIND} answered {NAME} {mode} id={request['id']} wrote={hexed(answer_bytes(request['id']))} request=none")
        lines.append(f"{KIND} ok {NAME}-{mode}")
    for refused, cls in REFUSALS:
        lines.append(f"{KIND} refused {refused} {cls}")
        if refused in UNTOUCHED:
            lines.append(f"{KIND} untouched {refused} wrote=none")
        if refused == BUSY_SAMPLE:
            lines.append(f"{KIND} untouched {refused} wrote={hexed(filler_bytes())}")
        if refused in RETRIED:
            lines.append(f"{KIND} retried {refused} retry=queued")
        if refused == BUSY_SAMPLE:
            lines.append(f"{KIND} resent {refused} wrote={hexed(first_sample_bytes())}")
        if refused in KEPT:
            lines.append(f"{KIND} kept {refused} request={requests[0]['id']}")
    return lines


def judge(lines: list[str]) -> tuple[int, int]:
    """The printed transcript must equal the one built here, line for line. Returns (cases, refusals)."""
    wanted = good_lines()
    for line in lines:
        _need(line.startswith(f"{KIND} "), f"{KIND}: a record that is not a durability link exam line: {line!r}")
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
    """The capture controls of the session exam, which this exam builds on. The link's bytes have transcript controls only."""
    try:
        return dx.reference_controls()
    except dx.DurabilityExamError as error:
        raise DurabilityLinkExamError(f"control: the capture controls failed: {error}") from error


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
        for kind in ("fed", "sent", "request", "notices", "answered", "ok", "refused", "untouched", "retried", "kept", "resent")
    }
    out: list[tuple[str, list[str]]] = [
        ("an empty transcript", []),
        ("a line that is not a durability link exam line", [*good, "durability ok durable-1"]),
        ("a line repeated", [*good, good[0]]),
        ("a line with a doubled space", [good[1].replace(" ", "  ", 1), good[0], *good[2:]]),
        ("a line with trailing space", [good[1] + " ", good[0], *good[2:]]),
        ("the first two lines swapped", swapped(0, 1)),
        ("the first and last lines swapped", swapped(0, len(good) - 1)),
        ("two modes swapped", swapped(kinds["sent"][0], kinds["sent"][1])),
        ("the first answer moved ahead of its request", swapped(kinds["request"][0], kinds["answered"][0])),
        ("the two requests swapped", swapped(kinds["request"][0], kinds["request"][1])),
        ("the first two refusals swapped", swapped(kinds["refused"][0], kinds["refused"][1])),
        ("a refusal moved ahead of the runs", swapped(kinds["fed"][0], kinds["refused"][0])),
    ]
    for index, line in enumerate(good):
        out.append((f"line {index} missing ({line[:44]})", [*good[:index], *good[index + 1 :]]))
    for kind in ("fed", "sent", "request", "answered"):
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

    ack = dx.data.INIT_ACK
    sent_line = kinds["sent"][0]
    sent = hexed(before_request(ack))
    alias = framed(dx.written("declare-topic-alias", ack)).hex()
    queryable = framed(dx.written("declare-history-queryable", ack)).hex()

    def sent_with(change) -> list[str]:
        return replaced(sent_line, good[sent_line].replace(sent, change(sent), 1))

    first_answered = kinds["answered"][0]
    second_answered = kinds["answered"][1]
    frames = [framed(frame).hex() for frame in dx.answer_frames()]
    first_wrote = hexed(answer_bytes(1)) if False else hexed(answer_bytes(dx.parse_request(bytes.fromhex(dx.data.REQUESTS[0]))["id"]))

    def answered_with(index: int, change) -> list[str]:
        wrote = good[index].split(" wrote=")[1].split(" ")[0]
        return replaced(index, good[index].replace(wrote, change(wrote), 1))

    none_lines = [i for i in kinds["untouched"] if good[i].endswith("wrote=none")]
    busy_untouched = next(i for i in kinds["untouched"] if f" {BUSY_SAMPLE} " in good[i])
    kept_busy = next(i for i in kinds["kept"] if f" {BUSY_SAMPLE} " in good[i])
    kept_entity = next(i for i in kinds["kept"] if " sample-with-an-entity-id-over-0x7f " in good[i])
    retried = {label: next(i for i in kinds["retried"] if f" {label} " in good[i]) for label in RETRIED}
    out += [
        ("a queryable declared without the info extension", sent_with(lambda s: s.replace(queryable, queryable[:-4], 1))),
        ("a topic alias written after the queryable", sent_with(lambda s: s.replace(alias + queryable, queryable + alias, 1))),
        ("a topic alias that is not written", sent_with(lambda s: s.replace(alias, "", 1))),
        ("a declaration frame that skips a sequence number", sent_with(lambda s: s.replace(queryable, queryable.replace(f"25{dx.INITIAL_SN + 1:02x}", f"25{dx.INITIAL_SN + 5:02x}", 1), 1))),
        ("a link that wrote an answer before the request arrived", sent_with(lambda s: s + frames[0])),
        ("an answer with no sample frames", answered_with(first_answered, lambda w: w.replace("".join(frames[:3]), "", 1))),
        ("an answer with no end", answered_with(first_answered, lambda w: w.replace(frames[3], "", 1))),
        ("an answer with two samples", answered_with(first_answered, lambda w: w.replace(frames[1], "", 1))),
        ("an answer with the first two samples swapped", answered_with(first_answered, lambda w: w.replace(frames[0] + frames[1], frames[1] + frames[0], 1))),
        ("an answer on another request id", answered_with(first_answered, lambda w: w.replace("fb0100", "fb0200", 1))),
        ("an answer that repeats another attachment sequence number", answered_with(first_answered, lambda w: w.replace("43210700000000000000", "43210500000000000000", 1))),
        ("an answer with another payload", answered_with(first_answered, lambda w: w.replace("68656c6c6f", "68656c6c70", 1))),
        ("an answer at the sequence number of the last declaration", answered_with(first_answered, lambda w: w.replace(f"25{dx.ANSWER_SN:02x}fb01", f"25{dx.ANSWER_SN - 1:02x}fb01", 1))),
        ("the second answer written with the first answer's bytes", answered_with(second_answered, lambda w: first_wrote)),
        ("a link that holds the request after the answer", replaced(first_answered, good[first_answered].replace("request=none", "request=1", 1))),
        ("a link that holds the second request after its answer", replaced(second_answered, good[second_answered].replace("request=none", "request=2", 1))),
        ("a query that raised a notice", replaced(kinds["notices"][0], good[kinds["notices"][0]].replace("after-request=0", "after-request=1", 1))),
        ("a second query that raised a notice only in bytewise mode", replaced(kinds["notices"][-1], good[kinds["notices"][-1]].replace("after-request=0", "after-request=1", 1))),
        ("a request line that reports other parameters", replaced(kinds["request"][0], good[kinds["request"][0]].replace("_max=3", "_max=4", 1))),
        ("a request line that reports no parameters", replaced(kinds["request"][0], good[kinds["request"][0]].replace("parameters=_max=3;_anyke", "parameters=", 1))),
        ("a refusal that wrote bytes", replaced(none_lines[0], good[none_lines[0]].replace("wrote=none", "wrote=d4", 1))),
        ("the last refusal that wrote bytes", replaced(none_lines[-1], good[none_lines[-1]].replace("wrote=none", "wrote=d4", 1))),
        ("a busy sample that left a byte behind the held batch", replaced(busy_untouched, good[busy_untouched] + "d4")),
        ("a busy sample that took the held batch away", replaced(busy_untouched, good[busy_untouched].rsplit("=", 1)[0] + "=-")),
        ("a busy sample whose held batch was another token", replaced(busy_untouched, good[busy_untouched][:-1] + ("0" if good[busy_untouched][-1] != "0" else "1"))),
        ("a busy sample that dropped the request", replaced(kept_busy, good[kept_busy].replace("request=1", "request=none", 1))),
        ("a busy sample that kept another request", replaced(kept_busy, good[kept_busy].replace("request=1", "request=2", 1))),
        ("a refused entity id that dropped the request", replaced(kept_entity, good[kept_entity].replace("request=1", "request=none", 1))),
        ("a topic alias kept after it was refused before the session opened", replaced(retried["topic-alias-before-the-session-is-open"], good[retried["topic-alias-before-the-session-is-open"]].replace("retry=queued", "retry=request-limit", 1))),
        ("an alias kept after a key over the bound", replaced(retried["topic-alias-with-a-key-over-the-bound"], good[retried["topic-alias-with-a-key-over-the-bound"]].replace("retry=queued", "retry=over-bound", 1))),
        ("a busy sample whose retry was refused", replaced(retried[BUSY_SAMPLE], good[retried[BUSY_SAMPLE]].replace("retry=queued", "retry=send-busy", 1))),
        ("a busy sample whose retry was never tried", replaced(retried[BUSY_SAMPLE], good[retried[BUSY_SAMPLE]].replace("retry=queued", "retry=-", 1))),
        ("a busy sample whose retry wrote nothing", replaced(kinds["resent"][0], good[kinds["resent"][0]].rsplit("=", 1)[0] + "=-")),
        ("a busy sample whose retry took the sequence number of the filler", replaced(kinds["resent"][0], good[kinds["resent"][0]].replace(f"25{dx.ANSWER_SN + 1:02x}fb01", f"25{dx.ANSWER_SN:02x}fb01", 1))),
        ("a busy sample whose retry skipped a sequence number", replaced(kinds["resent"][0], good[kinds["resent"][0]].replace(f"25{dx.ANSWER_SN + 1:02x}fb01", f"25{dx.ANSWER_SN + 2:02x}fb01", 1))),
        ("a busy sample whose retry wrote the end of the request", replaced(kinds["resent"][0], good[kinds["resent"][0]].replace(f"25{dx.ANSWER_SN + 1:02x}fb01", f"25{dx.ANSWER_SN + 1:02x}9a01", 1))),
        ("a busy sample whose retry wrote the second sample", replaced(kinds["resent"][0], good[kinds["resent"][0]].replace(hexed(first_sample_bytes()), framed(dx.answer_frames()[1]).hex(), 1))),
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
            raise DurabilityLinkExamError(f"control: {label} did not change the transcript")
        if tuple(lines) in seen:
            raise DurabilityLinkExamError(f"control: {label} equals {seen[tuple(lines)]}")
        seen[tuple(lines)] = label
        try:
            judge(lines)
        except DurabilityLinkExamError:
            refused += 1
            continue
        raise DurabilityLinkExamError(f"control: the durability link judge accepted {label}")
    return refused


def all_controls() -> int:
    return transcript_controls() + reference_controls()


# What the item fixes, held here as well so the gate stays correct after the item is closed and moved to
# .tasks/terminal. While the item is open its stored predicates are compared with these. Both are exact.
PINNED_CASES = 37
PINNED_REFUSALS = len(REFUSALS)
PINNED_CONTROLS = 123


def item_pins() -> tuple[int, int]:
    """The case and control counts the item's acceptances fix, or (0, 0) when the item is not in `.tasks/items`."""
    if not ITEM.is_file():
        return 0, 0
    text = ITEM.read_text(encoding="utf-8")
    cases = re.search(r'h\.count "casesObserved" (\d+)', text)
    controls = re.search(r'h\.count "negativeControlsRefused" (\d+)', text)
    return (int(cases.group(1)) if cases else 0, int(controls.group(1)) if controls else 0)
