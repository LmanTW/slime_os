"""Judge the capture of a router that forwards a ROS service call, and the core that reproduces it, from what the Rust test prints.

`rmw_zenohd` forwards a call from one session to another. The three runs of `zenoh_rmw_router_forward_data` hold what it wrote to a
server and to a caller. This module reads those bytes and states, as checks, each claim the data module makes about them. The
Rust core `zenoh_rmw_router::Core` must write the same bytes from the same input, and the Rust test prints one line for each thing
it did. This module builds the whole transcript from the captured bytes and `zenoh_wire`, and the Rust must print it, line for
line.

The facts, each judged by `check_runs` from the router's own bytes:

* the router forwards a call to a complete queryable on the key, and writes the server a REQUEST under the id it issues, 1 and then
  2, with the key replaced by the alias the server declared;
* every other byte of the request is the caller's: the target, the timeout, the consolidation, the body and the attachment;
* the reply the server wrote reaches the caller whole under the caller's id;
* a call to a queryable declared without the info extension is not forwarded, and the caller gets a RESPONSE_FINAL alone.

Like the other judges, this one is trusted only after it refuses a mutation of an honest transcript.
"""

from __future__ import annotations

import re

import zenoh_rmw_caller_exam as caller
import zenoh_rmw_router_forward_data as data
import zenoh_wire
from harness import ROOT

ITEM = ROOT / ".tasks" / "items" / "zenoh-rmw-router-forward.zt"

KIND = "routerfwd"
ID_REQUEST = 0x1C
ID_RESPONSE = 0x1B
ID_RESPONSE_FINAL = 0x1A
ID_DECLARE = 0x1E
# The router writes the key by alias: the header keeps the QoS and query flags and drops the caller's named-key flag.
REQUEST_BY_ALIAS = 0x9C
# No capture declares an alias other than 1, so the exam builds the expected request for this one from the captured request.
OTHER_ALIAS = 2


class RouterForwardExamError(Exception):
    pass


def _need(condition: bool, message: str) -> None:
    if not condition:
        raise RouterForwardExamError(message)


def hexed(raw: bytes) -> str:
    return raw.hex() if raw else "-"


def _leb(raw: bytes, at: int) -> tuple[int, int]:
    try:
        return zenoh_wire.read_leb128(raw, at)
    except Exception as error:  # a malformed capture is the exam's refusal, not a crash
        raise RouterForwardExamError(f"a captured LEB128 that does not parse: {error}") from error


def frame_parts(batch: bytes) -> tuple[int, bytes]:
    """The sequence number of a FRAME and the messages it holds."""
    _need(bool(batch) and batch[0] == zenoh_wire.ID_FRAME | zenoh_wire.FLAG_R, "a batch that is not a reliable FRAME")
    sn, at = _leb(batch, 1)
    return sn, batch[at:]


def first_kind(batch: bytes) -> int:
    return frame_parts(batch)[1][0] & 0x1F


def request_id(message: bytes) -> int:
    return _leb(message, 1)[0]


def split_reply(message: bytes) -> tuple[bytes, bytes]:
    """A reply FRAME's messages as the RESPONSE and the RESPONSE_FINAL that follows it."""
    fin = message.rindex(bytes([ID_RESPONSE_FINAL | zenoh_wire.FLAG_Z]))
    return message[:fin], message[fin:]


def with_id(message: bytes, new: int) -> bytes:
    """A REQUEST, RESPONSE or RESPONSE_FINAL with its id replaced. The id is the LEB128 after the header, one byte for every id here."""
    old, at = _leb(message, 1)
    _need(old < 0x80 and new < 0x80, "an id that is not one byte, which this exam does not build")
    return message[:1] + bytes([new]) + message[at:]


def check_runs() -> None:
    """What the captures say, so the transcript is about the router and not about the exam's own bytes."""
    _need(len(data.RUNS) == 3, f"{len(data.RUNS)} runs, the item says 3")
    forwards = [run for run in data.RUNS if run[0].startswith("forward")]
    _need(len(forwards) == 2, "the item names two runs that forward and one that does not")
    for name, server, caller_side in data.RUNS:
        _need(bytes.fromhex(server[1])[2] & 3 == 0 and bytes.fromhex(caller_side[1])[2] & 3 == 0, f"{name}: the router did not announce whatami 0 to both sessions")
        for number, sent in enumerate(server[4][:3]):
            sn, _ = frame_parts(bytes.fromhex(sent))
            _need(sn == data.INITIAL_SN + number, f"{name}: the server's declaration {number} is not at sequence number {data.INITIAL_SN + number}")
    for name, _server, caller_side in data.RUNS:
        for number, sent in enumerate(caller_side[4]):
            sn, _ = frame_parts(bytes.fromhex(sent))
            _need(sn == data.INITIAL_SN + number, f"{name}: the caller's call {number} is not at sequence number {data.INITIAL_SN + number}")
    for name, server, caller_side in data.RUNS:
        if name == "unmatched":
            _need(len(server[5]) == 0, "unmatched: the router wrote the server a frame")
            _need(len(caller_side[5]) == 1, "unmatched: the router did not write the caller exactly one frame")
            _, message = frame_parts(bytes.fromhex(caller_side[5][0]))
            _need(message == bytes([ID_RESPONSE_FINAL | zenoh_wire.FLAG_Z, data.CALLER_IDS[0], 0x21, 0x0D]), "unmatched: the caller's frame is not a bare RESPONSE_FINAL")
            _need(request_id(message) == data.CALLER_IDS[0], "unmatched: the RESPONSE_FINAL does not carry the caller's id")
            continue
        calls = len(caller_side[4])
        # The server wrote its declarations first and then one answer for each call it was forwarded.
        answers = server[4][len(server[4]) - calls :]
        _need(all(first_kind(bytes.fromhex(h)) == ID_RESPONSE for h in answers), f"{name}: the server's last {calls} frames are not answers")
        _need(all(first_kind(bytes.fromhex(h)) == ID_DECLARE for h in server[4][: len(server[4]) - calls]), f"{name}: the server wrote something before its answers that is not a declaration")
        _need(len(server[5]) == calls and len(caller_side[5]) == calls, f"{name}: the router did not forward each call and each reply")
        for number in range(calls):
            sent_call = bytes.fromhex(caller_side[4][number])
            got = bytes.fromhex(server[5][number])
            _, call_msg = frame_parts(sent_call)
            _, forwarded = frame_parts(got)
            _need(forwarded[0] & 0x1F == ID_REQUEST, f"{name}: call {number} did not reach the server as a REQUEST")
            _need(forwarded[0] == REQUEST_BY_ALIAS, f"{name}: call {number} does not carry the header of a request by alias")
            _need(request_id(call_msg) == data.CALLER_IDS[number], f"{name}: the caller's call {number} is not id {data.CALLER_IDS[number]}")
            _need(request_id(forwarded) == data.ROUTER_IDS[number], f"{name}: the router did not issue id {data.ROUTER_IDS[number]} for call {number}")
            # the forwarded REQUEST is the caller's with the id replaced and the key replaced by the alias
            parsed = caller.parse_call(sent_call)
            alias_form = forwarded[:1] + bytes([data.ROUTER_IDS[number], data.ALIAS]) + forwarded[3:]
            _need(alias_form == forwarded, f"{name}: call {number} does not name the alias")
            after_key = call_msg[call_msg.index(bytes([0xA1, 0x0D])) :]
            _need(forwarded[3:] == after_key, f"{name}: call {number} changed something other than the id and the key")
            _need(parsed["sequence"] == data.CALLER_SEQUENCES[number], f"{name}: call {number} is not sequence number {data.CALLER_SEQUENCES[number]}")
            answer = bytes.fromhex(answers[number])
            reply = bytes.fromhex(caller_side[5][number])
            _, answer_msg = frame_parts(answer)
            _, reply_msg = frame_parts(reply)
            answered, answer_final = split_reply(answer_msg)
            _need(request_id(answered) == data.ROUTER_IDS[number] and request_id(answer_final) == data.ROUTER_IDS[number], f"{name}: the server's answer {number} is not under the id the router issued")
            replied, reply_final = split_reply(reply_msg)
            _need(with_id(answered, data.CALLER_IDS[number]) == replied, f"{name}: the reply {number} changed something other than the id")
            _need(with_id(answer_final, data.CALLER_IDS[number]) == reply_final, f"{name}: the RESPONSE_FINAL {number} changed something other than the id")


# -------------------------------------------------------------------------------------------- the transcript

# (label, class). Each is refused by the core on an input the exam builds, and the Rust test prints the input's bytes.
REFUSALS = (
    ("second-queryable", "queryable-limit"),
    ("call-while-one-is-in-flight", "call-limit"),
    ("answer-with-no-call", "unknown-call"),
    ("answer-under-another-id", "unknown-call"),
    ("call-with-an-id-over-one-byte", "id-too-large"),
    ("call-with-a-scope", "malformed-message"),
    ("call-into-a-buffer-too-small", "output-too-small"),
)


# For each refusal, the router id of the call still in flight after it ("none" when no call is) and the size of the buffer lent.
REFUSAL_STATE = {
    "second-queryable": ("none", 512),
    "call-while-one-is-in-flight": ("1", 512),
    "answer-with-no-call": ("none", 512),
    "answer-under-another-id": ("1", 512),
    "call-with-an-id-over-one-byte": ("none", 512),
    "call-with-a-scope": ("none", 512),
    "call-into-a-buffer-too-small": ("none", 70),
}


def runs() -> tuple[tuple, ...]:
    return data.RUNS


def call_message(run, number: int) -> bytes:
    return frame_parts(bytes.fromhex(run[2][4][number]))[1]


def forwarded_message(run, number: int) -> bytes:
    return frame_parts(bytes.fromhex(run[1][5][number]))[1]


def answer_messages(run, number: int) -> tuple[bytes, bytes]:
    answers = run[1][4][len(run[1][4]) - len(run[1][5]) :]
    return split_reply(frame_parts(bytes.fromhex(answers[number]))[1])


def reply_message(run, number: int) -> bytes:
    return frame_parts(bytes.fromhex(run[2][5][number]))[1]


def queryable_of(run) -> tuple[int, bool]:
    """The alias of the queryable the server declared and whether it carried the info extension, read from its first frame.

    The frame holds two DECLARE messages: the key alias, then the queryable on it. The queryable's sub-header has the extension flag set
    when the info extension `21 01` follows it. The walk must end exactly where the frame ends."""
    message = frame_parts(bytes.fromhex(run[1][4][0]))[1]
    at = 0
    found: tuple[int, bool] | None = None
    while at < len(message):
        _need(message[at] & 0x1F == ID_DECLARE, f"{run[0]}: a server frame that holds something other than a DECLARE")
        _need(message[at + 1] & 0x1F == 0x01, f"{run[0]}: a DECLARE without the network QoS extension")
        sub_at = at + 3
        sub = message[sub_at]
        if sub & 0x1F == 0x00:  # the key alias: its id, its scope, then the key
            _, after_id = _leb(message, sub_at + 1)
            _, after_scope = _leb(message, after_id)
            length, after_length = _leb(message, after_scope)
            at = after_length + length
        elif sub & 0x1F == 0x04:  # the queryable: its id, then the alias of its key
            _, after_id = _leb(message, sub_at + 1)
            alias, after_alias = _leb(message, after_id)
            extension = sub & zenoh_wire.FLAG_Z != 0
            if extension:
                _need(message[after_alias : after_alias + 2] == bytes([0x21, 0x01]), f"{run[0]}: a queryable whose extension is not 21 01")
            found = (alias, extension)
            at = after_alias + (2 if extension else 0)
        else:
            raise RouterForwardExamError(f"{run[0]}: a declaration that is neither a key alias nor a queryable")
    _need(at == len(message) and found is not None, f"{run[0]}: the server's first frame does not end where its declarations do")
    return found


def good_lines() -> list[str]:
    check_runs()
    lines: list[str] = []
    for run in runs():
        name = run[0]
        alias, complete = queryable_of(run)
        lines.append(f"{KIND} fed {name} server={run[1][1]} caller={run[2][1]}")
        lines.append(f"{KIND} declared {name} alias={alias} complete={'yes' if complete else 'no'}")
        calls = len(run[2][4])
        for number in range(calls):
            call = call_message(run, number)
            lines.append(f"{KIND} call {name} {number} caller-id={request_id(call)} bytes={hexed(call)}")
            if complete:
                forwarded = forwarded_message(run, number)
                lines.append(f"{KIND} forwarded {name} {number} router-id={request_id(forwarded)} bytes={hexed(forwarded)}")
                response, final = answer_messages(run, number)
                lines.append(f"{KIND} answer {name} {number} server-id={request_id(response)} response={hexed(response)} final={hexed(final)}")
                reply = reply_message(run, number)
                lines.append(f"{KIND} replied {name} {number} caller-id={request_id(reply)} bytes={hexed(reply)}")
            else:
                reply = reply_message(run, number)
                lines.append(f"{KIND} ended {name} {number} caller-id={request_id(reply)} bytes={hexed(reply)} flight=none server=nothing")
        lines.append(f"{KIND} ok {name}")
    run = runs()[0]
    other = bytes([0x9C, request_id(forwarded_message(run, 0)), OTHER_ALIAS]) + forwarded_message(run, 0)[3:]
    lines.append(f"{KIND} aliased alias={OTHER_ALIAS} bytes={hexed(other)}")
    for label, cls, raw in refused_inputs():
        flight, buffer = REFUSAL_STATE[label]
        lines.append(f"{KIND} refused {label} {cls} flight={flight} buffer={buffer} {hexed(raw)}")
    return lines


def judge(lines: list[str]) -> tuple[int, int]:
    """The printed transcript must equal the one built here, line for line. Returns (cases, refusals)."""
    wanted = good_lines()
    for line in lines:
        _need(line.startswith(f"{KIND} "), f"{KIND}: a record that is not a router forward exam line: {line!r}")
        _need(line == line.strip() and "  " not in line, f"{KIND}: a line with stray spaces: {line!r}")
    missing = [line for line in wanted if line not in lines]
    extra = [line for line in lines if line not in wanted]
    _need(not missing, f"{KIND} lines missing: {[m[:90] for m in missing[:3]]}")
    _need(not extra, f"{KIND} lines the exam does not build: {[x[:90] for x in extra[:3]]}")
    _need(len(lines) == len(wanted), f"{KIND}: {len(lines)} lines, the exam builds {len(wanted)}; a line is repeated")
    _need(lines == wanted, f"{KIND}: the lines are not in the order the exam runs them")
    refusals = sum(1 for line in wanted if line.startswith(f"{KIND} refused "))
    return len(wanted) - refusals, refusals


def refused_inputs() -> tuple[tuple[str, str, bytes], ...]:
    """(label, class, bytes) for the seven refusals. Each input keeps every part the check it names needs and breaks only that part.
    The first two are refused on a state the test builds, and their bytes are the call the state refuses."""
    run = data.RUNS[0]
    call = call_message(run, 0)
    response, final = answer_messages(run, 0)
    other = 5
    return (
        ("second-queryable", "queryable-limit", bytes([data.ALIAS, 1])),
        ("call-while-one-is-in-flight", "call-limit", call),
        ("answer-with-no-call", "unknown-call", response + final),
        ("answer-under-another-id", "unknown-call", with_id(response, other) + with_id(final, other)),
        ("call-with-an-id-over-one-byte", "id-too-large", call[:1] + bytes([0x80, 0x01]) + call[2:]),
        ("call-with-a-scope", "malformed-message", call[:2] + bytes([1]) + call[3:]),
        ("call-into-a-buffer-too-small", "output-too-small", call),
    )




# ------------------------------------------------------------------------------------------------ the controls


def reference_controls() -> int:
    """The captures corrupted in turn: each corruption must be refused by `check_runs` for the reason named."""
    check_runs()
    saved = data.RUNS

    def edit(run: int, side: int, group: int, index: int, change) -> tuple:
        runs_ = [list(r) for r in saved]
        session = list(runs_[run][side])
        frames = list(session[group])
        frames[index] = change(frames[index])
        session[group] = tuple(frames)
        runs_[run][side] = tuple(session)
        return tuple(tuple(r) for r in runs_)

    def swap(old: str, new: str):
        return lambda h: h.replace(old, new, 1)

    def flip_last(h: str) -> str:
        return h[:-2] + ("00" if h[-2:] != "00" else "01")

    cases = [
        ("a forwarded call under the caller's own id", edit(0, 1, 5, 0, swap("9c0101", "9c0701")), "did not issue id 1"),
        ("a forwarded call under id 3", edit(0, 1, 5, 0, swap("9c0101", "9c0301")), "did not issue id 1"),
        ("a forwarded call that names alias 2", edit(0, 1, 5, 0, swap("9c0101", "9c0102")), "does not name the alias"),
        ("a forwarded call with another body", edit(0, 1, 5, 0, flip_last), "changed something other than the id and the key"),
        ("a forwarded call that is not a REQUEST", edit(0, 1, 5, 0, swap("9c0101", "9b0101")), "did not reach the server as a REQUEST"),
        ("a reply that keeps the router's id", edit(0, 2, 5, 0, swap("fb07", "fb01")), "changed something other than the id"),
        ("a reply with another payload", edit(0, 2, 5, 0, lambda h: h.replace("000100000500000000000000", "000100000600000000000000", 1)), "changed something other than the id"),
        ("a RESPONSE_FINAL that keeps the router's id", edit(0, 2, 5, 0, lambda h: h[:-6] + "01" + h[-4:] if h.endswith("210d") else h), "changed something other than the id"),
        ("a forwarded call with the caller's header", edit(0, 1, 5, 0, swap("9c0101", "fc0101")), "header of a request by alias"),
        ("a server answer under another id", edit(0, 1, 4, 3, swap("fb01", "fb05")), "not under the id the router issued"),
        ("an unmatched call ended with another extension", edit(2, 2, 5, 0, swap("210d", "0000")), "not a bare RESPONSE_FINAL"),
        ("a call at another sequence number", edit(0, 2, 4, 0, swap("2507fc", "2508fc")), "is not at sequence number"),
        ("one run only", saved[:1], "the item says 3"),
    ]
    refused = 0
    try:
        for label, runs_, reason in cases:
            data.RUNS = tuple(runs_)
            try:
                check_runs()
            except (RouterForwardExamError, IndexError, ValueError) as error:
                _need(isinstance(error, RouterForwardExamError) and re.search(reason, str(error)) is not None, f"control: {label} was refused for another reason: {error!r}")
                refused += 1
                continue
            raise RouterForwardExamError(f"control: the reference check accepted {label}")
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

    kinds = {kind: [i for i, line in enumerate(good) if line.startswith(f"{KIND} {kind} ")] for kind in ("fed", "declared", "call", "forwarded", "answer", "replied", "ended", "ok", "aliased", "refused")}
    out: list[tuple[str, list[str]]] = [
        ("an empty transcript", []),
        ("a line that is not a router forward exam line", [*good, "caller ok client-1"]),
        ("a line repeated", [*good, good[0]]),
        ("a line with a doubled space", [good[1].replace(" ", "  ", 1), good[0], *good[2:]]),
        ("a line with trailing space", [good[1] + " ", good[0], *good[2:]]),
        ("the first two lines swapped", swapped(0, 1)),
        ("the first and last lines swapped", swapped(0, len(good) - 1)),
        ("the forwarded call moved ahead of the call", swapped(kinds["call"][0], kinds["forwarded"][0])),
        ("the reply moved ahead of the answer", swapped(kinds["answer"][0], kinds["replied"][0])),
        ("the first two refusals swapped", swapped(kinds["refused"][0], kinds["refused"][1])),
        ("a refusal moved ahead of the runs", swapped(kinds["fed"][0], kinds["refused"][0])),
    ]
    for index, line in enumerate(good):
        out.append((f"line {index} missing ({line[:44]})", [*good[:index], *good[index + 1 :]]))
    for kind in ("fed", "call", "forwarded", "answer", "replied", "ended"):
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
    for index in kinds["refused"]:
        fields = good[index].split(" ")
        label = fields[2]
        other_flight = "flight=1" if fields[4] == "flight=none" else "flight=none"
        out.append((f"the {label} refusal with another call in flight", replaced(index, " ".join([*fields[:4], other_flight, *fields[5:]]))))
    index = kinds["refused"][-1]
    fields = good[index].split(" ")
    out.append(("the buffer refusal with a buffer of 512", replaced(index, " ".join([*fields[:5], "buffer=512", *fields[6:]]))))
    out.append(("the buffer refusal with an empty buffer", replaced(index, " ".join([*fields[:5], "buffer=0", *fields[6:]]))))

    aliased = kinds["aliased"][0]
    out.append(("the other alias written as alias 1", replaced(aliased, good[aliased].replace("alias=2", "alias=1", 1).replace("0102", "0101", 1))))
    out.append(("the other alias written in the caller's form", replaced(aliased, good[aliased].replace("bytes=9c", "bytes=fc", 1))))
    first = kinds["forwarded"][0]
    second = kinds["forwarded"][1]
    third_run = next(i for i in kinds["forwarded"] if " forward-notoken 1 " in good[i])
    out += [
        ("a forwarded call under the caller's id", replaced(first, good[first].replace("router-id=1", "router-id=7", 1).replace("bytes=9c0101", "bytes=9c0701", 1))),
        ("a forwarded call that keeps the key in full", replaced(first, good[first].replace("bytes=9c0101", "bytes=fc0100", 1))),
        ("a forwarded call under alias 2", replaced(first, good[first].replace("bytes=9c0101", "bytes=9c0102", 1))),
        ("the second call under the first call's router id", replaced(second, good[second].replace("router-id=2", "router-id=1", 1).replace("bytes=9c0201", "bytes=9c0101", 1))),
        ("the second call under id 3", replaced(second, good[second].replace("router-id=2", "router-id=3", 1).replace("bytes=9c0201", "bytes=9c0301", 1))),
        ("a second run that does not restart the id at 1", replaced(third_run, good[third_run].replace("router-id=2", "router-id=3", 1).replace("bytes=9c0201", "bytes=9c0301", 1))),
        ("a reply that keeps the server's id", replaced(kinds["replied"][0], good[kinds["replied"][0]].replace("caller-id=7", "caller-id=1", 1).replace("bytes=fb07", "bytes=fb01", 1))),
        ("the second reply under the first call's id", replaced(kinds["replied"][1], good[kinds["replied"][1]].replace("caller-id=9", "caller-id=7", 1).replace("bytes=fb09", "bytes=fb07", 1))),
        ("an unmatched call left in flight", replaced(kinds["ended"][0], good[kinds["ended"][0]].replace("flight=none", "flight=7", 1))),
        ("an unmatched call that reached the server", replaced(kinds["ended"][0], good[kinds["ended"][0]].replace("server=nothing", "server=forwarded", 1))),
        ("an unmatched call ended with a RESPONSE", replaced(kinds["ended"][0], good[kinds["ended"][0]].replace("bytes=9a07210d", "bytes=fb07210d", 1))),
        ("an unmatched call ended under the router's id", replaced(kinds["ended"][0], good[kinds["ended"][0]].replace("caller-id=7", "caller-id=1", 1).replace("bytes=9a07", "bytes=9a01", 1))),
        ("an unmatched call ended with no QoS extension", replaced(kinds["ended"][0], good[kinds["ended"][0]].replace("bytes=9a07210d", "bytes=9a07", 1))),
        ("an unmatched call that read as complete", replaced(kinds["declared"][2], good[kinds["declared"][2]].replace("complete=no", "complete=yes", 1))),
        ("a matched call that read as incomplete", replaced(kinds["declared"][0], good[kinds["declared"][0]].replace("complete=yes", "complete=no", 1))),
        ("a queryable under alias 2", replaced(kinds["declared"][0], good[kinds["declared"][0]].replace("alias=1", "alias=2", 1))),
    ]
    for index in kinds["refused"][:7]:
        fields = good[index].split(" ")
        out.append((f"the {fields[2]} refusal with no input bytes", [*good[:index], " ".join([*fields[:-1], "-"]), *good[index + 1 :]]))
    return out


def transcript_controls() -> int:
    good = good_lines()
    cases, refusals = judge(good)
    _need((cases, refusals) == (PINNED_CASES - PINNED_REFUSALS, PINNED_REFUSALS), f"{KIND}: the honest transcript is {cases} cases and {refusals} refusals")
    refused = 0
    seen: dict[tuple[str, ...], str] = {}
    for label, lines in transcript_mutations():
        if lines == good:
            raise RouterForwardExamError(f"control: {label} did not change the transcript")
        if tuple(lines) in seen:
            raise RouterForwardExamError(f"control: {label} equals {seen[tuple(lines)]}")
        seen[tuple(lines)] = label
        try:
            judge(lines)
        except RouterForwardExamError:
            refused += 1
            continue
        raise RouterForwardExamError(f"control: the router forward judge accepted {label}")
    return refused


def all_controls() -> int:
    return transcript_controls() + reference_controls()


# What the item fixes, held here as well so the gate stays correct after the item is closed and moved to
# .tasks/terminal. While the item is open its stored predicates are compared with these. Both are exact.
PINNED_CASES = 35
PINNED_REFUSALS = len(REFUSALS)
PINNED_CONTROLS = 120


def item_pins() -> tuple[int, int]:
    """The case and control counts the item's acceptances fix, or (0, 0) when the item is not in `.tasks/items`."""
    if not ITEM.is_file():
        return 0, 0
    text = ITEM.read_text(encoding="utf-8")
    cases = re.search(r'h\.count "casesObserved" (\d+)', text)
    controls = re.search(r'h\.count "negativeControlsRefused" (\d+)', text)
    return (int(cases.group(1)) if cases else 0, int(controls.group(1)) if controls else 0)
