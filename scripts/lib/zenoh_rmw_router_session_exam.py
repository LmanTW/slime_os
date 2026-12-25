"""Judge what a Profile 0 session with the router role writes and reads when it forwards a ROS service call.

The router core `zenoh_rmw_router::Core` builds the REQUEST it forwards to a server and the reply it returns to a caller as message
bytes. `rmw_zenohd` wrote them to each side inside a FRAME at that side's own sequence number. A session with the router role must
write the same FRAME from the same message, and must take the server's answer, a RESPONSE with the service attachment and a
RESPONSE_FINAL, which it did not ask for. This exam judges both against the three captured runs of
`zenoh_rmw_router_forward_data`.

The Rust test `zenoh_profile0::router_session_tests::the_router_session_exam` opens a router-role listener for the server and one for
the caller of each run, from the router's own INIT_ACK and OPEN_ACK, so each session's first FRAME is at the sequence number the
router used. It prints one `[zenoh-exam] routersess ...` line for each thing it did, and this module builds the whole transcript from
the captured bytes. The Rust must print it, line for line:

* the FRAME the server-side session wrote for each forwarded REQUEST, which equals the FRAME the router wrote the server;
* the events the server's answer raised in that session and the two messages the owner reads from it, which equal the server's
  RESPONSE and RESPONSE_FINAL;
* the FRAME the caller-side session wrote for the reply, which equals the FRAME the router wrote the caller;
* the FRAME of the RESPONSE_FINAL alone that the router wrote the caller when no complete queryable matched;
* the refusals, each with its class and the input it was fed.

Like the other judges, this one is trusted only after it refuses a mutation of an honest transcript.
"""

from __future__ import annotations

import re

import zenoh_rmw_router_forward_data as data
import zenoh_rmw_router_forward_exam as forward
import zenoh_wire
from harness import ROOT

ITEM = ROOT / ".tasks" / "items" / "zenoh-rmw-router-session.zt"

KIND = "routersess"
# A key alias no capture declares, so a RESPONSE under it names a key the session cannot resolve.
UNKNOWN_ALIAS = 9
# An id the router never issued: the captured runs issue 1 and 2.
OTHER_ID = 5

# (label, class). Each is refused on an input the exam builds, and the Rust test prints the input's bytes.
REFUSALS = (
    ("plain-session-cannot-send-a-routed-message", "invalid-config"),
    ("router-cannot-send-before-it-is-open", "not-open"),
    ("router-cannot-send-an-empty-message", "encode"),
    ("plain-session-refuses-the-answer-of-a-server", "unsupported-message"),
    ("router-refuses-an-answer-nobody-forwarded", "unexpected-message"),
    ("router-refuses-an-answer-under-another-id", "unexpected-message"),
    ("router-refuses-a-second-answer-after-the-end", "unexpected-message"),
    ("router-refuses-an-end-nobody-forwarded", "unexpected-message"),
    ("router-refuses-an-end-under-another-id", "unexpected-message"),
    ("router-refuses-an-answer-with-no-attachment", "unexpected-message"),
    ("router-refuses-an-answer-under-an-unknown-key", "invalid-keyexpr"),
    ("plain-session-refuses-an-end-nobody-asked-for", "unexpected-message"),
)


class RouterSessionExamError(Exception):
    pass


def _need(condition: bool, message: str) -> None:
    if not condition:
        raise RouterSessionExamError(message)


def hexed(raw: bytes) -> str:
    return raw.hex() if raw else "-"


# For each refusal, the state of the session after it and the id of the request it still holds forwarded. The three that forward
# first hold the id the first captured REQUEST carries, and a refusal leaves it.
REFUSAL_STATE = {
    "plain-session-cannot-send-a-routed-message": ("open", "none"),
    "router-cannot-send-before-it-is-open": ("idle", "none"),
    "router-cannot-send-an-empty-message": ("open", "none"),
    "plain-session-refuses-the-answer-of-a-server": ("open", "none"),
    "router-refuses-an-answer-nobody-forwarded": ("open", "none"),
    "router-refuses-an-answer-under-another-id": ("open", "1"),
    "router-refuses-a-second-answer-after-the-end": ("open", "1"),
    "router-refuses-an-end-nobody-forwarded": ("open", "none"),
    "router-refuses-an-end-under-another-id": ("open", "1"),
    "router-refuses-an-answer-with-no-attachment": ("open", "1"),
    "router-refuses-an-answer-under-an-unknown-key": ("open", "1"),
    "plain-session-refuses-an-end-nobody-asked-for": ("open", "none"),
}


def runs() -> tuple[tuple, ...]:
    return data.RUNS


def declared(run) -> int:
    return len(run[1][4]) - len(run[1][5])


def sent_frames(run) -> list[tuple[str, bytes]]:
    """(label, FRAME) in the order the router wrote them: each forwarded REQUEST to the server, each reply to the caller."""
    out: list[tuple[str, bytes]] = []
    for number in range(len(run[2][4])):
        if run[0] == "unmatched":
            out.append((f"ended-{number}", bytes.fromhex(run[2][5][number])))
        else:
            out.append((f"forwarded-{number}", bytes.fromhex(run[1][5][number])))
            out.append((f"replied-{number}", bytes.fromhex(run[2][5][number])))
    return out


def payload_of(response: bytes) -> bytes:
    """The payload of a RESPONSE that carries the service attachment: the bytes after the attachment and the payload's length."""
    at = response.rindex(bytes([0x43, 0x21])) + 2 + 33
    size, after = zenoh_wire.read_leb128(response, at)
    _need(after + size == len(response), "a RESPONSE whose payload does not end the message")
    return response[after:]


def answer_parts(run, number: int) -> tuple[bytes, bytes]:
    return forward.answer_messages(run, number)


def at_first_sequence(run) -> bytes:
    """The server's first answer, its message untouched, in a FRAME at the initial sequence number of the server's OPEN_SYN."""
    message = forward.frame_parts(bytes.fromhex(run[1][4][declared(run)]))[1]
    return zenoh_wire.frame(data.INITIAL_SN, message)


def answer_message(run) -> bytes:
    return forward.frame_parts(bytes.fromhex(run[1][4][declared(run)]))[1]


def without_attachment(run) -> bytes:
    """The server's first answer as a put with no attachment: the put header loses its extension flag and the 35 bytes of the
    attachment extension go, so the RESPONSE is a stock one in every other part."""
    response, final = forward.split_reply(answer_message(run))
    at = response.rindex(bytes([0x43, 0x21]))
    _need(response[at - 1] == 0x81, f"{run[0]}: the put header before the attachment is not 0x81")
    plain = response[: at - 1] + bytes([0x01]) + response[at + 2 + 33 :]
    return zenoh_wire.frame(data.INITIAL_SN, plain + final)


def under_unknown_key(run) -> bytes:
    """The server's first answer naming a key alias nobody declared: the RESPONSE carries the key as alias 9 in the sender's
    mapping, in place of the key in full."""
    response, final = forward.split_reply(answer_message(run))
    length, after = zenoh_wire.read_leb128(response, 3)
    _need(response[0] & 0x20 != 0, f"{run[0]}: the answer does not name its key in full")
    named = bytes([response[0] & ~0x20]) + response[1:2] + bytes([UNKNOWN_ALIAS]) + response[after + length :]
    return zenoh_wire.frame(data.INITIAL_SN, named + final)


def end_alone(run) -> bytes:
    """A RESPONSE_FINAL by itself, for a request nobody made, in a FRAME at the initial sequence number."""
    _, final = forward.split_reply(answer_message(run))
    return zenoh_wire.frame(data.INITIAL_SN, final)


def with_ids(run, new: int) -> bytes:
    """The server's first RESPONSE alone under the id `new`, in a FRAME at the initial sequence number, so only the check of the
    RESPONSE's own id can refuse it. The ids are one byte here, as every id of the three runs is."""
    response, _ = forward.split_reply(answer_message(run))
    return zenoh_wire.frame(data.INITIAL_SN, forward.with_id(response, new))


def answer_twice(run) -> bytes:
    """The server's first answer, the RESPONSE and the RESPONSE_FINAL, and then its RESPONSE again under the same id: the end
    cleared the forwarded id, so the second RESPONSE has no call to answer."""
    response, final = forward.split_reply(answer_message(run))
    return zenoh_wire.frame(data.INITIAL_SN, response + final + response)


def end_under(run, new: int) -> bytes:
    """The RESPONSE_FINAL of the server's first answer, alone, under the id `new`."""
    _, final = forward.split_reply(answer_message(run))
    return zenoh_wire.frame(data.INITIAL_SN, forward.with_id(final, new))


def refused_inputs() -> tuple[tuple[str, str, bytes], ...]:
    """(label, class, bytes). The first three are the message a session is asked to write, and the last is a batch it is fed."""
    run = data.RUNS[0]
    message = forward.forwarded_message(run, 0)
    return (
        ("plain-session-cannot-send-a-routed-message", "invalid-config", message),
        ("router-cannot-send-before-it-is-open", "not-open", message),
        ("router-cannot-send-an-empty-message", "encode", b""),
        # The server's answer, its message untouched, in a FRAME at the sequence number a fresh session expects, so only the
        # session's role can refuse it.
        ("plain-session-refuses-the-answer-of-a-server", "unsupported-message", at_first_sequence(run)),
        ("router-refuses-an-answer-nobody-forwarded", "unexpected-message", at_first_sequence(run)),
        ("router-refuses-an-answer-under-another-id", "unexpected-message", with_ids(run, OTHER_ID)),
        ("router-refuses-a-second-answer-after-the-end", "unexpected-message", answer_twice(run)),
        ("router-refuses-an-end-nobody-forwarded", "unexpected-message", end_alone(run)),
        ("router-refuses-an-end-under-another-id", "unexpected-message", end_under(run, OTHER_ID)),
        ("router-refuses-an-answer-with-no-attachment", "unexpected-message", without_attachment(run)),
        ("router-refuses-an-answer-under-an-unknown-key", "invalid-keyexpr", under_unknown_key(run)),
        ("plain-session-refuses-an-end-nobody-asked-for", "unexpected-message", end_alone(run)),
    )


def check_runs() -> None:
    forward.check_runs()
    for run in data.RUNS:
        if run[0] == "unmatched":
            continue
        first, _ = forward.frame_parts(bytes.fromhex(run[1][5][0]))
        second, _ = forward.frame_parts(bytes.fromhex(run[1][5][1]))
        _need(second == (first + 1) & 0xFFFFFFFF, f"{run[0]}: the router's two frames to the server are not consecutive")
        c_first, _ = forward.frame_parts(bytes.fromhex(run[2][5][0]))
        c_second, _ = forward.frame_parts(bytes.fromhex(run[2][5][1]))
        _need(c_second == (c_first + 1) & 0xFFFFFFFF, f"{run[0]}: the router's two frames to the caller are not consecutive")


def good_lines() -> list[str]:
    check_runs()
    lines: list[str] = []
    for run in runs():
        name = run[0]
        lines.append(f"{KIND} fed {name} server={run[1][1]} caller={run[2][1]}")
        if name == "unmatched":
            frame = bytes.fromhex(run[2][5][0])
            lines.append(f"{KIND} ended {name} 0 sn={forward.frame_parts(frame)[0]} frame={hexed(frame)}")
            lines.append(f"{KIND} ok {name}")
            continue
        for number in range(len(run[2][4])):
            frame = bytes.fromhex(run[1][5][number])
            lines.append(f"{KIND} forwarded {name} {number} sn={forward.frame_parts(frame)[0]} frame={hexed(frame)}")
            response, final = answer_parts(run, number)
            # The session raises one reply and one end, delivers the payload of the RESPONSE, made no request of its own, and holds
            # no forwarded id once the end has come.
            lines.append(
                f"{KIND} answered {name} {number} events=1+1 reply-id={forward.request_id(response)} "
                f"final-id={forward.request_id(final)} payload={hexed(payload_of(response))} own-request=none forwarded=none "
                f"response={hexed(response)} final={hexed(final)}"
            )
            reply = bytes.fromhex(run[2][5][number])
            lines.append(f"{KIND} replied {name} {number} sn={forward.frame_parts(reply)[0]} frame={hexed(reply)}")
        lines.append(f"{KIND} ok {name}")
    for label, cls, raw in refused_inputs():
        state, forwarded = REFUSAL_STATE[label]
        lines.append(f"{KIND} refused {label} {cls} state={state} forwarded={forwarded} {hexed(raw)}")
    return lines


def judge(lines: list[str]) -> tuple[int, int]:
    """The printed transcript must equal the one built here, line for line. Returns (cases, refusals)."""
    wanted = good_lines()
    for line in lines:
        _need(line.startswith(f"{KIND} "), f"{KIND}: a record that is not a router session exam line: {line!r}")
        _need(line == line.strip() and "  " not in line, f"{KIND}: a line with stray spaces: {line!r}")
    missing = [line for line in wanted if line not in lines]
    extra = [line for line in lines if line not in wanted]
    _need(not missing, f"{KIND} lines missing: {[m[:90] for m in missing[:3]]}")
    _need(not extra, f"{KIND} lines the exam does not build: {[x[:90] for x in extra[:3]]}")
    _need(len(lines) == len(wanted), f"{KIND}: {len(lines)} lines, the exam builds {len(wanted)}; a line is repeated")
    _need(lines == wanted, f"{KIND}: the lines are not in the order the exam runs them")
    refusals = sum(1 for line in wanted if line.startswith(f"{KIND} refused "))
    return len(wanted) - refusals, refusals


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

    def bump_sn(frame: str) -> str:
        # The sequence number is the LEB128 after the one-byte header; add one to its first byte.
        first = int(frame[2:4], 16)
        return frame[:2] + f"{(first ^ 0x01):02x}" + frame[4:]

    cases = [
        ("a second frame to the server that skips a sequence number", edit(0, 1, 5, 1, bump_sn), "not consecutive"),
        ("a second frame to the caller that skips a sequence number", edit(0, 2, 5, 1, bump_sn), "not consecutive"),
    ]
    refused = 0
    try:
        for label, runs_, reason in cases:
            data.RUNS = runs_
            try:
                check_runs()
            except (RouterSessionExamError, forward.RouterForwardExamError) as error:
                _need(reason in str(error), f"control: {label} was refused for another reason: {error!r}")
                refused += 1
                continue
            raise RouterSessionExamError(f"control: the reference check accepted {label}")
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

    kinds = {kind: [i for i, line in enumerate(good) if line.startswith(f"{KIND} {kind} ")] for kind in ("fed", "forwarded", "answered", "replied", "ended", "ok", "refused")}
    out: list[tuple[str, list[str]]] = [
        ("an empty transcript", []),
        ("a line that is not a router session exam line", [*good, "routerdec ok forward-2"]),
        ("a line repeated", [*good, good[0]]),
        ("a line with a doubled space", [good[1].replace(" ", "  ", 1), good[0], *good[2:]]),
        ("the first two lines swapped", swapped(0, 1)),
        ("the first and last lines swapped", swapped(0, len(good) - 1)),
        ("a reply moved ahead of the forwarded request", swapped(kinds["forwarded"][0], kinds["replied"][0])),
        ("an answer moved ahead of its forwarded request", swapped(kinds["forwarded"][0], kinds["answered"][0])),
        ("a refusal moved ahead of the runs", swapped(kinds["fed"][0], kinds["refused"][0])),
        ("the first two refusals swapped", swapped(kinds["refused"][0], kinds["refused"][1])),
    ]
    for index, line in enumerate(good):
        out.append((f"line {index} missing ({line[:44]})", [*good[:index], *good[index + 1 :]]))
    for kind in ("fed", "forwarded", "answered", "replied", "ended"):
        for index in kinds[kind]:
            fields = good[index].split(" ")
            last = fields[-1]
            changed = last[:-1] + ("0" if last[-1] != "0" else "1")
            out.append((f"{kind} line {index} with a changed last field", [*good[:index], " ".join([*fields[:-1], changed]), *good[index + 1 :]]))
    classes = sorted({line.split(" ")[3] for line in good if line.startswith(f"{KIND} refused ")})
    for cls in classes:
        index = next(i for i in kinds["refused"] if good[i].split(" ")[3] == cls)
        other = next(c for c in classes if c != cls)
        out.append((f"the {good[index].split(' ')[2]} refusal reported as {other}", replaced(index, good[index].replace(f" {cls} ", f" {other} ", 1))))
    answered_first = kinds["answered"][0]
    out += [
        ("an answer that raised no events", replaced(answered_first, good[answered_first].replace("events=1+1", "events=0+0", 1))),
        ("an answer that raised a reply and no end", replaced(answered_first, good[answered_first].replace("events=1+1", "events=1+0", 1))),
        ("an answer that raised two replies", replaced(answered_first, good[answered_first].replace("events=1+1", "events=2+1", 1))),
        ("an answer that delivered another payload", replaced(answered_first, re.sub(r"payload=\w+", "payload=00", good[answered_first], count=1))),
        ("an answer that delivered no payload", replaced(answered_first, re.sub(r"payload=\w+", "payload=-", good[answered_first], count=1))),
        ("an answer that left a request of its own", replaced(answered_first, good[answered_first].replace("own-request=none", "own-request=1", 1))),
        ("an answer that kept the forwarded id", replaced(answered_first, good[answered_first].replace("forwarded=none", "forwarded=1", 1))),
    ]
    for index in kinds["refused"]:
        fields = good[index].split(" ")
        state_at = next(n for n, field in enumerate(fields) if field.startswith("state="))
        other_state = "state=idle" if fields[state_at] != "state=idle" else "state=open"
        other_id = "forwarded=none" if fields[state_at + 1] != "forwarded=none" else "forwarded=1"
        out.append((f"the {fields[2]} refusal in another state", [*good[:index], " ".join([*fields[:state_at], other_state, *fields[state_at + 1 :]]), *good[index + 1 :]]))
        out.append((f"the {fields[2]} refusal holding another forwarded id", [*good[:index], " ".join([*fields[: state_at + 1], other_id, *fields[state_at + 2 :]]), *good[index + 1 :]]))
    first, second = kinds["forwarded"][0], kinds["forwarded"][1]
    answered = kinds["answered"][0]
    replied = kinds["replied"][0]
    out += [
        ("a forwarded request at the sequence number of the next frame", replaced(first, re.sub(r"sn=(\d+)", lambda m: f"sn={int(m.group(1)) + 1}", good[first], count=1))),
        ("the second forwarded request at the first one's sequence number", replaced(second, re.sub(r"sn=\d+", re.search(r"sn=\d+", good[first]).group(0), good[second], count=1))),
        ("an answer under the caller's id", replaced(answered, good[answered].replace("reply-id=1", "reply-id=7", 1))),
        ("a final under another id", replaced(answered, good[answered].replace("final-id=1", "final-id=2", 1))),
        ("a reply written at the server's sequence number", replaced(replied, re.sub(r"sn=\d+", re.search(r"sn=\d+", good[first]).group(0), good[replied], count=1))),
        ("an answer with no RESPONSE_FINAL", replaced(answered, re.sub(r"final=\S+", "final=-", good[answered], count=1))),
    ]
    for index in kinds["refused"]:
        fields = good[index].split(" ")
        if fields[-1] == "-":
            continue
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
            raise RouterSessionExamError(f"control: {label} did not change the transcript")
        if tuple(lines) in seen:
            raise RouterSessionExamError(f"control: {label} equals {seen[tuple(lines)]}")
        seen[tuple(lines)] = label
        try:
            judge(lines)
        except RouterSessionExamError:
            refused += 1
            continue
        raise RouterSessionExamError(f"control: the router session judge accepted {label}")
    return refused


def all_controls() -> int:
    return transcript_controls() + reference_controls()


# What the item fixes, held here as well so the gate stays correct after the item is closed and moved to .tasks/terminal.
PINNED_CASES = 31
PINNED_REFUSALS = len(REFUSALS)
PINNED_CONTROLS = 113


def item_pins() -> tuple[int, int]:
    """The case and control counts the item's acceptances fix, or (0, 0) when the item is not in `.tasks/items`."""
    if not ITEM.is_file():
        return 0, 0
    text = ITEM.read_text(encoding="utf-8")
    cases = re.search(r'h\.count "casesObserved" (\d+)', text)
    controls = re.search(r'h\.count "negativeControlsRefused" (\d+)', text)
    return (int(cases.group(1)) if cases else 0, int(controls.group(1)) if controls else 0)
