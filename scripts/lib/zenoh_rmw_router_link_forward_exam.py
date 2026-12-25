"""Judge what a Profile 0 link with the router role queues when it forwards a ROS service call.

The router-role session writes the FRAME of a forwarded call and its reply, and takes the answer of a server
(`zenoh_rmw_router_session_exam`). A link carries a session over a byte stream: it puts a 2-byte length prefix in front of each
batch, writes one batch at a time, and reads the stream a byte or a batch at a time. This exam judges that the link carries the
session's forwarding through that stream and changes nothing about it.

The Rust test `zenoh_link::router_forward_tests::the_router_link_forward_exam` opens a router-role link for the server and one for
the caller of each run of `zenoh_rmw_router_forward_data`, from the router's own INIT_ACK and OPEN_ACK, over a scripted stream. It
prints one `[zenoh-exam] linkforward ...` line for each thing it did, and this module builds the whole transcript from the captured
bytes and `zenoh_wire`. The Rust must print it, line for line:

* the batch the link wrote for each forwarded REQUEST and each reply, which is the router's FRAME behind the length prefix, in each
  of the three ways a stream is fed: whole, a byte at a time, and coalesced;
* the answer the server wrote, fed through the stream, and what the link holds after the pump: the request it forwarded, and none
  once the answer has ended it;
* the refusals, each with its class and the input it was fed.

The bytes are the captures'. The link's own bytes are not fixtures. Like the other judges, this one is trusted only after it
refuses a mutation of an honest transcript.
"""

from __future__ import annotations

import re

import zenoh_rmw_router_forward_data as data
import zenoh_rmw_router_forward_exam as forward
import zenoh_rmw_router_session_exam as session
from harness import ROOT

ITEM = ROOT / ".tasks" / "items" / "zenoh-rmw-router-link-forward.zt"

KIND = "linkforward"
# The three ways the stream reaches the link.
MODES = ("whole", "bytewise", "coalesced")

# (label, class). Each is refused on an input the exam builds, and the Rust test prints the input's bytes.
REFUSALS = (
    ("plain-link-cannot-forward", "invalid-config"),
    ("router-link-cannot-forward-before-it-is-open", "not-open"),
    ("router-link-cannot-forward-while-a-batch-waits", "send-busy"),
    ("router-link-refuses-an-answer-nobody-forwarded", "unexpected-message"),
    ("router-link-refuses-a-stale-handle", "stale-handle"),
    ("router-link-refuses-a-stale-handle-while-a-batch-waits", "stale-handle"),
    ("router-link-refuses-a-stale-handle-before-it-is-open", "stale-handle"),
    ("router-link-cannot-release-with-a-stale-handle", "stale-handle"),
    ("router-link-cannot-release-with-no-call", "unexpected-message"),
    ("plain-link-cannot-release", "invalid-config"),
)


# For each refusal, whether a batch is queued after it (1 or 0) and the id of the call the link still holds. A refusal of a write or a
# release writes no byte of its own and frees nothing: the busy write leaves the first batch waiting, and a stale release leaves the
# call held. A refusal of the stream is different: it ends the link, which queues a CLOSE.
REFUSAL_STATE = {
    "plain-link-cannot-forward": ("0", "none"),
    "router-link-cannot-forward-before-it-is-open": ("0", "none"),
    "router-link-cannot-forward-while-a-batch-waits": ("1", "none"),
    # A refusal of the stream ends the link, and the link queues a CLOSE that waits for the next pump (`fail` in the link).
    "router-link-refuses-an-answer-nobody-forwarded": ("1", "none"),
    "router-link-refuses-a-stale-handle": ("0", "none"),
    "router-link-refuses-a-stale-handle-while-a-batch-waits": ("1", "none"),
    "router-link-refuses-a-stale-handle-before-it-is-open": ("0", "none"),
    "router-link-cannot-release-with-a-stale-handle": ("0", "7"),
    "router-link-cannot-release-with-no-call": ("0", "none"),
    "plain-link-cannot-release": ("0", "none"),
}


class RouterLinkForwardExamError(Exception):
    pass


def _need(condition: bool, message: str) -> None:
    if not condition:
        raise RouterLinkForwardExamError(message)


def hexed(raw: bytes) -> str:
    return raw.hex() if raw else "-"


def framed(batch: bytes) -> bytes:
    """A batch with the 2-byte little-endian length prefix a stream carries."""
    return len(batch).to_bytes(2, "little") + batch


def runs() -> tuple[tuple, ...]:
    return data.RUNS


def reads(mode: str, fed: bytes) -> int:
    """How many pumps read a byte while `fed` reaches the link in `mode`. A byte-at-a-time feed is one pump per byte. A whole or
    coalesced feed is read in one pump: the link reads the prefix and the body of a batch together."""
    if mode == "bytewise":
        return len(fed)
    return 1


def declared_reads(mode: str, batches: list[bytes]) -> int:
    """How many pumps read a byte while the server's declaration batches reach the link in `mode`. A whole feed writes one batch at a
    time, a coalesced feed writes them all at once, and a bytewise feed writes one byte at a time."""
    if mode == "bytewise":
        return sum(len(batch) for batch in batches)
    if mode == "coalesced":
        return 1
    return len(batches)


def forwarding_runs() -> tuple[tuple, ...]:
    """The two runs in which the router forwarded a call. The third has no complete queryable and forwards nothing."""
    return tuple(run for run in data.RUNS if run[0] != "unmatched")


def refused_inputs() -> tuple[tuple[str, str, bytes], ...]:
    """(label, class, bytes): the message the link is asked to write, or the answer it is fed."""
    run = data.RUNS[0]
    message = forward.frame_parts(bytes.fromhex(run[1][5][0]))[1]
    return (
        ("plain-link-cannot-forward", "invalid-config", message),
        ("router-link-cannot-forward-before-it-is-open", "not-open", message),
        ("router-link-cannot-forward-while-a-batch-waits", "send-busy", message),
        ("router-link-refuses-an-answer-nobody-forwarded", "unexpected-message", session.at_first_sequence(run)),
        ("router-link-refuses-a-stale-handle", "stale-handle", message),
        ("router-link-refuses-a-stale-handle-while-a-batch-waits", "stale-handle", message),
        ("router-link-refuses-a-stale-handle-before-it-is-open", "stale-handle", message),
        ("router-link-cannot-release-with-a-stale-handle", "stale-handle", b""),
        ("router-link-cannot-release-with-no-call", "unexpected-message", b""),
        ("plain-link-cannot-release", "invalid-config", b""),
    )


def check_runs() -> None:
    session.check_runs()
    _need(len(forwarding_runs()) == 2, "the item names two runs that forward")


def good_lines() -> list[str]:
    check_runs()
    lines: list[str] = []
    for run in forwarding_runs():
        name = run[0]
        lines.append(f"{KIND} fed {name} server={run[1][1]} caller={run[2][1]}")
        for mode in MODES:
            declarations = [framed(bytes.fromhex(h)) for h in run[1][4][: session.declared(run)]]
            lines.append(f"{KIND} declared {name} {mode} count={session.declared(run)} reads={declared_reads(mode, declarations)} state=open")
            for number in range(len(run[2][4])):
                call = bytes.fromhex(run[2][4][number])
                lines.append(f"{KIND} called {name} {mode} {number} held={forward.request_id(forward.frame_parts(call)[1])} reads={reads(mode, framed(call))} fed={hexed(framed(call))}")
                request = bytes.fromhex(run[1][5][number])
                lines.append(f"{KIND} forwarded {name} {mode} {number} held=none wrote={hexed(framed(request))}")
                lines.append(f"{KIND} forwarding {name} {mode} {number} forwarded={forward.request_id(forward.frame_parts(request)[1])}")
                answer = bytes.fromhex(run[1][4][session.declared(run) + number])
                lines.append(f"{KIND} answered {name} {mode} {number} forwarded=none reads={reads(mode, framed(answer))} fed={hexed(framed(answer))}")
                reply = bytes.fromhex(run[2][5][number])
                lines.append(f"{KIND} replied {name} {mode} {number} wrote={hexed(framed(reply))}")
                lines.append(f"{KIND} released {name} {mode} {number} held=none")
        lines.append(f"{KIND} ok {name}")
    # A write refused as busy spends no sequence number: the write that follows it takes the number after the first.
    first = forward.frame_parts(bytes.fromhex(data.RUNS[0][1][5][0]))[0]
    retried = forward.frame_parts(bytes.fromhex(data.RUNS[0][1][5][0]))[1]
    lines.append(f"{KIND} retried sn={first + 1} wrote={hexed(framed(session.zenoh_wire.frame(first + 1, retried)))}")
    for label, cls, raw in refused_inputs():
        queued, held = REFUSAL_STATE[label]
        lines.append(f"{KIND} refused {label} {cls} queued={queued} held={held} {hexed(raw)}")
    return lines


def judge(lines: list[str]) -> tuple[int, int]:
    """The printed transcript must equal the one built here, line for line. Returns (cases, refusals)."""
    wanted = good_lines()
    for line in lines:
        _need(line.startswith(f"{KIND} "), f"{KIND}: a record that is not a router link forward exam line: {line!r}")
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
        part = list(runs_[run][side])
        frames = list(part[group])
        frames[index] = change(frames[index])
        part[group] = tuple(frames)
        runs_[run][side] = tuple(part)
        return tuple(tuple(r) for r in runs_)

    def bump_sn(frame: str) -> str:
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
            except (RouterLinkForwardExamError, session.RouterSessionExamError, forward.RouterForwardExamError) as error:
                _need(reason in str(error), f"control: {label} was refused for another reason: {error!r}")
                refused += 1
                continue
            raise RouterLinkForwardExamError(f"control: the reference check accepted {label}")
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

    kinds = {kind: [i for i, line in enumerate(good) if line.startswith(f"{KIND} {kind} ")] for kind in ("fed", "declared", "called", "forwarded", "forwarding", "answered", "replied", "released", "retried", "ok", "refused")}
    out: list[tuple[str, list[str]]] = [
        ("an empty transcript", []),
        ("a line that is not a router link forward exam line", [*good, "routersess ok forward-2"]),
        ("a line repeated", [*good, good[0]]),
        ("a line with a doubled space", [good[1].replace(" ", "  ", 1), good[0], *good[2:]]),
        ("the first two lines swapped", swapped(0, 1)),
        ("the first and last lines swapped", swapped(0, len(good) - 1)),
        ("a reply moved ahead of its answer", swapped(kinds["answered"][0], kinds["replied"][0])),
        ("an answer moved ahead of the forwarded request", swapped(kinds["forwarded"][0], kinds["answered"][0])),
        ("a refusal moved ahead of the runs", swapped(kinds["fed"][0], kinds["refused"][0])),
        ("the first two refusals swapped", swapped(kinds["refused"][0], kinds["refused"][1])),
    ]
    for index, line in enumerate(good):
        out.append((f"line {index} missing ({line[:44]})", [*good[:index], *good[index + 1 :]]))
    for kind in ("fed", "called", "forwarded", "answered", "replied"):
        for index in kinds[kind][:6]:
            fields = good[index].split(" ")
            last = fields[-1]
            changed = last[:-1] + ("0" if last[-1] != "0" else "1")
            out.append((f"{kind} line {index} with a changed last field", [*good[:index], " ".join([*fields[:-1], changed]), *good[index + 1 :]]))
    classes = sorted({line.split(" ")[3] for line in good if line.startswith(f"{KIND} refused ")})
    for cls in classes:
        index = next(i for i in kinds["refused"] if good[i].split(" ")[3] == cls)
        other = next(c for c in classes if c != cls)
        out.append((f"the {good[index].split(' ')[2]} refusal reported as {other}", replaced(index, good[index].replace(f" {cls} ", f" {other} ", 1))))
    called, released, retried = kinds["called"][0], kinds["released"][0], kinds["retried"][0]
    out += [
        ("a call the link did not hold", replaced(called, good[called].replace("held=7", "held=none", 1))),
        ("a call held under the router's id", replaced(called, good[called].replace("held=7", "held=1", 1))),
        ("a release that left the call held", replaced(released, good[released].replace("held=none", "held=7", 1))),
        ("a retried write at the number a refused write spent", replaced(retried, re.sub(r"sn=(\d+)", lambda m: f"sn={int(m.group(1)) + 1}", good[retried], count=1))),
        ("a retried write at the first number", replaced(retried, re.sub(r"sn=(\d+)", lambda m: f"sn={int(m.group(1)) - 1}", good[retried], count=1))),
    ]
    declared_first = kinds["declared"][0]
    out += [
        ("the server's declarations counted wrong", replaced(declared_first, good[declared_first].replace("count=3", "count=2", 1))),
        ("the server's link not open after its declarations", replaced(declared_first, good[declared_first].replace("state=open", "state=other", 1))),
    ]
    forwarding = kinds["forwarding"][0]
    answered = kinds["answered"][0]
    forwarded = kinds["forwarded"][0]
    out += [
        ("a forwarded request held under the caller's id", replaced(forwarding, good[forwarding].replace("forwarded=1", "forwarded=7", 1))),
        ("a forwarded request held under no id", replaced(forwarding, good[forwarding].replace("forwarded=1", "forwarded=none", 1))),
        ("an answer that left the forwarded id held", replaced(answered, good[answered].replace("forwarded=none", "forwarded=1", 1))),
        ("a forwarded request written with no length prefix", replaced(forwarded, re.sub(r"wrote=\w\w\w\w", "wrote=", good[forwarded], count=1))),
        ("a forwarded request written with a longer prefix", replaced(forwarded, re.sub(r"wrote=\w\w\w\w", "wrote=ffff", good[forwarded], count=1))),
        ("a forwarded request written while a call was held", replaced(forwarded, good[forwarded].replace("held=none", "held=1", 1))),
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
            raise RouterLinkForwardExamError(f"control: {label} did not change the transcript")
        if tuple(lines) in seen:
            raise RouterLinkForwardExamError(f"control: {label} equals {seen[tuple(lines)]}")
        seen[tuple(lines)] = label
        try:
            judge(lines)
        except RouterLinkForwardExamError:
            refused += 1
            continue
        raise RouterLinkForwardExamError(f"control: the router link forward judge accepted {label}")
    return refused


def all_controls() -> int:
    return transcript_controls() + reference_controls()


# What the item fixes, held here as well so the gate stays correct after the item is closed and moved to .tasks/terminal.
PINNED_CASES = 93
PINNED_REFUSALS = len(REFUSALS)
PINNED_CONTROLS = 156


def item_pins() -> tuple[int, int]:
    """The case and control counts the item's acceptances fix, or (0, 0) when the item is not in `.tasks/items`."""
    if not ITEM.is_file():
        return 0, 0
    text = ITEM.read_text(encoding="utf-8")
    cases = re.search(r'h\.count "casesObserved" (\d+)', text)
    controls = re.search(r'h\.count "negativeControlsRefused" (\d+)', text)
    return (int(cases.group(1)) if cases else 0, int(controls.group(1)) if controls else 0)
