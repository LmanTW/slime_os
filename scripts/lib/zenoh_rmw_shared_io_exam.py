"""Judge the shared transport: one `NetworkIo` behind two links.

A node that holds two connections of the network service drives two links, and `NetworkIo` takes `&mut self` for every operation, so
two links that each held it would not compile. `zenoh_rmw_shared_io::Shared` owns the transport behind a `RefCell`, and a `Wire` is
one connection's view of it. This exam judges what the wrapper does with two connections of one scripted transport.

The Rust test `zenoh_rmw_shared_io::tests::the_shared_io_exam` is given two byte strings from the first captured run of
`zenoh_rmw_router_forward_data`: the call the caller wrote and the answer the server wrote. It prints one `[zenoh-exam] sharedio ...`
line for each thing it did, and this module builds the whole transcript from those bytes. The Rust must print it, line for line:

* each stream reads the bytes of its own connection and no other, and writes land on the connection that was written;
* the order in which the transport saw the connections;
* a connection with nothing to read answers would-block, which moves nothing;
* a reset on one connection ends that stream and not the other, and an end of stream is that stream's own;
* a borrow held across an operation ends the stream as a reset and does not panic, and the stream works again once it is free;
* the reduction of a service reply to what a stream needs, for five replies.

The adapter for the network service's own `NetworkIo` needs `component-runtime` and a service, so no host test reaches it. The exam
judges the reduction it calls, and the item names the adapter as a limit. Like the other judges, this one is trusted only after it
refuses a mutation of an honest transcript.
"""

from __future__ import annotations

import re

import zenoh_rmw_router_forward_data as data
import zenoh_rmw_router_forward_exam as forward
import zenoh_rmw_router_link_forward_exam as link
import zenoh_rmw_router_session_exam as session
from harness import ROOT

ITEM = ROOT / ".tasks" / "items" / "zenoh-rmw-shared-io.zt"

KIND = "sharedio"
hexed = link.hexed
framed = link.framed

# (label, flags the test fed, line tail). `reply_from` reduces a service reply to success, status, bytes moved and whether the stream
# ended. The end flag is 1. A reply carries the end only when its flags equal it, so flags of 3, which contain the bit, do not.
REPLIES = (
    ("sent", 0, "success=true status=0 moved=5 end=false"),
    ("blocked", 0, "success=false status=-4 moved=0 end=false"),
    ("reset", 0, "success=false status=-8 moved=0 end=false"),
    ("ended", 1, "success=true status=0 moved=0 end=true"),
    ("flagged-with-bytes", 1, "success=true status=0 moved=3 end=true"),
    ("flagged-and-more", 3, "success=true status=0 moved=0 end=false"),
    # The end flag decides the end whatever the status says: a failed reply that carries it is still the end.
    ("flagged-and-reset", 1, "success=false status=-8 moved=0 end=true"),
)


class SharedIoExamError(Exception):
    pass


def _need(condition: bool, message: str) -> None:
    if not condition:
        raise SharedIoExamError(message)


def runs() -> tuple[tuple, ...]:
    return data.RUNS


def check_runs() -> None:
    link.check_runs()


def stream_bytes() -> tuple[bytes, bytes]:
    """The two byte strings the test is given: the caller's first call and the server's first answer, each behind the stream prefix."""
    run = data.RUNS[0]
    first = framed(bytes.fromhex(run[2][4][0]))
    second = framed(bytes.fromhex(run[1][4][session.declared(run)]))
    return first, second


def good_lines() -> list[str]:
    check_runs()
    first, second = stream_bytes()
    lines = [
        f"{KIND} read second moved={len(second)} bytes={hexed(second)}",
        f"{KIND} read first moved={len(first)} bytes={hexed(first)}",
        f"{KIND} wrote first moved={len(second)}",
        f"{KIND} wrote second moved={len(first)}",
        f"{KIND} carried first={hexed(second)} second={hexed(first)}",
        f"{KIND} order recv 1,recv 0,send 0,send 1",
        f"{KIND} idle first moved=0",
        f"{KIND} flagged first moved=3 eof=false",
        f"{KIND} reset first=Reset second=moved {len(second)}",
        f"{KIND} end second moved=0 eof=true first-eof=false",
        f"{KIND} held send=Reset recv=Reset",
        f"{KIND} freed moved={len(second)}",
    ]
    lines += [f"{KIND} reply {label} flags={flags} {tail}" for label, flags, tail in REPLIES]
    return lines


def judge(lines: list[str]) -> tuple[int, int]:
    """The printed transcript must equal the one built here, line for line. Returns (cases, 0)."""
    wanted = good_lines()
    for line in lines:
        _need(line.startswith(f"{KIND} "), f"{KIND}: a record that is not a shared io exam line: {line!r}")
        _need(line == line.strip() and "  " not in line, f"{KIND}: a line with stray spaces: {line!r}")
    missing = [line for line in wanted if line not in lines]
    extra = [line for line in lines if line not in wanted]
    _need(not missing, f"{KIND} lines missing: {[m[:90] for m in missing[:3]]}")
    _need(not extra, f"{KIND} lines the exam does not build: {[x[:90] for x in extra[:3]]}")
    _need(len(lines) == len(wanted), f"{KIND}: {len(lines)} lines, the exam builds {len(wanted)}; a line is repeated")
    _need(lines == wanted, f"{KIND}: the lines are not in the order the exam runs them")
    return len(wanted), 0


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
            except (SharedIoExamError, link.RouterLinkForwardExamError, session.RouterSessionExamError, forward.RouterForwardExamError) as error:
                _need(reason in str(error), f"control: {label} was refused for another reason: {error!r}")
                refused += 1
                continue
            raise SharedIoExamError(f"control: the reference check accepted {label}")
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

    def at(prefix: str) -> int:
        return next(i for i, line in enumerate(good) if line.startswith(f"{KIND} {prefix}"))

    read_second, read_first, wrote_first, carried, order = at("read second"), at("read first"), at("wrote first"), at("carried"), at("order")
    reset, end, held, freed = at("reset"), at("end"), at("held"), at("freed")
    out: list[tuple[str, list[str]]] = [
        ("an empty transcript", []),
        ("a line that is not a shared io exam line", [*good, "pair ok forward-2"]),
        ("a line repeated", [*good, good[0]]),
        ("a line with a doubled space", [good[1].replace(" ", "  ", 1), good[0], *good[2:]]),
        ("the first two lines swapped", swapped(0, 1)),
        ("the first and last lines swapped", swapped(0, len(good) - 1)),
        ("a write moved ahead of the reads", swapped(read_first, wrote_first)),
        ("a reset moved ahead of the end", swapped(reset, end)),
    ]
    for index, line in enumerate(good):
        out.append((f"line {index} missing ({line[:44]})", [*good[:index], *good[index + 1 :]]))
    for index in (read_second, read_first, carried):
        fields = good[index].split(" ")
        last = fields[-1]
        changed = last[:-1] + ("0" if last[-1] != "0" else "1")
        out.append((f"line {index} with a changed last field", [*good[:index], " ".join([*fields[:-1], changed]), *good[index + 1 :]]))
    first, second = stream_bytes()
    out += [
        ("a first stream that read the second connection's bytes", replaced(read_first, good[read_first].replace(hexed(first), hexed(second), 1))),
        ("a second stream that read the first connection's bytes", replaced(read_second, good[read_second].replace(hexed(second), hexed(first), 1))),
        ("a first stream that read only part of its bytes", replaced(read_first, re.sub(r"moved=\d+", f"moved={len(first) - 1}", good[read_first], count=1))),
        ("a write that landed on the other connection", replaced(carried, f"{KIND} carried first={hexed(first)} second={hexed(second)}")),
        ("a write that moved nothing", replaced(wrote_first, good[wrote_first].replace(f"moved={len(second)}", "moved=0", 1))),
        ("connections seen in the other order", replaced(order, f"{KIND} order recv 0,recv 1,send 1,send 0")),
        ("an operation the transport never saw", replaced(order, f"{KIND} order recv 1,recv 0,send 0")),
        ("a reset that ended the second stream", replaced(reset, good[reset].replace(f"second=moved {len(second)}", "second=Reset", 1))),
        ("a reset that did not end the first stream", replaced(reset, good[reset].replace("first=Reset", f"first=moved {len(first)}", 1))),
        ("a reset reported as closed", replaced(reset, good[reset].replace("first=Reset", "first=Closed", 1))),
        ("an end that set eof on the first stream", replaced(end, good[end].replace("first-eof=false", "first-eof=true", 1))),
        ("an end the second stream did not see", replaced(end, good[end].replace("eof=true", "eof=false", 1))),
        ("an end that moved bytes", replaced(end, good[end].replace("moved=0", "moved=1", 1))),
        ("a held borrow that moved bytes on a send", replaced(held, f"{KIND} held send=moved {len(second)} recv=Reset")),
        ("a held borrow that moved bytes on a receive", replaced(held, f"{KIND} held send=Reset recv=moved {len(second)}")),
        ("a held borrow reported as closed on a send", replaced(held, f"{KIND} held send=Closed recv=Reset")),
        ("a held borrow reported as closed on a receive", replaced(held, f"{KIND} held send=Reset recv=Closed")),
        ("a stream that stayed down after the borrow was freed", replaced(freed, f"{KIND} freed Reset")),
        ("a freed borrow that moved nothing", replaced(freed, good[freed].replace(f"moved={len(second)}", "moved=0", 1))),
    ]
    for label, flags, tail in REPLIES:
        index = at(f"reply {label} ")
        flipped = tail.replace("success=true", "success=X").replace("success=false", "success=true").replace("success=X", "success=false")
        out.append((f"the {label} reply with its success inverted", replaced(index, f"{KIND} reply {label} flags={flags} {flipped}")))
        out.append((f"the {label} reply with other flags", replaced(index, f"{KIND} reply {label} flags={flags + 4} {tail}")))
    sent, ended, blocked = at("reply sent"), at("reply ended"), at("reply blocked")
    more, flagged, reset_flag = at("reply flagged-and-more"), at("flagged first"), at("reply flagged-and-reset")
    out += [
        ("a failed reply that carried the end flag was not the end", replaced(reset_flag, good[reset_flag].replace("end=true", "end=false", 1))),
        ("flags that contain the end bit read as the end", replaced(more, good[more].replace("end=false", "end=true", 1))),
        ("data that carried the end flag ended the stream", replaced(flagged, good[flagged].replace("eof=false", "eof=true", 1))),
        ("data that carried the end flag was dropped", replaced(flagged, good[flagged].replace("moved=3", "moved=0", 1))),
        ("a plain send that ended the stream", replaced(sent, good[sent].replace("end=false", "end=true", 1))),
        ("an end that did not end the stream", replaced(ended, good[ended].replace("end=true", "end=false", 1))),
        ("a would-block that dropped its status", replaced(blocked, good[blocked].replace("status=-4", "status=0", 1))),
        ("a send that dropped its byte count", replaced(sent, good[sent].replace("moved=5", "moved=0", 1))),
    ]
    return out


def transcript_controls() -> int:
    good = good_lines()
    cases, refusals = judge(good)
    _need((cases, refusals) == (PINNED_CASES, 0), f"{KIND}: the honest transcript is {cases} cases and {refusals} refusals")
    refused = 0
    seen: dict[tuple[str, ...], str] = {}
    for label, lines in transcript_mutations():
        if lines == good:
            raise SharedIoExamError(f"control: {label} did not change the transcript")
        if tuple(lines) in seen:
            raise SharedIoExamError(f"control: {label} equals {seen[tuple(lines)]}")
        seen[tuple(lines)] = label
        try:
            judge(lines)
        except SharedIoExamError:
            refused += 1
            continue
        raise SharedIoExamError(f"control: the shared io judge accepted {label}")
    return refused


def all_controls() -> int:
    return transcript_controls() + reference_controls()


# What the item fixes, held here as well so the gate stays correct after the item is closed and moved to .tasks/terminal.
PINNED_CASES = 19
PINNED_CONTROLS = 73


def item_pins() -> tuple[int, int]:
    """The case and control counts the item's acceptances fix, or (0, 0) when the item is not in `.tasks/items`."""
    if not ITEM.is_file():
        return 0, 0
    text = ITEM.read_text(encoding="utf-8")
    cases = re.search(r'h\.count "casesObserved" (\d+)', text)
    controls = re.search(r'h\.count "negativeControlsRefused" (\d+)', text)
    return (int(cases.group(1)) if cases else 0, int(controls.group(1)) if controls else 0)
