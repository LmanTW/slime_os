"""Judge the router pair: two router-role links and the router core, which move a ROS service call from a caller to a server and the
answer back.

Each link carries a session over its own stream (`zenoh_rmw_router_link_forward_exam`), and the core builds the messages it forwards
(`zenoh_rmw_router_forward_exam`). The pair is what joins them: it declares the server's queryable to the core, turns the call the
caller's link holds into the REQUEST the core reads, writes the core's output on the other link, and cuts the server's answer into the
RESPONSE and RESPONSE_FINAL the core reads.

The Rust test `zenoh_rmw_router_pair_tests::the_router_pair_exam` opens a router-role link for the server and one for the caller of
each run of `zenoh_rmw_router_forward_data`, from the router's own INIT_ACK and OPEN_ACK, over scripted streams. It prints one
`[zenoh-exam] pair ...` line for each thing it did, and this module builds the whole transcript from the captured bytes and
`zenoh_wire`. The Rust must print it, line for line:

* what the pair moved when the server's declarations arrived: the queryable the core holds, its alias and whether it is complete;
* for each call, what the pair moved and the bytes each link wrote: the FRAME the router wrote the server, the FRAME it wrote the
  caller, and the id the core holds in flight;
* the answer of the server, and the reply the caller's link wrote;
* three cases that change what the pair holds between the step that reads the answer and the step that writes it.

The bytes are the captures'. The pair's own bytes are not fixtures. Like the other judges, this one is trusted only after it refuses
a mutation of an honest transcript.
"""

from __future__ import annotations

import re

import zenoh_rmw_router_forward_data as data
import zenoh_rmw_router_forward_exam as forward
import zenoh_rmw_router_link_forward_exam as link
import zenoh_rmw_router_session_exam as session
import zenoh_wire
from harness import ROOT

ITEM = ROOT / ".tasks" / "items" / "zenoh-rmw-router-pair.zt"

KIND = "pair"
hexed = link.hexed
framed = link.framed

# The RESPONSE_FINAL the core writes to a caller for a call no complete queryable matches: the header with the Z flag, the id, and the
# two bytes of the QoS extension.
FINAL_TAIL = bytes([0x21, 0x0D])
# A batch of the owner's own that waits in the caller link when the answer arrives: a RESPONSE_FINAL under id 9.
OWNER_BATCH = bytes([0x9A, 0x09, 0x21, 0x0D])
# The batch the server's stream carries behind its answer: a KEEP_ALIVE.
KEEP_ALIVE = bytes([0x04])


class RouterPairExamError(Exception):
    pass


def _need(condition: bool, message: str) -> None:
    if not condition:
        raise RouterPairExamError(message)


def runs() -> tuple[tuple, ...]:
    return data.RUNS


def check_runs() -> None:
    link.check_runs()


def reply_sn(run) -> int:
    """The sequence number of the first FRAME the router wrote the caller."""
    return forward.frame_parts(bytes.fromhex(run[2][5][0]))[0]


def good_lines() -> list[str]:
    check_runs()
    lines: list[str] = []
    for run in data.RUNS:
        name = run[0]
        forwards = name != "unmatched"
        lines.append(f"{KIND} fed {name}")
        lines.append(f"{KIND} declared {name} moved=declared alias={data.ALIAS} complete={'true' if forwards else 'false'} state=open")
        for number in range(len(run[2][4])):
            if forwards:
                request = bytes.fromhex(run[1][5][number])
                router_id = forward.request_id(forward.frame_parts(request)[1])
                caller_id = forward.request_id(forward.frame_parts(bytes.fromhex(run[2][4][number]))[1])
                lines.append(f"{KIND} called {name} {number} moved=forwarded in-flight={router_id} held={caller_id} server-wrote={hexed(framed(request))} caller-wrote=-")
                reply = bytes.fromhex(run[2][5][number])
                lines.append(f"{KIND} answered {name} {number} moved=answered in-flight=none held=none caller-wrote={hexed(framed(reply))}")
            else:
                end = bytes.fromhex(run[2][5][number])
                lines.append(f"{KIND} called {name} {number} moved=ended in-flight=none held=none server-wrote=- caller-wrote={hexed(framed(end))}")
        lines.append(f"{KIND} ok {name}")
    run = link.forwarding_runs()[0]
    name = run[0]
    sn = reply_sn(run)
    caller_id = forward.request_id(forward.frame_parts(bytes.fromhex(run[2][4][0]))[1])
    ended = zenoh_wire.frame(sn, bytes([0x9A, caller_id]) + FINAL_TAIL)
    lines.append(f"{KIND} early {name} moved=ended in-flight=none held=none server-wrote=- caller-wrote={hexed(framed(ended))}")
    reply = bytes.fromhex(run[2][5][0])
    answer = bytes.fromhex(run[1][4][session.declared(run)])
    lines.append(f"{KIND} trailing {name} fed={hexed(framed(answer) + framed(KEEP_ALIVE))} moved=answered in-flight=none held=none caller-wrote={hexed(framed(reply))}")
    own = zenoh_wire.frame(sn, OWNER_BATCH)
    late = zenoh_wire.frame(sn + 1, forward.frame_parts(reply)[1])
    lines.append(f"{KIND} stalled {name} fed={hexed(framed(answer) + framed(KEEP_ALIVE))} first=idle second=answered rest=none held=none caller-wrote={hexed(framed(own) + framed(late))}")
    first = forward.frame_parts(bytes.fromhex(run[1][5][0]))
    own_first = zenoh_wire.frame(first[0], OWNER_BATCH)
    request_next = zenoh_wire.frame(first[0] + 1, first[1])
    lines.append(f"{KIND} waiting {name} first=idle in-flight-then=none rest=forwarded server-wrote={hexed(framed(own_first) + framed(request_next))}")
    return lines


def judge(lines: list[str]) -> tuple[int, int]:
    """The printed transcript must equal the one built here, line for line. Returns (cases, 0)."""
    wanted = good_lines()
    for line in lines:
        _need(line.startswith(f"{KIND} "), f"{KIND}: a record that is not a router pair exam line: {line!r}")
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
            except (RouterPairExamError, link.RouterLinkForwardExamError, session.RouterSessionExamError, forward.RouterForwardExamError) as error:
                _need(reason in str(error), f"control: {label} was refused for another reason: {error!r}")
                refused += 1
                continue
            raise RouterPairExamError(f"control: the reference check accepted {label}")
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

    kinds = {kind: [i for i, line in enumerate(good) if line.startswith(f"{KIND} {kind} ")] for kind in ("fed", "declared", "called", "answered", "ok", "early", "trailing", "stalled", "waiting")}
    out: list[tuple[str, list[str]]] = [
        ("an empty transcript", []),
        ("a line that is not a router pair exam line", [*good, "linkforward ok forward-2"]),
        ("a line repeated", [*good, good[0]]),
        ("a line with a doubled space", [good[1].replace(" ", "  ", 1), good[0], *good[2:]]),
        ("the first two lines swapped", swapped(0, 1)),
        ("the first and last lines swapped", swapped(0, len(good) - 1)),
        ("an answer moved ahead of its call", swapped(kinds["called"][0], kinds["answered"][0])),
        ("a declaration moved behind the call", swapped(kinds["declared"][0], kinds["called"][0])),
        ("an edge case moved ahead of the runs", swapped(kinds["fed"][0], kinds["early"][0])),
    ]
    for index, line in enumerate(good):
        out.append((f"line {index} missing ({line[:44]})", [*good[:index], *good[index + 1 :]]))
    for kind in ("called", "answered", "early", "trailing", "stalled", "waiting"):
        for index in kinds[kind]:
            fields = good[index].split(" ")
            last = fields[-1]
            changed = last[:-1] + ("0" if last[-1] != "0" else "1")
            out.append((f"{kind} line {index} with a changed last field", [*good[:index], " ".join([*fields[:-1], changed]), *good[index + 1 :]]))
    called, answered, declared = kinds["called"][0], kinds["answered"][0], kinds["declared"][0]
    out += [
        ("a call the core did not hold in flight", replaced(called, re.sub(r"in-flight=\d+", "in-flight=none", good[called], count=1))),
        ("a call held in flight under the caller's id", replaced(called, re.sub(r"in-flight=\d+", "in-flight=7", good[called], count=1))),
        ("a call that wrote the caller", replaced(called, good[called].replace("caller-wrote=-", "caller-wrote=00", 1))),
        ("a call that moved nothing", replaced(called, good[called].replace("moved=forwarded", "moved=idle", 1))),
        ("an answer that left the call in flight", replaced(answered, good[answered].replace("in-flight=none", "in-flight=1", 1))),
        ("an answer written with no length prefix", replaced(answered, re.sub(r"caller-wrote=\w\w\w\w", "caller-wrote=", good[answered], count=1))),
        ("a queryable declared incomplete", replaced(declared, good[declared].replace("complete=true", "complete=false", 1))),
        ("a queryable under another alias", replaced(declared, good[declared].replace(f"alias={data.ALIAS}", f"alias={data.ALIAS + 1}", 1))),
        ("a declaration that moved nothing", replaced(declared, good[declared].replace("moved=declared", "moved=none", 1))),
    ]
    stalled, trailing = kinds["stalled"][0], kinds["trailing"][0]
    out += [
        ("a stalled line with no batch fed behind the answer", replaced(stalled, re.sub(r"fed=\w+", "fed=-", good[stalled], count=1))),
        ("a stalled line that fed the answer alone", replaced(stalled, re.sub(r"fed=(\w+)\w{6}", r"fed=\1", good[stalled], count=1))),
        ("a stalled answer written at once", replaced(stalled, good[stalled].replace("first=idle", "first=answered", 1))),
        ("a stalled answer that never went out", replaced(stalled, good[stalled].replace("second=answered", "second=idle", 1))),
        ("a stalled answer that left a step to do", replaced(stalled, good[stalled].replace("rest=none", "rest=answered", 1))),
        ("a trailing batch that ended the call", replaced(trailing, good[trailing].replace("moved=answered", "moved=ended", 1))),
    ]
    early, held_call = kinds["early"][0], kinds["called"][0]
    out += [
        ("an answer that left the caller's link holding the call", replaced(answered, good[answered].replace("held=none", "held=7", 1))),
        ("an unmatched call that left the caller's link holding it", replaced(kinds["called"][-1], good[kinds["called"][-1]].replace("held=none", "held=7", 1))),
        ("a forwarded call the caller's link did not hold", replaced(held_call, re.sub(r"held=\d+", "held=none", good[held_call], count=1))),
        ("a forwarded call held under the router's id", replaced(held_call, re.sub(r"held=\d+", "held=1", good[held_call], count=1))),
        ("an early call that wrote the server", replaced(early, good[early].replace("server-wrote=-", "server-wrote=00", 1))),
        ("an early call that left the id in flight", replaced(early, good[early].replace("in-flight=none", "in-flight=1", 1))),
        ("an early call the caller's link still held", replaced(early, good[early].replace("held=none", "held=7", 1))),
        ("a trailing line with no trailing batch fed", replaced(trailing, re.sub(r"fed=\w+", "fed=-", good[trailing], count=1))),
        ("a trailing line that fed the answer alone", replaced(trailing, re.sub(r"fed=(\w+)\w{6}", r"fed=\1", good[trailing], count=1))),
        ("a trailing batch that left the call in flight", replaced(trailing, good[trailing].replace("in-flight=none", "in-flight=1", 1))),
        ("a stalled answer that left the caller's link holding the call", replaced(stalled, good[stalled].replace("held=none", "held=7", 1))),
    ]
    waiting = kinds["waiting"][0]
    out += [
        ("a call forwarded while the server link held a batch", replaced(waiting, good[waiting].replace("first=idle", "first=forwarded", 1))),
        ("a call the core held while the server link was busy", replaced(waiting, good[waiting].replace("in-flight-then=none", "in-flight-then=1", 1))),
        ("a waiting call that was never forwarded", replaced(waiting, good[waiting].replace("rest=forwarded", "rest=none", 1))),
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
            raise RouterPairExamError(f"control: {label} did not change the transcript")
        if tuple(lines) in seen:
            raise RouterPairExamError(f"control: {label} equals {seen[tuple(lines)]}")
        seen[tuple(lines)] = label
        try:
            judge(lines)
        except RouterPairExamError:
            refused += 1
            continue
        raise RouterPairExamError(f"control: the router pair judge accepted {label}")
    return refused


def all_controls() -> int:
    return transcript_controls() + reference_controls()


# What the item fixes, held here as well so the gate stays correct after the item is closed and moved to .tasks/terminal.
PINNED_CASES = 22
PINNED_CONTROLS = 75


def item_pins() -> tuple[int, int]:
    """The case and control counts the item's acceptances fix, or (0, 0) when the item is not in `.tasks/items`."""
    if not ITEM.is_file():
        return 0, 0
    text = ITEM.read_text(encoding="utf-8")
    cases = re.search(r'h\.count "casesObserved" (\d+)', text)
    controls = re.search(r'h\.count "negativeControlsRefused" (\d+)', text)
    return (int(cases.group(1)) if cases else 0, int(controls.group(1)) if controls else 0)
