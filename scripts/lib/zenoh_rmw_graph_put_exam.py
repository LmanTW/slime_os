"""Judge the Put path of a graph link with the client role from what the Rust tests print.

`GraphSessionOf::send_put` writes a Put only on a key its peer declared a subscriber for, and a router declares none to a
client. A graph link with the client role could open a session with a router and subscribe, and it could not publish: its
first Put was `undeclared-key`. The plain client-role link lifts that check, and `zenoh_rmw_client_put_exam` judges it. This
exam judges the same lift on the graph link, and that a graph link with no role still refuses an undeclared key.

The Rust tests under `zenoh_rmw_link::put_tests` drive a graph link with the client role through the handshake of the two
runs of `zenoh_rmw_router_data`. They feed it three ways and publish four Puts on the chatter key. They print one
`[zenoh-exam] graphput ...` line for each thing they did. This module builds the whole transcript from the captured
handshakes and `zenoh_wire`, and the Rust must print it, line for line:

* the bytes the link wrote: the client INIT_SYN, the OPEN_SYN that echoes the router's cookie, and one FRAME for each Put.
  They are the bytes the plain client-role link writes, which `zenoh_rmw_client_put_exam` judges, so the two links are held
  to one reference;
* the CLOSE the link wrote when the owner closed it, and that the link then holds no subscription and no queued sample;
* five refusals, each with the class it is refused as.

The router is not in this exam. It judges what the link writes, and a router's acceptance of those bytes is a live run's to
show. Like the other judges, this one is trusted only after it refuses a mutation of an honest transcript.
"""

from __future__ import annotations

import re

import zenoh_rmw_client_put_exam as put
import zenoh_rmw_router_data as router
from harness import ROOT

ITEM = ROOT / ".tasks" / "items" / "zenoh-parity-graph-put.zt"

KIND = "graphput"
MODES = put.MODES
PUTS = put.PUTS

# The class of each refusal is read from the Rust test's own run, not assumed from the plain link: a graph session names
# its refusals through `GraphError`, which can differ from the plain session's.
REFUSALS = (
    ("no-role-graph-link-puts-on-an-undeclared-key", "undeclared-key"),
    ("graph-put-before-the-session-is-open", "not-open"),
    ("graph-put-over-the-payload-bound", "over-bound"),
    ("graph-put-with-a-short-attachment", "encode"),
    ("graph-put-while-the-send-slot-is-busy", "send-busy"),
)


class GraphPutExamError(Exception):
    pass


def _need(condition: bool, message: str) -> None:
    if not condition:
        raise GraphPutExamError(message)


def check_runs() -> None:
    """What the handshakes say. The reference of the plain client Put exam judges them, and its errors are this one's."""
    try:
        put.check_runs()
    except put.ClientPutExamError as error:
        raise GraphPutExamError(str(error)) from error


# -------------------------------------------------------------------------------------------- the transcript


def good_lines() -> list[str]:
    check_runs()
    lines: list[str] = []
    for name, _syn, ack, open_ack, _forwarded in router.RUNS:
        lines.append(f"{KIND} fed {name} {ack} {open_ack}")
        for mode in MODES:
            lines.append(f"{KIND} sent {name} {mode} {put.hexed(put.written(ack))}")
            lines.append(f"{KIND} closed {name} {mode} reason=0 wrote={put.hexed(put.close_bytes())} queue=0 subscription=none")
            lines.append(f"{KIND} ok {name}-{mode}")
    for refused, cls in REFUSALS:
        lines.append(f"{KIND} refused {refused} {cls}")
    return lines


def judge(lines: list[str]) -> tuple[int, int]:
    """The printed transcript must equal the one built here, line for line. Returns (cases, refusals)."""
    wanted = good_lines()
    for line in lines:
        _need(line.startswith(f"{KIND} "), f"{KIND}: a record that is not a graph put exam line: {line!r}")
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


def transcript_mutations() -> list[tuple[str, list[str]]]:
    good = good_lines()

    def swapped(first: int, second: int) -> list[str]:
        out = list(good)
        out[first], out[second] = out[second], out[first]
        return out

    def only(index: int, old: str, new: str) -> list[str]:
        _need(old in good[index], f"control: {old!r} is not in line {index}")
        return [line.replace(old, new, 1) if i == index else line for i, line in enumerate(good)]

    kinds = {kind: [i for i, line in enumerate(good) if line.startswith(f"{KIND} {kind} ")] for kind in ("fed", "sent", "closed", "ok", "refused")}
    out: list[tuple[str, list[str]]] = [
        ("an empty transcript", []),
        ("a line that is not a graph put exam line", [*good, "clientput ok router-data-1-whole"]),
        ("a line repeated", [*good, good[0]]),
        ("a line with a doubled space", [good[1].replace(" ", "  ", 1), good[0], *good[2:]]),
        ("a line with trailing space", [good[1] + " ", good[0], *good[2:]]),
        ("the first two lines swapped", swapped(0, 1)),
        ("the first and last lines swapped", swapped(0, len(good) - 1)),
        ("two modes of one run swapped", swapped(kinds["sent"][0], kinds["sent"][1])),
        ("the first two refusals swapped", swapped(kinds["refused"][0], kinds["refused"][1])),
        ("a refusal moved ahead of the runs", swapped(kinds["fed"][0], kinds["refused"][0])),
    ]
    for index, line in enumerate(good):
        out.append((f"line {index} missing ({line[:44]})", [*good[:index], *good[index + 1 :]]))
    for kind in ("fed", "sent", "closed"):
        for index in kinds[kind]:
            fields = good[index].split(" ")
            last = fields[-1]
            changed = last[:-1] + ("0" if last[-1] != "0" else "1")
            out.append((f"{kind} line {index} with a changed last field", [*good[:index], " ".join([*fields[:-1], changed]), *good[index + 1 :]]))
    classes = sorted({line.split(" ")[3] for line in good if line.startswith(f"{KIND} refused ")})
    for cls in classes:
        index = next(i for i in kinds["refused"] if good[i].split(" ")[3] == cls)
        other = next(c for c in classes if c != cls)
        out.append((f"the {good[index].split(' ')[2]} refusal reported as {other}", [*good[:index], good[index].replace(f" {cls}", f" {other}", 1), *good[index + 1 :]]))
    first = kinds["sent"][0]
    first_put = put.framed(put.put_frame(0)).hex()
    out.append(("a Put written with the receiver mapping", only(first, first_put, first_put.replace("077d006e", "073d006e", 1))))
    out.append(("a Put written with the timestamp flag", only(first, first_put, first_put.replace("8143", "a143", 1))))
    out.append(("a Put on another key", only(first, router.KEY.encode().hex()[:40], "00" * 20)))
    out.append(("a Put that skips a sequence number", only(first, first_put, first_put.replace(first_put[6:8], f"{put.INITIAL_SN + 1:02x}", 1))))
    last_put = put.framed(put.put_frame(PUTS - 1)).hex()
    out.append(("a link that wrote only three Puts", [good[i][: -len(last_put)] if i == first else good[i] for i in range(len(good))]))
    out.append(("a subscription kept after the close", only(kinds["closed"][0], "subscription=none", "subscription=1")))
    out.append(("a queued sample kept after the close", only(kinds["closed"][0], "queue=0", "queue=1")))
    out.append(("a close with another reason", only(kinds["closed"][0], "reason=0", "reason=1")))
    out.append(("a local close that wrote nothing", only(kinds["closed"][0], "wrote=02002300", "wrote=-")))
    return out


def transcript_controls() -> int:
    good = good_lines()
    cases, refusals = judge(good)
    _need((cases, refusals) == (PINNED_CASES - PINNED_REFUSALS, PINNED_REFUSALS), f"{KIND}: the honest transcript is {cases} cases and {refusals} refusals")
    refused = 0
    for label, lines in transcript_mutations():
        if lines == good:
            raise GraphPutExamError(f"control: {label} did not change the transcript")
        try:
            judge(lines)
        except GraphPutExamError:
            refused += 1
            continue
        raise GraphPutExamError(f"control: the graph put judge accepted {label}")
    return refused


def reference_controls() -> int:
    """The handshake reference is the plain client Put exam's, so its controls are this exam's."""
    try:
        return put.reference_controls()
    except put.ClientPutExamError as error:
        raise GraphPutExamError(str(error)) from error


def all_controls() -> int:
    return transcript_controls() + reference_controls()


# What the item fixes, held here as well so the gate stays correct after the item is closed and moved to
# .tasks/terminal. While the item is open its stored predicates are compared with these. Both are exact.
PINNED_CASES = 25
PINNED_REFUSALS = len(REFUSALS)
PINNED_CONTROLS = 68


def item_pins() -> tuple[int, int]:
    """The case and control counts the item's acceptances fix, or (0, 0) when the item is not in `.tasks/items`."""
    if not ITEM.is_file():
        return 0, 0
    text_ = ITEM.read_text(encoding="utf-8")
    cases = re.search(r'h\.count "casesObserved" (\d+)', text_)
    controls = re.search(r'h\.count "negativeControlsRefused" (\d+)', text_)
    return (int(cases.group(1)) if cases else 0, int(controls.group(1)) if controls else 0)
