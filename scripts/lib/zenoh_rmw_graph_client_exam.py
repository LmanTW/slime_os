"""Judge a graph link with the client role from what the Rust tests print.

The graph link wraps a graph session, and the graph session reads every handshake message through a decoder that
takes a peer's INIT_ACK and no other. `rmw_zenohd` answers a client INIT with an INIT_ACK of `whatami` 0, so a graph
link cannot open a session with a router. This exam judges the opt-in client role that changes that, and the default
that stays as it is.

The Rust tests under `zenoh_rmw_link::client_tests` drive a graph link with the client role against the two captures
of `zenoh_rmw_router_data` through a scripted byte stream, three ways: each batch written whole, every byte read
alone, and every batch written at once. They print one `[zenoh-exam] graphclient ...` line for each thing they did.
This module builds the whole transcript from the captured bytes and `zenoh_wire`, and the Rust must print it, line
for line:

* the bytes the link wrote: the client INIT_SYN, the OPEN_SYN that echoes the router's cookie, and the FRAME that
  declares the owner's subscription on the chatter key. They are the bytes the plain client-role link writes, which
  `zenoh_rmw_router_link_exam` judges, so the two links are held to one reference;
* the four samples the link delivered, with the sequence number and source timestamp of each attachment and its text;
* the CLOSE the link wrote when the owner closed it, and that the queue is then empty and the link holds no
  subscription;
* four refusals, each with the class it is refused as.

The captured OPEN_SYN and subscriber FRAME are this side's, not the router's. Like the other judges, this one is
trusted only after it refuses a mutation of an honest transcript.
"""

from __future__ import annotations

import re

import zenoh_rmw_router_data as router
import zenoh_rmw_router_link_exam as link
import zenoh_wire
from harness import ROOT

ITEM = ROOT / ".tasks" / "items" / "zenoh-rmw-graph-client.zt"

MODES = link.MODES
KIND = "graphclient"

REFUSALS = (
    ("default-graph-link-takes-a-router-ack", "unsupported-whatami"),
    ("graph-client-takes-a-peer-ack", "unsupported-whatami"),
    ("graph-client-takes-a-client-ack", "unsupported-whatami"),
    ("graph-client-as-a-listener", "invalid-config"),
)


class GraphClientExamError(Exception):
    pass


def _need(condition: bool, message: str) -> None:
    if not condition:
        raise GraphClientExamError(message)


def check_runs() -> None:
    """What the captures say. The reference of the plain client-role link judges them, and its errors are this one's."""
    try:
        link.check_runs()
    except link.RouterLinkExamError as error:
        raise GraphClientExamError(str(error)) from error


# -------------------------------------------------------------------------------------------- the transcript


def good_lines() -> list[str]:
    check_runs()
    lines: list[str] = []
    for name, _syn, ack, open_ack, forwarded in router.RUNS:
        lines.append(f"{KIND} fed {name} {ack} {open_ack} {' '.join(forwarded)}")
        for mode in MODES:
            lines.append(f"{KIND} sent {name} {mode} {link.hexed(link.written(ack))}")
            lines += [link.sample_line(name, mode, sample).replace("routerlink ", f"{KIND} ", 1) for sample in link.samples(forwarded)]
            lines.append(f"{KIND} pushes {name} {mode} dropped=0")
            lines.append(f"{KIND} closed {name} {mode} reason=0 wrote={link.hexed(link.framed(zenoh_wire.close(0, True)))} queue=0 subscription=none")
            lines.append(f"{KIND} ok {name}-{mode}")
    for refused, cls in REFUSALS:
        lines.append(f"{KIND} refused {refused} {cls}")
    return lines


def judge(lines: list[str]) -> tuple[int, int]:
    """The printed transcript must equal the one built here, line for line. Returns (cases, refusals)."""
    wanted = good_lines()
    for line in lines:
        _need(line.startswith(f"{KIND} "), f"{KIND}: a record that is not a graph client exam line: {line!r}")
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
    """The captures are judged by the plain link's reference, so its controls are this exam's reference controls."""
    check_runs()
    try:
        return link.reference_controls()
    except link.RouterLinkExamError as error:
        raise GraphClientExamError(str(error)) from error


def transcript_mutations() -> list[tuple[str, list[str]]]:
    good = good_lines()

    def swapped(first: int, second: int) -> list[str]:
        out = list(good)
        out[first], out[second] = out[second], out[first]
        return out

    kinds = {
        kind: [i for i, line in enumerate(good) if line.startswith(f"{KIND} {kind} ")]
        for kind in ("fed", "sent", "sample", "pushes", "closed", "ok", "refused")
    }
    out: list[tuple[str, list[str]]] = [
        ("an empty transcript", []),
        ("a line that is not a graph client exam line", [*good, "routerlink ok router-1-whole"]),
        ("a line repeated", [*good, good[0]]),
        ("a line with a doubled space", [good[1].replace(" ", "  ", 1), *good[:1], *good[2:]]),
        ("a line with trailing space", [good[1] + " ", *good[:1], *good[2:]]),
        ("the first two lines swapped", swapped(0, 1)),
        ("the first and last lines swapped", swapped(0, len(good) - 1)),
        ("two samples swapped", swapped(kinds["sample"][0], kinds["sample"][1])),
        ("two modes of one run swapped", swapped(kinds["sent"][0], kinds["sent"][1])),
        ("the first two refusals swapped", swapped(kinds["refused"][0], kinds["refused"][1])),
        ("a refusal moved ahead of the runs", swapped(kinds["fed"][0], kinds["refused"][0])),
    ]
    for index, line in enumerate(good):
        out.append((f"line {index} missing ({line[:44]})", [*good[:index], *good[index + 1 :]]))
    for kind in ("fed", "sent", "sample", "pushes", "closed"):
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
    out.append(("a sample delivered after the close", [*good, f"{KIND} sample router-data-1 whole 1 7 1 Hello_World:_7"]))
    out.append(("a sample queue left full after the close", [good[i].replace("queue=0", "queue=4", 1) if i == kinds["closed"][0] else good[i] for i in range(len(good))]))
    out.append(("a subscription kept after the close", [good[i].replace("subscription=none", "subscription=1", 1) if i == kinds["closed"][0] else good[i] for i in range(len(good))]))
    out.append(("a local close that wrote nothing", [good[i].replace("wrote=02002300", "wrote=-", 1) if i == kinds["closed"][0] else good[i] for i in range(len(good))]))
    out.append(("a subscription declared on another key", [good[i].replace(router.KEY.encode().hex()[:40], "00" * 20, 1) if i == kinds["sent"][0] else good[i] for i in range(len(good))]))
    out.append(("a close with another reason", [good[i].replace("reason=0", "reason=1", 1) if i == kinds["closed"][0] else good[i] for i in range(len(good))]))
    out.append(("an INIT_SYN written as a peer", [good[i].replace("4109f2", "4109f1", 1) if i == kinds["sent"][0] else good[i] for i in range(len(good))]))
    return out


def transcript_controls() -> int:
    good = good_lines()
    cases, refusals = judge(good)
    _need((cases, refusals) == (PINNED_CASES - PINNED_REFUSALS, PINNED_REFUSALS), f"{KIND}: the honest transcript is {cases} cases and {refusals} refusals")
    refused = 0
    for label, lines in transcript_mutations():
        if lines == good:
            raise GraphClientExamError(f"control: {label} did not change the transcript")
        try:
            judge(lines)
        except GraphClientExamError:
            refused += 1
            continue
        raise GraphClientExamError(f"control: the graph client judge accepted {label}")
    return refused


def all_controls() -> int:
    return transcript_controls() + reference_controls()


# What the item fixes, held here as well so the gate stays correct after the item is closed and moved to
# .tasks/terminal. While the item is open its stored predicates are compared with these. Both are exact.
PINNED_CASES = 54
PINNED_REFUSALS = len(REFUSALS)
PINNED_CONTROLS = 112


def item_pins() -> tuple[int, int]:
    """The case and control counts the item's acceptances fix, or (0, 0) when the item is not in `.tasks/items`."""
    if not ITEM.is_file():
        return 0, 0
    text = ITEM.read_text(encoding="utf-8")
    cases = re.search(r'h\.count "casesObserved" (\d+)', text)
    controls = re.search(r'h\.count "negativeControlsRefused" (\d+)', text)
    return (int(cases.group(1)) if cases else 0, int(controls.group(1)) if controls else 0)
