"""Judge the liveliness tokens a graph link with the client role writes from what the Rust tests print.

A graph link with the client role opens a session with `rmw_zenohd` and subscribes, and it writes no token, so `ros2 node
list` does not list it. The plain client-role link writes tokens, and `zenoh_rmw_token_exam` judges that. This exam judges
the same two calls on the graph link: it declares a token, withdraws it, and keeps the session open meanwhile. A graph link
with no client role still writes none.

The Rust tests under `zenoh_rmw_link::token_tests` drive a graph link with the client role through the handshake of the two
runs of `zenoh_rmw_router_data`. They feed it three ways, declare the node token and the publisher token of `slime_node`,
withdraw the publisher token and close. They print one `[zenoh-exam] graphtoken ...` line for each thing they did. This
module builds the whole transcript from the captured handshakes and from `zenoh_rmw_token_exam`, and the Rust must print it,
line for line:

* the bytes the link wrote: the client INIT_SYN, the OPEN_SYN that echoes the router's cookie, a FRAME for each token
  declaration with the key written in full, and a FRAME that withdraws the publisher token. They are the bytes the plain
  client-role link writes, so the two links are held to one reference;
* the tokens the link held after the withdrawal, which is the node token alone, then the CLOSE it wrote when the owner
  closed it, and that the link then holds no token;
* six refusals, each with the class it is refused as.

The router is not in this exam. It judges what the link writes. A probe against a live `rmw_zenohd` showed that `ros2` lists
the node and the topic from these bytes. That probe is not a checked-in run. Like the other judges, this one is trusted
only after it refuses a mutation of an honest transcript.
"""

from __future__ import annotations

import re

import zenoh_rmw_router_data as router
import zenoh_rmw_token_exam as token
from harness import ROOT

ITEM = ROOT / ".tasks" / "items" / "zenoh-parity-graph-token.zt"

KIND = "graphtoken"
MODES = token.MODES
NODE_ID = token.NODE_ID
PUBLISHER_ID = token.PUBLISHER_ID

# The class of each refusal is read from the Rust test's own run. A graph session names its refusals through `GraphError`,
# which defers to the plain session's classes.
REFUSALS = (
    ("no-role-graph-link-declares-a-token", "invalid-config"),
    ("graph-token-before-the-session-is-open", "not-open"),
    ("graph-token-with-an-id-already-declared", "token-limit"),
    ("graph-token-over-the-key-bound", "encode"),
    ("graph-withdraw-an-id-never-declared", "unknown-token"),
    ("graph-token-while-the-send-slot-is-busy", "send-busy"),
)


class GraphTokenExamError(Exception):
    pass


def _need(condition: bool, message: str) -> None:
    if not condition:
        raise GraphTokenExamError(message)


def check_runs() -> None:
    """What the captures and the plain token shapes say. The plain token exam judges them, and its errors are this one's."""
    try:
        token.check_shapes()
        token.check_runs()
    except token.TokenExamError as error:
        raise GraphTokenExamError(str(error)) from error


# -------------------------------------------------------------------------------------------- the transcript


def good_lines() -> list[str]:
    check_runs()
    lines: list[str] = []
    for name, _syn, ack, open_ack, _forwarded in router.RUNS:
        lines.append(f"{KIND} fed {name} {ack} {open_ack}")
        for mode in MODES:
            lines.append(f"{KIND} sent {name} {mode} {token.hexed(token.written(ack))}")
            lines.append(f"{KIND} held {name} {mode} tokens=1 ids={NODE_ID}")
            lines.append(f"{KIND} closed {name} {mode} reason=0 wrote={token.hexed(token.close_bytes())} tokens=none")
            lines.append(f"{KIND} ok {name}-{mode}")
    for refused, cls in REFUSALS:
        lines.append(f"{KIND} refused {refused} {cls}")
    return lines


def judge(lines: list[str]) -> tuple[int, int]:
    """The printed transcript must equal the one built here, line for line. Returns (cases, refusals)."""
    wanted = good_lines()
    for line in lines:
        _need(line.startswith(f"{KIND} "), f"{KIND}: a record that is not a graph token exam line: {line!r}")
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
    """The handshake controls of the Put exam, which the plain token exam builds on. The token bytes have transcript controls."""
    try:
        return token.reference_controls()
    except token.TokenExamError as error:
        raise GraphTokenExamError(f"control: the handshake controls failed: {error}") from error


def transcript_mutations() -> list[tuple[str, list[str]]]:
    """The mutations of the plain token exam, on this exam's lines. Each changes the transcript, and the judge must refuse it."""
    good = good_lines()
    plain = token.good_lines()
    _need(len(good) == len(plain), f"{KIND}: the plain token transcript has {len(plain)} lines, this one {len(good)}")
    out: list[tuple[str, list[str]]] = []
    for label, lines in token.transcript_mutations():
        _need(all(line.startswith("clienttoken ") or line.startswith("clientput ") for line in lines), f"control: {label} holds a line of another kind")
        mapped = [line.replace("clienttoken ", f"{KIND} ", 1) if line.startswith("clienttoken ") else line for line in lines]
        # A refusal line of the plain exam names its own cases, so it maps through the refusal table of this exam.
        for plain_name, graph_name in zip((name for name, _ in token.REFUSALS), (name for name, _ in REFUSALS), strict=True):
            mapped = [line.replace(f" {plain_name} ", f" {graph_name} ", 1) for line in mapped]
        out.append((label, mapped))
    return out


def transcript_controls() -> int:
    good = good_lines()
    cases, refusals = judge(good)
    _need((cases, refusals) == (PINNED_CASES - PINNED_REFUSALS, PINNED_REFUSALS), f"{KIND}: the honest transcript is {cases} cases and {refusals} refusals")
    refused = 0
    for label, lines in transcript_mutations():
        if lines == good:
            raise GraphTokenExamError(f"control: {label} did not change the transcript")
        try:
            judge(lines)
        except GraphTokenExamError:
            refused += 1
            continue
        raise GraphTokenExamError(f"control: the graph token judge accepted {label}")
    return refused


def all_controls() -> int:
    return transcript_controls() + reference_controls()


# What the item fixes, held here as well so the gate stays correct after the item is closed and moved to
# .tasks/terminal. While the item is open its stored predicates are compared with these. Both are exact.
PINNED_CASES = 32
PINNED_REFUSALS = len(REFUSALS)
PINNED_CONTROLS = 87


def item_pins() -> tuple[int, int]:
    """The case and control counts the item's acceptances fix, or (0, 0) when the item is not in `.tasks/items`."""
    if not ITEM.is_file():
        return 0, 0
    text = ITEM.read_text(encoding="utf-8")
    cases = re.search(r'h\.count "casesObserved" (\d+)', text)
    controls = re.search(r'h\.count "negativeControlsRefused" (\d+)', text)
    return (int(cases.group(1)) if cases else 0, int(controls.group(1)) if controls else 0)
