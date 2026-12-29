"""Judge what a Profile 0 link writes when it ends with its send window full, from what the Rust test prints.

A link ends for three reasons: the stream carries a batch the profile refuses, a send stalls past the retry limit, and the peer's
lease runs out. It then queues a CLOSE into a free send slot. A link whose slots all hold a batch the stream has not taken has no
free slot. The link then writes the batches it holds and no CLOSE, and the peer finds out by its own lease. This exam pins that
behaviour. It does not ask for the CLOSE.

The Rust test `zenoh_link::close_full_tests::the_full_slot_close_exam` builds four links: a plain listener link with a window of 1,
the same with a window of 2, a graph link, and a plain link with the router role. Each is opened with the batches of a peer, and the
peer declares a subscriber. The stream then takes no byte. The test fills 0 to W slots with the link's own declaration and a Put,
ends the link by each trigger, lets the stream take bytes again, pumps four times and prints the bytes the stream took. This module
builds each expected byte string from `zenoh_wire`, so nothing printed is trusted for its value.

* A link with a free slot when it ends writes its held batches and then the CLOSE: reason 0 for a refusal and for a stall, and
  reason 5 (`CLOSE_EXPIRED`) for a lease. A link with nothing held writes the CLOSE alone.
* A link with every slot full writes its held batches in the order they were framed and no CLOSE.
* No link keeps a batch after the pumps: `pending=0`.

The graph link and the router-role link have a window of 1, so they are judged with 0 and 1 batch held. The window of 2 is judged with
0, 1 and 2. A stall needs a batch to stall on, so it is judged with at least 1.
Like the other judges, this one is trusted only after it refuses a mutation of an honest transcript.
"""

from __future__ import annotations

import re

import zenoh_wire
from harness import ROOT

ITEM = ROOT / ".tasks" / "items" / "zenoh-close-full-slot.zt"

KEY = "0/chatter/std_msgs::msg::dds_::String_/RIHS01_df668c740482bbd48fb39d76a70dfd4bd59db1288021743503259e948f6b1a18"
GID = bytes([0xE0] * 16)
PAYLOAD = bytes([1, 2, 3, 4])
SUBSCRIPTION = 1
# The first sequence number of the link under test, and the next one.
OUR_SN = 100
CLOSE_REFUSED = 0
CLOSE_EXPIRED = 5

# (label, window). The graph link and the router-role link have one send slot.
KINDS = (("plain-w1", 1), ("plain-w2", 2), ("graph-w1", 1), ("router-w1", 1))
# (label, the class the link ends with, the reason its CLOSE carries). A lease ends the link with no error.
TRIGGERS = (
    ("refusal", "empty-batch", CLOSE_REFUSED),
    ("stall", "retry-limit", CLOSE_REFUSED),
    ("lease", "none", CLOSE_EXPIRED),
)


class CloseFullExamError(Exception):
    pass


def _need(condition: bool, message: str) -> None:
    if not condition:
        raise CloseFullExamError(message)


def hexed(data: bytes) -> str:
    return data.hex() if data else "-"


def declaration() -> bytes:
    """The batch the link frames for its own subscription, behind the stream's length prefix."""
    return zenoh_wire.stream(zenoh_wire.frame(OUR_SN, zenoh_wire.declare_subscriber(SUBSCRIPTION, KEY, True)))


def put() -> bytes:
    """The batch of a Put on the key the peer declared, the second frame the link writes."""
    attachment = zenoh_wire.attachment(1, 1001, GID)
    return zenoh_wire.stream(zenoh_wire.frame(OUR_SN + 1, zenoh_wire.push_put(KEY, attachment, PAYLOAD, True)))


def close(reason: int) -> bytes:
    return zenoh_wire.stream(zenoh_wire.close(reason, True))


def written(held: int, window: int, reason: int) -> bytes:
    """What the stream takes: the batches held, in order, and the CLOSE only when a slot was free."""
    out = b"".join([declaration(), put()][:held])
    return out + (close(reason) if held < window else b"")


def scenarios() -> list[tuple[str, str, int, str, int]]:
    """Every scenario in the order the Rust test runs it: kind, trigger, held, the class it ends with, the reason."""
    out = []
    for kind, window in KINDS:
        for trigger, ended, reason in TRIGGERS:
            for held in range(window + 1):
                if trigger == "stall" and held == 0:
                    continue
                out.append((kind, trigger, held, ended, reason))
    return out


def _line(kind: str, trigger: str, held: int, ended: str, wrote: bytes, pending: int) -> str:
    return f"closefull {kind} {trigger} held={held} ended={ended} wrote={hexed(wrote)} pending={pending}"


def good_lines() -> list[str]:
    windows = dict(KINDS)
    return [
        _line(kind, trigger, held, ended, written(held, windows[kind], reason), 0)
        for kind, trigger, held, ended, reason in scenarios()
    ]


def judge(lines: list[str]) -> tuple[int, int]:
    """The printed transcript must equal the one built here, line for line. Returns (cases, refusals)."""
    wanted = good_lines()
    first = next((i for i, (got, want) in enumerate(zip(lines, wanted, strict=False)) if got != want), min(len(lines), len(wanted)))
    _need(
        lines == wanted,
        f"closefull: {len(lines)} lines, the exam builds {len(wanted)}; the first difference is at line {first}: "
        f"{(lines[first] if first < len(lines) else 'none')[:80]!r} against {(wanted[first] if first < len(wanted) else 'none')[:80]!r}",
    )
    return len(wanted), 0


# ------------------------------------------------------------------------------------------------ the controls


def transcript_mutations() -> list[tuple[str, list[str]]]:
    good = good_lines()
    index = {(kind, trigger, held): at for at, (kind, trigger, held, _ended, _reason) in enumerate(scenarios())}

    def swapped(first: int, second: int) -> list[str]:
        out = list(good)
        out[first], out[second] = out[second], out[first]
        return out

    def edited(at: int, old: str, new: str) -> list[str]:
        _need(old in good[at], f"control: line {at} has no {old!r}")
        return [line.replace(old, new, 1) if i == at else line for i, line in enumerate(good)]

    def with_wrote(key: tuple[str, str, int], wrote: bytes) -> list[str]:
        at = index[key]
        old = good[at].split(" wrote=")[1].split(" ")[0]
        return edited(at, f" wrote={old} ", f" wrote={hexed(wrote)} ")

    out: list[tuple[str, list[str]]] = [
        ("an empty transcript", []),
        ("a line that is not a close-full exam line", [*good, "linkclose ok something"]),
        ("a line repeated", [*good, good[0]]),
        ("a line with a doubled space", [good[0].replace(" ", "  ", 1), *good[1:]]),
        ("a line with trailing space", [good[0] + " ", *good[1:]]),
        ("the first two lines swapped", swapped(0, 1)),
        ("the first and last lines swapped", swapped(0, len(good) - 1)),
    ]
    # The claim: with every slot full the link writes its batches and no CLOSE.
    for kind, window in KINDS:
        for trigger, _ended, reason in TRIGGERS:
            key = (kind, trigger, window)
            out.append((f"{kind} {trigger} with a full window that also wrote a CLOSE", with_wrote(key, written(window, window, reason) + close(reason))))
            out.append((f"{kind} {trigger} with a full window that wrote a CLOSE in place of its last batch", with_wrote(key, written(window - 1, window, reason))))
            out.append((f"{kind} {trigger} with a full window that wrote nothing", with_wrote(key, b"")))
    # The other half: a link with a free slot writes the CLOSE, and the reason is the trigger's.
    for kind, window in KINDS:
        for trigger, _ended, reason in TRIGGERS:
            for held in range(window):
                if trigger == "stall" and held == 0:
                    continue
                key = (kind, trigger, held)
                out.append((f"{kind} {trigger} held={held} with no CLOSE", with_wrote(key, written(held, held, reason))))
                other = CLOSE_EXPIRED if reason == CLOSE_REFUSED else CLOSE_REFUSED
                out.append((f"{kind} {trigger} held={held} with the CLOSE of another reason", with_wrote(key, written(held, window, other))))
                if held:
                    out.append((f"{kind} {trigger} held={held} with the CLOSE ahead of its held batches", with_wrote(key, close(reason) + written(held, held, reason))))
                out.append((f"{kind} {trigger} held={held} with the CLOSE written twice", with_wrote(key, written(held, window, reason) + close(reason))))
    # The batches a full window holds keep their order and their bytes.
    out.append(("the two batches of plain-w2 in the other order", with_wrote(("plain-w2", "lease", 2), put() + declaration())))
    out.append(("the first batch of plain-w2 written twice", with_wrote(("plain-w2", "lease", 2), declaration() + declaration())))
    out.append(("a held declaration cut short", with_wrote(("plain-w1", "refusal", 1), declaration()[:-1])))
    out.append(("a CLOSE without the session flag", with_wrote(("plain-w1", "refusal", 0), zenoh_wire.stream(zenoh_wire.close(0, False)))))
    out.append(("a CLOSE without the length prefix", with_wrote(("plain-w1", "refusal", 0), zenoh_wire.close(0, True))))
    # The class the link ended with, and the batch left behind.
    out.append(("a refusal that ended as a retry limit", edited(index[("plain-w1", "refusal", 0)], "ended=empty-batch", "ended=retry-limit")))
    out.append(("a stall that ended as a refusal", edited(index[("plain-w1", "stall", 1)], "ended=retry-limit", "ended=empty-batch")))
    out.append(("a lease that ended with an error", edited(index[("graph-w1", "lease", 1)], "ended=none", "ended=retry-limit")))
    out.append(("a router-role link judged as a plain one", edited(index[("router-w1", "refusal", 1)], "router-w1", "plain-w1")))
    out.append(("a graph link with a window of 2", [*good[: index[("graph-w1", "lease", 1)] + 1], good[index[("graph-w1", "lease", 1)]].replace("held=1", "held=2"), *good[index[("graph-w1", "lease", 1)] + 1 :]]))
    for at, line in enumerate(good):
        out.append((f"line {at} missing ({line[:44]})", [*good[:at], *good[at + 1 :]]))
    for at, line in enumerate(good):
        fields = line.split(" ")
        last = fields[-1]
        changed = last[:-1] + ("0" if last[-1] != "0" else "1")
        out.append((f"line {at} with a changed last field", [*good[:at], " ".join([*fields[:-1], changed]), *good[at + 1 :]]))
    return out


def transcript_controls() -> int:
    good = good_lines()
    cases, refusals = judge(good)
    _need((cases, refusals) == (PINNED_CASES, PINNED_REFUSALS), f"closefull: the honest transcript is {cases} cases and {refusals} refusals")
    refused = 0
    seen: dict[tuple[str, ...], str] = {}
    for label, lines in transcript_mutations():
        if lines == good:
            raise CloseFullExamError(f"control: {label} did not change the transcript")
        _need(tuple(lines) not in seen, f"control: {label} repeats {seen.get(tuple(lines))}")
        seen[tuple(lines)] = label
        try:
            judge(lines)
        except CloseFullExamError:
            refused += 1
            continue
        raise CloseFullExamError(f"control: the close-full judge accepted {label}")
    return refused


def all_controls() -> int:
    return transcript_controls()


# What the item fixes, held here as well so the gate stays correct after the item is closed and moved to
# .tasks/terminal. While the item is open its stored predicates are compared with these. Both are exact.
PINNED_CASES = 23
PINNED_REFUSALS = 0
PINNED_CONTROLS = 135


def item_pins() -> tuple[int, int]:
    """The case and control counts the item's acceptances fix, or (0, 0) when the item is not in `.tasks/items`."""
    if not ITEM.is_file():
        return 0, 0
    text = ITEM.read_text(encoding="utf-8")
    cases = re.search(r'h\.count "casesObserved" (\d+)', text)
    controls = re.search(r'h\.count "negativeControlsRefused" (\d+)', text)
    return (int(cases.group(1)) if cases else 0, int(controls.group(1)) if controls else 0)
