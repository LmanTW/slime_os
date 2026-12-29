"""Judge how the network service serves a loopback listener row that admits two local clients.

`contracts/network-application/v5` lets a loopback listener row name a first and a second client holder. The service must connect and
accept either, and nobody else. This exam states, from the declared rows alone, what the service answers to each connect and accept,
and the checker compares that with the lines a Rust test prints after it drives the real engine over a loopback device.

The declared rows are one listener `L` of the kind two-holders with room for two sockets, first holder `A` and second holder `C`, a
second listener `M` of the kind one-holder that names `A`, and a client `D` that no row names. Each case is a list of steps. A step is
one operation by one holder and the status the service must answer. The expectation is written here, never read from the engine:

* each named holder connects and its connection is accepted, `A` and `C` alike, and a connection of `C` to a listener that names `A`
  alone is refused;
* a holder that no row names is refused, and so is an accept by a holder that does not own the listener;
* a third connection to a listener that holds two accepted ones is exhausted, and a close of one frees the room for it;
* releasing one holder reclaims that holder's connection and leaves the other holder's connection accepted.

Like the other judges, this one is trusted only after it refuses a mutation of an honest transcript.
"""

from __future__ import annotations

import re

from harness import ROOT

ITEM = ROOT / ".tasks" / "items" / "network-service-two-peers.zt"

KIND = "netservice"

# (case label, ordered steps). A step is (holder, operation, answer). The answers are the service's statuses by name.
CASES: tuple[tuple[str, tuple[tuple[str, str, str], ...]], ...] = (
    ("first-holder-connects", (("A", "connect-two", "Success"), ("L", "accept", "Success"))),
    ("second-holder-connects", (("C", "connect-two", "Success"), ("L", "accept", "Success"))),
    ("both-holders-connect", (("A", "connect-two", "Success"), ("L", "accept", "Success"),
                              ("C", "connect-two", "Success"), ("L", "accept", "Success"))),
    ("third-connection-is-exhausted", (("A", "connect-two", "Success"), ("L", "accept", "Success"),
                                       ("C", "connect-two", "Success"), ("L", "accept", "Success"),
                                       ("A", "connect-two", "Exhausted"))),
    ("a-close-frees-room", (("A", "connect-two", "Success"), ("L", "accept", "Success"),
                            ("C", "connect-two", "Success"), ("L", "accept", "Success"),
                            ("L", "close-first", "Success"), ("A", "connect-two", "Success"))),
    ("undeclared-holder-is-refused", (("D", "connect-two", "Denied"),)),
    ("second-holder-on-a-one-peer-row", (("C", "connect-one", "Denied"),)),
    ("first-holder-on-a-one-peer-row", (("A", "connect-one", "Success"), ("M", "accept", "Success"))),
    ("accept-by-another-holder", (("A", "connect-two", "Success"), ("C", "accept", "Denied"))),
    ("release-keeps-the-other", (("A", "connect-two", "Success"), ("L", "accept", "Success"),
                                 ("C", "connect-two", "Success"), ("L", "accept", "Success"),
                                 ("A", "release", "handles=1"), ("C", "children", "children=1"))),
)

OPERATIONS = {"connect-two", "connect-one", "accept", "close-first", "release", "children"}
STATUSES = {"Success", "Denied", "Exhausted", "handles=1", "children=1"}
FLIPS = {"Success": "Denied", "Denied": "Success", "Exhausted": "Success", "handles=1": "handles=0", "children=1": "children=2"}

# The Rust tests the checker requires to have run and passed, by name. A filter that matches nothing passes silently.
TESTS = ("tcp::two_peer_tests::two_holder_listener_exam",)


class NetworkServicePeersExamError(Exception):
    pass


def _need(condition: bool, message: str) -> None:
    if not condition:
        raise NetworkServicePeersExamError(message)


def check_cases() -> None:
    """The declared cases must be well formed: unique labels, known operations, and an answer for every step."""
    _need(len({label for label, _ in CASES}) == len(CASES), "two cases share a label")
    for label, steps in CASES:
        _need(bool(steps), f"{label}: no steps")
        for holder, operation, answer in steps:
            _need(operation in OPERATIONS, f"{label}: unknown operation {operation}")
            _need(answer in STATUSES, f"{label}: unknown answer {answer}")
            _need(holder in {"A", "C", "D", "L", "M"}, f"{label}: unknown holder {holder}")


def good_lines() -> list[str]:
    check_cases()
    return [f"{KIND} {label} step={index} holder={holder} op={operation} {answer}"
            for label, steps in CASES for index, (holder, operation, answer) in enumerate(steps)]


def exam_lines(output: str) -> list[str]:
    """The `[net-exam] ...` lines of a Rust run, with the marker removed."""
    return [line.split("[net-exam] ", 1)[1].strip() for line in output.splitlines() if "[net-exam] " in line]


def tests_passed(output: str) -> set[str]:
    return set(re.findall(r"^test (\S+) \.\.\. ok$", output, re.MULTILINE))


def judge(lines: list[str]) -> tuple[int, int]:
    """The printed transcript must equal the one built here, line for line. Returns (cases, 0)."""
    wanted = good_lines()
    for line in lines:
        _need(line.startswith(f"{KIND} "), f"{KIND}: a record that is not a network service peers line: {line!r}")
        _need(line == line.strip() and "  " not in line, f"{KIND}: a line with stray spaces: {line!r}")
    missing = [line for line in wanted if line not in lines]
    extra = [line for line in lines if line not in wanted]
    _need(not missing, f"{KIND} lines missing: {[m[:90] for m in missing[:3]]}")
    _need(not extra, f"{KIND} lines the exam does not build: {[x[:90] for x in extra[:3]]}")
    _need(len(lines) == len(wanted), f"{KIND}: {len(lines)} lines, the exam builds {len(wanted)}; a line is repeated")
    _need(lines == wanted, f"{KIND}: the lines are not in the order the exam runs them")
    return len(wanted), 0


def transcript_mutations() -> list[tuple[str, list[str]]]:
    good = good_lines()

    def swapped(first: int, second: int) -> list[str]:
        out = list(good)
        out[first], out[second] = out[second], out[first]
        return out

    out: list[tuple[str, list[str]]] = [
        ("an empty transcript", []),
        ("a line that is not a network service peers line", [*good, "sharedio ok"]),
        ("a line repeated", [*good, good[0]]),
        ("a line with a doubled space", [good[0].replace(" ", "  ", 1), *good[1:]]),
        ("the first two lines swapped", swapped(0, 1)),
        ("the first and last lines swapped", swapped(0, len(good) - 1)),
    ]
    for index, line in enumerate(good):
        out.append((f"line {index} missing ({line[:60]})", [*good[:index], *good[index + 1:]]))
        answer = line.rsplit(" ", 1)[1]
        flipped = FLIPS[answer]
        out.append((f"line {index} answered {flipped} ({line[:60]})", [*good[:index], line.rsplit(" ", 1)[0] + " " + flipped, *good[index + 1:]]))
    return out


def transcript_controls() -> int:
    good = good_lines()
    cases, refusals = judge(good)
    _need((cases, refusals) == (PINNED_LINES, 0), f"{KIND}: the honest transcript is {cases} lines and {refusals} refusals")
    refused = 0
    seen: dict[tuple[str, ...], str] = {}
    for label, lines in transcript_mutations():
        if lines == good:
            raise NetworkServicePeersExamError(f"control: {label} did not change the transcript")
        if tuple(lines) in seen:
            raise NetworkServicePeersExamError(f"control: {label} equals {seen[tuple(lines)]}")
        seen[tuple(lines)] = label
        try:
            judge(lines)
        except NetworkServicePeersExamError:
            refused += 1
            continue
        raise NetworkServicePeersExamError(f"control: the network service peers judge accepted {label}")
    return refused


def all_controls() -> int:
    return transcript_controls()


# What the item fixes, held here as well so the gate stays correct after the item is closed and moved to .tasks/terminal.
PINNED_LINES = 31
PINNED_CONTROLS = 69


def item_pins() -> tuple[int, int]:
    """The case and control counts the item's acceptances fix, or (0, 0) when the item is not in `.tasks/items`."""
    if not ITEM.is_file():
        return 0, 0
    text = ITEM.read_text(encoding="utf-8")
    cases = re.search(r'h\.count "casesObserved" (\d+)', text)
    controls = re.search(r'h\.count "negativeControlsRefused" (\d+)', text)
    return (int(cases.group(1)) if cases else 0, int(controls.group(1)) if controls else 0)
