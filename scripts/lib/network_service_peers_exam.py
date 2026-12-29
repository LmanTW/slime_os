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
* a third connection to a listener that holds two accepted ones is exhausted.

Like the other judges, this one is trusted only after it refuses a mutation of an honest transcript.
"""

from __future__ import annotations

import re

from harness import ROOT

ITEM = ROOT / ".tasks" / "items" / "network-service-two-peers.zt"

KIND = "netservice"

# The holders, by the first byte of their identity. A row's identity is that byte repeated 32 times.
IDENT = {"A": 1, "L": 2, "C": 3, "M": 4, "D": 5}
TWO_PORT, ONE_PORT = 8080, 8081

# The application rows of each world, as (holder, role, kind, first, second, accepted sockets, port). The format holds four rows, so a
# world has `D` and the one listener it needs. Kind 3 names two holders, kind 1 names one, kind 0 is a client.
ROWS = {
    "two": (("A", "client", 0, "", "", 0, 0), ("C", "client", 0, "", "", 0, 0), ("D", "client", 0, "", "", 0, 0),
            ("L", "listener", 3, "A", "C", 2, TWO_PORT)),
    "one": (("A", "client", 0, "", "", 0, 0), ("C", "client", 0, "", "", 0, 0), ("D", "client", 0, "", "", 0, 0),
            ("M", "listener", 1, "A", "", 1, ONE_PORT)),
}
# The destination rows: each client may connect to the listener port of each world, so no refusal below is a missing grant. `D` holds
# a grant for the two-holder port and a row, so the only thing that refuses it is the listener's peer list.
GRANTS = (("A", TWO_PORT), ("A", ONE_PORT), ("C", TWO_PORT), ("C", ONE_PORT), ("D", TWO_PORT), ("D", ONE_PORT))

# (case label, ordered steps). A step is (holder, operation, answer). The answers are the service's statuses by name, or the number of
# handles the engine holds: each connection is a client handle and an accepted handle, and the listener is one handle.
CASES: tuple[tuple[str, tuple[tuple[str, str, str], ...]], ...] = (
    ("first-holder-connects", (("A", "connect-two", "Success"), ("L", "accept", "Success"), ("L", "handles", "handles=3"))),
    ("second-holder-connects", (("C", "connect-two", "Success"), ("L", "accept", "Success"), ("L", "handles", "handles=3"))),
    ("both-holders-connect", (("A", "connect-two", "Success"), ("L", "accept", "Success"),
                              ("C", "connect-two", "Success"), ("L", "accept", "Success"), ("L", "handles", "handles=5"))),
    ("third-connection-from-the-first-holder", (("A", "connect-two", "Success"), ("L", "accept", "Success"),
                                                ("C", "connect-two", "Success"), ("L", "accept", "Success"),
                                                ("A", "connect-two", "Exhausted"), ("L", "handles", "handles=5"))),
    ("third-connection-from-the-second-holder", (("C", "connect-two", "Success"), ("L", "accept", "Success"),
                                                 ("A", "connect-two", "Success"), ("L", "accept", "Success"),
                                                 ("C", "connect-two", "Exhausted"), ("L", "handles", "handles=5"))),
    ("undeclared-holder-is-refused", (("D", "connect-two", "Denied"), ("L", "handles", "handles=1"))),
    ("second-holder-on-a-one-peer-row", (("C", "connect-one", "Denied"), ("M", "handles", "handles=1"))),
    ("first-holder-on-a-one-peer-row", (("A", "connect-one", "Success"), ("M", "accept", "Success"))),
    ("accept-by-the-second-holder", (("A", "connect-two", "Success"), ("C", "accept", "Denied"))),
    ("accept-by-the-first-holder", (("A", "connect-two", "Success"), ("A", "accept", "Denied"))),
    ("accept-by-an-unnamed-holder", (("A", "connect-two", "Success"), ("D", "accept", "Denied"))),
)

OPERATIONS = {"connect-two", "connect-one", "accept", "handles"}
STATUSES = {"Success", "Denied", "Exhausted", "handles=1", "handles=3", "handles=5"}
FLIPS = {"Success": "Denied", "Denied": "Success", "Exhausted": "Success", "handles=1": "handles=3", "handles=3": "handles=5",
         "handles=5": "handles=1"}

# The Rust tests the checker requires to have run and passed, by name. A filter that matches nothing passes silently.
TESTS = ("tcp::two_peer_tests::two_holder_listener_exam",)


class NetworkServicePeersExamError(Exception):
    pass


def _need(condition: bool, message: str) -> None:
    if not condition:
        raise NetworkServicePeersExamError(message)


def world_of(steps: tuple[tuple[str, str, str], ...]) -> str:
    """The world a case runs in: the one-holder listener when any step connects to it, and otherwise the two-holder listener."""
    return "one" if any(operation == "connect-one" for _, operation, _ in steps) else "two"


def check_cases() -> None:
    """The declared cases must be well formed: unique labels, known operations, and an answer for every step."""
    _need(len({label for label, _ in CASES}) == len(CASES), "two cases share a label")
    for label, steps in CASES:
        _need(bool(steps), f"{label}: no steps")
        for holder, operation, answer in steps:
            _need(operation in OPERATIONS, f"{label}: unknown operation {operation}")
            _need(answer in STATUSES, f"{label}: unknown answer {answer}")
            _need(holder in IDENT, f"{label}: unknown holder {holder}")


def world_lines() -> list[str]:
    """The rows and grants of each world, stated here. The Rust test prints what it decoded, so a test that declares other rows, such
    as two holders that are the same holder, prints other lines."""
    out: list[str] = []
    for world, rows in ROWS.items():
        for holder, role, kind, first, second, sockets, port in sorted(rows, key=lambda row: IDENT[row[0]]):
            first_id = f"{IDENT[first]:02x}" if first else "-"
            second_id = f"{IDENT[second]:02x}" if second else "-"
            out.append(f"{KIND} world={world} row={holder} role={role} kind={kind} first={first_id} second={second_id} "
                       f"sockets={sockets} port={port}")
        out += [f"{KIND} world={world} grant={holder}:{port}" for holder, port in GRANTS]
    return out


def good_lines() -> list[str]:
    check_cases()
    out = world_lines()
    for label, steps in CASES:
        out.append(f"{KIND} {label} world={world_of(steps)}")
        out += [f"{KIND} {label} step={index} holder={holder} op={operation} {answer}"
                for index, (holder, operation, answer) in enumerate(steps)]
    return out


def exam_lines(output: str) -> list[str]:
    """The `[net-exam] ...` lines of a Rust run, with the marker removed."""
    return [line.split("[net-exam] ", 1)[1].strip() for line in output.splitlines() if "[net-exam] " in line]


def tests_passed(output: str) -> set[str]:
    """The tests a run named and passed. With `--nocapture` a test's `ok` follows its printed lines, so a test counts when its name
    starts a `test NAME ...` line that does not end `ignored`, and the run ended `test result: ok` with no failure and nothing ignored."""
    if re.search(r"^test result: ok\. \d+ passed; 0 failed; 0 ignored", output, re.MULTILINE) is None:
        return set()
    return {name for name, rest in re.findall(r"^test (\S+) \.\.\. (.*)$", output, re.MULTILINE) if not rest.endswith("ignored")}


def tests_complete(output: str) -> bool:
    return all(name in tests_passed(output) for name in TESTS)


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
        if answer in FLIPS:
            flipped = FLIPS[answer]
            out.append((f"line {index} answered {flipped} ({line[:60]})", [*good[:index], line.rsplit(" ", 1)[0] + " " + flipped, *good[index + 1:]]))
        elif " row=" in line:
            # A row the test decoded with another kind, another holder named, or another socket limit.
            for field, other in (("kind=", "kind=2"), ("sockets=", "sockets=1")):
                if field in line and f"{field}0" not in line and other not in line:
                    changed = re.sub(rf"{field}\d+", other, line, count=1)
                    out.append((f"line {index} decoded with {other} ({line[:60]})", [*good[:index], changed, *good[index + 1:]]))
            if "second=" in line and "second=-" not in line:
                out.append((f"line {index} second holder equals the first ({line[:60]})",
                            [*good[:index], re.sub(r"second=\w+", re.search(r"first=(\w+)", line).group(0).replace("first", "second"), line, count=1), *good[index + 1:]]))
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
PINNED_LINES = 66
PINNED_CONTROLS = 115


def item_pins() -> tuple[int, int]:
    """The case and control counts the item's acceptances fix, or (0, 0) when the item is not in `.tasks/items`."""
    if not ITEM.is_file():
        return 0, 0
    text = ITEM.read_text(encoding="utf-8")
    cases = re.search(r'h\.count "casesObserved" (\d+)', text)
    controls = re.search(r'h\.count "negativeControlsRefused" (\d+)', text)
    return (int(cases.group(1)) if cases else 0, int(controls.group(1)) if controls else 0)
