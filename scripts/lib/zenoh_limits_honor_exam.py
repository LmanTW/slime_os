"""Judge which declared limits the Zenoh service honors, from what the Rust test prints.

`Limits::honored_by` in `components/proto/src/zenoh_service_limits.rs` says whether a service built with some ceilings can
hold a generation's declared limits. The test `zenoh_service_limits::tests::the_honor_exam` builds one `Limits` for each case
below, asks `honored_by` against fixed ceilings, and prints one `[zenoh-exam] honor ...` line for each. This module owns what
those lines must be. Nothing here reads the Rust of the test.

* The ceilings the test used are the ones pinned here.
* A declaration is honored when every limit is at most its ceiling, and when its ring depth equals the ceiling's, because the
  core fixes the ring depth in its type. A sample size below the ceiling is honored: the service sizes the cell from the
  declaration.
* Each case is printed once, in order, with the verdict the rule above gives.

The judge is trusted only after it refuses a mutation of an honest transcript.
"""

from __future__ import annotations

import re

from harness import ROOT

TEST = "zenoh_service_limits::tests::the_honor_exam"
KIND = "honor"
NAMES = ("holders", "ringSlots", "sampleBytes", "keyBytes", "localSubscriptions", "stackBytes")
CEILINGS = (4, 4, 8176, 64, 3, 49152)
# The cases: the label, the limit that differs from the ceilings, and its value. The verdict is the rule's, not a pinned
# literal, so a change to the rule shows in `expected`.
CASES = (
    ("at-ceilings", None, None),
    ("sample-below", "sampleBytes", 12),
    ("sample-one", "sampleBytes", 1),
    ("sample-over", "sampleBytes", 8177),
    ("ring-below", "ringSlots", 3),
    ("ring-over", "ringSlots", 5),
    ("holders-below", "holders", 3),
    ("holders-over", "holders", 5),
    ("key-below", "keyBytes", 63),
    ("key-over", "keyBytes", 65),
    ("local-below", "localSubscriptions", 2),
    ("local-over", "localSubscriptions", 4),
    ("stack-below", "stackBytes", 49151),
    ("stack-over", "stackBytes", 49153),
)
ITEM = ROOT / ".tasks" / "items" / "zenoh-limits-at-most.zt"


class HonorError(Exception):
    pass


def _need(condition: bool, message: str) -> None:
    if not condition:
        raise HonorError(message)


def values(field: str | None, value: int | None) -> tuple[int, ...]:
    declared = list(CEILINGS)
    if field is not None:
        declared[NAMES.index(field)] = value
    return tuple(declared)


def honored(declared: tuple[int, ...], ceilings: tuple[int, ...] = CEILINGS) -> bool:
    """The rule, written again: every limit at most its ceiling, and the ring depth equal to it."""
    within = all(d <= c for d, c in zip(declared, ceilings, strict=True))
    return within and declared[NAMES.index("ringSlots")] == ceilings[NAMES.index("ringSlots")]


def line_of(label: str, declared: tuple[int, ...], verdict: bool) -> str:
    return f"honor {label} " + " ".join(str(v) for v in declared) + (" honored" if verdict else " refused")


def good_lines(ceilings: tuple[int, ...] = CEILINGS) -> list[str]:
    out = ["honor ceilings " + " ".join(str(c) for c in ceilings)]
    for label, field, value in CASES:
        declared = values(field, value)
        out.append(line_of(label, declared, honored(declared, ceilings)))
    return out


PATTERN = re.compile(r"honor (ceilings|[a-z-]+)((?: \d+){6})(?: (honored|refused))?")


def judge(lines: list[str], ceilings: tuple[int, ...] = CEILINGS) -> int:
    """Returns the number of lines that hold. Any line that fails raises."""
    expected = good_lines(ceilings)
    _need(len(lines) == len(expected), f"honor: the test printed {len(lines)} lines, the exam requires {len(expected)}")
    for index, (line, want) in enumerate(zip(lines, expected, strict=True)):
        _need(PATTERN.fullmatch(line) is not None, f"honor: line {index} is {line!r}, not a case")
        _need(line == want, f"honor: line {index} is {line!r}, the exam requires {want!r}")
    return len(lines)


def _refused(label: str, lines: list[str], ceilings: tuple[int, ...] = CEILINGS) -> int:
    try:
        judge(lines, ceilings)
    except HonorError:
        return 1
    raise HonorError(f"control: the honor judge accepted {label}")


def all_controls() -> int:
    good = good_lines()
    judge(good)
    refused = 0
    for index in range(len(good)):
        refused += _refused(f"line {index} missing", good[:index] + good[index + 1:])
        refused += _refused(f"line {index} repeated", good[: index + 1] + good[index:])
    for index in range(1, len(good)):
        flipped = good[index].replace(" honored", " REFUSED_").replace(" refused", " honored").replace(" REFUSED_", " refused")
        refused += _refused(f"the verdict of line {index} flipped", [*good[:index], flipped, *good[index + 1:]])
    for index in range(1, len(good)):
        bare = good[index].rsplit(" ", 1)[0]
        refused += _refused(f"line {index} with no verdict", [*good[:index], bare, *good[index + 1:]])
    refused += _refused("another ring depth in the ceilings", [good[0].replace(" 4 8176", " 5 8176"), *good[1:]])
    refused += _refused("another sample ceiling", [good[0].replace(" 8176 ", " 12 "), *good[1:]])
    refused += _refused("the cases out of order", [good[0], good[2], good[1], *good[3:]])
    refused += _refused("a case under another label", [good[0], good[1].replace("at-ceilings", "sample-below"), *good[2:]])
    # A rule that held `sampleBytes` equal to its ceiling again must be refused by the first case that lowers it.
    stale = [good[0], *[
        line_of(label, values(field, value), honored(values(field, value)) and (field != "sampleBytes" or value == CEILINGS[2]))
        for label, field, value in CASES
    ]]
    refused += _refused("the old rule that holds the sample size equal to its ceiling", stale)
    # A rule that held `ringSlots` only at most must be refused by the case below it.
    loose = [good[0], *[
        line_of(label, values(field, value), all(d <= c for d, c in zip(values(field, value), CEILINGS, strict=True)))
        for label, field, value in CASES
    ]]
    refused += _refused("a rule that honors a ring below its ceiling", loose)
    return refused


EXAM_LINE = re.compile(r"\[zenoh-exam\] (honor .*)$")


def exam_lines(output: str) -> list[str]:
    """The lines the test printed, without the marker."""
    return [match.group(1) for line in output.splitlines() if (match := EXAM_LINE.search(line))]


def item_pins() -> tuple[int, int]:
    """The case and control counts the item's acceptance fixes, or (0, 0) when the item is not in `.tasks/items`."""
    if not ITEM.is_file():
        return 0, 0
    text = ITEM.read_text(encoding="utf-8")
    cases = re.search(r'h\.count "casesObserved" (\d+)', text)
    controls = re.search(r'h\.count "negativeControlsRefused" (\d+)', text)
    return (int(cases.group(1)) if cases else 0, int(controls.group(1)) if controls else 0)
