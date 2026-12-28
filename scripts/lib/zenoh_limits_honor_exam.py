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
ENV = "ZENOH_LIMITS_HONOR_RUNS"
NAMES = ("holders", "ringSlots", "sampleBytes", "keyBytes", "localSubscriptions", "stackBytes")
# Two ceiling sets. The test receives each through `ZENOH_LIMITS_HONOR_RUNS` and builds every `Limits` from what it reads, so
# it cannot print the lines of one set as constants and pass the other.
CEILING_SETS = ((4, 4, 8176, 64, 3, 49152), (2, 3, 100, 40, 5, 1000))
CEILINGS = CEILING_SETS[0]
# The cases: the label, the limit that differs from the ceilings, and its value for a ceiling. The verdict is the rule's, not
# a pinned literal, so a change to the rule shows in `good_lines`.
CASES = (
    ("at-ceilings", None, None),
    ("sample-below", "sampleBytes", lambda c: c - 1),
    ("sample-twelve", "sampleBytes", lambda c: 12),
    ("sample-one", "sampleBytes", lambda c: 1),
    ("sample-over", "sampleBytes", lambda c: c + 1),
    ("ring-below", "ringSlots", lambda c: c - 1),
    ("ring-over", "ringSlots", lambda c: c + 1),
    ("holders-below", "holders", lambda c: c - 1),
    ("holders-over", "holders", lambda c: c + 1),
    ("key-below", "keyBytes", lambda c: c - 1),
    ("key-over", "keyBytes", lambda c: c + 1),
    ("local-below", "localSubscriptions", lambda c: c - 1),
    ("local-over", "localSubscriptions", lambda c: c + 1),
    ("stack-below", "stackBytes", lambda c: c - 1),
    ("stack-over", "stackBytes", lambda c: c + 1),
)
ITEM = ROOT / ".tasks" / "items" / "zenoh-limits-at-most.zt"


class HonorError(Exception):
    pass


def _need(condition: bool, message: str) -> None:
    if not condition:
        raise HonorError(message)


def values(field: str | None, value, ceilings: tuple[int, ...] = CEILINGS) -> tuple[int, ...]:
    declared = list(ceilings)
    if field is not None:
        declared[NAMES.index(field)] = value(ceilings[NAMES.index(field)])
    return tuple(declared)


def record(ceilings: tuple[int, ...] = CEILINGS) -> str:
    """What the test reads from `ZENOH_LIMITS_HONOR_RUNS`: the ceilings, then one declaration for each case."""
    out = ["ceilings " + " ".join(str(c) for c in ceilings)]
    for label, field, value in CASES:
        out.append(f"case {label} " + " ".join(str(v) for v in values(field, value, ceilings)))
    return "\n".join(out)


def honored(declared: tuple[int, ...], ceilings: tuple[int, ...] = CEILINGS) -> bool:
    """The rule, written again: every limit at most its ceiling, and the ring depth equal to it."""
    within = all(d <= c for d, c in zip(declared, ceilings, strict=True))
    return within and declared[NAMES.index("ringSlots")] == ceilings[NAMES.index("ringSlots")]


def line_of(label: str, declared: tuple[int, ...], verdict: bool) -> str:
    return f"honor {label} " + " ".join(str(v) for v in declared) + (" honored" if verdict else " refused")


def run_lines(ceilings: tuple[int, ...], rule=honored) -> list[str]:
    """What an honest run prints for one set of ceilings: the ceilings, then one line for each case. `rule` is the rule the
    lines are written with, so a control can write them with a wrong one."""
    out = ["honor ceilings " + " ".join(str(c) for c in ceilings)]
    for label, field, value in CASES:
        declared = values(field, value, ceilings)
        out.append(line_of(label, declared, rule(declared, ceilings)))
    return out


def good_lines(sets: tuple[tuple[int, ...], ...] = CEILING_SETS, rule=honored) -> list[str]:
    return [line for ceilings in sets for line in run_lines(ceilings, rule)]


def runs(sets: tuple[tuple[int, ...], ...] = CEILING_SETS) -> str:
    """The text the test reads from `ZENOH_LIMITS_HONOR_RUNS`: a block for each set, separated by a blank line."""
    return "\n\n".join(record(ceilings) for ceilings in sets)


PATTERN = re.compile(r"honor (ceilings|[a-z-]+)((?: \d+){6})(?: (honored|refused))?")


def judge(lines: list[str], sets: tuple[tuple[int, ...], ...] = CEILING_SETS) -> int:
    """Returns the number of lines that hold. Any line that fails raises."""
    expected = good_lines(sets)
    _need(len(lines) == len(expected), f"honor: the test printed {len(lines)} lines, the exam requires {len(expected)}")
    for index, (line, want) in enumerate(zip(lines, expected, strict=True)):
        _need(PATTERN.fullmatch(line) is not None, f"honor: line {index} is {line!r}, not a case")
        _need(line == want, f"honor: line {index} is {line!r}, the exam requires {want!r}")
    return len(lines)


def _refused(label: str, lines: list[str], sets: tuple[tuple[int, ...], ...] = CEILING_SETS) -> int:
    try:
        judge(lines, sets)
    except HonorError:
        return 1
    raise HonorError(f"control: the honor judge accepted {label}")


def all_controls() -> int:
    good = good_lines()
    judge(good)
    size = len(run_lines(CEILING_SETS[0]))
    refused = 0
    for index in range(len(good)):
        refused += _refused(f"line {index} missing", good[:index] + good[index + 1:])
        refused += _refused(f"line {index} repeated", good[: index + 1] + good[index:])
    cases = [index for index, line in enumerate(good) if " ceilings " not in line]
    for index in cases:
        flipped = good[index].replace(" honored", " REFUSED_").replace(" refused", " honored").replace(" REFUSED_", " refused")
        refused += _refused(f"the verdict of line {index} flipped", [*good[:index], flipped, *good[index + 1:]])
        bare = good[index].rsplit(" ", 1)[0]
        refused += _refused(f"line {index} with no verdict", [*good[:index], bare, *good[index + 1:]])
    refused += _refused("the two runs swapped", [*good[size:], *good[:size]])
    refused += _refused("the second run written with the first run's ceilings", [*good[:size], *good[:size]])
    refused += _refused("one run only", good[:size])
    refused += _refused("another ring depth in the ceilings", [good[0].replace(" 4 8176", " 5 8176"), *good[1:]])
    refused += _refused("the cases out of order", [good[0], good[2], good[1], *good[3:]])
    refused += _refused("a case under another label", [good[0], good[1].replace("at-ceilings", "sample-below"), *good[2:]])

    def old_rule(declared: tuple[int, ...], ceilings: tuple[int, ...]) -> bool:
        return honored(declared, ceilings) and declared[2] == ceilings[2]

    def loose_ring(declared: tuple[int, ...], ceilings: tuple[int, ...]) -> bool:
        return all(d <= c for d, c in zip(declared, ceilings, strict=True))

    def no_stack(declared: tuple[int, ...], ceilings: tuple[int, ...]) -> bool:
        return honored(declared[:5] + (0,), ceilings)

    def one_over(declared: tuple[int, ...], ceilings: tuple[int, ...]) -> bool:
        return all(d <= c + 1 for d, c in zip(declared, ceilings, strict=True)) and declared[1] == ceilings[1]

    refused += _refused("the old rule that holds the sample size equal to its ceiling", good_lines(rule=old_rule))
    refused += _refused("a rule that honors a ring below its ceiling", good_lines(rule=loose_ring))
    refused += _refused("a rule that never looks at the stack", good_lines(rule=no_stack))
    refused += _refused("a rule that allows one over each ceiling", good_lines(rule=one_over))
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
