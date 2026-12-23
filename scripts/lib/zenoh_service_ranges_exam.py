"""Judge the Zenoh service core's storage of samples from what the Rust test prints.

The core keeps one ring of samples for each holder. Each ring slot owns one cell of an arena that the owner lends on
each call, and the cell is as long as the session's payload bound. The size of the core therefore does not depend on
the payload. The Rust test under `zenoh_service_ranges::` builds the same core twice, with a 12-byte cell and with a
1024-byte cell, and prints one `[zenoh-exam] serviceranges ...` line for each thing it did. This module owns what those
lines must be, and nothing here reads the Rust:

* the payload of each publication, which the judge writes from a seed and a length, and the digest of each sample the
  holders take, which the judge computes from those bytes;
* the size of the core, which is equal for both cells because no payload lives in it;
* what a full ring keeps, in order, when a short sample is stored over the cell of a long one;
* every refusal, by name and class.

Like the other judges it is trusted only after it refuses a mutation of an honest transcript.
"""

from __future__ import annotations

import hashlib
import re

from harness import ROOT

KIND = "serviceranges"
# The two cell lengths of the exam: the 12 bytes of the retained service exam, and the `large` link configuration's 1024.
CONFIGS = (("small", 12), ("large", 1024))
HOLDERS = 3
SLOTS = 4
SHORT = 5
# What the slots of every holder take if each holds its payload inline at the large cell. A core below this holds none inline.
INLINE_BYTES = HOLDERS * SLOTS * CONFIGS[1][1]
# The holders of the retained service exam: `a` publishes and subscribes on `k1`, and `b` subscribes on `k1`.
PUBLISHER = "a"
READER = "b"


class RangesError(Exception):
    pass


def _need(condition: bool, message: str) -> None:
    if not condition:
        raise RangesError(message)


def pattern(seed: int, length: int) -> bytes:
    """The payload the exam publishes. No two seeds give the same prefix, so a core that keeps the wrong bytes shows."""
    return bytes((seed * 37 + index * 11) % 251 for index in range(length))


def digest(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def _delivered(config: str, phase: str, holder: str, sequence: int, payload: bytes) -> str:
    return f"{KIND} delivered {config} {phase} {holder} {sequence} {len(payload)} {digest(payload)}"


def config_lines(name: str, cell: int) -> list[str]:
    """What one core prints: its declaration, its size, and each scenario."""
    out = [f"{KIND} config {name} {HOLDERS} {SLOTS} {cell}", f"{KIND} size {name} {{size}}"]
    # One publication of a whole cell reaches both subscribers intact.
    full = pattern(1, cell)
    out += [_delivered(name, "full", PUBLISHER, 1, full), _delivered(name, "full", READER, 1, full)]
    out.append(f"{KIND} ok {name} a-sample-fills-its-cell-and-reaches-every-subscriber")
    # Six publications reach a ring of four that nobody takes from. The seventh and the eighth sample are stored over
    # the cells of the third and the fourth, which held a long and a short sample.
    wrapped = [(3, cell), (4, SHORT), (5, cell), (6, SHORT), (7, SHORT), (8, cell)]
    kept = wrapped[2:]
    lost = len(wrapped) - len(kept)
    out.append(f"{KIND} held {name} wrapped {READER} {len(kept)} {lost}")
    # The three refusals run while the reader's ring is still full and nobody has taken from it, so a call that stored a
    # truncated sample before it was refused would push the oldest sample out and count one more loss. The takes come after:
    # the first take reports the loss and clears it, and each of the four later takes empties a slot.
    out += [
        f"{KIND} refused {name} publish-payload-one-over-the-cell too-large",
        f"{KIND} refused {name} core-cell-differs-from-the-session invalid-grants",
        f"{KIND} refused {name} arena-one-byte-short arena-too-small",
    ]
    out.append(f"{KIND} held {name} after-refusals {READER} {len(kept)} {lost}")
    out.append(f"{KIND} ok {name} the-core-refuses-what-its-arena-cannot-hold")
    out.append(f"{KIND} lost {name} {READER} {lost}")
    out += [_delivered(name, "wrapped", READER, sequence, pattern(sequence, length)) for sequence, length in kept]
    out.append(f"{KIND} ok {name} a-full-ring-keeps-the-newest-samples-intact")
    out.append(f"{KIND} ok {name} a-short-sample-over-a-long-one-leaks-nothing")
    return out


CLOSING = f"{KIND} ok the-size-of-the-core-does-not-depend-on-the-cell"


def good_lines(size: int = 1) -> list[str]:
    """The honest transcript. The size of the core is judged against a rule and not pinned, so it is a parameter."""
    out: list[str] = []
    for name, cell in CONFIGS:
        out += [line.replace("{size}", str(size)) for line in config_lines(name, cell)]
    out.append(CLOSING)
    return out


SHAPES = {"config": 6, "size": 4, "delivered": 8, "held": 7, "lost": 5, "refused": 5, "ok": None}


def _shape_ok(fields: list[str]) -> bool:
    if fields[1] == "ok":
        return len(fields) in (3, 4)
    return len(fields) == SHAPES[fields[1]]


def judge(lines: list[str]) -> tuple[int, int]:
    """Check a transcript against the exam; returns (cases, refusals). A case is anything printed but a declaration of
    a core's cell; a refusal is a refused line."""
    for line in lines:
        fields = line.split()
        _need(fields[:1] == [KIND], f"{KIND}: a record that is not a {KIND} exam line: {line!r}")
        _need(len(fields) > 1 and fields[1] in SHAPES, f"{KIND}: unrecognised line: {line}")
        _need(_shape_ok(fields), f"{KIND}: a {fields[1]} line has {len(fields)} fields: {line}")
    sizes = [line for line in lines if line.split()[1] == "size"]
    _need(len(sizes) == len(CONFIGS), f"{KIND}: {len(sizes)} size lines, one for each of the {len(CONFIGS)} cores is required")
    values = [line.split()[3] for line in sizes]
    _need(all(value.isdecimal() and int(value) >= 1 for value in values), f"{KIND}: a size that is not a whole number of bytes: {sizes}")
    # A core that holds its payloads inline grows with the cell. The size is judged equal, and below what the holders' slots
    # would take at the large cell, and not pinned: a core that holds its slots inline at the large cell is at least that big,
    # and equal sizes alone would accept it.
    _need(len(set(values)) == 1, f"{KIND}: the core is {values[0]} bytes for a cell of {CONFIGS[0][1]} and {values[1]} bytes for a cell of {CONFIGS[1][1]}")
    _need(int(values[0]) < INLINE_BYTES, f"{KIND}: the core is {values[0]} bytes, which is not below the {INLINE_BYTES} that {HOLDERS} holders of {SLOTS} slots take inline at a cell of {CONFIGS[1][1]}")
    wanted = good_lines(int(values[0]))
    for index, (seen, want) in enumerate(zip(lines, wanted, strict=False)):
        _need(seen == want, f"{KIND} line {index + 1} is {seen!r}, the exam requires {want!r}")
    if len(lines) < len(wanted):
        raise RangesError(f"{KIND}: the transcript stops after {len(lines)} of {len(wanted)} lines; the next is {wanted[len(lines)]!r}")
    if len(lines) > len(wanted):
        raise RangesError(f"{KIND}: {len(lines) - len(wanted)} lines beyond the exam, the first {lines[len(wanted)]!r}")
    refusals = sum(1 for line in lines if line.startswith(f"{KIND} refused "))
    declarations = sum(1 for line in lines if line.startswith(f"{KIND} config "))
    return len(lines) - declarations - refusals, refusals


def _replace(good: list[str], index: int, line: str) -> list[str]:
    return [*good[:index], line, *good[index + 1 :]]


def _find(good: list[str], *needles: str) -> list[int]:
    return [index for index, line in enumerate(good) if all(needle in line for needle in needles)]


def _change_last(line: str) -> str:
    head, last = line.rsplit(" ", 1)
    if re.fullmatch(r"[0-9a-f]+", last) and len(last) > 4:
        return f"{head} {last[:-1]}{'0' if last[-1] != '0' else '1'}"
    return f"{head} {last}x"


def transcript_mutations() -> list[tuple[str, list[str]]]:
    good = good_lines()
    out: list[tuple[str, list[str]]] = [
        ("an empty transcript", []),
        ("a line that is not a ranges exam line", [*good, "service ok the-core-serves-holders"]),
        ("an unrecognised kind of line", [*good, f"{KIND} dropped a k1"]),
        ("a line with an extra field", [*good[:-1], good[-1] + " extra"]),
        ("a line repeated", [*good, good[-1]]),
    ]
    for index, line in enumerate(good):
        out.append((f"line {index + 1} missing ({line[14:70]})", good[:index] + good[index + 1 :]))
    for index, line in enumerate(good):
        out.append((f"line {index + 1} with its last field changed ({line[14:70]})", _replace(good, index, _change_last(line))))
    # The faults an honest judge must tell from the honest core. Each one is a core that is wrong in one way.
    large_cell = CONFIGS[1][1]
    full_large = _find(good, "delivered large full")
    truncated = pattern(1, CONFIGS[0][1])
    out.append(("a large cell that kept only 12 bytes of a sample", _replace(good, full_large[0], _delivered("large", "full", PUBLISHER, 1, truncated))))
    out.append(("a large cell whose reader took 12 bytes of a sample", _replace(good, full_large[1], _delivered("large", "full", READER, 1, truncated))))
    seven = _find(good, "delivered large wrapped", " 7 ")[0]
    stale = pattern(7, SHORT) + pattern(3, large_cell)[SHORT:]
    out.append(("a short sample that kept the tail of the long one before it", _replace(good, seven, _delivered("large", "wrapped", READER, 7, stale))))
    out.append(("a short sample that kept the length of the long one before it", _replace(good, seven, f"{KIND} delivered large wrapped {READER} 7 {large_cell} {digest(pattern(7, SHORT))}")))
    eight = _find(good, "delivered large wrapped", " 8 ")[0]
    out.append(("a full sample stored over a short one that lost its tail", _replace(good, eight, _delivered("large", "wrapped", READER, 8, pattern(8, large_cell)[:SHORT] + bytes(large_cell - SHORT)))))
    after = _find(good, "held large after-refusals")[0]
    # The ring is full while the refusals run, so a sample stored before a refusal pushes the oldest out and counts one more loss.
    more_lost = int(good[after].rsplit(" ", 1)[1]) + 1
    out.append(("a too-large publish that stored a truncated sample before it was refused", _replace(good, after, good[after].rsplit(" ", 1)[0] + f" {more_lost}")))
    out.append(("a refused call that dropped a sample from the ring", _replace(good, after, f"{KIND} held large after-refusals {READER} {SLOTS - 1} 2")))
    size_large = _find(good, "size large")[0]
    out.append(("a core that grows with its cell", _replace(good, size_large, f"{KIND} size large {1 + HOLDERS * SLOTS * (large_cell - CONFIGS[0][1])}")))
    out.append(("a core that holds the cell of the small exam in the large one", _replace(good, _find(good, "config large")[0], f"{KIND} config large {HOLDERS} {SLOTS} {CONFIGS[0][1]}")))
    swapped = list(good)
    first, second = _find(good, "delivered small full")
    swapped[first], swapped[second] = swapped[second], swapped[first]
    out.append(("the two readers of a full sample swapped", swapped))
    for name, wrong in (("publish-payload-one-over-the-cell", "invalid-grants"), ("core-cell-differs-from-the-session", "too-large"), ("arena-one-byte-short", "invalid-grants")):
        at = _find(good, "refused large", name)[0]
        out.append((f"{name} refused as {wrong}", _replace(good, at, f"{KIND} refused large {name} {wrong}")))
    return out


def transcript_controls() -> int:
    good = good_lines()
    judge(good)
    refused = 0
    seen: dict[tuple[str, ...], str] = {}
    for label, lines in transcript_mutations():
        if lines == good:
            raise RangesError(f"control: {label} did not change the transcript")
        if tuple(lines) in seen:
            raise RangesError(f"control: {label} equals {seen[tuple(lines)]}")
        seen[tuple(lines)] = label
        try:
            judge(lines)
        except RangesError:
            refused += 1
            continue
        raise RangesError(f"control: the ranges judge accepted {label}")
    return refused


def size_controls() -> int:
    """The size of the core is judged against a rule, so different honest sizes are accepted, and an unequal pair and an equal
    pair that is not below the inline size are refused. A judge that pinned one size would refuse a smaller honest core."""
    for size in (1, 640, 4096, INLINE_BYTES - 1):
        judge(good_lines(size))
    inline = good_lines(INLINE_BYTES + HOLDERS * 8)
    try:
        judge(inline)
    except RangesError as error:
        _need("not below" in str(error), f"control: a core that holds its slots inline was refused for another reason: {error}")
        refused = 1
    else:
        raise RangesError("control: the ranges judge accepted two equal cores that hold their slots inline")
    unequal = [line.replace("{size}", "1") for line in config_lines(*CONFIGS[0])] + [line.replace("{size}", "2") for line in config_lines(*CONFIGS[1])] + [CLOSING]
    try:
        judge(unequal)
    except RangesError:
        return refused + 1
    raise RangesError("control: the ranges judge accepted two cores of different sizes")


def all_controls() -> int:
    return transcript_controls() + size_controls()


# What the item fixes, held here as well so the gate stays correct after the item is closed and moved to
# .tasks/terminal. While the item is open its stored predicates are compared with these. Both are exact.
PINNED_CASES = 35
PINNED_CONTROLS = 94
ITEM = ROOT / ".tasks" / "items" / "zenoh-service-ranges.zt"


def item_pins() -> tuple[int, int]:
    """The case and control counts the item's acceptances fix, or (0, 0) when the item is not in `.tasks/items`."""
    if not ITEM.is_file():
        return 0, 0
    text = ITEM.read_text(encoding="utf-8")
    cases = re.search(r'h\.count "casesObserved" (\d+)', text)
    controls = re.search(r'h\.count "negativeControlsRefused" (\d+)', text)
    return (int(cases.group(1)) if cases else 0, int(controls.group(1)) if controls else 0)
