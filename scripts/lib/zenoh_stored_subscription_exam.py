"""Judge which subscription a joined sample names, from what the Rust test prints.

A session that reassembles fragments reports a Put it joined as a stored sample. The session finds the subscription that
matched the key to accept the Put, and the stored sample must name it, because the Zenoh service core routes a sample to
its holders by that id. The Rust test under `zenoh_stored_subscription::` declares two subscriptions with ids that are not
their position, sends a Put in fragments for each key, once with the key in full and once by an alias, and prints one
`[zenoh-exam] storedsub ...` line for each thing it did. This module owns what those lines must be, and nothing here
reads the Rust:

* the payload of each Put, which the judge writes from a seed and a length, and the digest the stored sample must have;
* the id each key must report, which is the id the test declared and is neither 1 nor 2;
* that each Put really travelled in fragments, so a Put that arrived whole cannot stand for the stored path;
* that a Put for a key nobody subscribed to is refused and leaves no stored sample.

Like the other judges it is trusted only after it refuses a mutation of an honest transcript.
"""

from __future__ import annotations

import hashlib
import re

from harness import ROOT

KIND = "storedsub"
# The two keys and the id the test declares on each. The ids are not 1 and 2, so a core that reports a position or a
# constant is not mistaken for one that reports the subscription.
KEYS = (("a", 7), ("b", 9))
PATHS = ("full", "aliased")
LENGTH = 3000
MIN_FRAGMENTS = 2
UNDECLARED = "undeclared-key"
DEFAULT_FRAGMENTS = 3


class StoredError(Exception):
    pass


def _need(condition: bool, message: str) -> None:
    if not condition:
        raise StoredError(message)


def pattern(seed: int, length: int) -> bytes:
    """The payload the exam sends. No two seeds give the same prefix, so a join that keeps the wrong bytes shows."""
    return bytes((seed * 37 + index * 11) % 251 for index in range(length))


def digest(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def sequence_of(path: str, key: str) -> int:
    return 1 + PATHS.index(path) * len(KEYS) + [name for name, _ in KEYS].index(key)


def stored_line(path: str, key: str, subscription: int) -> str:
    sequence = sequence_of(path, key)
    payload = pattern(sequence, LENGTH)
    return f"{KIND} stored {path} {key} {subscription} {sequence} {len(payload)} {digest(payload)}"


def good_lines(fragments: int = DEFAULT_FRAGMENTS) -> list[str]:
    """The honest transcript. How many fragments a Put takes depends on the batch, so it is judged against a rule."""
    out = [f"{KIND} declared {key} {subscription}" for key, subscription in KEYS]
    for path in PATHS:
        for key, subscription in KEYS:
            out.append(f"{KIND} fragments {path} {key} {fragments}")
            out.append(stored_line(path, key, subscription))
    out.append(f"{KIND} ok a-joined-sample-names-its-subscription")
    out.append(f"{KIND} ok an-aliased-joined-sample-names-its-subscription")
    out += [f"{KIND} refused {path} {UNDECLARED} {UNDECLARED}" for path in PATHS]
    out.append(f"{KIND} leftover 0")
    out.append(f"{KIND} ok a-joined-sample-for-an-undeclared-key-stores-nothing")
    return out


SHAPES = {"declared": 4, "fragments": 5, "stored": 8, "refused": 5, "leftover": 3, "ok": 3}


def judge(lines: list[str]) -> tuple[int, int]:
    """Check a transcript against the exam; returns (cases, refusals). A case is anything printed but a declaration of
    a subscription; a refusal is a refused line."""
    for line in lines:
        fields = line.split()
        _need(fields[:1] == [KIND], f"{KIND}: a record that is not a {KIND} exam line: {line!r}")
        _need(len(fields) > 1 and fields[1] in SHAPES, f"{KIND}: unrecognised line: {line}")
        _need(len(fields) == SHAPES[fields[1]], f"{KIND}: a {fields[1]} line has {len(fields)} fields: {line}")
    counts = [line.split()[4] for line in lines if line.split()[1] == "fragments"]
    _need(len(counts) == len(PATHS) * len(KEYS), f"{KIND}: {len(counts)} fragment lines, one for each Put is required")
    _need(all(value.isdecimal() and int(value) >= MIN_FRAGMENTS for value in counts), f"{KIND}: a Put that did not travel in at least {MIN_FRAGMENTS} fragments: {counts}")
    wanted = good_lines()
    seen_counts = iter(counts)
    wanted = [f"{KIND} fragments {line.split()[2]} {line.split()[3]} {next(seen_counts)}" if line.split()[1] == "fragments" else line for line in wanted]
    for index, (seen, want) in enumerate(zip(lines, wanted, strict=False)):
        _need(seen == want, f"{KIND} line {index + 1} is {seen!r}, the exam requires {want!r}")
    if len(lines) < len(wanted):
        raise StoredError(f"{KIND}: the transcript stops after {len(lines)} of {len(wanted)} lines; the next is {wanted[len(lines)]!r}")
    if len(lines) > len(wanted):
        raise StoredError(f"{KIND}: {len(lines) - len(wanted)} lines beyond the exam, the first {lines[len(wanted)]!r}")
    refusals = sum(1 for line in lines if line.startswith(f"{KIND} refused "))
    declarations = sum(1 for line in lines if line.startswith(f"{KIND} declared "))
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
        ("a line that is not a stored subscription exam line", [*good, "ranges ok a-sample-fills-its-cell"]),
        ("an unrecognised kind of line", [*good, f"{KIND} dropped a k1"]),
        ("a line with an extra field", [*good[:-1], good[-1] + " extra"]),
        ("a line repeated", [*good, good[-1]]),
    ]
    for index, line in enumerate(good):
        out.append((f"line {index + 1} missing ({line[10:70]})", good[:index] + good[index + 1 :]))
    for index, line in enumerate(good):
        out.append((f"line {index + 1} with its last field changed ({line[10:70]})", _replace(good, index, _change_last(line))))
    # The faults an honest judge must tell from the honest session. Each one is a session that is wrong in one way.
    first, second = KEYS[0][1], KEYS[1][1]
    for path in PATHS:
        for key, right in KEYS:
            at = _find(good, f"{KIND} stored {path} {key} ")[0]
            other = second if right == first else first
            out.append((f"a {path} Put for {key} that names the other key's subscription", _replace(good, at, stored_line(path, key, other))))
    at = _find(good, f"{KIND} stored full a ")[0]
    out.append(("a full-key Put that names no subscription", _replace(good, at, stored_line("full", "a", 0))))
    at = _find(good, f"{KIND} stored aliased a ")[0]
    out.append(("an aliased Put that names the position of its subscription", _replace(good, at, stored_line("aliased", "a", 1))))
    out.append(("an aliased Put that names no subscription", _replace(good, at, stored_line("aliased", "a", 0))))
    out.append(("a stored sample that names the subscription of the alias scope", _replace(good, _find(good, f"{KIND} stored aliased b ")[0], stored_line("aliased", "b", 2))))
    for path in PATHS:
        at = _find(good, "fragments", path, " a ")[0]
        out.append((f"a {path} Put that arrived whole, in one fragment", _replace(good, at, f"{KIND} fragments {path} a 1")))
        out.append((f"a {path} Put that arrived in no fragment", _replace(good, at, f"{KIND} fragments {path} a 0")))
    swapped = list(good)
    one, two = _find(good, f"{KIND} stored full a ")[0], _find(good, f"{KIND} stored full b ")[0]
    swapped[one], swapped[two] = swapped[two], swapped[one]
    out.append(("the stored samples of the two full-key Puts swapped", swapped))
    for path in PATHS:
        at = _find(good, "refused", path)[0]
        for wrong in ("invalid-keyexpr", "over-bound"):
            out.append((f"a Put for an undeclared key refused as {wrong} on the {path} path", _replace(good, at, f"{KIND} refused {path} {UNDECLARED} {wrong}")))
    at = _find(good, "leftover")[0]
    out.append(("a refused Put that left a stored sample", _replace(good, at, f"{KIND} leftover 1")))
    out.append(("an undeclared key that was accepted and stored", [line for line in good if "refused" not in line]))
    return out


def transcript_controls() -> int:
    good = good_lines()
    judge(good)
    refused = 0
    seen: dict[tuple[str, ...], str] = {}
    for label, lines in transcript_mutations():
        if lines == good:
            raise StoredError(f"control: {label} did not change the transcript")
        if tuple(lines) in seen:
            raise StoredError(f"control: {label} equals {seen[tuple(lines)]}")
        seen[tuple(lines)] = label
        try:
            judge(lines)
        except StoredError:
            refused += 1
            continue
        raise StoredError(f"control: the stored subscription judge accepted {label}")
    return refused


def fragment_controls() -> int:
    """How many fragments a Put takes is judged against a rule, so different honest counts are accepted. A judge that
    pinned one count would refuse a session with a larger batch."""
    for count in (2, 3, 9, 40):
        judge(good_lines(count))
    return 0


def all_controls() -> int:
    fragment_controls()
    return transcript_controls()


# What the item fixes, held here as well so the gate stays correct after the item is closed and moved to
# .tasks/terminal. While the item is open its stored predicates are compared with these. Both are exact.
PINNED_CASES = 14
PINNED_CONTROLS = 56
ITEM = ROOT / ".tasks" / "items" / "zenoh-stored-subscription.zt"


def item_pins() -> tuple[int, int]:
    """The case and control counts the item's acceptances fix, or (0, 0) when the item is not in `.tasks/items`."""
    if not ITEM.is_file():
        return 0, 0
    text = ITEM.read_text(encoding="utf-8")
    cases = re.search(r'h\.count "casesObserved" (\d+)', text)
    controls = re.search(r'h\.count "negativeControlsRefused" (\d+)', text)
    return (int(cases.group(1)) if cases else 0, int(controls.group(1)) if controls else 0)
