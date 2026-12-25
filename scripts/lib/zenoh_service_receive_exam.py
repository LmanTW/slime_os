"""Judge how the Zenoh service core receives from a heap-mode link, from what the Rust test prints.

A link that reassembles fragments joins a peer's Put in a heap the owner lends, and reports it as a stored sample that
names the subscription that matched and where it lies in the heap. The link reuses that heap cell for a later message, so
the core must copy the payload into the arena cell of each subscribed holder when it takes the notice. The Rust test under
`zenoh_service_receive::` opens a service over a heap link, sends a Put in fragments from a peer for each of two keys, and
prints one `[zenoh-exam] servicereceive ...` line for each thing it did. This module owns what those lines must be, and
nothing here reads the Rust:

* the payload of each Put, which the judge writes from a seed and a length, and the digest each holder must take;
* which holders a Put reaches, which is the holders with a subscribe row on the key and no others;
* that each Put really travelled in fragments;
* that a heap which does not cover a stored sample routes nothing;
* that a publication above the whole-frame size is refused and changes no ring.

Like the other judges it is trusted only after it refuses a mutation of an honest transcript.
"""

from __future__ import annotations

import hashlib
import re

from harness import ROOT

KIND = "servicereceive"
# The two keys the peer publishes on, the holders that subscribe to each, and the id the core numbered each key's
# subscription with. The core numbers them from 1 in the order the keys first appear in the rows.
KEYS = (("k0", 1, ("a", "b")), ("k1", 2, ("a", "c")))
LENGTH = 3000
CELL = 16384
HOLDERS = 3
SLOTS = 4
MIN_FRAGMENTS = 2
DEFAULT_FRAGMENTS = 2


class ReceiveError(Exception):
    pass


def _need(condition: bool, message: str) -> None:
    if not condition:
        raise ReceiveError(message)


def pattern(seed: int, length: int) -> bytes:
    """The payload the exam sends. No two seeds give the same prefix, so a core that keeps the wrong bytes shows."""
    return bytes((seed * 37 + index * 11) % 251 for index in range(length))


def digest(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def delivered_line(key: str, holder: str, subscription: int, sequence: int) -> str:
    payload = pattern(sequence, LENGTH)
    return f"{KIND} delivered {key} {holder} {subscription} {sequence} {len(payload)} {digest(payload)}"


def good_lines(fragments: int = DEFAULT_FRAGMENTS) -> list[str]:
    """The honest transcript. How many fragments a Put takes depends on the batch, so it is judged against a rule."""
    out = [f"{KIND} config {CELL} {HOLDERS} {SLOTS}", f"{KIND} ok a-session-that-reassembles-fragments-is-accepted"]
    for key, _, _ in KEYS:
        out += [f"{KIND} fragments {key} {fragments}", f"{KIND} routed {key} 1"]
    sequence = 0
    for key, subscription, holders in KEYS:
        sequence += 1
        out += [delivered_line(key, holder, subscription, sequence) for holder in holders]
    out += [
        f"{KIND} ok a-joined-sample-reaches-every-subscribed-holder",
        f"{KIND} ok a-sample-survives-the-link-reusing-its-heap-cell",
        f"{KIND} routed short-heap 0",
        f"{KIND} held short-heap a 0 0",
        f"{KIND} ok a-heap-that-does-not-cover-a-sample-routes-nothing",
        f"{KIND} refused publish-above-the-frame link-needs-fragments",
        f"{KIND} held after-refusal a 0 0",
        f"{KIND} ok a-publication-above-the-frame-is-refused-and-changes-nothing",
    ]
    return out


SHAPES = {"config": 5, "fragments": 4, "routed": 4, "delivered": 8, "held": 6, "refused": 4, "ok": 3}


def judge(lines: list[str]) -> tuple[int, int]:
    """Check a transcript against the exam; returns (cases, refusals). A case is anything printed but the declaration of
    the core; a refusal is a refused line."""
    for line in lines:
        fields = line.split()
        _need(fields[:1] == [KIND], f"{KIND}: a record that is not a {KIND} exam line: {line!r}")
        _need(len(fields) > 1 and fields[1] in SHAPES, f"{KIND}: unrecognised line: {line}")
        _need(len(fields) == SHAPES[fields[1]], f"{KIND}: a {fields[1]} line has {len(fields)} fields: {line}")
    counts = [line.split()[3] for line in lines if line.split()[1] == "fragments"]
    _need(len(counts) == len(KEYS), f"{KIND}: {len(counts)} fragment lines, one for each Put is required")
    _need(
        all(value.isdecimal() and int(value) >= MIN_FRAGMENTS for value in counts),
        f"{KIND}: a Put that did not travel in at least {MIN_FRAGMENTS} fragments: {counts}",
    )
    wanted = good_lines()
    seen_counts = iter(counts)
    wanted = [
        f"{KIND} fragments {line.split()[2]} {next(seen_counts)}" if line.split()[1] == "fragments" else line
        for line in wanted
    ]
    for index, (seen, want) in enumerate(zip(lines, wanted, strict=False)):
        _need(seen == want, f"{KIND} line {index + 1} is {seen!r}, the exam requires {want!r}")
    if len(lines) < len(wanted):
        raise ReceiveError(f"{KIND}: the transcript stops after {len(lines)} of {len(wanted)} lines; the next is {wanted[len(lines)]!r}")
    if len(lines) > len(wanted):
        raise ReceiveError(f"{KIND}: {len(lines) - len(wanted)} lines beyond the exam, the first {lines[len(wanted)]!r}")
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
        ("a line that is not a service receive exam line", [*good, "storedsub ok a-joined-sample-names-its-subscription"]),
        ("an unrecognised kind of line", [*good, f"{KIND} dropped k0 a"]),
        ("a line with an extra field", [*good[:-1], good[-1] + " extra"]),
        ("a line repeated", [*good, good[-1]]),
    ]
    for index, line in enumerate(good):
        out.append((f"line {index + 1} missing ({line[16:72]})", good[:index] + good[index + 1 :]))
    for index, line in enumerate(good):
        out.append((f"line {index + 1} with its last field changed ({line[16:72]})", _replace(good, index, _change_last(line))))
    # The faults an honest judge must tell from the honest core. Each one is a core that is wrong in one way.
    first = _find(good, f"{KIND} delivered k0 a ")[0]
    second = _find(good, f"{KIND} delivered k0 b ")[0]
    third = _find(good, f"{KIND} delivered k1 a ")[0]
    fourth = _find(good, f"{KIND} delivered k1 c ")[0]
    out.append(("a Put on k0 that also reached holder c", [*good[: second + 1], delivered_line("k0", "c", 1, 1), *good[second + 1 :]]))
    out.append(("a Put on k1 that also reached holder b", [*good[: fourth + 1], delivered_line("k1", "b", 2, 2), *good[fourth + 1 :]]))
    out.append(("a Put on k0 routed by the subscription of k1", _replace(good, first, delivered_line("k0", "a", 2, 1))))
    out.append(("a Put on k1 routed by the subscription of k0", _replace(good, third, delivered_line("k1", "a", 1, 2))))
    out.append(("a Put on k0 routed by a position and not the subscription", _replace(good, second, delivered_line("k0", "b", 0, 1))))
    # A core that keeps a view into the link's heap shows the bytes of the message that was joined over them.
    out.append(("the first sample of a overwritten by the second message", _replace(good, first, delivered_line("k0", "a", 1, 2))))
    out.append(("the first sample of b overwritten by the second message", _replace(good, second, delivered_line("k0", "b", 1, 2))))
    out.append(("a sample cut to the whole-frame size", _replace(good, first, f"{KIND} delivered k0 a 1 1 2048 {digest(pattern(1, 2048))}")))
    out.append(("a sample that kept the digest of a shorter payload", _replace(good, third, f"{KIND} delivered k1 a 2 2 {LENGTH} {digest(pattern(2, LENGTH - 1))}")))
    swapped = list(good)
    swapped[first], swapped[second] = swapped[second], swapped[first]
    out.append(("the two holders of k0 swapped", swapped))
    reorder = list(good)
    reorder[first], reorder[third] = reorder[third], reorder[first]
    out.append(("a sample of k1 delivered before a sample of k0", reorder))
    for count in ("0", "1"):
        at = _find(good, f"{KIND} fragments k0")[0]
        out.append((f"a Put that travelled in {count} fragments", _replace(good, at, f"{KIND} fragments k0 {count}")))
    routed = _find(good, f"{KIND} routed short-heap")[0]
    out.append(("a heap that covered nothing but routed one sample", _replace(good, routed, f"{KIND} routed short-heap 1")))
    held = _find(good, f"{KIND} held short-heap")[0]
    out.append(("a heap that covered nothing but left a sample in a ring", _replace(good, held, f"{KIND} held short-heap a 1 0")))
    out.append(("a heap that covered nothing but counted a loss", _replace(good, held, f"{KIND} held short-heap a 0 1")))
    refused = _find(good, f"{KIND} refused ")[0]
    for wrong in ("too-large", "busy", "invalid-grants", "not-granted"):
        out.append((f"a publication above the frame refused as {wrong}", _replace(good, refused, f"{KIND} refused publish-above-the-frame {wrong}")))
    after = _find(good, f"{KIND} held after-refusal")[0]
    out.append(("a refused publication that stored a sample", _replace(good, after, f"{KIND} held after-refusal a 1 0")))
    out.append(("a refused publication that counted a loss", _replace(good, after, f"{KIND} held after-refusal a 0 1")))
    config = _find(good, f"{KIND} config")[0]
    out.append(("a core of a different cell", _replace(good, config, f"{KIND} config 12 {HOLDERS} {SLOTS}")))
    out.append(("a core of a different number of slots", _replace(good, config, f"{KIND} config {CELL} {HOLDERS} {SLOTS + 1}")))
    return out


def transcript_controls() -> int:
    good = good_lines()
    judge(good)
    refused = 0
    seen: dict[tuple[str, ...], str] = {}
    for label, lines in transcript_mutations():
        if lines == good:
            raise ReceiveError(f"control: {label} did not change the transcript")
        if tuple(lines) in seen:
            raise ReceiveError(f"control: {label} equals {seen[tuple(lines)]}")
        seen[tuple(lines)] = label
        try:
            judge(lines)
        except ReceiveError:
            refused += 1
            continue
        raise ReceiveError(f"control: the service receive judge accepted {label}")
    return refused


def fragment_controls() -> None:
    """How many fragments a Put takes is judged against a rule, so different honest counts are accepted. A judge that
    pinned one count would refuse a session with a larger batch."""
    for count in (2, 3, 9, 40):
        judge(good_lines(count))


def all_controls() -> int:
    fragment_controls()
    return transcript_controls()


# What the item fixes, held here as well so the gate stays correct after the item is closed and moved to
# .tasks/terminal. While the item is open its stored predicates are compared with these. Both are exact.
PINNED_CASES = 17
PINNED_CONTROLS = 65
ITEM = ROOT / ".tasks" / "items" / "zenoh-service-receive.zt"


def item_pins() -> tuple[int, int]:
    """The case and control counts the item's acceptances fix, or (0, 0) when the item is not in `.tasks/items`."""
    if not ITEM.is_file():
        return 0, 0
    text = ITEM.read_text(encoding="utf-8")
    cases = re.search(r'h\.count "casesObserved" (\d+)', text)
    controls = re.search(r'h\.count "negativeControlsRefused" (\d+)', text)
    return (int(cases.group(1)) if cases else 0, int(controls.group(1)) if controls else 0)
