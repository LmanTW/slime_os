"""Judge how the Zenoh service core sends a publication above the whole-frame size, from what the Rust test prints.

A link that reassembles fragments sends a Put that does not fit one frame as a run of fragments, one for each call, with the
send slot free between calls. The core queues the next fragment when its owner calls `advance`, and `settle` says it is still
waiting until the last fragment has left. The local copies reach the holders' rings after the last fragment, as they do for a
publication that fits one frame. The Rust test under `zenoh_service_send::` opens a service over a heap link and a peer, sends
one publication of 3000 bytes, and prints one `[zenoh-exam] servicesend ...` line for each thing it did. This module owns what
those lines must be, and nothing here reads the Rust:

* the payload, which the judge writes from a seed and a length, and the digest the peer and each holder must report;
* how many fragments the core queued, which is judged against a rule and not pinned, and that `settle` said waiting while
  fragments were still to go;
* that no holder's ring holds the sample before the last fragment has left;
* which holders the local copies reach, which is the holders with a subscribe row on the key and no others;
* that the call refuses what `publish` refuses, and refuses a second publication while fragments wait, and that each refusal
  leaves every ring as it was;
* that a link that closes with fragments still to send drops the waiting copies.

Like the other judges it is trusted only after it refuses a mutation of an honest transcript.
"""

from __future__ import annotations

import hashlib
import re

from harness import ROOT

KIND = "servicesend"
KEY = "k0"
SUBSCRIPTION = 1
SEQUENCE = 1
HOLDERS_REACHED = ("a", "b")
LENGTH = 3000
CELL = 16384
HOLDERS = 3
SLOTS = 4
MIN_FRAGMENTS = 2
DEFAULT_FRAGMENTS = 2
DEFAULT_WAITS = 1


class SendError(Exception):
    pass


def _need(condition: bool, message: str) -> None:
    if not condition:
        raise SendError(message)


def pattern(seed: int, length: int) -> bytes:
    """The payload the exam sends. No two seeds give the same prefix, so a core that sends the wrong bytes shows."""
    return bytes((seed * 37 + index * 11) % 251 for index in range(length))


def digest(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def peer_line(sequence: int = SEQUENCE, length: int = LENGTH, payload_seed: int = SEQUENCE) -> str:
    return f"{KIND} peer {KEY} {sequence} {length} {digest(pattern(payload_seed, length))}"


def delivered_line(holder: str, subscription: int = SUBSCRIPTION, sequence: int = SEQUENCE, length: int = LENGTH, payload_seed: int = SEQUENCE) -> str:
    return f"{KIND} delivered {KEY} {holder} {subscription} {sequence} {length} {digest(pattern(payload_seed, length))}"


def good_lines(fragments: int = DEFAULT_FRAGMENTS, waits: int = DEFAULT_WAITS, closed_fragments: int = DEFAULT_FRAGMENTS) -> list[str]:
    """The honest transcript. How many fragments a publication takes depends on the batch, so it is judged against a rule."""
    out = [f"{KIND} config {CELL} {HOLDERS} {SLOTS}"]
    out += [f"{KIND} fragments {KEY} {fragments}", f"{KIND} waiting {KEY} {waits}"]
    out += [f"{KIND} held before-last {holder} 0 0" for holder in HOLDERS_REACHED]
    out += [peer_line()]
    out += [delivered_line(holder) for holder in HOLDERS_REACHED]
    out += [
        f"{KIND} reached {KEY} {len(HOLDERS_REACHED)}",
        f"{KIND} ok a-large-publication-is-sent-in-fragments",
        f"{KIND} ok the-peer-joins-what-the-core-sent",
        f"{KIND} ok local-copies-wait-for-the-last-fragment",
        f"{KIND} refused while-fragments-wait busy",
        f"{KIND} refused ungranted-key not-granted",
        f"{KIND} refused payload-over-the-cell too-large",
    ]
    out += [f"{KIND} held after-refusal {holder} 0 0" for holder in HOLDERS_REACHED]
    out += [
        f"{KIND} ok the-call-refuses-what-publish-refuses",
        f"{KIND} fragments closed {closed_fragments}",
        f"{KIND} refused link-closed-mid-run link-closed",
    ]
    out += [f"{KIND} held after-close {holder} 0 0" for holder in HOLDERS_REACHED]
    out.append(f"{KIND} ok a-closed-link-drops-the-waiting-copies")
    return out


SHAPES = {"config": 5, "fragments": 4, "waiting": 4, "held": 6, "peer": 6, "delivered": 8, "reached": 4, "refused": 4, "ok": 3}


def judge(lines: list[str]) -> tuple[int, int]:
    """Check a transcript against the exam; returns (cases, refusals). A case is anything printed but the declaration of
    the core; a refusal is a refused line."""
    for line in lines:
        fields = line.split()
        _need(fields[:1] == [KIND], f"{KIND}: a record that is not a {KIND} exam line: {line!r}")
        _need(len(fields) > 1 and fields[1] in SHAPES, f"{KIND}: unrecognised line: {line}")
        _need(len(fields) == SHAPES[fields[1]], f"{KIND}: a {fields[1]} line has {len(fields)} fields: {line}")
    counts = [line.split()[3] for line in lines if line.split()[1] == "fragments"]
    _need(len(counts) == 2, f"{KIND}: {len(counts)} fragment lines, one for the publication and one for the closed link is required")
    _need(
        all(value.isdecimal() and int(value) >= MIN_FRAGMENTS for value in counts),
        f"{KIND}: a publication that went out in fewer than {MIN_FRAGMENTS} fragments: {counts}",
    )
    waits = [line.split()[3] for line in lines if line.split()[1] == "waiting"]
    _need(len(waits) == 1, f"{KIND}: {len(waits)} waiting lines, one is required")
    _need(waits[0].isdecimal() and int(waits[0]) >= 1, f"{KIND}: settle did not say waiting while fragments were still to go: {waits}")
    wanted = good_lines(int(counts[0]), int(waits[0]), int(counts[1]))
    for index, (seen, want) in enumerate(zip(lines, wanted, strict=False)):
        _need(seen == want, f"{KIND} line {index + 1} is {seen!r}, the exam requires {want!r}")
    if len(lines) < len(wanted):
        raise SendError(f"{KIND}: the transcript stops after {len(lines)} of {len(wanted)} lines; the next is {wanted[len(lines)]!r}")
    if len(lines) > len(wanted):
        raise SendError(f"{KIND}: {len(lines) - len(wanted)} lines beyond the exam, the first {lines[len(wanted)]!r}")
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
        ("a line that is not a service send exam line", [*good, "servicereceive ok a-joined-sample-reaches-every-subscribed-holder"]),
        ("an unrecognised kind of line", [*good, f"{KIND} dropped k0 a"]),
        ("a line with an extra field", [*good[:-1], good[-1] + " extra"]),
        ("a line repeated", [*good, good[-1]]),
    ]
    for index, line in enumerate(good):
        out.append((f"line {index + 1} missing ({line[12:68]})", good[:index] + good[index + 1 :]))
    for index, line in enumerate(good):
        out.append((f"line {index + 1} with its last field changed ({line[12:68]})", _replace(good, index, _change_last(line))))
    # The faults an honest judge must tell from the honest core. Each one is a core that is wrong in one way.
    peer = _find(good, f"{KIND} peer ")[0]
    out.append(("a peer that joined the payload of another sequence", _replace(good, peer, peer_line(payload_seed=2))))
    out.append(("a peer that joined a payload cut to the whole-frame size", _replace(good, peer, peer_line(length=2048))))
    out.append(("a peer that took the sequence of another publication", _replace(good, peer, peer_line(sequence=2))))
    for holder in HOLDERS_REACHED:
        at = _find(good, f"{KIND} delivered {KEY} {holder} ")[0]
        out.append((f"a copy for {holder} routed by another subscription", _replace(good, at, delivered_line(holder, subscription=2))))
        out.append((f"a copy for {holder} cut to the whole-frame size", _replace(good, at, delivered_line(holder, length=2048))))
        out.append((f"a copy for {holder} that carries the bytes of another payload", _replace(good, at, delivered_line(holder, payload_seed=2))))
    out.append(("a copy that also reached holder c", [*good[: _find(good, f"{KIND} delivered {KEY} b ")[0] + 1], delivered_line("c"), *good[_find(good, f"{KIND} delivered {KEY} b ")[0] + 1 :]]))
    for holder in HOLDERS_REACHED:
        at = _find(good, f"{KIND} held before-last {holder} ")[0]
        out.append((f"a ring of {holder} that held the sample before the last fragment", _replace(good, at, f"{KIND} held before-last {holder} 1 0")))
        out.append((f"a ring of {holder} that counted a loss before the last fragment", _replace(good, at, f"{KIND} held before-last {holder} 0 1")))
        refusal = _find(good, f"{KIND} held after-refusal {holder} ")[0]
        out.append((f"a ring of {holder} that held a sample after a refusal", _replace(good, refusal, f"{KIND} held after-refusal {holder} 1 0")))
        out.append((f"a ring of {holder} that counted a loss after a refusal", _replace(good, refusal, f"{KIND} held after-refusal {holder} 0 1")))
        after = _find(good, f"{KIND} held after-close {holder} ")[0]
        out.append((f"a ring of {holder} that kept a copy of a publication the link dropped", _replace(good, after, f"{KIND} held after-close {holder} 1 0")))
        out.append((f"a ring of {holder} that counted a loss after the link closed", _replace(good, after, f"{KIND} held after-close {holder} 0 1")))
    reached = _find(good, f"{KIND} reached ")[0]
    out.append(("a publication that reached one holder", _replace(good, reached, f"{KIND} reached {KEY} 1")))
    out.append(("a publication that reached three holders", _replace(good, reached, f"{KIND} reached {KEY} 3")))
    for name, wrong in (
        ("while-fragments-wait", "invalid-grants"),
        ("ungranted-key", "unknown-holder"),
        ("payload-over-the-cell", "arena-too-small"),
        ("link-closed-mid-run", "busy"),
    ):
        at = _find(good, f"{KIND} refused {name} ")[0]
        out.append((f"{name} refused as {wrong}", _replace(good, at, f"{KIND} refused {name} {wrong}")))
    for count in ("0", "1"):
        at = _find(good, f"{KIND} fragments {KEY} ")[0]
        out.append((f"a publication that went out in {count} fragments", _replace(good, at, f"{KIND} fragments {KEY} {count}")))
        at = _find(good, f"{KIND} fragments closed ")[0]
        out.append((f"a run on a closed link of {count} fragments", _replace(good, at, f"{KIND} fragments closed {count}")))
    waiting = _find(good, f"{KIND} waiting ")[0]
    out.append(("a settle that never said waiting", _replace(good, waiting, f"{KIND} waiting {KEY} 0")))
    config = _find(good, f"{KIND} config")[0]
    out.append(("a core of a different cell", _replace(good, config, f"{KIND} config 12 {HOLDERS} {SLOTS}")))
    out.append(("a core of a different number of slots", _replace(good, config, f"{KIND} config {CELL} {HOLDERS} {SLOTS + 1}")))
    swapped = list(good)
    one, two = _find(good, f"{KIND} delivered {KEY} a ")[0], _find(good, f"{KIND} delivered {KEY} b ")[0]
    swapped[one], swapped[two] = swapped[two], swapped[one]
    out.append(("the two holders of the key swapped", swapped))
    return out


def transcript_controls() -> int:
    good = good_lines()
    judge(good)
    refused = 0
    seen: dict[tuple[str, ...], str] = {}
    for label, lines in transcript_mutations():
        if lines == good:
            raise SendError(f"control: {label} did not change the transcript")
        if tuple(lines) in seen:
            raise SendError(f"control: {label} equals {seen[tuple(lines)]}")
        seen[tuple(lines)] = label
        try:
            judge(lines)
        except SendError:
            refused += 1
            continue
        raise SendError(f"control: the service send judge accepted {label}")
    return refused


def count_controls() -> None:
    """How many fragments a publication takes, and how often settle says waiting, are judged against rules. A judge that
    pinned one count would refuse a session with a larger batch."""
    for fragments, waits in ((2, 1), (3, 2), (9, 8), (40, 39)):
        judge(good_lines(fragments, waits, fragments))


def all_controls() -> int:
    count_controls()
    return transcript_controls()


# What the item fixes, held here as well so the gate stays correct after the item is closed and moved to
# .tasks/terminal. While the item is open its stored predicates are compared with these. Both are exact.
PINNED_CASES = 22
PINNED_CONTROLS = 87
ITEM = ROOT / ".tasks" / "items" / "zenoh-service-send.zt"


def item_pins() -> tuple[int, int]:
    """The case and control counts the item's acceptances fix, or (0, 0) when the item is not in `.tasks/items`."""
    if not ITEM.is_file():
        return 0, 0
    text = ITEM.read_text(encoding="utf-8")
    cases = re.search(r'h\.count "casesObserved" (\d+)', text)
    controls = re.search(r'h\.count "negativeControlsRefused" (\d+)', text)
    return (int(cases.group(1)) if cases else 0, int(controls.group(1)) if controls else 0)
