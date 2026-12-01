"""Judge the Zenoh Profile 0 exam for the send window: the framed batches a link holds for send.

A Profile 0 link keeps one send slot, and a publication that finds it busy is discarded or refused. This item makes the
slot a window of `W` slots, a const generic of the link type that defaults to 1. A frame occupies a slot from the moment
the link frames it until the stream has taken its last byte. Frames leave in the order they were framed. A window of 1 is
the link as it is. With the window full, `publish_qos` discards a Drop publication and counts it and refuses a Block one
as `send-busy`, and `publish`, `drain` and `close` keep returning `send-busy`.

The window counts back-pressure from the stream. It says nothing about what the peer has read, and the link reads no
peer message as credit.

The Rust test under `zenoh_send_window::` prints one `[zenoh-exam] sendwindow ...` line for each thing it did. This module
owns what those lines must be, and nothing here reads the Rust. The frames are the bytes the scripted stream took, read
back from its own log, and `zenoh_wire.push_put_qos` is the host reference. Like the other judges it is trusted only after
it refuses a mutation of an honest transcript.
"""

from __future__ import annotations

import re

import zenoh_exchange
import zenoh_wire

# The number the connector's OPEN announces: the first FRAME it sends carries it.
FIRST_SN = 9000
KEY = zenoh_exchange.demo()["key"]
GID = bytes(range(0xE0, 0xF0))
PAYLOAD = bytes(range(1, 13))

OK_SCENARIOS = (
    "window-of-one-is-the-link-today",
    "window-holds-frames-in-order",
    "full-window-drops-or-refuses",
    "publish-drain-and-close-keep-send-busy",
    "a-slot-frees-when-the-stream-took-its-last-byte",
    "a-discard-spends-no-number",
)

# (name, sequence number of the FRAME, attachment sequence). Every publication is the default QoS, priority 5, Drop. The
# first is on a window of 1, and the others on a window of 2, where the second publication that was discarded between
# the second and the third frame spent no number.
FRAMES = (
    ("w1-first", FIRST_SN, 10),
    ("w2-first", FIRST_SN, 1),
    ("w2-second", FIRST_SN + 1, 2),
    ("w2-after-a-discard", FIRST_SN + 2, 7),
)

# The order the stream took the frames of the window of 2, by FRAME sequence number.
ORDERS = (("stream-order", "9000,9001,9002"),)

# (label, the count the exam read after the step).
COUNTS = (
    ("window-of-one-drops-after-a-full-drop", 1),
    ("window-drops-after-a-full-drop", 1),
    ("window-drops-after-a-full-block", 1),
    ("queue-held-after-a-refused-drain", 1),
    ("closed-after-a-refused-close", 0),
    ("free-slots-after-a-partial-flush", 0),
    ("free-slots-after-the-first-frame", 1),
    ("free-slots-after-a-whole-flush", 2),
)

REFUSED_SCENARIOS = (
    ("block-on-a-full-window", "send-busy"),
    ("publish-on-a-full-window", "send-busy"),
    ("drain-on-a-full-window", "send-busy"),
    ("close-on-a-full-window", "send-busy"),
)

# The classes a corrupted refusal is rewritten to. Each differs from the one it replaces.
OTHER_CLASS = {"send-busy": "send-after-close"}

SHAPES = {
    ("sendwindow", "ok"): 3,
    ("sendwindow", "frame"): 5,
    ("sendwindow", "order"): 4,
    ("sendwindow", "count"): 4,
    ("sendwindow", "refused"): 4,
}


class SendWindowError(Exception):
    pass


def _need(condition: bool, message: str) -> None:
    if not condition:
        raise SendWindowError(message)


def attachment(sequence: int) -> bytes:
    return zenoh_wire.attachment(sequence, 1000 + sequence, GID)


def frame_hex(sn: int, sequence: int) -> str:
    push = zenoh_wire.push_put_qos(KEY, attachment(sequence), PAYLOAD, True, 5, False, False)
    return zenoh_wire.frame(sn, push).hex()


FRAME_HEX = tuple((name, frame_hex(sn, seq)) for name, sn, seq in FRAMES)


def good_lines() -> list[str]:
    return (
        [f"sendwindow ok {name}" for name in OK_SCENARIOS]
        + [f"sendwindow frame {name} {sn} {hexed}" for (name, sn, _), (_, hexed) in zip(FRAMES, FRAME_HEX, strict=True)]
        + [f"sendwindow order {label} {ids}" for label, ids in ORDERS]
        + [f"sendwindow count {label} {count}" for label, count in COUNTS]
        + [f"sendwindow refused {name} {cls}" for name, cls in REFUSED_SCENARIOS]
    )


def _exactly(label: str, wanted: tuple[str, ...], seen: list[str]) -> None:
    missing = [name for name in wanted if name not in seen]
    extra = [name for name in seen if name not in wanted]
    repeated = sorted({name for name in seen if seen.count(name) > 1})
    _need(not missing, f"sendwindow {label} missing: {', '.join(missing[:4])}")
    _need(not extra, f"sendwindow {label} not in the exam: {', '.join(extra[:4])}")
    _need(not repeated, f"sendwindow {label} reported more than once: {', '.join(repeated[:4])}")


def judge(lines: list[str]) -> tuple[int, int]:
    """Check a transcript against the exam; returns (cases, refusals), a case being a scenario, a frame, an order or a count."""
    split = [line.split() for line in lines]
    for line, fields in zip(lines, split, strict=True):
        _need(fields[:1] == ["sendwindow"], f"sendwindow: a record that is not a sendwindow exam line: {line!r}")
        kind = tuple(fields[:2])
        _need(kind in SHAPES, f"sendwindow: unrecognised line: {line}")
        _need(len(fields) == SHAPES[kind], f"sendwindow: a {kind[1]} line has {len(fields)} fields, expected {SHAPES[kind]}: {line}")

    done = [f[2] for f in split if f[:2] == ["sendwindow", "ok"]]
    _exactly("scenarios", OK_SCENARIOS, done)
    _need(done == list(OK_SCENARIOS), f"sendwindow scenarios are out of order: {done}")

    frames = [(f[2], f[3], f[4]) for f in split if f[:2] == ["sendwindow", "frame"]]
    _exactly("frames", tuple(name for name, *_ in FRAMES), [name for name, *_ in frames])
    _need([name for name, *_ in frames] == [name for name, *_ in FRAMES], "sendwindow frames are out of order")
    for (name, sn, hexed), (_, wanted_sn, _), (_, wanted) in zip(frames, FRAMES, FRAME_HEX, strict=True):
        _need(re.fullmatch(r"[0-9a-f]+", hexed) is not None, f"sendwindow frame {name} is not lowercase hexadecimal")
        _need(sn == str(wanted_sn), f"sendwindow frame {name} carries sequence number {sn}, the exam requires {wanted_sn}")
        _need(hexed == wanted, f"sendwindow frame {name} is {hexed}, the host reference writes {wanted}")

    orders = [(f[2], f[3]) for f in split if f[:2] == ["sendwindow", "order"]]
    _exactly("orders", tuple(label for label, _ in ORDERS), [label for label, _ in orders])
    for (label, seen), (_, wanted) in zip(orders, ORDERS, strict=True):
        _need(seen == wanted, f"sendwindow order {label} is {seen}, the exam requires {wanted}")

    counts = [(f[2], f[3]) for f in split if f[:2] == ["sendwindow", "count"]]
    _exactly("counts", tuple(label for label, _ in COUNTS), [label for label, _ in counts])
    _need([label for label, _ in counts] == [label for label, _ in COUNTS], "sendwindow counts are out of order")
    for (label, seen), (_, wanted) in zip(counts, COUNTS, strict=True):
        _need(seen == str(wanted), f"sendwindow count {label} is {seen}, the exam requires {wanted}")

    refused = [(f[2], f[3]) for f in split if f[:2] == ["sendwindow", "refused"]]
    _exactly("refusals", tuple(name for name, _ in REFUSED_SCENARIOS), [name for name, _ in refused])
    _need([name for name, _ in refused] == [name for name, _ in REFUSED_SCENARIOS], "sendwindow refusals are out of order")
    wrong = [f"{name}={cls} (expected {dict(REFUSED_SCENARIOS)[name]})" for name, cls in refused if cls != dict(REFUSED_SCENARIOS)[name]]
    _need(not wrong, f"sendwindow refusal classes differ: {', '.join(wrong)}")
    return len(done) + len(frames) + len(orders) + len(counts), len(refused)


def _replaced(good: list[str], old: str, new: str) -> list[str]:
    _need(old in good, f"control: {old!r} is not in the honest transcript")
    return [new if line == old else line for line in good]


def _flip(hexed: str) -> str:
    return hexed[:-1] + ("0" if hexed[-1] != "0" else "1")


def transcript_mutations() -> list[tuple[str, list[str]]]:
    good = good_lines()
    out: list[tuple[str, list[str]]] = [
        ("an empty transcript", []),
        ("a line that is not a sendwindow exam line", [*good, "besteffort ok best-effort-lane-header"]),
        ("an unrecognised kind of line", [*good, "sendwindow lost 1 2"]),
        ("a scenario line with an extra field", [*good[:-1], good[-1] + " extra"]),
        ("the first two scenarios swapped", [good[1], good[0], *good[2:]]),
    ]
    for index, line in enumerate(good):
        out.append((f"the line {' '.join(line.split()[1:3])} missing", good[:index] + good[index + 1 :]))
    for name in OK_SCENARIOS:
        out.append((f"the scenario {name} reported twice", [*good, f"sendwindow ok {name}"]))
    for (name, sn, _), (_, hexed) in zip(FRAMES, FRAME_HEX, strict=True):
        line = f"sendwindow frame {name} {sn} {hexed}"
        out.append((f"the frame {name} with its last digit changed", _replaced(good, line, f"sendwindow frame {name} {sn} {_flip(hexed)}")))
        out.append((f"the frame {name} in capitals", _replaced(good, line, f"sendwindow frame {name} {sn} {hexed.upper()}")))
        out.append((f"the frame {name} one sequence number on", _replaced(good, line, f"sendwindow frame {name} {sn + 1} {hexed}")))
    for label, ids in ORDERS:
        line = f"sendwindow order {label} {ids}"
        parts = ids.split(",")
        out.append((f"{label} reversed", _replaced(good, line, f"sendwindow order {label} {','.join(reversed(parts))}")))
        out.append((f"{label} with one number dropped", _replaced(good, line, f"sendwindow order {label} {','.join(parts[:-1])}")))
        out.append((f"{label} with the last two swapped", _replaced(good, line, f"sendwindow order {label} {','.join([*parts[:-2], parts[-1], parts[-2]])}")))
    for label, count in COUNTS:
        line = f"sendwindow count {label} {count}"
        out.append((f"{label} one over", _replaced(good, line, f"sendwindow count {label} {count + 1}")))
        if count > 0:
            out.append((f"{label} one under", _replaced(good, line, f"sendwindow count {label} {count - 1}")))
    for name, cls in REFUSED_SCENARIOS:
        other = OTHER_CLASS[cls]
        out.append((f"{name} refused as {other}", _replaced(good, f"sendwindow refused {name} {cls}", f"sendwindow refused {name} {other}")))
    return out


def transcript_controls() -> int:
    good = good_lines()
    cases, refusals = judge(good)
    wanted = (len(OK_SCENARIOS) + len(FRAMES) + len(ORDERS) + len(COUNTS), len(REFUSED_SCENARIOS))
    _need((cases, refusals) == wanted, f"sendwindow: the honest transcript is {cases} cases and {refusals} refusals")
    refused = 0
    seen: set[tuple[str, ...]] = set()
    for label, lines in transcript_mutations():
        if lines == good:
            raise SendWindowError(f"control: {label} did not change the transcript")
        key = tuple(lines)
        if key in seen:
            raise SendWindowError(f"control: {label} equals another control")
        seen.add(key)
        try:
            judge(lines)
        except SendWindowError:
            refused += 1
            continue
        raise SendWindowError(f"control: the sendwindow judge accepted {label}")
    return refused


def reference_agrees() -> None:
    """The frames differ, each window starts at the OPEN number and a discard leaves no gap."""
    _need(len({hexed for _, hexed in FRAME_HEX}) == len(FRAME_HEX), "two frames are the same bytes")
    _need(len({name for name, *_ in FRAMES}) == len(FRAMES), "a frame name is used twice")
    _need(FRAMES[0][1] == FRAMES[1][1] == FIRST_SN, "a window does not start at the OPEN number")
    _need(FRAMES[2][1] == FRAMES[1][1] + 1, "the second frame of the window does not follow the first by one")
    _need(FRAMES[3][1] == FRAMES[2][1] + 1, "the frame after the discards leaves a gap")
    _need(ORDERS[0][1] == ",".join(str(sn) for _, sn, _ in FRAMES[1:]), "the stream order is not the frame order")
    _need(len({name for name, _ in COUNTS}) == len(COUNTS), "a count label is used twice")
    _need(len({name for name, _ in REFUSED_SCENARIOS}) == len(REFUSED_SCENARIOS), "a refused scenario name is used twice")
    _need(all(OTHER_CLASS[cls] != cls for _, cls in REFUSED_SCENARIOS), "a refusal class is its own corruption")


def all_controls() -> int:
    reference_agrees()
    return transcript_controls()


# Held here as well as in the item, so the gate stays correct once the item is retired. Both are exact.
PINNED_CASES = 23
PINNED_CONTROLS = 67
