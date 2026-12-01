"""Judge what the root and the Zenoh service print when a holder that faulted is reclaimed.

The composition `sel4-zenoh-service-fault` runs a holder, `victim`, that attaches and then faults. The root reclaims its task, and
the service reclaims its session. `zenoh_service_fault_exam` judges the service's lines. This module judges the lines of the root
that the fault judge does not read, and what the service did with the victim's ring and data page:

* the root records the victim's termination with the cause `fault`, then reclaims the task once and releases its quota once;
* the reclaim charges as many items as the service lent the victim loans, and it takes at least one action;
* the root reclaims the victim before the service prints its own reclaim;
* the service lent the victim two loans, one for its ring and one for its data page, and made a buffer for each;
* a buffer the service creates after its reclaim takes a slot the victim's buffers held, so the service released them. The
  service creates no buffer in a slot that no earlier buffer held.

The task of each instance is read from its `quota` line, and the slot of each buffer from its `buffer created` line. No task
number or slot is pinned, so a change of the order of spawns does not change the verdict. The judge does not read the root's
memory census, because no line states what its figures count.

The lines come from the guest, so the judge is trusted only after it refuses a mutation of an honest transcript.
"""

from __future__ import annotations

import re

VICTIM = "victim"
SERVICE = "zenoh-service"

QUOTA = re.compile(r"SLIME_GRAPH quota task=(\d+) instance=(\S+) executable=\S+ pages=\d+ buffers=\d+ mappings=\d+ loans=\d+")
TERMINATED = re.compile(r"SLIME_LIFECYCLE terminated task=(\d+) instance=\S+ cause=(\S+)")
RECLAIMED = re.compile(r"SLIME_GRAPH holder reclaimed task=(\d+) charges=(\d+) actions=(\d+)")
RELEASED = re.compile(r"SLIME_GRAPH quota released task=(\d+) live=\d+")
BUFFER = re.compile(r"SLIME_GRAPH buffer created task=(\d+) slot=(\d+) id=(\d+) pages=1 writable=1")
LOAN = re.compile(r"SLIME_GRAPH loan created task=(\d+) slot=\d+ id=(\d+) to=(\d+) offset=0 length=4096")
SERVICE_RECLAIMED = re.compile(rf"\[{SERVICE}\] holder reclaimed holder={VICTIM} cause=dead")
KINDS = (QUOTA, TERMINATED, RECLAIMED, RELEASED, BUFFER, LOAN, SERVICE_RECLAIMED)


class ReclaimError(Exception):
    pass


def _need(condition: bool, message: str) -> None:
    if not condition:
        raise ReclaimError(message)


def relevant(lines: list[str]) -> list[str]:
    """The lines this judge reads, in order. Every other line of a transcript is ignored."""
    return [line for line in lines if any(kind.fullmatch(line) for kind in KINDS)]


def _task_of(lines: list[str], instance: str) -> int:
    found = [int(m[1]) for line in lines if (m := QUOTA.fullmatch(line)) and m[2] == instance]
    _need(len(found) == 1, f"the root printed {len(found)} quota lines for {instance}, expected exactly one")
    return found[0]


def _once(lines: list[str], kind: re.Pattern[str], task: int, what: str) -> int:
    found = [i for i, line in enumerate(lines) if (m := kind.fullmatch(line)) and int(m[1]) == task]
    _need(len(found) == 1, f"the root printed {len(found)} {what} lines for task {task}, expected exactly one")
    return found[0]


def judge(lines: list[str]) -> tuple[int, int]:
    """Check the lines of a run. Returns (loans the service lent the victim, buffer slots the service reused)."""
    lines = relevant(lines)
    victim = _task_of(lines, VICTIM)
    service = _task_of(lines, SERVICE)

    terminated = _once(lines, TERMINATED, victim, "termination")
    _need(TERMINATED.fullmatch(lines[terminated])[2] == "fault", f"the victim terminated with the cause {TERMINATED.fullmatch(lines[terminated])[2]}, expected fault")
    reclaimed = _once(lines, RECLAIMED, victim, "reclaim")
    released = _once(lines, RELEASED, victim, "quota release")
    _need(terminated < reclaimed, "the root reclaimed the victim before it recorded its termination")
    _need(reclaimed < released, "the root released the victim's quota before it reclaimed the task")

    service_reclaim = [i for i, line in enumerate(lines) if SERVICE_RECLAIMED.fullmatch(line)]
    _need(len(service_reclaim) == 1, f"the service printed {len(service_reclaim)} reclaim lines for the victim, expected exactly one")
    _need(reclaimed < service_reclaim[0], "the service reclaimed the victim before the root did")

    lent = [int(m[2]) for line in lines if (m := LOAN.fullmatch(line)) and int(m[1]) == service and int(m[3]) == victim]
    _need(len(lent) == 2, f"the service lent the victim {len(lent)} loans, expected 2: the ring and the data page")
    charges, actions = (int(x) for x in RECLAIMED.fullmatch(lines[reclaimed]).groups()[1:])
    _need(charges == len(lent), f"the root reclaim charged {charges} items, the service lent the victim {len(lent)} loans")
    _need(actions > 0, "the root reclaim took no action")

    made = [(i, int(m[2]), int(m[3])) for i, line in enumerate(lines) if (m := BUFFER.fullmatch(line)) and int(m[1]) == service]
    victim_slots = sorted(slot for i, slot, ident in made if ident in lent and i < service_reclaim[0])
    after = sorted(slot for i, slot, _ident in made if i > service_reclaim[0])
    _need(bool(after), "the service created no buffer after it reclaimed the victim, so nothing shows its release")
    _need(after == victim_slots, f"the service created buffers in slots {after} after its reclaim, the victim's buffers held {victim_slots}")
    return len(lent), len(after)


def synthesize() -> list[str]:
    """The relevant lines of an honest run, in the order the boot that proved this composition printed them."""
    return [
        "SLIME_GRAPH quota task=4 instance=victim executable=zenoh-holder-fault pages=0 buffers=0 mappings=2 loans=2",
        "SLIME_GRAPH quota task=6 instance=zenoh-service executable=zenoh-service pages=6 buffers=6 mappings=8 loans=6",
        "SLIME_GRAPH buffer created task=6 slot=4 id=5 pages=1 writable=1",
        "SLIME_GRAPH buffer created task=6 slot=5 id=6 pages=1 writable=1",
        "SLIME_GRAPH loan created task=6 slot=6 id=5 to=5 offset=0 length=4096",
        "SLIME_GRAPH loan created task=6 slot=6 id=6 to=5 offset=0 length=4096",
        "SLIME_GRAPH buffer created task=6 slot=6 id=7 pages=1 writable=1",
        "SLIME_GRAPH buffer created task=6 slot=7 id=8 pages=1 writable=1",
        "SLIME_GRAPH loan created task=6 slot=8 id=7 to=4 offset=0 length=4096",
        "SLIME_GRAPH loan created task=6 slot=8 id=8 to=4 offset=0 length=4096",
        "SLIME_LIFECYCLE terminated task=4 instance=4 cause=fault",
        "SLIME_GRAPH holder reclaimed task=4 charges=2 actions=2",
        "SLIME_GRAPH quota released task=4 live=5",
        "[zenoh-service] holder reclaimed holder=victim cause=dead",
        "SLIME_GRAPH buffer created task=6 slot=6 id=9 pages=1 writable=1",
        "SLIME_GRAPH buffer created task=6 slot=7 id=10 pages=1 writable=1",
        "SLIME_GRAPH loan created task=6 slot=8 id=9 to=7 offset=0 length=4096",
        "SLIME_GRAPH loan created task=6 slot=8 id=10 to=7 offset=0 length=4096",
    ]


def moved_before(lines: list[str], key: str, anchor: str) -> list[str]:
    """`lines` with the line that holds `key` moved to just before the line that holds `anchor`."""
    moving = next(line for line in lines if key in line)
    rest = [line for line in lines if line != moving]
    place = next(i for i, line in enumerate(rest) if anchor in line)
    return [*rest[:place], moving, *rest[place:]]


def _swap(lines: list[str], a: int, b: int) -> list[str]:
    out = list(lines)
    out[a], out[b] = out[b], out[a]
    return out


def mutations() -> list[tuple[str, list[str]]]:
    good = synthesize()
    at = {key: next(i for i, line in enumerate(good) if key in line) for key in (
        "terminated task=4", "holder reclaimed task=4", "quota released", "holder reclaimed holder=victim",
        "slot=6 id=9", "slot=7 id=10", "slot=8 id=7", "slot=8 id=8", "slot=6 id=7", "slot=7 id=8", "instance=victim", "instance=zenoh-service")}

    def edited(key: str, old: str, new: str) -> list[str]:
        return [line.replace(old, new) if i == at[key] else line for i, line in enumerate(good)]

    def without(*keys: str) -> list[str]:
        return [line for i, line in enumerate(good) if i not in {at[k] for k in keys}]

    one_loan = [line.replace("charges=2", "charges=1") for i, line in enumerate(good) if i not in {at["slot=8 id=8"], at["slot=7 id=8"], at["slot=7 id=10"]}]

    return [
        ("an empty transcript", []),
        ("no quota line for the victim", without("instance=victim")),
        ("no quota line for the service", without("instance=zenoh-service")),
        ("two quota lines for the victim", [*good[:1], good[0], *good[1:]]),
        ("the victim terminated by exit", edited("terminated task=4", "cause=fault", "cause=exit")),
        ("no termination line", without("terminated task=4")),
        ("the termination of another task", edited("terminated task=4", "task=4", "task=5")),
        ("the termination after the reclaim", _swap(good, at["terminated task=4"], at["holder reclaimed task=4"])),
        ("no root reclaim", without("holder reclaimed task=4")),
        ("the root reclaim of another task", edited("holder reclaimed task=4", "task=4", "task=5")),
        ("the root reclaim twice", [*good[: at["holder reclaimed task=4"] + 1], good[at["holder reclaimed task=4"]], *good[at["holder reclaimed task=4"] + 1 :]]),
        ("a reclaim that charged 1 item", edited("holder reclaimed task=4", "charges=2", "charges=1")),
        ("a reclaim that charged 3 items", edited("holder reclaimed task=4", "charges=2", "charges=3")),
        ("a reclaim that took no action", edited("holder reclaimed task=4", "actions=2", "actions=0")),
        ("no quota release", without("quota released")),
        ("the quota release of another task", edited("quota released", "task=4", "task=5")),
        ("the quota release before the reclaim", _swap(good, at["holder reclaimed task=4"], at["quota released"])),
        ("no service reclaim", without("holder reclaimed holder=victim")),
        ("the service reclaim before the root reclaim", moved_before(good, "holder reclaimed holder=victim", "holder reclaimed task=4")),
        ("the service reclaim twice", [*good, good[at["holder reclaimed holder=victim"]]]),
        ("one loan to the victim", without("slot=8 id=8")),
        ("a loan to the victim from another task", edited("slot=8 id=8", "created task=6", "created task=2")),
        ("a loan that names no buffer of the victim", edited("slot=8 id=8", "id=8", "id=11")),
        ("no buffer after the service reclaim", without("slot=6 id=9", "slot=7 id=10")),
        ("one buffer after the service reclaim", without("slot=7 id=10")),
        ("a buffer in a new slot after the reclaim", edited("slot=7 id=10", "slot=7", "slot=9")),
        ("both buffers in new slots after the reclaim", edited("slot=7 id=10", "slot=7", "slot=9") and [line.replace("slot=6 id=9", "slot=8 id=9") if "slot=6 id=9" in line else line for line in edited("slot=7 id=10", "slot=7", "slot=9")]),
        ("a third buffer after the reclaim", [*good, "SLIME_GRAPH buffer created task=6 slot=9 id=11 pages=1 writable=1"]),
        ("the new buffers before the service reclaim", [*good[: at["holder reclaimed holder=victim"]], good[at["slot=6 id=9"]], good[at["slot=7 id=10"]], good[at["holder reclaimed holder=victim"]]]),
        ("a buffer of another task after the reclaim", edited("slot=7 id=10", "created task=6", "created task=2")),
        ("the victim and the service in one task", edited("instance=victim", "task=4", "task=6")),
        ("no buffer made by the service", [line for line in good if "buffer created" not in line]),
        ("a victim with one loan, one buffer, one reuse and one charge", one_loan),
    ]


def controls() -> int:
    """The honest transcript is accepted and every mutation of it is refused. Returns the number refused."""
    good = synthesize()
    _need(judge(good) == (2, 2), "reclaim release: the honest transcript was not accepted")
    refused = 0
    seen: dict[tuple[str, ...], str] = {}
    for label, lines in mutations():
        _need(lines != good, f"control: {label} did not change the transcript")
        _need(tuple(lines) not in seen, f"control: {label} repeats {seen.get(tuple(lines))}")
        seen[tuple(lines)] = label
        try:
            judge(lines)
        except ReclaimError:
            refused += 1
            continue
        raise ReclaimError(f"control: the reclaim release judge accepted {label}")
    return refused
