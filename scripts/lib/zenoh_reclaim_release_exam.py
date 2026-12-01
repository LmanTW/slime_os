"""Judge what the root and the Zenoh service print when a holder that faulted is reclaimed.

The composition `sel4-zenoh-service-fault` runs a holder, `victim`, that attaches and then faults. The root reclaims its task, and
the service reclaims its session. `zenoh_service_fault_exam` judges the service's lines. This module judges the lines of the root
that the fault judge does not read, and what the service did with the victim's ring and data page:

* the root records the victim's termination with the cause `fault`, then reclaims the task once and releases its quota once;
* the victim mapped each of the two loans the service lent it, and the root reclaim charges as many items as the victim mapped
  loans. The root charges a dead holder for its own buffers, mappings and loans, and the victim in this composition creates no
  buffer and lends no loan, so its charge is its mappings. The reclaim also takes at least one action;
* the root reclaims the victim before the service prints its own reclaim;
* a buffer the service creates after its reclaim takes a slot the victim's buffers held, so the service released them. The
  service creates no buffer in a slot that no earlier buffer held.

The judge finds the victim's buffers by order and not by identifier. The root draws loan identifiers and buffer identifiers from
two counters, so they agree only when every buffer is lent once. The service creates a buffer and lends it once, right after
it creates it. The Nth buffer the service creates before its reclaim is therefore the buffer of the Nth loan it lends before it,
and the judge refuses a run in which the two counts differ.

The task of each instance is read from its `quota` line, and the slot of each buffer from its `buffer created` line. No task
number, slot or identifier is pinned. The judge does not read the root's memory census, because no line states what its figures
count. It does not show that the root removed the service's own loans, which the root's lines do not name.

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
MAPPED = re.compile(r"SLIME_GRAPH loan mapped task=(\d+) slot=\d+ id=\d+")
SERVICE_RECLAIMED = re.compile(rf"\[{SERVICE}\] holder reclaimed holder={VICTIM} cause=dead")
KINDS = (QUOTA, TERMINATED, RECLAIMED, RELEASED, BUFFER, LOAN, MAPPED, SERVICE_RECLAIMED)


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

    # The service lends each buffer once, right after it creates it, so the Nth buffer is the buffer of the Nth loan.
    loans = [int(m[3]) for i, line in enumerate(lines) if (m := LOAN.fullmatch(line)) and int(m[1]) == service and i < service_reclaim[0]]
    buffers = [int(m[2]) for i, line in enumerate(lines) if (m := BUFFER.fullmatch(line)) and int(m[1]) == service and i < service_reclaim[0]]
    _need(len(buffers) == len(loans), f"before its reclaim the service created {len(buffers)} buffers and lent {len(loans)} loans, and it lends each buffer once")
    lent = [n for n, receiver in enumerate(loans) if receiver == victim]
    _need(len(lent) == 2, f"the service lent the victim {len(lent)} loans, expected 2: the ring and the data page")

    mapped = [i for i, line in enumerate(lines) if (m := MAPPED.fullmatch(line)) and int(m[1]) == victim and i < terminated]
    _need(len(mapped) == len(lent), f"the victim mapped {len(mapped)} loans before it faulted, the service lent it {len(lent)}")
    charges, actions = (int(x) for x in RECLAIMED.fullmatch(lines[reclaimed]).groups()[1:])
    _need(charges == len(mapped), f"the root reclaim charged {charges} items, the victim had mapped {len(mapped)} loans")
    _need(actions > 0, "the root reclaim took no action")

    victim_slots = sorted(buffers[n] for n in lent)
    after = sorted(int(m[2]) for i, line in enumerate(lines) if (m := BUFFER.fullmatch(line)) and int(m[1]) == service and i > service_reclaim[0])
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
        "SLIME_GRAPH loan mapped task=4 slot=1 id=7",
        "SLIME_GRAPH loan created task=6 slot=8 id=8 to=4 offset=0 length=4096",
        "SLIME_GRAPH loan mapped task=4 slot=2 id=8",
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


KEYS = (
    "terminated task=4", "holder reclaimed task=4", "quota released", "holder reclaimed holder=victim",
    "slot=6 id=9", "slot=7 id=10", "slot=8 id=7", "slot=8 id=8", "slot=6 id=7", "slot=7 id=8",
    "instance=victim", "instance=zenoh-service", "slot=1 id=7", "slot=2 id=8",
)


def mutations() -> list[tuple[str, list[str]]]:
    good = synthesize()
    at = {key: next(i for i, line in enumerate(good) if key in line) for key in KEYS}

    def edited(key: str, old: str, new: str) -> list[str]:
        return [line.replace(old, new) if i == at[key] else line for i, line in enumerate(good)]

    def without(*keys: str) -> list[str]:
        return [line for i, line in enumerate(good) if i not in {at[k] for k in keys}]

    def with_after(key: str, extra: str) -> list[str]:
        return [*good[: at[key] + 1], extra, *good[at[key] + 1 :]]

    terminated = at["terminated task=4"]
    # A third buffer, loan and mapping for the victim, a charge of 3, and the two buffers made after the reclaim moved to new ids.
    three_loans = list(good)
    three_loans[at["slot=7 id=8"] + 1 : at["slot=7 id=8"] + 1] = ["SLIME_GRAPH buffer created task=6 slot=9 id=9 pages=1 writable=1"]
    after_second_loan = next(i for i, line in enumerate(three_loans) if "slot=2 id=8" in line) + 1
    three_loans[after_second_loan:after_second_loan] = [
        "SLIME_GRAPH loan created task=6 slot=8 id=9 to=4 offset=0 length=4096",
        "SLIME_GRAPH loan mapped task=4 slot=3 id=9",
    ]
    three_loans = [line.replace("charges=2", "charges=3").replace("slot=6 id=9", "slot=6 id=12").replace("slot=7 id=10", "slot=7 id=13") for line in three_loans]
    # The same run, with a third buffer made after the reclaim in the third slot, so only the count of loans refuses it.
    three_loans_reused = [*three_loans, "SLIME_GRAPH buffer created task=6 slot=9 id=14 pages=1 writable=1"]
    return [
        ("an empty transcript", []),
        ("no quota line for the victim", without("instance=victim")),
        ("no quota line for the service", without("instance=zenoh-service")),
        ("two quota lines for the victim", [*good[:1], good[0], *good[1:]]),
        ("the victim terminated by exit", edited("terminated task=4", "cause=fault", "cause=exit")),
        ("no termination line", without("terminated task=4")),
        ("the termination of another task", edited("terminated task=4", "task=4", "task=5")),
        ("the termination after the reclaim", _swap(good, terminated, at["holder reclaimed task=4"])),
        ("no root reclaim", without("holder reclaimed task=4")),
        ("the root reclaim of another task", edited("holder reclaimed task=4", "task=4", "task=5")),
        ("the root reclaim twice", with_after("holder reclaimed task=4", good[at["holder reclaimed task=4"]])),
        ("a reclaim that charged 1 item", edited("holder reclaimed task=4", "charges=2", "charges=1")),
        ("a reclaim that charged 3 items", edited("holder reclaimed task=4", "charges=2", "charges=3")),
        ("a reclaim that took no action", edited("holder reclaimed task=4", "actions=2", "actions=0")),
        ("no quota release", without("quota released")),
        ("the quota release of another task", edited("quota released", "task=4", "task=5")),
        ("the quota release before the reclaim", _swap(good, at["holder reclaimed task=4"], at["quota released"])),
        ("no service reclaim", without("holder reclaimed holder=victim")),
        ("the service reclaim before the root reclaim", moved_before(good, "holder reclaimed holder=victim", "holder reclaimed task=4")),
        ("the service reclaim twice", [*good, good[at["holder reclaimed holder=victim"]]]),
        ("a loan meant for the victim lent to another holder", edited("slot=8 id=8", "to=4", "to=5")),
        ("a loan to the victim that no buffer matches", without("slot=7 id=8")),
        ("a victim that mapped one loan", without("slot=2 id=8")),
        ("a victim that mapped one loan and a reclaim that charged one", [line.replace("charges=2", "charges=1") for i, line in enumerate(good) if i != at["slot=2 id=8"]]),
        ("three loans to the victim with every later count agreeing", three_loans),
        ("three loans to the victim and three buffers reusing its three slots", three_loans_reused),
        ("a mapping of another task in place of one of the victim's", edited("slot=2 id=8", "task=4", "task=5")),
        ("a loan mapped by the victim after it terminated", [*good[:at["slot=2 id=8"]], *good[at["slot=2 id=8"] + 1 : terminated + 1], good[at["slot=2 id=8"]], *good[terminated + 1 :]]),
        ("a service buffer that is never lent", [*good[:at["slot=6 id=7"]], "SLIME_GRAPH buffer created task=6 slot=9 id=99 pages=1 writable=1", *good[at["slot=6 id=7"] :]]),
        ("no buffer after the service reclaim", without("slot=6 id=9", "slot=7 id=10")),
        ("one buffer after the service reclaim", without("slot=7 id=10")),
        ("a buffer in a new slot after the reclaim", edited("slot=7 id=10", "slot=7", "slot=9")),
        ("both buffers in new slots after the reclaim", [line.replace("slot=6 id=9", "slot=8 id=9").replace("slot=7 id=10", "slot=9 id=10") for line in good]),
        ("a third buffer after the reclaim", [*good, "SLIME_GRAPH buffer created task=6 slot=9 id=11 pages=1 writable=1"]),
        ("the new buffers before the service reclaim", [*good[: at["holder reclaimed holder=victim"]], good[at["slot=6 id=9"]], good[at["slot=7 id=10"]], good[at["holder reclaimed holder=victim"]]]),
        ("a buffer of another task after the reclaim", edited("slot=7 id=10", "created task=6", "created task=2")),
        ("the victim and the service in one task", edited("instance=victim", "task=4", "task=6")),
        ("no buffer made by the service", [line for line in good if "buffer created" not in line]),
    ]


def tolerated() -> list[tuple[str, list[str]]]:
    """Honest runs that differ from `synthesize` in a way the judge must not read: the judge has to accept each."""
    good = synthesize()

    def shift_service_buffers(by: int) -> list[str]:
        out = []
        for line in good:
            if line.startswith("SLIME_GRAPH buffer created task=6"):
                ident = int(line.split(" id=")[1].split(" ")[0])
                line = line.replace(f" id={ident} ", f" id={ident + by} ")
            out.append(line)
        return out

    other_task_buffer = "SLIME_GRAPH buffer created task=2 slot=9 id=5 pages=1 writable=1"
    first_service_buffer = next(i for i, line in enumerate(good) if line.startswith("SLIME_GRAPH buffer created task=6"))
    return [
        ("every buffer identifier one higher than the loan identifiers", shift_service_buffers(1)),
        ("every buffer identifier one lower than the loan identifiers", shift_service_buffers(-1)),
        ("a buffer of another task that is never lent", [*good[:first_service_buffer], other_task_buffer, *good[first_service_buffer:]]),
    ]


def controls() -> int:
    """The honest transcript and the tolerated variants are accepted and every mutation is refused. Returns the number refused."""
    good = synthesize()
    _need(judge(good) == (2, 2), "reclaim release: the honest transcript was not accepted")
    for label, lines in tolerated():
        _need(lines != good, f"control: {label} did not change the transcript")
        _need(judge(lines) == (2, 2), f"control: the judge refused an honest run with {label}")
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
