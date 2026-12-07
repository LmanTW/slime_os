"""Judge the composition that runs the Zenoh service with a holder that breaks the protocol.

The composition `sel4-zenoh-service-hostile` runs a supervisor, the service, the peer and three holders. `alpha` publishes the
exchange key. `beta` and `mallory` subscribe to it. The supervisor owns every other instance. It spawns `mallory` before `alpha`
and waits for its exit, so `beta` and `alpha` have not settled while `mallory` sends its last request. `mallory` attaches and then
takes four steps. This module judges the lines that the service, the supervisor, `mallory` and the peer print. It judges nothing else.

`mallory` sends a control message of 31 bytes, and the service answers it denied, status -1. `mallory` writes a ring slot with the
magic 0, and the service completes it as malformed, status 4. `mallory` detaches, status 0, and the service prints the detach.
`mallory` sends an attach after the detach, and the service refuses it, status -1. The service prints no reclaim, because
`mallory` ends by itself with the status 0. `alpha` attaches after the supervisor has read the exit of `mallory`. `alpha` and
`beta` then exchange four samples.

The statuses are the ones the service gave in one boot of the composition. They agree with what its code gives on each path.

The lines come from the guest, so the judge is trusted only after it refuses a mutation of an honest transcript.
"""

from __future__ import annotations

import re

import zenoh_facts as facts
import zenoh_service_arm as arm
from harness import ROOT

SYSTEM = "sel4-zenoh-service-hostile"
GENERATION = 179
SPEC = f"contracts/system-spec/v1/systems/{SYSTEM}.zti"
MANIFEST = f"contracts/generation-manifest/v1/compositions/{SYSTEM}.zti"
PLANE = "scripts/check/check-sel4-io-network-plane.py"
SUPERVISOR_MAIN = "components/applications/zenoh-hostile-supervisor/src/main.rs"
HOLDER_MAIN = "components/applications/zenoh-holder-hostile/src/main.rs"
EXCHANGE = arm.EXCHANGE
SAMPLES = arm.SAMPLES
SERVICE = arm.SERVICE
PEER = "zenoh-peer"
SUPERVISOR = "zenoh-hostile-supervisor"
HOSTILE = "mallory"
SURVIVORS = ("alpha", "beta")
# The core counts the rows of every holder that subscribes to the key, and `mallory`'s row is among them.
REACHED = 2
STEPS = (("short-control", -1), ("bad-slot", 4), ("detach", 0), ("late-send", -1))

FACTS: tuple[facts.Fact, ...] = (
    ("spec-name", SPEC, rf'^\s*name = "{SYSTEM}";$', f'  name = "{SYSTEM}";'),
    ("spec-generation", SPEC, rf"^\s*generation = {GENERATION};$", f"  generation = {GENERATION};"),
    ("spec-supervisor", SPEC, rf'\bname = "{SUPERVISOR}"; executable = "{SUPERVISOR}"; dependencies = \[\]; \}};',
     f'    {{ name = "{SUPERVISOR}"; executable = "{SUPERVISOR}"; dependencies = []; }};'),
    ("spec-owner-service", SPEC, rf'\bname = "zenoh-service"; executable = "zenoh-service"; dependencies = \[\]; owner = "{SUPERVISOR}";',
     f'    {{ name = "zenoh-service"; executable = "zenoh-service"; dependencies = []; owner = "{SUPERVISOR}"; }};'),
    ("spec-owner-peer", SPEC, rf'\bname = "zenoh-peer"; executable = "zenoh-peer"; dependencies = \[\]; owner = "{SUPERVISOR}";',
     f'    {{ name = "zenoh-peer"; executable = "zenoh-peer"; dependencies = []; owner = "{SUPERVISOR}"; }};'),
    ("spec-owner-alpha", SPEC, rf'\bname = "alpha"; executable = "zenoh-holder-publisher"; dependencies = \[\]; owner = "{SUPERVISOR}";',
     f'    {{ name = "alpha"; executable = "zenoh-holder-publisher"; dependencies = []; owner = "{SUPERVISOR}"; }};'),
    ("spec-owner-beta", SPEC, rf'\bname = "beta"; executable = "zenoh-holder-subscriber"; dependencies = \[\]; owner = "{SUPERVISOR}";',
     f'    {{ name = "beta"; executable = "zenoh-holder-subscriber"; dependencies = []; owner = "{SUPERVISOR}"; }};'),
    ("spec-hostile", SPEC, rf'\bname = "{HOSTILE}"; executable = "zenoh-holder-hostile"; dependencies = \[\]; owner = "{SUPERVISOR}";',
     f'    {{ name = "{HOSTILE}"; executable = "zenoh-holder-hostile"; dependencies = []; owner = "{SUPERVISOR}"; }};'),
    ("spec-no-supervision", SPEC, r"^\s*mintedBindings = \[\];$", "  mintedBindings = [];"),
    ("spec-grants", SPEC, r"^\s*zenohGrants = \[\n(?:\s+\{ holder = \"[\w-]+\"; key[^\n]*\n){3}\s*\];$",
     "  zenohGrants = [\n" + "".join('    { holder = "a"; key = "k"; };\n' for _ in range(3)) + "  ];"),
    ("manifest-generation", MANIFEST, rf"^\s*generation = {GENERATION};$", f"  generation = {GENERATION};"),
    ("inventory", "contracts/composition-inventory/v1/inventory.zti", rf'composition = "{SYSTEM}";(?:(?!\n    \}};)[^}}])*?owningGate = "zenoh_service_hostile_check";',
     f'    {{\n      composition = "{SYSTEM}";\n      owningGate = "zenoh_service_hostile_check";\n    }};'),
    ("closure-source", f"contracts/system-image-closure/v3/closures/{SYSTEM}.zti", rf'^\s*name = "{SYSTEM}";$', f'  name = "{SYSTEM}";'),
    ("test-run-record", f"contracts/system-test-run/v2/runs/{SYSTEM}.zti", rf'^\s*imageClosure = "{SYSTEM}";$', f'  imageClosure = "{SYSTEM}";'),
    ("arm-choice", PLANE, r'"zenoh-service-hostile"', 'choices=("zenoh-service-four", "zenoh-service-hostile")'),
    ("arm-function", PLANE, r"^def run_zenoh_service_hostile_arm\(", "def run_zenoh_service_hostile_arm(transcript_path: Path | None) -> None:"),
    ("supervisor-waits-for-exit", SUPERVISOR_MAIN, r"wait_for\(mallory\) != Termination::Exit\(0\)", "    if wait_for(mallory) != Termination::Exit(0) {"),
    ("supervisor-spawns-alpha-last", SUPERVISOR_MAIN, r'let alpha = spawn\(b"zenoh-alpha-executable"\);', '    let alpha = spawn(b"zenoh-alpha-executable");'),
    ("holder-short-control", HOLDER_MAIN, r"&\[0u8; wire::REQUEST_BYTES as usize - 1\]", "    if slime_rt::send(control, &[0u8; wire::REQUEST_BYTES as usize - 1], &[]) != ERR_SUCCESS {"),
    ("holder-bad-magic", HOLDER_MAIN, r"^\s*magic: 0,$", "        magic: 0,"),
    ("holder-detach", HOLDER_MAIN, r"request\(control, wire::OP_DETACH as u8\);", "    request(control, wire::OP_DETACH as u8);"),
    ("holder-late-attach", HOLDER_MAIN, r"request\(control, wire::OP_ATTACH as u8\);", "    request(control, wire::OP_ATTACH as u8);"),
)

SERVICE_ATTACHED = re.compile(rf"\[{SERVICE}\] holder attached holder=([\w-]+) rows=(\d+)")
RECLAIMED = re.compile(rf"\[{SERVICE}\] holder reclaimed holder=([\w-]+) cause=(dead|expired)")
STEP = re.compile(rf"\[{HOSTILE}\] (short-control|bad-slot|detach|late-send) status=(-?\d+)")
DONE = f"[{HOSTILE}] done"
EXITED = f"[{SUPERVISOR}] holder {HOSTILE} exited cleanly"
FINISHED = f"[{SUPERVISOR}] all components exited cleanly"
HOSTILE_DETACHED = f"[{SERVICE}] holder detached holder={HOSTILE}"
RECEIVED = re.compile(rf"\[{PEER}\] received sequence=(\d+) len=(\d+) first=(\d+)")
PEER_LINES = (f"[{PEER}] session open", f"[{PEER}] declared subscriber key={EXCHANGE}", f"[{PEER}] session closed")
GRANTS: arm.Grants = {
    "alpha": [(EXCHANGE, True, False)],
    "beta": [(EXCHANGE, False, True)],
    HOSTILE: [(EXCHANGE, False, True)],
}


class HostileExamError(Exception):
    pass


def _need(condition: bool, message: str) -> None:
    if not condition:
        raise HostileExamError(message)


def read_file(path: str) -> str:
    try:
        return (ROOT / path).read_text(encoding="utf-8")
    except OSError as error:
        raise HostileExamError(f"{path} cannot be read: {error}") from error


def check_facts() -> int:
    try:
        return facts.check(FACTS, read_file)
    except facts.FactsError as error:
        raise HostileExamError(str(error)) from error


def fact_controls() -> int:
    try:
        return facts.controls(FACTS)
    except facts.FactsError as error:
        raise HostileExamError(str(error)) from error


def synthesize() -> list[str]:
    """What an honest run prints, in the order the code of the components gives."""
    s = SERVICE
    lines = [
        f"[{s}] grants rows=3 holders=3",
        f"[{s}] holder attached holder=beta rows=1",
        f"[{s}] holder attached holder={HOSTILE} rows=1",
        f"[{HOSTILE}] short-control status=-1",
        f"[{HOSTILE}] bad-slot status=4",
        f"[{HOSTILE}] detach status=0",
        HOSTILE_DETACHED,
        f"[{HOSTILE}] late-send status=-1",
        DONE,
        EXITED,
        f"[{s}] holder attached holder=alpha rows=1",
        PEER_LINES[0],
        PEER_LINES[1],
    ]
    for sequence in range(SAMPLES):
        lines.append(f"[{s}] published holder=alpha row=0 sequence={sequence} reached={REACHED} peer=sent")
        lines.append(f"[{s}] delivered holder=beta row=0 sequence={sequence}")
        lines.append(f"[{PEER}] received sequence={sequence} len=12 first={sequence}")
    lines += [
        f"[{s}] denial class=not-granted holder=beta refused=1",
        f"[{s}] holder detached holder=beta",
        f"[{s}] holder detached holder=alpha",
        PEER_LINES[2],
        FINISHED,
    ]
    return lines


def judge_service(service: list[str]) -> tuple[int, int]:
    """The rules of `zenoh_service_arm` for the holders of this composition. Returns (samples published, refusals made)."""
    for line in service:
        _need(any(kind.fullmatch(line) for kind in (*arm.KINDS, RECLAIMED)), f"{SERVICE}: a line that is not one of the exam's lines: {line!r}")
    _need(service[0] == f"[{SERVICE}] grants rows=3 holders=3", f"{SERVICE}: the grants line is not the first, or does not state 3 rows and 3 holders")
    _need(sum(1 for line in service if arm.GRANTS.fullmatch(line)) == 1, f"{SERVICE}: more than one grants line")
    _need(not any(RECLAIMED.fullmatch(line) for line in service), f"{SERVICE}: a holder was reclaimed, and no holder dies in this composition")
    attached: dict[str, int] = {}
    detached: set[str] = set()
    published: dict[int, str] = {}
    delivered: dict[int, set[str]] = {}
    denials = 0
    for line in service[1:]:
        if m := SERVICE_ATTACHED.fullmatch(line):
            holder = m.group(1)
            _need(holder in GRANTS, f"{SERVICE}: {holder} attached, and the grants of the composition name no such holder")
            _need(holder not in attached, f"{SERVICE}: {holder} attached twice")
            _need(int(m.group(2)) == len(GRANTS[holder]), f"{SERVICE}: {holder} attached with {m.group(2)} rows, its grants hold {len(GRANTS[holder])}")
            attached[holder] = int(m.group(2))
        elif m := arm.PUBLISHED.fullmatch(line):
            holder, row, sequence = m.group(1), int(m.group(2)), int(m.group(3))
            _need(holder in attached and holder not in detached, f"{SERVICE}: {holder} published without a session")
            _need(row < attached[holder] and GRANTS[holder][row][1], f"{SERVICE}: {holder} published on row {row}, which does not publish")
            _need(sequence == len(published), f"{SERVICE}: {holder} published sequence {sequence} out of order")
            _need(int(m.group(4)) == REACHED, f"{SERVICE}: a publication reached {m.group(4)} holders, the core counts {REACHED} rows")
            _need(m.group(5) == "sent", f"{SERVICE}: sequence {sequence} did not reach the peer")
            published[sequence] = GRANTS[holder][row][0]
        elif m := arm.DELIVERED.fullmatch(line):
            holder, row, sequence = m.group(1), int(m.group(2)), int(m.group(3))
            _need(holder in attached and holder not in detached, f"{SERVICE}: {holder} was delivered a sample without a session")
            _need(sequence in published, f"{SERVICE}: {holder} was delivered sequence {sequence}, which nobody published")
            _need(row < attached[holder] and GRANTS[holder][row][0] == published[sequence] and GRANTS[holder][row][2], f"{SERVICE}: {holder} was delivered sequence {sequence} on row {row}, which does not hold its key")
            _need(holder not in delivered.setdefault(sequence, set()), f"{SERVICE}: {holder} was delivered sequence {sequence} twice")
            delivered[sequence].add(holder)
        elif m := arm.DENIAL.fullmatch(line):
            _need(m.group(1) == "not-granted" and m.group(3) == "1", f"{SERVICE}: a denial that is not a single not-granted refusal: {line!r}")
            _need(m.group(2) == "beta", f"{SERVICE}: the denial names {m.group(2)}, and only beta asks to publish on a row it may not")
            _need(m.group(2) in attached and m.group(2) not in detached, f"{SERVICE}: a denial for {m.group(2)}, which has no session")
            denials += 1
        elif m := arm.DETACHED.fullmatch(line):
            holder = m.group(1)
            _need(holder in attached and holder not in detached, f"{SERVICE}: {holder} detached without a session")
            detached.add(holder)
    _need(set(attached) == {HOSTILE, *SURVIVORS}, f"{SERVICE}: the holders that attached are {sorted(attached)}")
    _need(detached == set(attached), f"{SERVICE}: the holders that detached are {sorted(detached)}, every holder that attached must detach")
    _need(len(published) == SAMPLES, f"{SERVICE}: {len(published)} samples published, expected {SAMPLES}")
    for sequence in range(SAMPLES):
        _need(delivered.get(sequence, set()) == {"beta"}, f"{SERVICE}: sequence {sequence} was delivered to {sorted(delivered.get(sequence, set()))}, expected only beta")
    _need(denials == 1, f"{SERVICE}: {denials} denials, expected exactly one")
    return len(published), denials


def judge(lines: list[str]) -> tuple[int, int, int]:
    """Check every component's lines. Returns (samples published, refusals, samples the peer received)."""
    service = [line for line in lines if line.startswith(f"[{SERVICE}] ")]
    peer = [line for line in lines if line.startswith(f"[{PEER}] ")]
    hostile = [line for line in lines if line.startswith(f"[{HOSTILE}] ")]
    others = [line for line in lines if line not in service and line not in peer and line not in hostile]
    _need(sorted(others) == sorted([EXITED, FINISHED]), f"lines of other components: {others}")

    steps = [m for line in hostile if (m := STEP.fullmatch(line))]
    _need([(m.group(1), int(m.group(2))) for m in steps] == list(STEPS), f"{HOSTILE}: the steps and their statuses are {[(m.group(1), m.group(2)) for m in steps]}, expected {list(STEPS)}")
    _need(len(hostile) == len(STEPS) + 1 and hostile[-1] == DONE, f"{HOSTILE}: lines that are not the four steps and the closing line: {hostile}")

    attached = [i for i, line in enumerate(service) if (m := SERVICE_ATTACHED.fullmatch(line)) and m.group(1) == HOSTILE]
    _need(len(attached) == 1, f"{SERVICE}: {HOSTILE} attached {len(attached)} times")
    _need(service.count(HOSTILE_DETACHED) == 1, f"{SERVICE}: {HOSTILE} detached {service.count(HOSTILE_DETACHED)} times")
    place = {line: lines.index(line) for line in (*(f"[{HOSTILE}] {name} status={status}" for name, status in STEPS), DONE, EXITED, HOSTILE_DETACHED, service[attached[0]])}
    first = place[f"[{HOSTILE}] {STEPS[0][0]} status={STEPS[0][1]}"]
    _need(place[service[attached[0]]] < first, f"{HOSTILE} took its first step before the service attached it")
    ordered = [place[f"[{HOSTILE}] {name} status={status}"] for name, status in STEPS]
    _need(ordered == sorted(ordered), f"{HOSTILE}: the four steps are out of order")
    # The service prints the detach after it answers it, and it reads the next request after that, so the late request is answered after the line.
    _need(place[HOSTILE_DETACHED] < ordered[3], f"the service printed the detach of {HOSTILE} after the answer to the request that followed it")
    _need(ordered[3] < place[DONE] < place[EXITED], f"{HOSTILE} did not finish before the supervisor read its exit")

    alpha_attached = [i for i, line in enumerate(service) if (m := SERVICE_ATTACHED.fullmatch(line)) and m.group(1) == "alpha"]
    _need(len(alpha_attached) == 1, f"{SERVICE}: alpha attached {len(alpha_attached)} times")
    _need(place[EXITED] < lines.index(service[alpha_attached[0]]), f"{SERVICE}: alpha attached before the supervisor read the exit of {HOSTILE}")

    published, refusals = judge_service(service)
    received = [m for line in peer if (m := RECEIVED.fullmatch(line))]
    _need(len(received) == SAMPLES, f"{PEER}: {len(received)} samples received, expected {SAMPLES}")
    for number, m in enumerate(received):
        _need(int(m.group(1)) == number and m.group(2) == "12" and int(m.group(3)) == number, f"{PEER}: sample {number} arrived as {m.group(0)!r}")
    others_in_peer = [line for line in peer if not RECEIVED.fullmatch(line)]
    _need(others_in_peer == [PEER_LINES[0], PEER_LINES[1], PEER_LINES[2]], f"{PEER}: lines that are not the exam's: {others_in_peer}")
    _need(lines[-1] == FINISHED, "the supervisor's report of the clean exits is not the last line")
    return published, refusals, len(received)


def mutations() -> list[tuple[str, list[str]]]:
    good = synthesize()
    first_publication = next(i for i, line in enumerate(good) if "published holder=alpha" in line)

    def edited(position: int, old: str, new: str) -> list[str]:
        return [line.replace(old, new) if i == position else line for i, line in enumerate(good)]

    def moved(line: str, before: str) -> list[str]:
        rest = [x for x in good if x != line]
        return [*rest[: rest.index(before)], line, *rest[rest.index(before) :]]

    out: list[tuple[str, list[str]]] = [
        ("an empty transcript", []),
        ("a line of another component", [*good[:-1], "[zenoh-holder] attached", good[-1]]),
        ("the short control answered malformed", [line.replace("short-control status=-1", "short-control status=-2") for line in good]),
        ("the short control answered success", [line.replace("short-control status=-1", "short-control status=0") for line in good]),
        ("the bad slot answered success", [line.replace("bad-slot status=4", "bad-slot status=0") for line in good]),
        ("the bad slot answered denied", [line.replace("bad-slot status=4", "bad-slot status=-1") for line in good]),
        ("the detach refused", [line.replace("detach status=0", "detach status=-1") for line in good]),
        ("the late attach accepted", [line.replace("late-send status=-1", "late-send status=0") for line in good]),
        ("the late attach answered malformed", [line.replace("late-send status=-1", "late-send status=-2") for line in good]),
        ("the holder reclaimed with the cause dead", [*good[:9], f"[{SERVICE}] holder reclaimed holder={HOSTILE} cause=dead", *good[9:]]),
        ("the holder reclaimed with the cause expired", [*good[:9], f"[{SERVICE}] holder reclaimed holder={HOSTILE} cause=expired", *good[9:]]),
        ("the holder attached twice", [*good[:3], good[2], *good[3:]]),
        ("the holder detached twice", [*good[:7], HOSTILE_DETACHED, *good[7:]]),
        ("the steps out of order", [good[0], good[1], good[2], good[4], good[3], *good[5:]]),
        ("the first step before the attach", [good[0], good[1], good[3], good[2], *good[4:]]),
        ("the late send before the service printed the detach", [*good[:6], good[7], good[6], *good[8:]]),
        ("the closing line before the late send", [*good[:7], good[8], good[7], *good[9:]]),
        ("the supervisor's read before the holder finished", [*good[:8], good[9], good[8], *good[10:]]),
        ("alpha attached before the supervisor's read", moved(f"[{SERVICE}] holder attached holder=alpha rows=1", EXITED)),
        ("a publication that reached 1 holder", edited(first_publication, f"reached={REACHED}", "reached=1")),
        ("a publication that reached 3 holders", edited(first_publication, f"reached={REACHED}", "reached=3")),
        ("the hostile holder delivered a sample", [*good[: first_publication + 2], f"[{SERVICE}] delivered holder={HOSTILE} row=0 sequence=0", *good[first_publication + 2 :]]),
        ("the hostile holder published", [*good[:first_publication], f"[{SERVICE}] published holder={HOSTILE} row=0 sequence=0 reached={REACHED} peer=sent", *good[first_publication:]]),
        ("a peer sample with the wrong payload", [line.replace("first=1", "first=7") for line in good]),
        ("the hostile holder attached with 2 rows", [line.replace(f"holder attached holder={HOSTILE} rows=1", f"holder attached holder={HOSTILE} rows=2") for line in good]),
        ("a publication that did not reach the peer", edited(first_publication, "peer=sent", "peer=none")),
        ("a second grants line", [good[0], *good]),
        ("the denial naming the hostile holder", [line.replace("holder=beta refused=1", f"holder={HOSTILE} refused=1") for line in good]),
        ("a second denial", [*good[:-4], f"[{SERVICE}] denial class=not-granted holder=beta refused=1", *good[-4:]]),
        ("the supervisor's report before the peer closed", [*good[:-2], good[-1], good[-2]]),
        ("a fifth step", [*good[:8], f"[{HOSTILE}] late-send status=-1", *good[8:]]),
    ]
    for position, line in enumerate(good):
        out.append((f"line {position + 1} ({line[1:40]}) missing", good[:position] + good[position + 1 :]))
    return out


def controls() -> int:
    """The honest transcript is accepted and every mutation of it is refused. Returns the number refused."""
    good = synthesize()
    _need(judge(good) == (SAMPLES, 1, SAMPLES), "zenoh-service-hostile: the honest transcript was not accepted")
    refused = 0
    seen: dict[tuple[str, ...], str] = {}
    for label, lines in mutations():
        _need(lines != good, f"control: {label} did not change the transcript")
        _need(tuple(lines) not in seen, f"control: {label} repeats {seen.get(tuple(lines))}")
        seen[tuple(lines)] = label
        try:
            judge(lines)
        except HostileExamError:
            refused += 1
            continue
        raise HostileExamError(f"control: the zenoh-service-hostile judge accepted {label}")
    return refused
