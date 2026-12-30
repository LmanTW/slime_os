"""Judge the composition that moves one sample of 8176 bytes through the Zenoh service in two chunks.

The composition `sel4-zenoh-service-chunks` runs the service, a peer on a heap link, a publisher holder (`alpha`) and a subscriber
holder (`beta`). `alpha` publishes one sample of 8176 bytes in two chunks of the data page. `beta` takes it in two chunks. The
peer joins it from fragments. The three components each print the length and the SHA-256 of the bytes they saw, and the judge
writes the expected digest from the seeded payload, so the digests are a reading by each component and not a claim of the
service. The service prints one publication and one delivery for the sample.

The facts the files hold are read by pattern and checked first against a synthetic file set, as in `zenoh_service_four_exam`. A
pattern shows that a declaration exists and not what the code does. The booted exchange shows what the code does. The lines come
from the guest, so the judge is trusted only after it refuses a corruption of an honest transcript. Nothing here reads the Rust
of a component.
"""

from __future__ import annotations

import hashlib
import re

import zenoh_facts as facts
import zenoh_service_arm as arm
from harness import ROOT

SYSTEM = "sel4-zenoh-service-chunks"
GENERATION = 183
SPEC = f"contracts/system-spec/v1/systems/{SYSTEM}.zti"
MANIFEST = f"contracts/generation-manifest/v1/compositions/{SYSTEM}.zti"
PLANE = "scripts/check/check-sel4-io-network-plane.py"
HOLDERS = ("alpha", "beta")
EXCHANGE = arm.EXCHANGE
# The sample: two chunks, the first of 4080 bytes beside the 16-byte sample header and the second of 4096.
LENGTH = 8176
SEQUENCE = 7
SEED = 7
PEER = "zenoh-chunks-peer"
PUBLISHER = "alpha"
SUBSCRIBER = "beta"

FACTS: tuple[facts.Fact, ...] = (
    ("spec-name", SPEC, rf'^\s*name = "{SYSTEM}";$', f'  name = "{SYSTEM}";'),
    ("spec-generation", SPEC, rf"^\s*generation = {GENERATION};$", f"  generation = {GENERATION};"),
    ("spec-limits", SPEC, r"\bzenohLimits = \{ holders = 2; ringSlots = 4; sampleBytes = 8176; keyBytes = 129; localSubscriptions = 3; stackBytes = 65536; \}",
     '    { name = "zenoh-service"; zenohLimits = { holders = 2; ringSlots = 4; sampleBytes = 8176; keyBytes = 129; localSubscriptions = 3; stackBytes = 65536; }; };'),
    ("spec-publisher", SPEC, r'\bname = "alpha"; executable = "zenoh-chunks-publisher";', '    { name = "alpha"; executable = "zenoh-chunks-publisher"; };'),
    ("spec-subscriber", SPEC, r'\bname = "beta"; executable = "zenoh-chunks-subscriber";', '    { name = "beta"; executable = "zenoh-chunks-subscriber"; };'),
    ("spec-peer", SPEC, r'\bname = "zenoh-peer"; executable = "zenoh-chunks-peer";', '    { name = "zenoh-peer"; executable = "zenoh-chunks-peer"; };'),
    ("spec-grants", SPEC, r'^\s*zenohGrants = \[\n\s+\{ holder = "alpha"; key = "0/slime_service/exchange"; publish = true; subscribe = false; \};\n\s+\{ holder = "beta"; key = "0/slime_service/exchange"; publish = false; subscribe = true; \};\n\s*\];$',
     '  zenohGrants = [\n    { holder = "alpha"; key = "0/slime_service/exchange"; publish = true; subscribe = false; };\n    { holder = "beta"; key = "0/slime_service/exchange"; publish = false; subscribe = true; };\n  ];'),
    ("manifest-generation", MANIFEST, rf"^\s*generation = {GENERATION};$", f"  generation = {GENERATION};"),
    ("manifest-grants", MANIFEST, r"^\s*zenohGrants = \[$", "  zenohGrants = ["),
    ("inventory", "contracts/composition-inventory/v1/inventory.zti", rf'composition = "{SYSTEM}";(?:(?!\n    \}};)[^}}])*?owningGate = "zenoh_service_chunks_check";',
     f'    {{\n      composition = "{SYSTEM}";\n      owningGate = "zenoh_service_chunks_check";\n    }};'),
    ("closure-source", f"contracts/system-image-closure/v3/closures/{SYSTEM}.zti", rf'^\s*name = "{SYSTEM}";$', f'  name = "{SYSTEM}";'),
    ("test-run-record", f"contracts/system-test-run/v2/runs/{SYSTEM}.zti", rf'^\s*imageClosure = "{SYSTEM}";$', f'  imageClosure = "{SYSTEM}";'),
    ("arm-choice", PLANE, r'"zenoh-service-chunks"', 'choices=("zenoh-service-hostile", "zenoh-service-chunks")'),
    ("arm-function", PLANE, r"^def run_zenoh_service_chunks_arm\(", "def run_zenoh_service_chunks_arm(transcript_path: Path | None) -> None:"),
    ("arm-chains", PLANE, r"^ZENOH_SERVICE_CHUNKS_CHAINS\b", "ZENOH_SERVICE_CHUNKS_CHAINS: tuple[tuple[str, tuple[str, ...]], ...] = ("),
    ("peer-heap", "components/applications/zenoh-chunks-peer/src/main.rs", r"\bLinkOf<Stream<Wire<'a, 'b>>, 2048, 1, 5, 129, 0, 8, 4>;", "type PeerLink<'a, 'b> = LinkOf<Stream<Wire<'a, 'b>>, 2048, 1, 5, 129, 0, 8, 4>;"),
    ("publisher-sample", "components/applications/zenoh-chunks-publisher/src/main.rs", r"^const SEED: usize = 7;$", "const SEED: usize = 7;"),
)


class ChunksExamError(Exception):
    pass


def _need(condition: bool, message: str) -> None:
    if not condition:
        raise ChunksExamError(message)


def read_file(path: str) -> str:
    try:
        return (ROOT / path).read_text(encoding="utf-8")
    except OSError as error:
        raise ChunksExamError(f"{path} cannot be read: {error}") from error


def check_facts() -> int:
    try:
        return facts.check(FACTS, read_file)
    except facts.FactsError as error:
        raise ChunksExamError(str(error)) from error


def fact_controls() -> int:
    try:
        return facts.controls(FACTS)
    except facts.FactsError as error:
        raise ChunksExamError(str(error)) from error


def payload() -> bytes:
    """The sample's bytes, written from the rule the publisher holds: no two seeds share a prefix."""
    return bytes((SEED * 37 + index * 11) % 251 for index in range(LENGTH))


def digest() -> str:
    return hashlib.sha256(payload()).hexdigest()


GRANTS: arm.Grants = {
    "alpha": [(EXCHANGE, True, False)],
    "beta": [(EXCHANGE, False, True)],
}

SERVICE_LINE = re.compile(rf"\[{arm.SERVICE}\] ")
COMPONENT_LINE = re.compile(rf"^\[(?:{arm.SERVICE}|{PEER}|{PUBLISHER}|{SUBSCRIBER})\] ")
PUBLISHED_BY_HOLDER = re.compile(rf"\[{PUBLISHER}\] published sequence=(-?\d+) len=(\d+) sha256=([0-9a-f]{{64}}) reached=(\d+) peer=(none|sent)")
TOOK = re.compile(rf"\[{SUBSCRIBER}\] took sequence=(-?\d+) len=(\d+) sha256=([0-9a-f]{{64}})")
RECEIVED = re.compile(rf"\[{PEER}\] received sequence=(-?\d+) len=(\d+) sha256=([0-9a-f]{{64}})")


def synthesize() -> list[str]:
    """What an honest run prints, as the boot printed it. The components are tasks of their own, so the judge holds only the
    orders a component guarantees: the service's own lines among themselves, and the peer's open, declaration and close."""
    s = arm.SERVICE
    sha = digest()
    return [
        f"[{s}] grants rows=2 holders=2",
        f"[{s}] holder attached holder=alpha rows=1",
        f"[{s}] holder attached holder=beta rows=1",
        f"[{PEER}] session open",
        f"[{PEER}] declared subscriber key={EXCHANGE}",
        f"[{s}] published holder=alpha row=0 sequence={SEQUENCE} reached=1 peer=sent",
        f"[{s}] delivered holder=beta row=0 sequence={SEQUENCE}",
        f"[{PUBLISHER}] published sequence={SEQUENCE} len={LENGTH} sha256={sha} reached=1 peer=sent",
        f"[{s}] holder detached holder=alpha",
        f"[{SUBSCRIBER}] took sequence={SEQUENCE} len={LENGTH} sha256={sha}",
        f"[{s}] holder detached holder=beta",
        f"[{PEER}] received sequence={SEQUENCE} len={LENGTH} sha256={sha}",
        f"[{s}] stack used=34448 span=61440 above=24241 declared=65536",
        f"[{PEER}] session closed",
    ]


def judge(lines: list[str]) -> tuple[int, int]:
    """Check the lines of the service, the peer and the two holders. Returns (samples moved, components that agree on it)."""
    _need(all(COMPONENT_LINE.match(line) for line in lines), "a line that belongs to no component of the composition")
    service = [line for line in lines if line.startswith(f"[{arm.SERVICE}] ")]
    # The service's own lines are judged by the arm's judge, held to this composition's grants. It requires one publication for
    # the sample and a delivery to each holder it reached, and one refusal, so the refusal is the judge's concern and not this
    # composition's: the arm's sample count and denial count are checked below.
    try:
        published, _ = _service(service)
    except arm.ArmError as error:
        raise ChunksExamError(str(error)) from error
    sha = digest()
    sent = [m for line in lines if (m := PUBLISHED_BY_HOLDER.fullmatch(line))]
    took = [m for line in lines if (m := TOOK.fullmatch(line))]
    received = [m for line in lines if (m := RECEIVED.fullmatch(line))]
    _need(len(sent) == 1, f"{PUBLISHER}: {len(sent)} publications, expected exactly one")
    _need(len(took) == 1, f"{SUBSCRIBER}: {len(took)} takes, expected exactly one")
    _need(len(received) == 1, f"{PEER}: {len(received)} samples joined, expected exactly one")
    for who, found in ((PUBLISHER, sent[0]), (SUBSCRIBER, took[0]), (PEER, received[0])):
        _need(int(found.group(1)) == SEQUENCE, f"{who}: sequence {found.group(1)}, expected {SEQUENCE}")
        _need(int(found.group(2)) == LENGTH, f"{who}: length {found.group(2)}, expected {LENGTH}")
        _need(found.group(3) == sha, f"{who}: sha256 {found.group(3)}, expected {sha}")
    _need((sent[0].group(4), sent[0].group(5)) == ("1", "sent"), f"{PUBLISHER}: reached {sent[0].group(4)} peer {sent[0].group(5)}, expected 1 sent")
    peer_lines = [line for line in lines if line.startswith(f"[{PEER}] ")]
    opened = [i for i, line in enumerate(peer_lines) if line == f"[{PEER}] session open"]
    declared = [i for i, line in enumerate(peer_lines) if line == f"[{PEER}] declared subscriber key={EXCHANGE}"]
    closed = [i for i, line in enumerate(peer_lines) if line == f"[{PEER}] session closed"]
    _need(len(opened) == 1 and len(closed) == 1 and opened[0] < closed[0], f"{PEER}: the session did not open once and close once")
    _need(len(declared) == 1 and opened[0] < declared[0] < closed[0], f"{PEER}: the declaration is not once, between the open and the close")
    _need(len(peer_lines) == 4, f"{PEER}: a line that is not one of the exam's lines")
    return published, 3


def _service(service: list[str]) -> tuple[int, int]:
    """The arm's judge asks for four samples and one denial. This composition has one sample and no denial, so the rules the arm
    holds for each line are applied here and the counts it pins are not."""
    for line in service:
        _need(any(kind.fullmatch(line) for kind in arm.KINDS), f"{arm.SERVICE}: a line that is not one of the exam's lines: {line!r}")
    _need(not any(arm.DENIAL.fullmatch(line) for line in service), f"{arm.SERVICE}: a refusal in a run that has none")
    _need(service and arm.GRANTS.fullmatch(service[0]) is not None, f"{arm.SERVICE}: the grants line is not the first")
    rows, holders = (int(x) for x in arm.GRANTS.fullmatch(service[0]).groups())
    _need((rows, holders) == (2, 2), f"{arm.SERVICE}: grants rows={rows} holders={holders}, expected rows=2 holders=2")
    attached = {m.group(1): int(m.group(2)) for line in service if (m := arm.ATTACHED.fullmatch(line))}
    _need(attached == {"alpha": 1, "beta": 1}, f"{arm.SERVICE}: holders attached {attached}")
    _need(sum(1 for line in service if arm.ATTACHED.fullmatch(line)) == 2, f"{arm.SERVICE}: a holder attached twice")
    published = [m for line in service if (m := arm.PUBLISHED.fullmatch(line))]
    _need(len(published) == 1, f"{arm.SERVICE}: {len(published)} publications, expected exactly one")
    holder, row, sequence, reached, peer = published[0].groups()
    _need((holder, row, int(sequence), reached, peer) == ("alpha", "0", SEQUENCE, "1", "sent"),
          f"{arm.SERVICE}: the publication is {published[0].group(0)!r}")
    delivered = [m for line in service if (m := arm.DELIVERED.fullmatch(line))]
    _need(len(delivered) == 1, f"{arm.SERVICE}: {len(delivered)} deliveries, expected exactly one")
    _need(delivered[0].groups() == ("beta", "0", str(SEQUENCE)), f"{arm.SERVICE}: the delivery is {delivered[0].group(0)!r}")
    first = {kind: next(i for i, line in enumerate(service) if kind.fullmatch(line)) for kind in (arm.PUBLISHED, arm.DELIVERED)}
    _need(first[arm.PUBLISHED] < first[arm.DELIVERED], f"{arm.SERVICE}: the delivery comes before the publication")
    # The service prints one stack line when it exits, after every holder has detached. `zenoh_stack_boot_exam` judges its numbers.
    stack = [i for i, line in enumerate(service) if arm.STACK.fullmatch(line)]
    _need(len(stack) == 1, f"{arm.SERVICE}: {len(stack)} stack lines, expected exactly one")
    _need(all(arm.DETACHED.fullmatch(line) is None for line in service[stack[0] :]), f"{arm.SERVICE}: a holder detached after the stack line")
    detached = [m.group(1) for line in service if (m := arm.DETACHED.fullmatch(line))]
    _need(sorted(detached) == ["alpha", "beta"], f"{arm.SERVICE}: holders detached {detached}")
    last_attach = max(i for i, line in enumerate(service) if arm.ATTACHED.fullmatch(line))
    _need(last_attach < first[arm.PUBLISHED], f"{arm.SERVICE}: the publication comes before every holder attached")
    # `beta` detaches after it took the sample, so the delivery to it comes first. `alpha` detaches in a task of its own, and no
    # requirement orders its detach against the delivery.
    beta_detached = next(i for i, line in enumerate(service) if line == f"[{arm.SERVICE}] holder detached holder=beta")
    _need(first[arm.DELIVERED] < beta_detached, f"{arm.SERVICE}: beta detached before the sample was delivered to it")
    return 1, 0


before, after = "before", "after"


def mutations() -> list[tuple[str, list[str]]]:
    good = synthesize()
    sha = digest()

    def edited(prefix: str, old: str, new: str) -> list[str]:
        index = next(i for i, line in enumerate(good) if line.startswith(prefix))
        return [line.replace(old, new, 1) if i == index else line for i, line in enumerate(good)]


    def index_of(prefix: str) -> int:
        return next(i for i, line in enumerate(good) if line.startswith(prefix))

    def with_line(anchor: str, where: str, line: str) -> list[str]:
        """The transcript with `line` added before or after the first line that starts with `anchor`."""
        at = index_of(anchor) + (0 if where == before else 1)
        return [*good[:at], line, *good[at:]]

    def moved(prefix: str, where: str, anchor: str) -> list[str]:
        """The transcript with the line that starts with `prefix` moved before or after the line that starts with `anchor`."""
        line = good[index_of(prefix)]
        rest = [x for x in good if x is not line]
        at = next(i for i, x in enumerate(rest) if x.startswith(anchor)) + (0 if where == before else 1)
        return [*rest[:at], line, *rest[at:]]

    flipped = ("0" if sha[0] != "0" else "1") + sha[1:]
    out: list[tuple[str, list[str]]] = [
        ("an empty transcript", []),
        ("a line of another component", [*good, "[zenoh-holder] attached"]),
        ("a line the exam does not list", [*good[:3], f"[{arm.SERVICE}] holder resumed holder=alpha", *good[3:]]),
        # The three readings of the sample. Each is wrong in one field, so only that reading's own check can refuse it.
        ("the publisher's digest of another payload", edited(f"[{PUBLISHER}] published", sha, flipped)),
        ("the subscriber's digest of another payload", edited(f"[{SUBSCRIBER}] took", sha, flipped)),
        ("the peer's digest of another payload", edited(f"[{PEER}] received", sha, flipped)),
        ("the publisher's length of one chunk", edited(f"[{PUBLISHER}] published", f"len={LENGTH}", "len=4080")),
        ("the subscriber's length of one chunk", edited(f"[{SUBSCRIBER}] took", f"len={LENGTH}", "len=4080")),
        ("the peer's length of one chunk", edited(f"[{PEER}] received", f"len={LENGTH}", "len=4080")),
        ("the subscriber's sequence of another sample", edited(f"[{SUBSCRIBER}] took", f"sequence={SEQUENCE}", "sequence=8")),
        ("the peer's sequence of another sample", edited(f"[{PEER}] received", f"sequence={SEQUENCE}", "sequence=8")),
        ("the publisher's sequence of another sample", edited(f"[{PUBLISHER}] published", f"sequence={SEQUENCE}", "sequence=8")),
        ("the publisher told the sample reached nobody", edited(f"[{PUBLISHER}] published", "reached=1", "reached=0")),
        ("the publisher told the peer was not sent a copy", edited(f"[{PUBLISHER}] published", "peer=sent", "peer=none")),
        # The service's lines: one publication and one delivery for the sample, each with the sample's own sequence.
        ("the service's publication of another sequence", edited(f"[{arm.SERVICE}] published", f"sequence={SEQUENCE}", "sequence=8")),
        ("the service's publication that reached nobody", edited(f"[{arm.SERVICE}] published", "reached=1", "reached=0")),
        ("the service's publication that reached two", edited(f"[{arm.SERVICE}] published", "reached=1", "reached=2")),
        ("the service's publication with no copy to the peer", edited(f"[{arm.SERVICE}] published", "peer=sent", "peer=none")),
        ("the service's delivery of another sequence", edited(f"[{arm.SERVICE}] delivered", f"sequence={SEQUENCE}", "sequence=8")),
        ("the service's delivery to the publisher", edited(f"[{arm.SERVICE}] delivered", "holder=beta", "holder=alpha")),
        ("the service's delivery on a row the holder lacks", edited(f"[{arm.SERVICE}] delivered", "row=0", "row=1")),
        # A chunk that printed its own line: the first chunk of a publication, which reaches nobody.
        ("a publication line for the first chunk", with_line(f"[{arm.SERVICE}] published", before, f"[{arm.SERVICE}] published holder=alpha row=0 sequence={SEQUENCE} reached=0 peer=none")),
        ("a second delivery line, as the second chunk of a take", with_line(f"[{arm.SERVICE}] delivered", after, good[6])),
        ("a refusal in a run that has none", with_line(f"[{arm.SERVICE}] delivered", after, f"[{arm.SERVICE}] denial class=not-granted holder=beta refused=1")),
        ("the subscriber detached before the sample was delivered to it", moved(f"[{arm.SERVICE}] holder detached holder=beta", before, f"[{arm.SERVICE}] delivered")),
        ("a holder attached twice, with both holders still named", [*good[:3], good[1], *good[3:]]),
        ("the delivery before the publication", moved(f"[{arm.SERVICE}] delivered", before, f"[{arm.SERVICE}] published")),
        ("a publication before every holder attached", moved(f"[{arm.SERVICE}] published", before, f"[{arm.SERVICE}] holder attached holder=beta")),
        ("a peer line the exam does not list", [*good[:5], f"[{PEER}] resumed", *good[5:]]),
        ("the peer's declaration before its session opens", [*good[:3], good[4], good[3], *good[5:]]),
        ("a grants line of three rows", edited(f"[{arm.SERVICE}] grants", "rows=2", "rows=3")),
        ("a grants line of three holders", edited(f"[{arm.SERVICE}] grants", "holders=2", "holders=3")),
        ("a second stack line", [*good, good[12]]),
        ("the stack line before a holder detached", [*good[:8], good[12], *good[8:12], *good[13:]]),
        ("a third holder", [*good[:3], f"[{arm.SERVICE}] holder attached holder=gamma rows=1", *good[3:]]),
    ]
    for index, line in enumerate(good):
        out.append((f"line {index + 1} ({line[1:45]}) missing", good[:index] + good[index + 1 :]))
    return out


def controls() -> int:
    """The honest transcript is accepted and every corruption of it is refused. Returns the number refused."""
    good = synthesize()
    _need(judge(good) == (1, 3), "zenoh-service-chunks: the honest transcript was not accepted")
    refused = 0
    seen: dict[tuple[str, ...], str] = {}
    for label, lines in mutations():
        _need(lines != good, f"control: {label} did not change the transcript")
        _need(tuple(lines) not in seen, f"control: {label} repeats {seen.get(tuple(lines))}")
        seen[tuple(lines)] = label
        try:
            judge(lines)
        except ChunksExamError:
            refused += 1
            continue
        raise ChunksExamError(f"control: the zenoh-service-chunks judge accepted {label}")
    return refused
