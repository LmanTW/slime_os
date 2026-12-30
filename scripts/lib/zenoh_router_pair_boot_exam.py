"""Judge what a router pair node, a service-serving client and a service-calling client print when they move one ROS service call
under QEMU.

The composition `sel4-zenoh-router-pair` runs four components over the loopback backend of the network service. The pair node
holds one listener row that admits two local clients. It accepts the server's connection first and the caller's second, opens a
router-role link on each, and moves the call from the caller's link to the server's and the answer back. The server is a client-role
link that declares the `add_two_ints` queryable and answers the one call it is given. The caller is a client-role link that calls
the service with two integers and prints the sum it reads from the reply. Each component prints one line for each thing it did. This
module judges those lines and nothing else.

The call is `add_two_ints` of 3 and 4, and the sum is stated here from those two declared integers. A caller that prints another
sum, or no sum, fails. The router must forward the call, so `call ended` (the router answered the caller itself because it held no
queryable) and `no reply` fail the exam. These are the three things the composition assumes and no spec line enforces: the server's
connection is the first the pair node accepts, the server's queryable reaches the router before the call does, and the call body is
two classic-CDR `int64` values. The exam falsifies each by what a component prints.

Each component is a task of its own, so the order of a line of one against a line of another is not fixed. The judge holds each
component to its own order only. It accepts the honest transcript when the three components' lines interleave in any of six ways.

The lines come from the guest, so the judge is trusted only after it refuses a mutation of an honest transcript.
"""

from __future__ import annotations

import re
from itertools import permutations

import zenoh_facts as facts
from harness import ROOT

PAIR = "zenoh-router-pair"
SERVER = "zenoh-router-server"
CALLER = "zenoh-router-caller"
COMPONENTS = (PAIR, SERVER, CALLER)
CLOSURE = "sel4-zenoh-router-pair"
SYSTEM = CLOSURE
GENERATION = 183

# The two waits the caller makes, as the item names them. The source must hold each as a constant of exactly this value.
DIAL_DELAY_MS = 1000
SETTLE_MS = 500

# The call, as the caller is declared to make it. The expectation is computed from these two, never read from a component.
FIRST, SECOND = 3, 4
SUM = FIRST + SECOND

PLANE = "scripts/check/check-sel4-io-network-plane.py"
SPEC = f"contracts/system-spec/v1/systems/{SYSTEM}.zti"
MANIFEST = f"contracts/generation-manifest/v1/compositions/{SYSTEM}.zti"
PAIR_MAIN = f"components/applications/{PAIR}/src/main.rs"
SERVER_MAIN = f"components/applications/{SERVER}/src/main.rs"
CALLER_MAIN = f"components/applications/{CALLER}/src/main.rs"

# What the composition's files must hold, read by pattern as the other booted exams read theirs. Each fact has an example line that
# its own pattern matches and no other fact's pattern in the same file matches.
FACTS: tuple[facts.Fact, ...] = (
    ("spec-name", SPEC, rf'^\s*name = "{SYSTEM}";$', f'  name = "{SYSTEM}";'),
    ("spec-generation", SPEC, rf"^\s*generation = {GENERATION};$", f"  generation = {GENERATION};"),
    ("spec-pair", SPEC, rf'\bname = "{PAIR}"; executable = "{PAIR}";', f'    {{ name = "{PAIR}"; executable = "{PAIR}"; dependencies = []; }};'),
    ("spec-server", SPEC, rf'\bname = "{SERVER}"; executable = "{SERVER}";', f'    {{ name = "{SERVER}"; executable = "{SERVER}"; dependencies = []; }};'),
    ("spec-caller", SPEC, rf'\bname = "{CALLER}"; executable = "{CALLER}";', f'    {{ name = "{CALLER}"; executable = "{CALLER}"; dependencies = []; }};'),
    ("spec-pair-admits-two", SPEC,
     rf'\{{ holder = "{PAIR}";[^\n]*role = "listener";[^\n]*localPort = 7447;[^\n]*admittedPeer = "{SERVER}";[^\n]*secondAdmittedPeer = "{CALLER}";',
     f'    {{ holder = "{PAIR}"; role = "listener"; localPort = 7447; admittedPeer = "{SERVER}"; secondAdmittedPeer = "{CALLER}"; }};'),
    ("spec-server-dials", SPEC, rf'\{{ holder = "{SERVER}"; transport = "tcp";[^\n]*address = "127\.0\.0\.1"; port = 7447;',
     f'    {{ holder = "{SERVER}"; transport = "tcp"; address = "127.0.0.1"; port = 7447; }};'),
    ("spec-caller-dials", SPEC, rf'\{{ holder = "{CALLER}"; transport = "tcp";[^\n]*address = "127\.0\.0\.1"; port = 7447;',
     f'    {{ holder = "{CALLER}"; transport = "tcp"; address = "127.0.0.1"; port = 7447; }};'),
    ("spec-init", SPEC, r'\bname = "init"; executable = "init";', '    { name = "init"; executable = "init"; };'),
    ("spec-network-service", SPEC, r'\bname = "network-service"; executable = "network-service";', '    { name = "network-service"; executable = "network-service"; dependencies = []; };'),
    ("spec-pair-listens-on-loopback", SPEC, rf'\{{ holder = "{PAIR}";[^\n]*role = "listener"; backend = "loopback"; localAddress = "127\.0\.0\.1";',
     f'    {{ holder = "{PAIR}"; role = "listener"; backend = "loopback"; localAddress = "127.0.0.1"; }};'),
    ("spec-no-nic", SPEC, r"^\s*networkInterfaces = \[\];$", "  networkInterfaces = [];"),
    ("manifest-generation", MANIFEST, rf"^\s*generation = {GENERATION};$", f"  generation = {GENERATION};"),
    ("inventory-entry", "contracts/composition-inventory/v1/inventory.zti",
     rf'composition = "{SYSTEM}";(?:(?!\n    \}};)[^}}])*?owningGate = "zenoh_router_pair_boot_check";',
     f'    {{\n      composition = "{SYSTEM}";\n      owningGate = "zenoh_router_pair_boot_check";\n    }};'),
    ("closure-source", f"contracts/system-image-closure/v3/closures/{SYSTEM}.zti", rf'^\s*name = "{SYSTEM}";$', f'  name = "{SYSTEM}";'),
    ("test-run-record", f"contracts/system-test-run/v2/runs/{SYSTEM}.zti", rf'^\s*imageClosure = "{SYSTEM}";$', f'  imageClosure = "{SYSTEM}";'),
    ("pair-takes-the-role-twice", PAIR_MAIN, r"^\s*\.with_router_role\(\)\n[\s\S]*^\s*\.with_router_role\(\)", "        .with_router_role()\n        .with_router_role()"),
    ("server-takes-the-role", SERVER_MAIN, r"^\s*\.with_client_role\(\)", "        .with_client_role()"),
    ("caller-takes-the-role", CALLER_MAIN, r"^\s*\.with_client_role\(\)", "        .with_client_role()"),
    ("caller-dials-late", CALLER_MAIN, rf"^const DIAL_DELAY_MS: i64 = {DIAL_DELAY_MS};$", f"const DIAL_DELAY_MS: i64 = {DIAL_DELAY_MS};"),
    ("caller-calls-three-and-four", CALLER_MAIN, rf"^const A: i64 = {FIRST};\nconst B: i64 = {SECOND};$", f"const A: i64 = {FIRST};\nconst B: i64 = {SECOND};"),
    ("caller-waits-to-call", CALLER_MAIN, rf"^const SETTLE_MS: i64 = {SETTLE_MS};$", f"const SETTLE_MS: i64 = {SETTLE_MS};"),
    ("arm-choice", PLANE, r'"zenoh-router-pair-boot"', 'choices=("zenoh-rmw", "zenoh-router-pair-boot")'),
    ("arm-function", PLANE, r"^def run_zenoh_router_pair_boot_arm\(", "def run_zenoh_router_pair_boot_arm(transcript_path: Path | None) -> None:"),
    ("arm-chains", PLANE, r"^ZENOH_ROUTER_PAIR_BOOT_CHAINS\b", "ZENOH_ROUTER_PAIR_BOOT_CHAINS: tuple[tuple[str, tuple[str, ...]], ...] = ("),
    ("arm-pair-failure", PLANE, r'^\s*rf"\\\[\{zenoh_router_pair_boot_exam\.PAIR\}\\\] fail: ",$',
     '    rf"\\[{zenoh_router_pair_boot_exam.PAIR}\\] fail: ",'),
    ("arm-server-failure", PLANE, r'^\s*rf"\\\[\{zenoh_router_pair_boot_exam\.SERVER\}\\\] fail: ",$',
     '    rf"\\[{zenoh_router_pair_boot_exam.SERVER}\\] fail: ",'),
    ("arm-caller-failure", PLANE, r'^\s*rf"\\\[\{zenoh_router_pair_boot_exam\.CALLER\}\\\] fail: ",$',
     '    rf"\\[{zenoh_router_pair_boot_exam.CALLER}\\] fail: ",'),
    ("recipe", "just/hardware.just", r"^zenoh_router_pair_boot_check:$", "zenoh_router_pair_boot_check:"),
)

LINE = re.compile(rf"\[({PAIR}|{SERVER}|{CALLER})\] (.+)")
FAIL = re.compile(r"fail: (.+)")
CLOSED = "session closed"
REPLY = re.compile(r"reply sum=(-?\d+)")

# Each component's lines in the order it prints them, and the pairs (earlier, later) of its own lines that must keep that order. A
# line not in a pair has no order against the others of its component, which is how the two sessions of the pair open in either order.
OWN = {
    PAIR: (
        "role router", "server connected", "caller connected", "server session open", "caller session open",
        "queryable declared", "call forwarded", "call answered", CLOSED,
    ),
    SERVER: ("role client", "service declared", "call served", CLOSED),
    CALLER: ("role client", "session open", "call sent", f"reply sum={SUM}", "session closing", CLOSED),
}
ORDER = {
    PAIR: (
        ("role router", "server connected"), ("server connected", "caller connected"),
        ("server connected", "server session open"), ("caller connected", "caller session open"),
        ("server session open", "queryable declared"), ("queryable declared", "call forwarded"),
        ("caller session open", "call forwarded"), ("call forwarded", "call answered"), ("call answered", CLOSED),
    ),
    SERVER: (("role client", "service declared"), ("service declared", "call served"), ("call served", CLOSED)),
    CALLER: (
        ("role client", "session open"), ("session open", "call sent"), ("call sent", f"reply sum={SUM}"),
        (f"reply sum={SUM}", "session closing"), ("session closing", CLOSED),
    ),
}
# Lines no honest run prints. The router answering the caller itself means it held no queryable when the call arrived.
FORBIDDEN = {
    PAIR: ("call ended", "session resumed"),
    SERVER: (),
    CALLER: ("no reply", "reply sum=0", f"reply sum={SUM + 1}", f"reply sum={SUM - 1}"),
}

INTERLEAVINGS = tuple("-".join(order) for order in permutations(("pair", "server", "caller")))
NAMES = {"pair": PAIR, "server": SERVER, "caller": CALLER}


class RouterPairBootError(Exception):
    pass


def _need(condition: bool, message: str) -> None:
    if not condition:
        raise RouterPairBootError(message)


def _text(component: str, text: str) -> str:
    return f"[{component}] {text}"


def read_file(path: str) -> str:
    try:
        return (ROOT / path).read_text(encoding="utf-8")
    except OSError as error:
        raise RouterPairBootError(f"{path} cannot be read: {error}") from error


def check_facts() -> int:
    """Every fact holds in the repository's files. Returns how many held."""
    try:
        return facts.check(FACTS, read_file)
    except facts.FactsError as error:
        raise RouterPairBootError(str(error)) from error


def fact_controls() -> int:
    """Each fact removed from a synthetic file set is refused by name. Returns how many were refused."""
    try:
        return facts.controls(FACTS)
    except facts.FactsError as error:
        raise RouterPairBootError(str(error)) from error


def component_lines(component: str) -> list[str]:
    """What one honest component prints, in its own order."""
    return [_text(component, text) for text in OWN[component]]


def interleave(how: str) -> list[str]:
    """The three components' lines merged in one of the six ways the exam accepts: each component's lines in turn, or round robin."""
    _need(how in INTERLEAVINGS, f"no interleaving named {how}")
    parts = [component_lines(NAMES[name]) for name in how.split("-")]
    return [line for part in parts for line in part]


def round_robin() -> list[str]:
    parts = [component_lines(component) for component in COMPONENTS]
    out: list[str] = []
    for index in range(max(len(part) for part in parts)):
        out += [part[index] for part in parts if index < len(part)]
    return out


def synthesize(how: str = "pair-server-caller") -> list[str]:
    """What an honest run prints."""
    return interleave(how)


def _split(lines: list[str]) -> dict[str, list[str]]:
    by_component: dict[str, list[str]] = {component: [] for component in COMPONENTS}
    for line in lines:
        match = LINE.fullmatch(line)
        _need(match is not None, f"router pair boot: a line that is not one of the exam's lines: {line!r}")
        assert match is not None
        component, text = match.group(1), match.group(2)
        failed = FAIL.fullmatch(text)
        _need(failed is None, f"router pair boot: {component} failed: {failed.group(1) if failed else ''}")
        by_component[component].append(text)
    return by_component


def _check(component: str, texts: list[str]) -> None:
    """One component's lines are the honest ones, in its own order. Names the first thing that is not."""
    _need(bool(texts), f"router pair boot: {component} printed nothing")
    for text in texts:
        _need(text not in FORBIDDEN[component], f"router pair boot: {component} printed {text!r}, which no honest run prints")
        reply = REPLY.fullmatch(text)
        _need(reply is None or int(reply.group(1)) == SUM, f"router pair boot: {component} printed the sum {reply.group(1) if reply else ''}, expected {SUM}")
    expected = OWN[component]
    _need(texts[0] == expected[0], f"router pair boot: {component} printed {texts[0]!r} first, expected {expected[0]!r}")
    _need(texts[-1] == CLOSED or CLOSED not in texts, f"router pair boot: {component} printed a line after {CLOSED}")
    for name in expected:
        _need(texts.count(name) == 1, f"router pair boot: {component} printed {texts.count(name)} {name!r} lines, expected one")
    _need(sorted(texts) == sorted(expected), f"router pair boot: {component} printed a line the exam does not list or too many of one")
    for earlier, later in ORDER[component]:
        _need(texts.index(earlier) < texts.index(later), f"router pair boot: {component} printed {later!r} before {earlier!r}")


def judge(lines: list[str]) -> int:
    """Check the three components' lines. Returns how many lines were accepted."""
    parts = _split(lines)
    for component in COMPONENTS:
        _check(component, parts[component])
    return len(lines)


def mutations() -> list[tuple[str, list[str]]]:
    good = synthesize()
    out: list[tuple[str, list[str]]] = [
        ("an empty transcript", []),
        ("a line of another component", [*good, "[zenoh-rmw-node] session closed"]),
        ("a line the exam does not list", [*good[:1], _text(PAIR, "listening"), *good[1:]]),
        ("a line that FORBIDDEN lists", [*good[:1], _text(PAIR, "session resumed"), *good[1:]]),
        ("a line the server does not list", [*good[: len(OWN[PAIR]) + 1], _text(SERVER, "session open"), *good[len(OWN[PAIR]) + 1 :]]),
        ("a line repeated", [*good[:1], *good]),
        ("the router answered the caller itself", [*good[:5], _text(PAIR, "call ended"), *good[5:]]),
        ("the caller read no reply", [line if line != _text(CALLER, f"reply sum={SUM}") else _text(CALLER, "no reply") for line in good]),
        ("the caller read a sum of 0", [line if line != _text(CALLER, f"reply sum={SUM}") else _text(CALLER, "reply sum=0") for line in good]),
        ("the caller read the sum one too high", [line if line != _text(CALLER, f"reply sum={SUM}") else _text(CALLER, f"reply sum={SUM + 1}") for line in good]),
        ("the caller read the sum one too low", [line if line != _text(CALLER, f"reply sum={SUM}") else _text(CALLER, f"reply sum={SUM - 1}") for line in good]),
        ("the caller read the product of the two integers", [line if line != _text(CALLER, f"reply sum={SUM}") else _text(CALLER, f"reply sum={FIRST * SECOND}") for line in good]),
        ("the pair printed the caller's role", [line if line != _text(PAIR, "role router") else _text(PAIR, "role client") for line in good]),
        ("the server printed the router role", [line if line != _text(SERVER, "role client") else _text(SERVER, "role router") for line in good]),
        ("the pair's failure", [*good, _text(PAIR, "fail: deadline")]),
        ("the server's failure", [*good, _text(SERVER, "fail: answer")]),
        ("the caller's failure", [*good, _text(CALLER, "fail: call")]),
        ("a failure in the middle of the exchange", [*good[:7], _text(CALLER, "fail: connect attempts"), *good[7:]]),
        ("a line after the pair's close", [*good[: len(OWN[PAIR])], _text(PAIR, "call answered"), *good[len(OWN[PAIR]) :]]),
        ("a line after the caller's close", [*good, _text(CALLER, "session closing")]),
    ]
    for component in COMPONENTS:
        for earlier, later in ORDER[component]:
            swapped = list(good)
            first, second = swapped.index(_text(component, earlier)), swapped.index(_text(component, later))
            swapped[first], swapped[second] = swapped[second], swapped[first]
            out.append((f"{component} printed {later!r} before {earlier!r}", swapped))
    for index, line in enumerate(good):
        out.append((f"line {index + 1} ({line[1:44]}) missing", good[:index] + good[index + 1 :]))
    return out


def controls() -> int:
    """The honest transcript is accepted in each interleaving, and every mutation of it is refused. Returns how many mutations were
    refused."""
    expected = sum(len(OWN[component]) for component in COMPONENTS)
    for how in INTERLEAVINGS:
        try:
            accepted = judge(synthesize(how))
        except RouterPairBootError as error:
            raise RouterPairBootError(f"router pair boot: the honest transcript was refused when the components interleave {how}: {error}") from error
        _need(accepted == expected, f"router pair boot: the honest transcript was {accepted} lines")
    try:
        _need(judge(round_robin()) == expected, "router pair boot: the round robin transcript has the wrong length")
    except RouterPairBootError as error:
        raise RouterPairBootError(f"router pair boot: the honest transcript was refused when the components interleave line by line: {error}") from error
    refused = 0
    good = synthesize()
    seen: dict[tuple[str, ...], str] = {}
    for label, lines in mutations():
        _need(lines != good, f"control: {label} did not change the transcript")
        _need(tuple(lines) not in seen, f"control: {label} repeats {seen.get(tuple(lines))}")
        seen[tuple(lines)] = label
        try:
            judge(lines)
        except RouterPairBootError:
            refused += 1
            continue
        raise RouterPairBootError(f"control: the router pair boot judge accepted {label}")
    return refused


ITEM_PATH = ".tasks/items/zenoh-rmw-router-pair-boot.zt"


def item_pins() -> tuple[int, int]:
    """The case and control counts the item's acceptances fix, or (0, 0) when the item is not in `.tasks/items`."""
    path = ROOT / ITEM_PATH
    if not path.is_file():
        return 0, 0
    text = path.read_text(encoding="utf-8")
    cases = re.search(r'h\.count "casesObserved" (\d+)', text)
    controls_ = re.search(r'h\.count "negativeControlsRefused" (\d+)', text)
    return (int(cases.group(1)) if cases else 0, int(controls_.group(1)) if controls_ else 0)
