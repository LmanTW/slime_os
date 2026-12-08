"""Judge what a router-role listener link and a client-role link print when they exchange a topic under QEMU.

The composition `sel4-zenoh-router` runs two components over the loopback backend of the network service. The router holds a
plain listener link with the router role. The client holds a plain connector link with the client role. Each component prints
one line for each thing it did. This module judges those lines and nothing else.

Each component prints its role before any other line. The roles are `router` and `client`. Each component reports its session
open.

The client declares its subscription after its session is open. The router reports the declaration it received, and it
publishes only after that report. The router publishes the sequence numbers 1 to 4 once each, in order. The client is
delivered 1 to 4 once each, in order.

The client reports `session closing` only after its fourth reception, because only the client knows the exchange is done. The
router ends when it reads that CLOSE. Each component ends with `session closed`. Neither component prints a `fail:` line.

Each component is a task of its own, so the order of a line of one against a line of the other is not fixed. The judge holds
each component to its own order only. It accepts the honest transcript when the two components' lines interleave in any of four
ways.

`zenoh_router_link_check` judges the bytes of the handshake on the host. This boot shows that the two roles open one session in
a guest. It compares no byte with a capture.

The lines come from the guest, so the judge is trusted only after it refuses a mutation of an honest transcript.
"""

from __future__ import annotations

import re
from itertools import zip_longest

import zenoh_facts as facts
from harness import ROOT

ROUTER = "zenoh-router-node"
CLIENT = "zenoh-router-client"
COMPONENTS = (ROUTER, CLIENT)
CLOSURE = "sel4-zenoh-router"
SYSTEM = CLOSURE
GENERATION = 180
SAMPLES = 4

PLANE = "scripts/check/check-sel4-io-network-plane.py"
SPEC = f"contracts/system-spec/v1/systems/{SYSTEM}.zti"
MANIFEST = f"contracts/generation-manifest/v1/compositions/{SYSTEM}.zti"
ROUTER_MAIN = f"components/applications/{ROUTER}/src/main.rs"
CLIENT_MAIN = f"components/applications/{CLIENT}/src/main.rs"

# What the composition's files must hold, read by pattern as the other booted exams read theirs. Each fact has an example line
# that its own pattern matches and no other fact's pattern in the same file matches.
FACTS: tuple[facts.Fact, ...] = (
    ("spec-name", SPEC, rf'^\s*name = "{SYSTEM}";$', f'  name = "{SYSTEM}";'),
    ("spec-generation", SPEC, rf"^\s*generation = {GENERATION};$", f"  generation = {GENERATION};"),
    ("spec-router", SPEC, rf'\bname = "{ROUTER}"; executable = "{ROUTER}";', f'    {{ name = "{ROUTER}"; executable = "{ROUTER}"; dependencies = []; }};'),
    ("spec-client", SPEC, rf'\bname = "{CLIENT}"; executable = "{CLIENT}";', f'    {{ name = "{CLIENT}"; executable = "{CLIENT}"; dependencies = []; }};'),
    ("spec-router-listens", SPEC, rf'\{{ holder = "{ROUTER}";[^\n]*role = "listener";[^\n]*localPort = 7447;',
     f'    {{ holder = "{ROUTER}"; role = "listener"; localPort = 7447; }};'),
    ("spec-client-dials", SPEC, rf'\{{ holder = "{CLIENT}"; transport = "tcp";[^\n]*address = "127\.0\.0\.1"; port = 7447;',
     f'    {{ holder = "{CLIENT}"; transport = "tcp"; address = "127.0.0.1"; port = 7447; }};'),
    ("spec-no-nic", SPEC, r"^\s*networkInterfaces = \[\];$", "  networkInterfaces = [];"),
    ("manifest-generation", MANIFEST, rf"^\s*generation = {GENERATION};$", f"  generation = {GENERATION};"),
    ("inventory-entry", "contracts/composition-inventory/v1/inventory.zti", rf'composition = "{SYSTEM}";(?:(?!\n    \}};)[^}}])*?owningGate = "zenoh_router_boot_check";',
     f'    {{\n      composition = "{SYSTEM}";\n      owningGate = "zenoh_router_boot_check";\n    }};'),
    ("closure-source", f"contracts/system-image-closure/v3/closures/{SYSTEM}.zti", rf'^\s*name = "{SYSTEM}";$', f'  name = "{SYSTEM}";'),
    ("test-run-record", f"contracts/system-test-run/v2/runs/{SYSTEM}.zti", rf'^\s*imageClosure = "{SYSTEM}";$', f'  imageClosure = "{SYSTEM}";'),
    ("router-takes-the-role", ROUTER_MAIN, r"\.with_router_role\(\)", "        .with_router_role()"),
    ("client-takes-the-role", CLIENT_MAIN, r"\.with_client_role\(\)", "        .with_client_role()"),
    ("arm-choice", PLANE, r'"zenoh-router-boot"', 'choices=("zenoh-rmw", "zenoh-router-boot")'),
    ("arm-function", PLANE, r"^def run_zenoh_router_boot_arm\(", "def run_zenoh_router_boot_arm(transcript_path: Path | None) -> None:"),
    ("arm-chains", PLANE, r"^ZENOH_ROUTER_BOOT_CHAINS\b", "ZENOH_ROUTER_BOOT_CHAINS: tuple[tuple[str, tuple[str, ...]], ...] = ("),
    ("arm-router-failure", PLANE, r'^\s*rf"\\\[\{zenoh_router_boot_exam\.ROUTER\}\\\] fail: ",$',
     '    rf"\\[{zenoh_router_boot_exam.ROUTER}\\] fail: ",'),
    ("arm-client-failure", PLANE, r'^\s*rf"\\\[\{zenoh_router_boot_exam\.CLIENT\}\\\] fail: ",$',
     '    rf"\\[{zenoh_router_boot_exam.CLIENT}\\] fail: ",'),
    ("recipe", "just/hardware.just", r"^zenoh_router_boot_check:$", "zenoh_router_boot_check:"),
)

LINE = re.compile(rf"\[({ROUTER}|{CLIENT})\] (.+)")
FAIL = re.compile(r"fail: (.+)")
ROLE = {ROUTER: "role router", CLIENT: "role client"}
OPEN = "session open"
SUBSCRIBED = "peer subscribed"
DECLARED = "subscription declared"
CLOSING = "session closing"
CLOSED = "session closed"
PUBLISHED = re.compile(r"published sequence=(\d+)")
RECEIVED = re.compile(r"received sequence=(\d+)")

INTERLEAVINGS = ("router first", "client first", "alternating from the router", "alternating from the client")


class RouterBootError(Exception):
    pass


def _need(condition: bool, message: str) -> None:
    if not condition:
        raise RouterBootError(message)


def _text(component: str, text: str) -> str:
    return f"[{component}] {text}"


def read_file(path: str) -> str:
    try:
        return (ROOT / path).read_text(encoding="utf-8")
    except OSError as error:
        raise RouterBootError(f"{path} cannot be read: {error}") from error


def check_facts() -> int:
    """Every fact holds in the repository's files. Returns how many held."""
    try:
        return facts.check(FACTS, read_file)
    except facts.FactsError as error:
        raise RouterBootError(str(error)) from error


def fact_controls() -> int:
    """Each fact removed from a synthetic file set is refused by name. Returns how many were refused."""
    try:
        return facts.controls(FACTS)
    except facts.FactsError as error:
        raise RouterBootError(str(error)) from error


def component_lines(component: str) -> list[str]:
    """What one honest component prints, in its own order."""
    lines = [_text(component, ROLE[component]), _text(component, OPEN)]
    if component == ROUTER:
        lines.append(_text(ROUTER, SUBSCRIBED))
        for number in range(1, SAMPLES + 1):
            lines.append(_text(ROUTER, f"published sequence={number}"))
    else:
        lines.append(_text(CLIENT, DECLARED))
        for number in range(1, SAMPLES + 1):
            lines.append(_text(CLIENT, f"received sequence={number}"))
        lines.append(_text(CLIENT, CLOSING))
    lines.append(_text(component, CLOSED))
    return lines


def interleave(router: list[str], client: list[str], how: str) -> list[str]:
    """The two components' lines merged in one of the four ways the exam accepts."""
    _need(how in INTERLEAVINGS, f"no interleaving named {how}")
    if how == "router first":
        return [*router, *client]
    if how == "client first":
        return [*client, *router]
    first, second = (router, client) if how == "alternating from the router" else (client, router)
    return [line for pair in zip_longest(first, second) for line in pair if line is not None]


def synthesize(how: str = "router first") -> list[str]:
    """What an honest pair prints."""
    return interleave(component_lines(ROUTER), component_lines(CLIENT), how)


def _split(lines: list[str]) -> dict[str, list[str]]:
    by_component: dict[str, list[str]] = {ROUTER: [], CLIENT: []}
    for line in lines:
        match = LINE.fullmatch(line)
        _need(match is not None, f"router boot: a line that is not one of the exam's lines: {line!r}")
        assert match is not None
        component, text = match.group(1), match.group(2)
        failed = FAIL.fullmatch(text)
        _need(failed is None, f"router boot: {component} failed: {failed.group(1) if failed else ''}")
        by_component[component].append(text)
    return by_component


def _check(component: str, texts: list[str]) -> None:
    """One component's lines are the honest ones, in its own order. Names the first thing that is not."""
    expected = [line.split("] ", 1)[1] for line in component_lines(component)]
    _need(bool(texts), f"router boot: {component} printed nothing")
    _need(texts[0] == ROLE[component], f"router boot: {component} printed {texts[0]!r} first, expected {ROLE[component]!r}")
    _need(texts[-1] == CLOSED or CLOSED not in texts, f"router boot: {component} printed a line after {CLOSED}")
    for name in (CLOSED, OPEN):
        _need(texts.count(name) == 1, f"router boot: {component} printed {texts.count(name)} {name} lines, expected one")
    if component == ROUTER:
        _need(CLOSING not in texts, f"router boot: {component} printed {CLOSING}, and only the client closes")
        _need(texts.count(SUBSCRIBED) == 1, f"router boot: {component} printed {texts.count(SUBSCRIBED)} {SUBSCRIBED} lines, expected one")
        _need(texts.index(OPEN) < texts.index(SUBSCRIBED), f"router boot: {component} reported a subscription before its session was open")
        published = [i for i, text in enumerate(texts) if PUBLISHED.fullmatch(text)]
        _need(bool(published), f"router boot: {component} published nothing before it closed")
        _need(min(published) > texts.index(SUBSCRIBED), f"router boot: {component} published before its peer subscribed")
        _need(max(published) < texts.index(CLOSED), f"router boot: {component} closed before its last publication")
        kind, label = PUBLISHED, "published"
    else:
        for name in (DECLARED, CLOSING):
            _need(texts.count(name) == 1, f"router boot: {component} printed {texts.count(name)} {name} lines, expected one")
        _need(texts.index(OPEN) < texts.index(DECLARED), f"router boot: {component} declared before its session was open")
        kind, label = RECEIVED, "received"
        positions = [i for i, text in enumerate(texts) if kind.fullmatch(text)]
        _need(bool(positions), f"router boot: {component} was delivered nothing")
        _need(min(positions) > texts.index(DECLARED), f"router boot: {component} was delivered a sample before it declared its subscription")
        _need(texts.index(CLOSING) > max(positions), f"router boot: {component} closed before its last reception")
    numbers = [int(m.group(1)) for text in texts if (m := kind.fullmatch(text))]
    _need(numbers == list(range(1, SAMPLES + 1)), f"router boot: {component} {label} sequences {numbers}, expected 1 to {SAMPLES} once each in order")
    _need(sorted(texts) == sorted(expected), f"router boot: {component} printed a line the exam does not list or too many of one")


def judge(lines: list[str]) -> int:
    """Check the two components' lines. Returns how many lines were accepted."""
    parts = _split(lines)
    for component in COMPONENTS:
        _check(component, parts[component])
    return len(lines)


def mutations() -> list[tuple[str, list[str]]]:
    router, client = component_lines(ROUTER), component_lines(CLIENT)
    good = interleave(router, client, "router first")
    cut = len(router)

    def swap(first: str, second: str) -> list[str]:
        out = list(good)
        i, j = out.index(first), out.index(second)
        out[i], out[j] = out[j], out[i]
        return out

    def replace(old: str, new: str) -> list[str]:
        out = list(good)
        out[out.index(old)] = new
        return out

    r, c = (lambda text: _text(ROUTER, text)), (lambda text: _text(CLIENT, text))
    out: list[tuple[str, list[str]]] = [
        ("an empty transcript", []),
        ("a line the exam does not list", [*good[: cut - 1], r("session resumed"), *good[cut - 1 :]]),
        ("a line of another component", [*good, "[zenoh-rmw-node] session closed"]),
        ("the router's failure", [*good, r("fail: deadline")]),
        ("the client's failure", [*good, c("fail: connect attempts")]),
        ("a failure in the middle of the exchange", [*good[:5], c("fail: publish"), *good[5:]]),
        ("a line after the router's close", [*good[:cut], r("published sequence=5"), *good[cut:]]),
        ("a line after the client's close", [*good, c("received sequence=5")]),
        ("a fifth sample published", [*good[: cut - 2], r("published sequence=5"), *good[cut - 2 :]]),
        ("a fifth sample delivered", [*good[:-1], c("received sequence=5"), good[-1]]),
        ("a sample numbered 0", replace(c("received sequence=1"), c("received sequence=0"))),
        ("the router's third publication sent twice", replace(r("published sequence=3"), r("published sequence=2"))),
        ("the client's third reception received twice", replace(c("received sequence=3"), c("received sequence=2"))),
        ("the router's first two publications swapped", swap(r("published sequence=1"), r("published sequence=2"))),
        ("the client's first two receptions swapped", swap(c("received sequence=1"), c("received sequence=2"))),
        ("the router publishing before its peer subscribed", swap(r(SUBSCRIBED), r("published sequence=1"))),
        ("the client delivered before it declared", swap(c(DECLARED), c("received sequence=1"))),
        ("the client declaring before its session was open", swap(c(OPEN), c(DECLARED))),
        ("the router reporting a subscription before its session was open", swap(r(OPEN), r(SUBSCRIBED))),
        ("the router closed before its last publication", swap(r(CLOSED), r("published sequence=4"))),
        ("the client closing before its last reception", swap(c(CLOSING), c("received sequence=4"))),
        ("the client closed before it was closing", swap(c(CLOSING), c(CLOSED))),
        ("the client closed before its last reception", swap(c(CLOSED), c("received sequence=4"))),
        ("the router closing the session", [*good[:cut - 1], r(CLOSING), *good[cut - 1 :]]),
        ("a role line after the session opened", swap(r(ROLE[ROUTER]), r(OPEN))),
        ("the router announcing the client role", replace(r(ROLE[ROUTER]), r(ROLE[CLIENT]))),
        ("the client announcing the router role", replace(c(ROLE[CLIENT]), c(ROLE[ROUTER]))),
        ("a line repeated", [*good[:1], *good]),
        ("a second close of the router", [*good[:cut], r(CLOSED), *good[cut:]]),
        ("a router that closed with no publication line", [line for line in good if not (line.startswith(f"[{ROUTER}] ") and PUBLISHED.search(line))]),
        ("a client that closed with no reception line", [line for line in good if not (line.startswith(f"[{CLIENT}] ") and RECEIVED.search(line))]),
    ]
    for index, line in enumerate(good):
        out.append((f"line {index + 1} ({line[1:40]}) missing", good[:index] + good[index + 1 :]))
    return out


def controls() -> int:
    """The honest transcript is accepted in each interleaving, and every mutation of it is refused. Returns how many
    mutations were refused."""
    expected = len(component_lines(ROUTER)) + len(component_lines(CLIENT))
    for how in INTERLEAVINGS:
        try:
            accepted = judge(synthesize(how))
        except RouterBootError as error:
            raise RouterBootError(f"router boot: the honest transcript was refused when the components interleave {how}: {error}") from error
        _need(accepted == expected, f"router boot: the honest transcript was {accepted} lines")
    refused = 0
    good = synthesize()
    seen: dict[tuple[str, ...], str] = {}
    for label, lines in mutations():
        _need(lines != good, f"control: {label} did not change the transcript")
        _need(tuple(lines) not in seen, f"control: {label} repeats {seen.get(tuple(lines))}")
        seen[tuple(lines)] = label
        try:
            judge(lines)
        except RouterBootError:
            refused += 1
            continue
        raise RouterBootError(f"control: the router boot judge accepted {label}")
    return refused


ITEM_PATH = ".tasks/items/zenoh-router-boot.zt"


def item_pins() -> tuple[int, int]:
    """The case and control counts the item's acceptances fix, or (0, 0) when the item is not in `.tasks/items`."""
    path = ROOT / ITEM_PATH
    if not path.is_file():
        return 0, 0
    text = path.read_text(encoding="utf-8")
    cases = re.search(r'h\.count "casesObserved" (\d+)', text)
    controls_ = re.search(r'h\.count "negativeControlsRefused" (\d+)', text)
    return (int(cases.group(1)) if cases else 0, int(controls_.group(1)) if controls_ else 0)
