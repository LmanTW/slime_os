"""Judge that the holder and row counts of the Zenoh service come from the generation's manifest.

`HOLDERS` and `ROWS` are literals in `main.rs`. `zenoh-service-counts` makes the image builder read them from the manifest it
builds: the holders from the `zenohLimits` of the `zenoh-service` instance and the rows as the length of `zenohGrants`. The
builder exports them as `SLIME_ZENOH_HOLDERS` and `SLIME_ZENOH_ROWS`, and `main.rs` reads them in a constant function.

Two kinds of case. The declarations of the builder, the knob list of `build-support` and `main.rs` are read as facts, as in
`zenoh_heap_wiring_exam`, and a fact shows that code exists and not what it does. The builder function is therefore also run on
synthetic manifests: it exports the two counts, it exports nothing for a manifest without the service, and it refuses a count
that is not a positive integer. The facts fail on the files as they were. The judge is trusted only after it refuses a file set
without each declaration, and each malformed manifest it feeds the function must be refused by name.
"""

from __future__ import annotations

import importlib.util
import re

import zenoh_facts as facts
from harness import ROOT

BUILDER = "scripts/build/build-system-image.py"
KNOBS = "components/build-support/src/lib.rs"
MAIN = "components/services/zenoh-service/src/main.rs"
ITEM = ROOT / ".tasks" / "items" / "zenoh-service-counts.zt"

FACTS: tuple[facts.Fact, ...] = (
    ("builder-function", BUILDER, r"^def zenoh_environment\(manifest: dict\) -> dict\[str, str\]:$",
     "def zenoh_environment(manifest: dict) -> dict[str, str]:"),
    ("builder-exports", BUILDER, r"^\s*os\.environ\.update\(zenoh_environment\(resolved\.manifest\)\)$",
     "        os.environ.update(zenoh_environment(resolved.manifest))"),
    ("knob-holders", KNOBS, r'^    "SLIME_ZENOH_HOLDERS",$', '    "SLIME_ZENOH_HOLDERS",'),
    ("knob-rows", KNOBS, r'^    "SLIME_ZENOH_ROWS",$', '    "SLIME_ZENOH_ROWS",'),
    ("main-const-fn", MAIN, r"^const fn count\(value: Option<&str>, default: usize\) -> usize \{$",
     "const fn count(value: Option<&str>, default: usize) -> usize {"),
    # The body of `count`: no value gives the default, a value is digits only, and zero is refused. A function that returns
    # the default for every value has none of the three lines.
    ("count-default", MAIN, r"^    let Some\(text\) = value else \{$", "    let Some(text) = value else {"),
    ("count-digits", MAIN, r"^        assert!\(digit\.is_ascii_digit\(\), ", "        assert!(digit.is_ascii_digit(), \"not a positive integer\");"),
    ("count-positive", MAIN, r"^    assert!\(total > 0, ", "    assert!(total > 0, \"not a positive integer\");"),
    ("main-holders", MAIN, r'^pub const HOLDERS: usize = count\(option_env!\("SLIME_ZENOH_HOLDERS"\), 4\);$',
     'pub const HOLDERS: usize = count(option_env!("SLIME_ZENOH_HOLDERS"), 4);'),
    ("main-rows", MAIN, r'^pub const ROWS: usize = count\(option_env!\("SLIME_ZENOH_ROWS"\), 6\);$',
     'pub const ROWS: usize = count(option_env!("SLIME_ZENOH_ROWS"), 6);'),
)

# Two accepted shapes of manifest, then the malformed ones. Each malformed manifest must be refused with this text.
REFUSAL = "positive integer"


def _manifest(holders: object = 4, rows: int = 6, instance: str = "zenoh-service", limits: bool = True) -> dict:
    entry: dict = {"name": instance}
    if limits:
        entry["zenohLimits"] = {} if holders is None else {"holders": holders}
    return {"instances": [entry], "zenohGrants": [{} for _ in range(rows)]}


ACCEPTED = (
    ("the counts of the manifest", _manifest(3, 5), {"SLIME_ZENOH_HOLDERS": "3", "SLIME_ZENOH_ROWS": "5"}),
    ("a manifest without the service", _manifest(instance="other"), {}),
)
MALFORMED = (
    ("zero holders", _manifest(0)),
    ("negative holders", _manifest(-1)),
    ("holders that is text", _manifest("4")),
    ("holders that is a boolean", _manifest(True)),
    ("holders missing from the limits", _manifest(None)),
    ("no grant rows", _manifest(4, 0)),
)
# The cases are the declarations, the manifests the function exports for, and the manifests it refuses. The controls are each
# declaration removed, and two wrong functions that the checks of the function must refuse.
CASES = len(FACTS) + len(ACCEPTED) + len(MALFORMED)
CONTROLS = len(FACTS) + 2


class CountsError(Exception):
    pass


def read_file(path: str) -> str:
    try:
        return (ROOT / path).read_text(encoding="utf-8")
    except OSError as error:
        raise CountsError(f"{path} cannot be read: {error}") from error


def check_facts(read=read_file, which: tuple[facts.Fact, ...] = FACTS) -> int:
    try:
        return facts.check(which, read)
    except facts.FactsError as error:
        raise CountsError(str(error)) from error


def _function(builder=None):
    if builder is None:
        spec = importlib.util.spec_from_file_location("counts_image_builder", ROOT / BUILDER)
        builder = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(builder)
    function = getattr(builder, "zenoh_environment", None)
    if function is None:
        raise CountsError(f"{BUILDER} has no zenoh_environment")
    return function


def check_function(function=None) -> int:
    """The builder function exports the counts, exports nothing without the service, and refuses each malformed manifest."""
    function = function or _function()
    for name, manifest, expected in ACCEPTED:
        got = function(manifest)
        if got != expected:
            raise CountsError(f"{name}: the builder exported {got!r}, expected {expected!r}")
    return len(ACCEPTED)


def refusals(function=None) -> int:
    """Each malformed manifest is refused with the positive-integer text. A function that accepts one fails the exam."""
    function = function or _function()
    for name, manifest in MALFORMED:
        try:
            function(manifest)
        except SystemExit as error:
            if REFUSAL not in str(error):
                raise CountsError(f"{name}: refused with {error}, expected the text {REFUSAL!r}") from error
            continue
        raise CountsError(f"{name}: the builder accepted a manifest it must refuse")
    return len(MALFORMED)


def check_all() -> int:
    """The declarations, then the builder function on every manifest. Returns how many cases held."""
    return check_facts() + check_function() + refusals()


def controls(which: tuple[facts.Fact, ...] = FACTS) -> int:
    """Each declaration removed in turn is refused by name, and the checks of the function refuse a function that is wrong."""
    try:
        refused = facts.controls(which)
    except facts.FactsError as error:
        raise CountsError(str(error)) from error
    for label, wrong, check in (
        ("a function that exports nothing", lambda manifest: {}, check_function),
        ("a function that accepts every manifest", lambda manifest: {"SLIME_ZENOH_HOLDERS": "4", "SLIME_ZENOH_ROWS": "6"}, refusals),
    ):
        try:
            check(wrong)
        except CountsError:
            continue
        raise CountsError(f"{label}: the exam accepted it")
    return refused + 2


def item_pins() -> tuple[int, int]:
    """The case and control counts the item's acceptance fixes for this target, or (0, 0) when the item is not in `.tasks/items`."""
    if not ITEM.is_file():
        return 0, 0
    block = re.search(r'h\.observedWhere "zenoh_service_counts_check" \{(.*?)\};', ITEM.read_text(encoding="utf-8"), re.S)
    if block is None:
        return 0, 0
    cases = re.search(r'h\.count "casesObserved" (\d+)', block.group(1))
    refused = re.search(r'h\.count "negativeControlsRefused" (\d+)', block.group(1))
    return (int(cases.group(1)) if cases else 0, int(refused.group(1)) if refused else 0)
