"""Judge that the closure contract admits the two counts of the Zenoh service as build parameters.

`zenoh-service-counts` adds `zenohHolders` and `zenohRows` to the version 2 closure contract. The scenario exam
(`check-system-image-scenario.py`) accepts the contract with or without them, so it holds before and after the change and
cannot tell the two apart. This module is the strict half. The files hold declarations that no transcript shows, so they are
read as facts, as in `zenoh_heap_wiring_exam`. It fails on the contract as it was and passes only once the schema names both
parameters, the generator lists and names them, and the generated bindings carry the five-name tuple and the two constants.

A fact shows that a declaration exists and not what the builder does with it: the scenario exam refuses a malformed count, and
the builder and `main.rs` of later pull requests show the rest. The judge is trusted only after it refuses a file set without
each declaration.
"""

from __future__ import annotations

import re

import zenoh_facts as facts
from harness import ROOT

SCHEMA = "contracts/system-image-closure/v2/schema.zt"
GENERATOR = "contracts/system-image-closure/v2/gen_python.zt"
BINDING = "scripts/lib/system_image_closure_contract.py"
ITEM = ROOT / ".tasks" / "items" / "zenoh-service-counts.zt"

SCHEMA_FACTS: tuple[facts.Fact, ...] = (
    ("schema-holders", SCHEMA, r'^parameterZenohHolders :: Text = "zenohHolders";$', 'parameterZenohHolders :: Text = "zenohHolders";'),
    ("schema-rows", SCHEMA, r'^parameterZenohRows :: Text = "zenohRows";$', 'parameterZenohRows :: Text = "zenohRows";'),
    ("schema-admits-holders", SCHEMA, r"^  parameterZenohHolders =;$", "  parameterZenohHolders =;"),
    ("schema-admits-rows", SCHEMA, r"^  parameterZenohRows =;$", "  parameterZenohRows =;"),
    ("generator-lists-holders", GENERATOR, r"^    schema\.parameterZenohHolders;$", "    schema.parameterZenohHolders;"),
    ("generator-lists-rows", GENERATOR, r"^    schema\.parameterZenohRows;$", "    schema.parameterZenohRows;"),
    ("generator-names-holders", GENERATOR, r'^  text "PARAMETER_ZENOH_HOLDERS" schema\.parameterZenohHolders;$',
     '  text "PARAMETER_ZENOH_HOLDERS" schema.parameterZenohHolders;'),
    ("generator-names-rows", GENERATOR, r'^  text "PARAMETER_ZENOH_ROWS" schema\.parameterZenohRows;$',
     '  text "PARAMETER_ZENOH_ROWS" schema.parameterZenohRows;'),
)
# The generated bindings are a grader, so they land in their own planning pull request, under their own item, before the schema.
BINDING_FACTS: tuple[facts.Fact, ...] = (
    ("binding-tuple", BINDING,
     r'^BUILD_PARAMETERS = \("generationNumber", "fabricLimitOverride", "fabricQosOverride", "zenohHolders", "zenohRows", \)$',
     'BUILD_PARAMETERS = ("generationNumber", "fabricLimitOverride", "fabricQosOverride", "zenohHolders", "zenohRows", )'),
    ("binding-holders", BINDING, r'^PARAMETER_ZENOH_HOLDERS = "zenohHolders"$', 'PARAMETER_ZENOH_HOLDERS = "zenohHolders"'),
    ("binding-rows", BINDING, r'^PARAMETER_ZENOH_ROWS = "zenohRows"$', 'PARAMETER_ZENOH_ROWS = "zenohRows"'),
)

# `zenoh_service_counts_check` judges the schema and its generator, and `zenoh_service_counts_binding_check` judges the generated
# binding, which is a grader and so lands in its own pull request. Each is strict: it fails on the files as they were.
FACTS: tuple[facts.Fact, ...] = SCHEMA_FACTS
CASES = len(FACTS)
BINDING_CASES = len(BINDING_FACTS)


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


def controls(which: tuple[facts.Fact, ...] = FACTS) -> int:
    """Each declaration removed in turn is refused by name."""
    try:
        return facts.controls(which)
    except facts.FactsError as error:
        raise CountsError(str(error)) from error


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
