#!/usr/bin/env python3

"""CP14 scenario-identity gate.

A *scenario* is one composition built with declared parameters that change
generation bytes. Before CP14 the three such parameters reached the generation
builder as ambient environment variables set from `build-sel4.py`'s
`VARIANT_GENERATION_DELTAS`: `SLIME_GENERATION_NUMBER`,
`SLIME_FABRIC_LIMIT_OVERRIDE`, and `SLIME_FABRIC_QOS_OVERRIDE`. Bytes changed
by an input absent from the build key mean the key describes a different build
than the one that ran, and two scenarios over one composition computed one
identity.

This gate asserts they are now closure data:

1. the contract's admitted parameter vocabulary is exactly the three, so a
   fourth ambient knob cannot appear without a contract change;
2. the resolver refuses a closure naming a parameter outside that set;
3. every scenario closure resolves, and a scenario over a base composition
   computes a different identity than the base and than every other scenario;
4. each scenario's declared parameters change exactly the manifest fields they
   name and nothing else, measured field by field against the base;
5. a parameter naming an undeclared limit, route, participant, or field is
   refused rather than silently creating one, and a non-positive generation
   number is refused;
6. no closure carries a parameter its base composition cannot satisfy — the
   applied manifest is built, so a malformed value fails here rather than at
   image-build time.
"""

from __future__ import annotations
import sys as _sys
from pathlib import Path as _Path

_sys.path.insert(0, str(_Path(__file__).resolve().parents[1] / "lib"))

import copy
import hashlib
import importlib.util
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import system_image_closure_contract as CONTRACT
from harness import ROOT
from system_image_closure import (
    ResolutionCache,
    SystemImageClosureError,
    compile_closure,
    compile_negative_case,
    RESOLVED_ROOT,
    negative_case_paths,
    resolve_closure,
    resolve_source,
    source_names,
)
from system_spec import prefetch_systems, system_paths

# Every committed closure source, resolved in this checkout into a directory of its own, so a resolved
# closure another run left behind cannot join the corpus this checker reads.
CLOSURE_ROOT = RESOLVED_ROOT / "scenario-check"
# Shared by every resolution of a *committed* closure: this checker writes only
# into temporary directories, so the trees those closures name never change
# while it runs. A control that resolves a closure it wrote does not use it.
READS = ResolutionCache()
shutil.rmtree(CLOSURE_ROOT, ignore_errors=True)
for _name in source_names():
    resolve_source(_name, output_root=CLOSURE_ROOT, cache=READS)

GENERATOR = ROOT / "scripts" / "generate" / "generate-system-image-closures.py"
BUILDER_SCRIPT = ROOT / "scripts" / "build" / "build-system-image.py"

# The scenario whose bytes the expensive arm proves. `sel4-stream-death` is the
# smallest closure carrying a build profile, so the arm is a real end-to-end
# comparison rather than a sampled one.
BYTE_ARM = "sel4-stream-death"

# The root-role closure whose bytes the expensive arm proves.
ROOT_ROLE_ARM = "sel4-channel-fixture"

# The negative case whose build the expensive arm proves.
NEGATIVE_ARM = "sel4-b40-missing"

# The three parameters CP14 names, and the two counts of the Zenoh service that a later contract change adds. The exam reads which
# set the contract admits, so it holds before and after that change, and it refuses any set between or beside them.
BASE_PARAMETERS = ("generationNumber", "fabricLimitOverride", "fabricQosOverride")
COUNT_PARAMETERS = ("zenohHolders", "zenohRows")
EXPECTED_PARAMETERS = BASE_PARAMETERS + (
    COUNT_PARAMETERS if "zenohHolders" in tuple(CONTRACT.BUILD_PARAMETERS) else ()
)


def fail(message: str) -> None:
    raise SystemExit(f"system image scenario check: {message}")


def load_builder():
    spec = importlib.util.spec_from_file_location(
        "scenario_image_builder", ROOT / "scripts" / "build" / "build-system-image.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


BUILDER = load_builder()


def load_generator():
    spec = importlib.util.spec_from_file_location("scenario_closure_generator", GENERATOR)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


GENERATOR_MODULE = load_generator()


def flatten(value: object, prefix: str = "") -> dict[str, object]:
    out: dict[str, object] = {}
    if isinstance(value, dict):
        for key, item in value.items():
            out.update(flatten(item, f"{prefix}.{key}"))
    elif isinstance(value, list):
        for index, item in enumerate(value):
            out.update(flatten(item, f"{prefix}[{index}]"))
    else:
        out[prefix] = value
    return out


def applied(resolved) -> dict:
    return BUILDER.apply_parameters(copy.deepcopy(resolved.manifest), resolved.build_parameters)


def check_vocabulary() -> None:
    """The admitted set is exactly the three parameters CP14 names and the two counts of the Zenoh service."""
    if tuple(CONTRACT.BUILD_PARAMETERS) not in (BASE_PARAMETERS, BASE_PARAMETERS + COUNT_PARAMETERS):
        fail(
            "the closure contract admits build parameters "
            f"{tuple(CONTRACT.BUILD_PARAMETERS)}; expected {BASE_PARAMETERS} or {BASE_PARAMETERS + COUNT_PARAMETERS}"
        )


def check_unknown_parameter_refused() -> None:
    """A closure naming a parameter outside the admitted set is refused."""
    base = compile_closure(CLOSURE_ROOT / "sel4-traffic.zti")
    value = copy.deepcopy(base.value)
    value["buildParameters"] = [{"name": "slimeAmbientKnob", "value": "1"}]
    with tempfile.TemporaryDirectory(prefix="slime-scenario-") as scope:
        path = Path(scope) / "sel4-traffic.zti"
        path.write_text(GENERATOR_MODULE.render(value) + "\n", encoding="utf-8")
        try:
            compile_closure(path)
        except SystemImageClosureError as error:
            if "does not admit" not in str(error):
                fail(f"wrong refusal for an unadmitted parameter: {error}")
            return
    fail("a closure naming an unadmitted build parameter was accepted")


def check_profile_vocabulary() -> None:
    """The profile vocabulary is closed, and a same-knob conflict is refused."""
    expected = (
        "default",
        "proxyEarlyExit",
        "streamEarlyExit",
        "generationCmdBadClosure",
        "generationCmdBadRelease",
        "bootSelectionFail",
        "recoveryImage",
        "networkFaultInFlight",
        "networkDriverResetInFlight",
    )
    if tuple(CONTRACT.BUILD_PROFILES) != expected:
        fail(
            f"the closure contract admits build profiles {tuple(CONTRACT.BUILD_PROFILES)}; "
            f"expected {expected}"
        )
    # Every non-default profile maps to a knob the builder knows.
    unmapped = sorted(
        profile
        for profile in CONTRACT.BUILD_PROFILES
        if profile != CONTRACT.BUILD_PROFILE_DEFAULT and profile not in BUILDER.PROFILE_KNOBS
    )
    if unmapped:
        fail(f"build profile(s) {unmapped} map to no compile-time knob")
    network_fault = BUILDER.profile_environment(
        {"network-service": CONTRACT.BUILD_PROFILE_NETWORK_FAULT_IN_FLIGHT}
    )
    if network_fault != {"SLIME_NETWORK_FAULT_IN_FLIGHT": "1"}:
        fail(f"network fault profile did not select its exact compile-time knob: {network_fault}")
    network_reset = BUILDER.profile_environment(
        {"network-service": CONTRACT.BUILD_PROFILE_NETWORK_DRIVER_RESET_IN_FLIGHT}
    )
    if network_reset != {"SLIME_NETWORK_DRIVER_RESET_IN_FLIGHT": "1"}:
        fail(f"network reset profile did not select its exact compile-time knob: {network_reset}")
    if BUILDER.profile_environment({"network-service": CONTRACT.BUILD_PROFILE_DEFAULT}):
        fail("default network service profile enabled a scenario knob")
    # Distinct knobs coexist; the same knob at two values is refused.
    both = BUILDER.profile_environment(
        {"a": CONTRACT.BUILD_PROFILE_PROXY_EARLY_EXIT, "b": CONTRACT.BUILD_PROFILE_STREAM_EARLY_EXIT}
    )
    if len(both) != 2:
        fail(f"two distinct scenario knobs did not coexist: {both}")
    try:
        BUILDER.profile_environment(
            {
                "a": CONTRACT.BUILD_PROFILE_GENERATION_CMD_BAD_CLOSURE,
                "b": CONTRACT.BUILD_PROFILE_GENERATION_CMD_BAD_RELEASE,
            }
        )
    except SystemExit as error:
        if "one value per build" not in str(error):
            fail(f"wrong refusal for a same-knob profile conflict: {error}")
    else:
        fail("two profiles setting one knob to different values were accepted")


def check_unknown_profile_refused() -> None:
    """A closure naming a profile outside the admitted set is refused."""
    base = compile_closure(CLOSURE_ROOT / "sel4-traffic.zti")
    value = copy.deepcopy(base.value)
    value["implementations"][0]["buildProfile"] = "ambientScenario"
    with tempfile.TemporaryDirectory(prefix="slime-profile-") as scope:
        path = Path(scope) / "sel4-traffic.zti"
        path.write_text(GENERATOR_MODULE.render(value) + "\n", encoding="utf-8")
        try:
            compile_closure(path)
        except SystemImageClosureError as error:
            if "unknown profile" not in str(error):
                fail(f"wrong refusal for an unadmitted profile: {error}")
            return
    fail("a closure naming an unadmitted build profile was accepted")


def check_root_roles() -> int:
    """Root roles are closed, platform-qualified, and change root-side bytes.

    A root role is a distinct build over the same composition: the selector
    carries no embedded generation, fixture and unwind roles change root
    behavior, and private-memory roles compile bounded failure probes into the
    root and its embedded fixture. Each role has its own closure identity.
    """
    expected = (
        "embedded-generation",
        "boot-selector",
        "root-fixture",
        "reclamation-unwind",
        "private-memory-fail-second-allocation",
        "private-memory-fail-large-map",
        "private-memory-stress",
        "cspace-expanded",
        "metadata-lifecycle",
        "bootstrap-boundaries",
        "private-memory-elastic",
        "private-memory-fragmentation",
        "private-memory-rollback",
        "private-memory-conservation",
    )
    if tuple(CONTRACT.ROOT_ROLES) != expected:
        fail(f"the contract admits root roles {tuple(CONTRACT.ROOT_ROLES)}; expected {expected}")
    if tuple(CONTRACT.ROOT_PARAMETERS) != ("qemuKeyboard", "duoTestTerminator"):
        fail(f"unexpected root parameters {tuple(CONTRACT.ROOT_PARAMETERS)}")

    base = compile_closure(CLOSURE_ROOT / "sel4-channel.zti")
    for mutate, needle in (
        (lambda v: v["root"].__setitem__("role", "ambientRole"), "unknown role"),
        (lambda v: v["root"].__setitem__("parameters", ["ambientKnob"]), "does not admit"),
        # Platform qualification: the Duo terminator on a QEMU target compiles
        # an address the platform does not have, so it is refused up front.
        (
            lambda v: v["root"].__setitem__("parameters", ["duoTestTerminator"]),
            "requires platform",
        ),
    ):
        value = copy.deepcopy(base.value)
        mutate(value)
        with tempfile.TemporaryDirectory(prefix="slime-root-role-") as scope:
            path = Path(scope) / "sel4-channel.zti"
            path.write_text(GENERATOR_MODULE.render(value) + "\n", encoding="utf-8")
            try:
                resolve_closure(path)
            except SystemImageClosureError as error:
                if needle not in str(error):
                    fail(f"wrong refusal for a root-role mutation: {error}; wanted {needle!r}")
            else:
                fail(f"a closure with an invalid root role/parameter was accepted ({needle})")

    roles = GENERATOR_MODULE.ROOT_ROLE_CLOSURES
    if not roles:
        fail("no root-role closure is declared, so this arm asserts nothing")
    check_every_role_has_closure(roles)
    for name, (base_name, role, parameters) in sorted(roles.items()):
        path = CLOSURE_ROOT / f"{name}.zti"
        if not path.is_file():
            fail(f"{name}: declared a root-role closure but has none")
        resolved = resolve_closure(path, cache=READS)
        if resolved.root_role != role:
            fail(f"{name}: resolved root role {resolved.root_role!r} differs from {role!r}")
        if resolved.root_parameters != tuple(sorted(parameters)):
            fail(f"{name}: resolved root parameters differ from the declared")
        if resolved.compiled.identity == compile_closure(
            CLOSURE_ROOT / f"{base_name}.zti"
        ).identity:
            fail(f"{name}: root-role closure and its base share an identity")
    return len(roles)


def check_every_role_has_closure(roles: dict) -> None:
    """Every non-default contract role is built by some root-role closure, and no other."""
    mapped = {role for _base, role, _parameters in roles.values()}
    admitted = set(CONTRACT.ROOT_ROLES) - {CONTRACT.ROOT_ROLE_EMBEDDED_GENERATION}
    if mapped != admitted:
        fail(
            f"root-role closures cover {sorted(mapped)}, but the contract admits "
            f"{sorted(admitted)}: missing {sorted(admitted - mapped)}, "
            f"unadmitted {sorted(mapped - admitted)}"
        )


def check_root_role_bytes(name: str) -> tuple[str, str]:
    """A role-only closure builds a different root, reproducibly, same generation."""
    base_name, _role, _parameters = GENERATOR_MODULE.ROOT_ROLE_CLOSURES[name]

    def build(closure_name: str, output: Path) -> dict:
        process = subprocess.run(
            [
                sys.executable,
                str(BUILDER_SCRIPT),
                str(CLOSURE_ROOT / f"{closure_name}.zti"),
                str(output),
            ],
            cwd=ROOT,
            check=False,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        )
        if process.returncode != 0:
            tail = "\n".join(process.stdout.strip().splitlines()[-12:])
            fail(f"{closure_name}: build failed:\n{tail}")
        return json.loads((output / "build-result.json").read_text(encoding="utf-8"))

    with tempfile.TemporaryDirectory(prefix=f"slime-root-bytes-{name}-") as scope:
        root = Path(scope)
        left = build(base_name, root / "base")
        right = build(name, root / "role")
        again = build(name, root / "again")
        if left["root"]["sha256"] == right["root"]["sha256"]:
            fail(f"{name}: the root role changed no root byte")
        if right["root"]["sha256"] != again["root"]["sha256"]:
            fail(f"{name}: the role's root ELF is not reproducible")
        # A root role changes the root, never the generation: the graph it
        # admits is its base's.
        if left["generation"]["sha256"] != right["generation"]["sha256"]:
            fail(f"{name}: a root role changed the generation, which it must not")
        if left["closureIdentity"] == right["closureIdentity"]:
            fail(f"{name}: base and role closure share a closure identity")
        return left["root"]["sha256"], right["root"]["sha256"]


def check_negative_cases() -> int:
    """Negative build cases are typed, closed, based on a real closure, and refused-shaped.

    A negative case is a valid base closure plus one child-CSpace mutation,
    expected to be refused. It is deliberately *not* a `SystemImageClosure`:
    a closure keys a build meant to boot, and giving these the same type would
    let a deliberately invalid root be presented as a product image. This
    asserts they compile, name distinct identities, cover the closed mutation
    set exactly once each, and reference a base closure that really exists.
    """
    paths = negative_case_paths()
    if not paths:
        fail("no negative build case is declared, so this arm asserts nothing")
    closure_names = {path.stem for path in CLOSURE_ROOT.glob("*.zti")}
    seen_mutations: dict[str, str] = {}
    identities: dict[str, str] = {}
    for path in paths:
        case = compile_negative_case(path)
        mutation = case.value["mutation"]
        if mutation in seen_mutations:
            fail(
                f"{path.stem} and {seen_mutations[mutation]} both declare mutation "
                f"{mutation!r}"
            )
        seen_mutations[mutation] = path.stem
        identity = case.identity.hex()
        if identity in identities:
            fail(f"{path.stem} and {identities[identity]} compute the same case identity")
        identities[identity] = path.stem
        base = case.value["baseClosure"]
        if base not in closure_names:
            fail(f"{path.stem}: base closure {base} names no closure")
        compile_closure(CLOSURE_ROOT / f"{base}.zti")
        if not case.value["expectedRefusal"]:
            fail(f"{path.stem}: declares no expected refusal, so failing proves nothing")
    missing = sorted(set(CONTRACT.MUTATIONS) - set(seen_mutations))
    if missing:
        fail(f"mutation(s) {missing} have no negative build case")
    # A case naming a mutation the contract does not admit, or a base closure
    # nobody has, is refused rather than silently skipped.
    template = compile_negative_case(paths[0]).value
    for mutate, needle in (
        (lambda v: v.__setitem__("mutation", "ambientMutation"), "not one this contract admits"),
        (lambda v: v.__setitem__("expectedRefusal", ""), "expected text"),
    ):
        value = copy.deepcopy(template)
        mutate(value)
        with tempfile.TemporaryDirectory(prefix="slime-negative-") as scope:
            bad = Path(scope) / f"{value['name']}.zti"
            bad.write_text(GENERATOR_MODULE.render(value) + "\n", encoding="utf-8")
            try:
                compile_negative_case(bad)
            except SystemImageClosureError as error:
                if needle not in str(error):
                    fail(f"wrong refusal for a malformed negative case: {error}")
            else:
                fail(f"a malformed negative case was accepted ({needle})")
    return len(paths)


def check_negative_build(name: str) -> str:
    """A negative build produces a distinct root and no product identity record.

    The arm that makes the type real: the mutation must change the root, and
    the build must refuse to emit the two artifacts every consumer reads as
    "this is a verified image" — `image.identity.json` and `build-result.json`.
    """
    case_path = ROOT / "contracts" / "system-image-closure" / "v2" / "negative" / f"{name}.zti"
    case = compile_negative_case(case_path)
    base_name = case.value["baseClosure"]
    if not (CLOSURE_ROOT / f"{base_name}.zti").is_file():
        fail(f"{name}: base closure {base_name} does not exist")

    def run(args: list[str], output: Path) -> None:
        process = subprocess.run(
            [sys.executable, str(BUILDER_SCRIPT), *args, str(output)],
            cwd=ROOT,
            check=False,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        )
        if process.returncode != 0:
            tail = "\n".join(process.stdout.strip().splitlines()[-12:])
            fail(f"{name}: build failed:\n{tail}")

    with tempfile.TemporaryDirectory(prefix=f"slime-negative-build-{name}-") as scope:
        root = Path(scope)
        run([str(CLOSURE_ROOT / f"{base_name}.zti")], root / "base")
        run(["--negative", str(case_path)], root / "negative")

        base_root = hashlib.sha256((root / "base" / "root.elf").read_bytes()).hexdigest()
        negative_root = hashlib.sha256((root / "negative" / "root.elf").read_bytes()).hexdigest()
        if base_root == negative_root:
            fail(f"{name}: the mutation changed no root byte")
        # No product identity, no build result, and the image is named for what
        # it is.
        for forbidden in ("image.identity.json", "build-result.json", "image.elf"):
            if (root / "negative" / forbidden).exists():
                fail(f"{name}: a negative build wrote {forbidden}, which claims a valid image")
        if not (root / "negative" / "negative-image.elf").is_file():
            fail(f"{name}: a negative build wrote no negative-image.elf for its gate to boot")
        recorded = (root / "negative" / "negative-case.identity").read_text(encoding="utf-8")
        if recorded.strip() != case.identity.hex():
            fail(f"{name}: the build recorded a different negative-case identity")
        return negative_root


def check_scenarios() -> int:
    """Every scenario resolves, differs from its base, and changes only what it names."""
    scenarios = GENERATOR_MODULE.SCENARIOS
    if not scenarios:
        fail("no scenario is declared, so this gate asserts nothing")
    identities: dict[str, str] = {}
    for name, (base_name, parameters, profiles) in sorted(scenarios.items()):
        scenario_path = CLOSURE_ROOT / f"{name}.zti"
        base_path = CLOSURE_ROOT / f"{base_name}.zti"
        if not scenario_path.is_file():
            fail(f"{name}: declared as a scenario but has no closure")
        if not base_path.is_file():
            fail(f"{name}: base composition {base_name} has no closure")
        scenario = resolve_closure(scenario_path, cache=READS)
        base = resolve_closure(base_path, cache=READS)
        if scenario.build_parameters != parameters:
            fail(
                f"{name}: resolved parameters {scenario.build_parameters} differ from the "
                f"declared {parameters}"
            )
        # The resolved build profiles are the declared ones, and every other
        # component stays `default`: a scenario names the components whose
        # bytes change, so a profile leaking onto an unnamed component would
        # make the closure identity a claim about the wrong ELFs.
        resolved_profiles = {
            component: profile
            for component, profile in scenario.build_profiles.items()
            if profile != CONTRACT.BUILD_PROFILE_DEFAULT
        }
        if resolved_profiles != profiles:
            fail(
                f"{name}: resolved build profiles {resolved_profiles} differ from the "
                f"declared {profiles}"
            )
        for component in sorted(profiles):
            if component not in base.build_profiles:
                fail(f"{name}: profile names {component!r}, which its base does not admit")
            if base.build_profiles[component] != CONTRACT.BUILD_PROFILE_DEFAULT:
                fail(f"{name}: base composition already carries a profile for {component!r}")
        # Two profiles setting one knob to different values cannot both be
        # honoured, so the builder refuses that rather than resolving it.
        BUILDER.profile_environment(scenario.build_profiles)
        if not parameters and not profiles:
            fail(f"{name}: a scenario with no parameters and no profiles is its base")
        scenario_identity = scenario.compiled.identity.hex()
        if scenario_identity == base.compiled.identity.hex():
            fail(f"{name}: scenario and base compute the same closure identity")
        if scenario_identity in identities.values():
            other = next(k for k, v in identities.items() if v == scenario_identity)
            fail(f"{name} and {other} compute the same closure identity")
        identities[name] = scenario_identity

        # The parameters change exactly the fields they name.
        left = flatten(applied(base))
        right = flatten(applied(scenario))
        changed = sorted(key for key in set(left) | set(right) if left.get(key) != right.get(key))
        expected = set()
        for parameter, value in parameters.items():
            if parameter == CONTRACT.PARAMETER_GENERATION_NUMBER:
                expected.add(".generation")
            elif parameter == CONTRACT.PARAMETER_FABRIC_LIMIT_OVERRIDE:
                expected.add(f".fabricGraph.limits.{value.partition('=')[0]}")
            elif parameter == CONTRACT.PARAMETER_FABRIC_QOS_OVERRIDE:
                route, component, field, _ = value.split(":")
                graph = applied(base)["fabricGraph"]
                index = next(
                    (
                        (r_index, p_index)
                        for r_index, r in enumerate(graph["routes"])
                        if r["name"] == route
                        for p_index, p in enumerate(r["participants"])
                        if p["component"] == component
                    ),
                    None,
                )
                if index is None:
                    fail(f"{name}: QoS override names no participant in the base graph")
                expected.add(
                    f".fabricGraph.routes[{index[0]}].participants[{index[1]}].{field}"
                )
        if set(changed) != expected:
            fail(
                f"{name}: declared parameters changed {changed}, expected exactly "
                f"{sorted(expected)}"
            )
    return len(scenarios)


def check_malformed_refused() -> None:
    """A parameter naming something undeclared is refused, not silently created."""
    base = resolve_closure(CLOSURE_ROOT / "sel4-traffic.zti", cache=READS)
    for parameters, needle in (
        ({CONTRACT.PARAMETER_FABRIC_LIMIT_OVERRIDE: "notALimit=2"}, "undeclared limit"),
        ({CONTRACT.PARAMETER_FABRIC_LIMIT_OVERRIDE: "inFlightOperations=0"}, "positive integer"),
        ({CONTRACT.PARAMETER_FABRIC_LIMIT_OVERRIDE: "inFlightOperations"}, "<limit>=<value>"),
        ({CONTRACT.PARAMETER_GENERATION_NUMBER: "0"}, "positive integer"),
        ({CONTRACT.PARAMETER_GENERATION_NUMBER: "-3"}, "positive integer"),
        ({CONTRACT.PARAMETER_FABRIC_QOS_OVERRIDE: "nope:x:y:z"}, "undeclared route"),
        ({CONTRACT.PARAMETER_FABRIC_QOS_OVERRIDE: "telemetry:nobody:reliability:x"}, "unique participant"),
        ({CONTRACT.PARAMETER_FABRIC_QOS_OVERRIDE: "a:b:c"}, "<route>:<component>:<field>:<value>"),
        # A count of the Zenoh service is a positive integer. The builder refuses a value that is not one, whether it admits the
        # name as a count or, before it does, refuses the name itself. A builder that accepts the value fails here.
        *(
            ({name: value}, ("positive integer", "not an admitted build parameter"))
            for name, value in (
                ("zenohHolders", "0"),
                ("zenohHolders", "four"),
                ("zenohRows", "0"),
                ("zenohRows", "-6"),
            )
        ),
    ):
        needles = needle if isinstance(needle, tuple) else (needle,)
        try:
            BUILDER.apply_parameters(copy.deepcopy(base.manifest), parameters)
        except SystemExit as error:
            if not any(wanted in str(error) for wanted in needles):
                fail(f"{parameters}: wrong refusal {error}; expected one of {needles!r}")
            continue
        fail(f"{parameters}: a malformed build parameter was accepted")


def check_every_closure_applies() -> int:
    """Every closure's parameters apply to its own manifest without refusal."""
    count = 0
    prefetch_systems(system_paths())
    for path in sorted(CLOSURE_ROOT.glob("*.zti")):
        resolved = resolve_closure(path, cache=READS)
        try:
            applied(resolved)
        except SystemExit as error:
            fail(f"{path.stem}: declared parameters do not apply to its own manifest: {error}")
        count += 1
    return count


def check_profile_bytes(name: str) -> tuple[str, str]:
    """A scenario profile changes the ELF it names, reproducibly, and nothing else.

    The expensive arm, and the one that makes the rest more than bookkeeping:
    a profile that were merely recorded in the identity while changing no bytes
    would satisfy every assertion above. This builds the base and the scenario
    and compares the actual component ELFs.
    """
    base_name, _parameters, profiles = GENERATOR_MODULE.SCENARIOS[name]
    if not profiles:
        fail(f"{name}: selected for the byte arm but declares no build profile")
    component = sorted(profiles)[0]

    def build(closure_name: str, output: Path) -> Path:
        process = subprocess.run(
            [sys.executable, str(BUILDER_SCRIPT), str(CLOSURE_ROOT / f"{closure_name}.zti"), str(output)],
            cwd=ROOT,
            check=False,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        )
        if process.returncode != 0:
            tail = "\n".join(process.stdout.strip().splitlines()[-12:])
            fail(f"{closure_name}: build failed:\n{tail}")
        return output

    def digests(closure_name: str, output: Path, executables: list[str]) -> dict[str, str]:
        """Digest each named component ELF from the build that just ran.

        Components build into the repository's canonical component target
        directory rather than under `output`, because Cargo records the target
        directory in panic-location strings and only the canonical path is
        normalized by `--remap-path-prefix`.

        That directory is keyed by composition, not by build profile: CP3
        established the name reaches the shipped ELF's symbols, so a
        per-profile directory would move every component's bytes and make a
        scenario appear to change components it does not name. Two closures
        over one composition therefore share the directory and overwrite each
        other, which is why this is called immediately after each build rather
        than once at the end.
        """
        resolved = resolve_closure(CLOSURE_ROOT / f"{closure_name}.zti")
        result = json.loads((output / "build-result.json").read_text(encoding="utf-8"))
        directory = (
            ROOT
            / "target"
            / "components"
            / result["targetProfile"]
            / f"{resolved.system.name}-{resolved.manifest['generation']}"
        )
        found: dict[str, str] = {}
        for executable in executables:
            hits = sorted(directory.glob(f"**/release/{executable}.elf"))
            if not hits:
                fail(f"{closure_name}: built no {executable}.elf under {directory}")
            found[executable] = hashlib.sha256(hits[0].read_bytes()).hexdigest()
        return found

    # Which components to digest: the scenario's own component, plus up to
    # three the scenario does not name, to prove the knob did not leak.
    profiles = resolve_closure(CLOSURE_ROOT / f"{name}.zti").build_profiles
    untouched = sorted(
        entry
        for entry, profile in profiles.items()
        if profile == CONTRACT.BUILD_PROFILE_DEFAULT
    )[:3]
    wanted = [component, *untouched]

    with tempfile.TemporaryDirectory(prefix=f"slime-profile-bytes-{name}-") as scope:
        root = Path(scope)
        # Digested immediately after each build: the three builds share one
        # component target directory, so a later build overwrites an earlier
        # one's ELFs.
        base = build(base_name, root / "base")
        base_digests = digests(base_name, base, wanted)
        scenario = build(name, root / "scenario")
        scenario_digests = digests(name, scenario, wanted)
        again = build(name, root / "again")
        again_digests = digests(name, again, wanted)

        base_elf = base_digests[component]
        scenario_elf = scenario_digests[component]
        if base_elf == scenario_elf:
            fail(f"{name}: the {component} profile changed no ELF byte")
        if scenario_elf != again_digests[component]:
            fail(f"{name}: the scenario {component} ELF is not reproducible")

        # A component the profile does not name is byte-identical, so the knob
        # did not leak across the graph.
        for entry in untouched:
            if base_digests[entry] != scenario_digests[entry]:
                fail(f"{name}: {entry} changed although no profile names it")

        left = json.loads((base / "build-result.json").read_text(encoding="utf-8"))
        right = json.loads((scenario / "build-result.json").read_text(encoding="utf-8"))
        if left["image"]["sha256"] == right["image"]["sha256"]:
            fail(f"{name}: base and scenario produced the same image")
        if left["closureIdentity"] == right["closureIdentity"]:
            fail(f"{name}: base and scenario share a closure identity")
        return base_elf, scenario_elf


check_vocabulary()
check_profile_vocabulary()
check_unknown_parameter_refused()
check_unknown_profile_refused()
scenario_count = check_scenarios()
check_malformed_refused()
closure_count = check_every_closure_applies()
base_elf, scenario_elf = check_profile_bytes(BYTE_ARM)
role_count = check_root_roles()
base_root, role_root = check_root_role_bytes(ROOT_ROLE_ARM)
negative_count = check_negative_cases()
negative_root = check_negative_build(NEGATIVE_ARM)

print(
    f"system image scenario check: the closure contract admits exactly "
    f"{len(EXPECTED_PARAMETERS)} build parameters and refuses any other; "
    f"{scenario_count} scenario closure(s) resolve with identities distinct from their base "
    f"and from each other, changing exactly the manifest fields they name; "
    f"{8 + 4} malformed parameters refused; the {len(CONTRACT.BUILD_PROFILES)}-name build-profile "
    "vocabulary is closed with a same-knob conflict and an unadmitted profile both refused; "
    f"all {closure_count} closures' parameters apply to their own manifests; and "
    f"{BYTE_ARM}'s profile moved its component ELF from {base_elf[:12]} to "
    f"{scenario_elf[:12]} reproducibly, leaving unnamed components and the base image "
    f"byte-identical; the {len(CONTRACT.ROOT_ROLES)}-name root-role vocabulary is closed "
    "with an unadmitted role, "
    f"an unadmitted parameter, and a wrong-platform parameter all refused, {role_count} "
    f"root-role closure(s) resolving distinctly from their bases, and {ROOT_ROLE_ARM} moving "
    f"root.elf from {base_root[:12]} to {role_root[:12]} reproducibly with its generation "
    "unchanged; and "
    f"{negative_count} negative build case(s) cover the closed mutation set over real base "
    f"closures with malformed cases refused, {NEGATIVE_ARM} producing a distinct root "
    f"{negative_root[:12]} and no image-identity or build-result record"
)
