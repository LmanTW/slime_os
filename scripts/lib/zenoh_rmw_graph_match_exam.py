"""Judge the publisher-subscription match of the rmw graph from what the Rust test prints.

The rule is rmw_zenoh_cpp 0.6.10's, tag `0.6.10`, commit c49176dc15edfcb1f176f7bfb14cf71469cfd341:

* `src/detail/graph_cache.cpp` lines 821-852, `publisher_count_matched_subscriptions`, and lines 855-886,
  `subscription_count_matched_publishers`. Each looks up the entity's topic name, then its type name, and adds the
  entities of the other kind in that bucket whose QoS `rmw_qos_profile_check_compatible` does not report as an error.
  Neither compares the type hash, the enclave, the namespace, the node or the Zenoh ID. The publisher's count calls
  the check with the publisher's QoS first. The subscription's count calls it with the subscription's QoS first.
* `src/rmw_qos.cpp` lines 55-92, the `rmw_qos_profile_check_compatible` of rmw_zenoh_cpp. Its comment reads "In Zenoh,
  there are no QoS incompatibilities". It reports a warning when the first profile's durability is transient local
  and the second's is volatile, and OK for every other pair. It reads no other field. It never reports an error.

So a publisher and a subscription match when they name one topic and one type, whatever their QoS. The ROS 2 rule of
`rmw_dds_common` `qos_profile_check_compatible` is stricter, and rmw_zenoh_cpp does not use it. `docs/plans/
ros2-wire-compatibility.md` R1 says "requested/offered matching", which is the stricter reading.

The Rust test in `zenoh_rmw_graph::match_tests` takes each scenario from `ZENOH_RMW_GRAPH_MATCH_OPS`, one operation to a
line, declares and withdraws the tokens in a `Graph`, asks it for the counts, and prints one `[zenoh-exam] graphmatch ...`
line for each operation. This module builds the scenarios, hands them over, and builds the whole transcript from its own
reference, which reads no Rust. The Rust must print that transcript, line for line. Like the other judges, this one is
trusted only after it refuses a transcript built with a stricter or a looser rule.

Not covered: a live `ros2` run. Two probes of a stock `rclpy` pair through `rmw_zenohd` disagreed with each other and
with the source, and are not evidence. The counts of a live run are an unresolved limit.
"""

from __future__ import annotations

import dataclasses
import re
from collections.abc import Callable

import zenoh_rmw_graph as graph
from harness import ROOT

ITEM = ROOT / ".tasks" / "items" / "zenoh-rmw-graph-match.zt"

KIND = "graphmatch"
DOMAIN = 0
CAPACITY = 16
ZID = "7abf42d448a5a4fdeb112b7a1f051072"
OTHER_ZID = "51a0b0c0d0e0f01122334455667788aa"
HASH = "RIHS01_df668c740482bbd48fb39d76a70dfd4bd59db1288021743503259e948f6b1a18"
OTHER_HASH = "RIHS01_0000000000000000000000000000000000000000000000000000000000000000"
STRING = "std_msgs::msg::dds_::String_"
INT32 = "std_msgs::msg::dds_::Int32_"

# rmw 7.8.3 rmw/types.h: reliable 1, best effort 2; transient local 1, volatile 2; keep-last 1, keep-all 2;
# automatic 1, manual by topic 3.
RELIABLE, BEST_EFFORT = 1, 2
TRANSIENT_LOCAL, VOLATILE = 1, 2
KEEP_ALL = 2
MANUAL_BY_TOPIC = 3


class GraphMatchExamError(Exception):
    pass


def _need(condition: bool, message: str) -> None:
    if not condition:
        raise GraphMatchExamError(message)


def qos(**changes: object) -> graph.Qos:
    return dataclasses.replace(graph.DEFAULT_QOS, **changes)  # type: ignore[arg-type]


def entity(kind: str, ident: int, topic: str, *, type_name: str = STRING, type_hash: str = HASH, level: graph.Qos | None = None, zid: str = ZID, node: str = "n", enclave: str = "%", namespace: str = "%") -> graph.Entity:
    return graph.Entity(DOMAIN, zid, 0, ident, kind, enclave, namespace, node, topic, type_name, type_hash, level or graph.DEFAULT_QOS)


# ------------------------------------------------------------------------------------------------- the reference


@dataclasses.dataclass(frozen=True)
class Rule:
    """One reading of the match. `UPSTREAM` is rmw_zenoh_cpp 0.6.10's. The others are the controls' wrong readings."""

    name: str
    compatibility: Callable[[graph.Qos, graph.Qos], str]
    compare_type: bool = True
    compare_hash: bool = False
    count_services: bool = False
    compare_namespace: bool = False
    compare_enclave: bool = False


def upstream_compatibility(first: graph.Qos, second: graph.Qos) -> str:
    """`rmw_qos_profile_check_compatible` of rmw_zenoh_cpp 0.6.10 `rmw_qos.cpp`: a warning or OK, never an error."""
    if first.durability == TRANSIENT_LOCAL and second.durability == VOLATILE:
        return "warning"
    return "ok"


def dds_common_compatibility(first: graph.Qos, second: graph.Qos) -> str:
    """The ROS 2 rule of rmw_dds_common 5.0.0 `qos.cpp`, for the first four errors it reports. First is the publisher's."""
    if first.reliability == BEST_EFFORT and second.reliability == RELIABLE:
        return "error"
    if first.durability == VOLATILE and second.durability == TRANSIENT_LOCAL:
        return "error"
    if first.deadline == graph.INFINITE and second.deadline != graph.INFINITE:
        return "error"
    if first.liveliness == 1 and second.liveliness == MANUAL_BY_TOPIC:
        return "error"
    return "ok" if upstream_compatibility(first, second) == "ok" else "warning"


def only(field: str, pair: tuple[int, int]) -> Callable[[graph.Qos, graph.Qos], str]:
    def check(first: graph.Qos, second: graph.Qos) -> str:
        return "error" if (getattr(first, field), getattr(second, field)) == pair else upstream_compatibility(first, second)

    return check


def warning_is_error(first: graph.Qos, second: graph.Qos) -> str:
    return "error" if upstream_compatibility(first, second) == "warning" else "ok"


UPSTREAM = Rule("upstream", upstream_compatibility)
WRONG_RULES = (
    Rule("dds-common-rule", dds_common_compatibility),
    Rule("reliability-excludes", only("reliability", (BEST_EFFORT, RELIABLE))),
    Rule("durability-excludes", only("durability", (VOLATILE, TRANSIENT_LOCAL))),
    Rule("warning-excludes", warning_is_error),
    Rule("type-ignored", upstream_compatibility, compare_type=False),
    Rule("hash-compared", upstream_compatibility, compare_hash=True),
    Rule("services-counted", upstream_compatibility, count_services=True),
    Rule("namespace-compared", upstream_compatibility, compare_namespace=True),
    Rule("enclave-compared", upstream_compatibility, compare_enclave=True),
)


def count(rule: Rule, held: list[graph.Entity], asker: graph.Entity, direction: str) -> int:
    """`pubs` asks a subscription for its publishers, `subs` asks a publisher for its subscriptions."""
    own, other = ("MS", "MP") if direction == "pubs" else ("MP", "MS")
    if asker.kind != own:
        return 0
    others = {other, *(("SC",) if other == "MP" else ("SS",))} if rule.count_services else {other}
    total = 0
    for held_entity in held:
        if held_entity.kind not in others or held_entity.topic != asker.topic:
            continue
        if rule.compare_type and held_entity.type_name != asker.type_name:
            continue
        if rule.compare_namespace and held_entity.namespace != asker.namespace:
            continue
        if rule.compare_enclave and held_entity.enclave != asker.enclave:
            continue
        if rule.compare_hash and held_entity.type_hash != asker.type_hash:
            continue
        assert asker.qos is not None and held_entity.qos is not None
        if rule.compatibility(asker.qos, held_entity.qos) != "error":
            total += 1
    return total


# --------------------------------------------------------------------------------------------------- the scenarios

# An operation is (scenario, op, label, payload): `declare` and `withdraw` carry an entity, `ask-pubs` and `ask-subs` an
# entity, and `compat` a pair of QoS. A scenario ends with an `ok` line.
Op = tuple[str, str, str, object]


def scenarios() -> list[Op]:
    ops: list[Op] = []

    def declare(scenario: str, label: str, value: graph.Entity) -> None:
        ops.append((scenario, "declare", label, value))

    def ask(scenario: str, label: str, value: graph.Entity) -> None:
        ops.append((scenario, "ask-subs" if value.kind == "MP" else "ask-pubs", label, value))

    def both(scenario: str, publisher: graph.Entity, subscription: graph.Entity) -> None:
        declare(scenario, "pub", publisher)
        declare(scenario, "sub", subscription)
        ask(scenario, "pub", publisher)
        ask(scenario, "sub", subscription)

    chatter = "%chatter"
    both("same-topic-and-type", entity("MP", 1, chatter), entity("MS", 2, chatter))
    both("other-topic", entity("MP", 1, chatter), entity("MS", 2, "%other"))
    both("other-type", entity("MP", 1, chatter), entity("MS", 2, chatter, type_name=INT32))
    both("other-type-hash", entity("MP", 1, chatter), entity("MS", 2, chatter, type_hash=OTHER_HASH))
    both("other-session", entity("MP", 1, chatter), entity("MS", 2, chatter, zid=OTHER_ZID, node="m"))
    both("other-namespace", entity("MP", 1, chatter), entity("MS", 2, chatter, namespace="%robot"))
    both("other-enclave", entity("MP", 1, chatter), entity("MS", 2, chatter, enclave="%secure"))
    both("best-effort-publisher-reliable-subscription", entity("MP", 1, chatter, level=qos(reliability=BEST_EFFORT)), entity("MS", 2, chatter, level=qos(reliability=RELIABLE)))
    both("volatile-publisher-transient-local-subscription", entity("MP", 1, chatter, level=qos(durability=VOLATILE)), entity("MS", 2, chatter, level=qos(durability=TRANSIENT_LOCAL)))
    both("transient-local-publisher-volatile-subscription", entity("MP", 1, chatter, level=qos(durability=TRANSIENT_LOCAL)), entity("MS", 2, chatter, level=qos(durability=VOLATILE)))
    both("subscription-deadline-publisher-none", entity("MP", 1, chatter), entity("MS", 2, chatter, level=qos(deadline=(1, 0))))
    both("manual-subscription-automatic-publisher", entity("MP", 1, chatter), entity("MS", 2, chatter, level=qos(liveliness=MANUAL_BY_TOPIC)))
    both("keep-all-and-depths-differ", entity("MP", 1, chatter, level=qos(history=KEEP_ALL, depth=1)), entity("MS", 2, chatter, level=qos(depth=100)))
    both("lease-and-lifespan-differ", entity("MP", 1, chatter, level=qos(lifespan=(5, 0))), entity("MS", 2, chatter, level=qos(lease=(1, 0))))

    publishers = [entity("MP", 1, chatter), entity("MP", 2, chatter, level=qos(reliability=BEST_EFFORT))]
    subscriptions = [entity("MS", 3, chatter), entity("MS", 4, chatter, level=qos(durability=TRANSIENT_LOCAL)), entity("MS", 5, chatter, type_name=INT32)]
    for index, value in enumerate([*publishers, *subscriptions]):
        declare("two-publishers-and-three-subscriptions", f"e{index}", value)
    ask("two-publishers-and-three-subscriptions", "pub0", publishers[0])
    ask("two-publishers-and-three-subscriptions", "pub1", publishers[1])
    ask("two-publishers-and-three-subscriptions", "sub0", subscriptions[0])
    ask("two-publishers-and-three-subscriptions", "sub2", subscriptions[2])

    publisher, subscription = entity("MP", 1, chatter), entity("MS", 2, chatter)
    declare("a-withdrawn-subscription", "pub", publisher)
    declare("a-withdrawn-subscription", "sub", subscription)
    ask("a-withdrawn-subscription", "pub-before", publisher)
    ops.append(("a-withdrawn-subscription", "withdraw", "sub", subscription))
    ask("a-withdrawn-subscription", "pub-after", publisher)

    both("a-service-is-not-a-topic", entity("MP", 1, chatter), entity("MS", 2, chatter))
    declare("a-service-is-not-a-topic", "server", entity("SS", 3, chatter))
    declare("a-service-is-not-a-topic", "client", entity("SC", 4, chatter))
    ask("a-service-is-not-a-topic", "pub-with-services", entity("MP", 1, chatter))
    ask("a-service-is-not-a-topic", "sub-with-services", entity("MS", 2, chatter))

    default, other = graph.DEFAULT_QOS, graph.DEFAULT_QOS
    pairs = (
        ("defaults", default, other),
        ("transient-local-then-volatile", qos(durability=TRANSIENT_LOCAL), qos(durability=VOLATILE)),
        ("volatile-then-transient-local", qos(durability=VOLATILE), qos(durability=TRANSIENT_LOCAL)),
        ("best-effort-then-reliable", qos(reliability=BEST_EFFORT), qos(reliability=RELIABLE)),
        ("reliable-then-best-effort", qos(reliability=RELIABLE), qos(reliability=BEST_EFFORT)),
        ("deadline-then-none", qos(deadline=(1, 0)), default),
        ("none-then-deadline", default, qos(deadline=(1, 0))),
        ("automatic-then-manual", default, qos(liveliness=MANUAL_BY_TOPIC)),
        ("lease-then-none", qos(lease=(1, 0)), default),
        ("none-then-lease", default, qos(lease=(1, 0))),
        ("keep-all-then-keep-last", qos(history=KEEP_ALL, depth=1), qos(depth=100)),
        ("transient-local-and-other-fields", qos(durability=TRANSIENT_LOCAL, reliability=BEST_EFFORT, depth=3), qos(durability=VOLATILE, reliability=RELIABLE, deadline=(2, 0))),
    )
    for label, first, second in pairs:
        ops.append(("compat", "check", label, (first, second)))
    return ops


# ------------------------------------------------------------------------------------------- the hand-off and the lines


def hand_off() -> str:
    """The operations as the Rust test reads them: `<scenario> <op> <label> <key>`, or `compat check <label> <first> <second>`."""
    rows = []
    for scenario, op, label, payload in scenarios():
        if op == "check":
            first, second = payload  # type: ignore[misc]
            rows.append(f"{scenario} {op} {label} {graph.qos_to_keyexpr(first)} {graph.qos_to_keyexpr(second)}")
        else:
            rows.append(f"{scenario} {op} {label} {graph.build_token(payload)}")  # type: ignore[arg-type]
    return "\n".join(rows)


def lines_for(rule: Rule) -> list[str]:
    out: list[str] = []
    held: dict[str, list[graph.Entity]] = {}
    order: list[str] = []
    for scenario, op, label, payload in scenarios():
        if scenario not in order:
            if order and order[-1] != "compat":
                out.append(f"{KIND} ok {order[-1]}")
            order.append(scenario)
        live = held.setdefault(scenario, [])
        if op == "declare":
            entity_ = payload  # type: ignore[assignment]
            if entity_.sort_key() not in [item.sort_key() for item in live]:
                live.append(entity_)
            else:
                live[:] = [entity_ if item.sort_key() == entity_.sort_key() else item for item in live]
            out.append(f"{KIND} declare {scenario} {label} held={len(live)}")
        elif op == "withdraw":
            live[:] = [item for item in live if item.sort_key() != payload.sort_key()]  # type: ignore[attr-defined]
            out.append(f"{KIND} withdraw {scenario} {label} held={len(live)}")
        elif op in ("ask-subs", "ask-pubs"):
            direction = op.removeprefix("ask-")
            out.append(f"{KIND} {direction} {scenario} {label} {count(rule, live, payload, direction)}")  # type: ignore[arg-type]
        else:
            first, second = payload  # type: ignore[misc]
            out.append(f"{KIND} compat {label} {rule.compatibility(first, second)}")
    if order and order[-1] != "compat":
        out.append(f"{KIND} ok {order[-1]}")
    return out


def good_lines() -> list[str]:
    return lines_for(UPSTREAM)


LINE = re.compile(rf"^{KIND} (declare|withdraw|pubs|subs|compat|ok) ")


def judge(lines: list[str]) -> tuple[int, int]:
    """The printed transcript must equal the one built here, line for line. Returns (cases, refusals)."""
    wanted = good_lines()
    for line in lines:
        _need(LINE.match(line) is not None, f"{KIND}: a record that is not a graph match exam line: {line!r}")
        _need(line == line.strip() and "  " not in line, f"{KIND}: a line with stray spaces: {line!r}")
    missing = [line for line in wanted if line not in lines]
    extra = [line for line in lines if line not in wanted]
    _need(not missing, f"{KIND} lines missing: {[m[:90] for m in missing[:3]]}")
    _need(not extra, f"{KIND} lines the exam does not build: {[e[:90] for e in extra[:3]]}")
    _need(len(lines) == len(wanted), f"{KIND}: {len(lines)} lines, the exam builds {len(wanted)}; a line is repeated")
    _need(lines == wanted, f"{KIND}: the lines are not in the order the exam runs them")
    return len(wanted), 0


# ------------------------------------------------------------------------------------------------ the controls


def transcript_mutations() -> list[tuple[str, list[str]]]:
    good = good_lines()

    def swapped(first: int, second: int) -> list[str]:
        out = list(good)
        out[first], out[second] = out[second], out[first]
        return out

    out: list[tuple[str, list[str]]] = [
        ("an empty transcript", []),
        ("a line that is not a graph match exam line", [*good, "graphput ok router-data-1-whole"]),
        ("a line repeated", [*good, good[0]]),
        ("a line with a doubled space", [good[1].replace(" ", "  ", 1), good[0], *good[2:]]),
        ("a line with trailing space", [good[1] + " ", good[0], *good[2:]]),
        ("the first two lines swapped", swapped(0, 1)),
        ("the first and last lines swapped", swapped(0, len(good) - 1)),
    ]
    for index, line in enumerate(good):
        out.append((f"line {index} missing ({line[:48]})", [*good[:index], *good[index + 1 :]]))
    for index, line in enumerate(good):
        fields = line.split(" ")
        last = fields[-1]
        if line.split(" ")[1] in ("pubs", "subs", "declare", "withdraw"):
            digits = last.split("=")[-1]
            changed = str(int(digits) + 1)
            fields[-1] = last[: len(last) - len(digits)] + changed
        else:
            fields[-1] = "warning" if last == "ok" else "ok" if last in ("warning", "error") else last + "x"
        out.append((f"line {index} with a changed last field ({line[:48]})", [*good[:index], " ".join(fields), *good[index + 1 :]]))
    for rule in WRONG_RULES:
        out.append((f"a transcript built with the rule `{rule.name}`", lines_for(rule)))
    return out


def transcript_controls() -> int:
    good = good_lines()
    cases, refusals = judge(good)
    _need((cases, refusals) == (PINNED_CASES, 0), f"{KIND}: the honest transcript is {cases} cases and {refusals} refusals")
    refused = 0
    for label, lines in transcript_mutations():
        if lines == good:
            raise GraphMatchExamError(f"control: {label} did not change the transcript")
        try:
            judge(lines)
        except GraphMatchExamError:
            refused += 1
            continue
        raise GraphMatchExamError(f"control: the graph match judge accepted {label}")
    return refused


def reference_checks() -> None:
    """Self-checks of the reference. They refuse no record, so they are not counted as controls."""
    for label, first, second, expected in (
        ("transient local then volatile", qos(durability=TRANSIENT_LOCAL), qos(durability=VOLATILE), "warning"),
        ("volatile then transient local", qos(durability=VOLATILE), qos(durability=TRANSIENT_LOCAL), "ok"),
        ("best effort then reliable", qos(reliability=BEST_EFFORT), qos(reliability=RELIABLE), "ok"),
    ):
        _need(upstream_compatibility(first, second) == expected, f"check: the reference reports {label} as not {expected}")


def all_controls() -> int:
    """The count of refused corrupted transcripts. Each is a distinct record, and each wrong rule is one of them."""
    reference_checks()
    distinct = {tuple(lines) for _, lines in transcript_mutations()}
    _need(len(distinct) == len(transcript_mutations()), "control: two controls are the same transcript")
    return transcript_controls()


# What the item fixes, held here as well so the gate stays correct after the item is closed and moved to
# .tasks/terminal. While the item is open its stored predicates are compared with these. Both are exact.
PINNED_CASES = 107
PINNED_CONTROLS = 230


def item_pins() -> tuple[int, int]:
    """The case and control counts the item's acceptances fix, or (0, 0) when the item is not in `.tasks/items`."""
    if not ITEM.is_file():
        return 0, 0
    text_ = ITEM.read_text(encoding="utf-8")
    cases = re.search(r'h\.count "casesObserved" (\d+)', text_)
    controls = re.search(r'h\.count "negativeControlsRefused" (\d+)', text_)
    return (int(cases.group(1)) if cases else 0, int(controls.group(1)) if controls else 0)
