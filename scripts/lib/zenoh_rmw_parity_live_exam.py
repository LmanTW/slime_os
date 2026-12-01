"""Judge whether `ros2` shows the entities a client-role link declared through a live `rmw_zenohd`.

`zenoh_rmw_discover_exam` judges that `ros2` lists a node and its publisher. The exams of `zenoh-parity-tokens`,
`zenoh-parity-nodes` and `zenoh-parity-topics` judge the bytes the link writes, and each rests on a throwaway probe for what
`ros2` shows. This exam makes that a checked-in run. The checker starts `rmw_zenohd`, runs the host program in
`verification/zenoh-live` with `entities`, and runs `ros2` against the router twice: while the program holds its session open,
and after it closed. The program prints one `live ...` line for each token it declared. The checker reads the output of each
`ros2` command itself, reduces it to the fields below, and adds one `ros ...` line for each. The program never writes a
`ros` line, and the checker fails the run on any program line that is not a `live` line.

The program declares six tokens of one session, in this order:

* the node `slime_node` (id 10), a subscription in it on `/chatter` (12), and a service server (13) and a service client (14) of
  `/add_two_ints`;
* the node `other_node` with node id 1 in the namespace `/robot` (20), and a publisher in it on `/robot/chatter` (21).

A run prints:

* `live router-ready tcp/127.0.0.1:7447`, the router's `live handshake` (`whatami=0`, a 512-byte batch), and the six
  `live token-declared <what> id=<n>` lines;
* while the session is open: `ros nodes`, `ros topics`, one `ros topic` for each of `/chatter` and `/robot/chatter`, and one
  `ros node` for each of `/slime_node` and `/robot/other_node`;
* `live closed reason=0`;
* after the close: `ros nodes` and `ros topics`.

A `ros topic` line is `<name> pubs=<n> subs=<n> node=<name> ns=<namespace>`, from `ros2 topic info -v`. A `ros node` line is
`<name> subs=<list> pubs=<list> servers=<list> clients=<list>`, from `ros2 node info`, with a name list sorted and
comma-joined and `-` for an empty one. `ros2` has no `service` command in the install the probe used, so `ros2 node info` is the
only place a service entry shows.

The controls cannot show that a router ran. They show that a transcript is judged for the facts above.
"""

from __future__ import annotations

import re

from harness import ROOT

ITEM = ROOT / ".tasks" / "items" / "zenoh-parity-live.zt"

BUILTIN_TOPICS = ("/parameter_events", "/rosout")
NODES = ("/robot/other_node", "/slime_node")
TOPICS = ("/chatter", "/robot/chatter")
DECLARED = (
    ("node", 10),
    ("subscription", 12),
    ("service-server", 13),
    ("service-client", 14),
    ("second-node", 20),
    ("second-publisher", 21),
)


class ParityLiveExamError(Exception):
    pass


def _need(condition: bool, message: str) -> None:
    if not condition:
        raise ParityLiveExamError(message)


def names(items: list[str]) -> str:
    """The name list a `ros` line carries."""
    return ",".join(sorted(items)) if items else "-"


# ------------------------------------------------------------------------------------------------ reading ros2's output


def read_topic_info(text: str, name: str) -> str:
    """The `ros topic` line for `ros2 topic info <name> -v`: counts, and the node and namespace of each endpoint."""
    pubs = re.search(r"^Publisher count: (\d+)$", text, re.M)
    subs = re.search(r"^Subscription count: (\d+)$", text, re.M)
    _need(pubs is not None and subs is not None, f"ros2 topic info {name} printed no publisher and subscription counts")
    nodes = re.findall(r"^Node name: (\S+)$", text, re.M)
    spaces = re.findall(r"^Node namespace: (\S+)$", text, re.M)
    _need(len(nodes) == len(spaces), f"ros2 topic info {name} printed {len(nodes)} node names and {len(spaces)} namespaces")
    return f"ros topic {name} pubs={pubs.group(1)} subs={subs.group(1)} node={','.join(sorted(nodes)) if nodes else '-'} ns={','.join(sorted(spaces)) if spaces else '-'}"


ENTITY = re.compile(r"/[\w/]+: \S+")
SECTIONS = {"Subscribers:": "subs", "Publishers:": "pubs", "Service Servers:": "servers", "Service Clients:": "clients", "Action Servers:": "actions", "Action Clients:": "actionc"}


def read_node_info(text: str, name: str) -> str:
    """The `ros node` line for `ros2 node info <name>`: what each section lists, by entity name."""
    lines = [line.rstrip() for line in text.splitlines()]
    # `ros2` can write a zenoh log line to stdout around its text. The text starts at the line that is the node's name.
    starts = [i for i, line in enumerate(lines) if line.strip() == name]
    _need(bool(starts), f"ros2 node info {name} did not print the node's name")
    found: dict[str, list[str]] = {}
    current: str | None = None
    for line in lines[starts[0] + 1 :]:
        stripped = line.strip()
        if stripped in SECTIONS:
            current = SECTIONS[stripped]
            found[current] = []
        elif ENTITY.fullmatch(stripped):
            _need(current is not None, f"ros2 node info {name} listed an entity before any section: {line!r}")
            found[current].append(stripped.split(":", 1)[0])
    _need(set(found) == set(SECTIONS.values()), f"ros2 node info {name} printed the sections {sorted(found)}")
    return f"ros node {name} " + " ".join(f"{key}={names(found[key])}" for key in ("subs", "pubs", "servers", "clients"))


# -------------------------------------------------------------------------------------------------- the transcript


def good_lines() -> list[str]:
    lines = [
        "live router-ready tcp/127.0.0.1:7447",
        "live handshake whatami=0 batch=512 lease_s=60",
    ]
    lines += [f"live token-declared {what} id={ident}" for what, ident in DECLARED]
    lines += [
        f"ros nodes held {names(list(NODES))}",
        f"ros topics held {names([*TOPICS, *BUILTIN_TOPICS])}",
        "ros topic /chatter pubs=0 subs=1 node=slime_node ns=/",
        "ros topic /robot/chatter pubs=1 subs=0 node=other_node ns=/robot",
        "ros node /slime_node subs=/chatter pubs=- servers=/add_two_ints clients=/add_two_ints",
        "ros node /robot/other_node subs=- pubs=/robot/chatter servers=- clients=-",
        "live closed reason=0",
        f"ros nodes closed {names([])}",
        f"ros topics closed {names(list(BUILTIN_TOPICS))}",
    ]
    return lines


def phases(lines: list[str]) -> list[str]:
    """The phase of each line: `live <kind>` for a program line, and the first words of a `ros` line, with its subject."""
    out = []
    for line in lines:
        parts = line.split(" ")
        if parts[0] == "ros" and parts[1] in ("topic", "node"):
            out.append(f"ros {parts[1]} {parts[2]}")
        elif parts[0] == "ros":
            out.append(" ".join(parts[:3]))
        else:
            out.append(" ".join(parts[:2]))
    return out


PHASES = (
    "live router-ready", "live handshake",
    *["live token-declared" for _ in DECLARED],
    "ros nodes held", "ros topics held", "ros topic /chatter", "ros topic /robot/chatter",
    "ros node /slime_node", "ros node /robot/other_node",
    "live closed", "ros nodes closed", "ros topics closed",
)


def parse(lines: list[str]) -> dict:
    facts: dict = {"ready": None, "handshake": None, "declared": [], "closed": None, "ros": {}}
    for line in lines:
        _need(line == line.strip() and "  " not in line, f"parity-live: a line with stray spaces: {line!r}")
        parts = line.split(" ")
        _need(parts[0] in ("live", "ros") and len(parts) >= 2, f"parity-live: a record that is not an exam line: {line!r}")
        if parts[0] == "ros":
            if parts[1] in ("nodes", "topics"):
                _need(len(parts) == 4 and parts[2] in ("held", "closed"), f"parity-live: a malformed listing: {line!r}")
                _need(re.fullmatch(r"-|/[\w/]+(,/[\w/]+)*", parts[3]) is not None, f"parity-live: a name list that is not names: {line!r}")
                key = (parts[1], parts[2])
                facts["ros"][key] = [] if parts[3] == "-" else parts[3].split(",")
            elif parts[1] == "topic":
                _need(len(parts) == 7, f"parity-live: a malformed topic line: {line!r}")
                fields = dict(field.split("=", 1) for field in parts[3:])
                _need(set(fields) == {"pubs", "subs", "node", "ns"}, f"parity-live: a topic line with fields {sorted(fields)}: {line!r}")
                facts["ros"][("topic", parts[2])] = fields
            elif parts[1] == "node":
                _need(len(parts) == 7, f"parity-live: a malformed node line: {line!r}")
                fields = dict(field.split("=", 1) for field in parts[3:])
                _need(set(fields) == {"subs", "pubs", "servers", "clients"}, f"parity-live: a node line with fields {sorted(fields)}: {line!r}")
                facts["ros"][("node", parts[2])] = fields
            else:
                raise ParityLiveExamError(f"parity-live: a ros line the exam does not know: {line!r}")
            continue
        kind = parts[1]
        if kind == "router-ready":
            _need(len(parts) == 3, f"parity-live: a malformed router-ready line: {line!r}")
            facts["ready"] = parts[2]
        elif kind == "handshake":
            _need(len(parts) == 5, f"parity-live: a malformed handshake line: {line!r}")
            facts["handshake"] = parts[2:]
        elif kind == "token-declared":
            _need(len(parts) == 4, f"parity-live: a malformed token line: {line!r}")
            facts["declared"].append((parts[2], parts[3]))
        elif kind == "closed":
            _need(len(parts) == 3, f"parity-live: a malformed closed line: {line!r}")
            facts["closed"] = parts[2]
        else:
            raise ParityLiveExamError(f"parity-live: a line the exam does not know: {line!r}")
    return facts


def judge(lines: list[str]) -> tuple[int, int]:
    """The transcript must be what a run prints. Returns (cases, 0): `ros2` shows the entities or it does not."""
    facts = parse(lines)
    _need(phases(lines) == list(PHASES), f"parity-live: the lines come in the order {phases(lines)}, a run prints {list(PHASES)}")
    wanted = good_lines()
    _need(facts["ready"] == "tcp/127.0.0.1:7447", "parity-live: no router was reached on tcp/127.0.0.1:7447")
    _need(facts["handshake"][:2] == ["whatami=0", "batch=512"], "parity-live: the router's INIT_ACK is not whatami 0 with a 512-byte batch")
    _need(facts["declared"] == [(what, f"id={ident}") for what, ident in DECLARED], f"parity-live: the link declared {facts['declared']}")
    ros = facts["ros"]
    _need(ros[("nodes", "held")] == list(NODES), f"parity-live: ros2 listed the nodes {ros[('nodes', 'held')]} while the session was open")
    _need(sorted(ros[("topics", "held")]) == sorted([*TOPICS, *BUILTIN_TOPICS]), f"parity-live: ros2 listed the topics {ros[('topics', 'held')]} while the session was open")
    for line in wanted:
        if line.startswith("ros topic ") or line.startswith("ros node "):
            _need(line in lines, f"parity-live: ros2 did not show {line!r}")
    _need(facts["closed"] == "reason=0", "parity-live: the link did not close with reason 0")
    _need(ros[("nodes", "closed")] == [], f"parity-live: ros2 still listed {ros[('nodes', 'closed')]} after the close")
    _need(sorted(ros[("topics", "closed")]) == sorted(BUILTIN_TOPICS), f"parity-live: ros2 listed the topics {ros[('topics', 'closed')]} after the close")
    return len(wanted), 0


# ------------------------------------------------------------------------------------------------ the controls


def transcript_mutations() -> list[tuple[str, list[str]]]:
    good = good_lines()
    where = {line.split(" ")[2] if line.startswith(("ros topic ", "ros node ")) else line: i for i, line in enumerate(good)}
    held_nodes, held_topics, chatter, robot, slime, other, closed, closed_nodes, closed_topics = (
        good.index(f"ros nodes held {names(list(NODES))}"),
        good.index(f"ros topics held {names([*TOPICS, *BUILTIN_TOPICS])}"),
        where["/chatter"], where["/robot/chatter"], where["/slime_node"], where["/robot/other_node"],
        good.index("live closed reason=0"), good.index("ros nodes closed -"), good.index(f"ros topics closed {names(list(BUILTIN_TOPICS))}"),
    )

    def replaced(index: int, old: str, new: str) -> list[str]:
        _need(old in good[index], f"control: {old!r} is not in line {index}")
        return [line.replace(old, new, 1) if i == index else line for i, line in enumerate(good)]

    def swapped(first: int, second: int) -> list[str]:
        out = list(good)
        out[first], out[second] = out[second], out[first]
        return out

    return [
        ("an empty transcript", []),
        ("a line that is not an exam line", [*good, "link ok router-data-1-whole"]),
        ("a line with a doubled space", [good[0].replace(" ", "  ", 1), *good[1:]]),
        ("a line the exam does not know", [*good, "live surprise"]),
        ("no router reached", replaced(0, "7447", "7448")),
        ("a handshake with a peer's INIT_ACK", replaced(1, "whatami=0", "whatami=1")),
        ("a router that announced a 1024-byte batch", replaced(1, "batch=512", "batch=1024")),
        ("the subscription token not declared", [line for line in good if "token-declared subscription" not in line]),
        ("the second node's token not declared", [line for line in good if "token-declared second-node" not in line]),
        ("the service client token not declared", [line for line in good if "token-declared service-client" not in line]),
        ("the tokens declared in another order", swapped(2 + 1, 2 + 2)),
        ("the second publisher on another id", replaced(2 + 5, "id=21", "id=22")),
        ("ros2 listed no second node", replaced(held_nodes, "/robot/other_node,", "")),
        ("ros2 listed only the second node", replaced(held_nodes, "/robot/other_node,/slime_node", "/robot/other_node")),
        ("ros2 listed a third node", replaced(held_nodes, "/robot/other_node", "/a_node,/robot/other_node")),
        ("ros2 listed no namespaced topic", replaced(held_topics, "/robot/chatter,", "")),
        ("ros2 listed no chatter topic", replaced(held_topics, "/chatter,", "")),
        ("ros2 listed no built-in topic", replaced(held_topics, ",/rosout", "")),
        ("ros2 listed a topic the link did not declare", replaced(held_topics, "/chatter,", "/chatter,/extra,")),
        ("the chatter topic with no subscription", replaced(chatter, "subs=1", "subs=0")),
        ("the chatter topic with a publisher", replaced(chatter, "pubs=0", "pubs=1")),
        ("the chatter topic with two subscriptions", replaced(chatter, "subs=1", "subs=2")),
        ("the chatter subscription in another node", replaced(chatter, "node=slime_node", "node=other_node")),
        ("the chatter subscription in another namespace", replaced(chatter, "ns=/", "ns=/robot")),
        ("the namespaced topic with no publisher", replaced(robot, "pubs=1", "pubs=0")),
        ("the namespaced topic with a subscription", replaced(robot, "subs=0", "subs=1")),
        ("the namespaced publisher in the root namespace", replaced(robot, "ns=/robot", "ns=/")),
        ("the namespaced publisher in another node", replaced(robot, "node=other_node", "node=slime_node")),
        ("the first node with no subscriber", replaced(slime, "subs=/chatter", "subs=-")),
        ("the first node with a publisher", replaced(slime, "pubs=-", "pubs=/chatter")),
        ("the first node with no service server", replaced(slime, "servers=/add_two_ints", "servers=-")),
        ("the first node with no service client", replaced(slime, "clients=/add_two_ints", "clients=-")),
        ("the first node with a service of another name", replaced(slime, "servers=/add_two_ints", "servers=/add_three_ints")),
        ("the second node with no publisher", replaced(other, "pubs=/robot/chatter", "pubs=-")),
        ("the second node with the first node's subscriber", replaced(other, "subs=-", "subs=/chatter")),
        ("the second node with a service server", replaced(other, "servers=-", "servers=/add_two_ints")),
        ("the second node's publisher on the first node's topic", replaced(other, "pubs=/robot/chatter", "pubs=/chatter")),
        ("a topic listing read before the node listing", swapped(held_nodes, held_topics)),
        ("a node listing read after the close", [*good[:held_nodes], *good[held_nodes + 1 : closed], *good[closed + 1 :], good[held_nodes], good[closed]]),
        ("the topic details read twice", [*good, good[chatter]]),
        ("the topic details missing", [line for i, line in enumerate(good) if i not in (chatter, robot)]),
        ("the node details missing", [line for i, line in enumerate(good) if i not in (slime, other)]),
        ("one node's details missing", [line for i, line in enumerate(good) if i != other]),
        ("the details read after the close", [*good[:chatter], *good[slime + 2 :], *good[chatter : slime + 1]]),
        ("a second close line", [*good[: closed + 1], good[closed], *good[closed + 1 :]]),
        ("a second router-ready line", [good[0], *good]),
        ("a closed line with no reason", replaced(closed, " reason=0", "")),
        ("a close with another reason", replaced(closed, "reason=0", "reason=1")),
        ("no close", [line for i, line in enumerate(good) if i != closed]),
        ("ros2 still listing the second node after the close", replaced(closed_nodes, "-", "/robot/other_node")),
        ("ros2 still listing the namespaced topic after the close", replaced(closed_topics, "/parameter_events", "/parameter_events,/robot/chatter")),
        ("ros2 still listing the chatter topic after the close", replaced(closed_topics, "/parameter_events", "/chatter,/parameter_events")),
        ("ros2 listing no built-in topic after the close", replaced(closed_topics, ",/rosout", "")),
        ("no listing after the close", good[:closed + 1]),
    ]


def transcript_controls() -> int:
    good = good_lines()
    judge(good)
    refused = 0
    for label, lines in transcript_mutations():
        if lines == good:
            raise ParityLiveExamError(f"control: {label} did not change the transcript")
        try:
            judge(lines)
        except (ParityLiveExamError, KeyError):
            refused += 1
            continue
        raise ParityLiveExamError(f"control: the parity-live judge accepted {label}")
    return refused


def parser_controls() -> int:
    """The readers of `ros2`'s output, on text `ros2` printed and on text with one fact changed."""
    topic = "Type: std_msgs/msg/String\n\nPublisher count: 0\n\nSubscription count: 1\n\nNode name: slime_node\nNode namespace: /\nTopic type: std_msgs/msg/String\nEndpoint type: SUBSCRIPTION\n"
    node = "/slime_node\n  Subscribers:\n    /chatter: std_msgs/msg/String\n  Publishers:\n\n  Service Servers:\n    /add_two_ints: example_interfaces/srv/AddTwoInts\n  Service Clients:\n    /add_two_ints: example_interfaces/srv/AddTwoInts\n  Action Servers:\n\n  Action Clients:\n\n"
    _need(read_topic_info(topic, "/chatter") == "ros topic /chatter pubs=0 subs=1 node=slime_node ns=/", "the topic reader misreads ros2's own text")
    _need(read_node_info(node, "/slime_node") == "ros node /slime_node subs=/chatter pubs=- servers=/add_two_ints clients=/add_two_ints", "the node reader misreads ros2's own text")
    cases = [
        ("a topic text with no counts", lambda: read_topic_info("Type: std_msgs/msg/String\n", "/chatter")),
        ("a topic text with a node and no namespace", lambda: read_topic_info(topic.replace("Node namespace: /\n", ""), "/chatter")),
        ("a node text for another node", lambda: read_node_info(node.replace("/slime_node", "/other"), "/slime_node")),
        ("a node text with a section missing", lambda: read_node_info(node.replace("  Action Clients:\n", ""), "/slime_node")),
        ("a node text with an entity before a section", lambda: read_node_info("/slime_node\n    /chatter: std_msgs/msg/String\n", "/slime_node")),
        ("an empty node text", lambda: read_node_info("", "/slime_node")),
    ]
    warn = "\x1b[2m2026-12-01T03:00:16Z\x1b[0m \x1b[33m WARN\x1b[0m ThreadId(09) zenoh::net::runtime::orchestrator: Scouting delay elapsed."
    sections = node.replace("  Publishers:\n", "  Publishers:\n" + warn + "\n", 1)
    for label, text, reader, name in (
        ("a log line before a node text", warn + "\n" + node, read_node_info, "/slime_node"),
        ("a log line between a node's name and its sections", node.replace("\n  Subscribers:", "\n" + warn + "\n  Subscribers:", 1), read_node_info, "/slime_node"),
        ("a log line inside a node section", sections, read_node_info, "/slime_node"),
        ("a log line before a topic text", warn + "\n" + topic, read_topic_info, "/chatter"),
    ):
        read = reader(text, name)
        expected = read_node_info(node, name) if reader is read_node_info else read_topic_info(topic, name)
        _need(read == expected, f"the reader read {label} as {read!r}, not {expected!r}")
    refused = 0
    for label, call in cases:
        try:
            call()
        except ParityLiveExamError:
            refused += 1
            continue
        raise ParityLiveExamError(f"control: the reader accepted {label}")
    return refused


def all_controls() -> int:
    return transcript_controls() + parser_controls()


PINNED_CASES = 17
PINNED_CONTROLS = 60


def item_pins() -> tuple[int, int]:
    """The case and control counts the item's acceptances fix, or (0, 0) when the item is not in `.tasks/items`."""
    if not ITEM.is_file():
        return 0, 0
    text = ITEM.read_text(encoding="utf-8")
    cases = re.search(r'h\.count "casesObserved" (\d+)', text)
    controls = re.search(r'h\.count "negativeControlsRefused" (\d+)', text)
    return (int(cases.group(1)) if cases else 0, int(controls.group(1)) if controls else 0)
