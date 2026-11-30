"""Judge the liveliness tokens of two nodes, one of them in a namespace, that a client-role link writes.

`zenoh_rmw_entity_exam` judges five tokens of one node in the namespace `/`. `ros2 node list` also shows a node that is
not the first one of its session and not in the root namespace. Such a node has a node id other than 0 and a namespace
that the key writes with each `/` replaced by `%`. A live probe with this Rust link declared the node `other_node`. It had
node id 1 and the namespace `/robot`, with a publisher on `/robot/chatter`. `ros2 node list` showed `/robot/other_node`
and `/slime_node`, and `ros2 topic info /robot/chatter -v` showed the node name `other_node` and the namespace `/robot`.
This exam judges the bytes.

The Rust tests under `zenoh_link::nodes_tests` drive a client-role link through the handshake of the two runs of
`zenoh_rmw_router_data`, fed three ways. The link declares four tokens, the node `slime_node` and a publisher in it, then
the node `other_node` in `/robot` and a publisher in it. It withdraws the publisher of `other_node` and closes. They
print one `[zenoh-exam] clientnodes ...` line for each thing they did. This module builds the whole transcript from the
captured handshakes, `zenoh_rmw_graph.build_token` and `zenoh_rmw_wire`, and the Rust must print it, line for line:

* the bytes the link wrote: the client INIT_SYN, the OPEN_SYN, a FRAME for each declaration with the key in full, and a
  FRAME that withdraws one token by its wire id;
* the tokens the link held after the withdrawal, read from the link's own token set, then the CLOSE and that the link
  then holds no token;
* two refusals, each with the class it is refused as.

The wire id of a token is not the entity id inside its key. The withdrawal names the wire id, so a withdrawal by an
entity id is refused when no token holds it.

Like the other judges, this one is trusted only after it refuses a mutation of an honest transcript. The router is not in
the exam.
"""

from __future__ import annotations

import re

import zenoh_rmw_graph as graph
import zenoh_rmw_router_data as router
import zenoh_rmw_token_exam as token
import zenoh_wire
from harness import ROOT

ITEM = ROOT / ".tasks" / "items" / "zenoh-parity-nodes.zt"

MODES = token.MODES
INITIAL_SN = token.INITIAL_SN
DOMAIN = token.DOMAIN
TYPE_NAME = token.TYPE_NAME
CHATTER_HASH = router.KEY.split("/")[-1]
SECOND_NODE = "other_node"
SECOND_NAMESPACE = "/robot"
SECOND_TOPIC = "/robot/chatter"
SECOND_NID = 1

# The wire ids the link declares, in order, and the one it withdraws.
NODE_ID, PUBLISHER_ID, SECOND_NODE_ID, SECOND_PUBLISHER_ID = 10, 11, 20, 21
DECLARED = (NODE_ID, PUBLISHER_ID, SECOND_NODE_ID, SECOND_PUBLISHER_ID)
WITHDRAWN = SECOND_PUBLISHER_ID
HELD = tuple(ident for ident in DECLARED if ident != WITHDRAWN)

REFUSALS = (
    ("withdraw-by-the-entity-id-in-the-key", "unknown-token"),
    ("second-node-reusing-the-first-wire-id", "token-limit"),
)


class NodesExamError(Exception):
    pass


def _need(condition: bool, message: str) -> None:
    if not condition:
        raise NodesExamError(message)


def keys() -> dict[int, str]:
    """The key of each declared token, by wire id."""
    zid = token.zid_hex()
    second_node = graph.Entity(domain=DOMAIN, zid=zid, nid=SECOND_NID, ident=1, kind="NN", enclave="/", namespace=SECOND_NAMESPACE, node=SECOND_NODE)
    second_publisher = graph.Entity(
        domain=DOMAIN, zid=zid, nid=SECOND_NID, ident=2, kind="MP", enclave="/", namespace=SECOND_NAMESPACE, node=SECOND_NODE,
        topic=SECOND_TOPIC, type_name=TYPE_NAME, type_hash=CHATTER_HASH, qos=graph.DEFAULT_QOS,
    )
    return {
        NODE_ID: token.node_key(),
        PUBLISHER_ID: token.publisher_key(),
        SECOND_NODE_ID: graph.build_token(second_node),
        SECOND_PUBLISHER_ID: graph.build_token(second_publisher),
    }


def check_shapes() -> None:
    """Each key parses back to the entity it was built from, with the node id, namespace and topic it was given."""
    for ident in (SECOND_NODE_ID, SECOND_PUBLISHER_ID):
        key = keys()[ident]
        entity = graph.parse_token(key, DOMAIN)
        _need(entity is not None, f"the key of token {ident} does not parse")
        _need(entity.nid == SECOND_NID and entity.namespace == SECOND_NAMESPACE and entity.node == SECOND_NODE, f"the key of token {ident} lost its node id, namespace or node name")
        _need("%robot" in key and "/robot" not in key, f"the key of token {ident} does not write its namespace with `%` for `/`")
        _need(len(key.encode()) <= 253, f"the key of token {ident} is over the 253 bytes the link is declared with")
    _need(keys()[SECOND_PUBLISHER_ID].count("%robot%chatter") == 1, "the second publisher's topic is not mangled")


def check_runs() -> None:
    token.check_shapes()
    token.check_runs()
    check_shapes()


def frame_of(number: int, ident: int) -> bytes:
    return zenoh_wire.frame(INITIAL_SN + number, token.declare_bytes(ident, keys()[ident]))


def withdraw_frame() -> bytes:
    return zenoh_wire.frame(INITIAL_SN + len(DECLARED), token.withdraw_bytes(WITHDRAWN))


def written(ack_hex: str) -> bytes:
    out = token.framed(token.link.client_syn()) + token.framed(token.link.open_syn(bytes.fromhex(ack_hex)))
    for number, ident in enumerate(DECLARED):
        out += token.framed(frame_of(number, ident))
    return out + token.framed(withdraw_frame())


def held_text(ids: tuple[int, ...]) -> str:
    return f"tokens={len(ids)} ids={','.join(str(i) for i in ids)}" if ids else "tokens=0 ids=-"


def good_lines() -> list[str]:
    check_runs()
    lines: list[str] = []
    for name, _syn, ack, open_ack, _forwarded in router.RUNS:
        lines.append(f"clientnodes fed {name} {ack} {open_ack}")
        for mode in MODES:
            lines.append(f"clientnodes sent {name} {mode} {token.hexed(written(ack))}")
            lines.append(f"clientnodes held {name} {mode} {held_text(HELD)}")
            lines.append(f"clientnodes closed {name} {mode} reason=0 wrote={token.hexed(token.close_bytes())} tokens=none")
            lines.append(f"clientnodes ok {name}-{mode}")
    for refused, cls in REFUSALS:
        lines.append(f"clientnodes refused {refused} {cls}")
    return lines


def judge(lines: list[str]) -> tuple[int, int]:
    """The printed transcript must equal the one built here, line for line. Returns (cases, refusals)."""
    wanted = good_lines()
    for line in lines:
        _need(line.startswith("clientnodes "), f"clientnodes: a record that is not a nodes exam line: {line!r}")
        _need(line == line.strip() and "  " not in line, f"clientnodes: a line with stray spaces: {line!r}")
    missing = [line for line in wanted if line not in lines]
    extra = [line for line in lines if line not in wanted]
    _need(not missing, f"clientnodes lines missing: {[m[:90] for m in missing[:3]]}")
    _need(not extra, f"clientnodes lines the exam does not build: {[e[:90] for e in extra[:3]]}")
    _need(len(lines) == len(wanted), f"clientnodes: {len(lines)} lines, the exam builds {len(wanted)}; a line is repeated")
    _need(lines == wanted, "clientnodes: the lines are not in the order the exam runs them")
    refusals = sum(1 for line in wanted if line.startswith("clientnodes refused "))
    return len(wanted) - refusals, refusals


# ------------------------------------------------------------------------------------------------ the controls


def reference_controls() -> int:
    return token.reference_controls()


def transcript_mutations() -> list[tuple[str, list[str]]]:
    good = good_lines()

    def swapped(first: int, second: int) -> list[str]:
        out = list(good)
        out[first], out[second] = out[second], out[first]
        return out

    kinds = {kind: [i for i, line in enumerate(good) if line.startswith(f"clientnodes {kind} ")] for kind in ("fed", "sent", "held", "closed", "ok", "refused")}
    out: list[tuple[str, list[str]]] = [
        ("an empty transcript", []),
        ("a line that is not a nodes exam line", [*good, "cliententity ok router-data-1-whole"]),
        ("a line repeated", [*good, good[0]]),
        ("a line with a doubled space", [good[1].replace(" ", "  ", 1), good[0], *good[2:]]),
        ("a line with trailing space", [good[1] + " ", good[0], *good[2:]]),
        ("the first two lines swapped", swapped(0, 1)),
        ("the first and last lines swapped", swapped(0, len(good) - 1)),
        ("two modes of one run swapped", swapped(kinds["sent"][0], kinds["sent"][1])),
        ("the two refusals swapped", swapped(kinds["refused"][0], kinds["refused"][1])),
        ("a refusal moved ahead of the runs", swapped(kinds["fed"][0], kinds["refused"][0])),
    ]
    for index, line in enumerate(good):
        out.append((f"line {index} missing ({line[:44]})", [*good[:index], *good[index + 1 :]]))
    for kind in ("fed", "sent", "held", "closed"):
        for index in kinds[kind]:
            fields = good[index].split(" ")
            last = fields[-1]
            changed = last[:-1] + ("0" if last[-1] != "0" else "1")
            out.append((f"{kind} line {index} with a changed last field", [*good[:index], " ".join([*fields[:-1], changed]), *good[index + 1 :]]))
    classes = sorted({line.split(" ")[3] for line in good if line.startswith("clientnodes refused ")})
    for cls in classes:
        index = next(i for i in kinds["refused"] if good[i].split(" ")[3] == cls)
        other = next((c for c in ("invalid-config", "not-open", "encode") if c != cls), "encode")
        out.append((f"the {good[index].split(' ')[2]} refusal reported as {other}", [*good[:index], good[index].replace(f" {cls}", f" {other}", 1), *good[index + 1 :]]))

    first = kinds["sent"][0]
    sent = written(router.RUNS[0][2]).hex()
    frames = {ident: token.framed(frame_of(number, ident)).hex() for number, ident in enumerate(DECLARED)}
    withdraw = token.framed(withdraw_frame()).hex()

    def sent_with(change) -> list[str]:
        return [good[i].replace(sent, change(sent), 1) if i == first else good[i] for i in range(len(good))]

    def in_frame(ident: int, old: str, new: str):
        return lambda s: s.replace(frames[ident], frames[ident].replace(old.encode().hex(), new.encode().hex(), 1), 1)

    out += [
        ("a second node written with node id 0", sent_with(in_frame(SECOND_NODE_ID, "/1/1/NN/", "/0/1/NN/"))),
        ("a second node under another node id", sent_with(in_frame(SECOND_NODE_ID, "/1/1/NN/", "/2/1/NN/"))),
        ("a namespace written with a slash", sent_with(in_frame(SECOND_NODE_ID, "%robot", "/robot"))),
        ("a namespace with no mangling and no slash", sent_with(in_frame(SECOND_NODE_ID, "%robot", "robot"))),
        ("a namespace other than `/robot`", sent_with(in_frame(SECOND_NODE_ID, "%robot", "%robo"))),
        ("a second node under another name", sent_with(in_frame(SECOND_NODE_ID, "other_node", "other_nodf"))),
        ("a second node in the root namespace", sent_with(in_frame(SECOND_NODE_ID, "%robot", "%"))),
        ("a second publisher under another node id", sent_with(in_frame(SECOND_PUBLISHER_ID, "/1/2/MP/", "/0/2/MP/"))),
        ("a second publisher with a topic that is not mangled", sent_with(in_frame(SECOND_PUBLISHER_ID, "%robot%chatter", "/robot/chatter"))),
        ("a second publisher on the first node's topic", sent_with(in_frame(SECOND_PUBLISHER_ID, "%robot%chatter", "%chatter"))),
        ("a second publisher in another node's namespace", sent_with(in_frame(SECOND_PUBLISHER_ID, "%robot/other_node", "%/other_node"))),
        ("a second publisher of another kind", sent_with(in_frame(SECOND_PUBLISHER_ID, "/MP/", "/MS/"))),
        ("a second publisher as a wildcard key", sent_with(in_frame(SECOND_PUBLISHER_ID, "other_node", "other_*ode"))),
        ("the first node's token under a node id of 1", sent_with(in_frame(PUBLISHER_ID, "/0/1/MP/", "/1/1/MP/"))),
        ("the second node written before the first", sent_with(lambda s: s.replace(frames[NODE_ID] + frames[PUBLISHER_ID], frames[SECOND_NODE_ID] + frames[PUBLISHER_ID], 1))),
        ("a declaration frame that skips a sequence number", sent_with(lambda s: s.replace(frames[SECOND_PUBLISHER_ID], frames[SECOND_PUBLISHER_ID].replace(f"{INITIAL_SN + 3:02x}", f"{INITIAL_SN + 9:02x}", 1), 1))),
        ("a withdrawal of the first node's publisher", sent_with(lambda s: s.replace(withdraw, withdraw.replace(f"87{SECOND_PUBLISHER_ID:02x}5f", f"87{PUBLISHER_ID:02x}5f", 1), 1))),
        ("a withdrawal by an entity id", sent_with(lambda s: s.replace(withdraw, withdraw.replace(f"87{SECOND_PUBLISHER_ID:02x}5f", "87025f", 1), 1))),
        ("a withdrawal without its extension", sent_with(lambda s: s.replace(withdraw, withdraw.replace("5f020000", "", 1), 1))),
        ("a withdrawal that was never written", sent_with(lambda s: s.replace(withdraw, "", 1))),
        ("a link that holds the withdrawn token", [good[i].replace(held_text(HELD), held_text(DECLARED), 1) if i == kinds["held"][0] else good[i] for i in range(len(good))]),
        ("a link that dropped the second node with its publisher", [good[i].replace(held_text(HELD), held_text(HELD[:2]), 1) if i == kinds["held"][0] else good[i] for i in range(len(good))]),
        ("a link that holds no token after the withdrawal", [good[i].replace(held_text(HELD), held_text(()), 1) if i == kinds["held"][0] else good[i] for i in range(len(good))]),
        ("a link that holds the tokens in another order", [good[i].replace(held_text(HELD), held_text(tuple(reversed(HELD))), 1) if i == kinds["held"][0] else good[i] for i in range(len(good))]),
        ("a link that still holds a token after the close", [good[i].replace("tokens=none", "tokens=1", 1) if i == kinds["closed"][0] else good[i] for i in range(len(good))]),
        ("a close with another reason", [good[i].replace("reason=0", "reason=1", 1) if i == kinds["closed"][0] else good[i] for i in range(len(good))]),
        ("a local close that wrote nothing", [good[i].replace("wrote=02002300", "wrote=-", 1) if i == kinds["closed"][0] else good[i] for i in range(len(good))]),
    ]
    return out


def transcript_controls() -> int:
    good = good_lines()
    cases, refusals = judge(good)
    _need((cases, refusals) == (PINNED_CASES - PINNED_REFUSALS, PINNED_REFUSALS), f"clientnodes: the honest transcript is {cases} cases and {refusals} refusals")
    refused = 0
    for label, lines in transcript_mutations():
        if lines == good:
            raise NodesExamError(f"control: {label} did not change the transcript")
        try:
            judge(lines)
        except NodesExamError:
            refused += 1
            continue
        raise NodesExamError(f"control: the nodes judge accepted {label}")
    return refused


def all_controls() -> int:
    return transcript_controls() + reference_controls()


# What the item fixes, held here as well so the gate stays correct after the item moves to .tasks/terminal.
PINNED_CASES = 28
PINNED_REFUSALS = len(REFUSALS)
PINNED_CONTROLS = 92


def item_pins() -> tuple[int, int]:
    """The case and control counts the item's acceptances fix, or (0, 0) when the item is not in `.tasks/items`."""
    if not ITEM.is_file():
        return 0, 0
    text = ITEM.read_text(encoding="utf-8")
    cases = re.search(r'h\.count "casesObserved" (\d+)', text)
    controls = re.search(r'h\.count "negativeControlsRefused" (\d+)', text)
    return (int(cases.group(1)) if cases else 0, int(controls.group(1)) if controls else 0)
