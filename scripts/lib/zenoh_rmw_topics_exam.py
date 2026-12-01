"""Judge the Puts a client-role link writes on several topics of several types, from what the Rust tests print.

`zenoh_rmw_client_put_exam` judges four Puts on one topic, `/chatter`, of the type `std_msgs/String`. A ROS node publishes
on many topics, and the key of a topic is `<domain>/<name>/<type>/<hash>`: the name without its leading `/`, the DDS type
name, and the type hash that `rosidl` generates. A live probe with this Rust link published three rounds on four topics
of four types. One `ros2 topic echo` for each topic printed every value in order. The topics were `/counter`
(`std_msgs/Int32`), `/ratio` (`Float64`), `/flag` (`Bool`) and `/robot/chatter` (`String`). The probe also showed a fault of
its own: it numbered every Put from one counter, and each `ros2 topic echo` reported the other topics' Puts as lost
messages. A publisher numbers its own messages, and this exam judges that.

The Rust tests under `zenoh_link::topics_tests` drive a client-role link through the handshake of the two runs of
`zenoh_rmw_router_data`, fed three ways. They then publish three rounds of four Puts, one on each topic. They print one
`[zenoh-exam] clienttopics ...` line for each thing they did. This module builds the whole transcript from the captured
handshakes and `zenoh_wire`, and the Rust must print it, line for line:

* the bytes the link wrote: the client INIT_SYN, the OPEN_SYN that echoes the router's cookie, and one FRAME for each Put,
  each equal to what `zenoh_wire.push_put` writes in the peer form with the sender mapping;
* the CLOSE the link wrote when the owner closed it, and that the link then holds no subscription;
* five refusals, each with the class it is refused as.

The type hashes are the ones in the `std_msgs` package of the ROS install the probe used. The hash of `String` equals the
one in the router captures. A payload is the classic CDR little-endian form: a 4-byte header and the value.

The router is not in this exam. Like the other judges, this one is trusted only after it refuses a mutation of an honest
transcript.
"""

from __future__ import annotations

import re
import struct

import zenoh_rmw_client_put_exam as put
import zenoh_rmw_router_data as router
import zenoh_rmw_router_link_exam as link
import zenoh_wire
from harness import ROOT

ITEM = ROOT / ".tasks" / "items" / "zenoh-parity-topics.zt"

MODES = link.MODES
INITIAL_SN = link.INITIAL_SN
GID = put.GID
PAYLOAD_BOUND = put.PAYLOAD_BOUND
# The key bound the test link is declared with: the first release's `MAX_KEY_BYTES`.
KEY_BOUND = 129
ROUNDS = 3
DOMAIN = 0

# The type hash of each type, from the `std_msgs` package's `<Type>.json`.
HASHES = {
    "String": router.KEY.split("/")[-1],
    "Int32": "RIHS01_b6578ded3c58c626cfe8d1a6fb6e04f706f97e9f03d2727c9ff4e74b1cef0deb",
    "Float64": "RIHS01_705ba9c3d1a09df43737eb67095534de36fd426c0587779bda2bc51fe790182a",
    "Bool": "RIHS01_feb91e995ff9ebd09c0cb3d2aed18b11077585839fb5db80193b62d74528f6c9",
}
# The topics, in the order a round publishes them: the topic name and the `std_msgs` type.
TOPICS = (("/counter", "Int32"), ("/ratio", "Float64"), ("/flag", "Bool"), ("/robot/chatter", "String"))

REFUSALS = (
    ("no-role-link-puts-on-an-undeclared-key", "undeclared-key"),
    ("client-put-before-the-session-is-open", "not-open"),
    ("client-put-over-the-payload-bound", "encode"),
    ("client-put-with-a-key-over-the-bound", "encode"),
    ("client-put-while-the-send-slot-is-busy", "send-busy"),
)


class TopicsExamError(Exception):
    pass


def _need(condition: bool, message: str) -> None:
    if not condition:
        raise TopicsExamError(message)


def hexed(data: bytes) -> str:
    return data.hex() if data else "-"


def framed(batch: bytes) -> bytes:
    return zenoh_wire.stream(batch)


def key_of(topic: str, kind: str, domain: int = DOMAIN, hash_of: str | None = None, type_name: str | None = None) -> str:
    """`<domain>/<name>/<type>/<hash>`: the name without its leading slash, and the type as DDS names it."""
    return f"{domain}/{topic.removeprefix('/')}/{type_name or f'std_msgs::msg::dds_::{kind}_'}/{hash_of or HASHES[kind]}"


def payload_of(kind: str, round_number: int) -> bytes:
    """The classic CDR little-endian payload of the value a round publishes on a topic of type `kind`."""
    header = bytes([0, 1, 0, 0])
    if kind == "Int32":
        return header + struct.pack("<i", 100 + round_number)
    if kind == "Float64":
        return header + struct.pack("<d", 1.5 + round_number)
    if kind == "Bool":
        return header + bytes([round_number % 2])
    body = f"typed {round_number}".encode() + b"\x00"
    return header + len(body).to_bytes(4, "little") + body


class PutSpec:
    """One Put: its key, payload, and the sequence number and timestamp of its attachment."""

    def __init__(self, key: str, payload: bytes, sequence: int, timestamp: int) -> None:
        self.key, self.payload, self.sequence, self.timestamp = key, payload, sequence, timestamp


def schedule(shared_sequence: bool = False) -> list[PutSpec]:
    """Three rounds of one Put on each topic. A publisher numbers its own messages, from 1."""
    out: list[PutSpec] = []
    for round_number in range(ROUNDS):
        for topic, kind in TOPICS:
            n = len(out)
            sequence = n + 1 if shared_sequence else round_number + 1
            out.append(PutSpec(key_of(topic, kind), payload_of(kind, round_number), sequence, 1_000_000_000 + n))
    return out


def put_frame(number: int, spec: PutSpec) -> bytes:
    attachment = zenoh_wire.attachment(spec.sequence, spec.timestamp, GID)
    return zenoh_wire.frame(INITIAL_SN + number, zenoh_wire.push_put(spec.key, attachment, spec.payload, True))


def written(ack_hex: str, specs: list[PutSpec] | None = None) -> bytes:
    """Everything the link wrote before it was closed."""
    specs = schedule() if specs is None else specs
    return (
        framed(link.client_syn())
        + framed(link.open_syn(bytes.fromhex(ack_hex)))
        + b"".join(framed(put_frame(number, spec)) for number, spec in enumerate(specs))
    )


def close_bytes() -> bytes:
    return framed(zenoh_wire.close(0, True))


def check_runs() -> None:
    """What the handshakes say, and that each Put's key and payload are what the item says."""
    put.check_runs()
    specs = schedule()
    _need(len(specs) == ROUNDS * len(TOPICS), "the schedule is not three rounds of four Puts")
    for spec in specs:
        _need(len(spec.key.encode()) <= KEY_BOUND, f"the key {spec.key!r} is over the {KEY_BOUND} bytes the link is declared with")
        _need(len(spec.payload) <= PAYLOAD_BOUND, f"a payload of {len(spec.payload)} bytes is over the bound the link is declared with")
        _need(re.fullmatch(r"\d+/[\w/]+/std_msgs::msg::dds_::\w+_/RIHS01_[0-9a-f]{64}", spec.key) is not None, f"the key {spec.key!r} is not <domain>/<name>/<type>/<hash>")
    for topic, kind in TOPICS:
        numbers = [s.sequence for s in specs if s.key == key_of(topic, kind)]
        _need(numbers == list(range(1, ROUNDS + 1)), f"the publisher of {topic} does not number its own messages from 1: {numbers}")
    _need(len(put.cdr("x" * PAYLOAD_BOUND)) > PAYLOAD_BOUND, "the oversize payload fits the bound")
    _need(len(key_of("/" + "k" * KEY_BOUND, "String").encode()) > KEY_BOUND, "the oversize key fits the bound")


# -------------------------------------------------------------------------------------------- the transcript


def good_lines() -> list[str]:
    check_runs()
    lines: list[str] = []
    for name, _syn, ack, open_ack, _forwarded in router.RUNS:
        lines.append(f"clienttopics fed {name} {ack} {open_ack}")
        for mode in MODES:
            lines.append(f"clienttopics sent {name} {mode} {hexed(written(ack))}")
            lines.append(f"clienttopics closed {name} {mode} reason=0 wrote={hexed(close_bytes())} subscription=none")
            lines.append(f"clienttopics ok {name}-{mode}")
    for refused, cls in REFUSALS:
        lines.append(f"clienttopics refused {refused} {cls}")
    return lines


def judge(lines: list[str]) -> tuple[int, int]:
    """The printed transcript must equal the one built here, line for line. Returns (cases, refusals)."""
    wanted = good_lines()
    for line in lines:
        _need(line.startswith("clienttopics "), f"clienttopics: a record that is not a topics exam line: {line!r}")
        _need(line == line.strip() and "  " not in line, f"clienttopics: a line with stray spaces: {line!r}")
    missing = [line for line in wanted if line not in lines]
    extra = [line for line in lines if line not in wanted]
    _need(not missing, f"clienttopics lines missing: {[m[:90] for m in missing[:3]]}")
    _need(not extra, f"clienttopics lines the exam does not build: {[e[:90] for e in extra[:3]]}")
    _need(len(lines) == len(wanted), f"clienttopics: {len(lines)} lines, the exam builds {len(wanted)}; a line is repeated")
    _need(lines == wanted, "clienttopics: the lines are not in the order the exam runs them")
    refusals = sum(1 for line in wanted if line.startswith("clienttopics refused "))
    return len(wanted) - refusals, refusals


# ------------------------------------------------------------------------------------------------ the controls


def reference_controls() -> int:
    return put.reference_controls()


def transcript_mutations() -> list[tuple[str, list[str]]]:
    good = good_lines()

    def swapped(first: int, second: int) -> list[str]:
        out = list(good)
        out[first], out[second] = out[second], out[first]
        return out

    kinds = {kind: [i for i, line in enumerate(good) if line.startswith(f"clienttopics {kind} ")] for kind in ("fed", "sent", "closed", "ok", "refused")}
    out: list[tuple[str, list[str]]] = [
        ("an empty transcript", []),
        ("a line that is not a topics exam line", [*good, "clientput ok router-data-1-whole"]),
        ("a line repeated", [*good, good[0]]),
        ("a line with a doubled space", [good[1].replace(" ", "  ", 1), good[0], *good[2:]]),
        ("a line with trailing space", [good[1] + " ", good[0], *good[2:]]),
        ("the first two lines swapped", swapped(0, 1)),
        ("the first and last lines swapped", swapped(0, len(good) - 1)),
        ("two modes of one run swapped", swapped(kinds["sent"][0], kinds["sent"][1])),
        ("the first two refusals swapped", swapped(kinds["refused"][0], kinds["refused"][1])),
        ("a refusal moved ahead of the runs", swapped(kinds["fed"][0], kinds["refused"][0])),
    ]
    for index, line in enumerate(good):
        out.append((f"line {index} missing ({line[:44]})", [*good[:index], *good[index + 1 :]]))
    for kind in ("fed", "sent", "closed"):
        for index in kinds[kind]:
            fields = good[index].split(" ")
            last = fields[-1]
            changed = last[:-1] + ("0" if last[-1] != "0" else "1")
            out.append((f"{kind} line {index} with a changed last field", [*good[:index], " ".join([*fields[:-1], changed]), *good[index + 1 :]]))
    classes = sorted({line.split(" ")[3] for line in good if line.startswith("clienttopics refused ")})
    for cls in classes:
        index = next(i for i in kinds["refused"] if good[i].split(" ")[3] == cls)
        other = next(c for c in classes if c != cls)
        out.append((f"the {good[index].split(' ')[2]} refusal reported as {other}", [*good[:index], good[index].replace(f" {cls}", f" {other}", 1), *good[index + 1 :]]))

    first = kinds["sent"][0]
    ack = router.RUNS[0][2]
    sent = hexed(written(ack))

    def sent_with(specs: list[PutSpec]) -> list[str]:
        return [good[i].replace(sent, hexed(written(ack, specs)), 1) if i == first else good[i] for i in range(len(good))]

    def edited(change) -> list[PutSpec]:
        specs = schedule()
        change(specs)
        return specs

    def rekey(position: int, **kwargs) -> list[PutSpec]:
        topic, kind = TOPICS[position]
        return edited(lambda specs: [setattr(s, "key", key_of(topic, kind, **kwargs)) for s in specs if s.key == key_of(topic, kind)])

    def repayload(position: int, change) -> list[PutSpec]:
        topic, kind = TOPICS[position]
        return edited(lambda specs: [setattr(s, "payload", change(s.payload)) for s in specs if s.key == key_of(topic, kind)])

    counter, ratio, flag, chatter = range(4)
    out += [
        ("every topic's Puts numbered from one shared counter", sent_with(schedule(shared_sequence=True))),
        ("a publisher that numbers its Puts from 0", sent_with(edited(lambda specs: [setattr(s, "sequence", s.sequence - 1) for s in specs]))),
        ("a Put with a sequence number that repeats", sent_with(edited(lambda specs: setattr(specs[4], "sequence", 1)))),
        ("an Int32 Put under the Float64 type hash", sent_with(rekey(counter, hash_of=HASHES["Float64"]))),
        ("a Bool Put under the String type hash", sent_with(rekey(flag, hash_of=HASHES["String"]))),
        ("an Int32 Put under a type name with no trailing underscore", sent_with(rekey(counter, type_name="std_msgs::msg::dds_::Int32"))),
        ("an Int32 Put under the ROS type name", sent_with(rekey(counter, type_name="std_msgs/msg/Int32"))),
        ("a Put under a domain other than 0", sent_with(rekey(ratio, domain=1))),
        ("a Put on another topic of the same type", sent_with(edited(lambda specs: [setattr(s, "key", s.key.replace("/counter/", "/count/", 1)) for s in specs]))),
        ("a namespaced topic written with a leading slash", sent_with(edited(lambda specs: [setattr(s, "key", s.key.replace("0/robot/chatter/", "0//robot/chatter/", 1)) for s in specs]))),
        ("a namespaced topic with its slashes mangled to `%`", sent_with(edited(lambda specs: [setattr(s, "key", s.key.replace("0/robot/chatter/", "0/%robot%chatter/", 1)) for s in specs]))),
        ("a topic whose key is over the bound the link is declared with", sent_with(edited(lambda specs: setattr(specs[3], "key", key_of("/robot/" + "x" * 30, "String"))))),
        ("a Put on a topic the exam does not name", sent_with(edited(lambda specs: setattr(specs[0], "key", key_of("/other", "Int32"))))),
        ("an Int32 payload cut to three bytes of its value", sent_with(repayload(counter, lambda p: p[:-1]))),
        ("a Float64 payload cut to four bytes of its value", sent_with(repayload(ratio, lambda p: p[:8]))),
        ("a Bool payload of 2", sent_with(repayload(flag, lambda p: p[:4] + bytes([2])))),
        ("a payload with a big-endian CDR header", sent_with(repayload(counter, lambda p: bytes([0, 0, 0, 0]) + p[4:]))),
        ("a String payload whose length disagrees with its text", sent_with(repayload(chatter, lambda p: p[:4] + (len(p) - 8 + 1).to_bytes(4, "little") + p[8:]))),
        ("a Float64 value that another round published", sent_with(edited(lambda specs: setattr(specs[5], "payload", specs[1].payload)))),
        ("the Puts of a round written in another order", sent_with(edited(lambda specs: specs.__setitem__(slice(0, 2), [specs[1], specs[0]])))),
        ("a round of Puts missing", sent_with(schedule()[: -len(TOPICS)])),
        ("a fourth round of Puts", sent_with([*schedule(), *schedule()[: len(TOPICS)]])),
        ("one Put missing", sent_with(schedule()[:-1])),
        ("a Put that skips a sequence number in its frame", [good[i].replace(framed(put_frame(3, schedule()[3])).hex(), framed(put_frame(9, schedule()[3])).hex(), 1) if i == first else good[i] for i in range(len(good))]),
        ("a subscription kept after the close", [good[i].replace("subscription=none", "subscription=1", 1) if i == kinds["closed"][0] else good[i] for i in range(len(good))]),
        ("a close with another reason", [good[i].replace("reason=0", "reason=1", 1) if i == kinds["closed"][0] else good[i] for i in range(len(good))]),
        ("a local close that wrote nothing", [good[i].replace("wrote=02002300", "wrote=-", 1) if i == kinds["closed"][0] else good[i] for i in range(len(good))]),
    ]
    return out


def transcript_controls() -> int:
    good = good_lines()
    cases, refusals = judge(good)
    _need((cases, refusals) == (PINNED_CASES - PINNED_REFUSALS, PINNED_REFUSALS), f"clienttopics: the honest transcript is {cases} cases and {refusals} refusals")
    refused = 0
    for label, lines in transcript_mutations():
        if lines == good:
            raise TopicsExamError(f"control: {label} did not change the transcript")
        try:
            judge(lines)
        except TopicsExamError:
            refused += 1
            continue
        raise TopicsExamError(f"control: the topics judge accepted {label}")
    return refused


def all_controls() -> int:
    return transcript_controls() + reference_controls()


# What the item fixes, held here as well so the gate stays correct after the item moves to .tasks/terminal.
PINNED_CASES = 25
PINNED_REFUSALS = len(REFUSALS)
PINNED_CONTROLS = 85


def item_pins() -> tuple[int, int]:
    """The case and control counts the item's acceptances fix, or (0, 0) when the item is not in `.tasks/items`."""
    if not ITEM.is_file():
        return 0, 0
    text = ITEM.read_text(encoding="utf-8")
    cases = re.search(r'h\.count "casesObserved" (\d+)', text)
    controls = re.search(r'h\.count "negativeControlsRefused" (\d+)', text)
    return (int(cases.group(1)) if cases else 0, int(controls.group(1)) if controls else 0)
