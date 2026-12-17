"""Judge a client-role link that serves a ROS service call, from what the Rust test prints.

The session serves a call (`zenoh-rmw-service`), and the link ignores query events, so no owner of a link can serve one. This
exam judges the two calls that change that: a link with the client role queues the declaration of its queryable, and it
queues the answer to the call its session holds. The owner reads the call from the session after a pump, as it reads a
token set, so the link raises no notice for a query.

The Rust tests under `zenoh_link::service_tests` drive a client-role link through the handshake of the runs of
`zenoh_rmw_service_data`, which `rmw_zenohd` wrote, through a scripted byte stream, fed in two ways. The link declares the
service and the tokens of the node and of its service server, takes the REQUEST the router forwarded, and answers it. They
print one `[zenoh-exam] servicelink ...` line for each thing they did. This module builds the whole transcript from the
captured bytes and the service exam's builders, and the Rust must print it, line for line:

* the bytes the link wrote before the request: the client INIT_SYN, the OPEN_SYN that echoes the router's cookie, the
  declaration of the service key alias and of the queryable with the info extension, and the tokens of the node and of its
  service server, each behind its stream length;
* what the session held of the REQUEST after the link pumped it: the id, the body and the attachment;
* the bytes the link wrote in answer, and that the session then held no request;
* seven refusals, each with the class it is refused as, and what the busy refusal left behind.

The router is not in this exam, and neither is a stock ROS node. The captures are the two the service exam holds, with its
derived third request. Like the other judges, this one is trusted only after it refuses a mutation of an honest transcript.
"""

from __future__ import annotations

import re

import zenoh_rmw_service_exam as svc
import zenoh_wire
from harness import ROOT

ITEM = ROOT / ".tasks" / "items" / "zenoh-rmw-service-link.zt"

KIND = "servicelink"
MODES = ("whole", "bytewise")

# (label, class). Each is refused by the link before it writes a byte.
REFUSALS = (
    ("answer-with-no-client-role", "invalid-config"),
    ("answer-before-any-request", "unexpected-message"),
    ("queryable-before-the-session-is-open", "not-open"),
    ("second-queryable", "queryable-limit"),
    ("queryable-while-the-send-slot-is-busy", "send-busy"),
    ("answer-while-the-send-slot-is-busy", "send-busy"),
    ("queryable-with-a-key-over-the-bound", "over-bound"),
)
BUSY_ANSWER = "answer-while-the-send-slot-is-busy"
BUSY_QUERYABLE = "queryable-while-the-send-slot-is-busy"
# The refusals after which the stream is shown to have taken no byte, and the two after which the declaration is retried.
UNTOUCHED = (
    "answer-with-no-client-role",
    "answer-before-any-request",
    "queryable-before-the-session-is-open",
    "second-queryable",
    "queryable-with-a-key-over-the-bound",
)
RETRIED = ("queryable-before-the-session-is-open", "queryable-with-a-key-over-the-bound")
# The two busy refusals leave a token waiting in the send slot. Once the stream is free it takes that batch and no byte more.
# Each is (frames written before the filler, id of the filler token): the queryable case has written none, the answer case the
# service and the two tokens.
BUSY_FILLER = {BUSY_QUERYABLE: (0, svc.entity.NODE_ID), BUSY_ANSWER: (3, svc.entity.NODE_ID + 1)}


class ServiceLinkExamError(Exception):
    pass


def _need(condition: bool, message: str) -> None:
    if not condition:
        raise ServiceLinkExamError(message)


def hexed(data: bytes) -> str:
    return data.hex() if data else "-"


def framed(batch: bytes) -> bytes:
    return zenoh_wire.stream(batch)


def check_runs() -> None:
    try:
        svc.check_runs()
    except svc.ServiceExamError as error:
        raise ServiceLinkExamError(str(error)) from error


def filler_bytes(label: str) -> bytes:
    """The batch a busy refusal left waiting in the send slot: the node token under the id the test gave it, behind its stream length."""
    number, ident = BUSY_FILLER[label]
    return framed(zenoh_wire.frame(svc.INITIAL_SN + number, svc.token.declare_bytes(ident, svc.entity.keys()[svc.entity.NODE_ID])))


def before_request(ack_hex: str) -> bytes:
    """Everything the link wrote before the request: the handshake, the service and the two tokens, behind stream lengths."""
    return b"".join(framed(svc.written(step, ack_hex)) for step in svc.STEPS)


def answer_bytes(forwarded_hex: str) -> bytes:
    return framed(svc.answer_frame(svc.parse_request(bytes.fromhex(forwarded_hex))))


# -------------------------------------------------------------------------------------------- the transcript


def good_lines() -> list[str]:
    check_runs()
    lines: list[str] = []
    for name, _syn, ack, open_ack, forwarded in svc.all_runs():
        request = svc.parse_request(bytes.fromhex(forwarded))
        lines.append(f"{KIND} fed {name} {ack} {open_ack} {forwarded}")
        for mode in MODES:
            lines.append(f"{KIND} sent {name} {mode} {hexed(before_request(ack))}")
            lines.append(f"{KIND} request {name} {mode} id={request['id']} body={request['body'].hex()} attachment={request['attachment'].hex()}")
            lines.append(f"{KIND} notices {name} {mode} after-request=0")
            lines.append(f"{KIND} answered {name} {mode} wrote={hexed(answer_bytes(forwarded))} request=none")
            lines.append(f"{KIND} ok {name}-{mode}")
    first = svc.parse_request(bytes.fromhex(svc.data.RUNS[0][4]))
    for refused, cls in REFUSALS:
        lines.append(f"{KIND} refused {refused} {cls}")
        if refused in UNTOUCHED:
            lines.append(f"{KIND} untouched {refused} wrote=none")
        if refused in BUSY_FILLER:
            lines.append(f"{KIND} untouched {refused} wrote={hexed(filler_bytes(refused))}")
        if refused in RETRIED:
            lines.append(f"{KIND} retried {refused} retry=queued")
        if refused == BUSY_QUERYABLE:
            lines.append(f"{KIND} kept {refused} retry=queued")
        if refused == BUSY_ANSWER:
            lines.append(f"{KIND} kept {refused} request={first['id']}")
    return lines


def judge(lines: list[str]) -> tuple[int, int]:
    """The printed transcript must equal the one built here, line for line. Returns (cases, refusals)."""
    wanted = good_lines()
    for line in lines:
        _need(line.startswith(f"{KIND} "), f"{KIND}: a record that is not a service link exam line: {line!r}")
        _need(line == line.strip() and "  " not in line, f"{KIND}: a line with stray spaces: {line!r}")
    missing = [line for line in wanted if line not in lines]
    extra = [line for line in lines if line not in wanted]
    _need(not missing, f"{KIND} lines missing: {[m[:90] for m in missing[:3]]}")
    _need(not extra, f"{KIND} lines the exam does not build: {[e[:90] for e in extra[:3]]}")
    _need(len(lines) == len(wanted), f"{KIND}: {len(lines)} lines, the exam builds {len(wanted)}; a line is repeated")
    _need(lines == wanted, f"{KIND}: the lines are not in the order the exam runs them")
    refusals = sum(1 for line in wanted if line.startswith(f"{KIND} refused "))
    return len(wanted) - refusals, refusals


# ------------------------------------------------------------------------------------------------ the controls


def reference_controls() -> int:
    """The capture controls of the service exam, which this exam builds on. The link's bytes have transcript controls only."""
    try:
        return svc.reference_controls()
    except svc.ServiceExamError as error:
        raise ServiceLinkExamError(f"control: the capture controls failed: {error}") from error


def transcript_mutations() -> list[tuple[str, list[str]]]:
    good = good_lines()

    def swapped(first: int, second: int) -> list[str]:
        out = list(good)
        out[first], out[second] = out[second], out[first]
        return out

    def replaced(index: int, text: str) -> list[str]:
        return [text if i == index else line for i, line in enumerate(good)]

    kinds = {kind: [i for i, line in enumerate(good) if line.startswith(f"{KIND} {kind} ")] for kind in ("fed", "sent", "request", "notices", "answered", "ok", "refused", "untouched", "retried", "kept")}
    out: list[tuple[str, list[str]]] = [
        ("an empty transcript", []),
        ("a line that is not a service link exam line", [*good, "service ok service-1"]),
        ("a line repeated", [*good, good[0]]),
        ("a line with a doubled space", [good[1].replace(" ", "  ", 1), good[0], *good[2:]]),
        ("a line with trailing space", [good[1] + " ", good[0], *good[2:]]),
        ("the first two lines swapped", swapped(0, 1)),
        ("the first and last lines swapped", swapped(0, len(good) - 1)),
        ("two modes of one run swapped", swapped(kinds["sent"][0], kinds["sent"][1])),
        ("the answer moved ahead of the request", swapped(kinds["request"][0], kinds["answered"][0])),
        ("the first two refusals swapped", swapped(kinds["refused"][0], kinds["refused"][1])),
        ("a refusal moved ahead of the runs", swapped(kinds["fed"][0], kinds["refused"][0])),
    ]
    for index, line in enumerate(good):
        out.append((f"line {index} missing ({line[:44]})", [*good[:index], *good[index + 1 :]]))
    for kind in ("fed", "sent", "request", "answered"):
        for index in kinds[kind]:
            fields = good[index].split(" ")
            last = fields[-1]
            changed = last[:-1] + ("0" if last[-1] != "0" else "1")
            out.append((f"{kind} line {index} with a changed last field", [*good[:index], " ".join([*fields[:-1], changed]), *good[index + 1 :]]))
    classes = sorted({line.split(" ")[3] for line in good if line.startswith(f"{KIND} refused ")})
    for cls in classes:
        index = next(i for i in kinds["refused"] if good[i].split(" ")[3] == cls)
        other = next(c for c in classes if c != cls)
        out.append((f"the {good[index].split(' ')[2]} refusal reported as {other}", replaced(index, good[index].replace(f" {cls}", f" {other}", 1))))

    first_ack = svc.data.RUNS[0][2]
    first_forwarded = svc.data.RUNS[0][4]
    sent = hexed(before_request(first_ack))
    queryable = framed(svc.written("declare-service", first_ack)).hex()
    node = framed(svc.written("declare-node-token", first_ack)).hex()
    server = framed(svc.written("declare-server-token", first_ack)).hex()
    sent_line = kinds["sent"][0]

    def sent_with(change) -> list[str]:
        return replaced(sent_line, good[sent_line].replace(sent, change(sent), 1))

    answer = answer_bytes(first_forwarded).hex()
    answered_line = kinds["answered"][0]
    none_lines = [i for i in kinds["untouched"] if good[i].endswith("wrote=none")]
    busy_queryable = next(i for i in kinds["untouched"] if f" {BUSY_QUERYABLE} " in good[i])
    busy_answer = next(i for i in kinds["untouched"] if f" {BUSY_ANSWER} " in good[i])
    kept_answer = next(i for i in kinds["kept"] if f" {BUSY_ANSWER} " in good[i])
    kept_queryable = next(i for i in kinds["kept"] if f" {BUSY_QUERYABLE} " in good[i])

    def answered_with(change) -> list[str]:
        return replaced(answered_line, good[answered_line].replace(answer, change(answer), 1))

    out += [
        ("a queryable declared without the info extension", sent_with(lambda s: s.replace(queryable, queryable.replace("2101", "", 1), 1))),
        ("a queryable written after the tokens", sent_with(lambda s: s.replace(queryable + node + server, node + server + queryable, 1))),
        ("the node token written before the queryable", sent_with(lambda s: s.replace(queryable + node, node + queryable, 1))),
        ("a server token declared as a client token", sent_with(lambda s: s.replace(server, server.replace("2f53532f", "2f53432f", 1), 1))),
        ("a declaration frame that skips a sequence number", sent_with(lambda s: s.replace(node, node.replace(f"{svc.INITIAL_SN + 1:02x}", f"{svc.INITIAL_SN + 5:02x}", 1), 1))),
        ("a link that wrote the answer before the request arrived", sent_with(lambda s: s + answer)),
        ("an answer whose put has no attachment", answered_with(lambda a: a.replace("8143", "01", 1))),
        ("an answer on another request id", answered_with(lambda a: a.replace("fb01", "fb02", 1))),
        ("an answer that repeats another sequence number", answered_with(lambda a: a.replace("0100000000000000" + "00ca9a3b", "0200000000000000" + "00ca9a3b", 1))),
        ("an answer with no RESPONSE_FINAL", answered_with(lambda a: a[: -len("9a01210d")])),
        ("an answer at the sequence number of the last token", answered_with(lambda a: a.replace(f"25{svc.ANSWER_SN:02x}", f"25{svc.ANSWER_SN - 1:02x}", 1))),
        ("a link that holds the request after the answer", replaced(answered_line, good[answered_line].replace("request=none", "request=1", 1))),
        ("the derived request answered with the first capture's reply", replaced(kinds["answered"][-1], good[kinds["answered"][-1]].replace(good[kinds["answered"][-1]].split(" ")[4], good[answered_line].split(" ")[4], 1))),
        ("a request line that reports the attachment as the body", replaced(kinds["request"][0], good[kinds["request"][0]].replace("attachment=", "attachmentx=", 1))),
        ("a busy answer that dropped the request", replaced(kept_answer, good[kept_answer].replace("request=1", "request=none", 1))),
        ("a busy answer that kept another request", replaced(kept_answer, good[kept_answer].replace("request=1", "request=7", 1))),
        ("a busy queryable that left the session holding it", replaced(kept_queryable, good[kept_queryable].replace("retry=queued", "retry=queryable-limit", 1))),
        ("a call that raised a notice", replaced(kinds["notices"][0], good[kinds["notices"][0]].replace("after-request=0", "after-request=1", 1))),
        ("a call that raised a notice only in bytewise mode", replaced(kinds["notices"][1], good[kinds["notices"][1]].replace("after-request=0", "after-request=1", 1))),
        ("a refusal that wrote bytes", replaced(none_lines[0], good[none_lines[0]].replace("wrote=none", "wrote=d4", 1))),
        ("the last refusal that wrote bytes", replaced(none_lines[-1], good[none_lines[-1]].replace("wrote=none", "wrote=d4", 1))),
        ("a busy queryable that left a byte behind the held batch", replaced(busy_queryable, good[busy_queryable] + "d4")),
        ("a busy answer that left a byte behind the held batch", replaced(busy_answer, good[busy_answer] + "d4")),
        ("a busy queryable that took the held batch away", replaced(busy_queryable, good[busy_queryable].rsplit("=", 1)[0] + "=-")),
        ("a busy answer that took the held batch away", replaced(busy_answer, good[busy_answer].rsplit("=", 1)[0] + "=-")),
        ("a busy answer whose held batch was another token", replaced(busy_answer, good[busy_answer][:-1] + ("0" if good[busy_answer][-1] != "0" else "1"))),
        ("a queryable kept after it was refused before the session opened", replaced(kinds["retried"][0], good[kinds["retried"][0]].replace("retry=queued", "retry=queryable-limit", 1))),
        ("an alias kept after a key over the bound", replaced(kinds["retried"][1], good[kinds["retried"][1]].replace("retry=queued", "retry=over-bound", 1))),
        ("a busy queryable whose retry was never tried", replaced(kept_queryable, good[kept_queryable].replace("retry=queued", "retry=-", 1))),
    ]
    return out


def transcript_controls() -> int:
    good = good_lines()
    cases, refusals = judge(good)
    _need((cases, refusals) == (PINNED_CASES - PINNED_REFUSALS, PINNED_REFUSALS), f"{KIND}: the honest transcript is {cases} cases and {refusals} refusals")
    refused = 0
    seen: dict[tuple[str, ...], str] = {}
    for label, lines in transcript_mutations():
        if lines == good:
            raise ServiceLinkExamError(f"control: {label} did not change the transcript")
        if tuple(lines) in seen:
            raise ServiceLinkExamError(f"control: {label} equals {seen[tuple(lines)]}")
        seen[tuple(lines)] = label
        try:
            judge(lines)
        except ServiceLinkExamError:
            refused += 1
            continue
        raise ServiceLinkExamError(f"control: the service link judge accepted {label}")
    return refused


def all_controls() -> int:
    return transcript_controls() + reference_controls()


# What the item fixes, held here as well so the gate stays correct after the item is closed and moved to
# .tasks/terminal. While the item is open its stored predicates are compared with these. Both are exact.
PINNED_CASES = 51
PINNED_REFUSALS = len(REFUSALS)
PINNED_CONTROLS = 128


def item_pins() -> tuple[int, int]:
    """The case and control counts the item's acceptances fix, or (0, 0) when the item is not in `.tasks/items`."""
    if not ITEM.is_file():
        return 0, 0
    text = ITEM.read_text(encoding="utf-8")
    cases = re.search(r'h\.count "casesObserved" (\d+)', text)
    controls = re.search(r'h\.count "negativeControlsRefused" (\d+)', text)
    return (int(cases.group(1)) if cases else 0, int(controls.group(1)) if controls else 0)
