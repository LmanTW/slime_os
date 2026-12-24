"""Judge what a Profile 0 session with the router role reads of a ROS service, from what the Rust test prints.

`rmw_zenohd` forwards a call to a queryable declared complete. A Profile 0 session with the router role must read two forms
that no session read before: the info extension `21 01` of a queryable declaration, and the service form of a REQUEST. This exam
judges the opt-in that reads them, and the refusals that stay for every other session.

The Rust test `zenoh_profile0::router_decoder_tests::the_router_decoder_exam` drives two listeners with the router role through
the handshake of each captured run, feeds one the declarations the server wrote and the other the calls the caller wrote, and
prints one `[zenoh-exam] routerdec ...` line for each thing it did. The runs are the three of `zenoh_rmw_router_forward_data`.
This module builds the whole transcript from the captured bytes and `zenoh_wire`, and the Rust must print it, line for line:

* the router's INIT_ACK to each session, so the transcript binds the run the Rust was fed;
* the alias of the queryable the session read and whether it was declared complete;
* for each call, the request id, the timeout and the bytes after the key, which equal the caller's bytes after the key;
* that the session released the call, so the next call is not refused;
* six refusals with the class each is refused as, each with the batch it was fed.

The bytes are the captures'. The session's own bytes are not fixtures. Like the other judges, this one is trusted only after it
refuses a mutation of an honest transcript.
"""

from __future__ import annotations

import re

import zenoh_queries_exam as queries
import zenoh_rmw_service_exam as zenoh_service
import zenoh_rmw_router_forward_data as data
import zenoh_rmw_router_forward_exam as forward
import zenoh_wire
from harness import ROOT

ITEM = ROOT / ".tasks" / "items" / "zenoh-rmw-router-decoder.zt"

KIND = "routerdec"
# The id of the queryable every captured server declared.
QUERYABLE_ID = 1
TIMEOUT_MS = 600_000

# How many declaration frames the server of each run wrote: the service and its two tokens, or the service alone.
DECLARED = {"forward-2": 3, "forward-notoken": 1, "unmatched": 3}

# (label, class). Each is refused on an input the exam builds, and the Rust test prints the input's bytes.
REFUSALS = (
    ("plain-session-refuses-the-complete-queryable", "unsupported-extension"),
    ("plain-session-refuses-the-service-request", "unsupported-extension"),
    ("router-refuses-another-queryable-extension", "unsupported-extension"),
    ("router-refuses-another-extension-header", "unsupported-extension"),
    ("router-refuses-a-call-under-an-unknown-alias", "invalid-keyexpr"),
    ("router-refuses-a-second-call", "request-limit"),
    ("router-refuses-a-release-with-no-call", "unexpected-message"),
    ("plain-session-refuses-a-release", "invalid-config"),
    ("client-session-refuses-a-call-with-no-queryable", "undeclared-key"),
)


class RouterDecoderExamError(Exception):
    pass


def _need(condition: bool, message: str) -> None:
    if not condition:
        raise RouterDecoderExamError(message)


def hexed(raw: bytes) -> str:
    return raw.hex() if raw else "-"


def runs() -> tuple[tuple, ...]:
    return data.RUNS


def declared(run) -> int:
    """How many declaration frames the server wrote: all of its frames but its answers."""
    return len(run[1][4]) - len(run[1][5])


def passed_on(run, number: int) -> bytes:
    """The bytes after the key of the caller's call, as the caller wrote them."""
    call = forward.call_message(run, number)
    length, after = zenoh_wire.read_leb128(call, 3)
    return call[after + length :]


def timeout_of(run, number: int) -> int:
    """The timeout of the call, read behind the QoS extension `a1 0d`, the target extension `b4 02` and the timeout header."""
    rest = passed_on(run, number)
    _need(rest[:5] == bytes([0xA1, 0x0D, 0xB4, 0x02, 0x26]), f"{run[0]}: call {number} does not open with the QoS, target and timeout extensions")
    return zenoh_wire.read_leb128(rest, 5)[0]


UNKNOWN_ALIAS = 9


def call_body(run) -> bytes:
    """The CDR body of the first call of a run, read from the caller's bytes."""
    return forward.caller.parse_call(bytes.fromhex(run[2][4][0]))["body"]


def call_attachment(run) -> bytes:
    return forward.caller.parse_call(bytes.fromhex(run[2][4][0]))["attachment"]


def withdraw_batch(run) -> bytes:
    """The FRAME in which the server withdraws its queryable, at the sequence number after its declarations."""
    return zenoh_wire.frame(data.INITIAL_SN + declared(run), queries.undeclare_queryable(QUERYABLE_ID))


def at_server_sequence(run, call: bytes) -> bytes:
    """The caller's call, its message untouched, in a FRAME at the sequence number the router used for the server's first
    forwarded frame, so a session that opened with that router takes the frame and only the queryable is missing."""
    sequence, _ = forward.frame_parts(bytes.fromhex(run[1][5][0]))
    return zenoh_wire.frame(sequence, forward.frame_parts(call)[1])


def refused_inputs() -> tuple[tuple[str, str, bytes], ...]:
    """(label, class, batch). Each input keeps every part the check it names needs and breaks only that part."""
    run = data.RUNS[0]
    declare = bytes.fromhex(run[1][4][0])
    first_call = bytes.fromhex(run[2][4][0])
    second = bytes.fromhex(run[2][4][1])
    other = declare.replace(bytes([0xC4, 0x01, 0x01, 0x21, 0x01]), bytes([0xC4, 0x01, 0x01, 0x21, 0x02]), 1)
    other_header = declare.replace(bytes([0xC4, 0x01, 0x01, 0x21, 0x01]), bytes([0xC4, 0x01, 0x01, 0x22, 0x01]), 1)
    _need(other != declare and other_header != declare and other != other_header, "an other extension did not change the declaration")
    # The captured call with its key replaced by an alias nobody declared: the REQUEST names alias 9 and keeps every other part.
    unknown_alias = zenoh_service.build_request(
        data.INITIAL_SN, 7, UNKNOWN_ALIAS, zenoh_service.TARGET_ALL_COMPLETE, call_body(run), call_attachment(run)
    )
    return (
        ("plain-session-refuses-the-complete-queryable", "unsupported-extension", declare),
        ("plain-session-refuses-the-service-request", "unsupported-extension", bytes.fromhex(run[2][4][0])),
        ("router-refuses-another-queryable-extension", "unsupported-extension", other),
        ("router-refuses-another-extension-header", "unsupported-extension", other_header),
        ("router-refuses-a-call-under-an-unknown-alias", "invalid-keyexpr", unknown_alias),
        # The first call is held, and this is the second: the first is the run's call 0, printed on its `call` line.
        ("router-refuses-a-second-call", "request-limit", second),
        ("router-refuses-a-release-with-no-call", "unexpected-message", b""),
        ("plain-session-refuses-a-release", "invalid-config", b""),
        # The captured call, its key in full, fed to a client-role session that declared no queryable: only the queryable is missing.
        ("client-session-refuses-a-call-with-no-queryable", "undeclared-key", at_server_sequence(run, first_call)),
    )


def check_runs() -> None:
    """What the captures say, so the transcript is about the router and not about the exam's own bytes."""
    forward.check_runs()
    for run in data.RUNS:
        _need(forward.queryable_of(run)[1] == (run[0] != "unmatched"), f"{run[0]}: the queryable's info extension does not match whether the router forwarded the call")
        _need(declared(run) == DECLARED[run[0]], f"{run[0]}: the server wrote {declared(run)} declaration frames, the item says {DECLARED[run[0]]}")
        for number in range(len(run[2][4])):
            _need(timeout_of(run, number) == TIMEOUT_MS, f"{run[0]}: call {number} does not carry the timeout {TIMEOUT_MS}")
            _need(len(passed_on(run, number)) <= 96, f"{run[0]}: call {number} holds more than 96 bytes after its key")


def good_lines() -> list[str]:
    check_runs()
    lines: list[str] = []
    for run in runs():
        name = run[0]
        alias, complete = forward.queryable_of(run)
        lines.append(f"{KIND} fed {name} server={run[1][1]} caller={run[2][1]}")
        lines.append(f"{KIND} queryable {name} alias={alias} complete={'yes' if complete else 'no'}")
        lines.append(f"{KIND} withdrawn {name} batch={hexed(withdraw_batch(run))} alias=none complete=no")
        if not complete:
            # A session with no router role takes the declaration without the extension and keeps neither the alias nor the flag.
            lines.append(f"{KIND} plain-queryable {name} alias=none complete=no")
        for number in range(len(run[2][4])):
            call = forward.call_message(run, number)
            lines.append(
                f"{KIND} call {name} {number} id={forward.request_id(call)} timeout={timeout_of(run, number)} passed-on={hexed(passed_on(run, number))}"
            )
            lines.append(f"{KIND} released {name} {number} request=none")
        lines.append(f"{KIND} ok {name}")
    for label, cls, raw in refused_inputs():
        lines.append(f"{KIND} refused {label} {cls} {hexed(raw)}")
    return lines


def judge(lines: list[str]) -> tuple[int, int]:
    """The printed transcript must equal the one built here, line for line. Returns (cases, refusals)."""
    wanted = good_lines()
    for line in lines:
        _need(line.startswith(f"{KIND} "), f"{KIND}: a record that is not a router decoder exam line: {line!r}")
        _need(line == line.strip() and "  " not in line, f"{KIND}: a line with stray spaces: {line!r}")
    missing = [line for line in wanted if line not in lines]
    extra = [line for line in lines if line not in wanted]
    _need(not missing, f"{KIND} lines missing: {[m[:90] for m in missing[:3]]}")
    _need(not extra, f"{KIND} lines the exam does not build: {[x[:90] for x in extra[:3]]}")
    _need(len(lines) == len(wanted), f"{KIND}: {len(lines)} lines, the exam builds {len(wanted)}; a line is repeated")
    _need(lines == wanted, f"{KIND}: the lines are not in the order the exam runs them")
    refusals = sum(1 for line in wanted if line.startswith(f"{KIND} refused "))
    return len(wanted) - refusals, refusals


# ------------------------------------------------------------------------------------------------ the controls


def both_frames_of_first(saved):
    """The first run's server frame with its queryable written without the info extension."""
    runs_ = [list(run) for run in saved]
    server_side = list(runs_[0][1])
    frames = list(server_side[4])
    frames[0] = frames[0].replace("c401012101", "440101", 1)
    server_side[4] = tuple(frames)
    runs_[0][1] = tuple(server_side)
    return tuple(tuple(run) for run in runs_)


def reference_controls() -> int:
    """The captures corrupted in turn: each corruption must be refused by `check_runs` for the reason named."""
    check_runs()
    saved = data.RUNS
    saved_declared = dict(DECLARED)

    def both_sides(change):
        """The caller's first call and the REQUEST the router forwarded for it, changed alike, so the pass-through rule the
        forward exam judges still holds and only this exam's own check can refuse the change."""
        runs_ = [list(run) for run in saved]
        caller_side = list(runs_[0][2])
        server_side = list(runs_[0][1])
        calls = list(caller_side[4])
        forwarded = list(server_side[5])
        calls[0] = change(calls[0])
        forwarded[0] = change(forwarded[0])
        caller_side[4] = tuple(calls)
        server_side[5] = tuple(forwarded)
        runs_[0][2] = tuple(caller_side)
        runs_[0][1] = tuple(server_side)
        return tuple(tuple(run) for run in runs_)

    cases = [
        ("a call with another timeout", both_sides(lambda h: h.replace("26c0cf24", "26c0cf25", 1)), "does not carry the timeout"),
        ("a call with another target", both_sides(lambda h: h.replace("b40226", "b50226", 1)), "does not open with"),
    ]

    def unmatched_declared(change):
        """The unmatched run's first server frame changed, and nothing else."""
        runs_ = [list(run) for run in saved]
        server_side = list(runs_[2][1])
        frames = list(server_side[4])
        frames[0] = change(frames[0])
        server_side[4] = tuple(frames)
        runs_[2][1] = tuple(server_side)
        return tuple(tuple(run) for run in runs_)

    cases += [
        # The unmatched run's queryable gains the extension, so it would be forwarded to.
        ("an unmatched queryable that gained the info extension", unmatched_declared(lambda h: h.replace("9e2108440101", "9e2108c401012101", 1)), "does not match whether the router forwarded"),
        # The matched run's queryable loses it.
        ("a matched queryable that lost the info extension", both_frames_of_first(saved), "does not match whether the router forwarded"),
    ]
    refused = 0
    try:
        for label, runs_, reason in cases:
            data.RUNS = runs_
            try:
                check_runs()
            except (RouterDecoderExamError, forward.RouterForwardExamError, IndexError, ValueError) as error:
                _need(isinstance(error, RouterDecoderExamError) and reason in str(error), f"control: {label} was refused for another reason: {error!r}")
                refused += 1
                continue
            raise RouterDecoderExamError(f"control: the reference check accepted {label}")
        data.RUNS = saved
        DECLARED["forward-2"] = 2
        try:
            check_runs()
        except RouterDecoderExamError as error:
            _need("declaration frames" in str(error), f"control: a wrong declaration count was refused for another reason: {error!r}")
            refused += 1
        else:
            raise RouterDecoderExamError("control: the reference check accepted a wrong declaration count")
    finally:
        data.RUNS = saved
        DECLARED.clear()
        DECLARED.update(saved_declared)
    return refused


def transcript_mutations() -> list[tuple[str, list[str]]]:
    good = good_lines()

    def swapped(first: int, second: int) -> list[str]:
        out = list(good)
        out[first], out[second] = out[second], out[first]
        return out

    def replaced(index: int, text: str) -> list[str]:
        return [text if i == index else line for i, line in enumerate(good)]

    kinds = {kind: [i for i, line in enumerate(good) if line.startswith(f"{KIND} {kind} ")] for kind in ("fed", "queryable", "withdrawn", "plain-queryable", "call", "released", "ok", "refused")}
    out: list[tuple[str, list[str]]] = [
        ("an empty transcript", []),
        ("a line that is not a router decoder exam line", [*good, "service ok client-1"]),
        ("a line repeated", [*good, good[0]]),
        ("a line with a doubled space", [good[1].replace(" ", "  ", 1), good[0], *good[2:]]),
        ("the first two lines swapped", swapped(0, 1)),
        ("the first and last lines swapped", swapped(0, len(good) - 1)),
        ("a call moved ahead of its queryable", swapped(kinds["queryable"][0], kinds["call"][0])),
        ("a release moved ahead of its call", swapped(kinds["call"][0], kinds["released"][0])),
        ("a refusal moved ahead of the runs", swapped(kinds["fed"][0], kinds["refused"][0])),
        ("the first two refusals swapped", swapped(kinds["refused"][0], kinds["refused"][1])),
    ]
    for index, line in enumerate(good):
        out.append((f"line {index} missing ({line[:44]})", [*good[:index], *good[index + 1 :]]))
    for kind in ("fed", "call"):
        for index in kinds[kind]:
            fields = good[index].split(" ")
            last = fields[-1]
            changed = last[:-1] + ("0" if last[-1] != "0" else "1")
            out.append((f"{kind} line {index} with a changed last field", [*good[:index], " ".join([*fields[:-1], changed]), *good[index + 1 :]]))
    classes = sorted({line.split(" ")[3] for line in good if line.startswith(f"{KIND} refused ")})
    for cls in classes:
        index = next(i for i in kinds["refused"] if good[i].split(" ")[3] == cls)
        other = next(c for c in classes if c != cls)
        out.append((f"the {good[index].split(' ')[2]} refusal reported as {other}", replaced(index, good[index].replace(f" {cls} ", f" {other} ", 1))))
    withdrawn = kinds["withdrawn"][0]
    plain = kinds["plain-queryable"][0]
    out += [
        ("a withdrawn queryable still complete", replaced(withdrawn, good[withdrawn].replace("complete=no", "complete=yes", 1))),
        ("a withdrawn queryable that kept its alias", replaced(withdrawn, good[withdrawn].replace("alias=none", "alias=1", 1))),
        ("a plain session that kept the alias", replaced(plain, good[plain].replace("alias=none", "alias=1", 1))),
        ("a plain session that read the queryable complete", replaced(plain, good[plain].replace("complete=no", "complete=yes", 1))),
    ]
    first_queryable = kinds["queryable"][0]
    last_queryable = kinds["queryable"][2]
    first_call = kinds["call"][0]
    out += [
        ("a complete queryable read as incomplete", replaced(first_queryable, good[first_queryable].replace("complete=yes", "complete=no", 1))),
        ("an incomplete queryable read as complete", replaced(last_queryable, good[last_queryable].replace("complete=no", "complete=yes", 1))),
        ("a queryable under alias 2", replaced(first_queryable, good[first_queryable].replace("alias=1", "alias=2", 1))),
        ("a queryable with no alias", replaced(first_queryable, good[first_queryable].replace("alias=1", "alias=none", 1))),
        ("a call under the router's id", replaced(first_call, good[first_call].replace("id=7", "id=1", 1))),
        ("a call with another timeout", replaced(first_call, good[first_call].replace("timeout=600000", "timeout=60000", 1))),
        ("a call with nothing passed on", replaced(first_call, re.sub(r"passed-on=\S+", "passed-on=-", good[first_call], count=1))),
        ("a call that passes on the first byte only", replaced(first_call, re.sub(r"passed-on=(\w\w)\w+", r"passed-on=\1", good[first_call], count=1))),
        ("a call that passes on a byte too many", replaced(first_call, good[first_call] + "00")),
        ("a release that left a request held", replaced(kinds["released"][0], good[kinds["released"][0]].replace("request=none", "request=7", 1))),
    ]
    for index in kinds["refused"]:
        fields = good[index].split(" ")
        if fields[-1] == "-":
            continue
        out.append((f"the {fields[2]} refusal with no input bytes", [*good[:index], " ".join([*fields[:-1], "-"]), *good[index + 1 :]]))
    return out


def transcript_controls() -> int:
    good = good_lines()
    cases, refusals = judge(good)
    _need((cases, refusals) == (PINNED_CASES - PINNED_REFUSALS, PINNED_REFUSALS), f"{KIND}: the honest transcript is {cases} cases and {refusals} refusals")
    refused = 0
    seen: dict[tuple[str, ...], str] = {}
    for label, lines in transcript_mutations():
        if lines == good:
            raise RouterDecoderExamError(f"control: {label} did not change the transcript")
        if tuple(lines) in seen:
            raise RouterDecoderExamError(f"control: {label} equals {seen[tuple(lines)]}")
        seen[tuple(lines)] = label
        try:
            judge(lines)
        except RouterDecoderExamError:
            refused += 1
            continue
        raise RouterDecoderExamError(f"control: the router decoder judge accepted {label}")
    return refused


def all_controls() -> int:
    return transcript_controls() + reference_controls()


# What the item fixes, held here as well so the gate stays correct after the item is closed and moved to .tasks/terminal.
PINNED_CASES = 32
PINNED_REFUSALS = len(REFUSALS)
PINNED_CONTROLS = 82


def item_pins() -> tuple[int, int]:
    """The case and control counts the item's acceptances fix, or (0, 0) when the item is not in `.tasks/items`."""
    if not ITEM.is_file():
        return 0, 0
    text = ITEM.read_text(encoding="utf-8")
    cases = re.search(r'h\.count "casesObserved" (\d+)', text)
    controls = re.search(r'h\.count "negativeControlsRefused" (\d+)', text)
    return (int(cases.group(1)) if cases else 0, int(controls.group(1)) if controls else 0)
