"""Judge the stack line that the Zenoh service prints in the compositions `sel4-zenoh-service` and `sel4-zenoh-service-fault`.

`zenoh_stack_boot_exam` judges the line in the four-holder composition. The service prints the same line in every composition
that runs it. This module holds the other two compositions to the same rules, and reads nothing from the Rust:

* the line is the judge of `zenoh_stack_boot_exam`: one line, the last line of the service, `used` above `above` and at most
  the stack the component declares in `main.rs`;
* the line of `sel4-zenoh-service` sits in a transcript that `zenoh_service_peer_exam` accepts, and the line of
  `sel4-zenoh-service-fault` sits in one that `zenoh_service_fault_exam` accepts. A composition's own rules are not
  weakened by the line.

The number is one build profile on two compositions. It is not pinned. The two compositions need not print the same number.

The lines come from the guest, so the judge is trusted only after it refuses a mutation of an honest transcript.
"""

from __future__ import annotations

import zenoh_service_arm as arm
import zenoh_service_fault_exam as fault
import zenoh_service_peer_exam as peer
import zenoh_stack_boot_exam as boot

SERVICE = arm.SERVICE
PLAIN = "sel4-zenoh-service"
FAULT = "sel4-zenoh-service-fault"
PEER_NAME = peer.PEER_NAME
CLOSED = f"[{PEER_NAME}] session closed"


class StackCompositionsError(Exception):
    pass


def _need(condition: bool, message: str) -> None:
    if not condition:
        raise StackCompositionsError(message)


def _service(lines: list[str]) -> list[str]:
    return [line for line in lines if line.startswith(f"[{SERVICE}] ")]


def _stack(lines: list[str]) -> int:
    try:
        used, _span, _declared = boot.judge(_service(lines))
    except boot.StackBootError as error:
        raise StackCompositionsError(str(error)) from error
    return used


def judge_plain(lines: list[str]) -> int:
    """The lines of the service and the peer in `sel4-zenoh-service`. Returns the depth the service reached."""
    try:
        peer.judge(lines)
    except (peer.PeerExamError, arm.ArmError) as error:
        raise StackCompositionsError(str(error)) from error
    return _stack(lines)


def judge_fault(lines: list[str]) -> int:
    """The lines of the four components in `sel4-zenoh-service-fault`. Returns the depth the service reached."""
    try:
        fault.judge(lines)
    except (fault.FaultExamError, arm.ArmError) as error:
        raise StackCompositionsError(str(error)) from error
    return _stack(lines)


def _insert_before_peer_close(lines: list[str]) -> list[str]:
    at = lines.index(CLOSED)
    return [*lines[:at], boot.honest_line(), *lines[at:]]


def synthesize_plain() -> list[str]:
    return _insert_before_peer_close(peer.synthesize())


def synthesize_fault() -> list[str]:
    return _insert_before_peer_close(fault.synthesize())


def _without_stack(lines: list[str]) -> list[str]:
    return [line for line in lines if "stack used" not in line]


def _mutations(good: list[str]) -> list[tuple[str, list[str]]]:
    line = boot.honest_line()
    at = good.index(line)
    body = _without_stack(good)
    last_detach = max(i for i, x in enumerate(body) if x.startswith(f"[{SERVICE}] holder detached"))
    return [
        ("no stack line", body),
        ("two stack lines", [*good[: at + 1], line, *good[at + 1 :]]),
        ("the stack line before the last detach", [*body[:last_detach], line, *body[last_detach:]]),
        ("the stack line first", [line, *body]),
        ("used equal to the span", [*good[:at], boot.honest_line(used=boot.PAINT_DEPTH), *good[at + 1 :]]),
        ("used one byte above the declared stack", [*good[:at], boot.honest_line(used=boot.DECLARED + 1), *good[at + 1 :]]),
        ("used equal to the unpainted part", [*good[:at], boot.honest_line(used=14177), *good[at + 1 :]]),
        ("a declared stack one byte above the component's", [*good[:at], boot.honest_line(declared=boot.DECLARED + 1), *good[at + 1 :]]),
        ("a span of 40448", [*good[:at], boot.honest_line(span=40448), *good[at + 1 :]]),
        ("a field missing", [*good[:at], f"[{SERVICE}] stack used=19840 span=61440 above=14177", *good[at + 1 :]]),
        ("the stack line of the peer", [*good[:at], line.replace(f"[{SERVICE}]", f"[{PEER_NAME}]"), *good[at + 1 :]]),
    ]


def _refuse(label: str, judge, lines: list[str], good: list[str]) -> None:
    _need(lines != good, f"control: {label} did not change the transcript")
    try:
        judge(lines)
    except StackCompositionsError:
        return
    raise StackCompositionsError(f"control: the judge of {label} accepted it")


def controls() -> int:
    """Each honest transcript is accepted and every mutation of it is refused. Returns the number refused."""
    refused = 0
    for name, synthesize, judge in ((PLAIN, synthesize_plain, judge_plain), (FAULT, synthesize_fault, judge_fault)):
        good = synthesize()
        _need(judge(good) == 19840, f"{name}: the honest transcript was not accepted")
        seen: dict[tuple[str, ...], str] = {}
        for label, lines in _mutations(good):
            _need(tuple(lines) not in seen, f"control: {name}: {label} repeats {seen.get(tuple(lines))}")
            seen[tuple(lines)] = label
            _refuse(f"{name}: {label}", judge, lines, good)
            refused += 1
    return refused
