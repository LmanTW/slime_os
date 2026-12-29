#!/usr/bin/env python3

"""Judge how the network service serves a loopback listener row that admits two local clients.

The producer is the service's TCP engine, driven by a Rust test over a loopback device with real smoltcp sockets. The test prints one
`[net-exam] ...` line for each step it took: which holder asked for what, and the status the engine answered. This checker runs that
test and compares what it printed with `scripts/lib/network_service_peers_exam.py`, which states the expected answer for each step
from the declared rows. `--controls-only` proves, without Rust, that the judge refuses missing, extra, duplicated, reordered and
corrupted evidence, and that a run in which the exam's test did not run is not read as complete.

This is a checker of its own because the engine's statuses reach no other gate: the Zenoh slices read lines a Rust test of the Zenoh
library prints, and the network plane gates boot QEMU.
"""

from __future__ import annotations

import argparse
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))

import network_service_peers_exam as exam  # noqa: E402
from harness import ROOT  # noqa: E402

import devloop_observations  # noqa: E402


def fail(message: str) -> None:
    raise SystemExit(f"network service peers check failed: {message}")


def run_rust() -> str:
    command = ["cargo", "test", "-p", "slime-network-tcp-tests", "--locked", "two_peer_tests", "--", "--nocapture", "--test-threads=1"]
    result = subprocess.run(command, capture_output=True, text=True, cwd=ROOT)
    if result.returncode != 0:
        sys.stderr.write((result.stdout + result.stderr)[-4000:])
        fail(f"{' '.join(command)} exited {result.returncode}")
    return result.stdout + "\n" + result.stderr


def require_tests(output: str) -> None:
    missing = [name for name in exam.TESTS if name not in exam.tests_passed(output)]
    if missing:
        fail(f"the exam's tests did not run and pass ({len(missing)} of {len(exam.TESTS)}): {', '.join(missing)}")


def missing_test_control() -> int:
    """A run in which the exam's test did not run, failed or was ignored is not complete, and a run that passed with captured output
    is. Each case is judged here and counted when it is judged, so the count moves with the cases."""
    done = "test result: ok. 1 passed; 0 failed; 0 ignored"
    name = exam.TESTS[0]
    refused = 0
    for label, output in (
        ("missing", "test tcp::other::a_test ... ok\n" + done),
        ("failed", f"test {name} ... FAILED\ntest result: FAILED. 0 passed; 1 failed; 0 ignored"),
        ("ignored", f"test {name} ... ignored\ntest result: ok. 0 passed; 0 failed; 1 ignored"),
        ("not run", "test result: ok. 0 passed; 0 failed; 0 ignored"),
    ):
        if exam.tests_complete(output):
            fail(f"control: a run in which the exam's test was {label} was read as complete")
        refused += 1
    if not exam.tests_complete(f"test {name} ... [net-exam] x\nok\n{done}"):
        fail("control: a run that passed the exam's test with captured output was read as incomplete")
    return refused


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--controls-only", action="store_true", help="run the judge against its mutated evidence, with no Rust")
    arguments = parser.parse_args()
    try:
        refused_controls = exam.all_controls() + missing_test_control()
        item_cases, item_controls = exam.item_pins()
        positive, _ = exam.judge(exam.good_lines())
    except exam.NetworkServicePeersExamError as error:
        fail(str(error))
    if positive != exam.PINNED_LINES:
        fail(f"an honest transcript is {positive} lines, the checker pins {exam.PINNED_LINES}")
    if refused_controls != exam.PINNED_CONTROLS:
        fail(f"{refused_controls} controls, the checker pins {exam.PINNED_CONTROLS}")
    if item_cases and item_cases != exam.PINNED_LINES:
        fail(f"the item fixes {item_cases} cases, the checker pins {exam.PINNED_LINES}")
    if item_controls and item_controls != exam.PINNED_CONTROLS:
        fail(f"the item requires {item_controls} controls, the checker pins {exam.PINNED_CONTROLS}")
    if arguments.controls_only:
        print(f"network service peers judge: refused {refused_controls} corrupted records")
        return 0
    output = run_rust()
    require_tests(output)
    try:
        cases, _ = exam.judge(exam.exam_lines(output))
    except exam.NetworkServicePeersExamError as error:
        fail(str(error))
    print(f"[network-service-peers] cases={cases} controls={refused_controls}")
    devloop_observations.record(casesObserved=cases, negativeControlsRefused=refused_controls)
    print("network service peers check: a loopback listener row of two holders connected and accepted each holder, refused every other "
          "holder, and held two connections at most")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
