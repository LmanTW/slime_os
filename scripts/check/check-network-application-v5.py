#!/usr/bin/env python3

"""Judge how a loopback listener row admits two local client holders.

The producer is the Python builder `generation_resources.build_network_applications`, which encodes each row from declared manifest
fields. The reader is the Rust decoder, reached through `boot-contracts/examples/admit_network_applications.rs`, which decodes an
object from a file and prints the verdict and each row it read. This checker encodes every case with the builder, runs the example
over the bytes, and compares what it printed with `scripts/lib/network_application_v5_exam.py`, which states the expectation from the
declared rows. `--controls-only` proves, without Rust, that the judge refuses missing, extra, duplicated, reordered and corrupted
evidence.

This is a checker of its own because its protocol is its own: bytes on disk written by one language and read back by another. The
Zenoh slices read lines a Rust test prints, and `check-contracts.py` runs the whole decoder suite with no cases.
"""

from __future__ import annotations

import argparse
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "build"))

import network_application_v5_exam as exam  # noqa: E402
from harness import ROOT  # noqa: E402

import devloop_observations  # noqa: E402


def fail(message: str) -> None:
    raise SystemExit(f"network application v5 check failed: {message}")


def run_decoder(path: Path) -> str:
    command = ["cargo", "run", "--quiet", "--manifest-path", str(ROOT / "boot-contracts" / "Cargo.toml"), "--all-features",
               "--example", "admit_network_applications", "--", str(path)]
    result = subprocess.run(command, capture_output=True, text=True, cwd=ROOT)
    if result.returncode != 0:
        sys.stderr.write((result.stdout + result.stderr)[-4000:])
        fail(f"{' '.join(command)} exited {result.returncode}")
    return result.stdout


def run_everything() -> list[str]:
    """Encode each case with the builder, run the Rust decoder over its bytes, and add the builder's own refusals."""
    lines: list[str] = []
    with tempfile.TemporaryDirectory() as directory:
        for label, obj in exam.encoded_cases():
            path = Path(directory) / f"{label}.bin"
            path.write_bytes(obj)
            lines += exam.decoder_lines(label, run_decoder(path)) + exam.tail_lines(label, obj)
    return lines + exam.observed_lines()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--controls-only", action="store_true", help="run the judge against its mutated evidence, with no Rust")
    arguments = parser.parse_args()
    try:
        refused_controls = exam.all_controls()
        item_cases, item_controls = exam.item_pins()
        positive, _ = exam.judge(exam.good_lines())
    except exam.NetworkApplicationV5ExamError as error:
        fail(str(error))
    if positive != exam.PINNED_CASES:
        fail(f"an honest transcript is {positive} cases, the checker pins {exam.PINNED_CASES}")
    if refused_controls != exam.PINNED_CONTROLS:
        fail(f"{refused_controls} controls, the checker pins {exam.PINNED_CONTROLS}")
    if item_cases and item_cases != exam.PINNED_CASES:
        fail(f"the item fixes {item_cases} cases, the checker pins {exam.PINNED_CASES}")
    if item_controls and item_controls != exam.PINNED_CONTROLS:
        fail(f"the item requires {item_controls} controls, the checker pins {exam.PINNED_CONTROLS}")
    if arguments.controls_only:
        print(f"network application v5 judge: refused {refused_controls} corrupted records")
        return 0
    try:
        cases, _ = exam.judge(run_everything())
    except exam.NetworkApplicationV5ExamError as error:
        fail(str(error))
    print(f"[network-application-v5] cases={cases} controls={refused_controls}")
    devloop_observations.record(casesObserved=cases, negativeControlsRefused=refused_controls)
    print("network application v5 check: a loopback listener row admitted one peer and two, the builder refused each row it must, "
          "and the Rust decoder read back the identities the builder wrote and refused each forged object for the reason named")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
