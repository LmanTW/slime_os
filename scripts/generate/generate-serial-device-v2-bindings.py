#!/usr/bin/env python3

"""Render `contracts/serial-device/v2` as `components/proto/src/serial_device_v2.rs`, or with `--check` compare it.

The contract's `gen_rust.zt` imports `schema.zt`, renders it and runs its own `main`, with the
staging directory as `SLIME_SERIAL_DEVICE_V2_BINDINGS_ROOT`. A refused schema renders the sentinel
`INVALID_SERIAL_DEVICE_V2_SCHEMA`, which this script treats as a failure. The file is formatted
with `rustfmt` before it is compared or written, as the shared binding generator formats its output.
"""

from __future__ import annotations
import sys as _sys
from pathlib import Path as _Path

_sys.path.insert(0, str(_Path(__file__).resolve().parents[1] / "lib"))

import argparse
import os
import subprocess
import sys
import tempfile
from pathlib import Path

from harness import ROOT
from zutai_cli import STDLIB, binary

GENERATOR = ROOT / "contracts" / "serial-device" / "v2" / "gen_rust.zt"
OUTPUT = ROOT / "components" / "proto" / "src" / "serial_device_v2.rs"
INVALID = "INVALID_SERIAL_DEVICE_V2_SCHEMA"
ROOT_VARIABLE = "SLIME_SERIAL_DEVICE_V2_BINDINGS_ROOT"


def render() -> str:
    with tempfile.TemporaryDirectory(prefix="slime-serial-device-v2-bindings-") as temporary:
        staging = Path(temporary)
        staged = staging / OUTPUT.relative_to(ROOT)
        staged.parent.mkdir(parents=True)
        environment = os.environ.copy()
        environment["ZUTAI_STDLIB_ROOT"] = str(STDLIB)
        environment[ROOT_VARIABLE] = str(staging)
        process = subprocess.run(
            [str(binary()), "run", str(GENERATOR)],
            cwd=ROOT,
            env=environment,
            check=False,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        if process.returncode != 0:
            sys.stderr.write(process.stdout)
            sys.stderr.write(process.stderr)
            raise SystemExit(process.returncode)
        if not staged.exists():
            raise SystemExit("serial-device v2 schema did not write bindings")
        rust = staged.read_text(encoding="utf-8")
        if INVALID in rust:
            raise SystemExit("serial-device v2 schema is refused by its own validity check")
        formatted = subprocess.run(
            ["rustfmt", "--edition", "2024", "--emit", "stdout"],
            input=rust,
            check=False,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        if formatted.returncode != 0:
            raise SystemExit(f"rustfmt refused the rendered Rust:\n{formatted.stderr}")
        return formatted.stdout


def write_atomic(path: Path, contents: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_bytes(contents.encode("utf-8"))
    temporary.replace(path)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true")
    arguments = parser.parse_args()
    rendered = render()
    if arguments.check:
        if not OUTPUT.exists() or OUTPUT.read_bytes() != rendered.encode("utf-8"):
            raise SystemExit(f"generated {OUTPUT.relative_to(ROOT)} is stale; run `just serial_device_v2_gen`")
        print("serial-device v2 bindings are current")
        return
    write_atomic(OUTPUT, rendered)
    print(f"Generated {OUTPUT.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
