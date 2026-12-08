"""Save and replay the inputs of one QEMU exam (`contracts/exam-replay/v1`).

A checker run with `--save <dir>` boots QEMU, then calls `save` with every input its judge reads: serial
transcripts, traces, captures, disk images and host-derived inputs. `save` writes each file under `<dir>`
and the index `<dir>/index.zti` last. A run with `--replay <dir>` calls `load`, which decodes the index
through the contract, refuses a file whose length or SHA-256 differs and a file the index does not name,
and returns the saved bytes. The checker then runs its judge and its controls on them.

A replay builds nothing and boots nothing. It tests the checker, not the product, so a checker never
records an observation from a replayed run.
"""

from __future__ import annotations

import hashlib
import re
import shutil
from pathlib import Path

import zutai_cli

ROOT = Path(__file__).resolve().parents[2]
SCHEMA = ROOT / "contracts" / "exam-replay" / "v1" / "schema.zt"
INDEX = "index.zti"
FORMAT_VERSION = 1


class ReplayError(Exception):
    """A bundle that cannot be written or that the contract or its files refuse."""


def _need(condition: bool, message: str) -> None:
    if not condition:
        raise ReplayError(message)


def _index_text(target: str, files: dict[str, bytes]) -> str:
    entries = "".join(
        f'    {{ path = "{path}"; bytes = {len(data)}; sha256 = "{hashlib.sha256(data).hexdigest()}"; }};\n'
        for path, data in sorted(files.items())
    )
    return f'{{\n  formatVersion = {FORMAT_VERSION};\n  target = "{target}";\n  files = [\n{entries}  ];\n}}\n'


def save(directory: Path, target: str, files: dict[str, bytes]) -> None:
    """Write `files` under `directory`, which must not exist or be empty, then the index; decode it back."""
    _need(not directory.exists() or not any(directory.iterdir()), f"{directory} is not empty")
    _need(bool(files), "a bundle names at least one file")
    for path, data in sorted(files.items()):
        _need(path != INDEX and not path.startswith("/") and ".." not in path.split("/"), f"bundle path {path!r} is not relative")
        destination = directory / path
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(data)
    (directory / INDEX).write_text(_index_text(target, files), encoding="utf-8")
    load(directory, target)


def _decode(index: Path) -> str:
    scratch = ROOT / "build" / "exam-replay" / "decoder"
    scratch.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(SCHEMA, scratch / "schema.zt")
    (scratch / "decode.zt").write_text(
        's ::= import "schema.zt"; env ::= import stdlib.env; load ::= import stdlib.load; '
        "main :: { env : Env; load : Load; } -> Validation DecodeIssue s.ReplayIndex ! { * env.GetEffects; * load.ZtiEffects; } "
        '= caps => [ path := env.get caps.env "SLIME_REPLAY_INDEX" ?? ""; s.decodeIndex (load.zti caps.load path) ]; main\n',
        encoding="utf-8",
    )
    try:
        return zutai_cli.evaluate("run", scratch / "decode.zt", input_path=index, env_var="SLIME_REPLAY_INDEX")
    except zutai_cli.ZutaiError as error:
        raise ReplayError(f"the replay index does not decode: {error}") from error


FILE = re.compile(r'\{ bytes = (\d+);\s*path = "([^"]*)";\s*sha256 = "([0-9a-f]{64})" \}')
TARGET = re.compile(r'\btarget = "([^"]*)"')


def load(directory: Path, target: str) -> dict[str, bytes]:
    """The files of the bundle at `directory` for `target`, each checked against the index."""
    index = directory / INDEX
    _need(index.is_file(), f"{index} does not exist")
    decoded = _decode(index)
    _need(decoded.startswith("#valid"), f"the replay index is refused by its contract: {decoded[:200]}")
    named = TARGET.search(decoded)
    _need(named is not None and named.group(1) == target, f"the bundle is for {named.group(1) if named else None!r}, not {target!r}")
    rows = FILE.findall(decoded)
    _need(len(rows) == decoded.count("sha256 ="), "a file entry the reader cannot parse")
    files: dict[str, bytes] = {}
    for length, path, digest in rows:
        data = (directory / path).read_bytes() if (directory / path).is_file() else None
        _need(data is not None, f"the bundle names {path}, which does not exist")
        _need(len(data) == int(length), f"{path} holds {len(data)} bytes, the index names {length}")
        _need(hashlib.sha256(data).hexdigest() == digest, f"{path} does not hash to the index's SHA-256")
        files[path] = data
    present = {str(path.relative_to(directory)) for path in directory.rglob("*") if path.is_file()} - {INDEX}
    _need(present == set(files), f"the bundle holds files the index does not name: {sorted(present - set(files))}")
    return files
