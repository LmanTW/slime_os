#!/usr/bin/env python3

"""Judge where the build fetches its own repositories from.

Every file below is read at the checkout's index or working tree. Nothing is fetched.

1. No file in `FILES` names a repository of the retired GitHub account.
2. The submodules, `sel4/pins.toml`, `specs/zutai.toml`, the flake input, the two SDK script defaults, and
   every other remote location in `FILES` that ends in the name of an owned repository
   name repositories of one group on one HTTPS host other than `github.com`, each under its own name.
3. Each pin equals the URL of the submodule it pins, and the gitlink equals the commit the pin names.
4. The `[sources]` table of `deny.toml` is exactly `DENY_SOURCES`, and `Cargo.lock` names no Git source.
"""

from __future__ import annotations

import sys as _sys
from pathlib import Path as _Path

_sys.path.insert(0, str(_Path(__file__).resolve().parents[1] / "lib"))

import ast
import json
import re
import subprocess
import tomllib
from urllib.parse import urlsplit

from harness import ROOT

ACCOUNT = "iceice666"
SDK_SCRIPTS = ("scripts/build/build-component-sdk.py", "scripts/build/publish-component-sdk.py")
FILES = (".gitmodules", "sel4/pins.toml", "flake.nix", "flake.lock", "specs/zutai.toml", "deny.toml", *SDK_SCRIPTS)
# Each submodule, the repository it checks out, and the table of `sel4/pins.toml` that pins it. The Zutai pin
# is `specs/zutai.toml`.
SUBMODULES = {
    "deps/zutai": ("zutai", None),
    "deps/sel4": ("seL4", "sel4"),
    "deps/rust-sel4": ("rust-sel4", "rust_sel4"),
    "deps/rust-sel4-bcm2712-rpi5": ("rust-sel4", "rust_sel4_bcm2712_rpi5"),
    "deps/rust-sel4-cv1800b-duo": ("rust-sel4", "rust_sel4_cv1800b_duo"),
}
SDK = "slime_os-component_sdk"
# `cargo deny` admits a Git source through `allow-git`, `allow-org`, `private` or a weaker `unknown-git`, so the
# whole table is compared. `zenoh_tls_dependency_exam.POLICY` pins the same table.
DENY_SOURCES = {"unknown-registry": "deny", "unknown-git": "deny", "allow-git": []}
# The account as a path segment after a GitHub host or the `github:` scheme, or as an `owner` value.
RETIRED = re.compile(rf"github[^\s\"']*[:/]{ACCOUNT}(?![\w-])|\bowner\"?\s*[:=]\s*\"{ACCOUNT}\"", re.I)
# Any remote location that ends in the name of an owned repository, wherever a file writes it.
OWNED = re.compile(r"[^\s\"'<>()]*[:@][^\s\"'<>()]*/(?:zutai|seL4|rust-sel4|slime_os-component_sdk)(?:\.git)?(?![\w./-])")
FLAKE_INPUT = re.compile(r'(?<![\w.-])zutai\s*=\s*\{\s*url\s*=\s*"git\+([^"?]+)\?([^"]*)"')


def read(path: str) -> str:
    return (ROOT / path).read_text(encoding="utf-8")


def git(*arguments: str) -> str:
    return subprocess.run(["git", *arguments], cwd=ROOT, check=True, capture_output=True, text=True).stdout


def submodule_urls() -> dict[str, str]:
    """Each submodule path and its URL, from `.gitmodules`."""
    values: dict[str, dict[str, str]] = {}
    for line in git("config", "--file", ".gitmodules", "--list").splitlines():
        key, value = line.split("=", 1)
        section, field = key.removeprefix("submodule.").rsplit(".", 1)
        values.setdefault(section, {})[field] = value
    return {entry.get("path", section): entry.get("url", "") for section, entry in values.items()}


def flake_inputs() -> dict[str, tuple[str, str]]:
    """The URL and the revision of the `zutai` input, from `flake.nix` and from both records of `flake.lock`.

    The lock node is the one the root's `zutai` input names, which need not be the node called `zutai`."""
    found: dict[str, tuple[str, str]] = {}
    inputs = FLAKE_INPUT.findall(re.sub(r"(?m)(^|\s)#.*$", "", read("flake.nix")))
    if len(inputs) == 1:
        url, query = inputs[0]
        found["flake.nix"] = (url, dict(part.split("=", 1) for part in query.split("&") if "=" in part).get("rev", ""))
    lock = json.loads(read("flake.lock"))
    node = lock["nodes"].get(str(lock["nodes"][lock["root"]]["inputs"].get("zutai")), {})
    for name in ("locked", "original"):
        record = node.get(name, {})
        found[f"flake.lock {name}"] = (record.get("url", ""), record.get("rev", ""))
    return found


def sdk_defaults(path: str) -> list[object]:
    """The value of each assignment to `DEFAULT_SDK_REPOSITORY` in a script; a computed value is None."""
    values = []
    for node in ast.walk(ast.parse(read(path))):
        targets = node.targets if isinstance(node, ast.Assign) else [node.target] if isinstance(node, ast.AnnAssign) else []
        if any(isinstance(target, ast.Name) and target.id == "DEFAULT_SDK_REPOSITORY" for target in targets):
            values.append(node.value.value if isinstance(node.value, ast.Constant) else None)
    return values


def findings() -> list[str]:
    problems = [f"{path} names a repository of the GitHub account {ACCOUNT}: {match.group(0)}"
                for path in FILES if (match := RETIRED.search(read(path)))]

    urls = submodule_urls()
    if set(urls) != set(SUBMODULES):
        problems.append(f".gitmodules lists {sorted(urls)}, not {sorted(SUBMODULES)}")
    pins, zutai = tomllib.loads(read("sel4/pins.toml")), tomllib.loads(read("specs/zutai.toml"))
    # Where each URL is written, the URL, and the repository it must name.
    named = [(f".gitmodules {path}", url, SUBMODULES[path][0]) for path, url in urls.items() if path in SUBMODULES]
    for path, (repository, table) in SUBMODULES.items():
        where = f"sel4/pins.toml [{table}]" if table else "specs/zutai.toml"
        url, commit = (pins[table]["repository"], pins[table]["commit"]) if table else (zutai["url"], zutai["rev"])
        named.append((where, url, repository))
        if url != urls.get(path):
            problems.append(f"{where} names {url}, but the submodule {path} is {urls.get(path)}")
        gitlink = git("ls-files", "--stage", "--", path).split()
        if gitlink[:2] != ["160000", commit]:
            problems.append(f"{where} pins {commit}, but the gitlink of {path} is {gitlink[1:2]}")
    unknown = sorted(name for name, table in pins.items() if isinstance(table, dict) and "repository" in table
                     and name not in [table for _, table in SUBMODULES.values()])
    if unknown:
        problems.append(f"sel4/pins.toml names a repository in {unknown}, which pins no submodule")
    inputs = flake_inputs()
    if "flake.nix" not in inputs:
        problems.append("flake.nix does not define the input `zutai` once, starting with a `git+` URL and its query")
    for where, (url, revision) in inputs.items():
        named.append((where, url, "zutai"))
        if (url, revision) != (urls.get("deps/zutai"), zutai["rev"]):
            problems.append(f"{where} names {url} at {revision}, not the URL and the commit of deps/zutai")
    for path in SDK_SCRIPTS:
        defaults = sdk_defaults(path)
        if len(defaults) != 1 or not isinstance(defaults[0], str):
            problems.append(f"{path} sets DEFAULT_SDK_REPOSITORY to {defaults}, not once to a string")
            continue
        named.append((path, defaults[0], SDK))
    for path in FILES:
        for url in OWNED.findall(read(path)):
            url = url.removeprefix("git+")
            named.append((f"{path} (any text)", url, url.removesuffix(".git").rpartition("/")[2]))

    groups: dict[str, list[str]] = {}
    for where, url, repository in named:
        parts = urlsplit(url)
        group, _, name = parts.path.removesuffix(".git").rpartition("/")
        host = (parts.hostname or "").rstrip(".")
        github = host == "github.com" or host.endswith(".github.com")
        if parts.scheme != "https" or "@" in parts.netloc or parts.query or not host or github or not group:
            problems.append(f"{where} names {url!r}, not a group on an HTTPS host other than github.com")
            continue
        if name != repository:
            problems.append(f"{where} names the repository {name!r}, not {repository!r}")
        groups.setdefault(f"{parts.netloc.lower()}{group}", []).append(where)
    if len(groups) > 1:
        problems.append(f"the repositories are in {len(groups)} groups: " + "; ".join(f"{len(v)} in one with {v[0]}" for v in groups.values()))

    sources = tomllib.loads(read("deny.toml")).get("sources")
    if sources != DENY_SOURCES:
        problems.append(f"deny.toml sets [sources] to {sources!r}, not {DENY_SOURCES!r}")
    if "git+" in read("Cargo.lock"):
        problems.append("Cargo.lock names a Git source")
    return problems


def main() -> int:
    problems = findings()
    for problem in problems:
        print(f"repository urls: FAIL: {problem}")
    if problems:
        return 1
    print(f"repository urls: PASS: {len(FILES)} files name one group, and {len(SUBMODULES)} submodules match their pins")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
