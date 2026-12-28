"""The expectation `just image_attestation_check` holds image attestations to.

`scripts/check/check-image-attestations.py` runs the attestation writer and reads what it wrote. The
judgements live here, so the controls can exercise them without a build:

* an attestation note, decoded through `contracts/image-attestation/v1`, against the commit it is
  attached to and the host class and build outputs the judge observed itself;
* the invariant across notes: one derivation id and one host class give one set of output digests;
* the writer's refusal line;
* the GitLab job that runs the writer.

Every judgement returns findings, and an empty list means it holds.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterator
from pathlib import Path

import yaml

SCHEMA = "contracts/image-attestation/v1/schema.zt"
NOTES_REF = "refs/notes/image-attestations"
WRITER = "scripts/build/attest-system-images.py"
PIPELINE = ".gitlab/ci/image-attestations.yml"
# The file that defines `ENVIRONMENT`, the job environment every CI job extends.
ENVIRONMENT_FILE = ".gitlab/ci/slime-env.yml"
ENVIRONMENT = ".slime-env"
RUNNER_TAG = "x86_64"
DEFAULT_BRANCH_RULE = "$CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH"
# Every key the job may set. Any other key, such as `allow_failure`, `when`, `needs` or `before_script`,
# could skip the writer, hide its failure or run something else.
JOB_KEYS = ("extends", "interruptible", "resource_group", "rules", "script", "tags", "timeout", "variables")
JOB = "image_attestations"
# The command holds only characters that the shell reads literally, so the words this module splits are the
# words the writer receives. An unset `$VAR` after `--output` would otherwise take the first closure's place.
LITERAL_COMMAND = re.compile(r"[A-Za-z0-9._/ -]+")
OUTPUT = re.compile(r"/[A-Za-z0-9._/-]+")
TIMEOUT = re.compile(r"[1-9][0-9]*h")
GROUP = re.compile(r"[a-z][a-z0-9-]*")
JOB_VARIABLES = ("GIT_SUBMODULE_STRATEGY", "SLIME_ATTESTATION_RUNNER")
# The closures the job attests: the closure-derivation exam's sample.
PIPELINE_CLOSURES = (
    "sel4-call", "sel4-channel", "sel4-io-driver-reset-in-flight", "sel4-private-memory-adaptive-rv64",
    "sel4-private-memory-stress-injected", "sel4-zenoh",
)
REFUSAL = re.compile(r"attest-system-images: refused ([a-z][a-z-]*)")
REFUSAL_CLASSES = ("already-attested", "build", "closure", "conflict", "dirty", "malformed", "mismatch", "push")

FORMAT_VERSION = 1
COMMIT = re.compile(r"[0-9a-f]{40}")
DIGEST = re.compile(r"[0-9a-f]{64}")
MAX_NAME_BYTES = 96
MAX_IMAGES = 128
MAX_HOST_CLASS_BYTES = 256
MAX_RUNNER_BYTES = 128
RECORD_FIELDS = ("commit", "formatVersion", "hostClass", "images", "runner")
HOST_CLASS_FIELDS = ("architecture", "devShell")
OUTPUTS = ("generation", "root", "loader", "image", "identityManifest")
IMAGE_FIELDS = tuple(sorted(("name", "derivationId", *OUTPUTS)))
DEV_SHELL = re.compile(r"/nix/store/[0-9a-z]{32}-[^/\s]+\.drv")


def zti(value: object, indent: int = 0) -> str:
    """`.zti` text for the plain records, lists, texts, integers and booleans these notes hold."""
    pad = "  " * indent
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, list):
        if not value:
            return "[]"
        return "[\n" + "".join(f"{pad}  {zti(item, indent + 1)};\n" for item in value) + f"{pad}]"
    if isinstance(value, dict):
        return "{\n" + "".join(f"{pad}  {key} = {zti(item, indent + 1)};\n" for key, item in value.items()) + f"{pad}}}"
    raise TypeError(f"no .zti form for {type(value).__name__}")


def _text(value: object, label: str, limit: int, *, empty: bool = False) -> list[str]:
    if not isinstance(value, str):
        return [f"{label} is not text"]
    size = len(value.encode("utf-8"))
    if size > limit:
        return [f"{label} is {size} bytes, over {limit}"]
    if not value and not empty:
        return [f"{label} is empty"]
    return []


def record_findings(record: dict, raw: dict, commit: str) -> list[str]:
    """Findings for one decoded attestation attached to `commit`. `raw` is the note's plain projection, so a
    field the decoder ignores is still found."""
    findings = []
    if not isinstance(raw, dict) or tuple(sorted(raw)) != RECORD_FIELDS:
        return [f"the note's fields are {sorted(raw) if isinstance(raw, dict) else raw!r}, not {list(RECORD_FIELDS)}"]
    if record.get("formatVersion") != FORMAT_VERSION:
        findings.append(f"formatVersion is {record.get('formatVersion')!r}, not {FORMAT_VERSION}")
    if not isinstance(record.get("commit"), str) or COMMIT.fullmatch(record["commit"]) is None:
        findings.append("commit is not a 40-character lowercase hex id")
    elif record["commit"] != commit:
        findings.append(f"commit names {record['commit'][:12]}, but the note is attached to {commit[:12]}")
    host = raw.get("hostClass")
    if not isinstance(host, dict) or tuple(sorted(host)) != HOST_CLASS_FIELDS:
        findings.append(f"hostClass fields are {sorted(host) if isinstance(host, dict) else host!r}")
    else:
        findings += _text(host["devShell"], "hostClass.devShell", MAX_HOST_CLASS_BYTES)
        findings += _text(host["architecture"], "hostClass.architecture", MAX_HOST_CLASS_BYTES)
    findings += _text(raw.get("runner"), "runner", MAX_RUNNER_BYTES, empty=True)
    images = raw.get("images")
    if not isinstance(images, list) or not 1 <= len(images) <= MAX_IMAGES:
        findings.append(f"images holds {len(images) if isinstance(images, list) else images!r} entries, "
                        f"not 1 to {MAX_IMAGES}")
        return findings
    names = []
    for index, image in enumerate(images):
        label = f"images[{index}]"
        if not isinstance(image, dict) or tuple(sorted(image)) != IMAGE_FIELDS:
            findings.append(f"{label} fields are {sorted(image) if isinstance(image, dict) else image!r}")
            continue
        findings += _text(image["name"], f"{label}.name", MAX_NAME_BYTES)
        names.append(image["name"])
        for field in ("derivationId", *OUTPUTS):
            if not isinstance(image[field], str) or DIGEST.fullmatch(image[field]) is None:
                findings.append(f"{label}.{field} is not a lowercase SHA-256")
    if names != sorted(names) or len(set(names)) != len(names):
        findings.append(f"images are not sorted by name without repeats: {names}")
    return findings


def host_key(record: dict) -> tuple[str, str]:
    host = record["hostClass"]
    return host["devShell"], host["architecture"]


def conflict_findings(notes: dict[str, dict]) -> list[str]:
    """Findings for the invariant across notes, keyed by the commit each note is attached to: one
    derivation id and one host class give one set of output digests."""
    seen: dict[tuple[str, str, str], tuple[str, str, tuple[str, ...]]] = {}
    findings = []
    for commit, record in sorted(notes.items()):
        for image in record["images"]:
            key = (image["derivationId"], *host_key(record))
            digests = tuple(image[field] for field in OUTPUTS)
            earlier = seen.get(key)
            if earlier is None:
                seen[key] = (commit, image["name"], digests)
                continue
            if earlier[2] != digests:
                differ = [field for field, left, right in zip(OUTPUTS, earlier[2], digests, strict=True) if left != right]
                findings.append(f"{image['name']} at {commit[:12]} and {earlier[1]} at {earlier[0][:12]} share "
                                f"derivation id {key[0][:12]} and a host class but differ in {differ}")
    return findings


def observed_findings(record: dict, commit: str, host: tuple[str, str], observed: dict[str, dict]) -> list[str]:
    """Findings for an attestation against what the judge observed itself: the commit, the host class, and
    for each closure its derivation id and the digests of its build outputs."""
    findings = []
    if record.get("commit") != commit:
        findings.append(f"the note names commit {str(record.get('commit'))[:12]}, not {commit[:12]}")
    if host_key(record) != host:
        findings.append(f"the note names host class {host_key(record)}, the judge observed {host}")
    names = [image["name"] for image in record["images"]]
    if names != sorted(observed):
        findings.append(f"the note attests {names}, not {sorted(observed)}")
    for image in record["images"]:
        expected = observed.get(image["name"])
        if expected is None:
            continue
        for field in ("derivationId", *OUTPUTS):
            if image[field] != expected[field]:
                findings.append(f"{image['name']}.{field} is {image[field][:12]}, the judge observed {expected[field][:12]}")
    return findings


def refusal_class(stderr: str) -> str | None:
    """The class the writer's last stderr line refuses with, or None."""
    lines = [line for line in stderr.splitlines() if line.strip()]
    if not lines:
        return None
    match = REFUSAL.fullmatch(lines[-1].strip())
    return match.group(1) if match else None


def _is_plain(text: str) -> bool:
    """Whether the YAML has no tag, anchor, alias or merge key. Parsers resolve these differently, so GitLab
    could run a job this module never judged."""
    return not any(
        isinstance(event, yaml.AliasEvent) or getattr(event, "tag", None) is not None
        or getattr(event, "anchor", None) is not None or getattr(event, "value", None) == "<<"
        for event in yaml.parse(text)
    )


def pipeline_findings(text: str) -> list[str]:
    """Findings for the GitLab file whose one job runs the writer."""
    try:
        if not _is_plain(text):
            return ["the file uses a YAML tag, anchor, alias or merge key"]
        document = yaml.safe_load(text)
    except yaml.YAMLError as error:
        return [f"the file is not YAML: {error}"]
    if not isinstance(document, dict):
        return ["the file is not a mapping"]
    findings = []
    if document.get("include") != [{"local": ENVIRONMENT_FILE}]:
        findings.append(f"the file includes {document.get('include')!r}, not only {ENVIRONMENT_FILE}")
    names = [name for name in document if name != "include"]
    if names != [JOB] or not isinstance(document[JOB], dict):
        findings.append(f"the file defines {names}, not the one job {JOB}")
        return findings
    job = document[JOB]
    extra = sorted(set(job) - set(JOB_KEYS), key=str)
    if extra:
        findings.append(f"the job sets {extra}, so the writer may not run or may fail unseen")
    if job.get("extends") != ENVIRONMENT:
        findings.append(f"the job extends {job.get('extends')!r}, not {ENVIRONMENT}")
    if job.get("tags") != [RUNNER_TAG]:
        findings.append(f"the job's tags are {job.get('tags')!r}, not only {RUNNER_TAG}")
    if job.get("rules") != [{"if": DEFAULT_BRANCH_RULE}]:
        findings.append(f"the job's rules are {job.get('rules')!r}, not the default branch alone")
    if TIMEOUT.fullmatch(str(job.get("timeout"))) is None:
        findings.append(f"the job's timeout is {job.get('timeout')!r}, not a number of hours")
    group = job.get("resource_group")
    # Every run must land in one group. A variable can name a per-run value, so only a literal group is
    # admitted.
    if GROUP.fullmatch(str(group)) is None or not isinstance(group, str):
        findings.append(f"the job's resource_group is {group!r}, not a literal name")
    if job.get("interruptible") is not False:
        findings.append("the job does not set interruptible: false")
    variables = job.get("variables")
    if not isinstance(variables, dict) or variables.get("GIT_SUBMODULE_STRATEGY") != "normal":
        findings.append("the job does not check out the submodules")
    elif set(variables) - set(JOB_VARIABLES):
        findings.append(f"the job sets the variables {sorted(set(variables) - set(JOB_VARIABLES))}")
    script = job.get("script")
    if not isinstance(script, list) or len(script) != 1 or not isinstance(script[0], str):
        findings.append("the job's script is not exactly one command")
        return findings
    return findings + _command_findings(script[0])


def _command_findings(text: str) -> list[str]:
    """Findings for the job's one command, which must be exactly one writer invocation: nothing before it, no
    second command, no operator that could skip it or hide its exit status."""
    # The shell drops these at either end. It keeps a Unicode space as part of a word.
    text = text.strip(" \n")
    if LITERAL_COMMAND.fullmatch(text) is None:
        return ["the script is not exactly one command of literal words"]
    words = text.split()
    prefix = ["nix", "develop", "--command", "python3", WRITER]
    if words[:len(prefix)] != prefix:
        return [f"the script does not start with `{' '.join(prefix)}`"]
    findings = []
    arguments = words[len(prefix):]
    options: dict[str, str] = {}
    names: list[str] = []
    positions: list[int] = []
    index = 0
    while index < len(arguments):
        word = arguments[index]
        if word.startswith("--"):
            if index + 1 >= len(arguments):
                findings.append(f"the writer option {word} has no value")
                break
            if word in options:
                findings.append(f"the writer option {word} repeats")
            options[word] = arguments[index + 1]
            index += 2
        else:
            names.append(word)
            positions.append(index)
            index += 1
    if options.get("--notes-ref") != NOTES_REF:
        findings.append(f"the script's --notes-ref is {options.get('--notes-ref')!r}, not {NOTES_REF}")
    if options.get("--remote") != "origin":
        findings.append(f"the script's --remote is {options.get('--remote')!r}, not origin")
    if OUTPUT.fullmatch(options.get("--output", "")) is None:
        findings.append(f"the script's --output is {options.get('--output')!r}, not an absolute path")
    if set(options) - {"--notes-ref", "--remote", "--output"}:
        findings.append(f"the script passes unexpected options {sorted(set(options) - {'--notes-ref', '--remote', '--output'})}")
    # The writer's argument parser refuses names on both sides of an option.
    if positions and positions[-1] - positions[0] >= len(positions):
        findings.append("the script splits the closure names")
    if sorted(names) != list(PIPELINE_CLOSURES):
        findings.append(f"the script attests {names}, not {list(PIPELINE_CLOSURES)}")
    return findings


# ---------------------------------------------------------------------------------------------------------
# Controls: each judgement refuses a crafted defect and accepts its honest counterpart.

HONEST_HOST = {"devShell": "/nix/store/" + "a" * 32 + "-nix-shell.drv", "architecture": "aarch64"}
HONEST_COMMIT = "1" * 40


def honest_record(commit: str = HONEST_COMMIT, *, host: dict | None = None, digest: str = "c") -> dict:
    image = {"name": "sel4-channel", "derivationId": "d" * 64, **{field: digest * 64 for field in OUTPUTS}}
    return {
        "formatVersion": FORMAT_VERSION, "commit": commit, "hostClass": dict(host or HONEST_HOST),
        "runner": "ubuntu24-20261101", "images": [image],
    }


def _mutated(change) -> dict:
    record = json.loads(json.dumps(honest_record()))
    change(record)
    return record


def _record_controls() -> Iterator[tuple[str, bool]]:
    yield "record-honest", not record_findings(honest_record(), honest_record(), HONEST_COMMIT)
    second = {"name": "sel4-zenoh", "derivationId": "e" * 64, **{field: "f" * 64 for field in OUTPUTS}}
    cases = {
        "record-extra-field": lambda r: r.update(signature="x"),
        "record-missing-runner": lambda r: r.pop("runner"),
        "record-version": lambda r: r.update(formatVersion=2),
        "record-commit-short": lambda r: r.update(commit="1" * 39),
        "record-commit-upper": lambda r: r.update(commit="A" * 40),
        "record-commit-other": lambda r: r.update(commit="2" * 40),
        "record-host-extra": lambda r: r["hostClass"].update(kernel="6.8"),
        "record-host-empty-devshell": lambda r: r["hostClass"].update(devShell=""),
        "record-host-empty-architecture": lambda r: r["hostClass"].update(architecture=""),
        "record-host-long": lambda r: r["hostClass"].update(devShell="x" * (MAX_HOST_CLASS_BYTES + 1)),
        "record-runner-long": lambda r: r.update(runner="r" * (MAX_RUNNER_BYTES + 1)),
        "record-no-images": lambda r: r.update(images=[]),
        "record-too-many-images": lambda r: r.update(images=[
            {**r["images"][0], "name": f"sel4-{index:03d}"} for index in range(MAX_IMAGES + 1)]),
        "record-image-extra": lambda r: r["images"][0].update(bytes=1),
        "record-image-missing-loader": lambda r: r["images"][0].pop("loader"),
        "record-image-empty-name": lambda r: r["images"][0].update(name=""),
        "record-image-long-name": lambda r: r["images"][0].update(name="n" * (MAX_NAME_BYTES + 1)),
        "record-image-bad-derivation": lambda r: r["images"][0].update(derivationId="d" * 63),
        "record-image-upper-digest": lambda r: r["images"][0].update(image="C" * 64),
        "record-unsorted": lambda r: r.update(images=[second, r["images"][0]]),
        "record-repeated": lambda r: r.update(images=[r["images"][0], dict(r["images"][0])]),
    }
    for label, change in cases.items():
        record = _mutated(change)
        yield label, bool(record_findings(record, record, HONEST_COMMIT))
    sorted_pair = _mutated(lambda r: r.update(images=[r["images"][0], second]))
    yield "record-two-sorted", not record_findings(sorted_pair, sorted_pair, HONEST_COMMIT)
    empty_runner = _mutated(lambda r: r.update(runner=""))
    yield "record-empty-runner", not record_findings(empty_runner, empty_runner, HONEST_COMMIT)


def _conflict_controls() -> Iterator[tuple[str, bool]]:
    first, second = "1" * 40, "2" * 40
    other_host = {**HONEST_HOST, "devShell": "/nix/store/" + "b" * 32 + "-nix-shell.drv"}
    other_arch = {**HONEST_HOST, "architecture": "x86_64"}
    yield "conflict-identical", not conflict_findings({first: honest_record(first), second: honest_record(second)})
    for field in OUTPUTS:
        later = honest_record(second)
        later["images"][0][field] = "9" * 64
        yield f"conflict-{field}", bool(conflict_findings({first: honest_record(first), second: later}))
    yield "conflict-other-devshell", not conflict_findings(
        {first: honest_record(first), second: honest_record(second, host=other_host, digest="9")})
    yield "conflict-other-architecture", not conflict_findings(
        {first: honest_record(first), second: honest_record(second, host=other_arch, digest="9")})
    other_id = honest_record(second, digest="9")
    other_id["images"][0]["derivationId"] = "e" * 64
    yield "conflict-other-derivation", not conflict_findings({first: honest_record(first), second: other_id})
    third = honest_record("3" * 40)
    third["images"][0]["image"] = "9" * 64
    yield "conflict-third-note", bool(conflict_findings(
        {first: honest_record(first), second: honest_record(second), "3" * 40: third}))


def _observed_controls() -> Iterator[tuple[str, bool]]:
    record = honest_record()
    host = (HONEST_HOST["devShell"], HONEST_HOST["architecture"])
    observed = {"sel4-channel": {"derivationId": "d" * 64, **{field: "c" * 64 for field in OUTPUTS}}}
    yield "observed-honest", not observed_findings(record, HONEST_COMMIT, host, observed)
    yield "observed-commit", bool(observed_findings(record, "2" * 40, host, observed))
    yield "observed-host", bool(observed_findings(record, HONEST_COMMIT, (host[0], "x86_64"), observed))
    yield "observed-missing-image", bool(observed_findings(record, HONEST_COMMIT, host, {**observed, "sel4-zenoh": observed["sel4-channel"]}))
    for field in ("derivationId", *OUTPUTS):
        changed = {"sel4-channel": {**observed["sel4-channel"], field: "9" * 64}}
        yield f"observed-{field}", bool(observed_findings(record, HONEST_COMMIT, host, changed))


def _refusal_controls() -> Iterator[tuple[str, bool]]:
    yield "refusal-honest", refusal_class("building\nattest-system-images: refused mismatch\n") == "mismatch"
    yield "refusal-not-last", refusal_class("attest-system-images: refused mismatch\ndone\n") is None
    yield "refusal-other-tool", refusal_class("convert-mcap: refused mismatch\n") is None
    yield "refusal-empty", refusal_class("") is None
    yield "refusal-trailing-text", refusal_class("attest-system-images: refused mismatch now\n") is None


HONEST_PIPELINE = f"""\
include:
  - local: {ENVIRONMENT_FILE}
image_attestations:
  extends: {ENVIRONMENT}
  tags: [{RUNNER_TAG}]
  rules:
    - if: {DEFAULT_BRANCH_RULE}
  resource_group: image-attestations
  interruptible: false
  timeout: 2h
  variables:
    GIT_SUBMODULE_STRATEGY: normal
  script:
    - >-
      nix develop --command python3 {WRITER}
      --notes-ref {NOTES_REF} --remote origin --output /tmp/attest
      {' '.join(PIPELINE_CLOSURES)}
"""


def _pipeline_controls() -> Iterator[tuple[str, bool]]:
    yield "pipeline-honest", not pipeline_findings(HONEST_PIPELINE)
    base = yaml.safe_load(HONEST_PIPELINE)

    def variant(change) -> str:
        document = json.loads(json.dumps(base))
        change(document)
        if document == base:
            raise AssertionError("a control equals the honest file")
        return yaml.safe_dump(document, sort_keys=False)

    job = lambda d: d["image_attestations"]  # noqa: E731

    def command(old: str, new: str):
        return lambda d: job(d).update(script=[job(d)["script"][0].replace(old, new)])

    def around(before: str, after: str):
        return lambda d: job(d).update(script=[before + job(d)["script"][0] + after])

    # Each case names the start of the one finding that must refuse it.
    cases = {
        "pipeline-no-include": (lambda d: d.pop("include"), "the file includes"),
        "pipeline-second-include": (lambda d: d["include"].append({"local": ".gitlab/ci/host-jobs.yml"}), "the file includes"),
        "pipeline-second-job": (lambda d: d.update(other={"script": ["true"]}), "the file defines"),
        "pipeline-default": (lambda d: d.update(default={"before_script": ["exit 0"]}), "the file defines"),
        "pipeline-hidden-job": (lambda d: d.update({".hidden": d.pop("image_attestations")}), "the file defines"),
        "pipeline-allow-failure": (lambda d: job(d).update(allow_failure=True), "the job sets ['allow_failure']"),
        "pipeline-manual": (lambda d: job(d).update(when="manual"), "the job sets ['when']"),
        "pipeline-before-script": (lambda d: job(d).update(before_script=["true"]), "the job sets ['before_script']"),
        "pipeline-other-environment": (lambda d: job(d).update(extends=".slime-image"), "the job extends"),
        "pipeline-other-tag": (lambda d: job(d).update(tags=["aarch64"]), "the job's tags"),
        "pipeline-no-rules": (lambda d: job(d).pop("rules"), "the job's rules"),
        "pipeline-any-branch": (lambda d: job(d).update(rules=[{"when": "always"}]), "the job's rules"),
        "pipeline-rule-allows-failure": (lambda d: job(d)["rules"][0].update(allow_failure=True), "the job's rules"),
        "pipeline-no-timeout": (lambda d: job(d).pop("timeout"), "the job's timeout"),
        "pipeline-timeout-zero": (lambda d: job(d).update(timeout="0h"), "the job's timeout"),
        "pipeline-timeout-minutes": (lambda d: job(d).update(timeout="2h30m"), "the job's timeout"),
        "pipeline-timeout-unreadable": (lambda d: job(d).update(timeout="soon"), "the job's timeout"),
        "pipeline-no-group": (lambda d: job(d).pop("resource_group"), "the job's resource_group"),
        "pipeline-variable-group": (lambda d: job(d).update(resource_group="attest-$CI_PIPELINE_ID"), "the job's resource_group"),
        "pipeline-uppercase-group": (lambda d: job(d).update(resource_group="Image_Attestations"), "the job's resource_group"),
        "pipeline-percent-group": (lambda d: job(d).update(resource_group="attest-%CI_PIPELINE_ID%"), "the job's resource_group"),
        "pipeline-interruptible": (lambda d: job(d).update(interruptible=True), "the job does not set interruptible"),
        "pipeline-interruptible-unset": (lambda d: job(d).pop("interruptible"), "the job does not set interruptible"),
        "pipeline-no-submodules": (lambda d: job(d).pop("variables"), "the job does not check out the submodules"),
        "pipeline-submodules-none": (lambda d: job(d)["variables"].update(GIT_SUBMODULE_STRATEGY="none"), "the job does not check out the submodules"),
        "pipeline-other-variable": (lambda d: job(d)["variables"].update(GIT_STRATEGY="none"), "the job sets the variables"),
        "pipeline-no-script": (lambda d: job(d).pop("script"), "the job's script is not exactly one command"),
        "pipeline-second-entry": (lambda d: job(d)["script"].append("true"), "the job's script is not exactly one command"),
        "pipeline-second-command": (around("", "; exit 0"), "the script is not exactly one command"),
        "pipeline-second-line": (around("", "\nexit 0"), "the script is not exactly one command"),
        "pipeline-or-true": (around("", " || true"), "the script is not exactly one command"),
        "pipeline-pipe": (around("", " | tee log"), "the script is not exactly one command"),
        "pipeline-comment": (around("# ", ""), "the script is not exactly one command"),
        "pipeline-echo": (around("echo ", ""), "the script does not start with"),
        "pipeline-outside-nix": (command("nix develop --command ", ""), "the script does not start with"),
        "pipeline-other-ref": (command(NOTES_REF, "refs/notes/other"), "the script's --notes-ref"),
        "pipeline-other-remote": (command("--remote origin", "--remote fork"), "the script's --remote"),
        "pipeline-repeated-option": (command("--remote origin", "--remote origin --remote origin"), "the writer option --remote repeats"),
        "pipeline-option-without-value": (around("", " --output"), "the writer option --output has no value"),
        "pipeline-no-output": (command("--output /tmp/attest ", ""), "the script's --output"),
        "pipeline-relative-output": (command("/tmp/attest", "attest"), "the script's --output"),
        "pipeline-output-is-an-option": (command("/tmp/attest", "--check"), "the script's --output"),
        "pipeline-unicode-space": (around("", "\u00a0"), "the script is not exactly one command"),
        "pipeline-unset-variable": (command("/tmp/attest", "$ATTEST_DIR"), "the script is not exactly one command"),
        "pipeline-appended-closure": (around("", " sel4-call"), "the script attests"),
        "pipeline-split-names": (command("--output /tmp/attest sel4-call", "sel4-call --output /tmp/attest"), "the script splits the closure names"),
        "pipeline-joined-names": (command(" sel4-zenoh", "\\\nsel4-zenoh"), "the script is not exactly one command"),
        "pipeline-extra-option": (command("--remote origin", "--remote origin --force yes"), "the script passes unexpected options"),
        "pipeline-missing-closure": (command(" sel4-zenoh", ""), "the script attests"),
        "pipeline-extra-closure": (around("", " sel4-boot"), "the script attests"),
        "pipeline-repeated-closure": (command("sel4-zenoh", "sel4-channel"), "the script attests"),
    }
    for label, (change, wanted) in cases.items():
        findings = pipeline_findings(variant(change))
        yield label, len(findings) == 1 and findings[0].startswith(wanted)
    yield "pipeline-folded-with-newline", not pipeline_findings(variant(around("", "\n")))
    # The dumper writes none of these forms, so the controls edit the text.
    for label, old, new in (
        ("pipeline-merged-key", "  timeout: 2h\n", "  timeout: 2h\n  <<: {interruptible: true}\n"),
        ("pipeline-merged-job", "include:\n", "<<: {image_attestations: {script: ['true']}}\ninclude:\n"),
        ("pipeline-tag", "resource_group: image-attestations", "resource_group: !!str {str: a, !!value x: image-attestations}"),
        ("pipeline-anchor", "timeout: 2h", "timeout: &limit 2h"),
    ):
        text = HONEST_PIPELINE.replace(old, new)
        yield label, text != HONEST_PIPELINE and pipeline_findings(text) == ["the file uses a YAML tag, anchor, alias or merge key"]
    yield "pipeline-not-yaml", pipeline_findings("on: [\n")[0].startswith("the file is not YAML")
    yield "pipeline-not-a-mapping", pipeline_findings("- a\n") == ["the file is not a mapping"]


def controls() -> list[tuple[str, bool]]:
    """Each control and whether it held."""
    return [*_record_controls(), *_conflict_controls(), *_observed_controls(), *_refusal_controls(),
            *_pipeline_controls()]


def decode_note(text: str, directory: Path) -> tuple[dict, dict]:
    """A note's decoded record and its plain projection. Raises ValueError when the note does not decode
    through `decodeImageAttestation`."""
    import zutai_cli
    from closure_derivation_exam import decode_record

    from harness import ROOT

    path = directory / "note.zti"
    path.write_text(text, encoding="utf-8")
    record = decode_record(ROOT / SCHEMA, "decodeImageAttestation", "ImageAttestation", path)
    try:
        raw = json.loads(zutai_cli.evaluate("json", path, input_path=path, env_var="SLIME_UNUSED"))
    except Exception as error:  # noqa: BLE001 - a note that evaluates differently is malformed
        raise ValueError(f"the note has no plain projection: {error}") from error
    return record, raw
