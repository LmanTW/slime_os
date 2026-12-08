"""Judge the Zenoh Profile 0 exam for a peer that subscribes with `*` and `**`.

Profile 0 refuses every `*` and `$` in a key expression. `Bounds.wildcards`, carried in `Params.bounds`, opts a session in to the
peer's subscriptions only: the peer may declare a canonical expression whose chunks are exact, `*` or
`**`, and the session sends a Put to a key that expression includes. Everything else stays refused:
`$*`, a wildcard inside a chunk, a non-canonical form, a verbatim `@` chunk beside a wildcard, a wildcard
behind an alias, a wildcard in a Put's key, and a wildcard subscription of this side's own. A session
built with the default parameters refuses every wildcard as before.

The Rust tests under `zenoh_wildcard::` print one `[zenoh-exam] wildcard ...` line for each thing they
did. This module owns what those lines must be, and nothing here reads the Rust:

* the scenarios, each printed once and in order;
* the frames the peer sent and the session answered, which `zenoh_wire` must reproduce byte for byte;
* for every expression and key, whether the session sent the Put, decided by `zenoh_keyexpr.includes`;
* the fragments of a Put sent under a wildcard subscription, from `zenoh_fragment`;
* every refusal, by name and class, decided by `zenoh_keyexpr.refusal_class`.

The test does not hold the exam's expressions and keys. The checker writes them as a record of
`contracts/zenoh-wildcard/v1`, decodes it with the contract's own decoder, and gives the decoded rows to the test.
It runs the test twice, the second time on a record with one row of every group replaced, and requires the lines
the host reference gives for that record. A test that prints fixed lines prints the first run's lines again.

Like the other judges it is trusted only after it refuses a mutation of an honest transcript.
"""

from __future__ import annotations

import hashlib
import re
import shutil
import tempfile
from pathlib import Path

import zenoh_exchange
import zenoh_fragment
import zenoh_keyexpr
import zenoh_wire
import zutai_cli
from harness import ROOT

SCHEMA = ROOT / "contracts" / "zenoh-wildcard" / "v1" / "schema.zt"

PEER_SN = 7000
SESSION_SN = 9000
GID = zenoh_exchange.GID
TIMESTAMP = zenoh_exchange.TIMESTAMP
PAYLOAD = bytes((1, 2, 3, 4))
FRAGMENT_BATCH = 256
FRAGMENT_PAYLOAD = 600
FRAGMENT_KEY = "demo/a/value"
KEY_MAX = 129

OK_SCENARIOS = (
    "peer-declares-star-subscription",
    "peer-declares-double-star-subscription",
    "put-is-sent-when-the-expression-includes-the-key",
    "exact-and-wildcard-subscriptions-send-one-put",
    "undeclare-by-id-ends-the-wildcard-subscription",
    "undeclare-by-expression-ends-the-wildcard-subscription",
    "fragmented-put-is-sent-under-a-wildcard-subscription",
    "close-releases-the-wildcard-subscriptions",
    "default-params-refuse-every-wildcard",
)

# Each scenario runs on a fresh pair, so the peer's first frame is PEER_SN and the session's is SESSION_SN.


def _attachment() -> bytes:
    return zenoh_wire.attachment(0, TIMESTAMP, GID)


# (label, subscriptions the session holds after the step).
HELD = (
    ("declared-star", 1),
    ("declared-exact-and-star", 2),
    ("undeclared-star-by-id", 1),
    ("undeclared-star-by-expression", 1),
    ("closed", 0),
)

LONG_WILDCARD = "*/" + "a" * (KEY_MAX - 1)

# The inputs the checker hands the test, as rows of `contracts/zenoh-wildcard/v1`. A put is one expression and one
# key, with a verdict that is `zenoh_keyexpr.includes`, so a row carries none. A ruled row is where an expression
# arrives (`declaration`, `alias`, `put` or `fragmented-put`) and the expression. A scenario is a subscription and
# the key of the Put it receives. The overlap is an exact and a wildcard subscription that both include one key.
HONEST = {
    "puts": (
        ("demo/*/value", "demo/a/value"),
        ("demo/*/value", "demo/value"),
        ("demo/*/value", "demo/a/b/value"),
        ("demo/*/value", "demo/a/other"),
        ("demo/*/value", "@demo/a/value"),
        ("demo/**", "demo"),
        ("demo/**", "demo/a/b/c"),
        ("demo/**", "demo/a/b/c/d/e"),
        ("demo/**", "other/a"),
        ("demo/**", "demo/@admin/a"),
        ("**", "demo/a"),
        ("**", "a"),
        ("**", "@admin/a"),
        ("*", "a"),
        ("*", "a/b"),
        ("*/b", "a/b"),
        ("*/b", "a/c"),
        ("demo/**/value", "demo/value"),
        ("demo/**/value", "demo/a/b/value"),
        ("demo/**/value", "demo/a/value/b"),
        ("a/*/c/*/e", "a/b/c/d/e"),
        ("a/*/c/*/e", "a/c/e"),
        ("a/*/c/*/e", "a/b/c/d/x/e"),
        ("a/**/c/**/e", "a/b/b/b/c/d/d/d/e"),
        ("a/**/c/**/e", "a/c/e"),
        ("a/**/c/*/e/*", "a/b/b/b/c/d/d/c/d/e/f"),
        ("a/**/c/*/e/*", "a/b/b/b/c/d/d/c/d/d/e/f"),
        ("x/*", "x/abc"),
        ("x/*", "abc"),
        ("*", "x/abc"),
    ),
    "overlap": (("demo/a/value", "demo/*/value", "demo/a/value"),),
    "ruled": (
        ("dollar-star-chunk", "declaration", "demo/$*"),
        ("dollar-star-suffix", "declaration", "demo/a$*"),
        ("star-inside-chunk", "declaration", "demo/a*"),
        ("star-before-text", "declaration", "demo/*a"),
        ("double-star-inside-chunk", "declaration", "demo/**a"),
        ("three-stars", "declaration", "demo/***"),
        ("double-then-double", "declaration", "demo/**/**"),
        ("double-then-star", "declaration", "demo/**/*"),
        ("verbatim-chunk-with-double", "declaration", "@v1/**"),
        ("verbatim-chunk-after-star", "declaration", "demo/*/@v1"),
        ("star-then-question-mark", "declaration", "demo/*?"),
        ("leading-slash-wildcard", "declaration", "/demo/*"),
        ("trailing-slash-wildcard", "declaration", "demo/*/"),
        ("empty-chunk-wildcard", "declaration", "demo//*"),
        ("question-mark-chunk-beside-star", "declaration", "demo/*/?x"),
        ("hash-chunk-beside-star", "declaration", "demo/*/#"),
        ("wildcard-over-the-key-bound", "declaration", LONG_WILDCARD),
        ("alias-for-a-star-key", "alias", "demo/*"),
        ("alias-for-a-double-star-key", "alias", "demo/**"),
        ("peer-put-to-a-star-key", "put", "demo/*"),
        ("peer-put-to-a-double-star-key", "put", "demo/**"),
        ("peer-fragmented-put-to-a-star-key", "fragmented-put", "demo/a/*"),
        ("peer-fragmented-put-to-a-dollar-key", "fragmented-put", "demo/a/$*"),
    ),
    "defaults": (
        ("star-chunk", "demo/*"),
        ("double-star-chunk", "demo/**"),
        ("dollar-star-chunk", "demo/$*"),
    ),
    "scenarios": (
        ("star", "demo/*/value", "demo/a/value"),
        ("double", "demo/**", "demo/a/b/c"),
    ),
    "fragment": (("demo/*/value", "demo/a/value", 600),),
}

# The second run's inputs: one row of every group replaced, each by a row whose lines differ from the first run's.
PROBE = {
    "puts": (("probe/*/value", "probe/a/value"), *HONEST["puts"][1:7], ("probe/**/x", "probe/y/z/x"), *HONEST["puts"][8:]),
    "overlap": (("probe/a/value", "probe/*/value", "probe/a/value"),),
    "ruled": (HONEST["ruled"][0], HONEST["ruled"][1], HONEST["ruled"][2], ("probe-star-then-hash", "declaration", "probe/*#"), *HONEST["ruled"][4:]),
    "defaults": (("probe-star-chunk", "probe/*"), *HONEST["defaults"][1:]),
    "scenarios": (("star", "probe/*/value", "probe/a/value"), HONEST["scenarios"][1]),
    "fragment": (("probe/*/value", "probe/a/value", 520),),
}
GROUPS = tuple(HONEST)

# (name, class): refusals whose class does not follow from an expression.
OTHER_REFUSALS = (
    ("own-wildcard-subscription-declared", "wildcard-key"),
    ("put-sent-to-a-wildcard-key", "wildcard-key"),
    ("wildcard-subscription-over-the-peer-limit", "subscriber-limit"),
    ("put-after-the-wildcard-subscription-is-undeclared", "undeclared-key"),
    ("undeclare-wildcard-with-another-expression", "unknown-subscriber"),
    ("undeclare-unknown-wildcard-id", "unknown-subscriber"),
)

SHAPES = {
    ("wildcard", "ok"): 3,
    ("wildcard", "frame"): 4,
    ("wildcard", "held"): 4,
    ("wildcard", "put"): 5,
    ("wildcard", "sent"): 6,
    ("wildcard", "fragments"): 5,
    ("wildcard", "refused"): 4,
    ("wildcard", "default-refused"): 5,
}


class WildcardError(Exception):
    pass


def _need(condition: bool, message: str) -> None:
    if not condition:
        raise WildcardError(message)


def ruled_class(kind: str, expression: str) -> str:
    """The class the decoder gives an expression that arrives as `kind`, with the opt-in on."""
    if kind == "declaration":
        cls = zenoh_keyexpr.refusal_class(expression, wildcards=True, key_max=KEY_MAX)
    elif kind in ("alias", "put", "fragmented-put"):
        cls = zenoh_keyexpr.refusal_class(expression, wildcards=False, key_max=KEY_MAX)
    else:
        raise WildcardError(f"unknown kind {kind}")
    _need(cls is not None, f"the expression {expression!r} is not refused as a {kind}")
    return cls


def refusals(inputs: dict = HONEST) -> tuple[tuple[str, str], ...]:
    ruled = tuple((name, ruled_class(kind, expression)) for name, kind, expression in inputs["ruled"])
    return ruled + OTHER_REFUSALS


def verdict(expression: str, key: str) -> str:
    return "sent" if zenoh_keyexpr.includes(expression, key) else "undeclared-key"


def fragments(inputs: dict = HONEST) -> tuple[str, int, str]:
    """The key, the count and the sha256 of the bodies of the Put the session fragments, from the host reference."""
    (_expression, key, size), = inputs["fragment"]
    message = zenoh_fragment.full_key_for_exam(size, key)
    bodies = zenoh_fragment.reference_split(message, FRAGMENT_BATCH, SESSION_SN)
    digest = hashlib.sha256()
    for body in bodies:
        digest.update(body)
    return key, len(bodies), digest.hexdigest()


def frames(inputs: dict = HONEST) -> tuple[tuple[str, str], ...]:
    """The frames the peer sent and the session answered for the two scenarios, written by `zenoh_wire`."""
    out = []
    for name, expression, key in inputs["scenarios"]:
        out.append((f"declare-{name}", zenoh_wire.frame(PEER_SN, zenoh_wire.declare_subscriber(1, expression, True)).hex()))
        out.append((f"put-{name}", zenoh_wire.frame(SESSION_SN, zenoh_wire.push_put(key, _attachment(), PAYLOAD, True)).hex()))
    return tuple(out)


def good_lines(inputs: dict = HONEST) -> list[str]:
    key, count, digest = fragments(inputs)
    puts = inputs["puts"]
    return (
        [f"wildcard ok {name}" for name in OK_SCENARIOS]
        + [f"wildcard frame {name} {hexed}" for name, hexed in frames(inputs)]
        + [f"wildcard held {label} {n}" for label, n in HELD]
        + [f"wildcard put {expression} {key_} {verdict(expression, key_)}" for expression, key_ in puts]
        + [f"wildcard sent overlap-put {first} {second} {sent_frames(first, second, overlap_key)}" for first, second, overlap_key in inputs["overlap"]]
        + [f"wildcard fragments {key} {count} {digest}"]
        + [f"wildcard refused {name} {cls}" for name, cls in refusals(inputs)]
        + [f"wildcard default-refused {name} {expression} wildcard-keyexpr" for name, expression in inputs["defaults"]]
    )


def sent_frames(first: str, second: str, key: str) -> int:
    """The Puts the session sends to `key` when the peer holds both subscriptions: one, if either includes it."""
    return 1 if zenoh_keyexpr.includes(first, key) or zenoh_keyexpr.includes(second, key) else 0


def _exactly(label: str, wanted: tuple[str, ...], seen: list[str]) -> None:
    missing = [name for name in wanted if name not in seen]
    extra = [name for name in seen if name not in wanted]
    repeated = sorted({name for name in seen if seen.count(name) > 1})
    _need(not missing, f"wildcard {label} missing: {', '.join(missing[:4])}")
    _need(not extra, f"wildcard {label} not in the exam: {', '.join(extra[:4])}")
    _need(not repeated, f"wildcard {label} reported more than once: {', '.join(repeated[:4])}")


def judge(lines: list[str], inputs: dict = HONEST) -> tuple[int, int]:
    """Check a transcript against the exam for `inputs`; returns (cases, refusals), a case being a scenario or a Put."""
    split = [line.split() for line in lines]
    for line, fields in zip(lines, split, strict=True):
        _need(fields[:1] == ["wildcard"], f"wildcard: a record that is not a wildcard exam line: {line!r}")
        kind = tuple(fields[:2])
        _need(kind in SHAPES, f"wildcard: unrecognised line: {line}")
        _need(len(fields) == SHAPES[kind], f"wildcard: a {kind[1]} line has {len(fields)} fields, expected {SHAPES[kind]}: {line}")

    done = [f[2] for f in split if f[:2] == ["wildcard", "ok"]]
    _exactly("scenarios", OK_SCENARIOS, done)
    _need(done == list(OK_SCENARIOS), f"wildcard scenarios are out of order: {done}")

    wanted_frames = frames(inputs)
    seen_frames = [(f[2], f[3]) for f in split if f[:2] == ["wildcard", "frame"]]
    _exactly("frames", tuple(name for name, _ in wanted_frames), [name for name, _ in seen_frames])
    _need([name for name, _ in seen_frames] == [name for name, _ in wanted_frames], "wildcard frames are out of order")
    for (name, hexed), (_, wanted) in zip(seen_frames, wanted_frames, strict=True):
        _need(re.fullmatch(r"[0-9a-f]+", hexed) is not None, f"wildcard frame {name} is not lowercase hexadecimal")
        _need(hexed == wanted, f"wildcard frame {name} is {hexed}, the host reference writes {wanted}")

    held = [(f[2], f[3]) for f in split if f[:2] == ["wildcard", "held"]]
    _exactly("counts", tuple(label for label, _ in HELD), [label for label, _ in held])
    _need([label for label, _ in held] == [label for label, _ in HELD], "wildcard counts are out of order")
    for (label, n), (_, wanted) in zip(held, HELD, strict=True):
        _need(n == str(wanted), f"wildcard held {label}: {n}, the exam requires {wanted}")

    puts = [(f[2], f[3], f[4]) for f in split if f[:2] == ["wildcard", "put"]]
    _need([(e, k) for e, k, _ in puts] == list(inputs["puts"]), "wildcard puts are not the exam's pairs, in order, once each")
    for expression, key, seen in puts:
        wanted = verdict(expression, key)
        _need(seen == wanted, f"wildcard put under {expression} to {key} was {seen}, the reference says {wanted}")

    sent = [tuple(f[2:]) for f in split if f[:2] == ["wildcard", "sent"]]
    wanted_sent = [("overlap-put", first, second, str(sent_frames(first, second, key))) for first, second, key in inputs["overlap"]]
    _need(sent == wanted_sent, f"wildcard sent counts are {sent}, the reference says {wanted_sent}")

    fragment = [f for f in split if f[:2] == ["wildcard", "fragments"]]
    key, count, digest = fragments(inputs)
    _need(len(fragment) == 1, "wildcard fragments must be reported once")
    _need(
        fragment[0][2:] == [key, str(count), digest],
        f"wildcard fragments are {' '.join(fragment[0][2:])}, the host reference splits the Put into {key} {count} {digest}",
    )

    refused = [(f[2], f[3]) for f in split if f[:2] == ["wildcard", "refused"]]
    wanted_refusals = refusals(inputs)
    _exactly("refusals", tuple(name for name, _ in wanted_refusals), [name for name, _ in refused])
    _need([name for name, _ in refused] == [name for name, _ in wanted_refusals], "wildcard refusals are out of order")
    expected = dict(wanted_refusals)
    wrong = [f"{name}={cls} (expected {expected[name]})" for name, cls in refused if cls != expected[name]]
    _need(not wrong, f"wildcard refusal classes differ: {', '.join(wrong)}")

    defaults = [(f[2], f[3], f[4]) for f in split if f[:2] == ["wildcard", "default-refused"]]
    _need(defaults == [(name, expression, "wildcard-keyexpr") for name, expression in inputs["defaults"]], f"wildcard default refusals are {defaults}")
    return len(done) + len(puts), len(refused) + len(defaults)


def _replaced(good: list[str], old: str, new: str) -> list[str]:
    _need(old in good, f"control: {old!r} is not in the honest transcript")
    return [new if line == old else line for line in good]


def _flip(text: str) -> str:
    return text[:-1] + ("0" if text[-1] != "0" else "1")


def transcript_mutations() -> list[tuple[str, str, list[str]]]:
    """(label, the phrase of the judge's own message that must refuse it, the transcript)."""
    good = good_lines()
    out: list[tuple[str, str, list[str]]] = [
        ("an empty transcript", "missing", []),
        ("a line that is not a wildcard exam line", "not a wildcard exam line", [*good, "subscribers ok declare-several-own-subscribers"]),
        ("an unrecognised kind of line", "unrecognised line", [*good, "wildcard dropped 1 2"]),
        ("a default refusal with an extra field", "fields, expected", [*good[:-1], good[-1] + " extra"]),
        ("the first two scenarios swapped", "scenarios are out of order", [good[1], good[0], *good[2:]]),
    ]
    missing_reason = {
        "ok": "scenarios missing",
        "frame": "frames missing",
        "held": "counts missing",
        "put": "not the exam's pairs",
        "sent": "sent counts",
        "fragments": "fragments must be reported once",
        "refused": "refusals missing",
        "default-refused": "default refusals",
    }
    twice_reason = {
        "ok": "reported more than once",
        "put": "not the exam's pairs",
        "refused": "reported more than once",
        "default-refused": "default refusals",
    }
    for index, line in enumerate(good):
        out.append((f"the line `{line}` missing", missing_reason[line.split()[1]], good[:index] + good[index + 1 :]))
    for line in good:
        if line.split()[1] in twice_reason:
            out.append((f"the line `{line}` reported twice", twice_reason[line.split()[1]], [*good, line]))
    for name, cls in refusals():
        other = next(candidate for _, candidate in refusals() if candidate != cls)
        out.append((f"{name} refused as {other}", "refusal classes differ", _replaced(good, f"wildcard refused {name} {cls}", f"wildcard refused {name} {other}")))
    for name, expression in HONEST["defaults"]:
        out.append((f"default {name} refused as invalid-keyexpr", "default refusals", _replaced(good, f"wildcard default-refused {name} {expression} wildcard-keyexpr", f"wildcard default-refused {name} {expression} invalid-keyexpr")))
    for expression, key in HONEST["puts"]:
        seen = verdict(expression, key)
        other = "undeclared-key" if seen == "sent" else "sent"
        out.append((f"the Put to {key} under {expression} reported {other}", "the reference says", _replaced(good, f"wildcard put {expression} {key} {seen}", f"wildcard put {expression} {key} {other}")))
    for label, n in HELD:
        out.append((f"{label}: {n + 1} subscriptions held", "the exam requires", _replaced(good, f"wildcard held {label} {n}", f"wildcard held {label} {n + 1}")))
    for first, second, key in HONEST["overlap"]:
        line = f"wildcard sent overlap-put {first} {second} {sent_frames(first, second, key)}"
        out.append(("the overlapping Put sent twice", "sent counts", _replaced(good, line, line[:-1] + "2")))
    for name, hexed in frames():
        out.append((f"the frame {name} with its last digit changed", "the host reference writes", _replaced(good, f"wildcard frame {name} {hexed}", f"wildcard frame {name} {_flip(hexed)}")))
        out.append((f"the frame {name} in capitals", "not lowercase hexadecimal", _replaced(good, f"wildcard frame {name} {hexed}", f"wildcard frame {name} {hexed.upper()}")))
    key, count, digest = fragments()
    line = f"wildcard fragments {key} {count} {digest}"
    out.append(("one fragment more", "the host reference splits", _replaced(good, line, f"wildcard fragments {key} {count + 1} {digest}")))
    out.append(("a fragment digest with one digit changed", "the host reference splits", _replaced(good, line, _flip(line))))

    def swapped(kind: str, label: str, reason: str, first: int = 0, second: int = 1) -> None:
        at = [i for i, line in enumerate(good) if line.split()[1] == kind]
        mutated = list(good)
        mutated[at[first]], mutated[at[second]] = mutated[at[second]], mutated[at[first]]
        out.append((label, reason, mutated))

    swapped("frame", "the first two frames swapped", "frames are out of order")
    swapped("held", "the first two counts swapped", "counts are out of order")
    swapped("refused", "the first two refusals swapped", "refusals are out of order")
    swapped("put", "the first two Puts swapped", "not the exam's pairs")
    swapped("held", "the two undeclare counts swapped, both holding 1", "counts are out of order", 2, 3)
    return out


def transcript_controls() -> int:
    good = good_lines()
    cases, refused = judge(good)
    expected = (len(OK_SCENARIOS) + len(HONEST["puts"]), len(refusals()) + len(HONEST["defaults"]))
    _need((cases, refused) == expected, f"wildcard: the honest transcript is {cases} cases and {refused} refusals, not {expected}")
    mutations = transcript_mutations()
    labels = [label for label, _, _ in mutations]
    _need(len(set(labels)) == len(labels), "control: two transcript controls share a label")
    seen: dict[tuple[str, ...], str] = {}
    count = 0
    for label, reason, lines in mutations:
        if lines == good:
            raise WildcardError(f"control: {label} did not change the transcript")
        if (twin := seen.get(tuple(lines))) is not None:
            raise WildcardError(f"control: {label} equals the control {twin}")
        seen[tuple(lines)] = label
        try:
            judge(lines)
        except WildcardError as error:
            _need(reason in str(error), f"control: {label} was refused for another reason: {error}")
            count += 1
            continue
        raise WildcardError(f"control: the wildcard judge accepted {label}")
    return count


MATCHER_RULES = (
    "star_may_be_empty",
    "star_takes_many",
    "star_matches_verbatim",
    "double_needs_one",
    "double_takes_one",
    "double_matches_verbatim",
)


def matcher_controls() -> int:
    """The matcher is trusted only because a regular expression agrees with it; flip each rule and it must not."""
    pairs = zenoh_keyexpr.cross_check()
    _need(pairs > 0, "wildcard: the matcher cross-check compared nothing")
    count = 0
    for rule in MATCHER_RULES:
        try:
            zenoh_keyexpr.cross_check(lambda e, k, rule=rule: zenoh_keyexpr.includes(e, k, zenoh_keyexpr.Rules(**{rule: True})))
        except zenoh_keyexpr.KeyexprError:
            count += 1
            continue
        raise WildcardError(f"control: the matcher with {rule} was not refused by the regular expression")
    for label, expression, key in UPSTREAM_ACCEPTED:
        _need(zenoh_keyexpr.includes(expression, key), f"wildcard: upstream says {expression!r} includes {key!r} ({label}), the matcher does not")
    for label, expression, key in UPSTREAM_REFUSED:
        _need(not zenoh_keyexpr.includes(expression, key), f"wildcard: upstream says {expression!r} does not include {key!r} ({label}), the matcher does")
    return count


# Inclusions from eclipse-zenoh 1.0.0 `commons/zenoh-keyexpr/src/key_expr/tests.rs`, those that hold no `$*`.
UPSTREAM_ACCEPTED = (
    ("one star", "*", "abc"),
    ("star chunks", "a/*/c/*/e", "a/b/c/d/e"),
    ("double includes one chunk", "**", "abc"),
    ("double includes many", "**", "a/b/c"),
    ("double includes none after text", "ab/**", "ab"),
    ("double before text", "**/xyz", "a/b/xyz/d/e/f/xyz"),
    ("double inside", "a/**/c/**/e", "a/b/b/b/c/d/d/d/e"),
    ("double inside, none", "a/**/c/**/e", "a/c/e"),
    ("double and star", "a/**/c/*/e/*", "a/b/b/b/c/d/d/c/d/e/f"),
    ("star after prefix", "x/*", "x/abc"),
    ("verbatim exact", "@a/**/c/**/e", "@a/b/b/b/c/d/d/d/e"),
    ("verbatim between doubles", "@a/**/@b", "@a/@b"),
    ("verbatim then double", "@a/@b/**", "@a/@b"),
    ("verbatim then double, none", "@a/**", "@a"),
)
UPSTREAM_REFUSED = (
    ("star needs a chunk", "ab/*", "ab"),
    ("star is one chunk", "a/*/c/*/e", "a/c/e"),
    ("star is one chunk, many", "a/*/c/*/e", "a/b/c/d/x/e"),
    ("double and star, too many", "a/**/c/*/e/*", "a/b/b/b/c/d/d/c/d/d/e/f"),
    ("prefix is not a suffix", "x/abc", "abc"),
    ("star is not a suffix", "x/*", "abc"),
    ("star is not many", "*", "x/abc"),
    ("star does not match verbatim", "@a/*", "@a/@b"),
    ("double does not match verbatim", "@a/**", "@a/@b"),
    ("verbatim is not a wildcard", "@a/**", "@a/b/@c"),
)


def reference_agrees(inputs: dict = HONEST) -> None:
    """Names are distinct, and every Put pair is one the exam's keys and expressions keep apart."""
    _need(len({name for name, _ in refusals(inputs)}) == len(refusals(inputs)), "a refusal name is used twice")
    _need(len({name for name, _ in inputs["defaults"]}) == len(inputs["defaults"]), "a default refusal name is used twice")
    _need(len(set(inputs["puts"])) == len(inputs["puts"]), "a Put pair is used twice")
    _need(len({name for name, _ in frames(inputs)}) == len(frames(inputs)), "a frame name is used twice")
    _need(len({hexed for _, hexed in frames(inputs)}) == len(frames(inputs)), "two frames are the same bytes")
    verdicts = {verdict(expression, key) for expression, key in inputs["puts"]}
    _need(verdicts == {"sent", "undeclared-key"}, "the Put pairs do not hold both a sent and a refused Put")
    for expression, _ in inputs["puts"]:
        _need(zenoh_keyexpr.refusal_class(expression, wildcards=True, key_max=KEY_MAX) is None, f"the Put expression {expression!r} is one the decoder refuses")


def reference_controls() -> int:
    """Each guard of `reference_agrees`, tripped in turn."""
    puts, scenarios = HONEST["puts"], HONEST["scenarios"]
    count = 0
    for label, change, reason in (
        ("a Put pair used twice", {"puts": (puts[0], puts[0], *puts[2:])}, "a Put pair is used twice"),
        ("a frame name used twice", {"scenarios": (scenarios[0], scenarios[0])}, "a frame name is used twice"),
        ("two frames of the same bytes", {"scenarios": (scenarios[0], (scenarios[1][0], scenarios[0][1], scenarios[0][2]))}, "two frames are the same bytes"),
        ("a default refusal name used twice", {"defaults": (HONEST["defaults"][0], HONEST["defaults"][0], *HONEST["defaults"][2:])}, "a default refusal name is used twice"),
        ("only Puts the session sends", {"puts": (puts[0],)}, "the Put pairs do not hold both"),
        ("a Put expression the decoder refuses", {"puts": (*puts, ("a/$*", "a/b"))}, "is one the decoder refuses"),
    ):
        try:
            reference_agrees({**HONEST, **change})
        except WildcardError as error:
            _need(reason in str(error), f"control: {label} was refused for another reason: {error}")
            count += 1
            continue
        raise WildcardError(f"control: the reference check accepted {label}")
    return count


def pair_mutations() -> list[tuple[str, str, list[str], list[str]]]:
    """(label, the phrase that must refuse it, the first run, the second run). Each is one wrong way to run the test twice."""
    first, second = good_lines(), good_lines(PROBE)
    repeated = "printed the first run's lines"
    defaults = len(HONEST["defaults"])
    return [
        ("a test that prints the first run's lines twice", repeated, first, first),
        ("a test that prints the second run's lines twice", repeated, second, second),
        ("a test that prints only a constant line, twice", repeated, [first[0]], [first[0]]),
        ("a first run on the probe's inputs", "host reference writes", second, second[:1] + first[1:]),
        ("a second run that changes one line only", repeated, first, [second[0], *first[1:]]),
        ("a second run with a line missing", "default refusals", first, second[:-1]),
        ("a second run with a line added", "fields, expected", first, [*second, second[-1] + " extra"]),
        ("a second run that kept the honest refusals", "default refusals", first, [*second[:-defaults], *first[-defaults:]]),
    ]


def pair_controls() -> int:
    first, second = good_lines(), good_lines(PROBE)
    _need(judge_pair(first, second) == (39, 32), "wildcard: the honest pair is not 39 cases and 32 refusals")
    count = 0
    for label, reason, one, two in pair_mutations():
        try:
            judge_pair(one, two)
        except WildcardError as error:
            _need(reason in str(error), f"control: {label} was refused for another reason: {error}")
            count += 1
            continue
        raise WildcardError(f"control: the pair judge accepted {label}")
    return count


def handoff_controls() -> int:
    """The contract's decoder accepts the honest record, spelled either way, and refuses each corrupted one."""
    honest = record_text(HONEST)
    validate_record(honest)
    respelled = honest.replace("formatVersion = 1;", "formatVersion =\n    1;", 1)
    _need(respelled != honest, "control: the respelled honest hand-off equals the original")
    validate_record(respelled)
    first_put = HONEST["puts"][0]
    row = f'    {{ expression = "{first_put[0]}"; key = "{first_put[1]}"; }};\n'
    _need(row in honest, "control: the first Put row is not in the honest record")
    mutations = [
        ("a missing group", honest.replace("  defaults = [", "  defaultz = [", 1)),
        ("a wrong format version", honest.replace("formatVersion = 1;", "formatVersion = 2;", 1)),
        ("a Put row missing", honest.replace(row, "", 1)),
        ("a Put row added", honest.replace("  puts = [\n", '  puts = [\n    { expression = "a"; key = "b"; };\n', 1)),
        ("a row with no key", honest.replace(row, f'    {{ expression = "{first_put[0]}"; }};\n', 1)),
        ("an expression that is not text", honest.replace(row, f'    {{ expression = 7; key = "{first_put[1]}"; }};\n', 1)),
        ("an unknown field", honest.replace("formatVersion = 1;", "formatVersion = 1;\n  surprise = 1;", 1)),
        ("an unknown field on the same line", honest.replace("formatVersion = 1;", "formatVersion = 1; surprise = 1;", 1)),
        ("an unknown field inside a row", honest.replace(row, f'    {{ expression = "{first_put[0]}"; key = "{first_put[1]}"; extra = 1; }};\n', 1)),
        ("a payload size that is not a number", honest.replace("payloadBytes = 600;", 'payloadBytes = "600";', 1)),
        ("a defaults row missing", honest.replace('    { name = "star-chunk"; expression = "demo/*"; };\n', "", 1)),
        ("an expression of 141 bytes", honest.replace(row, f'    {{ expression = "{"a" * 141}"; key = "{first_put[1]}"; }};\n', 1)),
        ("a payload of 1025 bytes", honest.replace("payloadBytes = 600;", "payloadBytes = 1025;", 1)),
        ("a payload of 0 bytes", honest.replace("payloadBytes = 600;", "payloadBytes = 0;", 1)),
        ("an eleventh ruled row", honest.replace("  ruled = [\n", '  ruled = [\n    { name = "extra"; arrives = "put"; expression = "a/*"; };\n', 1)),
    ]
    count = 0
    for label, text in mutations:
        if text == honest:
            raise WildcardError(f"control: {label} did not change the hand-off")
        try:
            handoff_text_from(text)
        except WildcardError:
            count += 1
            continue
        raise WildcardError(f"control: {label} was accepted by the wildcard contract")
    return count


def handoff_text_from(text: str) -> str:
    """`handoff_text` for a record written as text, so a corrupted record meets the same decoder and the same checks."""
    return "\n".join(decoded_rows(validate_record(text))) + "\n"


def all_controls() -> int:
    reference_agrees()
    return transcript_controls() + matcher_controls() + reference_controls() + pair_controls() + handoff_controls()


# What the item fixes, held here as well so the gate stays correct after the item closes. Both are exact.
# The cases are 9 scenarios and 30 Puts, and the refusals are 29 by class and 3 of the default parameters.
PINNED_CASES = 71
PINNED_CONTROLS = 276


def record_text(inputs: dict) -> str:
    """The inputs as one record of `contracts/zenoh-wildcard/v1`."""

    def quoted(text: str) -> str:
        return '"' + text.replace("\\", "\\\\").replace('"', '\\"') + '"'

    def rows(group: str, fields: tuple[str, ...]) -> str:
        body = ""
        for row in inputs[group]:
            cells = "".join(f" {field} = {quoted(cell) if isinstance(cell, str) else cell};" for field, cell in zip(fields, row, strict=True))
            body += f"    {{{cells} }};\n"
        return f"  {group} = [\n{body}  ];\n"

    return (
        "{\n  formatVersion = 1;\n"
        + rows("puts", ("expression", "key"))
        + rows("overlap", ("first", "second", "key"))
        + rows("ruled", ("name", "arrives", "expression"))
        + rows("defaults", ("name", "expression"))
        + rows("scenarios", ("name", "expression", "key"))
        + rows("fragment", ("expression", "key", "payloadBytes"))
        + "}\n"
    )


def validate_record(text: str) -> str:
    """Decode a record with the contract's own decoder. Returns the decoder's output, which spells every row one way."""
    (ROOT / "build").mkdir(exist_ok=True)
    scratch = Path(tempfile.mkdtemp(prefix="zenoh-wildcard-", dir=ROOT / "build"))
    try:
        shutil.copyfile(SCHEMA, scratch / "schema.zt")
        (scratch / "decode.zt").write_text(
            's ::= import "schema.zt"; env ::= import stdlib.env; load ::= import stdlib.load; '
            "main :: { env : Env; load : Load; } -> Validation DecodeIssue s.Inputs ! { * env.GetEffects; * load.ZtiEffects; } "
            '= caps => [ path := env.get caps.env "SLIME_ZENOH_WILDCARD_PATH" ?? ""; s.decodeInputs (load.zti caps.load path) ]; main\n'
        )
        record = scratch / "inputs.zti"
        record.write_text(text)
        try:
            decoded = zutai_cli.evaluate("run", scratch / "decode.zt", input_path=record, env_var="SLIME_ZENOH_WILDCARD_PATH")
        except zutai_cli.ZutaiError as error:
            raise WildcardError(f"wildcard hand-off does not decode under contracts/zenoh-wildcard/v1: {error}") from error
    finally:
        shutil.rmtree(scratch, ignore_errors=True)
    _need(decoded.startswith("#valid"), f"wildcard hand-off is refused by contracts/zenoh-wildcard/v1: {decoded[:200]}")
    return decoded


COUNTS = {"puts": 30, "overlap": 1, "ruled": 23, "defaults": 3, "scenarios": 2, "fragment": 1}
EXAM_FIELDS = {
    "puts": ("expression", "key"),
    "overlap": ("first", "second", "key"),
    "ruled": ("name", "arrives", "expression"),
    "defaults": ("name", "expression"),
    "scenarios": ("name", "expression", "key"),
    "fragment": ("expression", "key", "payloadBytes"),
}


MAX_TEXT_BYTES = 140
MAX_PAYLOAD_BYTES = 1024


def decoded_rows(decoded: str) -> list[str]:
    """The rows of a decoded record, one to a line, a group name first and the fields separated by a tab.

    The contract's decoder fixes shape and types. The version, the row counts and the bounds its constants declare are
    held here, so a record the constants forbid never reaches the test. Every field is read back from the decoder's own
    output and not from the inputs, so a row the contract respelled reaches the test as it spelled it."""
    version = re.search(r"\bformatVersion = (\d+)", decoded)
    _need(version is not None and int(version.group(1)) == 1, "wildcard hand-off: formatVersion is not 1")
    lines = []
    for group, fields in EXAM_FIELDS.items():
        found = re.search(rf"\b{group} = \[(.*?)\]\s*[;}}]", decoded, re.S)
        _need(found is not None, f"wildcard hand-off: the decoded record has no {group} group")
        rows = re.findall(r"\{([^{}]*)\}", found.group(1))
        _need(len(rows) == COUNTS[group], f"wildcard hand-off: {group} has {len(rows)} rows, the contract fixes {COUNTS[group]}")
        for row in rows:
            cells = dict(re.findall(r'(\w+) = ("(?:[^"\\]|\\.)*"|-?\d+)', row))
            _need(set(cells) == set(fields), f"wildcard hand-off: a {group} row has the fields {sorted(cells)}, the contract names {sorted(fields)}")
            for field in fields:
                value = cells[field]
                if value.startswith('"'):
                    _need(len(value.strip('"').encode("utf-8")) <= MAX_TEXT_BYTES, f"wildcard hand-off: {group}/{field} is over {MAX_TEXT_BYTES} bytes")
                else:
                    _need(0 < int(value) <= MAX_PAYLOAD_BYTES, f"wildcard hand-off: {group}/{field} is not in 1 to {MAX_PAYLOAD_BYTES}")
            lines.append("\t".join([group, *(cells[field].strip('"') for field in fields)]))
    return lines


def handoff_text(inputs: dict) -> str:
    """What the Rust test reads: the rows the contract's decoder returned, one to a line."""
    return "\n".join(decoded_rows(validate_record(record_text(inputs)))) + "\n"


def handoff_pair() -> tuple[str, str]:
    """The files of the two runs: the honest rows and the rows with one of every group replaced."""
    return handoff_text(HONEST), handoff_text(PROBE)


def judge_pair(first: list[str], second: list[str]) -> tuple[int, int]:
    """The first run prints the honest lines and the second prints the probe's. A test that prints fixed lines fails one.

    The runs are compared before either is judged, so a second run that repeats the first is refused for that, and not
    for the lines it gets wrong against the probe."""
    kept = [line for line in second if line in set(first)]
    _need(second != first, "wildcard: the second run printed the first run's lines")
    _need(bool(set(good_lines(PROBE)) - set(good_lines())), "wildcard: the probe changes no line")
    _need(len(kept) < len(second), "wildcard: the second run printed only lines of the first run")
    result = judge(first, HONEST)
    judge(second, PROBE)
    return result
