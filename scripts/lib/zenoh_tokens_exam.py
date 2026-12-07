"""Judge the Zenoh Profile 0 exam for peer token declarations, from what the Rust tests print.

The plain Profile 0 session refuses a token declaration and a token undeclaration. This module owns what a session
that takes them must do, and nothing here reads the Rust:

* six frames, each built here from named field values. The Rust test receives them through the
  `ZENOH_TOKENS_FRAMES` variable, decodes each, and prints the values it read. The judge compares those
  values with the ones this module built the frame from;
* three session scenarios, named, and eight refusals, each with the class it is refused as.

INTEREST is not graded here. A client-role session reads it and answers it, and the liveliness exam judges that
against the upstream encoder's bytes. A plain session keeps refusing it.

Two of the six frames carry bytes the eclipse-zenoh 1.0.0 encoder wrote (`UPSTREAM`). The host reference here must
reproduce them before it judges anything. The other four are built from the same layouts and have no upstream pin.
No capture of a stock peer sending a token exists.

Like the other judges, this one is trusted only after it refuses a mutation of an honest transcript.
"""
from __future__ import annotations

import re

import zenoh_wire
from harness import ROOT

KEY = "@/liveliness/slime/node"
FRAMES_VARIABLE = "ZENOH_TOKENS_FRAMES"
ID_DECLARE = zenoh_wire.ID_DECLARE
ID_D_TOKEN, ID_U_TOKEN = zenoh_wire.ID_D_TOKEN, zenoh_wire.ID_U_TOKEN
EXT_QOS = zenoh_wire.EXT_QOS_NETWORK
EXT_WIRE_EXPR = zenoh_wire.EXT_WIRE_EXPR
FLAG_N, FLAG_M, FLAG_Z = zenoh_wire.FLAG_N, zenoh_wire.FLAG_M, zenoh_wire.FLAG_Z


class TokensError(Exception):
    pass


def _need(condition: bool, message: str) -> None:
    if not condition:
        raise TokensError(message)


def d_token(token_id: int, key: str = KEY) -> bytes:
    """D_TKN as upstream writes it with the default network QoS: no extension on the DECLARE."""
    header = ID_D_TOKEN | FLAG_N | FLAG_M
    return bytes([ID_DECLARE, header]) + zenoh_wire.leb128(token_id) + zenoh_wire.leb128(0) + zenoh_wire.prefixed(key.encode())


def u_token_null(token_id: int) -> bytes:
    """U_TKN with the wire-expression extension and a null expression."""
    return bytes([ID_DECLARE, ID_U_TOKEN | FLAG_Z]) + zenoh_wire.leb128(token_id) + bytes([EXT_WIRE_EXPR, 0x02, 0x00, 0x00])


def u_token_keyed(token_id: int, key: str = KEY) -> bytes:
    """U_TKN whose extension restates the key."""
    body = bytes([0x03]) + zenoh_wire.leb128(0) + key.encode()
    return bytes([ID_DECLARE, ID_U_TOKEN | FLAG_Z]) + zenoh_wire.leb128(token_id) + bytes([EXT_WIRE_EXPR]) + zenoh_wire.prefixed(body)


def u_token_bare(token_id: int) -> bytes:
    """U_TKN behind the network QoS extension, with no wire expression."""
    return bytes([ID_DECLARE | FLAG_Z, EXT_QOS, zenoh_wire.QOS_NETWORK_DEFAULT, ID_U_TOKEN]) + zenoh_wire.leb128(token_id)


# name -> (the frame's messages, the sequence number, the values a decoder must read)
def _frames() -> tuple[tuple[str, int, bytes, str], ...]:
    token = f"token:id=1,key={KEY}"
    gone = "untoken:id=1"
    return (
        ("token-plain", 5, d_token(1), token),
        ("token-behind-qos", 5, zenoh_wire.declare_token(1, KEY, True), token),
        ("token-wide-id", 5, d_token(300), f"token:id=300,key={KEY}"),
        ("untoken-null-expression", 6, u_token_null(1), gone),
        ("untoken-restating-key", 6, u_token_keyed(1), gone),
        ("untoken-bare", 6, u_token_bare(1), gone),
    )


FRAMES = tuple((name, zenoh_wire.frame(sn, body).hex(), summary) for name, sn, body, summary in _frames())

# The bytes the eclipse-zenoh 1.0.0 encoder wrote, as the xcheck harness held them: frame, then the name.
UPSTREAM = {
    "token-plain": "25051e66010017402f6c6976656c696e6573732f736c696d652f6e6f6465",
    "untoken-null-expression": "25061e87015f020000",
}

SCENARIOS = (
    "token-held-by-id",
    "refused-frame-undoes-its-declarations",
    "close-forgets-declarations",
)


def _refusal_frames() -> tuple[tuple[str, str, str], ...]:
    """(name, frame, class): a decoder refusal, each a frame with one named fault."""
    tail = zenoh_wire.prefixed(KEY.encode()).hex()
    return (
        ("token-with-extension", zenoh_wire.frame(0, bytes.fromhex("9e2108e60100" + tail + "2101")).hex(), "unsupported-extension"),
        ("token-alias-key", zenoh_wire.frame(0, bytes.fromhex("9e210846010a")).hex(), "unsupported-message"),
        ("token-wildcard-key", zenoh_wire.frame(0, bytes.fromhex("9e2108660100" + "03612f2a")).hex(), "wildcard-keyexpr"),
        ("undeclare-reserved-flag", zenoh_wire.frame(0, bytes.fromhex("9e2108a7015f020000")).hex(), "malformed-message"),
        ("undeclare-unnamed-with-suffix", zenoh_wire.frame(0, bytes.fromhex("9e210887015f030000" + "6e")).hex(), "invalid-keyexpr"),
    )


# The session refusals: the Rust test builds the frames itself, and the judge holds the name and the class.
SESSION_REFUSALS = (
    ("token-past-the-limit", "declaration-limit"),
    ("token-under-a-held-id", "declaration-limit"),
    ("undeclare-token-not-held", "unknown-declaration"),
)
REFUSED = tuple((name, cls) for name, _frame, cls in _refusal_frames()) + SESSION_REFUSALS


def handoff() -> str:
    """The lines the Rust test reads: `decode` and `refuse` rows, one to a line."""
    rows = [f"decode {name} {frame}" for name, frame, _ in FRAMES]
    rows += [f"refuse {name} {frame}" for name, frame, _ in _refusal_frames()]
    return "\n".join(rows)


def reference_agrees() -> None:
    """The host reference reproduces every upstream byte string, and the two ways to write a form agree."""
    built = {name: frame for name, frame, _ in FRAMES}
    for name, upstream in UPSTREAM.items():
        _need(built[name] == upstream, f"the reference builds {built[name]} for {name}, upstream wrote {upstream}")
    _need(
        zenoh_wire.undeclare_token(1, None) == bytes([ID_DECLARE | FLAG_Z]) + bytes([EXT_QOS, zenoh_wire.QOS_NETWORK_DEFAULT]) + bytes([ID_U_TOKEN | FLAG_Z, 1, EXT_WIRE_EXPR, 2, 0, 0]),
        "the client-role withdrawal no longer matches the layout this exam builds",
    )
    names = [name for name, _frame, _summary in FRAMES]
    _need(len(set(names)) == len(names), "a frame name is used twice")
    _need(len({frame for _name, frame, _ in FRAMES}) == len(FRAMES), "two frames have the same bytes")
    refusal_names = [name for name, _ in REFUSED]
    _need(len(set(refusal_names)) == len(refusal_names), "a refusal name is used twice")
    _need(
        not ({frame for _n, frame, _c in _refusal_frames()} & {frame for _n, frame, _s in FRAMES}),
        "a refused frame is a frame the exam says a session decodes",
    )


def good_lines() -> list[str]:
    return (
        [f"tokens decoded {name} {summary}" for name, _frame, summary in FRAMES]
        + [f"tokens ok {name}" for name in SCENARIOS]
        + [f"tokens refused {name} {cls}" for name, cls in REFUSED]
    )


SHAPES = {("tokens", "decoded"): 4, ("tokens", "ok"): 3, ("tokens", "refused"): 4}


def _exactly(label: str, wanted: list[str], seen: list[str]) -> None:
    missing = [name for name in wanted if name not in seen]
    extra = [name for name in seen if name not in wanted]
    repeated = sorted({name for name in seen if seen.count(name) > 1})
    _need(not missing, f"tokens {label} missing: {', '.join(missing[:4])}")
    _need(not extra, f"tokens {label} not in the exam: {', '.join(extra[:4])}")
    _need(not repeated, f"tokens {label} reported more than once: {', '.join(repeated[:4])}")
    _need(seen == wanted, f"tokens {label} are out of order: {seen[:4]}")


def judge(lines: list[str]) -> tuple[int, int]:
    """Check a transcript against the exam; returns (cases, refusals), a case being a scenario or a frame."""
    split = [line.split() for line in lines]
    for line, fields in zip(lines, split, strict=True):
        _need(fields[:1] == ["tokens"], f"tokens: a record that is not a tokens exam line: {line!r}")
        kind = tuple(fields[:2])
        _need(kind in SHAPES, f"tokens: unrecognised line: {line}")
        _need(len(fields) == SHAPES[kind], f"tokens: a {kind[1]} line has {len(fields)} fields, expected {SHAPES[kind]}: {line}")
    decoded = [(f[2], f[3]) for f in split if f[:2] == ["tokens", "decoded"]]
    done = [f[2] for f in split if f[:2] == ["tokens", "ok"]]
    refused = [(f[2], f[3]) for f in split if f[:2] == ["tokens", "refused"]]
    _exactly("frames", [name for name, _f, _s in FRAMES], [name for name, _ in decoded])
    wrong = [f"{name}: read {value}, built from {want}" for (name, value), (_n, _f, want) in zip(decoded, FRAMES, strict=True) if value != want]
    _need(not wrong, f"tokens decoded values differ: {'; '.join(wrong[:3])}")
    _exactly("scenarios", list(SCENARIOS), done)
    _exactly("refusals", [name for name, _ in REFUSED], [name for name, _ in refused])
    classes = [f"{name}={cls} (expected {dict(REFUSED)[name]})" for name, cls in refused if cls != dict(REFUSED)[name]]
    _need(not classes, f"tokens refusal classes differ: {', '.join(classes)}")
    return len(decoded) + len(done), len(refused)


def transcript_mutations() -> list[tuple[str, list[str]]]:
    good = good_lines()

    def swap(prefix: str, new: str) -> list[str]:
        index = next(i for i, line in enumerate(good) if line.startswith(prefix))
        return [*good[:index], new, *good[index + 1 :]]

    def drop(prefix: str) -> list[str]:
        index = next(i for i, line in enumerate(good) if line.startswith(prefix))
        return good[:index] + good[index + 1 :]

    def move_last_first(kind: str) -> list[str]:
        rows = [i for i, line in enumerate(good) if line.startswith(kind)]
        out = list(good)
        out[rows[0]], out[rows[-1]] = out[rows[-1]], out[rows[0]]
        return out

    mutations: list[tuple[str, list[str]]] = [
        ("an empty transcript", []),
        ("a foreign record", [*good, "queries ok something"]),
        ("a blank record", [*good, ""]),
        ("an unrecognised line", [*good, "tokens invented x"]),
        ("a decoded line with an extra field", swap("tokens decoded token-plain", good[0] + " extra")),
        ("a decoded line with a missing field", swap("tokens decoded token-plain", "tokens decoded token-plain")),
        ("a frame reported twice", [*good, good[0]]),
        ("a frame invented", [*good, "tokens decoded token-invented token:id=1,key=a"]),
        ("a scenario invented", [*good, "tokens ok scenario-invented"]),
        ("a refusal invented", [*good, "tokens refused refusal-invented malformed-message"]),
        ("frames out of order", move_last_first("tokens decoded")),
        ("scenarios out of order", move_last_first("tokens ok")),
        ("refusals out of order", move_last_first("tokens refused")),
    ]
    for name, _frame, summary in FRAMES:
        mutations.append((f"the id of {name} misread", swap(f"tokens decoded {name} ", f"tokens decoded {name} " + summary.replace("id=", "id=9", 1))))
    mutations += [
        ("a token read as an undeclaration", swap("tokens decoded token-plain", "tokens decoded token-plain untoken:id=1")),
        ("an undeclaration read as a token", swap("tokens decoded untoken-bare", f"tokens decoded untoken-bare token:id=1,key={KEY}")),
        ("the key of a token misread", swap("tokens decoded token-plain", "tokens decoded token-plain token:id=1,key=a/b")),
    ]
    for name in SCENARIOS:
        mutations.append((f"{name} dropped", drop(f"tokens ok {name}")))
    for name, cls in REFUSED:
        other = next(candidate for _n, candidate in REFUSED if candidate != cls)
        mutations.append((f"{name} dropped", drop(f"tokens refused {name} ")))
        mutations.append((f"{name} refused as {other}", swap(f"tokens refused {name} ", f"tokens refused {name} {other}")))
    return mutations


def transcript_controls() -> int:
    judge(good_lines())
    refused = 0
    for name, lines in transcript_mutations():
        try:
            judge(lines)
        except TokensError:
            refused += 1
        else:
            raise TokensError(f"control: the judge accepted a transcript with {name}")
    return refused


def reference_controls() -> int:
    """The host reference is trusted only after it refuses a frame that differs from the pinned upstream bytes."""
    reference_agrees()
    refused = 0
    for name, upstream in UPSTREAM.items():
        saved = dict((n, f) for n, f, _s in FRAMES)
        wrong = upstream[:-2] + ("00" if not upstream.endswith("00") else "01")
        _need(saved[name] != wrong, f"control: the corrupted {name} equals the honest one")
        try:
            _check_one(name, wrong)
        except TokensError:
            refused += 1
        else:
            raise TokensError(f"control: the reference accepted corrupted upstream bytes for {name}")
    return refused


def _check_one(name: str, upstream: str) -> None:
    built = {n: f for n, f, _s in FRAMES}[name]
    _need(built == upstream, f"the reference builds {built} for {name}, upstream wrote {upstream}")


def all_controls() -> int:
    return transcript_controls() + reference_controls()


# The ids the cross-check compares, one for each width of a LEB128 id from one byte to five, at both edges of the
# width. Upstream accepts the same ids.
XCHECK_IDS = (1, 127, 128, 16383, 16384, 2097151, 2097152, 268435455, 268435456)
# The three forms the upstream encoder writes, which our decoder must read. Our encoder writes the first two, so only
# those are compared in that direction: it writes no withdrawal that restates the key.
XCHECK_FORMS = ("declare", "undeclare-null", "undeclare-keyed")
XCHECK_ENCODED_FORMS = ("declare", "undeclare-null")
# One case is one frame read one way: each id and upstream form once by our decoder, each id and our form once by
# upstream's decoder, and each of those compared with the bytes the other side writes.
XCHECK_CASES = len(XCHECK_IDS) * (len(XCHECK_FORMS) + len(XCHECK_ENCODED_FORMS))


def xcheck_frames() -> dict[str, str]:
    """`<form>:<id>` -> the frame the host reference builds, which the eclipse-zenoh 1.0.0 encoder also wrote."""
    out: dict[str, str] = {}
    for token_id in XCHECK_IDS:
        out[f"declare:{token_id}"] = zenoh_wire.frame(5, d_token(token_id)).hex()
        out[f"undeclare-null:{token_id}"] = zenoh_wire.frame(6, u_token_null(token_id)).hex()
        out[f"undeclare-keyed:{token_id}"] = zenoh_wire.frame(6, u_token_keyed(token_id)).hex()
    return out


# What the item fixes, held here as well so the gate stays correct after the item is completed and retired
# to .tasks/terminal. While the item is open its stored body is compared with these; both counts are exact.
PINNED_CASES = 17
PINNED_CONTROLS = 43
ITEM_SLUG = "zenoh-peer-tokens-session-exam"


def item_pins() -> tuple[int, int]:
    """The case count and the control count the open item fixes, read from its file, or (0, 0)."""
    path = ROOT / ".tasks" / "items" / f"{ITEM_SLUG}.zt"
    if not path.is_file():
        return 0, 0
    text = path.read_text(encoding="utf-8")
    block = re.search(r'h\.observedWhere "zenoh_tokens_check" \{(.*?)\}', text, re.S)
    cases = re.search(r'h\.count "casesObserved" (\d+)', block.group(1)) if block else None
    controls = re.search(r'h\.count "negativeControlsRefused" (\d+)', block.group(1)) if block else None
    return (int(cases.group(1)) if cases else 0, int(controls.group(1)) if controls else 0)

