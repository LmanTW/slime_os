"""Judge the Zenoh Profile 0 exam for token declarations and INTEREST, from what the Rust tests print.

The plain Profile 0 session refuses a token declaration, a token undeclaration and an INTEREST. This module
owns what a session that takes them must do, and nothing here reads the Rust:

* twelve frames, each built here from named field values. The Rust test receives them through the
  `ZENOH_TOKENS_FRAMES` variable, decodes each, and prints the values it read. The judge compares those
  values with the ones this module built the frame from;
* four messages the encoder must write byte for byte as this module writes them;
* five session scenarios, named, and sixteen refusals, each with the class it is refused as.

Eight of the twelve frames also carry the bytes the eclipse-zenoh 1.0.0 encoder wrote (`UPSTREAM`). The host
reference here must reproduce those bytes before it judges anything. The other four are built from the
same layouts and have no upstream pin. No capture of a stock peer sending a token or an INTEREST exists.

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


def interest(interest_id: int, mode: str, kinds: int, key: str | None = None) -> bytes:
    return zenoh_wire.interest(interest_id, mode, kinds, key)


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
        ("interest-current", 2, interest(7, "current", 8), "interest:id=7,mode=current,kinds=8,key=-"),
        ("interest-future", 2, interest(7, "future", 8), "interest:id=7,mode=future,kinds=8,key=-"),
        ("interest-current-future", 2, interest(7, "current-future", 8), "interest:id=7,mode=current-future,kinds=8,key=-"),
        ("interest-final", 3, interest(7, "final", 0), "interest:id=7,mode=final,kinds=0,key=-"),
        ("interest-subscribers", 2, interest(7, "current", 2), "interest:id=7,mode=current,kinds=2,key=-"),
        ("interest-restricted", 2, interest(8, "future", 8, KEY), f"interest:id=8,mode=future,kinds=8,key={KEY}"),
    )


FRAMES = tuple((name, zenoh_wire.frame(sn, body).hex(), summary) for name, sn, body, summary in _frames())

# The bytes the eclipse-zenoh 1.0.0 encoder wrote, as the xcheck harness held them: frame, then the name.
UPSTREAM = {
    "token-plain": "25051e66010017402f6c6976656c696e6573732f736c696d652f6e6f6465",
    "untoken-null-expression": "25061e87015f020000",
    "interest-current": "2502390708",
    "interest-future": "2502590708",
    "interest-current-future": "2502790708",
    "interest-final": "25031907",
    "interest-subscribers": "2502390702",
    "interest-restricted": "25025908780017402f6c6976656c696e6573732f736c696d652f6e6f6465",
}

# What the encoder writes: the name, then the frame (sequence number 5) the host reference builds.
ENCODED = (
    ("encode-token", zenoh_wire.frame(5, d_token(1)).hex()),
    ("encode-undeclare-token", zenoh_wire.frame(5, u_token_null(1)).hex()),
    ("encode-interest-restricted", zenoh_wire.frame(5, interest(8, "future", 8, KEY)).hex()),
    ("encode-interest-final", zenoh_wire.frame(5, interest(1, "final", 0)).hex()),
)

SCENARIOS = (
    "token-held-by-id",
    "current-interest-not-held",
    "standing-interest-held-until-final",
    "refused-frame-undoes-its-declarations",
    "close-forgets-declarations",
)


def _refusal_frames() -> tuple[tuple[str, str, str], ...]:
    """(name, frame, class): a decoder refusal, each a frame with one named fault."""
    tail = zenoh_wire.prefixed(KEY.encode()).hex()
    return (
        ("interest-aggregate", zenoh_wire.frame(0, bytes.fromhex("3909" + "88")).hex(), "unsupported-message"),
        ("interest-no-kind", zenoh_wire.frame(0, bytes.fromhex("3909" + "00")).hex(), "malformed-message"),
        ("interest-unrestricted-but-named", zenoh_wire.frame(0, bytes.fromhex("3909" + "28")).hex(), "malformed-message"),
        ("interest-unrestricted-but-mapped", zenoh_wire.frame(0, bytes.fromhex("3909" + "48")).hex(), "malformed-message"),
        ("interest-truncated", zenoh_wire.frame(0, bytes.fromhex("3909")).hex(), "truncated"),
        ("interest-alias-key", zenoh_wire.frame(0, bytes.fromhex("3909" + "1805")).hex(), "unsupported-message"),
        ("interest-wildcard-key", zenoh_wire.frame(0, bytes.fromhex("39093800012a")).hex(), "wildcard-keyexpr"),
        ("token-with-extension", zenoh_wire.frame(0, bytes.fromhex("9e2108e60100" + tail + "2101")).hex(), "unsupported-extension"),
        ("token-alias-key", zenoh_wire.frame(0, bytes.fromhex("9e210846010a")).hex(), "unsupported-message"),
        ("undeclare-reserved-flag", zenoh_wire.frame(0, bytes.fromhex("9e2108a7015f020000")).hex(), "malformed-message"),
        ("undeclare-unnamed-with-suffix", zenoh_wire.frame(0, bytes.fromhex("9e210887015f0200016e")).hex(), "invalid-keyexpr"),
    )


# The session refusals: the Rust test builds the frames itself, and the judge holds the name and the class.
SESSION_REFUSALS = (
    ("token-past-the-limit", "declaration-limit"),
    ("token-under-a-held-id", "declaration-limit"),
    ("interest-past-the-limit", "declaration-limit"),
    ("undeclare-token-not-held", "unknown-declaration"),
    ("final-interest-not-held", "unknown-declaration"),
)
REFUSED = tuple((name, cls) for name, _frame, cls in _refusal_frames()) + SESSION_REFUSALS


def handoff() -> str:
    """The lines the Rust test reads: `decode`, `encode` and `refuse` rows, one to a line."""
    rows = [f"decode {name} {frame}" for name, frame, _ in FRAMES]
    rows += [f"encode {name} {frame}" for name, frame in ENCODED]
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
        + [f"tokens encoded {name} ok" for name, _frame in ENCODED]
        + [f"tokens ok {name}" for name in SCENARIOS]
        + [f"tokens refused {name} {cls}" for name, cls in REFUSED]
    )


SHAPES = {("tokens", "decoded"): 4, ("tokens", "encoded"): 4, ("tokens", "ok"): 3, ("tokens", "refused"): 4}


def _exactly(label: str, wanted: list[str], seen: list[str]) -> None:
    missing = [name for name in wanted if name not in seen]
    extra = [name for name in seen if name not in wanted]
    repeated = sorted({name for name in seen if seen.count(name) > 1})
    _need(not missing, f"tokens {label} missing: {', '.join(missing[:4])}")
    _need(not extra, f"tokens {label} not in the exam: {', '.join(extra[:4])}")
    _need(not repeated, f"tokens {label} reported more than once: {', '.join(repeated[:4])}")
    _need(seen == wanted, f"tokens {label} are out of order: {seen[:4]}")


def judge(lines: list[str]) -> tuple[int, int]:
    """Check a transcript against the exam; returns (cases, refusals), a case being a scenario, a frame or a message."""
    split = [line.split() for line in lines]
    for line, fields in zip(lines, split, strict=True):
        _need(fields[:1] == ["tokens"], f"tokens: a record that is not a tokens exam line: {line!r}")
        kind = tuple(fields[:2])
        _need(kind in SHAPES, f"tokens: unrecognised line: {line}")
        _need(len(fields) == SHAPES[kind], f"tokens: a {kind[1]} line has {len(fields)} fields, expected {SHAPES[kind]}: {line}")
        if kind == ("tokens", "encoded"):
            _need(fields[3] == "ok", f"tokens: an encoded line must end in ok: {line}")
    decoded = [(f[2], f[3]) for f in split if f[:2] == ["tokens", "decoded"]]
    encoded = [f[2] for f in split if f[:2] == ["tokens", "encoded"]]
    done = [f[2] for f in split if f[:2] == ["tokens", "ok"]]
    refused = [(f[2], f[3]) for f in split if f[:2] == ["tokens", "refused"]]
    _exactly("frames", [name for name, _f, _s in FRAMES], [name for name, _ in decoded])
    wrong = [f"{name}: read {value}, built from {want}" for (name, value), (_n, _f, want) in zip(decoded, FRAMES, strict=True) if value != want]
    _need(not wrong, f"tokens decoded values differ: {'; '.join(wrong[:3])}")
    _exactly("encoded messages", [name for name, _ in ENCODED], encoded)
    _exactly("scenarios", list(SCENARIOS), done)
    _exactly("refusals", [name for name, _ in REFUSED], [name for name, _ in refused])
    classes = [f"{name}={cls} (expected {dict(REFUSED)[name]})" for name, cls in refused if cls != dict(REFUSED)[name]]
    _need(not classes, f"tokens refusal classes differ: {', '.join(classes)}")
    return len(decoded) + len(encoded) + len(done), len(refused)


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
        ("an encoded line that is not ok", swap("tokens encoded encode-token", "tokens encoded encode-token failed")),
        ("a frame reported twice", [*good, good[0]]),
        ("a frame invented", [*good, "tokens decoded token-invented token:id=1,key=a"]),
        ("a scenario invented", [*good, "tokens ok scenario-invented"]),
        ("a refusal invented", [*good, "tokens refused refusal-invented malformed-message"]),
        ("an encoded message invented", [*good, "tokens encoded encode-invented ok"]),
        ("frames out of order", move_last_first("tokens decoded")),
        ("scenarios out of order", move_last_first("tokens ok")),
        ("refusals out of order", move_last_first("tokens refused")),
    ]
    for name, _frame, summary in FRAMES:
        mutations.append((f"the id of {name} misread", swap(f"tokens decoded {name} ", f"tokens decoded {name} " + summary.replace("id=", "id=9", 1))))
    mutations += [
        ("a decoded kind misread", swap("tokens decoded interest-subscribers", "tokens decoded interest-subscribers interest:id=7,mode=current,kinds=8,key=-")),
        ("a decoded mode misread", swap("tokens decoded interest-future", "tokens decoded interest-future interest:id=7,mode=current,kinds=8,key=-")),
        ("the restricting key dropped", swap("tokens decoded interest-restricted", "tokens decoded interest-restricted interest:id=8,mode=future,kinds=8,key=-")),
        ("a token read as an interest", swap("tokens decoded token-plain", "tokens decoded token-plain interest:id=1,mode=current,kinds=8,key=-")),
    ]
    for name in (n for n, _ in ENCODED):
        mutations.append((f"{name} dropped", drop(f"tokens encoded {name} ")))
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


# What the item fixes, held here as well so the gate stays correct after the item is completed and retired
# to .tasks/terminal. While the item is open its stored body is compared with these; both counts are exact.
PINNED_CASES = 37
PINNED_CONTROLS = 80
ITEM_SLUG = "zenoh-peer-tokens-session-exam"


def item_pins() -> tuple[int, int]:
    """The case count and the control count the open item fixes, read from its file, or (0, 0)."""
    path = ROOT / ".tasks" / "items" / f"{ITEM_SLUG}.zt"
    if not path.is_file():
        return 0, 0
    text = path.read_text(encoding="utf-8")
    cases = re.search(r'"zenoh_tokens_check" \{ h\.count "casesObserved" (\d+)', text)
    controls = re.search(r'"zenoh_tokens_check" \{ h\.count "negativeControlsRefused" (\d+)', text)
    return (int(cases.group(1)) if cases else 0, int(controls.group(1)) if controls else 0)

