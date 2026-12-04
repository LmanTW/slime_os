"""Judge the Profile 0 router role from what the Rust test prints.

A Profile 0 listener answers an INIT_SYN as a peer, and it refuses an INIT_SYN of a client or a router. `rmw_zenohd` is a router
and answers with an INIT_ACK of `whatami` 0. This exam judges the opt-in router role that lets a listener do the same, and the
default that stays as it is.

The Rust test `zenoh_profile0::router_role_tests::the_router_exam` drives a listener with the router role against the two captured
handshakes of `zenoh_rmw_router`. It configures the listener with the router's own ZID, cookie, lease and initial sequence
number, and prints one `[zenoh-exam] router ...` line for each thing it did. This module builds the whole transcript from the
captured bytes and `zenoh_wire`, and the Rust must print it, line for line:

* the capture the test was fed, one line for each run, so the transcript binds what the Rust fed;
* the INIT_ACK the listener wrote on the client's INIT_SYN, which equals the router's INIT_ACK byte for byte;
* the OPEN_ACK it wrote on an OPEN_SYN that echoes the cookie, which equals the router's OPEN_ACK, and that the listener is open;
* the INIT_ACK it wrote to a peer and to a client, each with `whatami` 0 and no other byte different from the peer form;
* the INIT_ACK a listener with no router role writes to a peer, which is the peer form it wrote before this item;
* three refusals with the class each is refused as: a plain listener refuses the INIT_SYN of a client and of a router as
  `unsupported-whatami` and stays idle, and the role is refused on a connector and on a listener that has read an INIT_SYN as
  `invalid-config`;
* a client-role connector and a router listener that both reach `open` through the handshake they write to each other.

The router wrote the INIT_ACK and the OPEN_ACK. The OPEN_SYN is what this side wrote, so it is not a fixture of the router. The
router's ZID, cookie and initial sequence number differ between runs, so the judge reads them from the capture and pins none.
Like the other judges, this one is trusted only after it refuses a mutation of an honest transcript.
"""

from __future__ import annotations

import re

import zenoh_rmw_router as router
import zenoh_wire
from harness import ROOT

ITEM = ROOT / ".tasks" / "items" / "zenoh-router-handshake.zt"

WHATAMI_ROUTER = 0
WHATAMI_PEER = 1
WHATAMI_CLIENT = 2

# The ZID, cookie and ZID of the peer in the tests that do not use a capture. They are the constants of the Rust test.
LISTENER_ZID = bytes([0xB2] * 16)
LISTENER_COOKIE = bytes([0xC0] * 49)
PEER_ZID = bytes([1, 2, 3, 4, 5, 6, 7, 8])
PEER_BATCH = 512
ANNOUNCED = 512

PLAIN_REFUSALS = (("client", "unsupported-whatami"), ("router", "unsupported-whatami"))
ROLE_REFUSALS = (("connector", "invalid-config"), ("after-init-syn", "invalid-config"))


class RouterExamError(Exception):
    pass


def _need(condition: bool, message: str) -> None:
    if not condition:
        raise RouterExamError(message)


def hexed(data: bytes) -> str:
    return data.hex() if data else "-"


# ------------------------------------------------------------------------------------------ the bytes it writes


def with_whatami(message: bytes, whatami: int) -> bytes:
    """An INIT with the low two bits of its packed byte set to `whatami`, which is all that differs between forms."""
    out = bytearray(message)
    out[2] = (out[2] & ~3) | whatami
    return bytes(out)


def syn_as(whatami: int, zid: bytes = PEER_ZID) -> bytes:
    return with_whatami(zenoh_wire.init(zid, batch=PEER_BATCH), whatami)


def ack_as(whatami: int, zid: bytes, cookie: bytes, batch: int) -> bytes:
    return with_whatami(zenoh_wire.init(zid, batch=batch, cookie=cookie), whatami)


def init_ack_fields(ack: bytes) -> tuple[bytes, bytes, int]:
    """The ZID, the cookie and the batch of an INIT_ACK that carries a resolution and a batch size and no extension."""
    zid_len = (ack[2] >> 4) + 1
    zid = ack[3 : 3 + zid_len]
    at = 3 + zid_len
    batch = int.from_bytes(ack[at + 1 : at + 3], "little")
    length = ack[at + 3]
    cookie = ack[at + 4 : at + 4 + length]
    _need(len(cookie) == length and at + 4 + length == len(ack), "an INIT_ACK whose cookie does not end the batch")
    return zid, cookie, batch


def open_syn(cookie: bytes) -> bytes:
    return zenoh_wire.open_(router.CLIENT_LEASE_MS, router.CLIENT_INITIAL_SN, cookie=cookie)


def check_runs() -> None:
    """What the captures say, so the transcript is about the router and not about the exam's own bytes."""
    _need(len(router.RUNS) == 2, f"{len(router.RUNS)} router runs, the item says 2")
    for name, syn, ack, open_ack in router.RUNS:
        sent, got, done = bytes.fromhex(syn), bytes.fromhex(ack), bytes.fromhex(open_ack)
        _need(sent == syn_as(WHATAMI_CLIENT, router.CLIENT_ZID), f"{name}: the client INIT_SYN is not the peer form with whatami 2")
        _need(got[0] & 0x1F == 0x01 and got[0] & 0x20 != 0, f"{name}: the answer is not an INIT_ACK")
        _need(got[2] & 3 == WHATAMI_ROUTER, f"{name}: the router did not announce whatami 0")
        zid, cookie, batch = init_ack_fields(got)
        _need(len(cookie) <= 64, f"{name}: the cookie is over the 64 bytes a session holds")
        _need(batch == router.CLIENT_BATCH, f"{name}: the router did not announce a 512-byte batch")
        # The listener the Rust test builds writes this INIT_ACK from the ZID, cookie and batch it holds, so rebuilding it from the
        # same parts in the peer form and setting `whatami` 0 must give the router's bytes. That is what the test asserts.
        _need(ack_as(WHATAMI_ROUTER, zid, cookie, batch) == got, f"{name}: the INIT_ACK is not the peer form with whatami 0")
        _need(done[0] & 0x1F == 0x02 and done[0] & 0x20 != 0, f"{name}: the last batch is not an OPEN_ACK")
        lease, at = zenoh_wire.read_leb128(done, 1)
        _need(lease * 1000 == router.ROUTER_LEASE_MS and done[0] & 0x40 != 0, f"{name}: the router's lease is not 60 s")
        _, end = zenoh_wire.read_leb128(done, at)
        _need(end == len(done), f"{name}: the OPEN_ACK has bytes after its sequence number")
    _need(router.RUNS[0][2] != router.RUNS[1][2], "the two runs carry the same cookie")


def listener_ack(whatami: int) -> bytes:
    return ack_as(whatami, LISTENER_ZID, LISTENER_COOKIE, ANNOUNCED)


# -------------------------------------------------------------------------------------------- the transcript


def good_lines() -> list[str]:
    check_runs()
    lines: list[str] = []
    for name, syn, ack, open_ack in router.RUNS:
        lines.append(f"router fed {name} {syn} {ack} {open_ack}")
        lines.append(f"router init-ack {name} {ack}")
        lines.append(f"router open-ack {name} {hexed(open_syn(init_ack_fields(bytes.fromhex(ack))[1]))} {open_ack}")
        lines.append(f"router opened {name} state=open")
    for label, whatami in (("peer", WHATAMI_PEER), ("client", WHATAMI_CLIENT)):
        lines.append(f"router answers {label} {hexed(syn_as(whatami))} {hexed(listener_ack(WHATAMI_ROUTER))}")
    lines.append(f"router default-ack peer {hexed(syn_as(WHATAMI_PEER))} {hexed(listener_ack(WHATAMI_PEER))}")
    for label, cls in PLAIN_REFUSALS:
        lines.append(f"router refused plain-listener {label} {cls} state=idle")
    for label, cls in ROLE_REFUSALS:
        lines.append(f"router refused role {label} {cls}")
    lines.append("router paired client=open router=open")
    return lines


def judge(lines: list[str]) -> tuple[int, int]:
    """The printed transcript must equal the one built here, line for line. Returns (cases, refusals)."""
    wanted = good_lines()
    first = next((i for i, (got, want) in enumerate(zip(lines, wanted, strict=False)) if got != want), min(len(lines), len(wanted)))
    _need(
        lines == wanted,
        f"router: {len(lines)} lines, the exam builds {len(wanted)}; the first difference is at line {first}: "
        f"{(lines[first] if first < len(lines) else 'none')[:80]!r} against {(wanted[first] if first < len(wanted) else 'none')[:80]!r}",
    )
    refusals = sum(1 for line in wanted if line.startswith("router refused "))
    return len(wanted) - refusals, refusals


# ------------------------------------------------------------------------------------------------ the controls


def reference_controls() -> int:
    check_runs()
    saved = router.RUNS
    cases: list[tuple[str, tuple, str]] = [
        ("a client INIT_SYN written as a peer", ((saved[0][0], zenoh_wire.init(router.CLIENT_ZID, batch=router.CLIENT_BATCH).hex(), saved[0][2], saved[0][3]), saved[1]), "the peer form with whatami 2"),
        ("an answer that announces a peer", ((saved[0][0], saved[0][1], with_whatami(bytes.fromhex(saved[0][2]), WHATAMI_PEER).hex(), saved[0][3]), saved[1]), "did not announce whatami 0"),
        ("an answer that is not an INIT_ACK", ((saved[0][0], saved[0][1], "4" + saved[0][2][1:], saved[0][3]), saved[1]), "is not an INIT_ACK"),
        ("an answer with a trailing byte", ((saved[0][0], saved[0][1], saved[0][2] + "00", saved[0][3]), saved[1]), "does not end the batch"),
        ("a last batch that is not an OPEN_ACK", ((saved[0][0], saved[0][1], saved[0][2], "43" + saved[0][3][2:]), saved[1]), "is not an OPEN_ACK"),
        ("a router lease of 10 s", ((saved[0][0], saved[0][1], saved[0][2], "620a" + saved[0][3][4:]), saved[1]), "is not 60 s"),
        ("an answer with a cookie of 65 bytes", ((saved[0][0], saved[0][1], ack_as(WHATAMI_ROUTER, init_ack_fields(bytes.fromhex(saved[0][2]))[0], bytes([7] * 65), router.CLIENT_BATCH).hex(), saved[0][3]), saved[1]), "over the 64 bytes"),
        ("an answer that announces another batch", ((saved[0][0], saved[0][1], saved[0][2].replace("0a0002", "0a0001", 1), saved[0][3]), saved[1]), "512-byte batch"),
        ("an answer with another resolution", ((saved[0][0], saved[0][1], saved[0][2].replace("0a0002", "0b0002", 1), saved[0][3]), saved[1]), "peer form with whatami 0"),
        ("an OPEN_ACK with a trailing byte", ((saved[0][0], saved[0][1], saved[0][2], saved[0][3] + "00"), saved[1]), "bytes after its sequence number"),
        ("one run only", (saved[0],), "the item says 2"),
        ("the same run twice", (saved[0], (saved[1][0], *saved[0][1:])), "the same cookie"),
    ]
    refused = 0
    try:
        for label, runs, reason in cases:
            router.RUNS = tuple(runs)
            try:
                check_runs()
            except (RouterExamError, IndexError, ValueError) as error:
                _need(isinstance(error, RouterExamError) and reason in str(error), f"control: {label} was refused for another reason: {error!r}")
                refused += 1
                continue
            raise RouterExamError(f"control: the reference check accepted {label}")
    finally:
        router.RUNS = saved
    return refused


def transcript_mutations() -> list[tuple[str, list[str]]]:
    good = good_lines()

    def swapped(first: int, second: int) -> list[str]:
        out = list(good)
        out[first], out[second] = out[second], out[first]
        return out

    kinds = {kind: [i for i, line in enumerate(good) if line.startswith(f"router {kind} ")] for kind in ("fed", "init-ack", "open-ack", "opened", "answers", "default-ack", "refused", "paired")}
    out: list[tuple[str, list[str]]] = [
        ("an empty transcript", []),
        ("a line that is not a router exam line", [*good, "link ok something"]),
        ("a line repeated", [*good, good[0]]),
        ("a line with a doubled space", [good[0].replace(" ", "  ", 1), *good[1:]]),
        ("a line with trailing space", [good[0] + " ", *good[1:]]),
        ("the first two lines swapped", swapped(0, 1)),
        ("the first and last lines swapped", swapped(0, len(good) - 1)),
        ("the two runs swapped", swapped(kinds["init-ack"][0], kinds["init-ack"][1])),
        ("the first two refusals swapped", swapped(kinds["refused"][0], kinds["refused"][1])),
        ("a refusal moved ahead of the handshakes", swapped(kinds["init-ack"][0], kinds["refused"][0])),
    ]
    for index, line in enumerate(good):
        out.append((f"line {index} missing ({line[:44]})", [*good[:index], *good[index + 1 :]]))
    for kind in ("fed", "init-ack", "open-ack", "answers", "default-ack", "refused"):
        for index in kinds[kind]:
            fields = good[index].split(" ")
            last = fields[-1]
            changed = last[:-1] + ("0" if last[-1] != "0" else "1")
            out.append((f"{kind} line {index} with a changed last field", [*good[:index], " ".join([*fields[:-1], changed]), *good[index + 1 :]]))
    out.append(("a plain-listener refusal reported as invalid-config", [good[i].replace(" unsupported-whatami ", " invalid-config ", 1) if i == kinds["refused"][0] else good[i] for i in range(len(good))]))
    out.append(("a role refusal reported as unsupported-whatami", [good[i].replace(" invalid-config", " unsupported-whatami", 1) if i == kinds["refused"][2] else good[i] for i in range(len(good))]))
    out.append(("an answer to a peer written in the peer form", [good[i].replace(listener_ack(WHATAMI_ROUTER).hex(), listener_ack(WHATAMI_PEER).hex(), 1) if i == kinds["answers"][0] else good[i] for i in range(len(good))]))
    out.append(("an answer to a client written in the client form", [good[i].replace(listener_ack(WHATAMI_ROUTER).hex(), listener_ack(WHATAMI_CLIENT).hex(), 1) if i == kinds["answers"][1] else good[i] for i in range(len(good))]))
    out.append(("a default listener that answers as a router", [good[i].replace(listener_ack(WHATAMI_PEER).hex(), listener_ack(WHATAMI_ROUTER).hex(), 1) if i == kinds["default-ack"][0] else good[i] for i in range(len(good))]))
    out.append(("a plain listener left in another state", [good[i].replace("state=idle", "state=closed", 1) if i == kinds["refused"][0] else good[i] for i in range(len(good))]))
    out.append(("a session left in another state", [good[i].replace("state=open", "state=await-open-syn", 1) if i == kinds["opened"][0] else good[i] for i in range(len(good))]))
    out.append(("a pair that did not open", [good[i].replace("router=open", "router=await-open-syn", 1) if i == kinds["paired"][0] else good[i] for i in range(len(good))]))
    out.append(("an answer to a peer that read a client INIT_SYN", [good[i].replace(syn_as(WHATAMI_PEER).hex(), syn_as(WHATAMI_CLIENT).hex(), 1) if i == kinds["answers"][0] else good[i] for i in range(len(good))]))
    out.append(("an answer to a client that read a peer INIT_SYN", [good[i].replace(syn_as(WHATAMI_CLIENT).hex(), syn_as(WHATAMI_PEER).hex(), 1) if i == kinds["answers"][1] else good[i] for i in range(len(good))]))
    out.append(("a default answer that read a client INIT_SYN", [good[i].replace(syn_as(WHATAMI_PEER).hex(), syn_as(WHATAMI_CLIENT).hex(), 1) if i == kinds["default-ack"][0] else good[i] for i in range(len(good))]))
    out.append(("an OPEN_ACK that answered an OPEN_SYN with another cookie", [good[i].replace(open_syn(init_ack_fields(bytes.fromhex(router.RUNS[0][2]))[1]).hex(), open_syn(init_ack_fields(bytes.fromhex(router.RUNS[1][2]))[1]).hex(), 1) if i == kinds["open-ack"][0] else good[i] for i in range(len(good))]))
    out.append(("an OPEN_ACK that answered an OPEN_SYN without a cookie", [good[i].replace(open_syn(init_ack_fields(bytes.fromhex(router.RUNS[0][2]))[1]).hex(), open_syn(b"").hex(), 1) if i == kinds["open-ack"][0] else good[i] for i in range(len(good))]))
    out.append(("a capture the test was not given", [good[i].replace(router.RUNS[0][2], router.RUNS[1][2], 1) if i == kinds["fed"][0] else good[i] for i in range(len(good))]))
    return out


def transcript_controls() -> int:
    good = good_lines()
    cases, refusals = judge(good)
    _need((cases, refusals) == (PINNED_CASES - PINNED_REFUSALS, PINNED_REFUSALS), f"router: the honest transcript is {cases} cases and {refusals} refusals")
    refused = 0
    seen: dict[tuple[str, ...], str] = {}
    for label, lines in transcript_mutations():
        if lines == good:
            raise RouterExamError(f"control: {label} did not change the transcript")
        _need(tuple(lines) not in seen, f"control: {label} repeats {seen.get(tuple(lines))}")
        seen[tuple(lines)] = label
        try:
            judge(lines)
        except RouterExamError:
            refused += 1
            continue
        raise RouterExamError(f"control: the router judge accepted {label}")
    return refused


def all_controls() -> int:
    return transcript_controls() + reference_controls()


# What the item fixes, held here as well so the gate stays correct after the item is closed and moved to
# .tasks/terminal. While the item is open its stored predicates are compared with these. Both are exact.
PINNED_CASES = 16
PINNED_REFUSALS = len(PLAIN_REFUSALS) + len(ROLE_REFUSALS)
PINNED_CONTROLS = 65


def item_pins() -> tuple[int, int]:
    """The case and control counts the item's acceptances fix, or (0, 0) when the item is not in `.tasks/items`."""
    if not ITEM.is_file():
        return 0, 0
    text = ITEM.read_text(encoding="utf-8")
    cases = re.search(r'h\.count "casesObserved" (\d+)', text)
    controls = re.search(r'h\.count "negativeControlsRefused" (\d+)', text)
    return (int(cases.group(1)) if cases else 0, int(controls.group(1)) if controls else 0)
