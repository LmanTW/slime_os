"""Judge the Profile 0 listener link with the router role from what the Rust test prints.

A Profile 0 listener answers an INIT_SYN as a peer. The item `zenoh-router-handshake` gave the session an opt-in router role. A
session with that role writes the INIT_ACK and the OPEN_ACK of `rmw_zenohd` byte for byte.

The link wraps a session in a byte stream. Each batch has a 2-byte length prefix. The link reads any number of bytes at a time, and
a pump settles the send slot. This exam judges that a link with the router role writes the router's bytes through that stream. It
also judges that a link with no router role stays as it was.

The Rust test `zenoh_link::router_role_tests::the_router_link_exam` drives a listener link with the router role against the two
captured handshakes of `zenoh_rmw_router`. It configures the link with the router's own ZID, cookie, lease and initial sequence
number. It feeds the link through a scripted byte stream three ways. It prints one `[zenoh-exam] linkrouter ...` line for each
thing it did. This module builds the whole transcript from the captured bytes. The Rust must print it, line for line. The transcript
holds four kinds of line.

* the capture and the OPEN_SYN the test was fed, one line for each run. The transcript then binds what the Rust fed.
* for each run and each of three feeds, the framed INIT_ACK and the framed OPEN_ACK the link wrote. The feeds are whole, one byte
  at a time, and both batches at once. Each written batch equals the router's batch behind its 2-byte length prefix, byte for
  byte. The link is open after each feed.
* the refusal of a link with no router role. It refuses the INIT_SYN of a client as `unsupported-whatami`. It then writes one CLOSE.
  The link queues the CLOSE when the session refuses, and writes it on the next pump. The judge reads the bytes and the send slot after that pump;
* the refusal of the role on a connector link as `invalid-config`.

The router wrote the INIT_ACK and the OPEN_ACK. The OPEN_SYN is what this side wrote, so it is not a fixture of the router. The
router's ZID, cookie and initial sequence number differ between runs. The judge reads them from the capture and pins none.
Like the other judges, this one is trusted only after it refuses a mutation of an honest transcript.
"""

from __future__ import annotations

import re

import zenoh_rmw_router as router
import zenoh_router_exam as session
import zenoh_wire
from harness import ROOT

ITEM = ROOT / ".tasks" / "items" / "zenoh-router-link-close.zt"

# The feeds, in the order the Rust test runs them. `coalesced` writes both batches in one write.
MODES = ("whole", "bytewise", "coalesced")

PLAIN_REFUSAL = ("client", "unsupported-whatami")
# The CLOSE a link writes after a session refusal: reason 0, with the session flag, as `zenoh_wire.close` builds it.
CLOSE_AFTER_REFUSAL = zenoh_wire.close(0, True)
ROLE_REFUSAL = ("connector", "invalid-config")


class RouterLinkExamError(Exception):
    pass


def _need(condition: bool, message: str) -> None:
    if not condition:
        raise RouterLinkExamError(message)


def hexed(data: bytes) -> str:
    return data.hex() if data else "-"


def framed(batch: bytes) -> bytes:
    """A batch behind the 2-byte little-endian length prefix a stream carries."""
    return len(batch).to_bytes(2, "little") + batch


# ------------------------------------------------------------------------------------------ the captures


def check_runs() -> None:
    """What the captures say, so the transcript is about the router and not about the exam's own bytes."""
    _need(len(router.RUNS) == 2, f"{len(router.RUNS)} router runs, the item says 2")
    for name, syn, ack, open_ack in router.RUNS:
        sent, got, done = bytes.fromhex(syn), bytes.fromhex(ack), bytes.fromhex(open_ack)
        _need(sent[0] & 0x1F == 0x01 and sent[0] & 0x20 == 0, f"{name}: the first batch is not an INIT_SYN")
        _need(sent[2] & 3 == 2, f"{name}: the client did not announce whatami 2")
        _need(got[0] & 0x1F == 0x01 and got[0] & 0x20 != 0, f"{name}: the answer is not an INIT_ACK")
        _need(got[2] & 3 == 0, f"{name}: the router did not announce whatami 0")
        _need(done[0] & 0x1F == 0x02 and done[0] & 0x20 != 0, f"{name}: the last batch is not an OPEN_ACK")
        _need(len(got) < 0x10000 and len(done) < 0x10000, f"{name}: a batch is longer than a length prefix holds")
    _need(router.RUNS[0][2] != router.RUNS[1][2], "the two runs carry the same cookie")


# -------------------------------------------------------------------------------------------- the transcript


def good_lines() -> list[str]:
    check_runs()
    lines: list[str] = []
    for name, syn, ack, open_ack in router.RUNS:
        cookie = session.init_ack_fields(bytes.fromhex(ack))[1]
        lines.append(f"linkrouter fed {name} {syn} {ack} {open_ack} {hexed(session.open_syn(cookie))}")
        for mode in MODES:
            lines.append(f"linkrouter wrote {name} {mode} {hexed(framed(bytes.fromhex(ack)))}")
            if mode == "coalesced":
                # Both batches arrive in one write, so the link writes the INIT_ACK and the OPEN_ACK in one run of bytes.
                lines[-1] += hexed(framed(bytes.fromhex(open_ack)))
            else:
                lines.append(f"linkrouter wrote {name} {mode} {hexed(framed(bytes.fromhex(open_ack)))}")
            lines.append(f"linkrouter opened {name} {mode} state=open")
    lines.append(f"linkrouter refused plain-link {PLAIN_REFUSAL[0]} {PLAIN_REFUSAL[1]} wrote={hexed(framed(CLOSE_AFTER_REFUSAL))} queue=0")
    lines.append(f"linkrouter refused role {ROLE_REFUSAL[0]} {ROLE_REFUSAL[1]}")
    return lines


def judge(lines: list[str]) -> tuple[int, int]:
    """The printed transcript must equal the one built here, line for line. Returns (cases, refusals)."""
    wanted = good_lines()
    first = next((i for i, (got, want) in enumerate(zip(lines, wanted, strict=False)) if got != want), min(len(lines), len(wanted)))
    _need(
        lines == wanted,
        f"linkrouter: {len(lines)} lines, the exam builds {len(wanted)}; the first difference is at line {first}: "
        f"{(lines[first] if first < len(lines) else 'none')[:80]!r} against {(wanted[first] if first < len(wanted) else 'none')[:80]!r}",
    )
    refusals = sum(1 for line in wanted if line.startswith("linkrouter refused "))
    return len(wanted) - refusals, refusals


# ------------------------------------------------------------------------------------------------ the controls


def reference_controls() -> int:
    check_runs()
    saved = router.RUNS
    cases: list[tuple[str, tuple, str]] = [
        ("a first batch that is an INIT_ACK", ((saved[0][0], saved[0][2], saved[0][2], saved[0][3]), saved[1]), "is not an INIT_SYN"),
        ("a client that announced a peer", ((saved[0][0], saved[0][1][:5] + "1" + saved[0][1][6:], saved[0][2], saved[0][3]), saved[1]), "did not announce whatami 2"),
        ("an answer that announces a peer", ((saved[0][0], saved[0][1], saved[0][2][:5] + "1" + saved[0][2][6:], saved[0][3]), saved[1]), "did not announce whatami 0"),
        ("an answer that is not an INIT_ACK", ((saved[0][0], saved[0][1], "4" + saved[0][2][1:], saved[0][3]), saved[1]), "is not an INIT_ACK"),
        ("a last batch that is not an OPEN_ACK", ((saved[0][0], saved[0][1], saved[0][2], "43" + saved[0][3][2:]), saved[1]), "is not an OPEN_ACK"),
        ("a batch longer than a length prefix holds", ((saved[0][0], saved[0][1], saved[0][2] + "00" * 70000, saved[0][3]), saved[1]), "longer than a length prefix"),
        ("one run only", (saved[0],), "the item says 2"),
        ("the same run twice", (saved[0], (saved[1][0], *saved[0][1:])), "the same cookie"),
    ]
    refused = 0
    try:
        for label, runs, reason in cases:
            router.RUNS = tuple(runs)
            try:
                check_runs()
            except (RouterLinkExamError, IndexError, ValueError) as error:
                _need(isinstance(error, RouterLinkExamError) and reason in str(error), f"control: {label} was refused for another reason: {error!r}")
                refused += 1
                continue
            raise RouterLinkExamError(f"control: the reference check accepted {label}")
    finally:
        router.RUNS = saved
    return refused


def transcript_mutations() -> list[tuple[str, list[str]]]:
    good = good_lines()

    def swapped(first: int, second: int) -> list[str]:
        out = list(good)
        out[first], out[second] = out[second], out[first]
        return out

    def replaced(index: int, old: str, new: str) -> list[str]:
        _need(old in good[index], f"control: line {index} has no {old!r}")
        return [line.replace(old, new, 1) if i == index else line for i, line in enumerate(good)]

    kinds = {kind: [i for i, line in enumerate(good) if line.startswith(f"linkrouter {kind} ")] for kind in ("fed", "wrote", "opened", "refused")}
    first_ack = hexed(framed(bytes.fromhex(router.RUNS[0][2])))
    first_open = hexed(framed(bytes.fromhex(router.RUNS[0][3])))
    out: list[tuple[str, list[str]]] = [
        ("an empty transcript", []),
        ("a line that is not a link router exam line", [*good, "routerlink ok something"]),
        ("a line repeated", [*good, good[0]]),
        ("a line with a doubled space", [good[0].replace(" ", "  ", 1), *good[1:]]),
        ("a line with trailing space", [good[0] + " ", *good[1:]]),
        ("the first two lines swapped", swapped(0, 1)),
        ("the first and last lines swapped", swapped(0, len(good) - 1)),
        ("the two runs swapped", swapped(kinds["wrote"][0], kinds["wrote"][-1])),
        ("the two refusals swapped", swapped(kinds["refused"][0], kinds["refused"][1])),
        ("a refusal moved ahead of the handshakes", swapped(kinds["wrote"][0], kinds["refused"][0])),
        # The INIT_ACK as the session writes it, with no length prefix: the framing is what the link adds.
        ("an INIT_ACK written without its length prefix", replaced(kinds["wrote"][0], first_ack, first_ack[4:])),
        ("an INIT_ACK with another length prefix", replaced(kinds["wrote"][0], first_ack, "0100" + first_ack[4:])),
        ("an OPEN_ACK written without its length prefix", replaced(kinds["wrote"][1], first_open, first_open[4:])),
        ("an INIT_ACK that announces a peer", replaced(kinds["wrote"][0], first_ack, first_ack[:9] + "1" + first_ack[10:])),
        ("a coalesced feed that wrote the INIT_ACK alone", replaced(kinds["wrote"][4], first_open, "")),
        ("a coalesced feed that wrote the OPEN_ACK first", replaced(kinds["wrote"][4], first_ack + first_open, first_open + first_ack)),
        ("a link left in another state", replaced(kinds["opened"][0], "state=open", "state=await-open-syn")),
        ("a bytewise link left in another state", replaced(kinds["opened"][1], "state=open", "state=await-open-ack")),
        ("a plain link refused for another class", replaced(kinds["refused"][0], "unsupported-whatami", "invalid-config")),
        ("a connector refused for another class", replaced(kinds["refused"][1], "invalid-config", "unsupported-whatami")),
        ("a plain link that left a batch in its send slot", replaced(kinds["refused"][0], "queue=0", "queue=1")),
        ("a plain link that wrote no CLOSE", replaced(kinds["refused"][0], "wrote=" + hexed(framed(CLOSE_AFTER_REFUSAL)) + " queue=0", "wrote=- queue=0")),
        ("a plain link that wrote its CLOSE without the length prefix", replaced(kinds["refused"][0], hexed(framed(CLOSE_AFTER_REFUSAL)), hexed(CLOSE_AFTER_REFUSAL))),
        ("a plain link that wrote a CLOSE without the session flag", replaced(kinds["refused"][0], hexed(framed(CLOSE_AFTER_REFUSAL)), hexed(framed(zenoh_wire.close(0, False))))),
        ("a capture the test was not given", replaced(kinds["fed"][0], router.RUNS[0][2], router.RUNS[1][2])),
        ("an OPEN_SYN that echoes another cookie", replaced(kinds["fed"][0], hexed(session.open_syn(session.init_ack_fields(bytes.fromhex(router.RUNS[0][2]))[1])), hexed(session.open_syn(session.init_ack_fields(bytes.fromhex(router.RUNS[1][2]))[1])))),
        ("an OPEN_SYN that echoes no cookie", replaced(kinds["fed"][0], hexed(session.open_syn(session.init_ack_fields(bytes.fromhex(router.RUNS[0][2]))[1])), hexed(session.open_syn(b"")))),
    ]
    for index, line in enumerate(good):
        out.append((f"line {index} missing ({line[:44]})", [*good[:index], *good[index + 1 :]]))
    # The last field of the plain-link refusal line is the send slot, and a named control moves it.
    named = {kinds["refused"][0]}
    for kind in ("fed", "wrote", "refused"):
        for index in kinds[kind]:
            if index in named:
                continue
            fields = good[index].split(" ")
            last = fields[-1]
            changed = last[:-1] + ("0" if last[-1] != "0" else "1")
            out.append((f"{kind} line {index} with a changed last field", [*good[:index], " ".join([*fields[:-1], changed]), *good[index + 1 :]]))
    return out


def transcript_controls() -> int:
    good = good_lines()
    cases, refusals = judge(good)
    _need((cases, refusals) == (PINNED_CASES - PINNED_REFUSALS, PINNED_REFUSALS), f"linkrouter: the honest transcript is {cases} cases and {refusals} refusals")
    refused = 0
    seen: dict[tuple[str, ...], str] = {}
    for label, lines in transcript_mutations():
        if lines == good:
            raise RouterLinkExamError(f"control: {label} did not change the transcript")
        _need(tuple(lines) not in seen, f"control: {label} repeats {seen.get(tuple(lines))}")
        seen[tuple(lines)] = label
        try:
            judge(lines)
        except RouterLinkExamError:
            refused += 1
            continue
        raise RouterLinkExamError(f"control: the router link judge accepted {label}")
    return refused


def all_controls() -> int:
    return transcript_controls() + reference_controls()


# What the item fixes, held here as well so the gate stays correct after the item is closed and moved to
# .tasks/terminal. While the item is open its stored predicates are compared with these. Both are exact.
PINNED_CASES = 20
PINNED_REFUSALS = 2
PINNED_CONTROLS = 68


def item_pins() -> tuple[int, int]:
    """The case and control counts the item's acceptances fix, or (0, 0) when the item is not in `.tasks/items`."""
    if not ITEM.is_file():
        return 0, 0
    text = ITEM.read_text(encoding="utf-8")
    cases = re.search(r'h\.count "casesObserved" (\d+)', text)
    controls = re.search(r'h\.count "negativeControlsRefused" (\d+)', text)
    return (int(cases.group(1)) if cases else 0, int(controls.group(1)) if controls else 0)
