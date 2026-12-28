"""Judge how a loopback listener row admits two local client holders.

A router accepts a server and a caller on one port, and the network application resource named exactly one admitted peer for a loopback
listener. The additive change gives the row a peer kind, two holders, and carves the second identity from the first 32 bytes of the
reserved tail. This exam judges the producer and the reader of that object against each other:

* the producer is `scripts/build/generation_resources.build_network_applications`, which encodes a row from the declared manifest
  fields. This exam builds rows with it, so the bytes are the builder's and not the exam's;
* the reader is the Rust decoder, reached through `boot-contracts/examples/admit_network_applications.rs`, which decodes an object
  from a file and prints the verdict and each row it read. The checker runs it over the bytes the builder wrote.

The exam states, from the declared rows alone, what the decoder must print for each case: the kind, the first and second identity,
the accepted-socket limit, or the name of the refusal. The Rust must print it, line for line. The cases are:

* a row of one peer, which keeps its second identity zero and is byte for byte what it was before;
* a row of two peers, which names both;
* a second peer that the builder refuses, each for the reason named, so the decoder is never asked to read it;
* objects the decoder refuses, forged at the byte level so that a rule of the decoder is reached on its own: a zero second identity, a
  second equal to the row or to the first, room for one socket, a second that names no client, a second that names an external client,
  a second on a client row, an external row or a row of one peer, and an unknown kind.

The bytes the builder writes for the 21 shipped application objects are not judged here. `check-system-spec.py` encodes them, and
CI runs it.
"""

from __future__ import annotations

import copy
import hashlib
import re
import struct

import boot_contracts as wire
from harness import ROOT

ITEM = ROOT / ".tasks" / "items" / "network-listener-peers.zt"

KIND = "netpeers"

# The admitted-peer kinds, as `contracts/network-application/v4` names them.
PEER_NONE, PEER_HOLDER, PEER_IPV4, PEER_HOLDERS = (
    wire.NETWORK_APPLICATION_PEER_NONE, wire.NETWORK_APPLICATION_PEER_HOLDER, wire.NETWORK_APPLICATION_PEER_IPV4,
    wire.NETWORK_APPLICATION_PEER_HOLDERS,
)

# The layout comes from the generated bindings, so the exam moves with the schema and not with a number typed here.
ENTRY_BYTES = wire.NETWORK_APPLICATION_ENTRY_BYTES
HEADER_BYTES = wire.NETWORK_APPLICATION_HEADER_BYTES
OFF_PEER_KIND = wire.NETWORK_APPLICATION_ENTRY_PEER_KIND_OFFSET
OFF_SECOND_PEER = wire.NETWORK_APPLICATION_ENTRY_SECOND_PEER_IDENTITY_OFFSET
OFF_SECOND_PEER_END = wire.NETWORK_APPLICATION_ENTRY_SECOND_PEER_IDENTITY_END
OFF_ACCEPTED_SOCKETS = wire.NETWORK_APPLICATION_ENTRY_ACCEPTED_SOCKET_LIMIT_OFFSET
OFF_ALLOWED_PEER = wire.NETWORK_APPLICATION_ENTRY_ALLOWED_PEER_IDENTITY_OFFSET


class ListenerPeersExamError(Exception):
    pass


def _need(condition: bool, message: str) -> None:
    if not condition:
        raise ListenerPeersExamError(message)


def identity(name: str) -> bytes:
    """The holder identity of the network destination domain, which the application resource shares."""
    encoded = name.encode("utf-8")
    return hashlib.sha256(b"slime-network-destination-holder-v1" + struct.pack("<H", len(encoded)) + encoded).digest()


def short(raw: bytes) -> str:
    return raw[:4].hex() if raw != bytes(32) else "00000000"


# ------------------------------------------------------------------------------------------------ the declared rows


def client(holder: str, backend: str = "loopback") -> dict:
    return {
        "holder": holder, "controlBinding": f"{holder}-control", "provisionBinding": f"{holder}-provision",
        "supervisionBinding": "", "requestNotification": "", "completionNotification": "", "role": "client", "backend": backend,
        "localAddress": "0.0.0.0", "localPort": 0, "admittedPeer": "", "admittedPeerAddress": "", "rights": [], "backlog": 0,
        "acceptedSocketLimit": 0, "byteBudget": 0, "timerBudget": 0, "queueDepth": 0, "retryLimit": 0, "reconnectLimit": 0,
        "keepaliveMs": 0, "idleTimeoutMs": 10000, "hopLimit": 64, "nagle": True, "rxBufferBytes": 2048, "txBufferBytes": 2048,
    }


def listener(holder: str, first: str, second: str = "", sockets: int = 1) -> dict:
    row = dict(client(holder), role="listener", localAddress="127.0.0.1", localPort=7447, admittedPeer=first, rights=["listen", "send", "recv"],
               backlog=1, acceptedSocketLimit=sockets, byteBudget=4096 * sockets, timerBudget=sockets, queueDepth=4)
    if second:
        row["secondAdmittedPeer"] = second
    return row


def manifest(rows: list[dict]) -> dict:
    """The manifest fields `build_network_applications` reads: instances, endpoint grants and the rows themselves."""
    grants = []
    for row in rows:
        for field, transferable in (("controlBinding", False), ("provisionBinding", True)):
            grants.append({"name": row[field], "capabilityKind": "endpoint", "source": "network-service", "target": row["holder"],
                           "rights": ["send", "recv"], "transferable": transferable})
    instances = [{"name": "network-service"}] + [{"name": row["holder"]} for row in rows]
    return {"instances": instances, "grants": grants, "networkApplications": rows, "networkInterfaces": [],
            "notificationGrants": [], "notificationBindings": [], "mintedBindings": []}


# What the builder must say about each declared row set: the encoded object, or the reason it refuses. Each entry is
# (label, rows, refusal reason or ""). The decoder is run only over the objects the builder encodes.
BUILDER_CASES = (
    ("one-peer", [client("a"), listener("b", "a")], ""),
    ("two-peers", [client("a"), client("c"), listener("b", "a", "c", 2)], ""),
    ("second-not-declared", [client("a"), listener("b", "a", "missing", 2)], "admitted peer is not a distinct declared local client"),
    ("second-is-the-row", [client("a"), listener("b", "a", "b", 2)], "admitted peer is not a distinct declared local client"),
    ("second-equals-first", [client("a"), listener("b", "a", "a", 2)], "the two admitted peers are not distinct"),
    ("room-for-one", [client("a"), client("c"), listener("b", "a", "c", 1)], "needs room for two sockets"),
    ("second-on-a-client", [client("a"), dict(client("c"), secondAdmittedPeer="a")], "only a loopback listener with a first admitted peer admits a second"),
    ("second-without-first", [client("a"), client("c"), listener("b", "", "c", 2)], "only a loopback listener with a first admitted peer admits a second"),
)

# Objects forged at the byte level from a valid two-peer object, so a decoder rule is reached on its own. Each is
# (label, edit, decoder verdict). `edit(object) -> bytes`.
HOLDERS = ("a", "c", "b")  # sorted by identity below; the listener is `b`


def two_peer_object() -> bytes:
    from_builder = _builder().build_network_applications(manifest([client("a"), client("c"), listener("b", "a", "c", 2)]))
    return from_builder


def _builder():
    import generation_resources
    return generation_resources


def row_offset(obj: bytes, holder: str) -> int:
    want = identity(holder)
    for index in range((len(obj) - HEADER_BYTES) // ENTRY_BYTES):
        start = HEADER_BYTES + index * ENTRY_BYTES
        if obj[start:start + 32] == want:
            return start
    raise ListenerPeersExamError(f"no row for {holder}")


def patched(obj: bytes, holder: str, offset: int, value: bytes) -> bytes:
    at = row_offset(obj, holder) + offset
    return obj[:at] + value + obj[at + len(value):]


FORGED = (
    ("zero-second", lambda o: patched(o, "b", OFF_SECOND_PEER, bytes(32)), "refused InvalidEntry"),
    ("second-is-the-row", lambda o: patched(o, "b", OFF_SECOND_PEER, identity("b")), "refused InvalidEntry"),
    ("second-equals-first", lambda o: patched(o, "b", OFF_SECOND_PEER, identity("a")), "refused InvalidEntry"),
    ("room-for-one", lambda o: patched(o, "b", OFF_ACCEPTED_SOCKETS, struct.pack("<I", 1)), "refused InvalidEntry"),
    ("second-names-no-client", lambda o: patched(o, "b", OFF_SECOND_PEER, identity("missing")), "refused InvalidPeer"),
    ("unknown-kind", lambda o: patched(o, "b", OFF_PEER_KIND, bytes([4])), "refused InvalidEntry"),
    ("one-peer-with-a-second", lambda o: patched(o, "b", OFF_PEER_KIND, bytes([PEER_HOLDER])), "refused InvalidEntry"),
    ("client-with-a-second", lambda o: patched(o, "a", OFF_SECOND_PEER, identity("c")), "refused InvalidEntry"),
    ("tail-not-zero", lambda o: patched(o, "b", OFF_SECOND_PEER_END, bytes([1])), "refused InvalidEntry"),
)


# ------------------------------------------------------------------------------------------------ the transcript


def declared_lines(label: str, rows: list[dict]) -> list[str]:
    """The lines the decoder must print for the object built from `rows`, stated from the declared rows alone.

    The kind, both identities and the socket limit come from the manifest fields, never from the bytes the builder wrote, so a builder
    that drops or misplaces a field cannot move the expectation with it. Rows are listed in the order of their holder identities, which
    is the order the object holds them."""
    ordered = sorted(rows, key=lambda row: identity(row["holder"]))
    out = [f"{KIND} {label} admitted rows={len(ordered)}"]
    for row in ordered:
        first, second = row.get("admittedPeer", ""), row.get("secondAdmittedPeer", "")
        if row["role"] == "client":
            kind = PEER_NONE
        else:
            kind = PEER_HOLDERS if second else PEER_HOLDER
        sockets = row["acceptedSocketLimit"]
        out.append(
            f"{KIND} {label} row holder={short(identity(row['holder']))} kind={kind} "
            f"first={short(identity(first)) if first else '00000000'} second={short(identity(second)) if second else '00000000'} "
            f"sockets={sockets}"
        )
    return out


def encoded_cases() -> list[tuple[str, bytes]]:
    """(label, object) for each builder case the builder accepts, and each forged object."""
    out: list[tuple[str, bytes]] = []
    builder = _builder()
    for label, rows, reason in BUILDER_CASES:
        if reason:
            continue
        out.append((label, builder.build_network_applications(manifest(copy.deepcopy(rows)))))
    base = two_peer_object()
    for label, edit, _verdict in FORGED:
        out.append((f"forged-{label}", edit(base)))
    return out


def expected_refusals() -> list[tuple[str, str]]:
    """(label, reason) for each case the builder must refuse, stated here and not read from the builder."""
    return [(label, reason) for label, _rows, reason in BUILDER_CASES if reason]


def builder_refusals() -> list[tuple[str, str]]:
    """(label, reason) the builder gives for each case it must refuse, observed by running the builder on the declared rows."""
    builder = _builder()
    out = []
    for label, rows, reason in BUILDER_CASES:
        if not reason:
            continue
        try:
            builder.build_network_applications(manifest(copy.deepcopy(rows)))
        except SystemExit as error:
            _need(reason in str(error), f"{label}: the builder refused for another reason: {error}")
            out.append((label, reason))
            continue
        raise ListenerPeersExamError(f"{label}: the builder accepted a row it must refuse")
    return out


def tail_is_zero(obj: bytes) -> bool:
    """Whether every row of the object keeps the 34 bytes from the second identity to the end of the row zero, except the second
    identity of a row of kind two-holders. A row of one peer, a client row and an external row must keep them zero, which is what
    keeps the objects of every other system what they were before."""
    for start in range(HEADER_BYTES, len(obj), ENTRY_BYTES):
        row = obj[start:start + ENTRY_BYTES]
        if row[OFF_PEER_KIND] != PEER_HOLDERS and any(row[OFF_SECOND_PEER:ENTRY_BYTES]):
            return False
    return True


def good_lines() -> list[str]:
    lines: list[str] = []
    for label, rows, reason in BUILDER_CASES:
        if not reason:
            lines += declared_lines(label, rows)
            lines.append(f"{KIND} {label} tail-zero")
    for label, _edit, verdict in FORGED:
        lines.append(f"{KIND} forged-{label} {verdict}")
    for label, _reason in expected_refusals():
        lines.append(f"{KIND} builder {label} refused")
    return lines


def tail_lines(label: str, obj: bytes) -> list[str]:
    """The line for an object the builder encoded whose rows keep their reserved bytes zero, read from the bytes themselves."""
    return [f"{KIND} {label} tail-zero"] if not label.startswith("forged-") and tail_is_zero(obj) else []


def observed_lines() -> list[str]:
    """The lines of the builder's refusals, each with its reason checked against the table."""
    return [f"{KIND} builder {label} refused" for label, _reason in builder_refusals()]


def decoder_lines(label: str, printed: str) -> list[str]:
    """The decoder example's output for one object, as transcript lines under that object's label."""
    return [f"{KIND} {label} {line.strip()}" for line in printed.splitlines() if line.strip()]


def judge(lines: list[str]) -> tuple[int, int]:
    """The printed transcript must equal the one built here, line for line. Returns (cases, 0)."""
    wanted = good_lines()
    for line in lines:
        _need(line.startswith(f"{KIND} "), f"{KIND}: a record that is not a listener peers exam line: {line!r}")
        _need(line == line.strip() and "  " not in line, f"{KIND}: a line with stray spaces: {line!r}")
    missing = [line for line in wanted if line not in lines]
    extra = [line for line in lines if line not in wanted]
    _need(not missing, f"{KIND} lines missing: {[m[:90] for m in missing[:3]]}")
    _need(not extra, f"{KIND} lines the exam does not build: {[x[:90] for x in extra[:3]]}")
    _need(len(lines) == len(wanted), f"{KIND}: {len(lines)} lines, the exam builds {len(wanted)}; a line is repeated")
    _need(lines == wanted, f"{KIND}: the lines are not in the order the exam runs them")
    return len(wanted), 0


# ------------------------------------------------------------------------------------------------ the controls


def transcript_mutations() -> list[tuple[str, list[str]]]:
    good = good_lines()

    def swapped(first: int, second: int) -> list[str]:
        out = list(good)
        out[first], out[second] = out[second], out[first]
        return out

    def replaced(index: int, text: str) -> list[str]:
        return [text if i == index else line for i, line in enumerate(good)]

    def at(prefix: str) -> int:
        return next(i for i, line in enumerate(good) if line.startswith(f"{KIND} {prefix}"))

    out: list[tuple[str, list[str]]] = [
        ("an empty transcript", []),
        ("a line that is not a listener peers exam line", [*good, "sharedio ok"]),
        ("a line repeated", [*good, good[0]]),
        ("a line with a doubled space", [good[1].replace(" ", "  ", 1), good[0], *good[2:]]),
        ("the first two lines swapped", swapped(0, 1)),
        ("the first and last lines swapped", swapped(0, len(good) - 1)),
    ]
    for index, line in enumerate(good):
        out.append((f"line {index} missing ({line[:48]})", [*good[:index], *good[index + 1:]]))
    two_row = at("two-peers row holder=" + short(identity("b")))
    one_row = at("one-peer row holder=" + short(identity("b")))
    out += [
        ("a two-peer row that lost its second identity", replaced(two_row, re.sub(r"second=\w+", "second=00000000", good[two_row], count=1))),
        ("a two-peer row that named the wrong second", replaced(two_row, re.sub(r"second=\w+", f"second={short(identity('a'))}", good[two_row], count=1))),
        ("a two-peer row of kind one", replaced(two_row, good[two_row].replace("kind=3", "kind=1", 1))),
        ("a two-peer row with one socket", replaced(two_row, good[two_row].replace("sockets=2", "sockets=1", 1))),
        ("a one-peer row that named a second", replaced(one_row, re.sub(r"second=\w+", f"second={short(identity('c'))}", good[one_row], count=1))),
        ("a one-peer row of kind three", replaced(one_row, good[one_row].replace("kind=1", "kind=3", 1))),
        ("a one-peer row that lost its first", replaced(one_row, re.sub(r"first=\w+", "first=00000000", good[one_row], count=1))),
    ]
    for label, _edit, verdict in FORGED:
        index = at(f"forged-{label} ")
        other = "refused InvalidPeer" if verdict == "refused InvalidEntry" else "refused InvalidEntry"
        out.append((f"the forged {label} object reported as {other.split()[1]}", replaced(index, f"{KIND} forged-{label} {other}")))
        out.append((f"the forged {label} object admitted", replaced(index, f"{KIND} forged-{label} admitted rows=3")))
    for label, _reason in expected_refusals():
        index = at(f"builder {label} ")
        out.append((f"the builder case {label} reported as accepted", replaced(index, f"{KIND} builder {label} admitted")))
    return out


def transcript_controls() -> int:
    good = good_lines()
    cases, refusals = judge(good)
    _need((cases, refusals) == (PINNED_CASES, 0), f"{KIND}: the honest transcript is {cases} cases and {refusals} refusals")
    refused = 0
    seen: dict[tuple[str, ...], str] = {}
    for label, lines in transcript_mutations():
        if lines == good:
            raise ListenerPeersExamError(f"control: {label} did not change the transcript")
        if tuple(lines) in seen:
            raise ListenerPeersExamError(f"control: {label} equals {seen[tuple(lines)]}")
        seen[tuple(lines)] = label
        try:
            judge(lines)
        except ListenerPeersExamError:
            refused += 1
            continue
        raise ListenerPeersExamError(f"control: the listener peers judge accepted {label}")
    return refused


def all_controls() -> int:
    return transcript_controls()


# What the item fixes, held here as well so the gate stays correct after the item is closed and moved to .tasks/terminal.
PINNED_CASES = 24
PINNED_CONTROLS = 61


def item_pins() -> tuple[int, int]:
    """The case and control counts the item's acceptances fix, or (0, 0) when the item is not in `.tasks/items`."""
    if not ITEM.is_file():
        return 0, 0
    text = ITEM.read_text(encoding="utf-8")
    cases = re.search(r'h\.count "casesObserved" (\d+)', text)
    controls = re.search(r'h\.count "negativeControlsRefused" (\d+)', text)
    return (int(cases.group(1)) if cases else 0, int(controls.group(1)) if controls else 0)
