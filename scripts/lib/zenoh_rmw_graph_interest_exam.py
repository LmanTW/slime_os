"""Judge a graph link with the client role that asks a router for the liveliness tokens, from what the Rust tests print.

A router tells a client which liveliness tokens exist only if the client asks with an INTEREST. A stock client writes one for
`@ros2_lv/<domain>/**` before it does anything else. The graph link with the client role writes none, so it never learns of a
node that declared its tokens before the link connected. The router's answer is a run of key-expression declarations, token
declarations that carry the interest id, and a DeclareFinal. A graph session takes the DeclareFinal and refuses the rest, so a
link that wrote the INTEREST would close on the first answer. This exam judges the opt-in that changes both, behind the client
role, and the refusal that stays.

The Rust tests under `zenoh_rmw_link::interest_tests` drive a graph link with the client role through the capture in
`zenoh_rmw_graph_interest_data`. In that capture `rmw_zenohd` wrote the answer to a host client of the same shape, while a stock
`talker` held its tokens. The tests feed the link in two ways and print one `[zenoh-exam] graphinterest ...` line for each thing
they did. This module builds the whole transcript from the captured bytes and `zenoh_wire`. The Rust must print that
transcript, line for line:

* the bytes the link wrote: the client INIT_SYN, the OPEN_SYN that echoes the router's cookie, and the FRAME with the INTEREST;
* what the session held after the router's answer: the tokens, the key aliases and the DeclareFinals it took, and that no
  INTEREST was left outstanding;
* four refusals, each with the class it is refused as.

The tokens and the key aliases are counted from the link's own tables. The capture is one run of one router on one host, so
the exam does not claim the answer for another set of nodes. Like the other judges, this one is trusted only after it refuses
a mutation of an honest transcript.
"""

from __future__ import annotations

import re

import zenoh_rmw_graph_interest_data as data
import zenoh_rmw_entity_exam as entity
import zenoh_rmw_router_link_exam as link
import zenoh_rmw_token_exam as token
import zenoh_wire
from harness import ROOT

ITEM = ROOT / ".tasks" / "items" / "zenoh-rmw-graph-interest.zt"

KIND = "graphinterest"
MODES = ("whole", "bytewise")
NAME = "interest-1"
INITIAL_SN = link.INITIAL_SN
ID_DECLARE = 0x1E
FLAG_A = 0x20
FLAG_Z = 0x80
EXT_QOS = bytes([0x21, 0x08])
D_KEYEXPR = 0x00
D_TOKEN = 0x06
D_FINAL = 0x1A

# (label, class). The first two are refused by a call and have no batch. The third is fed the answer's last batch to a decoder
# with no client role. The fourth is refused by a link that has no free send slot.
REFUSALS = (
    ("interest-with-no-client-role", "invalid-config"),
    ("interest-before-the-session-is-open", "not-open"),
    ("no-role-graph-session-refuses-an-interest-token", "unsupported-message"),
    ("interest-while-the-send-slot-is-busy", "send-busy"),
)
UNTOUCHED = (
    "interest-with-no-client-role",
    "interest-before-the-session-is-open",
)
BUSY = "interest-while-the-send-slot-is-busy"
# The busy refusal leaves a node token waiting in the send slot, declared before the link wrote an INTEREST, so it takes the first
# sequence number. Once the stream is free it takes that batch and no byte more.
BUSY_TOKEN_ID = token.NODE_ID


class GraphInterestExamError(Exception):
    pass


def _need(condition: bool, message: str) -> None:
    if not condition:
        raise GraphInterestExamError(message)


def hexed(raw: bytes) -> str:
    return raw.hex() if raw else "-"


def framed(batch: bytes) -> bytes:
    return zenoh_wire.stream(batch)


def _leb(raw: bytes, at: int) -> tuple[int, int]:
    try:
        return zenoh_wire.read_leb128(raw, at)
    except Exception as error:  # a malformed capture is the exam's refusal, not a crash
        raise GraphInterestExamError(f"a captured LEB128 that does not parse: {error}") from error


# ------------------------------------------------------------------------------------------ the captured bytes


def interest_frame() -> bytes:
    """The FRAME the link writes: one INTEREST for the tokens under the key, current and future, behind the network QoS."""
    return zenoh_wire.frame(
        INITIAL_SN,
        zenoh_wire.interest(data.INTEREST_ID, "current-future", zenoh_wire.INTEREST_TOKENS | zenoh_wire.INTEREST_KEYEXPRS, data.INTEREST_KEY, qos=True),
    )


def parse_answer(batch: bytes) -> tuple[int, list[dict]]:
    """The sequence number and the declarations of one FRAME the router wrote. A message the exam does not name is refused."""
    _need(batch[0] == zenoh_wire.ID_FRAME | zenoh_wire.FLAG_R, "an answer batch that is not a reliable FRAME with no extension")
    sn, at = _leb(batch, 1)
    out: list[dict] = []
    while at < len(batch):
        header = batch[at]
        at += 1
        _need(header & 0x1F == ID_DECLARE and header & FLAG_Z, "an answer message that is not a DECLARE with an extension")
        interest = None
        if header & FLAG_A:
            interest, at = _leb(batch, at)
        _need(batch[at : at + 2] == EXT_QOS, "a declaration with no network QoS extension")
        at += 2
        sub = batch[at]
        at += 1
        kind = sub & 0x1F
        if kind == D_FINAL:
            out.append({"kind": "final", "interest": interest})
            continue
        _need(kind in (D_KEYEXPR, D_TOKEN), "a declaration that is neither a key expression, a token nor a final")
        ident, at = _leb(batch, at)
        scope, at = _leb(batch, at)
        key = None
        if sub & 0x20:
            length, at = _leb(batch, at)
            key = batch[at : at + length].decode()
            at += length
        out.append({"kind": "keyexpr" if kind == D_KEYEXPR else "token", "interest": interest, "id": ident, "scope": scope, "key": key, "sub": sub})
    return sn, out


def check_capture() -> None:
    """What the capture says, so the transcript is about the router and not about the exam's own bytes."""
    _need(len(data.ANSWER) == 7, f"{len(data.ANSWER)} answer FRAMEs, the capture has 7")
    ack, open_ack = bytes.fromhex(data.INIT_ACK), bytes.fromhex(data.OPEN_ACK)
    _need(ack[2] & 3 == 0, "the router did not announce whatami 0")
    _need(open_ack[0] & 0x1F == 0x02 and open_ack[0] & 0x20 != 0, "the last handshake batch is not an OPEN_ACK")
    _need(interest_frame() == bytes.fromhex(data.INTEREST_FRAME), "the INTEREST the exam builds is not the one the client wrote")
    _, at = _leb(open_ack, 1)
    first_sn, _ = _leb(open_ack, at)
    parsed = []
    for index, raw in enumerate(data.ANSWER):
        batch = bytes.fromhex(raw)
        _need(len(batch) <= data.CLIENT_BATCH - 1, f"answer FRAME {index} is {len(batch)} bytes, over the batch the client announced")
        sn, messages = parse_answer(batch)
        _need(sn == first_sn + index, f"answer FRAME {index} has sequence number {sn}, the OPEN_ACK promised {first_sn + index}")
        parsed.extend(messages)
    tokens = [m for m in parsed if m["kind"] == "token"]
    keys = [m for m in parsed if m["kind"] == "keyexpr"]
    finals = [m for m in parsed if m["kind"] == "final"]
    _need(len(tokens) == data.TOKENS, f"{len(tokens)} tokens, the capture says {data.TOKENS}")
    _need(len(keys) == data.TOKENS, f"{len(keys)} key expressions, one for each token")
    _need([m["id"] for m in tokens] == list(range(1, data.TOKENS + 1)), "the token ids are not 1 to the number of tokens")
    _need(all(m["interest"] == data.INTEREST_ID for m in tokens), "a token that does not carry the interest id")
    _need(len(finals) == 1 and finals[0]["interest"] == data.INTEREST_ID and parsed[-1]["kind"] == "final", "the answer does not end with one final for the interest")
    declared = set()
    for message in parsed:
        if message["kind"] == "keyexpr":
            declared.add(message["id"])
        if message["kind"] == "token":
            _need(message["scope"] in declared, f"token {message['id']} names a key alias the router has not declared")


def resolved_keys() -> list[str]:
    """The key of each token the router declared, with its alias and its own suffix joined, sorted as the link prints them."""
    aliases: dict[int, str] = {}
    keys: list[str] = []
    for raw in data.ANSWER:
        _sn, messages = parse_answer(bytes.fromhex(raw))
        for message in messages:
            if message["kind"] == "keyexpr":
                aliases[message["id"]] = message["key"]
            elif message["kind"] == "token":
                keys.append((aliases[message["scope"]] if message["scope"] else "") + (message["key"] or ""))
    return sorted(keys)


def held_line(mode: str) -> str:
    return f"{KIND} held {NAME} {mode} tokens={data.TOKENS} refused=0 keys={','.join(resolved_keys())}"


def written(step: str, ack_hex: str) -> bytes:
    if step == "init-syn":
        return link.client_syn()
    if step == "open-syn":
        return link.open_syn(bytes.fromhex(ack_hex))
    if step == "interest":
        return interest_frame()
    raise GraphInterestExamError(f"no step named {step}")


STEPS = ("init-syn", "open-syn", "interest")


def filler_bytes() -> bytes:
    """The batch the busy refusal left waiting in the send slot: the node token under the id the test gave it, behind its stream
    length."""
    return framed(zenoh_wire.frame(INITIAL_SN, token.declare_bytes(BUSY_TOKEN_ID, entity.keys()[entity.NODE_ID])))


def sent_bytes(ack_hex: str) -> bytes:
    return b"".join(framed(written(step, ack_hex)) for step in STEPS)


# -------------------------------------------------------------------------------------------- the transcript


def answer_line(mode: str) -> str:
    return f"{KIND} answered {NAME} {mode} frames={len(data.ANSWER)} tokens={data.TOKENS} aliases={data.TOKENS} finals=1 outstanding=none"


def refused_batches() -> tuple[tuple[str, str, bytes], ...]:
    """(label, class, batch) for the refusal fed bytes. The last answer batch holds the last token, which carries the interest
    id, and the final. A decoder with no client role refuses it. The first batches hold key expressions only, and that decoder
    takes them, so they would not draw this refusal."""
    return (("no-role-graph-session-refuses-an-interest-token", "unsupported-message", bytes.fromhex(data.ANSWER[-1])),)


def decoded_line() -> str:
    """What a decoder with no client role does with each answer batch, in order. The exam reads the answer from the capture and
    never from the product: a batch that holds a token carrying an interest id is refused as `unsupported-message`, and a batch
    of key expressions alone is taken. A decoder that refuses every batch, or takes every one, prints another line."""
    results = []
    for raw in data.ANSWER:
        _sn, messages = parse_answer(bytes.fromhex(raw))
        results.append("unsupported-message" if any(m["kind"] == "token" for m in messages) else "accepted")
    return f"{KIND} decoded no-role-graph-session {' '.join(f'{index}={result}' for index, result in enumerate(results))}"


def good_lines() -> list[str]:
    check_capture()
    lines = [f"{KIND} fed {NAME} {data.INIT_ACK} {data.OPEN_ACK} {data.INTEREST_FRAME} {' '.join(data.ANSWER)}"]
    for mode in MODES:
        lines.append(f"{KIND} sent {NAME} {mode} {hexed(sent_bytes(data.INIT_ACK))}")
        lines.append(answer_line(mode))
        lines.append(held_line(mode))
        lines.append(f"{KIND} ok {NAME}-{mode}")
    batches = {label: batch for label, _cls, batch in refused_batches()}
    for refused, cls in REFUSALS:
        # A refusal fed bytes prints them, so the judge compares the input and not only the label. A refusal made by a call has no
        # batch, and its line ends at the class.
        lines.append(f"{KIND} refused {refused} {cls}" + (f" {hexed(batches[refused])}" if refused in batches else ""))
        if refused in UNTOUCHED:
            lines.append(f"{KIND} untouched {refused} wrote=none")
        if refused == BUSY:
            lines.append(f"{KIND} untouched {refused} wrote={hexed(filler_bytes())}")
        if refused == "no-role-graph-session-refuses-an-interest-token":
            lines.append(decoded_line())
    return lines


def judge(lines: list[str]) -> tuple[int, int]:
    """The printed transcript must equal the one built here, line for line. Returns (cases, refusals)."""
    wanted = good_lines()
    for line in lines:
        _need(line.startswith(f"{KIND} "), f"{KIND}: a record that is not a graph interest exam line: {line!r}")
        _need(line == line.strip() and "  " not in line, f"{KIND}: a line with stray spaces: {line!r}")
    missing = [line for line in wanted if line not in lines]
    extra = [line for line in lines if line not in wanted]
    _need(not missing, f"{KIND} lines missing: {[m[:90] for m in missing[:3]]}")
    _need(not extra, f"{KIND} lines the exam does not build: {[e[:90] for e in extra[:3]]}")
    _need(len(lines) == len(wanted), f"{KIND}: {len(lines)} lines, the exam builds {len(wanted)}; a line is repeated")
    _need(lines == wanted, f"{KIND}: the lines are not in the order the exam runs them")
    refusals = sum(1 for line in wanted if line.startswith(f"{KIND} refused "))
    return len(wanted) - refusals, refusals


# ------------------------------------------------------------------------------------------------ the controls


def reference_controls() -> int:
    """The capture corrupted in turn: each corruption must be refused by `check_capture` for the reason named."""
    check_capture()
    saved = (data.INIT_ACK, data.OPEN_ACK, data.INTEREST_FRAME, data.ANSWER, data.TOKENS)

    def flip(raw: str, at: int, value: int) -> str:
        buf = bytes.fromhex(raw)
        return (buf[:at] + bytes([value]) + buf[at + 1 :]).hex()

    answer = data.ANSWER
    cases = [
        ("one answer FRAME dropped", {"ANSWER": answer[:-1]}, "answer FRAMEs"),
        ("the answer FRAMEs in another order", {"ANSWER": (answer[1], answer[0], *answer[2:])}, "sequence number"),
        ("a router that announced whatami 1", {"INIT_ACK": flip(data.INIT_ACK, 2, bytes.fromhex(data.INIT_ACK)[2] & ~3 | 1)}, "whatami 0"),
        ("a last handshake batch that is not an OPEN_ACK", {"OPEN_ACK": flip(data.OPEN_ACK, 0, 0x01)}, "OPEN_ACK"),
        ("an INTEREST of another id", {"INTEREST_FRAME": flip(data.INTEREST_FRAME, 6, 0x05)}, "INTEREST the exam builds"),
        ("an INTEREST of another mode", {"INTEREST_FRAME": flip(data.INTEREST_FRAME, 5, 0xB9)}, "INTEREST the exam builds"),
        ("an INTEREST for another key", {"INTEREST_FRAME": data.INTEREST_FRAME.replace("2f2a2a", "2f2a2b", 1)}, "INTEREST the exam builds"),
        ("a last frame that is not a final", {"ANSWER": (*answer[:-1], answer[-1][:-2] + "1b")}, "final|declaration that is neither"),
        ("a final for another interest", {"ANSWER": (*answer[:-1], flip(answer[-1], len(bytes.fromhex(answer[-1])) - 4, 0x05))}, "final for the interest|the answer does not end"),
        ("a token count that is not the capture's", {"TOKENS": data.TOKENS + 1}, "tokens, the capture says"),
        ("a token that does not carry the interest id", {"ANSWER": (*answer[:5], flip(answer[5], bytes.fromhex(answer[5]).index(bytes([0xBE, 0x04])) + 1, 0x05), *answer[6:])}, "interest id"),
        ("a token under an alias nobody declared", {"ANSWER": (*answer[:5], flip(answer[5], bytes.fromhex(answer[5]).index(bytes([0xBE, 0x04, 0x21, 0x08, 0x46])) + 6, 0x7F), *answer[6:])}, "alias the router has not declared"),
        ("an answer batch over the batch the client announced", {"ANSWER": (answer[0] + "00" * 90, *answer[1:])}, "over the batch"),
        ("an answer frame with the extension flag set", {"ANSWER": (flip(answer[0], 0, 0xA5), *answer[1:])}, "reliable FRAME with no extension"),
    ]
    refused = 0
    try:
        for label, changes, reason in cases:
            for name, value in changes.items():
                setattr(data, name, value)
            try:
                check_capture()
            except (GraphInterestExamError, IndexError, ValueError, UnicodeDecodeError) as error:
                _need(isinstance(error, GraphInterestExamError) and re.search(reason, str(error)) is not None, f"control: {label} was refused for another reason: {error!r}")
                refused += 1
                continue
            finally:
                data.INIT_ACK, data.OPEN_ACK, data.INTEREST_FRAME, data.ANSWER, data.TOKENS = saved
            raise GraphInterestExamError(f"control: the reference check accepted {label}")
    finally:
        data.INIT_ACK, data.OPEN_ACK, data.INTEREST_FRAME, data.ANSWER, data.TOKENS = saved
    return refused


def transcript_mutations() -> list[tuple[str, list[str]]]:
    good = good_lines()

    def swapped(first: int, second: int) -> list[str]:
        out = list(good)
        out[first], out[second] = out[second], out[first]
        return out

    def replaced(index: int, text: str) -> list[str]:
        return [text if i == index else line for i, line in enumerate(good)]

    kinds = {kind: [i for i, line in enumerate(good) if line.startswith(f"{KIND} {kind} ")] for kind in ("fed", "sent", "answered", "held", "ok", "refused", "untouched", "decoded")}
    out: list[tuple[str, list[str]]] = [
        ("an empty transcript", []),
        ("a line that is not a graph interest exam line", [*good, "graphtoken ok interest-1-whole"]),
        ("a line repeated", [*good, good[0]]),
        ("a line with a doubled space", [good[1].replace(" ", "  ", 1), good[0], *good[2:]]),
        ("a line with trailing space", [good[1] + " ", good[0], *good[2:]]),
        ("the first two lines swapped", swapped(0, 1)),
        ("the first and last lines swapped", swapped(0, len(good) - 1)),
        ("the two modes swapped", swapped(kinds["sent"][0], kinds["sent"][1])),
        ("the answer moved ahead of what the link sent", swapped(kinds["sent"][0], kinds["answered"][0])),
        ("the first two refusals swapped", swapped(kinds["refused"][0], kinds["refused"][1])),
        ("a refusal moved ahead of the run", swapped(kinds["fed"][0], kinds["refused"][0])),
    ]
    for index, line in enumerate(good):
        out.append((f"line {index} missing ({line[:44]})", [*good[:index], *good[index + 1 :]]))
    for kind in ("fed", "sent", "held"):
        for index in kinds[kind]:
            fields = good[index].split(" ")
            last = fields[-1]
            changed = last[:-1] + ("0" if last[-1] != "0" else "1")
            out.append((f"{kind} line {index} with a changed last field", [*good[:index], " ".join([*fields[:-1], changed]), *good[index + 1 :]]))
    classes = sorted({line.split(" ")[3] for line in good if line.startswith(f"{KIND} refused ")})
    for cls in classes:
        index = next(i for i in kinds["refused"] if good[i].split(" ")[3] == cls)
        other = next(c for c in classes if c != cls)
        out.append((f"the {good[index].split(' ')[2]} refusal reported as {other}", replaced(index, good[index].replace(f" {cls}", f" {other}", 1))))

    ack = data.INIT_ACK
    sent = hexed(sent_bytes(ack))
    interest = framed(interest_frame()).hex()
    sent_line = kinds["sent"][0]

    def sent_with(change) -> list[str]:
        return replaced(sent_line, good[sent_line].replace(sent, change(sent), 1))

    answered = kinds["answered"][0]
    held = kinds["held"][0]
    keys = resolved_keys()
    out += [
        ("an INTEREST that is not written", sent_with(lambda s: s.replace(interest, "", 1))),
        ("an INTEREST written before the OPEN_SYN", sent_with(lambda s: s.replace(framed(written("open-syn", ack)).hex() + interest, interest + framed(written("open-syn", ack)).hex(), 1))),
        ("an INTEREST of the mode current", sent_with(lambda s: s.replace(interest, interest.replace("2507f9", "2507b9", 1), 1))),
        ("an INTEREST for subscribers", sent_with(lambda s: s.replace(interest, interest.replace("0479", "0453", 1), 1))),
        ("an INTEREST with another id", sent_with(lambda s: s.replace(interest, interest.replace("2507f904", "2507f905", 1), 1))),
        ("an INTEREST written twice", sent_with(lambda s: s + interest)),
        ("an INTEREST without the network QoS extension", sent_with(lambda s: s.replace("2108", "", 1) if s.endswith("2108") else s[:-4])),
        ("an answer that held 10 tokens", replaced(answered, good[answered].replace(f"tokens={data.TOKENS}", f"tokens={data.TOKENS - 1}", 1))),
        ("an answer that held no key alias", replaced(answered, good[answered].replace(f"aliases={data.TOKENS}", "aliases=0", 1))),
        ("an answer that took no final", replaced(answered, good[answered].replace("finals=1", "finals=0", 1))),
        ("an answer that took two finals", replaced(answered, good[answered].replace("finals=1", "finals=2", 1))),
        ("an answer that left the INTEREST outstanding", replaced(answered, good[answered].replace("outstanding=none", "outstanding=4", 1))),
        ("an answer of fewer frames", replaced(answered, good[answered].replace(f"frames={len(data.ANSWER)}", f"frames={len(data.ANSWER) - 1}", 1))),
        ("a token held under the key of another token", replaced(held, good[held].replace(keys[0], keys[1], 1))),
        ("a token held under no key", replaced(held, good[held].replace("," + keys[2], "", 1))),
        ("two tokens that swapped their keys", replaced(held, good[held].replace(keys[3], "@@", 1).replace(keys[4], keys[3], 1).replace("@@", keys[4], 1))),
        ("a held line that counts a token the link refused", replaced(held, good[held].replace("refused=0", "refused=1", 1))),
        ("a held line in bytewise mode that lost a key", replaced(kinds["held"][1], good[kinds["held"][1]].replace("," + keys[5], "", 1))),
        ("a bytewise answer that differs from the whole one", replaced(kinds["answered"][1], good[kinds["answered"][1]].replace(f"tokens={data.TOKENS}", f"tokens={data.TOKENS - 1}", 1))),
    ]
    for index in (i for i in kinds["untouched"] if good[i].endswith("wrote=none")):
        out.append((f"the {good[index].split(' ')[2]} refusal that wrote bytes", replaced(index, good[index].replace("wrote=none", "wrote=d4", 1))))
    no_role = next(i for i in kinds["refused"] if " no-role-graph-session-refuses-an-interest-token " in good[i])
    busy = next(i for i in kinds["untouched"] if f" {BUSY} " in good[i])
    decoded = kinds["decoded"][0]
    out += [
        ("a busy INTEREST that left a byte behind the held batch", replaced(busy, good[busy] + "d4")),
        ("a busy INTEREST that took the held batch away", replaced(busy, good[busy].rsplit("=", 1)[0] + "=none")),
        ("a busy INTEREST whose held batch was another token", replaced(busy, good[busy][:-1] + ("0" if good[busy][-1] != "0" else "1"))),
        ("a busy INTEREST whose held batch skipped a sequence number", replaced(busy, good[busy].replace(filler_bytes().hex(), framed(zenoh_wire.frame(INITIAL_SN + 1, token.declare_bytes(BUSY_TOKEN_ID, entity.keys()[entity.NODE_ID]))).hex(), 1))),
        ("a no-role decoder that refused every answer batch", replaced(decoded, good[decoded].replace("=accepted", "=unsupported-message"))),
        ("a no-role decoder that took every answer batch", replaced(decoded, good[decoded].replace("=unsupported-message", "=accepted"))),
        ("a no-role decoder that refused the first batch of key expressions", replaced(decoded, good[decoded].replace("0=accepted", "0=unsupported-message", 1))),
        ("a no-role decoder that took the last batch", replaced(decoded, good[decoded].replace(f"{len(data.ANSWER) - 1}=unsupported-message", f"{len(data.ANSWER) - 1}=accepted", 1))),
        ("a no-role decoder that took the batch with the first token", replaced(decoded, good[decoded].replace("5=unsupported-message", "5=accepted", 1))),
        ("a decoded line that lost a batch", replaced(decoded, good[decoded].rsplit(" ", 1)[0])),
        ("a decoded line that names another class", replaced(decoded, good[decoded].replace("=unsupported-message", "=malformed-message", 1))),
    ]
    out.append(("the decoder refusal with its bytes dropped", replaced(no_role, good[no_role].rsplit(" ", 1)[0] + " -")))
    out.append(("the decoder refusal fed a batch of key expressions only", replaced(no_role, good[no_role].rsplit(" ", 1)[0] + " " + data.ANSWER[1])))
    out.append(("the decoder refusal fed the first batch", replaced(no_role, good[no_role].rsplit(" ", 1)[0] + " " + data.ANSWER[0])))
    return out


def transcript_controls() -> int:
    good = good_lines()
    cases, refusals = judge(good)
    _need((cases, refusals) == (PINNED_CASES - PINNED_REFUSALS, PINNED_REFUSALS), f"{KIND}: the honest transcript is {cases} cases and {refusals} refusals")
    refused = 0
    seen: dict[tuple[str, ...], str] = {}
    for label, lines in transcript_mutations():
        if lines == good:
            raise GraphInterestExamError(f"control: {label} did not change the transcript")
        if tuple(lines) in seen:
            raise GraphInterestExamError(f"control: {label} equals {seen[tuple(lines)]}")
        seen[tuple(lines)] = label
        try:
            judge(lines)
        except GraphInterestExamError:
            refused += 1
            continue
        raise GraphInterestExamError(f"control: the graph interest judge accepted {label}")
    return refused


def all_controls() -> int:
    return transcript_controls() + reference_controls()


# What the item fixes, held here as well so the gate stays correct after the item is closed and moved to
# .tasks/terminal. While the item is open its stored predicates are compared with these. Both are exact.
PINNED_CASES = 17
PINNED_REFUSALS = len(REFUSALS)
PINNED_CONTROLS = 86


def item_pins() -> tuple[int, int]:
    """The case and control counts the item's acceptances fix, or (0, 0) when the item is not in `.tasks/items`."""
    if not ITEM.is_file():
        return 0, 0
    text = ITEM.read_text(encoding="utf-8")
    cases = re.search(r'h\.count "casesObserved" (\d+)', text)
    controls = re.search(r'h\.count "negativeControlsRefused" (\d+)', text)
    return (int(cases.group(1)) if cases else 0, int(controls.group(1)) if controls else 0)
