"""The host end of a Zenoh link on the second serial port: an acceptor that answers a connector over z-serial frames.

The gate attaches QEMU's second serial port to a TCP socket. The guest's connector writes its INIT_SYN as one z-serial frame. This
acceptor reads that frame, answers with an INIT_ACK, reads the OPEN_SYN, and answers with an OPEN_ACK. It then requires the connector's CLOSE and answers nothing. Every byte it requires and
every byte it answers comes from `zenoh_wire` and `zserial_wire`, and the INIT_SYN comes from `zenoh_links_exam`, so nothing here
reads the Rust of the link.

The acceptor takes the bytes the guest wrote, in chunks of any size, and returns the bytes to write back. A frame it does not
require raises `AcceptorError`. It never waits, so the gate decides when to read and when to send.
"""

from __future__ import annotations

import zenoh_links_exam as links
import zenoh_wire as zwire
import zserial_wire as wire

# The connector's configuration, as the item fixes it. The acceptor requires these values and no others.
CONNECTOR_LEASE_MS = 10_000
CONNECTOR_FIRST_SN = 0
BATCH = 512
# The acceptor's own identity and parameters.
ACCEPTOR_ZID = bytes(range(0x81, 0x91))
ACCEPTOR_COOKIE = bytes(range(1, 9))
ACCEPTOR_LEASE_MS = 10_000
ACCEPTOR_FIRST_SN = 100
# The reason of the CLOSE the connector writes when it ends the session.
CLOSE_REASON = 0


class AcceptorError(Exception):
    pass


def _need(condition: bool, message: str) -> None:
    if not condition:
        raise AcceptorError(message)


def expected_init_syn() -> bytes:
    return links.init_syn_bytes(BATCH)


def expected_open_syn() -> bytes:
    return zwire.open_(CONNECTOR_LEASE_MS, CONNECTOR_FIRST_SN, cookie=ACCEPTOR_COOKIE)


def expected_close() -> bytes:
    return zwire.close(CLOSE_REASON, True)


def init_ack() -> bytes:
    return zwire.init(ACCEPTOR_ZID, batch=BATCH, cookie=ACCEPTOR_COOKIE)


def open_ack() -> bytes:
    return zwire.open_(ACCEPTOR_LEASE_MS, ACCEPTOR_FIRST_SN, ack=True)


class Acceptor:
    """Four stages: INIT_SYN, OPEN_SYN, established, then closed by the connector's CLOSE. A frame it must drop is counted."""

    def __init__(self) -> None:
        self.received = bytearray()
        self.handled = 0
        self.stage = 0
        self.frames: list[bytes] = []
        self.dropped = 0

    @property
    def established(self) -> bool:
        return self.stage >= 2

    @property
    def closed(self) -> bool:
        return self.stage == 3

    def feed(self, chunk: bytes) -> bytes:
        """Takes bytes the guest wrote and returns the bytes to write back, each reply as one z-serial frame."""
        self.received.extend(chunk)
        delivered, self.dropped = wire.stream([bytes(self.received)])
        out = b""
        for data in delivered[self.handled :]:
            self.handled += 1
            self.frames.append(data)
            out += self._step(data)
        return out

    def _step(self, data: bytes) -> bytes:
        if self.stage == 0:
            _need(data == expected_init_syn(), f"the first frame is {data.hex()}, the connector's INIT_SYN is {expected_init_syn().hex()}")
            self.stage = 1
            return wire.encode(init_ack())
        if self.stage == 1:
            _need(data == expected_open_syn(), f"the second frame is {data.hex()}, the connector's OPEN_SYN is {expected_open_syn().hex()}")
            self.stage = 2
            return wire.encode(open_ack())
        if self.stage == 2:
            _need(data == expected_close(), f"the third frame is {data.hex()}, the connector's CLOSE is {expected_close().hex()}")
            self.stage = 3
            return b""
        raise AcceptorError(f"a frame after the CLOSE: {data.hex()}")


def honest_connector() -> list[bytes]:
    """The frames an honest connector writes, one for each stage, as z-serial frames."""
    return [wire.encode(expected_init_syn()), wire.encode(expected_open_syn()), wire.encode(expected_close())]


def run(chunks: list[bytes]) -> tuple[Acceptor, bytes]:
    """Feeds each chunk in order and returns the acceptor and every byte it answered."""
    acceptor = Acceptor()
    answered = b""
    for chunk in chunks:
        answered += acceptor.feed(chunk)
    return acceptor, answered


def honest_answer() -> bytes:
    return wire.encode(init_ack()) + wire.encode(open_ack())


def _split(stream: bytes, size: int) -> list[bytes]:
    return [stream[index : index + size] for index in range(0, len(stream), size)]


def judge(chunks: list[bytes]) -> int:
    """Raises unless the chunks open the session, close it and the acceptor answered as required. Returns the frames it read."""
    acceptor, answered = run(chunks)
    _need(acceptor.closed, f"the link is at stage {acceptor.stage} and the connector's CLOSE was not read")
    _need(acceptor.dropped == 0, f"the acceptor dropped {acceptor.dropped} frames")
    _need(answered == honest_answer(), f"the acceptor answered {answered.hex()}, the exam requires {honest_answer().hex()}")
    _need(len(acceptor.frames) == 3, f"the acceptor read {len(acceptor.frames)} frames and not 3")
    return len(acceptor.frames)


def _flip(data: bytes, index: int) -> bytes:
    out = bytearray(data)
    out[index] ^= 0x01
    return bytes(out)


def _refused(label: str, chunks: list[bytes]) -> int:
    try:
        judge(chunks)
    except AcceptorError:
        return 1
    raise AcceptorError(f"control: the judge accepted {label}")


def controls() -> int:
    """Each way the connector can differ from the one the item fixes, and each way the byte stream can arrive wrong."""
    init_syn = expected_init_syn()
    honest = honest_connector()
    stream = b"".join(honest)
    _need(judge(honest) == 3, "control: an honest connector was not judged in full")
    for size in (1, 3, 7, 48, len(stream)):
        _need(judge(_split(stream, size)) == 3, f"control: an honest connector cut into {size}-byte chunks was not judged")
    refused = 0
    for label, chunks in (
        ("no bytes", []),
        ("only the INIT_SYN", honest[:1]),
        ("no CLOSE", honest[:2]),
        ("the OPEN_SYN before the INIT_SYN", [honest[1], honest[0], honest[2]]),
        ("the INIT_SYN twice", [honest[0], honest[0]]),
        ("a CLOSE of another reason", [*honest[:2], wire.encode(zwire.close(1, True))]),
        ("a CLOSE of the link and not the session", [*honest[:2], wire.encode(zwire.close(CLOSE_REASON, False))]),
        ("a frame after the CLOSE", [*honest, wire.encode(b"x")]),
        ("a second CLOSE", [*honest, honest[2]]),
        ("an INIT_SYN of another batch", [wire.encode(links.init_syn_bytes(1500)), *honest[1:]]),
        ("an INIT_ACK where the INIT_SYN belongs", [wire.encode(links.init_ack_bytes(BATCH)), *honest[1:]]),
        ("a constant frame", [wire.encode(bytes(range(22))), *honest[1:]]),
        ("an OPEN_SYN of another lease", [honest[0], wire.encode(zwire.open_(CONNECTOR_LEASE_MS + 1000, CONNECTOR_FIRST_SN, cookie=ACCEPTOR_COOKIE)), honest[2]]),
        ("an OPEN_SYN of another first number", [honest[0], wire.encode(zwire.open_(CONNECTOR_LEASE_MS, CONNECTOR_FIRST_SN + 1, cookie=ACCEPTOR_COOKIE)), honest[2]]),
        ("an OPEN_SYN that echoes another cookie", [honest[0], wire.encode(zwire.open_(CONNECTOR_LEASE_MS, CONNECTOR_FIRST_SN, cookie=bytes(8))), honest[2]]),
        ("an OPEN_ACK where the OPEN_SYN belongs", [honest[0], wire.encode(open_ack()), honest[2]]),
        ("the batches with the length prefix", [wire.encode(len(init_syn).to_bytes(2, "little") + init_syn), *honest[1:]]),
        ("a frame with no data first", [wire.encode(b""), *honest]),
    ):
        refused += _refused(label, chunks)
    for index in range(len(honest[0])):
        refused += _refused(f"byte {index} of the INIT_SYN frame changed", [_flip(honest[0], index), *honest[1:]])
    for index in range(len(honest[1])):
        refused += _refused(f"byte {index} of the OPEN_SYN frame changed", [honest[0], _flip(honest[1], index), honest[2]])
    for index in range(len(honest[2])):
        refused += _refused(f"byte {index} of the CLOSE frame changed", [*honest[:2], _flip(honest[2], index)])
    refused += _refused("a stream cut before the last sentinel", [stream[:-1]])
    return refused


CHUNK_SIZES = (1, 3, 7, 48, 0)


def honest_cases() -> int:
    """Judges the honest connector once for each way its stream can arrive: byte by byte, in odd chunks, in 48-byte reads, whole."""
    stream = b"".join(honest_connector())
    for size in CHUNK_SIZES:
        _need(judge(_split(stream, size or len(stream))) == 3, f"an honest connector cut into {size or len(stream)}-byte chunks was not judged in full")
    return len(CHUNK_SIZES)
