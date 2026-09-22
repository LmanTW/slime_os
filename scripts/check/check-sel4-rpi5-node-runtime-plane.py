#!/usr/bin/env python3
"""RP5's gate: the node/transport runtime envelope over IO11's real TCP data
plane.

Two node instances (`rpi5-node-a`, `rpi5-node-b`) each independently
allocate from a declared private heap, block once on a declared wait-set
timer source, open one TCP session to their own exact declared destination,
exchange one length-prefixed batch byte-for-byte, write a bounded log entry
(with an explicit over-budget and over-write-ceiling refusal), close their
session, and prove that same capability id is refused a second time. A third
holder (`rpi5-node-intruder`) carries no clock authority and no declared
destination at all, and proves every clock operation, an undeclared
destination, and four cross-holder capability ids each refuse with a named
error.

The QEMU peer is the same frame-level Python responder IO11 uses
(`scripts/lib/link_peer.py`), listening on this plane's own two ports
(5100, 5101) instead of IO11's, so every frame either node sends is observed
directly rather than merely absent from a failure.
"""

from __future__ import annotations

import re
import socket
import sys
import threading
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))
from closure_image import ClosureImageError, build as build_closure_image  # noqa: E402
from harness import sha256_file  # noqa: E402

import link_peer  # noqa: E402
from sel4_gate_markers import match_marker_contract  # noqa: E402
from sel4_plane import run_plane  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
PINS = ROOT / "sel4" / "pins.toml"
CLOSURE = "sel4-rpi5-node-runtime"
COMPOSITIONS = ROOT / "contracts" / "generation-manifest" / "v1" / "compositions"
FIXTURE = COMPOSITIONS / "sel4-rpi5-node-runtime.zti"
TIMEOUT = 240
MAC_DECLARATION = re.compile(r'mac\s*=\s*"([0-9a-f:]{17})"')

NODE_A_PORT = 5100
NODE_B_PORT = 5101

CHAINS: tuple[tuple[str, tuple[str, ...]], ...] = (
    (
        "admission",
        (
            r"SLIME_ROOT generation admitted number=56 executables=[0-9]+ instances=[0-9]+ grants=[0-9]+",
        ),
    ),
    (
        "network-service link",
        (
            r"\[network-service\] clock rate=[0-9]+",
            r"\[network-service\] link query state=up",
        ),
    ),
    (
        "rpi5-node-a envelope",
        (
            r"\[rpi5-node-a\] heap pages=[0-9]+ growths=[0-9]+",
            r"\[rpi5-node-a\] clock rate=[0-9]+",
            r"\[rpi5-node-a\] spin executor=wait-set source=timer woke=1 elapsed_ms=[0-9]+",
            r"\[rpi5-node-a\] session capability=(?P<node_a_capability>[0-9]+) rights=connect,send,recv",
            r"\[rpi5-node-a\] batch length=32 verified=1",
            r"\[rpi5-node-a\] log charged=[0-9]+ remaining=[0-9]+ denials=2",
            r"\[rpi5-node-a\] stale capability refused=1",
            r"\[rpi5-node-a\] closed capabilities=2 shutdown=1",
        ),
    ),
    (
        "rpi5-node-b envelope",
        (
            r"\[rpi5-node-b\] heap pages=[0-9]+ growths=[0-9]+",
            r"\[rpi5-node-b\] clock rate=[0-9]+",
            r"\[rpi5-node-b\] spin executor=wait-set source=timer woke=1 elapsed_ms=[0-9]+",
            r"\[rpi5-node-b\] session capability=(?P<node_b_capability>[0-9]+) rights=connect,send,recv",
            r"\[rpi5-node-b\] batch length=32 verified=1",
            r"\[rpi5-node-b\] log charged=[0-9]+ remaining=[0-9]+ denials=2",
            r"\[rpi5-node-b\] stale capability refused=1",
            r"\[rpi5-node-b\] closed capabilities=2 shutdown=1",
        ),
    ),
    (
        "rpi5-node-intruder denials",
        (
            r"\[rpi5-node-intruder\] clock refusals=3",
            r"\[rpi5-node-intruder\] destination refusals=1",
            r"\[rpi5-node-intruder\] cross-holder refusals=4",
            r"\[rpi5-node-intruder\] structured denials=8 shutdown=1",
        ),
    ),
    (
        "healthy",
        (r"SLIME_GRAPH HEALTHY generation=56 required=[0-9]+ live=0 completed=[0-9]+ failed=0",),
    ),
)

FAILURE_MARKERS: tuple[str, ...] = (
    r"\[rpi5-node-a\] fail: ",
    r"\[rpi5-node-b\] fail: ",
    r"\[rpi5-node-intruder\] fail: ",
    r"\[network-service\] fail: ",
    r"SLIME_GRAPH FAILED",
    r"panicked at",
)


def fail(message: str) -> None:
    raise SystemExit(f"seL4 rpi5 node runtime plane check: {message}")


def build_image() -> Path:
    try:
        built = build_closure_image(CLOSURE)
    except ClosureImageError as error:
        fail(str(error))
    image = built.image
    actual = sha256_file(image, fail)
    if actual != built.digest():
        fail(f"{image} SHA-256 is {actual}, but the build result records {built.digest()}; the image changed after it was built")
    return image


def check_fixture() -> None:
    text = FIXTURE.read_text(encoding="utf-8")
    for pattern in (
        r"generation\s*=\s*56;",
        r"networkDestinations\s*=\s*\[",
        r"networkInterfaces\s*=\s*\[",
        r'address\s*=\s*"10\.0\.0\.2"',
        r'name\s*=\s*"network-service"',
        r'name\s*=\s*"rpi5-node-runtime-probe"',
        r'name\s*=\s*"rpi5-node-runtime-probe-b"',
        r'name\s*=\s*"rpi5-node-runtime-intruder"',
        r'name\s*=\s*"virtio-net-driver"',
    ):
        if re.search(pattern, text) is None:
            fail(f"fixture is missing {pattern!r}")
    macs = MAC_DECLARATION.findall(text)
    if len(macs) != 1:
        fail(f"fixture must declare exactly one MAC, found {macs!r}")


def reserve_udp_port() -> tuple[socket.socket, int]:
    receiver = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    receiver.bind(("127.0.0.1", 0))
    return receiver, int(receiver.getsockname()[1])


def run() -> None:
    check_fixture()
    image = build_image()
    text = FIXTURE.read_text(encoding="utf-8")
    mac = MAC_DECLARATION.search(text).group(1)

    receiver, backend_port = reserve_udp_port()
    probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    probe.bind(("127.0.0.1", 0))
    qemu_port = int(probe.getsockname()[1])
    probe.close()
    peer = link_peer.Peer(listen_ports=(NODE_A_PORT, NODE_B_PORT))
    stop = threading.Event()
    thread = threading.Thread(target=link_peer.serve, args=(receiver, qemu_port, stop, peer), daemon=True)
    thread.start()
    terminal = re.compile(CHAINS[-1][1][-1] + "|" + "|".join(FAILURE_MARKERS))
    try:
        transcript = run_plane(
            image=image,
            timeout=TIMEOUT,
            terminal_condition=terminal,
            fail=fail,
            pins_path=PINS,
            additional_arguments=(
                "-netdev",
                f"socket,id=slimelink,udp=127.0.0.1:{backend_port},localaddr=127.0.0.1:{qemu_port}",
                "-device",
                f"virtio-net-device,netdev=slimelink,mac={mac}",
            ),
        )
    finally:
        stop.set()
        thread.join(timeout=2)
        receiver.close()

    match_marker_contract(transcript, CHAINS, FAILURE_MARKERS, fail)

    # Frame-level ground truth: each node's own batch, byte-exact, on its own
    # port -- independent of each node's own self-reported "verified=1".
    expected = bytearray(4 + 32)
    expected[:4] = (32).to_bytes(4, "big")
    for index in range(32):
        expected[4 + index] = index % 199
    for port in (NODE_A_PORT, NODE_B_PORT):
        observed = peer.ledger.tcp_bytes_received(port)
        if observed != bytes(expected):
            fail(f"bytes the peer received on port {port} were not the node's exact 36-byte frame (got {len(observed)} bytes)")

    # The two nodes' session capability ids must differ: served by the same
    # network-service instance, each connect mints the next id off one
    # monotonic counter, so two independent connects can never collide.
    node_a_match = re.search(CHAINS[2][1][3], transcript)
    node_b_match = re.search(CHAINS[3][1][3], transcript)
    if node_a_match is None or node_b_match is None:
        fail("could not recover both nodes' session capability ids from the transcript")
    if node_a_match.group("node_a_capability") == node_b_match.group("node_b_capability"):
        fail("both node instances were minted the same session capability id")

    if peer.ledger.count_received("tcp-syn") < 2:
        fail("fewer than two TCP handshakes reached the peer (one per node)")
    if peer.ledger.count_received("tcp-fin") < 2:
        fail("fewer than two TCP connections closed cleanly with the peer")


def main() -> None:
    run()
    print(
        "seL4 rpi5 node runtime plane check: two node instances each proved a bounded "
        "allocator, wait-set executor, TCP session, byte-exact length-prefixed batch, "
        "bounded log, and stale-capability refusal, with distinct session ids and every "
        "missing authority refused named"
    )


if __name__ == "__main__":
    main()
