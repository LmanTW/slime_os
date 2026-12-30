"""Judge for the lifetime of the virtio-net driver's payload DMA mappings.

The network service lends the driver four transmit and four receive pages and
uses them for every frame. This module holds one `sel4-io-tcp-buffers` boot to
no more root DMA mappings than those pages in each direction, however many
frames cross:

* the scripted peer's ledger holds at least `MINIMUM_FRAMES` frames each way;
* the root counts one to `TX_PAGES` device-read mappings and `RX_PAGES`
  device-write mappings, read by `root_diagnostics.judge` from the printed
  lines and the repeat counters;
* the root's reclaim of the driver's task finds no outstanding request and the
  two control mappings alone, and leaves no DMA page, mapping or request.

The frame counts come from the peer and the mapping counts and the reclaim from
the root, so the driver reports nothing the judge reads. The judge does not see
when the driver returns a mapping, only that it did before it exited. The root
does not report which page a mapping names or how many requests it began, so
the judge holds totals alone.
Standard library only.
"""

from __future__ import annotations

import dataclasses
import re

import root_diagnostics
from tcp_buffers_peer import PEER_MSS, THROUGHPUT_BYTES

# `TX_FRAMES` and `RX_FRAMES` in components/services/network-service/src/link.rs.
TX_PAGES = 4
RX_PAGES = 4
# One mapping for each of the driver's two control queues.
CONTROL_MAPPINGS = 2
# Each of the two holders sends the throughput stream in segments of at most the
# peer's MSS, and the peer acknowledges each segment with one frame.
MINIMUM_FRAMES = 2 * THROUGHPUT_BYTES // PEER_MSS
DRIVER = "virtio-net-driver"
QUOTA = re.compile(rf"^SLIME_IO quota task=(\d+) instance={DRIVER} .*$", re.M)
RECLAIM = r"^SLIME_IO reclaim task={task} (.*)$"
HELD = {"pre_requests": 0, "pre_dma_mappings": CONTROL_MAPPINGS}
LEFT = {"post_dma_pages": 0, "post_dma_mappings": 0, "post_requests": 0}


@dataclasses.dataclass(frozen=True)
class Evidence:
    """What one boot left: the serial transcript and the peer's frame counts."""

    transcript: str
    received: int
    sent: int


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def reclaims(transcript: str) -> list[dict[str, str]]:
    """The fields of each reclaim record of the driver's one task."""
    tasks = QUOTA.findall(transcript)
    require(len(tasks) == 1, f"the root admitted {len(tasks)} {DRIVER} tasks, expected exactly one")
    records = re.findall(RECLAIM.format(task=tasks[0]), transcript, re.M)
    return [dict(field.split("=", 1) for field in record.split() if "=" in field) for record in records]


def judge(evidence: Evidence) -> str:
    """Raise ValueError unless the mappings stay within the payload pages and are returned; return the pass line."""
    transcript = root_diagnostics.ANSI.sub("", evidence.transcript).replace("\r", "")
    require(evidence.received >= MINIMUM_FRAMES, f"the peer received {evidence.received} frames, fewer than {MINIMUM_FRAMES}")
    require(evidence.sent >= MINIMUM_FRAMES, f"the peer sent {evidence.sent} frames, fewer than {MINIMUM_FRAMES}")
    verdict = root_diagnostics.judge(transcript, evidence.received, evidence.sent)
    require(
        verdict.device_read <= TX_PAGES,
        f"the root made {verdict.device_read} device-read mappings for {evidence.received} frames, more than the {TX_PAGES} transmit pages",
    )
    require(
        verdict.device_write == RX_PAGES,
        f"the root made {verdict.device_write} device-write mappings for {evidence.sent} frames, not one for each of the {RX_PAGES} receive pages",
    )
    records = reclaims(transcript)
    require(len(records) == 1, f"the root reclaimed the {DRIVER} task {len(records)} times, expected exactly once")
    for name, value in HELD.items():
        require(records[0].get(name) == str(value), f"the driver exited with {name}={records[0].get(name)}, expected {value}")
    for name, value in LEFT.items():
        require(records[0].get(name) == str(value), f"the root's reclaim left {name}={records[0].get(name)}, expected {value}")
    return (
        f"[link-mapping] frames received={evidence.received} sent={evidence.sent} "
        f"mappings device_read={verdict.device_read} device_write={verdict.device_write} "
        f"driver_exit requests={records[0]['pre_requests']} mappings={records[0]['pre_dma_mappings']}"
    )


def controls(honest: Evidence) -> int:
    """Mutate `honest`, which `judge` accepted; return how many mutations it refused for the stated reason."""
    text = root_diagnostics.ANSI.sub("", honest.transcript).replace("\r", "")
    task = QUOTA.findall(text)[0]
    quota = QUOTA.search(text)[0]
    reclaim = re.search(RECLAIM.format(task=task), text, re.M)[0]
    seen = {honest.transcript, text}

    def edit(pattern: str, replacement: str, source: str = text) -> str:
        changed, count = re.subn(pattern, replacement, source, flags=re.M)
        require(count == 1, f"a link mapping control edits {count} places, expected one: {pattern}")
        return changed

    def repeats(field: str, value: int) -> str:
        return edit(rf"(^SLIME_ROOT diagnostic repeats .*\b{field}=)\d+", rf"\g<1>{value}")

    def reclaimed(field: str, value: int) -> str:
        return text.replace(reclaim, re.sub(rf"\b{field}=\d+", f"{field}={value}", reclaim))

    cases = [
        (f"the peer received {MINIMUM_FRAMES - 1} frames", dataclasses.replace(honest, received=MINIMUM_FRAMES - 1)),
        (f"the peer sent {MINIMUM_FRAMES - 1} frames", dataclasses.replace(honest, sent=MINIMUM_FRAMES - 1)),
        ("device-read mappings", repeats("io_device_read", TX_PAGES)),
        ("device-read mappings", repeats("io_device_read", honest.received - 1)),
        ("0 device-read DMA operations", edit(r"^SLIME_IO payload dma .*direction=DeviceRead\n(?:.*\n)*?SLIME_IO payload frame .*\n", "", repeats("io_device_read", 0))),
        ("device-write mappings", repeats("io_device_write", RX_PAGES)),
        ("device-write mappings", repeats("io_device_write", RX_PAGES - 2)),
        ("device-write mappings", repeats("io_device_write", honest.sent - 1)),
        (f"admitted 0 {DRIVER} tasks", text.replace(quota + "\n", "")),
        (f"admitted 2 {DRIVER} tasks", text.replace(quota, quota + "\n" + quota)),
        ("task 0 times", text.replace(reclaim + "\n", "")),
        ("task 2 times", text.replace(reclaim, reclaim + "\n" + reclaim)),
        ("exited with pre_requests=1", reclaimed("pre_requests", 1)),
        ("exited with pre_dma_mappings=3", reclaimed("pre_dma_mappings", CONTROL_MAPPINGS + 1)),
        ("left post_dma_pages=1", reclaimed("post_dma_pages", 1)),
        ("left post_dma_mappings=1", reclaimed("post_dma_mappings", 1)),
        ("left post_requests=1", reclaimed("post_requests", 1)),
    ]
    for fragment, mutated in cases:
        if isinstance(mutated, str):
            require(mutated not in seen, f"a link mapping control equals another transcript: {fragment}")
            seen.add(mutated)
            mutated = dataclasses.replace(honest, transcript=mutated)
        try:
            judge(mutated)
        except ValueError as error:
            require(fragment in str(error), f"a link mapping control was refused for another reason: expected {fragment!r}, got {error}")
            print(f"[link-mapping] refused: {error}")
            continue
        raise ValueError(f"the link mapping judge accepted corrupted evidence: {fragment}")
    return len(cases)
