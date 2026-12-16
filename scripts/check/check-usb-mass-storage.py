#!/usr/bin/env python3
"""Boot the seL4 xHCI plane twice with one QEMU USB stick, and judge its read.

The `sel4-usb-xhci` image boots twice. The SuperSpeed boot attaches a
`usb-storage` stick to physical port 3 of a controller with four USB3 ports,
and QEMU attaches it at SuperSpeed. The high-speed boot attaches it to
physical port 2 of a controller without USB3 ports, and QEMU attaches it at
high speed. Each stick holds a disk image this checker writes, of a size the
other boot does not share, and every block of it holds different bytes.

The judge compares the xHCI driver's report with three records QEMU writes
itself:

* its `usb_xhci_*`, `usb_msd_*`, `scsi_disk_*` and GIC trace events;
* the device's `pcap=` capture, which states every control and bulk transfer
  the device saw, with at most 256 bytes of each transfer's data;
* the disk image, which QEMU reads for the device.

The driver must address the stick, read its descriptors, configure its two
bulk endpoints, and send seven SCSI commands through the bulk-only
transport: INQUIRY, TEST UNIT READY, REQUEST SENSE, TEST UNIT READY,
READ CAPACITY(10), and READ(10) of the first and of the last block.

Every assertion has negative controls: corrupted manifests and, per boot,
corrupted transcripts, traces and captures. A control the judge accepts fails
the check.

`--block` and `--block-fault` judge the `sel4-usb-storage` composition, in
which the driver serves the stick to `data-volume-probe` as a read-only block
ring. Their sections below state what each boot proves.

The checker names the closure through `MASS_STORAGE_CLOSURE`, not a top-level
`CLOSURE` constant: a `CLOSURE` constant joins the devloop closure digest,
which resolves the closure on every bound target.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
from collections.abc import Callable
from dataclasses import dataclass, replace
from pathlib import Path
from typing import NoReturn

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))
import data_volume_exam  # noqa: E402
import devloop_observations  # noqa: E402
import exam_replay  # noqa: E402
import frame_store_exam  # noqa: E402
from closure_image import ClosureImageError, build as build_closure_image  # noqa: E402
from harness import GENERATION_COMPOSITIONS, load_qemu_profile, sha256_file  # noqa: E402
from qemu_monitor import PcieHost, dump_device_tree, parse_pcie_host  # noqa: E402
from sel4_plane import run_plane  # noqa: E402
from usbmon_capture import (  # noqa: E402
    DATA_KEPT,
    XFER_BULK,
    XFER_CONTROL,
    PCAP_RECORD,
    CaptureRecord,
    drop_record,
    edit_record,
    parse_capture,
    record_count,
    record_offset,
    swap_records,
)
from zutai_cli import STDLIB, binary  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
PINS = ROOT / "sel4" / "pins.toml"
MASS_STORAGE_CLOSURE = "sel4-usb-xhci"
MANIFEST = GENERATION_COMPOSITIONS / "sel4-usb-xhci.zti"
TIMEOUT = 240
DRIVER = "xhci-driver"
# The block arm: its composition, the client that reads the volume, and its target. The closure is not named
# `CLOSURE`, for the reason the module docstring gives.
BLOCK_CLOSURE = "sel4-usb-storage"
BLOCK_MANIFEST = GENERATION_COMPOSITIONS / "sel4-usb-storage.zti"
BLOCK_TARGET = "usb_storage_block_check"
PROBE = "data-volume-probe"
# INQUIRY, TEST UNIT READY, REQUEST SENSE, TEST UNIT READY and READ CAPACITY(10) precede the first read.
PRELUDE = 5
READ10 = 0x28
# The most sectors one `contracts/block/v2` request reads (`maxSectorsPerRequest`).
MAX_SECTORS = 8

DECLARED_SLOT = 3
DECLARED_ID = "1b36:000d"
XHCI_VENDOR = 0x1B36
XHCI_DEVICE = 0x000D
BAR_BYTES = 0x4000
PCI_COMMAND_MEMORY_MASTER = 0x0006
USB2_PORTS = 4
HARDWARE_KINDS = ("device", "mmioRegion", "interruptSource", "dmaAccount")
# The driver places every structure in four pages; a smaller budget cannot hold them.
DRIVER_DMA_PAGES = 4

# USB 2.0 GET_DESCRIPTOR(DEVICE) for 18 bytes, and SET_CONFIGURATION(1).
GET_DEVICE_DESCRIPTOR = bytes((0x80, 0x06, 0x00, 0x01, 0x00, 0x00, 0x12, 0x00))
SET_CONFIGURATION = bytes((0x00, 0x09, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00))
CONFIGURATION_HEADER = 9
# Endpoint 1 IN and endpoint 2 OUT: usbmon endpoints 0x81 and 0x02, xHCI device
# context indexes 3 and 4.
BULK_IN = 0x81
BULK_OUT = 0x02
BULK_IN_EPID = 3
BULK_OUT_EPID = 4
CONTROL_EPID = 1
BLOCK_BYTES = 512
BLOCK_LINE_BYTES = 128
CBW_SIGNATURE = b"USBC"
CSW_SIGNATURE = b"USBS"
CBW_BYTES = 31
CSW_BYTES = 13
# SCSI status of the first TEST UNIT READY in the trace: CHECK CONDITION.
SCSI_CHECK_CONDITION = 2
# The unit attention QEMU 11.0.1's scsi-disk reports after the device's reset:
# sense key UNIT ATTENTION, POWER ON, RESET, OR BUS DEVICE RESET OCCURRED.
SENSE = bytes.fromhex("700006000000000a00000000290000000000")
SENSE_KEY, SENSE_ASC, SENSE_ASCQ = 0x06, 0x29, 0x00
# The standard INQUIRY data of QEMU 11.0.1's scsi-disk (hw/scsi/scsi-disk.c):
# a direct-access device, SPC-3, "QEMU    ", "QEMU HARDDISK   ", "2.5+".
INQUIRY = bytes.fromhex("000005121f00001051454d552020202051454d5520484152444449534b202020322e352b")


def get_configuration(length: int) -> bytes:
    """USB 2.0 GET_DESCRIPTOR(CONFIGURATION 0) for `length` bytes, device-to-host."""
    return bytes((0x80, 0x06, 0x00, 0x02, 0x00, 0x00, length & 0xFF, length >> 8))


def disk_image(name: str, blocks: int) -> bytes:
    """A disk of `blocks` blocks: each starts with its LBA and holds bytes derived from the boot and the LBA."""
    image = bytearray()
    for lba in range(blocks):
        block = bytearray()
        counter = 0
        while len(block) < BLOCK_BYTES:
            block += hashlib.sha256(f"{name}:{lba}:{counter}".encode()).digest()
            counter += 1
        block[0:4] = lba.to_bytes(4, "little")
        image += block[:BLOCK_BYTES]
    return bytes(image)


@dataclass(frozen=True)
class Command:
    """One SCSI command the driver must send, and what the device must answer."""

    name: str
    block: bytes
    length: int
    status: int


@dataclass(frozen=True)
class Arm:
    name: str
    usb3_ports: int
    physical_port: int
    speed: int
    descriptor: bytes
    configuration: bytes
    packet: int
    blocks: int

    @property
    def ports(self) -> int:
        return self.usb3_ports + USB2_PORTS

    @property
    def xhci_port(self) -> int:
        # qemu-xhci numbers its USB3 ports first. A SuperSpeed device takes the
        # USB3 port of its physical port, any other device the USB2 port.
        return self.physical_port if self.speed == 4 else self.physical_port + self.usb3_ports

    @property
    def last_lba(self) -> int:
        return self.blocks - 1

    def commands(self) -> tuple[Command, ...]:
        last = self.last_lba.to_bytes(4, "big")
        return (
            Command("INQUIRY", bytes((0x12, 0, 0, 0, len(INQUIRY), 0)), len(INQUIRY), 0),
            Command("TEST UNIT READY", bytes(6), 0, 1),
            Command("REQUEST SENSE", bytes((0x03, 0, 0, 0, len(SENSE), 0)), len(SENSE), 0),
            Command("TEST UNIT READY", bytes(6), 0, 0),
            Command("READ CAPACITY(10)", bytes((0x25,)) + bytes(9), 8, 0),
            Command("READ(10)", bytes((0x28, 0, 0, 0, 0, 0, 0, 0, 1, 0)), BLOCK_BYTES, 0),
            Command("READ(10)", bytes((0x28, 0)) + last + bytes((0, 0, 1, 0)), BLOCK_BYTES, 0),
        )

    def controller(self) -> tuple[str, ...]:
        return ("-device", f"qemu-xhci,id=xhci,addr={DECLARED_SLOT:#x},p2={USB2_PORTS},p3={self.usb3_ports}")

    def device_arguments(self, disk: Path, capture: Path) -> tuple[str, ...]:
        return (
            "-drive",
            f"if=none,id=stick,format=raw,readonly=on,file={disk}",
            "-device",
            f"usb-storage,bus=xhci.0,port={self.physical_port},drive=stick,pcap={capture}",
        )


# Device and configuration descriptors of QEMU 11.0.1's usb-storage
# (hw/usb/dev-storage-classic.c, hw/usb/desc.c): vendor 0x46f4, product 0x0001,
# one configuration (iConfiguration 6 at SuperSpeed, 5 at high speed;
# attributes 0xc0) with interface 0 of class 8, subclass 6, protocol 0x50, and
# bulk endpoints 0x81 and 0x02. At SuperSpeed, bcdUSB is 3.00, endpoint 0 holds
# 2^9 bytes, each bulk endpoint 1024 bytes with a companion of bMaxBurst 15;
# at high speed, bcdUSB is 2.00, endpoint 0 holds 64 bytes, each bulk endpoint 512.
SUPERSPEED = Arm(
    name="superspeed",
    usb3_ports=4,
    physical_port=3,
    speed=4,
    descriptor=bytes.fromhex("1201000300000009f4460100000001020301"),
    configuration=bytes.fromhex(
        "09022c00010106c000" "090400000208065000" "07058102000400" "06300f000000" "07050202000400" "06300f000000"
    ),
    packet=1024,
    blocks=2048,
)
HIGH_SPEED = Arm(
    name="high-speed",
    usb3_ports=0,
    physical_port=2,
    speed=3,
    descriptor=bytes.fromhex("1201000200000040f4460100000001020301"),
    configuration=bytes.fromhex("09022000010105c000" "090400000208065000" "07058102000200" "07050202000200"),
    packet=512,
    blocks=777,
)
ARMS = (SUPERSPEED, HIGH_SPEED)

TRACE_EVENTS: tuple[str, ...] = (
    "usb_xhci_reset",
    "usb_xhci_run",
    "usb_xhci_stop",
    "usb_xhci_port_reset",
    "usb_xhci_slot_enable",
    "usb_xhci_slot_address",
    "usb_xhci_slot_configure",
    "usb_xhci_ep_enable",
    "usb_xhci_xfer_error",
    "usb_msd_cmd_submit",
    "usb_msd_cmd_complete",
    "scsi_disk_dma_command_READ",
    # qemu-xhci 11.0.1 declares `usb_xhci_irq_*` but never calls them; the GIC
    # traces the line instead, with the seL4 IRQ number (32 + SPI).
    "gic_set_irq",
    "gic_acknowledge_irq",
)
# The block arm also traces the disk's writes, so that their absence is observed.
BLOCK_TRACE_EVENTS: tuple[str, ...] = (*TRACE_EVENTS, "scsi_disk_dma_command_WRITE")
HEX = r"[0-9a-f]"

BIND = re.compile(
    rf"^SLIME_PCI bind function=00:0{DECLARED_SLOT}\.0 id={DECLARED_ID} bar=0 type=mem64 "
    rf"size=0x(?P<size>{HEX}+) address=0x(?P<address>{HEX}+) command=0x(?P<command>{HEX}{{4}}) "
    r"irq=(?P<irq>\d+)$",
    re.M,
)
RUNNING = re.compile(rf"^\[{DRIVER}\] controller running slots=(?P<slots>\d+) ports=(?P<ports>\d+) epoch=(?P<epoch>\d+)$", re.M)
CONNECTED = re.compile(rf"^\[{DRIVER}\] port=(?P<port>\d+) connected speed=(?P<speed>\d+)$", re.M)
ADDRESSED = re.compile(rf"^\[{DRIVER}\] slot=(?P<slot>\d+) port=(?P<port>\d+) address=(?P<address>\d+)$", re.M)
DESCRIPTOR = re.compile(
    rf"^\[{DRIVER}\] device descriptor port=(?P<port>\d+) address=(?P<address>\d+) bytes=(?P<bytes>{HEX}{{36}})$",
    re.M,
)
CONFIGURATION = re.compile(
    rf"^\[{DRIVER}\] configuration port=(?P<port>\d+) address=(?P<address>\d+) bytes=(?P<bytes>(?:{HEX}{HEX})+)$",
    re.M,
)
STORAGE = re.compile(
    rf"^\[{DRIVER}\] mass storage slot=(?P<slot>\d+) port=(?P<port>\d+) configuration=(?P<configuration>\d+) "
    rf"interface=(?P<interface>\d+) in=0x(?P<bulk_in>{HEX}{{2}}) out=0x(?P<bulk_out>{HEX}{{2}}) packet=(?P<packet>\d+)$",
    re.M,
)
INQUIRY_LINE = re.compile(rf"^\[{DRIVER}\] inquiry bytes=(?P<bytes>(?:{HEX}{HEX})+)$", re.M)
SENSE_LINE = re.compile(
    rf"^\[{DRIVER}\] sense key=0x(?P<key>{HEX}{{2}}) asc=0x(?P<asc>{HEX}{{2}}) ascq=0x(?P<ascq>{HEX}{{2}})$",
    re.M,
)
CAPACITY = re.compile(rf"^\[{DRIVER}\] capacity last_lba=(?P<last>\d+) block_bytes=(?P<block>\d+)$", re.M)
BLOCK = re.compile(rf"^\[{DRIVER}\] block lba=(?P<lba>\d+) offset=(?P<offset>\d+) bytes=(?P<bytes>(?:{HEX}{HEX})+)$", re.M)
NO_KEYBOARD = re.compile(rf"^\[{DRIVER}\] no boot keyboard ", re.M)
KEYBOARD = re.compile(rf"^\[{DRIVER}\] (?:boot keyboard|key) ", re.M)
HALTED = re.compile(rf"^\[{DRIVER}\] controller halted interrupts=(?P<interrupts>\d+)$", re.M)
COMPLETE = re.compile(rf"^\[{DRIVER}\] xhci descriptor plane complete$", re.M)
AUTHORITY = re.compile(rf"^\[{DRIVER}\] authority rings=(?P<rings>\d+) rights=(?P<rights>[a-z,]+) source=generation$", re.M)
READY = re.compile(rf"^\[{DRIVER}\] block ready capacity=(?P<capacity>\d+) device=(?P<device>\d+) ring=(?P<ring>\d+)$", re.M)
REFUSED = re.compile(rf"^\[{DRIVER}\] refused (?P<operation>[a-z]+) ring=(?P<ring>\d+) rights=(?P<rights>[a-z,]+)$", re.M)
SERVED = re.compile(rf"^\[{DRIVER}\] block served reads=(?P<reads>\d+) sectors=(?P<sectors>\d+) refused=(?P<refused>\d+)$", re.M)
SERVED_TRAFFIC = r"^(?:usb_msd_cmd_submit lun 0,|usb_msd_cmd_complete status \d+,) tag 0x(?![1-5]\b)[0-9a-f]+.*\n|^scsi_disk_dma_command_READ .*\n"
STAGED = re.compile(rf"^SLIME_GRAPH staged task=(?P<task>\d+) instance=(?P<instance>[a-z0-9-]+) executable={DRIVER} ", re.M)
PROBE_LINE = re.compile(rf"^\[{PROBE}\] (?P<text>.*)$", re.M)
FAULT = re.compile(r"^SLIME_GRAPH component fault task=(?P<task>\d+) ", re.M)
RECLAIM = re.compile(r"^SLIME_IO reclaim task=(?P<task>\d+) (?P<fields>.*)$", re.M)
HEALTHY = re.compile(r"^SLIME_GRAPH HEALTHY generation=\d+ required=\d+ live=0 completed=\d+ failed=0$", re.M)
TRACE_LINE = re.compile(r"^(?P<event>(?:usb_xhci|usb_msd|scsi_disk|gic)_\w+)(?: (?P<arguments>.*))?$")
GIC_LEVEL = re.compile(r"^irq (?P<irq>\d+) level (?P<level>[01]) cpumask 0x[0-9a-f]+ target 0x[0-9a-f]+$")
GIC_ACK = re.compile(r"^v?cpu \d+ acknowledged irq (?P<irq>\d+)$")
MSD_SUBMIT = re.compile(r"^lun 0, tag 0x(?P<tag>[0-9a-f]+), flags 0x(?P<flags>[0-9a-f]{8}), len (?P<cblen>\d+), data-len (?P<length>\d+)$")
MSD_COMPLETE = re.compile(r"^status (?P<status>\d+), tag 0x(?P<tag>[0-9a-f]+)$")
DISK_READ = re.compile(r"^Read \(sector (?P<sector>\d+), count (?P<count>\d+)\)$")

FAILURE_MARKERS: tuple[str, ...] = (
    r"SLIME_ROOT FATAL",
    r"SLIME_GRAPH FAIL",
    r"SLIME_IO FAIL",
    rf"\[{DRIVER}\] fail: ",
    r"Caught cap fault",
    r"Caught vm fault",
    r"panicked at ",
)


class Refusal(Exception):
    """The judge refused an input."""


def fail(message: str) -> NoReturn:
    raise SystemExit(f"seL4 USB mass storage check: {message}")


def refuse(message: str) -> NoReturn:
    raise Refusal(message)


# --------------------------------------------------------------------------- QEMU records


@dataclass(frozen=True)
class Boot:
    """Everything one boot leaves behind: serial text, trace text, capture bytes, and the disk."""

    transcript: str
    trace: str
    capture: bytes
    disk: bytes


@dataclass(frozen=True)
class TraceEvent:
    index: int
    event: str
    arguments: str


def parse_trace(text: str, enabled: tuple[str, ...] = TRACE_EVENTS) -> list[TraceEvent]:
    """Every line is one enabled trace event; anything else is refused."""
    events: list[TraceEvent] = []
    for index, line in enumerate(text.splitlines()):
        match = TRACE_LINE.match(line)
        if match is None or match.group("event") not in enabled:
            refuse(f"trace line {index + 1} is not an enabled trace event: {line!r}")
        events.append(TraceEvent(index, match.group("event"), (match.group("arguments") or "").strip()))
    return events


def arguments_of(pattern: re.Pattern[str], event: TraceEvent) -> re.Match[str]:
    match = pattern.match(event.arguments)
    if match is None:
        refuse(f"malformed {event.event} event: {event.arguments!r}")
    return match


# --------------------------------------------------------------------------- judges


class Tally:
    """Counts the assertions a judge made, so the record states what it checked."""

    def __init__(self) -> None:
        self.cases = 0

    def require(self, condition: bool, message: str) -> None:
        if not condition:
            refuse(message)
        self.cases += 1


def single(pattern: re.Pattern[str], transcript: str, label: str, start: int = 0) -> re.Match[str]:
    found = list(pattern.finditer(transcript, start))
    if len(found) != 1:
        refuse(f"{label}: expected one line after position {start}, found {len(found)}")
    return found[0]


def reject_failures(transcript: str) -> None:
    for marker in FAILURE_MARKERS:
        found = re.search(marker, transcript)
        if found is not None:
            refuse(f"failure marker in serial transcript: {found.group(0)!r}")


def reclaim_fields(line: re.Match[str]) -> dict[str, int]:
    return {key: int(value) for key, value in re.findall(r"(\w+)=(\d+)", line.group("fields"))}


@dataclass(frozen=True)
class Budget:
    dma_pages: int
    dma_mappings: int


def judge_manifest(manifest: dict) -> tuple[int, Budget]:
    """The driver alone holds one device, MMIO region, interrupt and DMA account, and declares the function."""
    tally = Tally()
    drivers = [instance for instance in manifest.get("instances", []) if instance.get("executable") == DRIVER]
    tally.require(len(drivers) == 1, f"the composition runs {len(drivers)} {DRIVER} instances")
    driver = drivers[0]["name"]
    hardware = [grant for grant in manifest.get("grants", []) if grant.get("capabilityKind") in HARDWARE_KINDS]
    kinds = sorted(grant["capabilityKind"] for grant in hardware)
    tally.require(kinds == sorted(HARDWARE_KINDS), f"the composition declares hardware grants {kinds}")
    tally.require(all(grant.get("target") == driver for grant in hardware), f"a hardware grant targets another instance than {driver}")
    declared = [entry for entry in manifest.get("ioResourceBudget", []) if entry.get("pciFunction") is not None]
    tally.require(len(declared) == 1, f"the composition declares {len(declared)} PCI functions")
    entry = declared[0]
    function = entry["pciFunction"]
    tally.require(entry.get("holder") == driver, f"the PCI function's budget belongs to {entry.get('holder')}")
    tally.require(
        (function.get("bus"), function.get("device"), function.get("function"), function.get("vendor"), function.get("deviceId"))
        == (0, DECLARED_SLOT, 0, XHCI_VENDOR, XHCI_DEVICE),
        f"the budget declares PCI function {function}",
    )
    tally.require(entry.get("mmioBytes") == BAR_BYTES and entry.get("irqSources") == 1, "the budget is not one BAR and one interrupt")
    budget = Budget(dma_pages=int(entry.get("dmaPages", 0)), dma_mappings=int(entry.get("dmaMappings", 0)))
    tally.require(budget.dma_pages == DRIVER_DMA_PAGES and budget.dma_mappings >= 1, f"the budget declares {budget.dma_pages} DMA pages, the driver places its structures in {DRIVER_DMA_PAGES}")
    return tally.cases, budget


@dataclass(frozen=True)
class Exchange:
    """One bulk-only transport command as the device saw it."""

    cbw: bytes
    data: CaptureRecord | None
    csw: bytes


def bulk_exchanges(records: list[CaptureRecord], address: int, commands: tuple[Command, ...]) -> list[Exchange]:
    """Split the bulk records into commands: CBW out, its completion, an optional data stage, and a CSW.

    Every record must be a bulk record of the addressed device on one of its two
    endpoints, in exactly that order, each completion with status 0.
    """
    exchanges: list[Exchange] = []
    at = 0

    def take(kind: str, epnum: int, label: str) -> CaptureRecord:
        nonlocal at
        if at >= len(records):
            refuse(f"the capture ends before the {label}")
        record = records[at]
        at += 1
        if (record.kind, record.xfer_type, record.epnum, record.devnum) != (kind, XFER_BULK, epnum, address):
            refuse(
                f"capture record {at} is {record.kind} type {record.xfer_type} endpoint {record.epnum:#x} device {record.devnum}, "
                f"expected the {label}: {kind} bulk endpoint {epnum:#x} device {address}"
            )
        if kind == "C" and record.status != 0:
            refuse(f"the {label} completed with status {record.status}")
        return record

    for number, command in enumerate(commands, start=1):
        label = f"{command.name} (tag {number})"
        cbw = take("S", BULK_OUT, f"command block wrapper of {label}")
        if cbw.length != CBW_BYTES or len(cbw.data) != CBW_BYTES:
            refuse(f"the command block wrapper of {label} is a {cbw.length}-byte transfer holding {len(cbw.data)} bytes")
        sent = take("C", BULK_OUT, f"completion of the command block wrapper of {label}")
        if sent.length != 0:
            refuse(f"the completion of the command block wrapper of {label} returns {sent.length} bytes")
        data = None
        if command.length:
            take("S", BULK_IN, f"data stage of {label}")
            data = take("C", BULK_IN, f"data completion of {label}")
        take("S", BULK_IN, f"command status wrapper of {label}")
        csw = take("C", BULK_IN, f"completion of the command status wrapper of {label}")
        exchanges.append(Exchange(cbw.data, data, csw.data))
    if at != len(records):
        refuse(f"the capture holds {len(records) - at} records after the last command status wrapper")
    return exchanges


@dataclass(frozen=True)
class Device:
    """What the descriptor stage established: the interrupt route, the slot and the address."""

    route: int
    slot: int
    address: int


def judge_descriptor_stage(arm: Arm, guest: str, host: PcieHost, tally: Tally) -> tuple[Device, re.Match[str]]:
    """The root binds the function with bus mastering; the driver addresses the stick and reads its descriptors."""
    bind = single(BIND, guest, "root binding")
    tally.require(bind.group("command") == f"{PCI_COMMAND_MEMORY_MASTER:04x}", f"the root wrote command {bind.group('command')}")
    tally.require(int(bind.group("size"), 16) == BAR_BYTES, f"BAR 0 size {bind.group('size')}")
    tally.require(int(bind.group("address"), 16) == host.mem32_base, "BAR 0 is not at the window base")
    route = host.irq(DECLARED_SLOT, 1, refuse)
    tally.require(int(bind.group("irq")) == route, f"the root routed IRQ {bind.group('irq')}, the device tree routes INTA to {route}")

    running = single(RUNNING, guest, "controller running", bind.end())
    tally.require(int(running.group("epoch")) == 1, f"the driver runs at epoch {running.group('epoch')}")
    tally.require(int(running.group("ports")) == arm.ports, f"the driver reports {running.group('ports')} ports, the controller has {arm.ports}")
    connected_lines = list(CONNECTED.finditer(guest))
    tally.require(len(connected_lines) == 1, f"the driver reports {len(connected_lines)} connected ports")
    connected = connected_lines[0]
    tally.require(connected.start() > running.end(), "a port is reported before the controller runs")
    tally.require(int(connected.group("port")) == arm.xhci_port, f"the driver reports port {connected.group('port')}, the stick is on {arm.xhci_port}")
    tally.require(int(connected.group("speed")) == arm.speed, f"the driver reports speed {connected.group('speed')}, expected {arm.speed}")
    addressed = single(ADDRESSED, guest, "addressed device", connected.end())
    slot, address = int(addressed.group("slot")), int(addressed.group("address"))
    tally.require(int(addressed.group("port")) == arm.xhci_port, "the addressed port differs from the connected port")
    described = single(DESCRIPTOR, guest, "device descriptor", addressed.end())
    tally.require(int(described.group("port")) == arm.xhci_port and int(described.group("address")) == address, "the descriptor names another device")
    tally.require(bytes.fromhex(described.group("bytes")) == arm.descriptor, f"the driver reports descriptor {described.group('bytes')}, the {arm.name} model holds {arm.descriptor.hex()}")
    configured = single(CONFIGURATION, guest, "configuration", described.end())
    tally.require(int(configured.group("port")) == arm.xhci_port and int(configured.group("address")) == address, "the configuration names another device")
    tally.require(
        bytes.fromhex(configured.group("bytes")) == arm.configuration,
        f"the driver reports configuration {configured.group('bytes')}, the {arm.name} model holds {arm.configuration.hex()}",
    )
    return Device(route, slot, address), configured


def judge_storage_stage(arm: Arm, guest: str, device: Device, configured: re.Match[str], tally: Tally) -> re.Match[str]:
    """The driver reports the bulk-only interface, the identity, the unit attention and the capacity."""
    tally.require(not NO_KEYBOARD.search(guest) and not KEYBOARD.search(guest), "the driver reports a keyboard stage for the stick")
    storage = single(STORAGE, guest, "mass storage", configured.end())
    tally.require(int(storage.group("slot")) == device.slot and int(storage.group("port")) == arm.xhci_port, "the mass storage line names another slot or port")
    tally.require(
        (int(storage.group("configuration")), int(storage.group("interface")), int(storage.group("bulk_in"), 16), int(storage.group("bulk_out"), 16))
        == (1, 0, BULK_IN, BULK_OUT),
        f"the driver reports {storage.group(0)!r}",
    )
    tally.require(int(storage.group("packet")) == arm.packet, f"the driver reports bulk packets of {storage.group('packet')}, the {arm.name} model declares {arm.packet}")
    inquiry = single(INQUIRY_LINE, guest, "inquiry", storage.end())
    tally.require(bytes.fromhex(inquiry.group("bytes")) == INQUIRY, f"the driver reports inquiry data {inquiry.group('bytes')}")
    sense = single(SENSE_LINE, guest, "sense", inquiry.end())
    tally.require(
        (int(sense.group("key"), 16), int(sense.group("asc"), 16), int(sense.group("ascq"), 16)) == (SENSE_KEY, SENSE_ASC, SENSE_ASCQ),
        f"the driver reports sense {sense.group(0)!r}",
    )
    capacity = single(CAPACITY, guest, "capacity", sense.end())
    tally.require(int(capacity.group("last")) == arm.last_lba, f"the driver reports last LBA {capacity.group('last')}, the {arm.name} disk ends at {arm.last_lba}")
    tally.require(int(capacity.group("block")) == BLOCK_BYTES, f"the driver reports blocks of {capacity.group('block')} bytes")
    return capacity


@dataclass(frozen=True)
class Run:
    """The trace's events, the controller's run and stop, and the Configure Endpoint event."""

    events: list[TraceEvent]
    run: int
    stop: int
    configure: int

    def named(self, name: str) -> list[TraceEvent]:
        return [event for event in self.events if event.event == name]


def judge_controller_trace(arm: Arm, events: list[TraceEvent], device: Device, tally: Tally) -> Run:
    """One reset, run and stop; the port reset, Enable Slot, Address Device and Configure Endpoint of the stick."""
    slot = device.slot
    resets = [event for event in events if event.event == "usb_xhci_reset"]
    tally.require(len(resets) == 2, f"the controller reset {len(resets)} times, expected the machine's and the driver's")
    runs = [event for event in events if event.event == "usb_xhci_run"]
    stops = [event for event in events if event.event == "usb_xhci_stop"]
    tally.require(len(runs) == 1 and runs[0].index > resets[1].index, "the controller did not run once after the driver's reset")
    tally.require(len(stops) == 1 and stops[0].index > runs[0].index, "the controller did not stop once after it ran")
    run, stop = runs[0].index, stops[0].index

    def named(name: str) -> list[TraceEvent]:
        return [event for event in events if event.event == name]

    for name in (
        "usb_xhci_port_reset",
        "usb_xhci_slot_enable",
        "usb_xhci_slot_address",
        "usb_xhci_slot_configure",
        "usb_xhci_ep_enable",
        "usb_msd_cmd_submit",
        "usb_msd_cmd_complete",
        "scsi_disk_dma_command_READ",
    ):
        tally.require(all(run < event.index < stop for event in named(name)), f"{name} outside the run")
    port_resets = named("usb_xhci_port_reset")
    tally.require([event.arguments for event in port_resets] == [f"port {arm.xhci_port}, warm 0"], f"port resets {[e.arguments for e in port_resets]}")
    enables = named("usb_xhci_slot_enable")
    tally.require([event.arguments for event in enables] == [f"slotid {slot}"], f"slot enables {[e.arguments for e in enables]}, the driver names slot {slot}")
    addresses = named("usb_xhci_slot_address")
    tally.require([event.arguments for event in addresses] == [f"slotid {slot}, port {arm.physical_port}"], f"address commands {[e.arguments for e in addresses]}")
    tally.require(port_resets[0].index < enables[0].index < addresses[0].index, "the port reset, Enable Slot and Address Device are out of order")
    configures = named("usb_xhci_slot_configure")
    tally.require([event.arguments for event in configures] == [f"slotid {slot}"], f"Configure Endpoint commands {[e.arguments for e in configures]}")
    tally.require(configures[0].index > addresses[0].index, "Configure Endpoint precedes Address Device")
    endpoints = named("usb_xhci_ep_enable")
    tally.require(
        [event.arguments for event in endpoints]
        == [f"slotid {slot}, epid {CONTROL_EPID}", f"slotid {slot}, epid {BULK_IN_EPID}", f"slotid {slot}, epid {BULK_OUT_EPID}"],
        f"enabled endpoints {[e.arguments for e in endpoints]}: expected endpoint 0, then bulk IN and bulk OUT alone",
    )
    tally.require(endpoints[0].index < configures[0].index < endpoints[1].index, "the bulk endpoints are not enabled by Configure Endpoint")
    tally.require(not named("usb_xhci_xfer_error"), "a transfer failed")
    return Run(events, run, stop, configures[0].index)


def judge_interrupt_line(run: Run, route: int, tally: Tally) -> None:
    """The function's INTx line at the GIC: raised, taken by the CPU, lowered."""
    line: list[str] = []
    for event in run.events:
        if not run.run < event.index < run.stop:
            continue
        if event.event == "gic_set_irq":
            level = GIC_LEVEL.match(event.arguments)
            if level is None:
                refuse(f"malformed GIC level event: {event.arguments!r}")
            if int(level.group("irq")) == route:
                line.append("raised" if level.group("level") == "1" else "lowered")
        elif event.event == "gic_acknowledge_irq":
            acknowledged = GIC_ACK.match(event.arguments)
            if acknowledged is None:
                refuse(f"malformed GIC acknowledgement: {event.arguments!r}")
            if int(acknowledged.group("irq")) == route:
                line.append("acknowledged")
    tally.require("raised" in line, f"the controller never raised IRQ {route} while running")
    first_raise = line.index("raised")
    tally.require("acknowledged" in line[first_raise:], f"the CPU never acknowledged IRQ {route} after it was raised")
    taken = first_raise + line[first_raise:].index("acknowledged")
    tally.require("lowered" in line[taken:], f"IRQ {route} was never lowered after the CPU took it")


def judge_control_transfers(arm: Arm, records: list[CaptureRecord], address: int, tally: Tally) -> int:
    """The four control transfers of the descriptor stage; returns the records they take."""
    control = [
        (GET_DEVICE_DESCRIPTOR, arm.descriptor),
        (get_configuration(CONFIGURATION_HEADER), arm.configuration[:CONFIGURATION_HEADER]),
        (get_configuration(len(arm.configuration)), arm.configuration),
        (SET_CONFIGURATION, b""),
    ]
    tally.require(len(records) >= 2 * len(control), f"the device saw {len(records)} records, fewer than its control transfers")
    for number, (setup, answer) in enumerate(control):
        request, completion = records[2 * number], records[2 * number + 1]
        label = f"control transfer {number + 1} ({setup.hex()})"
        tally.require(
            (request.kind, request.xfer_type, request.flag_setup, request.setup) == ("S", XFER_CONTROL, 0, setup),
            f"the device saw {request.kind} {request.setup.hex()} as {label}",
        )
        tally.require(
            (completion.kind, completion.xfer_type, completion.status) == ("C", XFER_CONTROL, 0),
            f"{label} completed as {completion.kind} status {completion.status}",
        )
        tally.require(request.devnum == completion.devnum == address, f"{label} went to device {request.devnum}, the driver reports {address}")
        tally.require(
            request.epnum == completion.epnum == (0x80 if answer else 0x00),
            f"{label} is on endpoints {request.epnum:#x} and {completion.epnum:#x}",
        )
        tally.require(completion.length == len(completion.data) == len(answer) and completion.data == answer, f"{label} returned {completion.data.hex()}")
    return 2 * len(control)


def judge_wrappers(commands: tuple[Command, ...], exchanges: list[Exchange], tally: Tally) -> list[bytes]:
    """Each fixed command's wrappers hold its signature, tag, length, direction, LUN 0, command and status."""
    for number, (command, exchange) in enumerate(zip(commands, exchanges, strict=True), start=1):
        label = f"{command.name} (tag {number})"
        cbw = CBW_SIGNATURE + number.to_bytes(4, "little") + command.length.to_bytes(4, "little")
        cbw += bytes((0x80 if command.length else 0x00, 0, len(command.block))) + command.block.ljust(16, b"\0")
        tally.require(exchange.cbw == cbw, f"the device received {exchange.cbw.hex()} as {label}, expected {cbw.hex()}")
        csw = CSW_SIGNATURE + number.to_bytes(4, "little") + bytes(4) + bytes((command.status,))
        tally.require(exchange.csw == csw, f"the device answered {label} with status wrapper {exchange.csw.hex()}, expected {csw.hex()}")
        if exchange.data is not None:
            tally.require(exchange.data.length == command.length, f"the data stage of {label} carried {exchange.data.length} bytes")
    return [exchange.data.data if exchange.data else b"" for exchange in exchanges]


def judge_boot(arm: Arm, boot: Boot, host: PcieHost, budget: Budget) -> int:
    tally = Tally()
    transcript = boot.transcript
    reject_failures(transcript)
    healthy = single(HEALTHY, transcript, "graph health")
    guest = transcript[: healthy.end()]
    tally.require(len(boot.disk) == arm.blocks * BLOCK_BYTES, f"the {arm.name} disk holds {len(boot.disk)} bytes")

    # ----------------------------------------------------------------- descriptor stage
    device, configured = judge_descriptor_stage(arm, guest, host, tally)
    address, route = device.address, device.route

    # ----------------------------------------------------------------- storage stage, as the driver reports it
    capacity = judge_storage_stage(arm, guest, device, configured, tally)
    lines = list(BLOCK.finditer(guest))
    expected = [(lba, offset) for lba in (0, arm.last_lba) for offset in range(0, BLOCK_BYTES, BLOCK_LINE_BYTES)]
    tally.require([(int(line.group("lba")), int(line.group("offset"))) for line in lines] == expected, f"the driver reports block lines {[(line.group('lba'), line.group('offset')) for line in lines]}")
    tally.require(lines[0].start() > capacity.end(), "a block is reported before the capacity")
    for line in lines:
        tally.require(
            len(line.group("bytes")) == 2 * BLOCK_LINE_BYTES,
            f"the block {line.group('lba')} line at offset {line.group('offset')} holds {len(line.group('bytes')) // 2} bytes, expected {BLOCK_LINE_BYTES}",
        )
    reported: dict[int, bytes] = {}
    for line in lines:
        reported[int(line.group("lba"))] = reported.get(int(line.group("lba")), b"") + bytes.fromhex(line.group("bytes"))
    for lba, data in reported.items():
        tally.require(data == boot.disk[lba * BLOCK_BYTES : (lba + 1) * BLOCK_BYTES], f"the driver reports block {lba} with bytes the disk does not hold")
    halted = single(HALTED, guest, "controller halted", lines[-1].end())
    tally.require(int(halted.group("interrupts")) >= 1, "the driver received no interrupt")
    complete = single(COMPLETE, guest, "driver completion", halted.end())
    tally.require(not FAULT.search(guest), "a component faulted")
    reclaim = single(RECLAIM, guest, "driver reclaim")
    tally.require(complete.end() <= reclaim.start(), "the reclaim precedes the driver's completion")
    fields = reclaim_fields(reclaim)
    tally.require(fields.get("pre_mmio_bytes") == BAR_BYTES and fields.get("pre_irq_sources") == 1, "the driver did not hold the BAR and the interrupt")
    tally.require(1 <= fields.get("pre_dma_pages", 0) <= budget.dma_pages, f"the driver held {fields.get('pre_dma_pages')} DMA pages")
    tally.require(1 <= fields.get("pre_dma_mappings", 0) <= budget.dma_mappings, f"the driver held {fields.get('pre_dma_mappings')} DMA mappings")
    for key in ("post_mmio_bytes", "post_mmio_mappings", "post_irq_sources", "post_dma_pages", "post_dma_mappings", "post_requests"):
        tally.require(fields.get(key) == 0, f"the exit reclaim leaves {key}={fields.get(key)}")

    # ----------------------------------------------------------------- the controller's and the device's trace
    run = judge_controller_trace(arm, parse_trace(boot.trace), device, tally)
    named = run.named

    commands = arm.commands()
    submits = named("usb_msd_cmd_submit")
    parsed = [arguments_of(MSD_SUBMIT, event) for event in submits]
    tally.require(
        [(int(m.group("tag"), 16), int(m.group("cblen")), int(m.group("length"))) for m in parsed]
        == [(number, len(command.block), command.length) for number, command in enumerate(commands, start=1)],
        f"the device received commands {[e.arguments for e in submits]}",
    )
    tally.require(run.configure < submits[0].index, "a command reached the device before Configure Endpoint")
    completes = [arguments_of(MSD_COMPLETE, event) for event in named("usb_msd_cmd_complete")]
    tally.require(
        [(int(m.group("tag"), 16), int(m.group("status"))) for m in completes]
        == [(number, SCSI_CHECK_CONDITION if command.status else 0) for number, command in enumerate(commands, start=1)],
        f"the device completed commands {[e.arguments for e in named('usb_msd_cmd_complete')]}",
    )
    reads = [arguments_of(DISK_READ, event) for event in named("scsi_disk_dma_command_READ")]
    tally.require(
        [(int(m.group("sector")), int(m.group("count"))) for m in reads] == [(0, 1), (arm.last_lba, 1)],
        f"the disk read {[e.arguments for e in named('scsi_disk_dma_command_READ')]}, expected block 0 and block {arm.last_lba}",
    )

    judge_interrupt_line(run, route, tally)

    # ----------------------------------------------------------------- the device's capture
    records = parse_capture(boot.capture, frozenset((XFER_CONTROL, XFER_BULK)), refuse)
    taken = judge_control_transfers(arm, records, address, tally)
    exchanges = bulk_exchanges(records[taken:], address, commands)
    data = judge_wrappers(commands, exchanges, tally)
    tally.require(data[0] == INQUIRY, f"the device returned inquiry data {data[0].hex()}")
    tally.require(data[2] == SENSE, f"the device returned sense data {data[2].hex()}")
    capacity_bytes = arm.last_lba.to_bytes(4, "big") + BLOCK_BYTES.to_bytes(4, "big")
    tally.require(data[4] == capacity_bytes, f"the device returned capacity {data[4].hex()}, the {arm.name} disk holds {capacity_bytes.hex()}")
    for index, lba in ((5, 0), (6, arm.last_lba)):
        start = lba * BLOCK_BYTES
        tally.require(data[index] == boot.disk[start : start + DATA_KEPT], f"the device returned block {lba} with bytes the disk does not hold")
    return tally.cases


# --------------------------------------------------------------------------- the block arm
#
# `--block` boots the `sel4-usb-storage` image twice. Each boot attaches one read-only stick that holds a
# `contracts/data-volume/v1` disk, which `data_volume_exam.encode` writes from a frame store: the exam's
# honest store at SuperSpeed and the committed frame-store fixture at high speed, so the two disks differ in
# size and content. `data-volume-probe` reads the volume through the driver's one `block/v2` ring. The
# judge holds the probe's lines against `data_volume_exam`'s expectation of the store, and the driver's
# service against QEMU's trace and the device's capture. It pins no count of reads: those follow from how
# the probe's reader walks the volume.


@dataclass(frozen=True)
class Volume:
    """One block boot's data volume: the frame store and the exam's disk image of it."""

    label: str
    store: bytes
    disk: bytes


def block_arms() -> tuple[tuple[Arm, Volume], ...]:
    """The two block boots: the exam's honest store at SuperSpeed, the committed fixture at high speed."""
    volumes = (
        Volume("corpus", data_volume_exam.corpus().store, b""),
        Volume("fixture", frame_store_exam.FIXTURE.read_bytes(), b""),
    )
    arms = []
    for base, volume in zip((SUPERSPEED, HIGH_SPEED), volumes, strict=True):
        disk = data_volume_exam.encode(volume.store)
        if len(disk) % BLOCK_BYTES:
            fail(f"the {volume.label} data volume is not a whole number of blocks")
        arm = replace(base, name=f"block-{base.name}", blocks=len(disk) // BLOCK_BYTES)
        arms.append((arm, replace(volume, disk=disk)))
    if arms[0][0].blocks == arms[1][0].blocks:
        fail("the two block boots' disks hold the same number of blocks")
    return tuple(arms)


@dataclass(frozen=True)
class BlockBudget:
    """What the block manifest declares: the driver's DMA budget and the probe's ring device."""

    dma_pages: int
    dma_mappings: int
    device: int


def judge_block_manifest(manifest: dict) -> tuple[int, BlockBudget]:
    """The driver alone holds the hardware; the probe holds one read-only ring and no hardware or I/O budget."""
    tally = Tally()
    executables = sorted(instance.get("executable") for instance in manifest.get("instances", []))
    tally.require(executables == sorted(("init", DRIVER, PROBE)), f"the composition runs {executables}")
    driver = next(instance["name"] for instance in manifest["instances"] if instance.get("executable") == DRIVER)
    probe = next(instance["name"] for instance in manifest["instances"] if instance.get("executable") == PROBE)
    hardware = [grant for grant in manifest.get("grants", []) if grant.get("capabilityKind") in HARDWARE_KINDS]
    kinds = sorted(grant["capabilityKind"] for grant in hardware)
    tally.require(kinds == sorted(HARDWARE_KINDS), f"the composition declares hardware grants {kinds}")
    tally.require(all(grant.get("target") == driver for grant in hardware), f"a hardware grant targets another instance than {driver}")
    budgets = manifest.get("ioResourceBudget", [])
    tally.require([entry.get("holder") for entry in budgets] == [driver], f"I/O budgets belong to {[entry.get('holder') for entry in budgets]}")
    entry = budgets[0]
    function = entry.get("pciFunction") or {}
    tally.require(
        (function.get("bus"), function.get("device"), function.get("function"), function.get("vendor"), function.get("deviceId"))
        == (0, DECLARED_SLOT, 0, XHCI_VENDOR, XHCI_DEVICE),
        f"the budget declares PCI function {function}",
    )
    tally.require(entry.get("mmioBytes") == BAR_BYTES and entry.get("irqSources") == 1, "the budget is not one BAR and one interrupt")
    budget_pages, budget_mappings = int(entry.get("dmaPages", 0)), int(entry.get("dmaMappings", 0))
    tally.require(
        budget_pages > DRIVER_DMA_PAGES and budget_mappings >= 2,
        f"the budget declares {budget_pages} DMA pages and {budget_mappings} mappings: no room for the client's window beside the driver's {DRIVER_DMA_PAGES} pages",
    )
    tally.require(int(entry.get("outstandingRequests", 0)) >= 1 and int(entry.get("bufferLoans", 0)) >= 2, "the budget admits no request or no loan")
    peers = [grant for grant in manifest.get("grants", []) if grant.get("capabilityKind") == "endpoint"]
    tally.require(
        [(grant.get("source"), grant.get("target")) for grant in peers] == [(probe, driver)],
        f"endpoint grants {[(grant.get('source'), grant.get('target')) for grant in peers]}, expected one from {probe} to {driver}",
    )
    rows = manifest.get("blockRingAuthority", [])
    tally.require(len(rows) == 1, f"the composition declares {len(rows)} ring authority rows")
    row = rows[0]
    tally.require(
        (row.get("holder"), row.get("ring"), row.get("rights")) == (probe, 0, ["blockRead"]),
        f"the ring authority row is {row}, expected ring 0 of {probe} with read alone",
    )
    return tally.cases, BlockBudget(budget_pages, budget_mappings, int(row.get("device", 0)))


@dataclass(frozen=True)
class Served:
    """One READ(10) the driver served, as the device's capture holds it."""

    tag: int
    lba: int
    count: int
    exchange: Exchange


def served_exchanges(records: list[CaptureRecord], address: int, first_tag: int) -> list[Exchange]:
    """The bulk records after the fixed commands: each a CBW, its completion, a data stage and a CSW."""
    if len(records) % 6:
        refuse(f"the capture holds {len(records)} records after the fixed commands, not whole served reads")
    commands = tuple(Command(f"served command {tag}", b"", 1, 0) for tag in range(first_tag, first_tag + len(records) // 6))
    return bulk_exchanges(records, address, commands)


def judge_block_boot(arm: Arm, boot: Boot, host: PcieHost, budget: BlockBudget, volume: Volume) -> int:
    tally = Tally()
    transcript = boot.transcript
    reject_failures(transcript)
    healthy = single(HEALTHY, transcript, "graph health")
    guest = transcript[: healthy.end()]
    tally.require(boot.disk == volume.disk, f"the {arm.name} disk is not the exam's image of the {volume.label} store")

    # ----------------------------------------------------------------- the driver's and the probe's lines
    device, configured = judge_descriptor_stage(arm, guest, host, tally)
    capacity = judge_storage_stage(arm, guest, device, configured, tally)
    tally.require(not BLOCK.search(guest), "the driver reports a block line while it serves a client")
    authority = single(AUTHORITY, guest, "ring authority")
    tally.require(
        (int(authority.group("rings")), authority.group("rights")) == (1, "read"),
        f"the driver reports {authority.group(0)!r}, the generation declares one read-only ring",
    )
    ready = single(READY, guest, "block ready", capacity.end())
    tally.require(authority.end() <= ready.start(), "the driver announces the ring before it reads the ring's authority")
    tally.require(int(ready.group("capacity")) == arm.blocks, f"the driver announces {ready.group('capacity')} blocks, the {volume.label} disk holds {arm.blocks}")
    tally.require(
        (int(ready.group("device")), int(ready.group("ring"))) == (budget.device, 0),
        f"the driver serves device {ready.group('device')} ring {ready.group('ring')}, the authority row names device {budget.device} ring 0",
    )
    probe = list(PROBE_LINE.finditer(guest))
    lines = [match.group("text") for match in probe]
    findings = data_volume_exam.honest_findings(lines, volume.store)
    tally.require(not findings, f"the probe's lines differ from the {volume.label} store's: {findings}")
    tally.require(probe[0].start() > ready.end(), "the probe reports the volume before the driver announces the ring")
    refused = single(REFUSED, guest, "refused request")
    tally.require(
        (refused.group("operation"), int(refused.group("ring")), refused.group("rights")) == ("write", 0, "read"),
        f"the driver reports {refused.group(0)!r}, expected the one write refused on read-only ring 0",
    )
    tally.require(probe[1].end() < refused.start() < probe[2].start(), "the driver's refusal is not between the probe's frames line and its write refusal")
    served = single(SERVED, guest, "served counts")
    tally.require(int(served.group("refused")) == 1, f"the driver counts {served.group('refused')} refused requests")
    tally.require(refused.end() < served.start() < probe[4].start(), "the driver's counts are not between its refusal and the probe's completion")
    halted = single(HALTED, guest, "controller halted", served.end())
    tally.require(int(halted.group("interrupts")) >= 1, "the driver received no interrupt")
    complete = single(COMPLETE, guest, "driver completion", halted.end())
    tally.require(not FAULT.search(guest), "a component faulted")
    reclaim = single(RECLAIM, guest, "driver reclaim")
    tally.require(complete.end() <= reclaim.start(), "the reclaim precedes the driver's completion")
    staged = single(STAGED, guest, "driver staged")
    tally.require(reclaim.group("task") == staged.group("task"), f"the reclaim names task {reclaim.group('task')}, the driver is task {staged.group('task')}")
    fields = reclaim_fields(reclaim)
    tally.require(fields.get("pre_mmio_bytes") == BAR_BYTES and fields.get("pre_irq_sources") == 1, "the driver did not hold the BAR and the interrupt")
    tally.require(DRIVER_DMA_PAGES < fields.get("pre_dma_pages", 0) <= budget.dma_pages, f"the driver held {fields.get('pre_dma_pages')} DMA pages")
    tally.require(2 <= fields.get("pre_dma_mappings", 0) <= budget.dma_mappings, f"the driver held {fields.get('pre_dma_mappings')} DMA mappings, not its own pages and the client's window")
    for key in ("pre_requests", "settled_requests", "post_mmio_bytes", "post_mmio_mappings", "post_irq_sources", "post_dma_pages", "post_dma_mappings", "post_requests"):
        tally.require(fields.get(key) == 0, f"the exit reclaim reads {key}={fields.get(key)}")

    # ----------------------------------------------------------------- the controller's and the device's trace
    run = judge_controller_trace(arm, parse_trace(boot.trace, BLOCK_TRACE_EVENTS), device, tally)
    named = run.named
    prelude = arm.commands()[:PRELUDE]
    submits = named("usb_msd_cmd_submit")
    parsed = [arguments_of(MSD_SUBMIT, event) for event in submits]
    tally.require(len(parsed) > PRELUDE, f"the device received {len(parsed)} commands, no read after the capacity")
    tally.require(
        [(int(m.group("tag"), 16), int(m.group("cblen")), int(m.group("length"))) for m in parsed[:PRELUDE]]
        == [(number, len(command.block), command.length) for number, command in enumerate(prelude, start=1)],
        f"the device received commands {[e.arguments for e in submits[:PRELUDE]]} before the first read",
    )
    tally.require(run.configure < submits[0].index, "a command reached the device before Configure Endpoint")
    for number, match in enumerate(parsed[PRELUDE:], start=PRELUDE + 1):
        length = int(match.group("length"))
        tally.require(
            (int(match.group("tag"), 16), int(match.group("flags"), 16), int(match.group("cblen"))) == (number, 0x80, 10)
            and length % BLOCK_BYTES == 0
            and BLOCK_BYTES <= length <= MAX_SECTORS * BLOCK_BYTES,
            f"the device received {submits[number - 1].arguments!r} as served command {number}",
        )
    completes = [arguments_of(MSD_COMPLETE, event) for event in named("usb_msd_cmd_complete")]
    statuses = [SCSI_CHECK_CONDITION if command.status else 0 for command in prelude] + [0] * (len(parsed) - PRELUDE)
    tally.require(
        [(int(m.group("tag"), 16), int(m.group("status"))) for m in completes] == list(enumerate(statuses, start=1)),
        f"the device completed commands {[e.arguments for e in named('usb_msd_cmd_complete')]}",
    )
    completed = named("usb_msd_cmd_complete")
    reads = named("scsi_disk_dma_command_READ")
    tally.require(len(reads) == len(parsed) - PRELUDE, f"the disk read {len(reads)} times for {len(parsed) - PRELUDE} served commands")
    disk_reads = []
    for number, read in enumerate(reads, start=PRELUDE + 1):
        tally.require(
            submits[number - 1].index < read.index < completed[number - 1].index,
            f"disk read {read.arguments!r} is not inside served command {number}",
        )
        match = arguments_of(DISK_READ, read)
        disk_reads.append((int(match.group("sector")), int(match.group("count"))))
    tally.require(not named("scsi_disk_dma_command_WRITE"), "the disk was written")
    judge_interrupt_line(run, device.route, tally)

    # ----------------------------------------------------------------- the device's capture
    records = parse_capture(boot.capture, frozenset((XFER_CONTROL, XFER_BULK)), refuse)
    taken = judge_control_transfers(arm, records, device.address, tally)
    prelude_records = sum(6 if command.length else 4 for command in prelude)
    exchanges = bulk_exchanges(records[taken : taken + prelude_records], device.address, prelude)
    data = judge_wrappers(prelude, exchanges, tally)
    tally.require(data[0] == INQUIRY, f"the device returned inquiry data {data[0].hex()}")
    tally.require(data[2] == SENSE, f"the device returned sense data {data[2].hex()}")
    capacity_bytes = arm.last_lba.to_bytes(4, "big") + BLOCK_BYTES.to_bytes(4, "big")
    tally.require(data[4] == capacity_bytes, f"the device returned capacity {data[4].hex()}, the {volume.label} disk holds {capacity_bytes.hex()}")
    served_reads: list[Served] = []
    for number, exchange in enumerate(served_exchanges(records[taken + prelude_records :], device.address, PRELUDE + 1), start=PRELUDE + 1):
        cbw = exchange.cbw
        lba, count = int.from_bytes(cbw[17:21], "big"), int.from_bytes(cbw[22:24], "big")
        wanted = CBW_SIGNATURE + number.to_bytes(4, "little") + (count * BLOCK_BYTES).to_bytes(4, "little")
        wanted += bytes((0x80, 0, 10, READ10, 0)) + lba.to_bytes(4, "big") + bytes((0,)) + count.to_bytes(2, "big") + bytes(7)
        tally.require(cbw == wanted, f"served command {number} is {cbw.hex()}, not a READ(10) of LUN 0 with its own tag and length")
        tally.require(exchange.data is not None and exchange.data.length == count * BLOCK_BYTES, f"the data stage of served command {number} carried another length")
        start = lba * BLOCK_BYTES
        kept = exchange.data.data if exchange.data else b""
        tally.require(
            len(kept) == min(count * BLOCK_BYTES, DATA_KEPT) and kept == boot.disk[start : start + len(kept)],
            f"the device returned block {lba} of served command {number} with bytes the disk does not hold",
        )
        csw = CSW_SIGNATURE + number.to_bytes(4, "little") + bytes(5)
        tally.require(exchange.csw == csw, f"the device answered served command {number} with status wrapper {exchange.csw.hex()}")
        served_reads.append(Served(number, lba, count, exchange))

    # ----------------------------------------------------------------- the three records agree
    tally.require(
        [int(m.group("length")) for m in parsed[PRELUDE:]] == [read.count * BLOCK_BYTES for read in served_reads],
        "the trace's served commands and the capture's READ(10) wrappers differ in number or length",
    )
    tally.require(
        disk_reads == [(read.lba, read.count) for read in served_reads],
        "the disk's reads and the capture's READ(10) wrappers differ in block or count",
    )
    tally.require(
        (int(served.group("reads")), int(served.group("sectors"))) == (len(served_reads), sum(read.count for read in served_reads)),
        f"the driver counts {served.group('reads')} reads of {served.group('sectors')} blocks, the capture holds {len(served_reads)} of {sum(read.count for read in served_reads)}",
    )
    return tally.cases


# --------------------------------------------------------------------------- negative controls


def edit(text: str, pattern: re.Pattern[str], change: Callable[[re.Match[str]], str], index: int = 0) -> str:
    found = list(pattern.finditer(text))
    if len(found) <= index:
        fail(f"control builder: {pattern.pattern!r} has no match {index}")
    match = found[index]
    return text[: match.start()] + change(match) + text[match.end() :]


def replace_group(match: re.Match[str], group: str, value: str) -> str:
    start, end = match.start(group) - match.start(), match.end(group) - match.start()
    return match.group(0)[:start] + value + match.group(0)[end:]


def insert_before(text: str, pattern: re.Pattern[str], line: str) -> str:
    match = pattern.search(text)
    if match is None:
        fail(f"control builder: {pattern.pattern!r} has no match")
    return text[: match.start()] + line + "\n" + text[match.start() :]


def drop_line(text: str, pattern: re.Pattern[str], index: int = 0) -> str:
    return edit(text, pattern, lambda _m: "", index)


def trace_edit(trace: str, pattern: str, replacement: str, count: int = 1) -> str:
    changed, made = re.subn(pattern, replacement, trace, count=count, flags=re.M)
    if made == 0:
        fail(f"control builder: trace pattern {pattern!r} matched nothing")
    return changed


def drop_event(trace: str, event: str, occurrence: int = 0) -> str:
    lines = trace.splitlines(keepends=True)
    found = [index for index, line in enumerate(lines) if line.startswith(event + " ") or line.rstrip("\n") == event]
    if len(found) <= occurrence:
        fail(f"control builder: trace has no occurrence {occurrence} of {event}")
    del lines[found[occurrence]]
    return "".join(lines)


def move_event(trace: str, event: str, anchor: str, occurrence: int = 0) -> str:
    """Move occurrence `occurrence` of `event` to just after the first `anchor` line."""
    lines = trace.splitlines(keepends=True)
    found = [index for index, line in enumerate(lines) if line.startswith(event + " ") or line.rstrip("\n") == event]
    if len(found) <= occurrence:
        fail(f"control builder: trace has no occurrence {occurrence} of {event}")
    moved = lines.pop(found[occurrence])
    anchors = [index for index, line in enumerate(lines) if line.startswith(anchor + " ") or line.rstrip("\n") == anchor]
    if not anchors:
        fail(f"control builder: trace has no {anchor}")
    lines.insert(anchors[0] + 1, moved)
    return "".join(lines)


def run_controls(mutations: list[tuple[str, Callable[[], object]]]) -> int:
    """Each mutation must be refused; a mutation the judge accepts fails the check."""
    labels = [label for label, _build in mutations]
    if len(labels) != len(set(labels)):
        fail("two controls share a label")
    refused = 0
    for label, attempt in mutations:
        try:
            attempt()
        except Refusal:
            refused += 1
            continue
        fail(f"negative control accepted: {label}")
    return refused


def boot_controls(arm: Arm, boot: Boot, host: PcieHost, budget: Budget) -> int:
    transcript, trace, capture = boot.transcript, boot.trace, boot.capture
    seen: set[tuple[str, str, bytes, bytes]] = {(transcript, trace, capture, boot.disk)}
    mutations: list[tuple[str, Callable[[], object]]] = []

    def judged(label: str, mutated: Boot) -> None:
        key = (mutated.transcript, mutated.trace, mutated.capture, mutated.disk)
        if key in seen:
            fail(f"control builder: {arm.name}: {label} equals the honest boot or another control")
        seen.add(key)
        mutations.append((f"{arm.name}: {label}", lambda: judge_boot(arm, mutated, host, budget)))

    def text(label: str, mutated: str) -> None:
        judged(label, Boot(mutated, trace, capture, boot.disk))

    def traced(label: str, mutated: str) -> None:
        judged(label, Boot(transcript, mutated, capture, boot.disk))

    def captured(label: str, mutated: bytes) -> None:
        judged(label, Boot(transcript, trace, mutated, boot.disk))

    route = host.irq(DECLARED_SLOT, 1, fail)
    addressed = ADDRESSED.search(transcript)
    if addressed is None:
        fail("control builder: the honest transcript has no addressed device")
    slot, address = int(addressed.group("slot")), int(addressed.group("address"))
    last = arm.last_lba
    first_bulk = 8

    # Serial transcript: the root and the descriptor stage.
    text("a driver failure marker", insert_before(transcript, HALTED, f"[{DRIVER}] fail: read failed"))
    text("no graph health line", drop_line(transcript, HEALTHY))
    judged("the disk holds another size", Boot(transcript, trace, capture, boot.disk + bytes(BLOCK_BYTES)))
    text("the root binds without bus mastering", edit(transcript, BIND, lambda m: replace_group(m, "command", "0002")))
    text("BAR 0 has another size", edit(transcript, BIND, lambda m: replace_group(m, "size", "8000")))
    text("BAR 0 is outside the window", edit(transcript, BIND, lambda m: replace_group(m, "address", f"{host.mem32_base + 0x10000:x}")))
    text("the root routes another IRQ", edit(transcript, BIND, lambda m: replace_group(m, "irq", plus(m.group("irq")))))
    text("the driver runs at epoch 2", edit(transcript, RUNNING, lambda m: replace_group(m, "epoch", "2")))
    text("the driver reports another port count", edit(transcript, RUNNING, lambda m: replace_group(m, "ports", plus(m.group("ports"), 4))))
    text("a second connected port", insert_before(transcript, ADDRESSED, f"[{DRIVER}] port={arm.xhci_port + 1} connected speed={arm.speed}"))
    text("a port before the controller runs", move_line_before(transcript, CONNECTED, RUNNING))
    text("the driver names another port", edit(transcript, CONNECTED, lambda m: replace_group(m, "port", plus(m.group("port")))))
    text("the driver names another speed", edit(transcript, CONNECTED, lambda m: replace_group(m, "speed", "3" if arm.speed == 4 else "4")))
    text("the addressed port differs", edit(transcript, ADDRESSED, lambda m: replace_group(m, "port", plus(m.group("port")))))
    text("slot 0", edit(transcript, ADDRESSED, lambda m: replace_group(m, "slot", "0")))
    text("the descriptor names another address", edit(transcript, DESCRIPTOR, lambda m: replace_group(m, "address", plus(m.group("address")))))
    text("another device descriptor", edit(transcript, DESCRIPTOR, lambda m: replace_group(m, "bytes", flip_hex(m.group("bytes"), 35))))
    text("the configuration names another port", edit(transcript, CONFIGURATION, lambda m: replace_group(m, "port", plus(m.group("port")))))
    text("another configuration", edit(transcript, CONFIGURATION, lambda m: replace_group(m, "bytes", flip_hex(m.group("bytes"), 17))))
    text("no configuration line", drop_line(transcript, CONFIGURATION))

    # Serial transcript: the storage stage.
    text("the driver reports no boot keyboard", insert_before(transcript, STORAGE, f"[{DRIVER}] no boot keyboard port={arm.xhci_port}"))
    text("the driver reports a key", insert_before(transcript, HALTED, f"[{DRIVER}] key press usage=0x04 report=0000040000000000"))
    text("no mass storage line", drop_line(transcript, STORAGE))
    text("the mass storage line names another slot", edit(transcript, STORAGE, lambda m: replace_group(m, "slot", plus(m.group("slot")))))
    text("the mass storage line names another interface", edit(transcript, STORAGE, lambda m: replace_group(m, "interface", "1")))
    text("the mass storage line names another bulk IN", edit(transcript, STORAGE, lambda m: replace_group(m, "bulk_in", "83")))
    text("the mass storage line names another packet size", edit(transcript, STORAGE, lambda m: replace_group(m, "packet", "64")))
    text("another inquiry", edit(transcript, INQUIRY_LINE, lambda m: replace_group(m, "bytes", flip_hex(m.group("bytes"), 20))))
    text("no inquiry line", drop_line(transcript, INQUIRY_LINE))
    text("another sense key", edit(transcript, SENSE_LINE, lambda m: replace_group(m, "key", "05")))
    text("another sense code", edit(transcript, SENSE_LINE, lambda m: replace_group(m, "asc", "28")))
    text("no sense line", drop_line(transcript, SENSE_LINE))
    text("the capacity before the sense", move_line_before(transcript, CAPACITY, SENSE_LINE))
    text("another last LBA", edit(transcript, CAPACITY, lambda m: replace_group(m, "last", plus(m.group("last")))))
    text("another block size", edit(transcript, CAPACITY, lambda m: replace_group(m, "block", "4096")))
    text("a block line is missing", drop_line(transcript, BLOCK, 2))
    text("a block line names another LBA", edit(transcript, BLOCK, lambda m: replace_group(m, "lba", plus(m.group("lba"))), 4))
    text("a block line names another offset", edit(transcript, BLOCK, lambda m: replace_group(m, "offset", "0"), 1))
    text("the first block reports another byte", edit(transcript, BLOCK, lambda m: replace_group(m, "bytes", flip_hex(m.group("bytes"), 10)), 0))
    text("the first block's tail reports another byte", edit(transcript, BLOCK, lambda m: replace_group(m, "bytes", flip_hex(m.group("bytes"), 255)), 3))
    text("the last block reports another byte", edit(transcript, BLOCK, lambda m: replace_group(m, "bytes", flip_hex(m.group("bytes"), 101)), 6))
    first_block = [match.group("bytes") for match in BLOCK.finditer(transcript)][:4]
    copied = transcript
    for index, value in enumerate(first_block):
        copied = edit(copied, BLOCK, lambda m, value=value: replace_group(m, "bytes", value), 4 + index)
    text("the last block reports the first block's bytes", copied)
    text("a block before the capacity", move_line_before(transcript, BLOCK, CAPACITY))
    resized = transcript
    joined = first_block[0] + first_block[1]
    for index, value in enumerate((joined[: 2 * 100], joined[2 * 100 :])):
        resized = edit(resized, BLOCK, lambda m, value=value: replace_group(m, "bytes", value), index)
    text("block lines of 100 and 156 bytes", resized)
    text("no halt line", drop_line(transcript, HALTED))
    text("no interrupt", edit(transcript, HALTED, lambda m: replace_group(m, "interrupts", "0")))
    text("no completion line", drop_line(transcript, COMPLETE))
    text("a component fault", insert_before(transcript, HEALTHY, f"SLIME_GRAPH component fault task=1 instance={DRIVER}"))
    text("no reclaim line", drop_line(transcript, RECLAIM))
    text("the reclaim before the completion", move_line_before(transcript, RECLAIM, COMPLETE))
    reclaim = RECLAIM.search(transcript)
    if reclaim is None:
        fail("control builder: the honest transcript has no reclaim line")
    reclaim_line = reclaim.group(0)
    for key, value in (
        ("pre_mmio_bytes", "0"),
        ("pre_dma_pages", "0"),
        ("pre_dma_pages", str(budget.dma_pages + 1)),
        ("pre_dma_mappings", "0"),
        ("post_mmio_bytes", str(BAR_BYTES)),
        ("post_mmio_mappings", "1"),
        ("post_irq_sources", "1"),
        ("post_dma_pages", "1"),
        ("post_dma_mappings", "1"),
        ("post_requests", "1"),
    ):
        changed = re.sub(rf"\b{key}=\d+", f"{key}={value}", reclaim_line)
        if changed == reclaim_line:
            fail(f"control builder: the reclaim line has no {key} or already holds {value}")
        text(f"reclaim {key}={value}", transcript.replace(reclaim_line, changed, 1))

    # Trace.
    traced("an unknown trace line", trace + "usb_xhci_doorbell_write off 0x0, val 0x0\n")
    traced("one controller reset", drop_event(trace, "usb_xhci_reset", 1))
    traced("a second run", duplicate_event(trace, "usb_xhci_run"))
    traced("no stop", drop_event(trace, "usb_xhci_stop"))
    traced("a port reset of another port", trace_edit(trace, rf"^usb_xhci_port_reset port {arm.xhci_port}, warm 0$", f"usb_xhci_port_reset port {arm.xhci_port + 1}, warm 0"))
    traced("a second port reset", duplicate_event(trace, "usb_xhci_port_reset"))
    traced("another enabled slot", trace_edit(trace, rf"^usb_xhci_slot_enable slotid {slot}$", f"usb_xhci_slot_enable slotid {slot + 1}"))
    traced("Address Device on another port", trace_edit(trace, rf"^usb_xhci_slot_address slotid {slot}, port {arm.physical_port}$", f"usb_xhci_slot_address slotid {slot}, port {arm.physical_port + 1}"))
    traced("Address Device before Enable Slot", move_event(trace, "usb_xhci_slot_enable", "usb_xhci_slot_address"))
    traced("no Configure Endpoint", drop_event(trace, "usb_xhci_slot_configure"))
    traced("a second Configure Endpoint", duplicate_event(trace, "usb_xhci_slot_configure"))
    traced("Configure Endpoint before Address Device", move_event(trace, "usb_xhci_slot_address", "usb_xhci_slot_configure"))
    traced("bulk IN is not enabled", drop_event(trace, "usb_xhci_ep_enable", 1))
    traced("a third endpoint is enabled", trace_edit(trace, rf"^(usb_xhci_ep_enable slotid {slot}, epid {BULK_OUT_EPID})$", rf"\1\nusb_xhci_ep_enable slotid {slot}, epid 5"))
    traced("bulk IN enabled before Configure Endpoint", reorder_configure(trace, slot))
    traced("a failed transfer", trace_edit(trace, r"^(usb_xhci_stop.*)$", r"usb_xhci_xfer_error 0x0, cc 6\n\1"))
    traced("a command outside the run", move_event(trace, "usb_xhci_stop", "usb_msd_cmd_submit"))
    traced("a malformed command submission", trace_edit(trace, r"^usb_msd_cmd_submit lun 0, tag 0x1,", "usb_msd_cmd_submit lun 1, tag 0x1,"))
    traced("the device received a command twice", trace_edit(trace, r"^(usb_msd_cmd_submit lun 0, tag 0x4, .*)$", r"\1\n\1"))
    traced("the device received another data length", trace_edit(trace, r"^(usb_msd_cmd_submit lun 0, tag 0x5, .*data-len )8$", r"\g<1>16"))
    traced("the device received no REQUEST SENSE", trace_edit(trace, r"^usb_msd_cmd_submit lun 0, tag 0x3, .*\n", ""))
    traced("a command before Configure Endpoint", move_event(trace, "usb_msd_cmd_submit", "usb_xhci_slot_address"))
    traced("the first TEST UNIT READY succeeded", trace_edit(trace, r"^usb_msd_cmd_complete status 2, tag 0x2$", "usb_msd_cmd_complete status 0, tag 0x2"))
    traced("READ CAPACITY failed", trace_edit(trace, r"^usb_msd_cmd_complete status 0, tag 0x5$", "usb_msd_cmd_complete status 2, tag 0x5"))
    traced("a malformed command completion", trace_edit(trace, r"^usb_msd_cmd_complete status 0, tag 0x1$", "usb_msd_cmd_complete status 0 tag 0x1"))
    traced("the disk read another block", trace_edit(trace, rf"^scsi_disk_dma_command_READ Read \(sector {last}, count 1\)$", f"scsi_disk_dma_command_READ Read (sector {last - 1}, count 1)"))
    traced("the disk read two blocks", trace_edit(trace, r"^scsi_disk_dma_command_READ Read \(sector 0, count 1\)$", "scsi_disk_dma_command_READ Read (sector 0, count 2)"))
    traced("the disk read the first block twice", trace_edit(trace, r"^(scsi_disk_dma_command_READ Read \(sector 0, count 1\))$", r"\1\n\1"))
    traced("a malformed disk read", trace_edit(trace, r"^scsi_disk_dma_command_READ Read \(sector 0, count 1\)$", "scsi_disk_dma_command_READ Read sector 0"))
    traced("the line is never raised", without_irq(trace, rf"^gic_set_irq irq {route} level 1 .*\n"))
    traced("the CPU never takes the line", without_irq(trace, rf"^gic_acknowledge_irq v?cpu \d+ acknowledged irq {route}\n"))
    traced("the line is never lowered", without_irq(trace, rf"^gic_set_irq irq {route} level 0 .*\n"))
    traced("a malformed GIC event", trace_edit(trace, rf"^gic_set_irq irq {route} level 1 ", f"gic_set_irq irq {route} level 2 "))
    traced("a malformed GIC acknowledgement", trace_edit(trace, rf"^gic_acknowledge_irq (v?cpu \d+) acknowledged irq {route}$", rf"gic_acknowledge_irq \1 took irq {route}"))

    # Capture. A usbmon header holds the transfer type at byte 9, the endpoint
    # at 10, the device at 11, the status at 28, the length at 32 and the setup
    # packet at 40; the data follows the 64-byte header.
    def header(offset: int, value: int) -> Callable[[bytearray, int], None]:
        def change(blob: bytearray, at: int) -> None:
            blob[at + offset] = value

        return change

    def data(index: int) -> Callable[[bytearray, int], None]:
        def change(blob: bytearray, at: int) -> None:
            blob[at + 64 + index] ^= 0x01

        return change

    starts = []
    at = first_bulk
    for command in arm.commands():
        starts.append(at)
        at += 6 if command.length else 4
    if at != record_count(capture):
        fail(f"control builder: the {arm.name} capture holds {record_count(capture)} records, expected {at}")
    captured("no pcap header", capture[:10])
    captured("a capture of headers alone", capture[:24])
    captured("a truncated capture", capture[:-5])
    captured("a capture that ends inside a record header", capture[: record_offset(capture, record_count(capture) - 1) - 8])
    captured("a record of another kind", edit_record(capture, 0, header(8, ord("E"))))
    captured("a record that disagrees on its own length", edit_record(capture, 0, header(36, 65)))
    captured("a record that keeps more bytes than its transfer", edit_record(capture, first_bulk + 3, header(32, 1)))
    captured("another link type", capture[:20] + (1).to_bytes(4, "little") + capture[24:])
    captured("an interrupt transfer", edit_record(capture, first_bulk, header(9, 1)))
    captured("the descriptor request is another request", edit_record(capture, 0, header(40 + 3, 0x02)))
    captured("the descriptor completion failed", edit_record(capture, 1, header(28, 0xFF)))
    captured("the descriptor went to another device", edit_record(capture, 0, header(11, address + 1)))
    captured("the descriptor is on endpoint 0 OUT", edit_record(capture, 1, header(10, 0x00)))
    captured("the device returned another descriptor", edit_record(capture, 1, data(17)))
    captured("the device returned another configuration header", edit_record(capture, 3, data(4)))
    captured("the device returned another configuration", edit_record(capture, 5, data(20)))
    captured("SET_CONFIGURATION of another configuration", edit_record(capture, 6, header(40 + 2, 0x02)))
    captured("SET_CONFIGURATION failed", edit_record(capture, 7, header(28, 0xFF)))
    captured("a bulk record of another device", edit_record(capture, first_bulk, header(11, address + 1)))
    captured("a bulk record on another endpoint", edit_record(capture, first_bulk, header(10, 0x03)))
    captured("a failed bulk completion", edit_record(capture, first_bulk + 1, header(28, 0xFF)))
    captured("the data stage before the command block", swap_records(capture, first_bulk, first_bulk + 2))
    captured("a missing command status wrapper", drop_record(drop_record(capture, first_bulk + 5), first_bulk + 4))
    captured("a record after the last command", capture + records_between(capture, 0, 1))
    captured("an extra command", capture + records_between(capture, first_bulk, first_bulk + 4))
    captured("the capture ends inside the last command", drop_record(capture, record_count(capture) - 1))
    captured("a command block wrapper of 32 bytes", edit_record(capture, first_bulk, header(32, CBW_BYTES + 1)))
    captured("a command block wrapper completion that returns bytes", edit_record(capture, first_bulk + 1, header(32, 1)))
    for number, (command, start) in enumerate(zip(arm.commands(), starts, strict=True), start=1):
        status = start + (5 if command.length else 3)
        captured(f"the {command.name} (tag {number}) command block holds another byte", edit_record(capture, start, data(15)))
        captured(f"the {command.name} (tag {number}) status wrapper holds another status", edit_record(capture, status, data(12)))
    captured("a command block wrapper with another tag", edit_record(capture, starts[3], data(4)))
    captured("a command block wrapper with another signature", edit_record(capture, starts[1], data(0)))
    captured("a command block wrapper of another direction", edit_record(capture, starts[4], data(12)))
    captured("a status wrapper with a residue", edit_record(capture, starts[5] + 5, data(8)))
    captured("a data stage of another length", edit_record(capture, starts[4] + 3, header(32, 9)))
    captured("the device returned another inquiry", edit_record(capture, starts[0] + 3, data(8)))
    captured("the device returned another sense", edit_record(capture, starts[2] + 3, data(12)))
    captured("the device returned another capacity", edit_record(capture, starts[4] + 3, data(3)))
    captured("the device returned another first block", edit_record(capture, starts[5] + 3, data(200)))
    captured("the device returned another last block", edit_record(capture, starts[6] + 3, data(7)))
    return run_controls(mutations)


def plus(value: str, step: int = 1) -> str:
    return str(int(value) + step)


def flip_hex(value: str, index: int) -> str:
    return value[:index] + f"{int(value[index], 16) ^ 0x1:x}" + value[index + 1 :]


def move_line_before(text: str, pattern: re.Pattern[str], anchor: re.Pattern[str]) -> str:
    """Move the first line `pattern` matches to just before the first line `anchor` matches."""
    match = pattern.search(text)
    if match is None:
        fail(f"control builder: {pattern.pattern!r} has no match")
    removed = text[: match.start()] + text[match.end() + 1 :]
    return insert_before(removed, anchor, match.group(0))


def duplicate_event(trace: str, event: str) -> str:
    lines = trace.splitlines(keepends=True)
    found = [index for index, line in enumerate(lines) if line.split(" ", 1)[0].rstrip("\n") == event]
    if not found:
        fail(f"control builder: trace has no {event}")
    lines.insert(found[0], lines[found[0]])
    return "".join(lines)


def records_between(capture: bytes, first: int, end: int) -> bytes:
    """The raw pcap bytes of records `first` up to `end`."""
    start = record_offset(capture, first) - PCAP_RECORD.size
    stop = record_offset(capture, end) - PCAP_RECORD.size
    return capture[start:stop]


def without_irq(trace: str, pattern: str) -> str:
    changed, made = re.subn(pattern, "", trace, flags=re.M)
    if made == 0:
        fail(f"control builder: the trace has no event {pattern!r}")
    return changed


def reorder_configure(trace: str, slot: int) -> str:
    """Bulk IN enabled before the Configure Endpoint that should enable it."""
    configure = f"usb_xhci_slot_configure slotid {slot}\n"
    bulk_in = f"usb_xhci_ep_enable slotid {slot}, epid {BULK_IN_EPID}\n"
    if configure + bulk_in not in trace:
        fail("control builder: Configure Endpoint is not followed by bulk IN's enable")
    return trace.replace(configure + bulk_in, bulk_in + configure, 1)


def manifest_controls(manifest: dict) -> int:
    def mutated(change: Callable[[dict], None]) -> dict:
        copy = json.loads(json.dumps(manifest))
        change(copy)
        return copy

    def declared(copy: dict) -> dict:
        return next(entry for entry in copy["ioResourceBudget"] if entry.get("pciFunction") is not None)

    def hardware(copy: dict, kind: str) -> dict:
        return next(grant for grant in copy["grants"] if grant.get("capabilityKind") == kind)

    driver = next(instance for instance in manifest["instances"] if instance.get("executable") == DRIVER)
    mutations: list[tuple[str, Callable[[], object]]] = [
        ("no driver instance", lambda: judge_manifest(mutated(lambda c: c.__setitem__("instances", [i for i in c["instances"] if i.get("executable") != DRIVER])))),
        ("a second driver instance", lambda: judge_manifest(mutated(lambda c: c["instances"].append({**driver, "name": "xhci-driver-b"})))),
        ("no DMA account grant", lambda: judge_manifest(mutated(lambda c: c["grants"].remove(hardware(c, "dmaAccount"))))),
        ("the MMIO grant targets another instance", lambda: judge_manifest(mutated(lambda c: hardware(c, "mmioRegion").__setitem__("target", "init")))),
        ("a second PCI function", lambda: judge_manifest(mutated(lambda c: c["ioResourceBudget"].append(json.loads(json.dumps(declared(c))))))),
        ("the function's budget belongs to another holder", lambda: judge_manifest(mutated(lambda c: declared(c).__setitem__("holder", "init")))),
        ("another PCI slot", lambda: judge_manifest(mutated(lambda c: declared(c)["pciFunction"].__setitem__("device", DECLARED_SLOT + 1)))),
        ("another device id", lambda: judge_manifest(mutated(lambda c: declared(c)["pciFunction"].__setitem__("deviceId", 0x000E)))),
        ("another BAR size", lambda: judge_manifest(mutated(lambda c: declared(c).__setitem__("mmioBytes", BAR_BYTES * 2)))),
        ("three DMA pages", lambda: judge_manifest(mutated(lambda c: declared(c).__setitem__("dmaPages", DRIVER_DMA_PAGES - 1)))),
    ]
    return run_controls(mutations)


def block_manifest_controls(manifest: dict) -> int:
    def mutated(change: Callable[[dict], None]) -> dict:
        copy = json.loads(json.dumps(manifest))
        change(copy)
        return copy

    def budget(copy: dict) -> dict:
        return copy["ioResourceBudget"][0]

    def hardware(copy: dict, kind: str) -> dict:
        return next(grant for grant in copy["grants"] if grant.get("capabilityKind") == kind)

    def row(copy: dict) -> dict:
        return copy["blockRingAuthority"][0]

    probe = next(instance for instance in manifest["instances"] if instance.get("executable") == PROBE)
    driver = next(instance for instance in manifest["instances"] if instance.get("executable") == DRIVER)
    changes: list[tuple[str, Callable[[dict], None]]] = [
        ("a second probe", lambda c: c["instances"].append({**probe, "name": "data-volume-probe-b"})),
        ("no probe", lambda c: c.__setitem__("instances", [i for i in c["instances"] if i.get("executable") != PROBE])),
        ("no DMA account grant", lambda c: c["grants"].remove(hardware(c, "dmaAccount"))),
        ("the interrupt grant targets the probe", lambda c: hardware(c, "interruptSource").__setitem__("target", probe["name"])),
        ("an I/O budget for the probe", lambda c: c["ioResourceBudget"].append({**json.loads(json.dumps(budget(c))), "holder": probe["name"]})),
        ("another PCI function", lambda c: budget(c)["pciFunction"].__setitem__("device", DECLARED_SLOT + 1)),
        ("another BAR size", lambda c: budget(c).__setitem__("mmioBytes", BAR_BYTES * 2)),
        ("no DMA pages for the window", lambda c: budget(c).__setitem__("dmaPages", DRIVER_DMA_PAGES)),
        ("one DMA mapping", lambda c: budget(c).__setitem__("dmaMappings", 1)),
        ("no outstanding request", lambda c: budget(c).__setitem__("outstandingRequests", 0)),
        ("one buffer loan", lambda c: budget(c).__setitem__("bufferLoans", 1)),
        ("the endpoint comes from init", lambda c: next(g for g in c["grants"] if g.get("capabilityKind") == "endpoint").__setitem__("source", "init")),
        ("the endpoint targets init", lambda c: next(g for g in c["grants"] if g.get("capabilityKind") == "endpoint").__setitem__("target", "init")),
        ("a second endpoint", lambda c: c["grants"].append(dict(next(g for g in c["grants"] if g.get("capabilityKind") == "endpoint")))),
        ("another device id", lambda c: budget(c)["pciFunction"].__setitem__("deviceId", 0x000E)),
        ("another vendor", lambda c: budget(c)["pciFunction"].__setitem__("vendor", XHCI_VENDOR + 1)),
        ("another bus", lambda c: budget(c)["pciFunction"].__setitem__("bus", 1)),
        ("another function number", lambda c: budget(c)["pciFunction"].__setitem__("function", 1)),
        ("two interrupt sources", lambda c: budget(c).__setitem__("irqSources", 2)),
        ("a second ring authority row", lambda c: c["blockRingAuthority"].append({**row(c), "ring": 1})),
        ("a writable ring", lambda c: row(c).__setitem__("rights", ["blockRead", "blockWrite"])),
        ("the ring belongs to the driver", lambda c: row(c).__setitem__("holder", driver["name"])),
        ("the probe's ring is ring 1", lambda c: row(c).__setitem__("ring", 1)),
    ]
    return run_controls([(f"block manifest: {label}", lambda change=change: judge_block_manifest(mutated(change))) for label, change in changes])


def block_boot_controls(arm: Arm, boot: Boot, host: PcieHost, budget: BlockBudget, volume: Volume) -> int:
    transcript, trace, capture = boot.transcript, boot.trace, boot.capture
    seen: set[tuple[str, str, bytes, bytes]] = {(transcript, trace, capture, boot.disk)}
    mutations: list[tuple[str, Callable[[], object]]] = []

    def judged(label: str, mutated: Boot) -> None:
        key = (mutated.transcript, mutated.trace, mutated.capture, mutated.disk)
        if key in seen:
            fail(f"control builder: {arm.name}: {label} equals the honest boot or another control")
        seen.add(key)
        mutations.append((f"{arm.name}: {label}", lambda: judge_block_boot(arm, mutated, host, budget, volume)))

    def text(label: str, mutated: str) -> None:
        judged(label, Boot(mutated, trace, capture, boot.disk))

    def traced(label: str, mutated: str) -> None:
        judged(label, Boot(transcript, mutated, capture, boot.disk))

    def captured(label: str, mutated: bytes) -> None:
        judged(label, Boot(transcript, trace, mutated, boot.disk))

    route = host.irq(DECLARED_SLOT, 1, fail)
    addressed = ADDRESSED.search(transcript)
    if addressed is None:
        fail("control builder: the honest transcript has no addressed device")
    slot, address = int(addressed.group("slot")), int(addressed.group("address"))
    probe = [match for match in PROBE_LINE.finditer(transcript)]
    if len(probe) != 5:
        fail(f"control builder: the honest transcript holds {len(probe)} probe lines")

    def probe_line(index: int) -> re.Pattern[str]:
        return re.compile("^" + re.escape(probe[index].group(0)) + "$", re.M)

    # Serial transcript: the root and the descriptor stage.
    text("a driver failure marker", insert_before(transcript, HALTED, f"[{DRIVER}] fail: read failed"))
    text("no graph health line", drop_line(transcript, HEALTHY))
    judged("the disk is not the store's image", Boot(transcript, trace, capture, boot.disk + bytes(BLOCK_BYTES)))
    text("the root binds without bus mastering", edit(transcript, BIND, lambda m: replace_group(m, "command", "0002")))
    text("BAR 0 has another size", edit(transcript, BIND, lambda m: replace_group(m, "size", "8000")))
    text("BAR 0 is outside the window", edit(transcript, BIND, lambda m: replace_group(m, "address", f"{host.mem32_base + 0x10000:x}")))
    text("the root routes another IRQ", edit(transcript, BIND, lambda m: replace_group(m, "irq", plus(m.group("irq")))))
    text("the driver runs at epoch 2", edit(transcript, RUNNING, lambda m: replace_group(m, "epoch", "2")))
    text("the driver reports another port count", edit(transcript, RUNNING, lambda m: replace_group(m, "ports", plus(m.group("ports"), 4))))
    text("a second connected port", insert_before(transcript, ADDRESSED, f"[{DRIVER}] port={arm.xhci_port + 1} connected speed={arm.speed}"))
    text("a port before the controller runs", move_line_before(transcript, CONNECTED, RUNNING))
    text("the driver names another port", edit(transcript, CONNECTED, lambda m: replace_group(m, "port", plus(m.group("port")))))
    text("the driver names another speed", edit(transcript, CONNECTED, lambda m: replace_group(m, "speed", "3" if arm.speed == 4 else "4")))
    text("the addressed port differs", edit(transcript, ADDRESSED, lambda m: replace_group(m, "port", plus(m.group("port")))))
    text("the descriptor names another address", edit(transcript, DESCRIPTOR, lambda m: replace_group(m, "address", plus(m.group("address")))))
    text("another device descriptor", edit(transcript, DESCRIPTOR, lambda m: replace_group(m, "bytes", flip_hex(m.group("bytes"), 35))))
    text("the configuration names another port", edit(transcript, CONFIGURATION, lambda m: replace_group(m, "port", plus(m.group("port")))))
    text("another configuration", edit(transcript, CONFIGURATION, lambda m: replace_group(m, "bytes", flip_hex(m.group("bytes"), 17))))

    # Serial transcript: the storage stage.
    text("the driver reports no boot keyboard", insert_before(transcript, STORAGE, f"[{DRIVER}] no boot keyboard port={arm.xhci_port}"))
    text("no mass storage line", drop_line(transcript, STORAGE))
    text("the mass storage line names another slot", edit(transcript, STORAGE, lambda m: replace_group(m, "slot", plus(m.group("slot")))))
    text("the mass storage line names another interface", edit(transcript, STORAGE, lambda m: replace_group(m, "interface", "1")))
    text("the mass storage line names another packet size", edit(transcript, STORAGE, lambda m: replace_group(m, "packet", "64")))
    text("another inquiry", edit(transcript, INQUIRY_LINE, lambda m: replace_group(m, "bytes", flip_hex(m.group("bytes"), 20))))
    text("another sense key", edit(transcript, SENSE_LINE, lambda m: replace_group(m, "key", "05")))
    text("another last LBA", edit(transcript, CAPACITY, lambda m: replace_group(m, "last", plus(m.group("last")))))
    text("another block size", edit(transcript, CAPACITY, lambda m: replace_group(m, "block", "4096")))

    # Serial transcript: the service.
    zero = "00" * BLOCK_LINE_BYTES
    text("a block line while serving", insert_before(transcript, READY, f"[{DRIVER}] block lba=0 offset=0 bytes={zero}"))
    text("no authority line", drop_line(transcript, AUTHORITY))
    text("a writable ring reported", edit(transcript, AUTHORITY, lambda m: replace_group(m, "rights", "read,write")))
    text("two rings reported", edit(transcript, AUTHORITY, lambda m: replace_group(m, "rings", "2")))
    text("the ring announced before its authority", move_line_before(transcript, AUTHORITY, PROBE_LINE))
    text("no ready line", drop_line(transcript, READY))
    text("the ready line before the capacity", move_line_before(transcript, READY, CAPACITY))
    text("another announced capacity", edit(transcript, READY, lambda m: replace_group(m, "capacity", plus(m.group("capacity")))))
    text("another served device", edit(transcript, READY, lambda m: replace_group(m, "device", plus(m.group("device")))))
    text("another served ring", edit(transcript, READY, lambda m: replace_group(m, "ring", "1")))
    text("the probe reports another volume digest", edit(transcript, probe_line(0), lambda m: m.group(0)[:-1] + flip_hex(m.group(0), len(m.group(0)) - 1)[-1]))
    text("the probe reports another frame digest", edit(transcript, probe_line(1), lambda m: m.group(0)[:-1] + flip_hex(m.group(0), len(m.group(0)) - 1)[-1]))
    text("the probe reads no volume", drop_line(transcript, probe_line(0)))
    text("the probe's write is not refused", edit(transcript, probe_line(2), lambda _m: f"[{PROBE}] write accepted"))
    text("the probe does not complete", drop_line(transcript, probe_line(4)))
    text("the probe uses more heap than its bound", edit(transcript, probe_line(3), lambda _m: f"[{PROBE}] heap used={data_volume_exam.HEAP_BOUND + 1}"))
    text("the probe's last line is not its completion", edit(transcript, probe_line(4), lambda _m: f"[{PROBE}] completed"))
    text("the volume before the ready line", move_line_before(transcript, probe_line(0), READY))
    text("no refusal line", drop_line(transcript, REFUSED))
    text("a second refusal line", insert_before(transcript, SERVED, f"[{DRIVER}] refused write ring=0 rights=read"))
    text("a flush refused instead", edit(transcript, REFUSED, lambda m: replace_group(m, "operation", "flush")))
    text("a refusal on ring 1", edit(transcript, REFUSED, lambda m: replace_group(m, "ring", "1")))
    text("a refusal on a writable ring", edit(transcript, REFUSED, lambda m: replace_group(m, "rights", "read,write")))
    text("the refusal before the frames line", move_line_before(transcript, REFUSED, probe_line(1)))
    text("the refusal after the probe's", move_line_before(transcript, probe_line(2), REFUSED))
    text("no served line", drop_line(transcript, SERVED))
    text("no refused request counted", edit(transcript, SERVED, lambda m: replace_group(m, "refused", "0")))
    text("the counts after the probe completes", move_line_before(transcript, probe_line(4), SERVED))
    text("one read more counted", edit(transcript, SERVED, lambda m: replace_group(m, "reads", plus(m.group("reads")))))
    text("one block more counted", edit(transcript, SERVED, lambda m: replace_group(m, "sectors", plus(m.group("sectors")))))
    text("no halt line", drop_line(transcript, HALTED))
    text("no interrupt", edit(transcript, HALTED, lambda m: replace_group(m, "interrupts", "0")))
    text("no completion line", drop_line(transcript, COMPLETE))
    text("a component fault", insert_before(transcript, HEALTHY, f"SLIME_GRAPH component fault task=1 instance={DRIVER}"))
    text("no reclaim line", drop_line(transcript, RECLAIM))
    text("the reclaim before the completion", move_line_before(transcript, RECLAIM, COMPLETE))
    reclaim = RECLAIM.search(transcript)
    if reclaim is None:
        fail("control builder: the honest transcript has no reclaim line")
    reclaim_line = reclaim.group(0)
    text("the driver is never staged", drop_line(transcript, STAGED))
    text("the reclaim names another task", edit(transcript, RECLAIM, lambda m: replace_group(m, "task", plus(m.group("task")))))
    for key, value in (
        ("pre_mmio_bytes", "0"),
        ("pre_irq_sources", "0"),
        ("pre_dma_pages", str(DRIVER_DMA_PAGES)),
        ("pre_dma_pages", str(budget.dma_pages + 1)),
        ("pre_dma_mappings", "1"),
        ("pre_requests", "1"),
        ("settled_requests", "1"),
        ("post_mmio_bytes", str(BAR_BYTES)),
        ("post_mmio_mappings", "1"),
        ("post_irq_sources", "1"),
        ("post_dma_pages", "1"),
        ("post_dma_mappings", "1"),
        ("post_requests", "1"),
    ):
        changed = re.sub(rf"\b{key}=\d+", f"{key}={value}", reclaim_line)
        if changed == reclaim_line:
            fail(f"control builder: the reclaim line has no {key} or already holds {value}")
        text(f"reclaim {key}={value}", transcript.replace(reclaim_line, changed, 1))

    # Trace. SERVED_TRAFFIC matches every command after the five of the storage stage, and every disk read.
    first = PRELUDE + 1
    traced("an unknown trace line", trace + "usb_xhci_doorbell_write off 0x0, val 0x0\n")
    traced("one controller reset", drop_event(trace, "usb_xhci_reset", 1))
    traced("a second run", duplicate_event(trace, "usb_xhci_run"))
    traced("no stop", drop_event(trace, "usb_xhci_stop"))
    traced("a port reset of another port", trace_edit(trace, rf"^usb_xhci_port_reset port {arm.xhci_port}, warm 0$", f"usb_xhci_port_reset port {arm.xhci_port + 1}, warm 0"))
    traced("another enabled slot", trace_edit(trace, rf"^usb_xhci_slot_enable slotid {slot}$", f"usb_xhci_slot_enable slotid {slot + 1}"))
    traced("Address Device on another port", trace_edit(trace, rf"^usb_xhci_slot_address slotid {slot}, port {arm.physical_port}$", f"usb_xhci_slot_address slotid {slot}, port {arm.physical_port + 1}"))
    traced("Address Device before Enable Slot", move_event(trace, "usb_xhci_slot_enable", "usb_xhci_slot_address"))
    traced("a second Configure Endpoint", duplicate_event(trace, "usb_xhci_slot_configure"))
    traced("Configure Endpoint before Address Device", move_event(trace, "usb_xhci_slot_address", "usb_xhci_slot_configure"))
    traced("a third endpoint is enabled", trace_edit(trace, rf"^(usb_xhci_ep_enable slotid {slot}, epid {BULK_OUT_EPID})$", rf"\1\nusb_xhci_ep_enable slotid {slot}, epid 5"))
    traced("bulk IN enabled before Configure Endpoint", reorder_configure(trace, slot))
    traced("a failed transfer", trace_edit(trace, r"^(usb_xhci_stop.*)$", r"usb_xhci_xfer_error 0x0, cc 6\n\1"))
    traced("a command outside the run", move_event(trace, "usb_xhci_stop", "usb_msd_cmd_submit"))
    traced("a malformed command submission", trace_edit(trace, r"^usb_msd_cmd_submit lun 0, tag 0x1,", "usb_msd_cmd_submit lun 1, tag 0x1,"))
    traced("no read after the capacity", trace_edit(trace, SERVED_TRAFFIC, "", count=0))
    traced("the device received another capacity length", trace_edit(trace, r"^(usb_msd_cmd_submit lun 0, tag 0x5, .*data-len )8$", r"\g<1>16"))
    traced("the device received no REQUEST SENSE", trace_edit(trace, r"^usb_msd_cmd_submit lun 0, tag 0x3, .*\n", ""))
    traced("a command before Configure Endpoint", move_event(trace, "usb_msd_cmd_submit", "usb_xhci_slot_address"))
    traced("a served command written to the device", trace_edit(trace, rf"^usb_msd_cmd_submit lun 0, tag 0x{first:x}, flags 0x00000080,", f"usb_msd_cmd_submit lun 0, tag 0x{first:x}, flags 0x00000000,"))
    traced("a served command of 12 bytes", trace_edit(trace, rf"^(usb_msd_cmd_submit lun 0, tag 0x{first:x}, flags 0x00000080, len )10,", r"\g<1>12,"))
    traced("a served command of nine blocks", trace_edit(trace, rf"^(usb_msd_cmd_submit lun 0, tag 0x{first:x}, .*data-len )\d+$", rf"\g<1>{9 * BLOCK_BYTES}"))
    traced("a served command of part of a block", trace_edit(trace, rf"^(usb_msd_cmd_submit lun 0, tag 0x{first:x}, .*data-len )\d+$", r"\g<1>100"))
    traced("a served command with another tag", trace_edit(trace, rf"^usb_msd_cmd_submit lun 0, tag 0x{first:x},", f"usb_msd_cmd_submit lun 0, tag 0x{first + 1:x},"))
    traced("the first TEST UNIT READY succeeded", trace_edit(trace, r"^usb_msd_cmd_complete status 2, tag 0x2$", "usb_msd_cmd_complete status 0, tag 0x2"))
    traced("a served command failed", trace_edit(trace, rf"^usb_msd_cmd_complete status 0, tag 0x{first:x}$", f"usb_msd_cmd_complete status 2, tag 0x{first:x}"))
    traced("a disk read is missing", drop_event(trace, "scsi_disk_dma_command_READ"))
    traced("a disk read outside its command", move_event(trace, "scsi_disk_dma_command_READ", "usb_msd_cmd_complete", 0))
    traced("a malformed disk read", trace_edit(trace, r"^scsi_disk_dma_command_READ Read \(sector (\d+), count (\d+)\)$", r"scsi_disk_dma_command_READ Read sector \1"))
    traced("the disk was written", trace_edit(trace, r"^(scsi_disk_dma_command_READ .*)$", r"\1\nscsi_disk_dma_command_WRITE Write (sector 0, count 1)"))
    traced("the disk read another block", trace_edit(trace, r"^scsi_disk_dma_command_READ Read \(sector (\d+), count (\d+)\)$", lambda m: f"scsi_disk_dma_command_READ Read (sector {int(m.group(1)) + 1}, count {m.group(2)})"))
    served_line = SERVED.search(transcript)
    if served_line is None:
        fail("control builder: the honest transcript has no served line")
    final = PRELUDE + int(served_line.group("reads"))
    traced("a disk read after the last served command", trace_edit(trace, rf"^(usb_msd_cmd_complete status 0, tag 0x{final:x})$", r"\1\nscsi_disk_dma_command_READ Read (sector 0, count 1)"))
    traced("the trace and the capture differ in a length", trace_edit(trace, rf"^(usb_msd_cmd_submit lun 0, tag 0x{first:x}, .*data-len )512$", rf"\g<1>{2 * BLOCK_BYTES}"))
    traced("the line is never raised", without_irq(trace, rf"^gic_set_irq irq {route} level 1 .*\n"))
    traced("the CPU never takes the line", without_irq(trace, rf"^gic_acknowledge_irq v?cpu \d+ acknowledged irq {route}\n"))
    traced("the line is never lowered", without_irq(trace, rf"^gic_set_irq irq {route} level 0 .*\n"))
    traced("a malformed GIC event", trace_edit(trace, rf"^gic_set_irq irq {route} level 1 ", f"gic_set_irq irq {route} level 2 "))
    traced("a malformed GIC acknowledgement", trace_edit(trace, rf"^gic_acknowledge_irq (v?cpu \d+) acknowledged irq {route}$", rf"gic_acknowledge_irq \1 took irq {route}"))

    # Capture. A usbmon header holds the transfer type at byte 9, the endpoint at 10, the device at 11, the
    # status at 28 and the length at 32, the setup packet at 40; the data follows the 64-byte header. A command
    # block wrapper holds its tag at 4, its length at 8, its flags at 12, its LUN at 13, its command length at
    # 14, and the command from 15: READ(10)'s block address at 17 and its block count at 22.
    def header(offset: int, value: int) -> Callable[[bytearray, int], None]:
        def change(blob: bytearray, at: int) -> None:
            blob[at + offset] = value

        return change

    def data(index: int, value: int | None = None) -> Callable[[bytearray, int], None]:
        def change(blob: bytearray, at: int) -> None:
            blob[at + 64 + index] = blob[at + 64 + index] ^ 0x01 if value is None else value

        return change

    def both(*changes: Callable[[bytearray, int], None]) -> Callable[[bytearray, int], None]:
        def change(blob: bytearray, at: int) -> None:
            for one in changes:
                one(blob, at)

        return change

    starts = []
    at = 8
    for command in arm.commands()[:PRELUDE]:
        starts.append(at)
        at += 6 if command.length else 4
    served = at
    if (record_count(capture) - served) % 6 or record_count(capture) <= served:
        fail(f"control builder: the {arm.name} capture holds {record_count(capture)} records, not whole reads after {served}")
    last = record_count(capture) - 6
    captured("no pcap header", capture[:10])
    captured("a capture shorter than the control transfers", capture[: record_offset(capture, 5) - PCAP_RECORD.size])
    no_reads = re.sub(r"\breads=\d+ sectors=\d+", "reads=0 sectors=0", served_line.group(0))
    judged(
        "no read reaches the device and the driver counts none",
        Boot(
            transcript.replace(served_line.group(0), no_reads, 1),
            trace_edit(trace, SERVED_TRAFFIC, "", count=0),
            capture[: record_offset(capture, served) - PCAP_RECORD.size],
            boot.disk,
        ),
    )
    captured("a truncated capture", capture[:-5])
    captured("a record of another kind", edit_record(capture, 0, header(8, ord("E"))))
    captured("an interrupt transfer", edit_record(capture, served, header(9, 1)))
    captured("a bulk record of another device", edit_record(capture, starts[0], header(11, address + 1)))
    captured("a bulk record on another endpoint", edit_record(capture, starts[0], header(10, 0x03)))
    captured("a failed bulk completion", edit_record(capture, starts[0] + 1, header(28, 0xFF)))
    captured("a command block wrapper of 32 bytes", edit_record(capture, starts[0], header(32, CBW_BYTES + 1)))
    captured("a command block wrapper completion that returns bytes", edit_record(capture, starts[0] + 1, header(32, 1)))
    captured("the descriptor request is another request", edit_record(capture, 0, header(40 + 3, 0x02)))
    captured("the descriptor completion failed", edit_record(capture, 1, header(28, 0xFF)))
    captured("the descriptor went to another device", edit_record(capture, 0, header(11, address + 1)))
    captured("the descriptor is on endpoint 0 OUT", edit_record(capture, 1, header(10, 0x00)))
    captured("the device returned another descriptor", edit_record(capture, 1, data(17)))
    captured("SET_CONFIGURATION of another configuration", edit_record(capture, 6, header(40 + 2, 0x02)))
    for number, start in enumerate(starts, start=1):
        command = arm.commands()[number - 1]
        captured(f"the {command.name} (tag {number}) command block holds another byte", edit_record(capture, start, data(15)))
        captured(f"the {command.name} (tag {number}) status wrapper holds another status", edit_record(capture, start + (5 if command.length else 3), data(12)))
    captured("a data stage of another length", edit_record(capture, starts[4] + 3, header(32, 9)))
    captured("the device returned another inquiry", edit_record(capture, starts[0] + 3, data(8)))
    captured("the device returned another sense", edit_record(capture, starts[2] + 3, data(12)))
    captured("the device returned another capacity", edit_record(capture, starts[4] + 3, data(3)))
    captured("a served read without its status wrapper", drop_record(capture, record_count(capture) - 1))
    captured("a served READ(10) becomes WRITE(10)", edit_record(capture, served, data(15, 0x2A)))
    captured("a served read of LUN 1", edit_record(capture, served, data(13, 1)))
    captured("a served read with another tag", edit_record(capture, served, data(4)))
    captured("a served read of another length", edit_record(capture, served, data(9)))
    captured("a served read toward the device", edit_record(capture, served, data(12, 0x00)))
    captured("a served read of nine blocks", edit_record(capture, served, both(data(23, 9), data(8, 0x00), data(9, 0x12))))
    captured("a served read past the disk", edit_record(capture, last, both(data(17, 0xFF), data(18, 0xFF))))
    captured("a served read's data stage of another length", edit_record(capture, served + 3, header(33, 0x04)))
    captured("a served read returns a byte the disk does not hold", edit_record(capture, served + 3, data(100)))
    captured("the last served read returns a byte the disk does not hold", edit_record(capture, last + 3, data(5)))
    captured("a served read failed", edit_record(capture, served + 5, data(12)))
    captured("a served read with a residue", edit_record(capture, served + 5, data(8)))
    captured("a served read's status wrapper with another tag", edit_record(capture, last + 5, data(4)))
    captured("the capture reads another block than the disk", edit_record(capture, served, data(20)))
    return run_controls(mutations)


# --------------------------------------------------------------------------- the fault arm
#
# `--block-fault` boots the `sel4-usb-storage` image once, at high speed, with the committed frame-store
# fixture on the stick. QEMU's `blkdebug` driver fails every read of block FAULT_SECTOR with EIO, and the
# drive reports the error to the guest. scsi-disk then completes the READ(10) that covers the block with
# CHECK CONDITION, and usb-storage ends its data stage and answers with a failed status wrapper. The judge
# reads the serial transcript, QEMU's trace and the disk: the driver serves reads, the read of the failing
# block is the last command the device receives, the controller stops once after that command's status
# wrapper, and the root ends the graph on the driver's exit status 1.

FAULT_TARGET = "usb_storage_fault_check"
# The block whose reads fail. The probe reads blocks 0, 1 and the last block before it reads from block 2.
FAULT_SECTOR = 2
FAULT_TRACE_EVENTS: tuple[str, ...] = (*BLOCK_TRACE_EVENTS, "usb_msd_send_status")
DRIVER_FAIL = re.compile(rf"^\[{DRIVER}\] fail: (?P<reason>.+)$", re.M)
COMPONENT_EXIT = re.compile(r"^SLIME_GRAPH component exit task=(?P<task>\d+) status=(?P<status>-?\d+)$", re.M)
FAULT_END = re.compile(rf"^SLIME_ROOT FATAL SLIME_GRAPH FAIL required instance {DRIVER} exit status=1$", re.M)
# The fault boot ends on the root's fatal line. These markers refuse it anywhere; before that line, the
# root's own failure markers refuse it too.
FAULT_FAILURES: tuple[str, ...] = (r"SLIME_GRAPH component fault", r"Caught cap fault", r"Caught vm fault", r"panicked at ", r"SLIME_IO FAIL")
FAULT_TERMINAL = re.compile(r"^SLIME_ROOT FATAL|" + HEALTHY.pattern + "|" + "|".join(FAULT_FAILURES[1:]), re.M)
ROOT_FAILURE = re.compile(r"SLIME_ROOT FATAL|SLIME_GRAPH FAIL")
MSD_STATUS = re.compile(r"^status (?P<status>\d+), tag 0x(?P<tag>[0-9a-f]+), len (?P<length>\d+)$")


def fault_arm() -> tuple[Arm, Volume]:
    """The fault boot: the high-speed block boot's stick and fixture volume."""
    arm, volume = block_arms()[1]
    if volume.label != "fixture" or arm.speed == 4:
        fail("the fault boot is not the high-speed fixture boot")
    if len(volume.disk) // BLOCK_BYTES <= FAULT_SECTOR:
        fail("the fixture volume does not reach the failing block")
    return replace(arm, name="fault-high-speed"), volume


def judge_fault_boot(arm: Arm, boot: Boot, host: PcieHost, budget: BlockBudget, volume: Volume) -> int:
    tally = Tally()
    transcript = boot.transcript
    for marker in FAULT_FAILURES:
        found = re.search(marker, transcript)
        tally.require(found is None, f"failure marker in serial transcript: {found.group(0) if found else ''!r}")
    end = single(FAULT_END, transcript, "the root's end of the graph")
    guest = transcript[: end.start()]
    tally.require(not ROOT_FAILURE.search(guest), "the root reports a failure before the driver's exit ends the graph")
    tally.require(boot.disk == volume.disk, f"the {arm.name} disk is not the exam's image of the {volume.label} store")

    # ----------------------------------------------------------------- the driver's lines
    device, configured = judge_descriptor_stage(arm, guest, host, tally)
    capacity = judge_storage_stage(arm, guest, device, configured, tally)
    authority = single(AUTHORITY, guest, "ring authority")
    tally.require(
        (int(authority.group("rings")), authority.group("rights")) == (1, "read"),
        f"the driver reports {authority.group(0)!r}, the generation declares one read-only ring",
    )
    ready = single(READY, guest, "block ready", capacity.end())
    tally.require(authority.end() <= ready.start(), "the driver announces the ring before it reads the ring's authority")
    tally.require(int(ready.group("capacity")) == arm.blocks, f"the driver announces {ready.group('capacity')} blocks, the {volume.label} disk holds {arm.blocks}")
    tally.require(
        (int(ready.group("device")), int(ready.group("ring"))) == (budget.device, 0),
        f"the driver serves device {ready.group('device')} ring {ready.group('ring')}, the authority row names device {budget.device} ring 0",
    )
    failed = single(DRIVER_FAIL, guest, "driver failure")
    tally.require(failed.start() > ready.end(), "the driver fails before it announces the ring")
    tally.require(not SERVED.search(guest) and not COMPLETE.search(guest), "the driver reports a served count or its completion after a failed read")
    staged = single(STAGED, guest, "driver staged")
    exits = [match for match in COMPONENT_EXIT.finditer(guest) if match.group("task") == staged.group("task")]
    tally.require([match.group("status") for match in exits] == ["1"], f"the driver's task exits {[match.group(0) for match in exits]}, not once with status 1")
    tally.require(failed.end() < exits[0].start(), "the driver's exit precedes its failure line")

    # ----------------------------------------------------------------- the controller's and the device's trace
    run = judge_controller_trace(arm, parse_trace(boot.trace, FAULT_TRACE_EVENTS), device, tally)
    named = run.named
    prelude = arm.commands()[:PRELUDE]
    submits = named("usb_msd_cmd_submit")
    parsed = [arguments_of(MSD_SUBMIT, event) for event in submits]
    tally.require(len(parsed) >= PRELUDE + 2, f"the device received {len(parsed)} commands, not a served read before the failed one")
    tally.require(
        [(int(m.group("tag"), 16), int(m.group("cblen")), int(m.group("length"))) for m in parsed[:PRELUDE]]
        == [(number, len(command.block), command.length) for number, command in enumerate(prelude, start=1)],
        f"the device received commands {[e.arguments for e in submits[:PRELUDE]]} before the first read",
    )
    tally.require(run.configure < submits[0].index, "a command reached the device before Configure Endpoint")
    for number, match in enumerate(parsed[PRELUDE:], start=PRELUDE + 1):
        length = int(match.group("length"))
        tally.require(
            (int(match.group("tag"), 16), int(match.group("flags"), 16), int(match.group("cblen"))) == (number, 0x80, 10)
            and length % BLOCK_BYTES == 0
            and BLOCK_BYTES <= length <= MAX_SECTORS * BLOCK_BYTES,
            f"the device received {submits[number - 1].arguments!r} as served command {number}",
        )
    last = len(parsed)
    statuses = [SCSI_CHECK_CONDITION if command.status else 0 for command in prelude] + [0] * (last - PRELUDE - 1) + [SCSI_CHECK_CONDITION]
    completes = [arguments_of(MSD_COMPLETE, event) for event in named("usb_msd_cmd_complete")]
    tally.require(
        [(int(m.group("tag"), 16), int(m.group("status"))) for m in completes] == list(enumerate(statuses, start=1)),
        f"the device completed commands {[e.arguments for e in named('usb_msd_cmd_complete')]}, not the last served one alone with CHECK CONDITION",
    )
    wrappers = named("usb_msd_send_status")
    sent = [arguments_of(MSD_STATUS, event) for event in wrappers]
    tally.require(
        [(int(m.group("tag"), 16), int(m.group("status")), int(m.group("length"))) for m in sent]
        == [(number, int(status != 0), CSW_BYTES) for number, status in enumerate(statuses, start=1)],
        f"the device sent status wrappers {[e.arguments for e in wrappers]}, not a failed wrapper for the last served command alone",
    )
    tally.require(run.run < wrappers[0].index and wrappers[-1].index < run.stop, "the controller does not stop after the failed command's status wrapper")
    completed = named("usb_msd_cmd_complete")
    reads = named("scsi_disk_dma_command_READ")
    tally.require(len(reads) == last - PRELUDE, f"the disk read {len(reads)} times for {last - PRELUDE} served commands")
    covering = []
    for number, read in enumerate(reads, start=PRELUDE + 1):
        tally.require(
            submits[number - 1].index < read.index < completed[number - 1].index,
            f"disk read {read.arguments!r} is not inside served command {number}",
        )
        match = arguments_of(DISK_READ, read)
        sector, count = int(match.group("sector")), int(match.group("count"))
        tally.require(count * BLOCK_BYTES == int(parsed[number - 1].group("length")), f"disk read {read.arguments!r} differs from served command {number} in length")
        covering.append(sector <= FAULT_SECTOR < sector + count)
    tally.require(covering == [False] * (last - PRELUDE - 1) + [True], f"the disk reads that cover block {FAULT_SECTOR} are {covering}, not the last served command's alone")
    tally.require(not named("scsi_disk_dma_command_WRITE"), "the disk was written")
    judge_interrupt_line(run, device.route, tally)
    return tally.cases


def first_served_fails(trace: str) -> str:
    """The honest fault trace with every served command before the failed one removed and the failed one renumbered."""
    lines = trace.splitlines(keepends=True)
    tags = [int(m.group(1), 16) for m in re.finditer(r"^usb_msd_cmd_submit lun 0, tag 0x([0-9a-f]+),", trace, re.M)]
    failed, first = tags[-1], PRELUDE + 1
    if failed <= first:
        fail("control builder: the failed command is the first served command")
    kept, inside = [], False
    for line in lines:
        tag = re.match(r"^usb_msd_(?:cmd_submit lun 0,|cmd_complete status \d+,|send_status status \d+,) tag 0x([0-9a-f]+)", line)
        if tag is not None and first <= int(tag.group(1), 16) < failed:
            inside = line.startswith("usb_msd_cmd_submit")
            continue
        if inside and line.startswith("scsi_disk_dma_command_READ"):
            continue
        kept.append(line)
    return re.sub(rf"\btag 0x{failed:x}\b", f"tag 0x{first:x}", "".join(kept))


def fault_boot_controls(arm: Arm, boot: Boot, host: PcieHost, budget: BlockBudget, volume: Volume) -> int:
    transcript, trace = boot.transcript, boot.trace
    seen: set[tuple[str, str, bytes]] = {(transcript, trace, boot.disk)}
    mutations: list[tuple[str, Callable[[], object]]] = []

    def judged(label: str, mutated: Boot) -> None:
        key = (mutated.transcript, mutated.trace, mutated.disk)
        if key in seen:
            fail(f"control builder: {arm.name}: {label} equals the honest boot or another control")
        seen.add(key)
        mutations.append((f"{arm.name}: {label}", lambda: judge_fault_boot(arm, mutated, host, budget, volume)))

    def text(label: str, mutated: str) -> None:
        judged(label, Boot(mutated, trace, b"", boot.disk))

    def traced(label: str, mutated: str) -> None:
        judged(label, Boot(transcript, mutated, b"", boot.disk))

    route = host.irq(DECLARED_SLOT, 1, fail)
    addressed = ADDRESSED.search(transcript)
    staged = STAGED.search(transcript)
    if addressed is None or staged is None:
        fail("control builder: the honest fault transcript has no addressed device or no staged driver")
    slot = int(addressed.group("slot"))
    task = staged.group("task")
    driver_exit = re.compile(rf"^SLIME_GRAPH component exit task={task} status=1$", re.M)

    # Serial transcript: the root's end, the disk, and the descriptor stage.
    text("a component fault", insert_before(transcript, FAULT_END, f"SLIME_GRAPH component fault task={task} instance={DRIVER}"))
    text("a capability fault", insert_before(transcript, FAULT_END, "Caught cap fault in send phase"))
    text("a virtual memory fault", insert_before(transcript, FAULT_END, "Caught vm fault at address 0x0"))
    text("a panic", insert_before(transcript, FAULT_END, "panicked at src/main.rs:1:1"))
    text("an I/O failure", insert_before(transcript, FAULT_END, "SLIME_IO FAIL reclaim task=1"))
    text("an earlier graph failure", insert_before(transcript, READY, "SLIME_GRAPH FAIL required instance init exit status=1"))
    text("the graph is ended twice", insert_before(transcript, FAULT_END, f"SLIME_ROOT FATAL SLIME_GRAPH FAIL required instance {DRIVER} exit status=1"))
    text("the graph ends for the probe", edit(transcript, FAULT_END, lambda m: m.group(0).replace(DRIVER, PROBE)))
    text("the graph is not ended", drop_line(transcript, FAULT_END))
    judged("the disk is not the store's image", Boot(transcript, trace, b"", boot.disk + bytes(BLOCK_BYTES)))
    text("the root binds without bus mastering", edit(transcript, BIND, lambda m: replace_group(m, "command", "0002")))
    text("BAR 0 has another size", edit(transcript, BIND, lambda m: replace_group(m, "size", "8000")))
    text("BAR 0 is outside the window", edit(transcript, BIND, lambda m: replace_group(m, "address", f"{host.mem32_base + 0x10000:x}")))
    text("the root routes another IRQ", edit(transcript, BIND, lambda m: replace_group(m, "irq", plus(m.group("irq")))))
    text("the driver runs at epoch 2", edit(transcript, RUNNING, lambda m: replace_group(m, "epoch", "2")))
    text("the driver reports another port count", edit(transcript, RUNNING, lambda m: replace_group(m, "ports", plus(m.group("ports"), 4))))
    text("a second connected port", insert_before(transcript, ADDRESSED, f"[{DRIVER}] port={arm.xhci_port + 1} connected speed={arm.speed}"))
    text("a port before the controller runs", move_line_before(transcript, CONNECTED, RUNNING))
    text("the driver names another port", edit(transcript, CONNECTED, lambda m: replace_group(m, "port", plus(m.group("port")))))
    text("the driver names another speed", edit(transcript, CONNECTED, lambda m: replace_group(m, "speed", "4")))
    text("the addressed port differs", edit(transcript, ADDRESSED, lambda m: replace_group(m, "port", plus(m.group("port")))))
    text("the descriptor names another address", edit(transcript, DESCRIPTOR, lambda m: replace_group(m, "address", plus(m.group("address")))))
    text("another device descriptor", edit(transcript, DESCRIPTOR, lambda m: replace_group(m, "bytes", flip_hex(m.group("bytes"), 35))))
    text("the configuration names another port", edit(transcript, CONFIGURATION, lambda m: replace_group(m, "port", plus(m.group("port")))))
    text("another configuration", edit(transcript, CONFIGURATION, lambda m: replace_group(m, "bytes", flip_hex(m.group("bytes"), 17))))

    # Serial transcript: the storage stage.
    text("the driver reports no boot keyboard", insert_before(transcript, STORAGE, f"[{DRIVER}] no boot keyboard port={arm.xhci_port}"))
    text("the mass storage line names another slot", edit(transcript, STORAGE, lambda m: replace_group(m, "slot", plus(m.group("slot")))))
    text("the mass storage line names another interface", edit(transcript, STORAGE, lambda m: replace_group(m, "interface", "1")))
    text("the mass storage line names another packet size", edit(transcript, STORAGE, lambda m: replace_group(m, "packet", "64")))
    text("another inquiry", edit(transcript, INQUIRY_LINE, lambda m: replace_group(m, "bytes", flip_hex(m.group("bytes"), 20))))
    text("another sense key", edit(transcript, SENSE_LINE, lambda m: replace_group(m, "key", "05")))
    text("another last LBA", edit(transcript, CAPACITY, lambda m: replace_group(m, "last", plus(m.group("last")))))
    text("another block size", edit(transcript, CAPACITY, lambda m: replace_group(m, "block", "4096")))

    # Serial transcript: the service and the failure.
    text("no authority line", drop_line(transcript, AUTHORITY))
    text("a writable ring reported", edit(transcript, AUTHORITY, lambda m: replace_group(m, "rights", "read,write")))
    text("two rings reported", edit(transcript, AUTHORITY, lambda m: replace_group(m, "rings", "2")))
    text("the ring announced before its authority", move_line_before(transcript, AUTHORITY, DRIVER_FAIL))
    text("no ready line", drop_line(transcript, READY))
    text("the ready line before the capacity", move_line_before(transcript, READY, CAPACITY))
    text("another announced capacity", edit(transcript, READY, lambda m: replace_group(m, "capacity", plus(m.group("capacity")))))
    text("another served device", edit(transcript, READY, lambda m: replace_group(m, "device", plus(m.group("device")))))
    text("another served ring", edit(transcript, READY, lambda m: replace_group(m, "ring", "1")))
    text("a second ready line", insert_before(transcript, DRIVER_FAIL, single(READY, transcript, "control builder: ready").group(0)))
    text("a second authority line", insert_before(transcript, READY, single(AUTHORITY, transcript, "control builder: authority").group(0)))
    text("the driver is staged twice", insert_before(transcript, DRIVER_FAIL, staged.group(0)))
    text("no driver failure line", drop_line(transcript, DRIVER_FAIL))
    text("a second driver failure line", insert_before(transcript, driver_exit, f"[{DRIVER}] fail: read failed"))
    text("the driver fails before the ready line", move_line_before(transcript, DRIVER_FAIL, READY))
    text("the driver reports served counts", insert_before(transcript, DRIVER_FAIL, f"[{DRIVER}] block served reads=3 sectors=3 refused=0"))
    text("the driver reports its completion", insert_before(transcript, driver_exit, f"[{DRIVER}] xhci descriptor plane complete"))
    text("the driver is never staged", drop_line(transcript, STAGED))
    text("the driver exits with status 0", edit(transcript, driver_exit, lambda m: m.group(0).replace("status=1", "status=0")))
    text("the driver exits twice", insert_before(transcript, FAULT_END, f"SLIME_GRAPH component exit task={task} status=1"))
    text("the driver exits before its failure line", move_line_before(transcript, driver_exit, DRIVER_FAIL))

    # Trace.
    first = PRELUDE + 1
    tags = [int(m.group(1), 16) for m in re.finditer(r"^usb_msd_cmd_submit lun 0, tag 0x([0-9a-f]+),", trace, re.M)]
    failed = tags[-1]
    traced("an unknown trace line", trace + "usb_xhci_doorbell_write off 0x0, val 0x0\n")
    traced("one controller reset", drop_event(trace, "usb_xhci_reset", 1))
    traced("a second run", duplicate_event(trace, "usb_xhci_run"))
    traced("the controller keeps running", drop_event(trace, "usb_xhci_stop"))
    traced("the controller stops twice", duplicate_event(trace, "usb_xhci_stop"))
    traced("a third controller reset", duplicate_event(trace, "usb_xhci_reset"))
    traced("a port reset before the run", move_event(trace, "usb_xhci_run", "usb_xhci_port_reset"))
    traced("a port reset of another port", trace_edit(trace, rf"^usb_xhci_port_reset port {arm.xhci_port}, warm 0$", f"usb_xhci_port_reset port {arm.xhci_port + 1}, warm 0"))
    traced("another enabled slot", trace_edit(trace, rf"^usb_xhci_slot_enable slotid {slot}$", f"usb_xhci_slot_enable slotid {slot + 1}"))
    traced("Address Device on another port", trace_edit(trace, rf"^usb_xhci_slot_address slotid {slot}, port {arm.physical_port}$", f"usb_xhci_slot_address slotid {slot}, port {arm.physical_port + 1}"))
    traced("Address Device before Enable Slot", move_event(trace, "usb_xhci_slot_enable", "usb_xhci_slot_address"))
    traced("a second Configure Endpoint", duplicate_event(trace, "usb_xhci_slot_configure"))
    traced("Configure Endpoint before Address Device", move_event(trace, "usb_xhci_slot_address", "usb_xhci_slot_configure"))
    traced("a third endpoint is enabled", trace_edit(trace, rf"^(usb_xhci_ep_enable slotid {slot}, epid {BULK_OUT_EPID})$", rf"\1\nusb_xhci_ep_enable slotid {slot}, epid 5"))
    traced("bulk IN enabled before Configure Endpoint", reorder_configure(trace, slot))
    traced("a failed transfer", trace_edit(trace, r"^(usb_xhci_stop.*)$", r"usb_xhci_xfer_error 0x0, cc 6\n\1"))
    traced("a command outside the run", move_event(trace, "usb_xhci_stop", "usb_msd_cmd_submit"))
    traced("a malformed command submission", trace_edit(trace, r"^usb_msd_cmd_submit lun 0, tag 0x1,", "usb_msd_cmd_submit lun 1, tag 0x1,"))
    traced("the device received another capacity length", trace_edit(trace, r"^(usb_msd_cmd_submit lun 0, tag 0x5, .*data-len )8$", r"\g<1>16"))
    traced("a command before Configure Endpoint", move_event(trace, "usb_msd_cmd_submit", "usb_xhci_slot_address"))
    traced("a served command written to the device", trace_edit(trace, rf"^usb_msd_cmd_submit lun 0, tag 0x{first:x}, flags 0x00000080,", f"usb_msd_cmd_submit lun 0, tag 0x{first:x}, flags 0x00000000,"))
    traced("a served command of 12 bytes", trace_edit(trace, rf"^(usb_msd_cmd_submit lun 0, tag 0x{first:x}, flags 0x00000080, len )10,", r"\g<1>12,"))
    traced("a served command of nine blocks", trace_edit(trace, rf"^(usb_msd_cmd_submit lun 0, tag 0x{first:x}, .*data-len )\d+$", rf"\g<1>{9 * BLOCK_BYTES}"))
    traced("a served command of part of a block", trace_edit(trace, rf"^(usb_msd_cmd_submit lun 0, tag 0x{first:x}, .*data-len )\d+$", r"\g<1>100"))
    traced("a served command with another tag", trace_edit(trace, rf"^usb_msd_cmd_submit lun 0, tag 0x{first:x},", f"usb_msd_cmd_submit lun 0, tag 0x{first + 1:x},"))
    traced("no served read before the failed one", first_served_fails(trace))
    traced("the first TEST UNIT READY succeeded", trace_edit(trace, r"^usb_msd_cmd_complete status 2, tag 0x2$", "usb_msd_cmd_complete status 0, tag 0x2"))
    traced("an earlier served command failed", trace_edit(trace, rf"^usb_msd_cmd_complete status 0, tag 0x{first:x}$", f"usb_msd_cmd_complete status 2, tag 0x{first:x}"))
    traced("the failed command succeeded", trace_edit(trace, rf"^usb_msd_cmd_complete status 2, tag 0x{failed:x}$", f"usb_msd_cmd_complete status 0, tag 0x{failed:x}"))
    traced("the failed command's wrapper reports success", trace_edit(trace, rf"^usb_msd_send_status status 1, tag 0x{failed:x},", f"usb_msd_send_status status 0, tag 0x{failed:x},"))
    traced("an earlier served wrapper reports failure", trace_edit(trace, rf"^usb_msd_send_status status 0, tag 0x{first:x},", f"usb_msd_send_status status 1, tag 0x{first:x},"))
    traced("a status wrapper of another length", trace_edit(trace, rf"^(usb_msd_send_status status 1, tag 0x{failed:x}, len )13$", r"\g<1>31"))
    traced("a malformed status wrapper event", trace_edit(trace, rf"^usb_msd_send_status status 1, tag 0x{failed:x}, len 13$", f"usb_msd_send_status status 1 tag 0x{failed:x}"))
    traced("no status wrapper for the failed command", trace_edit(trace, rf"^usb_msd_send_status status 1, tag 0x{failed:x}, .*\n", ""))
    traced(
        "the controller stops before the failed command's status wrapper",
        trace_edit(
            trace_edit(trace, r"^usb_xhci_stop.*\n", ""),
            rf"^(usb_msd_cmd_complete status 2, tag 0x{failed:x})$",
            r"\1\nusb_xhci_stop",
        ),
    )
    traced(
        "a command after the failed one",
        trace_edit(
            trace,
            r"^(usb_xhci_stop.*)$",
            f"usb_msd_cmd_submit lun 0, tag 0x{failed + 1:x}, flags 0x00000080, len 10, data-len 512\n"
            "scsi_disk_dma_command_READ Read (sector 0, count 1)\n"
            f"usb_msd_cmd_complete status 0, tag 0x{failed + 1:x}\n"
            f"usb_msd_send_status status 0, tag 0x{failed + 1:x}, len 13\n"
            r"\1",
        ),
    )
    traced("a disk read is missing", drop_event(trace, "scsi_disk_dma_command_READ"))
    traced("a disk read outside its command", move_event(trace, "scsi_disk_dma_command_READ", "usb_msd_cmd_complete", 0))
    traced("a malformed disk read", trace_edit(trace, r"^scsi_disk_dma_command_READ Read \(sector (\d+), count (\d+)\)$", r"scsi_disk_dma_command_READ Read sector \1"))
    traced(
        "a second disk read inside the failed command",
        trace_edit(trace, rf"^(usb_msd_cmd_complete status 2, tag 0x{failed:x})$", r"scsi_disk_dma_command_READ Read (sector 0, count 1)\n\1"),
    )
    traced("a disk read of another count", trace_edit(trace, r"^scsi_disk_dma_command_READ Read \(sector 0, count 1\)$", "scsi_disk_dma_command_READ Read (sector 0, count 2)"))
    traced("an earlier read covers the failing block", trace_edit(trace, r"^scsi_disk_dma_command_READ Read \(sector 0, count 1\)$", f"scsi_disk_dma_command_READ Read (sector {FAULT_SECTOR}, count 1)"))
    traced("the failed read does not cover the failing block", trace_edit(trace, rf"^scsi_disk_dma_command_READ Read \(sector {FAULT_SECTOR}, count (\d+)\)$", rf"scsi_disk_dma_command_READ Read (sector {FAULT_SECTOR + 8}, count \1)"))
    traced("the disk was written", trace_edit(trace, r"^(scsi_disk_dma_command_READ .*)$", r"\1\nscsi_disk_dma_command_WRITE Write (sector 0, count 1)"))
    traced("the line is never raised", without_irq(trace, rf"^gic_set_irq irq {route} level 1 .*\n"))
    traced("the CPU never takes the line", without_irq(trace, rf"^gic_acknowledge_irq v?cpu \d+ acknowledged irq {route}\n"))
    traced("the line is never lowered", without_irq(trace, rf"^gic_set_irq irq {route} level 0 .*\n"))
    traced("a malformed GIC event", trace_edit(trace, rf"^gic_set_irq irq {route} level 1 ", f"gic_set_irq irq {route} level 2 "))
    traced("a malformed GIC acknowledgement", trace_edit(trace, rf"^gic_acknowledge_irq (v?cpu \d+) acknowledged irq {route}$", rf"gic_acknowledge_irq \1 took irq {route}"))
    return run_controls(mutations)


# --------------------------------------------------------------------------- boots


def read_manifest(manifest: Path = MANIFEST, closure: str = MASS_STORAGE_CLOSURE) -> dict:
    if not manifest.is_file():
        fail(f"{manifest.relative_to(ROOT)} does not exist; the {closure} composition has not landed")
    environment = dict(os.environ)
    environment["ZUTAI_STDLIB_ROOT"] = str(STDLIB)
    decoded = subprocess.run(
        [str(binary()), "json", str(manifest)],
        cwd=ROOT,
        env=environment,
        check=False,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    if decoded.returncode:
        fail(f"cannot decode {manifest.relative_to(ROOT)}: {decoded.stderr.strip()}")
    try:
        return json.loads(decoded.stdout)
    except json.JSONDecodeError as error:
        fail(f"cannot parse decoded {manifest.relative_to(ROOT)}: {error}")


def build_image(closure: str = MASS_STORAGE_CLOSURE) -> Path:
    try:
        built = build_closure_image(closure)
    except ClosureImageError as error:
        fail(str(error))
    if sha256_file(built.image, fail) != built.digest():
        fail(f"{built.image} changed after it was built")
    return built.image


def boot(image: Path, arm: Arm, disk: bytes | None = None, enabled: tuple[str, ...] = TRACE_EVENTS) -> Boot:
    with tempfile.TemporaryDirectory(prefix=f"slime-usb-storage-{arm.name}-") as directory:
        trace_path = Path(directory) / "trace.log"
        capture_path = Path(directory) / "device.pcap"
        disk_path = Path(directory) / "disk.img"
        disk = disk_image(arm.name, arm.blocks) if disk is None else disk
        disk_path.write_bytes(disk)
        tracing: list[str] = []
        for event in enabled:
            tracing += ["-trace", event]
        terminal = re.compile(HEALTHY.pattern + "|" + "|".join(FAILURE_MARKERS), re.M)
        transcript = run_plane(
            image=image,
            timeout=TIMEOUT,
            terminal_condition=terminal,
            fail=fail,
            pins_path=PINS,
            additional_arguments=(*arm.controller(), *arm.device_arguments(disk_path, capture_path), *tracing, "-D", str(trace_path)),
        )
        if not trace_path.is_file() or not capture_path.is_file():
            fail(f"the {arm.name} boot left no trace or no device capture")
        if disk_path.read_bytes() != disk:
            fail(f"the {arm.name} boot changed its read-only disk")
        return Boot(transcript, trace_path.read_text(), capture_path.read_bytes(), disk)


def fault_boot(image: Path, arm: Arm, disk: bytes) -> Boot:
    """Boot with QEMU's blkdebug driver failing every read of FAULT_SECTOR, reported to the guest."""
    with tempfile.TemporaryDirectory(prefix=f"slime-usb-storage-{arm.name}-") as directory:
        trace_path = Path(directory) / "trace.log"
        disk_path = Path(directory) / "disk.img"
        rules = Path(directory) / "blkdebug.conf"
        disk_path.write_bytes(disk)
        rules.write_text(f'[inject-error]\nevent = "read_aio"\niotype = "read"\nsector = "{FAULT_SECTOR}"\nerrno = "5"\n')
        tracing: list[str] = []
        for event in FAULT_TRACE_EVENTS:
            tracing += ["-trace", event]
        stick = (
            "-drive",
            f"if=none,id=stick,format=raw,readonly=on,rerror=report,file=blkdebug:{rules}:{disk_path}",
            "-device",
            f"usb-storage,bus=xhci.0,port={arm.physical_port},drive=stick",
        )
        transcript = run_plane(
            image=image,
            timeout=TIMEOUT,
            terminal_condition=FAULT_TERMINAL,
            fail=fail,
            pins_path=PINS,
            additional_arguments=(*arm.controller(), *stick, *tracing, "-D", str(trace_path)),
        )
        if not trace_path.is_file():
            fail(f"the {arm.name} boot left no trace")
        if disk_path.read_bytes() != disk:
            fail(f"the {arm.name} boot changed its read-only disk")
        return Boot(transcript, trace_path.read_text(), b"", disk)


def fault_files(manifest: dict, dts: str, arm: Arm, volume: Volume, result: Boot) -> dict[str, bytes]:
    """Every input the fault judge reads, by its path in a replay bundle."""
    return {
        "manifest.json": json.dumps(manifest, sort_keys=True).encode(),
        "device-tree.dts": dts.encode(),
        f"{arm.name}/transcript.txt": result.transcript.encode(),
        f"{arm.name}/trace.log": result.trace.encode(),
        f"{arm.name}/disk.img": result.disk,
        f"{arm.name}/{volume.label}.store": volume.store,
    }


def judge_fault(manifest: dict, host: PcieHost, arm: Arm, volume: Volume, result: Boot) -> tuple[int, int]:
    """Judge the fault boot, then run its controls; returns the cases and the refused controls."""
    try:
        _, budget = judge_block_manifest(manifest)
        cases = judge_fault_boot(arm, result, host, budget, volume)
    except Refusal as error:
        fail(str(error))
    return cases, fault_boot_controls(arm, result, host, budget, volume)


def main_fault(arguments: argparse.Namespace) -> None:
    arm, volume = fault_arm()
    if arguments.replay is not None:
        try:
            files = exam_replay.load(arguments.replay, FAULT_TARGET)
        except exam_replay.ReplayError as error:
            fail(str(error))
        if files.get(f"{arm.name}/{volume.label}.store") != volume.store:
            fail(f"the bundle's {volume.label} store differs from the exam's")
        result = Boot(files[f"{arm.name}/transcript.txt"].decode(), files[f"{arm.name}/trace.log"].decode(), b"", files[f"{arm.name}/disk.img"])
        cases, refused = judge_fault(json.loads(files["manifest.json"]), parse_pcie_host(files["device-tree.dts"].decode(), fail), arm, volume, result)
        print(f"seL4 USB fault check (replayed {arguments.replay}): cases={cases} controls-refused={refused}")
        return
    profile = load_qemu_profile(fail, PINS)
    dts = dump_device_tree(profile, fail)
    manifest = read_manifest(BLOCK_MANIFEST, BLOCK_CLOSURE)
    image = build_image(BLOCK_CLOSURE)
    result = fault_boot(image, arm, volume.disk)
    if arguments.save is not None:
        try:
            exam_replay.save(arguments.save, FAULT_TARGET, fault_files(manifest, dts, arm, volume, result))
        except exam_replay.ReplayError as error:
            fail(str(error))
    cases, refused = judge_fault(manifest, parse_pcie_host(dts, fail), arm, volume, result)
    devloop_observations.record(casesObserved=cases, negativeControlsRefused=refused)
    print(
        "seL4 USB fault check: the xHCI driver served reads of the fixture volume at high speed until the stick failed "
        f"block {FAULT_SECTOR}, and the controller stopped after that command's failed status wrapper; "
        f"cases={cases} controls-refused={refused}"
    )


def block_files(manifest: dict, dts: str, boots: list[tuple[Arm, Volume, Boot]]) -> dict[str, bytes]:
    """Every input the block judge reads, by its path in a replay bundle."""
    files = {"manifest.json": json.dumps(manifest, sort_keys=True).encode(), "device-tree.dts": dts.encode()}
    for arm, volume, result in boots:
        files[f"{arm.name}/transcript.txt"] = result.transcript.encode()
        files[f"{arm.name}/trace.log"] = result.trace.encode()
        files[f"{arm.name}/device.pcap"] = result.capture
        files[f"{arm.name}/disk.img"] = result.disk
        files[f"{arm.name}/{volume.label}.store"] = volume.store
    return files


def block_inputs(files: dict[str, bytes]) -> tuple[dict, str, list[tuple[Arm, Volume, Boot]]]:
    """The manifest, the device tree and the boots a bundle saved; each volume must be the one the exam names."""
    boots = []
    for arm, volume in block_arms():
        saved = files.get(f"{arm.name}/{volume.label}.store")
        if saved != volume.store:
            fail(f"the bundle's {volume.label} store differs from the exam's")
        result = Boot(
            files[f"{arm.name}/transcript.txt"].decode(),
            files[f"{arm.name}/trace.log"].decode(),
            files[f"{arm.name}/device.pcap"],
            files[f"{arm.name}/disk.img"],
        )
        boots.append((arm, volume, result))
    return json.loads(files["manifest.json"]), files["device-tree.dts"].decode(), boots


def judge_block(manifest: dict, host: PcieHost, boots: list[tuple[Arm, Volume, Boot]]) -> tuple[int, int]:
    """Judge the block arm, then run its controls; returns the cases and the refused controls."""
    try:
        cases, budget = judge_block_manifest(manifest)
        for arm, volume, result in boots:
            cases += judge_block_boot(arm, result, host, budget, volume)
    except Refusal as error:
        fail(str(error))
    refused = block_manifest_controls(manifest)
    for arm, volume, result in boots:
        refused += block_boot_controls(arm, result, host, budget, volume)
    return cases, refused


def main_block(arguments: argparse.Namespace) -> None:
    if arguments.replay is not None:
        try:
            files = exam_replay.load(arguments.replay, BLOCK_TARGET)
        except exam_replay.ReplayError as error:
            fail(str(error))
        manifest, dts, boots = block_inputs(files)
        cases, refused = judge_block(manifest, parse_pcie_host(dts, fail), boots)
        print(f"seL4 USB block check (replayed {arguments.replay}): cases={cases} controls-refused={refused}")
        return
    profile = load_qemu_profile(fail, PINS)
    dts = dump_device_tree(profile, fail)
    manifest = read_manifest(BLOCK_MANIFEST, BLOCK_CLOSURE)
    image = build_image(BLOCK_CLOSURE)
    boots = [(arm, volume, boot(image, arm, volume.disk, BLOCK_TRACE_EVENTS)) for arm, volume in block_arms()]
    if arguments.save is not None:
        try:
            exam_replay.save(arguments.save, BLOCK_TARGET, block_files(manifest, dts, boots))
        except exam_replay.ReplayError as error:
            fail(str(error))
    cases, refused = judge_block(manifest, parse_pcie_host(dts, fail), boots)
    devloop_observations.record(casesObserved=cases, negativeControlsRefused=refused)
    print(
        "seL4 USB block check: an unchanged data-volume probe read a hash-pinned volume through the xHCI driver's read-only "
        "block ring at SuperSpeed and at high speed, and every read equals the device's capture, the disk's trace and the disk; "
        f"cases={cases} controls-refused={refused}"
    )


def main() -> None:
    parser = argparse.ArgumentParser(description="Boot and check the seL4 xHCI driver's read of one USB mass storage device")
    parser.add_argument("--block", action="store_true", help="judge the driver serving the stick as a read-only block ring")
    parser.add_argument("--block-fault", action="store_true", help="judge the driver's stop after the stick fails a served read")
    parser.add_argument("--save", type=Path, help="with --block or --block-fault: save every input the judge reads into this new directory")
    parser.add_argument("--replay", type=Path, help="with --block or --block-fault: judge a saved bundle; builds and boots nothing")
    arguments = parser.parse_args()
    if Path.cwd().resolve() != ROOT:
        fail(f"run from repository root: {ROOT}")
    if arguments.block and arguments.block_fault:
        fail("--block and --block-fault exclude each other")
    if (arguments.save or arguments.replay) and not (arguments.block or arguments.block_fault):
        fail("--save and --replay apply to --block and --block-fault alone")
    if arguments.save and arguments.replay:
        fail("--save and --replay exclude each other")
    if arguments.block:
        main_block(arguments)
        return
    if arguments.block_fault:
        main_fault(arguments)
        return
    profile = load_qemu_profile(fail, PINS)
    host = parse_pcie_host(dump_device_tree(profile, fail), fail)
    manifest = read_manifest()
    image = build_image()
    boots = [(arm, boot(image, arm)) for arm in ARMS]
    try:
        cases, budget = judge_manifest(manifest)
        for arm, result in boots:
            cases += judge_boot(arm, result, host, budget)
    except Refusal as error:
        fail(str(error))
    refused = manifest_controls(manifest)
    for arm, result in boots:
        refused += boot_controls(arm, result, host, budget)
    devloop_observations.record(casesObserved=cases, negativeControlsRefused=refused)
    print(
        "seL4 USB mass storage check: a userspace xHCI driver read one QEMU stick at SuperSpeed and at high speed "
        "through the bulk-only transport, and its identity, capacity and blocks equal the device's and the disk's; "
        f"cases={cases} controls-refused={refused}"
    )


if __name__ == "__main__":
    main()
