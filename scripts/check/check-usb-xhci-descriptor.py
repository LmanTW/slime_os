#!/usr/bin/env python3
"""xHCI gate: a userspace driver reads one USB device's descriptors and one boot keyboard's reports under QEMU.

The judge trusts no line the guest prints about the controller or the device.
Three records come from QEMU itself:

* QEMU's trace events, written with `-D`, state what the controller
  executed (resets, run and stop, port reset, Enable Slot, Address Device,
  endpoint 0 kicks and the transfer result) and what the interrupt controller
  saw: every level change of the function's INTx line and every
  acknowledgement by the CPU;
* the device's `pcap=` capture states every control transfer the device saw
  and the bytes it returned;
* the QEMU monitor, after the guest finishes, reads the PCI command register
  and the xHCI capability, operational, port and interrupter registers.

The judge pins the device and configuration descriptors of each attached
QEMU device model from the pinned QEMU 11.0.1 source. Three boots of one image
run with different devices on different root ports, so a driver that prints
a constant fails one of them:

* the keyboard arm attaches a full-speed `usb-kbd` to physical port 2 and
  sends the key `a`;
* the tablet arm attaches a high-speed `usb-tablet` to physical port 4, which
  has no boot keyboard interface;
* the high-speed keyboard arm attaches a high-speed `usb-kbd` to physical
  port 3 and sends the key `z`.

With `p2=4,p3=4` QEMU numbers the USB3 ports 1 to 4 and the USB2 ports 5 to 8,
so physical port N is xHCI port N + 4 for a full- or high-speed device.

Each boot is judged in two stages. The descriptor stage judges the controller,
the port, the slot, the device descriptor read, the interrupt line, the halt
and the reclaim. The HID stage judges the rest: the driver reads the
configuration, selects the boot keyboard interface, configures its interrupt
IN endpoint, sets the configuration and the boot protocol, and reports the
press and the release the device returned. On the tablet it reads the
configuration and configures nothing. The harness sends a keyboard arm's key
through the monitor's `sendkey` only after the driver reports that its
interrupt transfer is queued.

The file name stays outside `check-sel4-*` and the closure name outside a
top-level `CLOSURE` constant until the `sel4-usb-xhci` closure exists, because
the test-run inventory and the devloop closure digest both resolve those names.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import struct
import subprocess
import sys
import tempfile
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Callable, NoReturn

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))
import devloop_observations  # noqa: E402
from closure_image import ClosureImageError, build as build_closure_image  # noqa: E402
from harness import GENERATION_COMPOSITIONS, load_qemu_profile, sha256_file  # noqa: E402
from qemu_monitor import MONITOR_BANNER, MonitorRead, PcieHost, dump_device_tree, monitor_input, parse_pcie_host, read_words, strip_echo  # noqa: E402
from sel4_plane import run_plane  # noqa: E402
from zutai_cli import STDLIB, binary  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
PINS = ROOT / "sel4" / "pins.toml"
XHCI_CLOSURE = "sel4-usb-xhci"
MANIFEST = GENERATION_COMPOSITIONS / "sel4-usb-xhci.zti"
TIMEOUT = 240
DRIVER = "xhci-driver"

DECLARED_SLOT = 3
DECLARED_ID = "1b36:000d"
XHCI_WORD = 0x000D1B36
XHCI_VENDOR = 0x1B36
XHCI_DEVICE = 0x000D
BAR_BYTES = 0x4000
PCI_COMMAND_MEMORY_MASTER = 0x0006
USB3_PORTS = 4
USB2_PORTS = 4
PORTS = USB3_PORTS + USB2_PORTS
HARDWARE_KINDS = ("device", "mmioRegion", "interruptSource", "dmaAccount")

# qemu-xhci register layout in QEMU 11.0.1 (hw/usb/hcd-xhci.c): LEN_CAP, OFF_RUNTIME.
CAP_LENGTH = 0x40
RUNTIME_OFFSET = 0x1000
PORT_REGISTERS = CAP_LENGTH + 0x400
INTERRUPTER_0 = RUNTIME_OFFSET + 0x20

# USB 2.0 GET_DESCRIPTOR(DEVICE) for 18 bytes, device-to-host.
GET_DEVICE_DESCRIPTOR = bytes((0x80, 0x06, 0x00, 0x01, 0x00, 0x00, 0x12, 0x00))
# SET_CONFIGURATION(1), and the HID class request SET_PROTOCOL(boot) to interface 0.
SET_CONFIGURATION = bytes((0x00, 0x09, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00))
SET_BOOT_PROTOCOL = bytes((0x21, 0x0B, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00))
CONFIGURATION_HEADER = 9
CONFIGURATION_VALUE = 1
# Endpoint 1 IN: usbmon endpoint 0x81, xHCI device context index 3.
KEYBOARD_ENDPOINT = 0x81
KEYBOARD_EPID = 3
CONTROL_EPID = 1
REPORT_BYTES = 8
PCAP_MAGIC = 0xA1B2C3D4
LINKTYPE_USB_LINUX_MMAPPED = 220
USBMON = struct.Struct("<QBBBBHbbqiiII8siiII")
PCAP_RECORD = struct.Struct("<IIII")
# usbmon transfer types and the flag of every record but a control setup.
XFER_INTERRUPT = 1
XFER_CONTROL = 2
FLAG_NONE = ord("-")


def get_configuration(length: int) -> bytes:
    """USB 2.0 GET_DESCRIPTOR(CONFIGURATION 0) for `length` bytes, device-to-host."""
    return bytes((0x80, 0x06, 0x00, 0x02, 0x00, 0x00, length & 0xFF, length >> 8))


def press_report(usage: int) -> bytes:
    """The 8-byte boot keyboard report of one pressed key and no modifier."""
    return bytes((0x00, 0x00, usage, 0x00, 0x00, 0x00, 0x00, 0x00))


@dataclass(frozen=True)
class Arm:
    name: str
    model: str
    physical_port: int
    speed: int
    descriptor: bytes
    configuration: bytes
    # The monitor's `sendkey` name and the HID usage QEMU reports for it; None
    # for a device without a boot keyboard interface.
    key: str | None = None
    usage: int | None = None

    @property
    def xhci_port(self) -> int:
        return self.physical_port + USB3_PORTS

    def device_arguments(self, capture: Path) -> tuple[str, ...]:
        return (
            "-device",
            f"{self.model},bus=xhci.0,port={self.physical_port},pcap={capture}",
        )


# Device and configuration descriptors of the QEMU 11.0.1 HID models
# (hw/usb/dev-hid.c, hw/usb/desc.c). `msos-desc=off` keeps bcdUSB as the model
# declares it. A configuration is the configuration (iConfiguration 8 for the
# keyboard, 7 for the tablet; attributes 0xa0; 100 mA), the interface, the HID
# descriptor and endpoint 0x81. The keyboard's interface is class 3, subclass 1
# (boot), protocol 1 (keyboard); the tablet's is class 3, subclass 0,
# protocol 0. The intervals are 0x0a frames at full speed, and 2^(7-1) and
# 2^(4-1) microframes for the high-speed keyboard and tablet.
# The usages are hid_usage_keys[] of the PC scancodes of `a` (0x1e) and `z` (0x2c)
# (hw/input/hid.c).
KEYBOARD = Arm(
    name="keyboard",
    model="usb-kbd,usb_version=1,msos-desc=off",
    physical_port=2,
    speed=1,
    descriptor=bytes.fromhex("120100010000000827060100000001040b01"),
    configuration=bytes.fromhex("09022200010108a032" "090400000103010100" "092111010001223f00" "0705810308000a"),
    key="a",
    usage=0x04,
)
TABLET = Arm(
    name="tablet",
    model="usb-tablet,usb_version=2,msos-desc=off",
    physical_port=4,
    speed=3,
    descriptor=bytes.fromhex("120100020000004027060100000001030a01"),
    configuration=bytes.fromhex("09022200010107a032" "090400000103000000" "092101000001224a00" "07058103080004"),
)
KEYBOARD_HIGH_SPEED = Arm(
    name="keyboard-high-speed",
    model="usb-kbd,usb_version=2,msos-desc=off",
    physical_port=3,
    speed=3,
    descriptor=bytes.fromhex("120100020000004027060100000001040b01"),
    configuration=bytes.fromhex("09022200010108a032" "090400000103010100" "092111010001223f00" "07058103080007"),
    key="z",
    usage=0x1D,
)
ARMS = (KEYBOARD, TABLET, KEYBOARD_HIGH_SPEED)

CONTROLLER: tuple[str, ...] = ("-device", f"qemu-xhci,id=xhci,addr={DECLARED_SLOT:#x},p2={USB2_PORTS},p3={USB3_PORTS}")
TRACE_EVENTS: tuple[str, ...] = (
    "usb_xhci_reset",
    "usb_xhci_run",
    "usb_xhci_stop",
    "usb_xhci_port_reset",
    "usb_xhci_slot_enable",
    "usb_xhci_slot_address",
    "usb_xhci_ep_kick",
    "usb_xhci_xfer_success",
    "usb_xhci_xfer_error",
    # qemu-xhci 11.0.1 declares `usb_xhci_irq_*` but never calls them; the GIC
    # traces the line instead, with the seL4 IRQ number (32 + SPI).
    "gic_set_irq",
    "gic_acknowledge_irq",
    # Configure Endpoint and the endpoint it enabled. The NAKs of the interrupt
    # transfer are judged from the capture: qemu-xhci 11.0.1 traces
    # `usb_xhci_xfer_nak` only when the doorbell itself runs the packet, and a
    # retry from the endpoint's kick timer returns on a NAK untraced
    # (hw/usb/hcd-xhci.c, xhci_kick_epctx).
    "usb_xhci_slot_configure",
    "usb_xhci_ep_enable",
)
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
NO_KEYBOARD = re.compile(rf"^\[{DRIVER}\] no boot keyboard port=(?P<port>\d+)$", re.M)
READY = re.compile(
    rf"^\[{DRIVER}\] boot keyboard slot=(?P<slot>\d+) port=(?P<port>\d+) configuration=(?P<configuration>\d+) "
    rf"endpoint=0x(?P<endpoint>{HEX}{{2}}) ready$",
    re.M,
)
KEY = re.compile(rf"^\[{DRIVER}\] key (?P<action>press|release) usage=0x(?P<usage>{HEX}{{2}}) report=(?P<report>{HEX}{{16}})$", re.M)
# The last line of init's teardown. The root prints it while the driver waits
# for the key, and a mux switch during that output splits a guest line.
INIT_RECLAIMED = re.compile(r"^SLIME_ROOT reclaim census task=0 ", re.M)
HALTED = re.compile(rf"^\[{DRIVER}\] controller halted interrupts=(?P<interrupts>\d+)$", re.M)
PROMPTED = re.compile(rf"^\(qemu\) (?:\x1b\[[0-9;]*[A-Za-z])*(?=\[{DRIVER}\] )", re.M)
COMPLETE = re.compile(rf"^\[{DRIVER}\] xhci descriptor plane complete$", re.M)
FAULT = re.compile(r"^SLIME_GRAPH component fault task=(?P<task>\d+) ", re.M)
RECLAIM = re.compile(r"^SLIME_IO reclaim task=(?P<task>\d+) (?P<fields>.*)$", re.M)
HEALTHY = re.compile(r"^SLIME_GRAPH HEALTHY generation=\d+ required=\d+ live=0 completed=\d+ failed=0$", re.M)
TRACE_LINE = re.compile(r"^(?P<event>(?:usb_xhci|gic)_\w+)(?: (?P<arguments>.*))?$")
GIC_LEVEL = re.compile(r"^irq (?P<irq>\d+) level (?P<level>[01]) cpumask 0x[0-9a-f]+ target 0x[0-9a-f]+$")
GIC_ACK = re.compile(r"^v?cpu \d+ acknowledged irq (?P<irq>\d+)$")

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
    raise SystemExit(f"seL4 xHCI plane check: {message}")


def refuse(message: str) -> NoReturn:
    raise Refusal(message)


# --------------------------------------------------------------------------- QEMU records


@dataclass(frozen=True)
class Boot:
    """Everything one boot leaves behind: serial and monitor text, trace text, capture bytes."""

    transcript: str
    trace: str
    capture: bytes


def monitor_reads(host: PcieHost) -> tuple[MonitorRead, ...]:
    # The root places BAR 0 at the window base; `judge_boot` checks the binding says so.
    bar = host.mem32_base
    return (
        MonitorRead("declared id", host.config(DECLARED_SLOT, 0x00, fail), 1),
        MonitorRead("declared command", host.config(DECLARED_SLOT, 0x04, fail), 1),
        MonitorRead("declared interrupt", host.config(DECLARED_SLOT, 0x3C, fail), 1),
        MonitorRead("capability", bar, 8),
        # USBCMD at 0x00 through CONFIG at 0x38 of the operational registers.
        MonitorRead("operational", bar + CAP_LENGTH, 15),
        # PORTSC, PORTPMSC, PORTLI, PORTHLPMC of every port.
        MonitorRead("ports", bar + PORT_REGISTERS, 4 * PORTS),
        # IMAN, IMOD, ERSTSZ, reserved, ERSTBA, ERDP of interrupter 0.
        MonitorRead("interrupter", bar + INTERRUPTER_0, 8),
    )


@dataclass(frozen=True)
class TraceEvent:
    index: int
    event: str
    arguments: str


def parse_trace(text: str) -> list[TraceEvent]:
    """Every line is one enabled trace event; anything else is refused."""
    events: list[TraceEvent] = []
    for index, line in enumerate(text.splitlines()):
        match = TRACE_LINE.match(line)
        if match is None or match.group("event") not in TRACE_EVENTS:
            refuse(f"trace line {index + 1} is not an enabled trace event: {line!r}")
        events.append(TraceEvent(index, match.group("event"), (match.group("arguments") or "").strip()))
    return events


@dataclass(frozen=True)
class CaptureRecord:
    kind: str
    xfer_type: int
    epnum: int
    devnum: int
    flag_setup: int
    status: int
    length: int
    setup: bytes
    data: bytes


def parse_capture(blob: bytes) -> list[CaptureRecord]:
    """Read QEMU's usbmon capture: a pcap file of 64-byte usbmon headers and their data."""
    if len(blob) < 24:
        refuse("the device capture has no pcap header")
    magic, major, minor, _zone, _sigfigs, _snaplen, network = struct.unpack_from("<IHHiIII", blob, 0)
    if (magic, major, minor, network) != (PCAP_MAGIC, 2, 4, LINKTYPE_USB_LINUX_MMAPPED):
        refuse(f"the device capture is not a little-endian usbmon pcap: {magic:#x} {major}.{minor} link {network}")
    records: list[CaptureRecord] = []
    offset = 24
    while offset < len(blob):
        if offset + PCAP_RECORD.size + USBMON.size > len(blob):
            refuse(f"the device capture ends inside a record at byte {offset}")
        _sec, _usec, included, _original = PCAP_RECORD.unpack_from(blob, offset)
        offset += PCAP_RECORD.size
        if included < USBMON.size or offset + included > len(blob):
            refuse(f"capture record at byte {offset} claims {included} bytes")
        fields = USBMON.unpack_from(blob, offset)
        kind = chr(fields[1])
        xfer_type, epnum, devnum, flag_setup = fields[2], fields[3], fields[4], fields[6]
        status, length, captured, setup = fields[10], fields[11], fields[12], fields[13]
        if xfer_type not in (XFER_CONTROL, XFER_INTERRUPT):
            refuse(f"the device capture holds a transfer of type {xfer_type}, neither control nor interrupt")
        if captured != included:
            refuse(f"capture record at byte {offset} disagrees on its own length")
        data = blob[offset + USBMON.size : offset + included]
        records.append(CaptureRecord(kind, xfer_type, epnum, devnum, flag_setup, status, length, setup, data))
        offset += included
    return records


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
    tally.require(budget.dma_pages > 0 and budget.dma_mappings > 0, "the budget declares no DMA")
    return tally.cases, budget


def monitor_echoes(transcript: str) -> list[tuple[int, str]]:
    """Every monitor echo line, as its offset and its text with the line editor's redraws removed."""
    echoes: list[tuple[int, str]] = []
    offset = 0
    for line in transcript.split("\n"):
        if line.startswith("(qemu) "):
            echoes.append((offset, strip_echo(line)))
        offset += len(line) + 1
    return echoes


@dataclass(frozen=True)
class Run:
    """What the descriptor stage established, for the HID stage to judge from."""

    transcript: str
    guest: str
    described: re.Match[str]
    halted: re.Match[str]
    slot: int
    address: int
    events: list[TraceEvent]
    started: int
    stopped: int
    records: list[CaptureRecord]


def judge_boot(arm: Arm, boot: Boot, host: PcieHost, budget: Budget, version: str) -> int:
    tally = Tally()
    # The mux writes guest output whatever its focus. The monitor's prompt after
    # the key can therefore begin the line of the driver's next report.
    transcript = PROMPTED.sub("", boot.transcript)
    reject_failures(transcript)
    healthy = single(HEALTHY, transcript, "graph health")
    guest = transcript[: healthy.end()]

    # The root binds the function with bus mastering, because its budget declares DMA.
    bind = single(BIND, guest, "root binding")
    tally.require(bind.group("command") == f"{PCI_COMMAND_MEMORY_MASTER:04x}", f"the root wrote command {bind.group('command')}")
    tally.require(int(bind.group("size"), 16) == BAR_BYTES, f"BAR 0 size {bind.group('size')}")
    tally.require(int(bind.group("address"), 16) == host.mem32_base, "BAR 0 is not at the window base")

    # The driver's report, in order.
    running = single(RUNNING, guest, "controller running", bind.end())
    tally.require(int(running.group("epoch")) == 1, f"the driver runs at epoch {running.group('epoch')}")
    connected_lines = list(CONNECTED.finditer(guest))
    tally.require(len(connected_lines) == 1, f"the driver reports {len(connected_lines)} connected ports")
    connected = connected_lines[0]
    tally.require(connected.start() > running.end(), "a port is reported before the controller runs")
    tally.require(int(connected.group("port")) == arm.xhci_port, f"the driver reports port {connected.group('port')}, the device is on {arm.xhci_port}")
    tally.require(int(connected.group("speed")) == arm.speed, f"the driver reports speed {connected.group('speed')}, expected {arm.speed}")
    addressed = single(ADDRESSED, guest, "addressed device", connected.end())
    slot, address = int(addressed.group("slot")), int(addressed.group("address"))
    tally.require(int(addressed.group("port")) == arm.xhci_port, "the addressed port differs from the connected port")
    tally.require(slot > 0 and address > 0, f"slot {slot} address {address}")
    described = single(DESCRIPTOR, guest, "device descriptor", addressed.end())
    tally.require(int(described.group("port")) == arm.xhci_port and int(described.group("address")) == address, "the descriptor names another device")
    reported = bytes.fromhex(described.group("bytes"))
    tally.require(reported == arm.descriptor, f"the driver reports {reported.hex()}, the {arm.name} model holds {arm.descriptor.hex()}")
    halted = single(HALTED, guest, "controller halted", described.end())
    interrupts = int(halted.group("interrupts"))
    tally.require(interrupts >= 1, "the driver received no interrupt")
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

    # QEMU's registers after the guest finished. A keyboard boot switched the
    # mux to the monitor once already, for its key, and the monitor prints its
    # banner only on the first switch. There the replies are read from the ready
    # line on, and the first register read must still follow the guest's last line.
    reads = monitor_reads(host)
    if arm.key is None:
        words = read_words(transcript, healthy.end(), reads, version, refuse)
    else:
        ready = single(READY, guest, "keyboard ready")
        words = read_words(transcript, ready.end(), reads, version, refuse)
        first = [offset for offset, text in monitor_echoes(transcript) if text == f"(qemu) {reads[0].command()}"]
        tally.require(len(first) == 1 and first[0] > healthy.end(), "the monitor read the registers before the guest's last line")
    tally.require(words["declared id"] == (XHCI_WORD,), "QEMU does not place qemu-xhci at the declared slot")
    command = words["declared command"][0] & 0xFFFF
    tally.require(command == PCI_COMMAND_MEMORY_MASTER, f"command register {command:#06x}: expected memory decoding and bus mastering only")
    # The root's route must be the one QEMU's interrupt-map states for the function's pin.
    pin = (words["declared interrupt"][0] >> 8) & 0xFF
    tally.require(pin == 1, f"the declared function reports interrupt pin {pin}, expected INTA")
    route = host.irq(DECLARED_SLOT, pin, refuse)
    tally.require(int(bind.group("irq")) == route, f"the root routed IRQ {bind.group('irq')}, the device tree routes {route}")
    capability = words["capability"]
    tally.require(capability[0] & 0xFF == CAP_LENGTH and capability[6] == RUNTIME_OFFSET, "the controller's register layout is not the pinned one")
    max_slots, max_ports = capability[1] & 0xFF, capability[1] >> 24
    tally.require(max_ports == PORTS == int(running.group("ports")), f"the driver reports {running.group('ports')} ports, HCSPARAMS1 holds {max_ports}")
    slots = int(running.group("slots"))
    operational = words["operational"]
    usbcmd, usbsts, config = operational[0], operational[1], operational[14]
    tally.require(1 <= slots <= max_slots and config & 0xFF == slots, f"the driver enabled {slots} slots, CONFIG holds {config & 0xFF}")
    tally.require(usbcmd & 0x1 == 0 and usbsts & 0x1 == 1, f"the controller still runs: USBCMD {usbcmd:#x} USBSTS {usbsts:#x}")
    tally.require(usbcmd & 0x4 != 0, "USBCMD has interrupts disabled")
    tally.require(usbsts & 0x1004 == 0, f"USBSTS reports a host system or controller error: {usbsts:#x}")
    dcbaap = operational[12] | operational[13] << 32
    tally.require(dcbaap != 0 and dcbaap & 0x3F == 0, f"DCBAAP {dcbaap:#x}")
    ports = words["ports"]
    for port in range(1, PORTS + 1):
        portsc = ports[4 * (port - 1)]
        if port == arm.xhci_port:
            tally.require(portsc & 0x3 == 0x3 and (portsc >> 5) & 0xF == 0, f"port {port} is not connected, enabled and in U0: {portsc:#x}")
            tally.require((portsc >> 10) & 0xF == arm.speed, f"port {port} runs at speed {(portsc >> 10) & 0xF}")
        else:
            tally.require(portsc & 0x3 == 0, f"empty port {port} reports connected or enabled: {portsc:#x}")
    interrupter = words["interrupter"]
    iman, erstsz = interrupter[0], interrupter[2]
    erstba = interrupter[4] | interrupter[5] << 32
    erdp = interrupter[6] | interrupter[7] << 32
    tally.require(iman & 0x3 == 0x2, f"IMAN {iman:#x}: expected interrupts enabled and none pending")
    tally.require(erstsz & 0xFFFF == 1 and erstba != 0 and erstba & 0x3F == 0, f"event ring segment table {erstba:#x} size {erstsz}")
    tally.require(erdp & ~0xF != 0 and erdp & 0x8 == 0, f"ERDP {erdp:#x}: the driver left the event handler busy or never consumed")

    # The controller's own record of what it executed.
    events = parse_trace(boot.trace)
    resets = [event for event in events if event.event == "usb_xhci_reset"]
    tally.require(len(resets) == 2, f"the controller reset {len(resets)} times, expected the machine's and the driver's")
    runs = [event for event in events if event.event == "usb_xhci_run"]
    stops = [event for event in events if event.event == "usb_xhci_stop"]
    tally.require(len(runs) == 1 and runs[0].index > resets[1].index, "the controller did not run once after the driver's reset")
    tally.require(len(stops) == 1 and stops[0].index > runs[0].index, "the controller did not stop once after it ran")
    run, stop = runs[0].index, stops[0].index

    def between(name: str) -> list[TraceEvent]:
        return [event for event in events if event.event == name and run < event.index < stop]

    def outside(name: str) -> list[TraceEvent]:
        return [event for event in events if event.event == name and not run < event.index < stop]

    for name in ("usb_xhci_port_reset", "usb_xhci_slot_enable", "usb_xhci_slot_address", "usb_xhci_ep_kick", "usb_xhci_xfer_success"):
        tally.require(not outside(name), f"{name} outside the run")
    port_resets = between("usb_xhci_port_reset")
    tally.require([event.arguments for event in port_resets] == [f"port {arm.xhci_port}, warm 0"], f"port resets {[e.arguments for e in port_resets]}")
    enables = between("usb_xhci_slot_enable")
    tally.require([event.arguments for event in enables] == [f"slotid {slot}"], f"slot enables {[e.arguments for e in enables]}, the driver names slot {slot}")
    tally.require(enables[0].index > port_resets[0].index, "a slot is enabled before the port reset")
    addresses = between("usb_xhci_slot_address")
    tally.require(
        [event.arguments for event in addresses] == [f"slotid {slot}, port {arm.physical_port}"],
        f"address commands {[e.arguments for e in addresses]}",
    )
    tally.require(addresses[0].index > enables[0].index, "Address Device precedes Enable Slot")
    # The descriptor read is the first transfer, and every doorbell up to it
    # names endpoint 0 of the addressed slot.
    transfers = between("usb_xhci_xfer_success")
    tally.require(bool(transfers) and transfers[0].arguments.endswith(": len 18"), f"transfers {[e.arguments for e in transfers]}")
    kicks = between("usb_xhci_ep_kick")
    early = [event for event in kicks if event.index < transfers[0].index]
    tally.require(bool(early) and all(event.arguments == f"slotid {slot}, epid {CONTROL_EPID}, streamid 0" for event in early), "a doorbell names another endpoint")
    tally.require(early[0].index > addresses[0].index, "endpoint 0 rang before Address Device")
    tally.require(not [event for event in events if event.event == "usb_xhci_xfer_error"], "a transfer failed")

    # The function's INTx line at the GIC: raised, taken by the CPU, lowered.
    # qemu-xhci raises INTx only while MSI and MSI-X are off.
    line: list[tuple[str, int]] = []
    for event in events:
        if not run < event.index < stop:
            continue
        if event.event == "gic_set_irq":
            level = GIC_LEVEL.match(event.arguments)
            if level is None:
                refuse(f"malformed GIC level event: {event.arguments!r}")
            if int(level.group("irq")) == route:
                line.append(("raised" if level.group("level") == "1" else "lowered", event.index))
        elif event.event == "gic_acknowledge_irq":
            acknowledged = GIC_ACK.match(event.arguments)
            if acknowledged is None:
                refuse(f"malformed GIC acknowledgement: {event.arguments!r}")
            if int(acknowledged.group("irq")) == route:
                line.append(("acknowledged", event.index))
    kinds = [kind for kind, _index in line]
    tally.require("raised" in kinds, f"the controller never raised IRQ {route} while running")
    first_raise = kinds.index("raised")
    tally.require("acknowledged" in kinds[first_raise:], f"the CPU never acknowledged IRQ {route} after it was raised")
    taken = first_raise + kinds[first_raise:].index("acknowledged")
    tally.require("lowered" in kinds[taken:], f"IRQ {route} was never lowered after the CPU took it")

    # The device's own record of the descriptor read: its first two records.
    records = parse_capture(boot.capture)
    tally.require(len(records) >= 2, f"the device saw {len(records)} records, expected the descriptor request and its completion first")
    request, completion = records[:2]
    tally.require(
        request.kind == "S" and request.xfer_type == XFER_CONTROL and request.flag_setup == 0 and request.setup == GET_DEVICE_DESCRIPTOR,
        f"the request is {request.kind} {request.setup.hex()}",
    )
    tally.require(completion.kind == "C" and completion.xfer_type == XFER_CONTROL and completion.status == 0, f"the completion is {completion.kind} status {completion.status}")
    tally.require(request.epnum == completion.epnum == 0x80, "the transfer is not an IN on endpoint 0")
    tally.require(request.devnum == completion.devnum == address, f"the device answered at address {request.devnum}, the driver reports {address}")
    tally.require(completion.length == len(completion.data) == 18, f"the device returned {len(completion.data)} bytes")
    # The driver's bytes already equal the model, so this makes them equal the device's too.
    tally.require(completion.data == arm.descriptor, f"the device returned {completion.data.hex()}, the pinned {arm.name} model holds {arm.descriptor.hex()}")
    tally.require(
        not [record for record in records[2:] if record.kind == "S" and record.setup == GET_DEVICE_DESCRIPTOR],
        "the device saw the device descriptor request twice",
    )
    return tally.cases + judge_hid(arm, Run(transcript, guest, described, halted, slot, address, events, run, stop, records))


def judge_hid(arm: Arm, run: Run) -> int:
    """The configuration read, the boot keyboard's endpoint and protocol, and its two reports."""
    tally = Tally()
    guest, slot, address = run.guest, run.slot, run.address

    def between(name: str) -> list[TraceEvent]:
        return [event for event in run.events if event.event == name and run.started < event.index < run.stopped]

    def outside(name: str) -> list[TraceEvent]:
        return [event for event in run.events if event.event == name and not run.started < event.index < run.stopped]

    # The configuration the driver reports, read before the halt.
    configured = single(CONFIGURATION, guest, "configuration descriptor", run.described.end())
    tally.require(configured.end() < run.halted.start(), "the configuration is reported after the halt")
    tally.require(
        int(configured.group("port")) == arm.xhci_port and int(configured.group("address")) == address,
        "the configuration names another device",
    )
    reported = bytes.fromhex(configured.group("bytes"))
    tally.require(reported == arm.configuration, f"the driver reports {reported.hex()}, the {arm.name} model holds {arm.configuration.hex()}")
    readies = list(READY.finditer(guest))
    keys = list(KEY.finditer(guest))
    refusals = list(NO_KEYBOARD.finditer(guest))
    sent = [(offset, text) for offset, text in monitor_echoes(run.transcript) if text.startswith("(qemu) sendkey")]

    for name in ("usb_xhci_slot_configure", "usb_xhci_ep_enable"):
        tally.require(not outside(name), f"{name} outside the run")
    configures = between("usb_xhci_slot_configure")
    endpoints = between("usb_xhci_ep_enable")
    transfers = between("usb_xhci_xfer_success")
    kicks = between("usb_xhci_ep_kick")
    lengths: list[int] = []
    for event in transfers:
        length = re.fullmatch(r"0x[0-9a-f]+: len (?P<length>\d+)", event.arguments)
        if length is None:
            refuse(f"malformed transfer event: {event.arguments!r}")
        lengths.append(int(length.group("length")))
    control = f"slotid {slot}, epid {CONTROL_EPID}, streamid 0"
    interrupt = f"slotid {slot}, epid {KEYBOARD_EPID}, streamid 0"
    total = len(arm.configuration)
    zero = bytes(8)
    # (kind, transfer type, endpoint, setup flag, setup, status, length, data) of every record the device saw.
    expected = [
        ("S", XFER_CONTROL, 0x80, 0, GET_DEVICE_DESCRIPTOR, 0, 0, b""),
        ("C", XFER_CONTROL, 0x80, FLAG_NONE, zero, 0, 18, arm.descriptor),
        ("S", XFER_CONTROL, 0x80, 0, get_configuration(CONFIGURATION_HEADER), 0, 0, b""),
        ("C", XFER_CONTROL, 0x80, FLAG_NONE, zero, 0, CONFIGURATION_HEADER, arm.configuration[:CONFIGURATION_HEADER]),
        ("S", XFER_CONTROL, 0x80, 0, get_configuration(total), 0, 0, b""),
        ("C", XFER_CONTROL, 0x80, FLAG_NONE, zero, 0, total, arm.configuration),
    ]

    if arm.key is None or arm.usage is None:
        # No boot keyboard interface: the driver says so and configures nothing.
        tally.require(not readies and not keys, "the driver reports a boot keyboard on a device without one")
        refusal = single(NO_KEYBOARD, guest, "no boot keyboard", configured.end())
        tally.require(refusal.end() < run.halted.start() and int(refusal.group("port")) == arm.xhci_port, "the refusal names another port or follows the halt")
        tally.require(not sent, "the harness sent a key to a device without a boot keyboard")
        tally.require(lengths == [18, CONFIGURATION_HEADER, total], f"transfers of lengths {lengths}")
        tally.require(not configures, "the driver configured an endpoint of a device without a boot keyboard")
        tally.require([event.arguments for event in endpoints] == [f"slotid {slot}, epid {CONTROL_EPID}"], f"enabled endpoints {[e.arguments for e in endpoints]}")
        tally.require(all(event.arguments == control for event in kicks), "a doorbell names an endpoint other than endpoint 0")
    else:
        # The boot keyboard: Configure Endpoint, SET_CONFIGURATION, SET_PROTOCOL,
        # then one interrupt transfer that waits for the key, and a second one.
        tally.require(not refusals, "the driver reports no boot keyboard on a keyboard")
        ready = single(READY, guest, "keyboard ready", configured.end())
        tally.require(
            (int(ready.group("slot")), int(ready.group("port")), int(ready.group("configuration")), int(ready.group("endpoint"), 16))
            == (slot, arm.xhci_port, CONFIGURATION_VALUE, KEYBOARD_ENDPOINT),
            f"the ready line names slot {ready.group('slot')} port {ready.group('port')} configuration {ready.group('configuration')} endpoint {ready.group('endpoint')}",
        )
        tally.require(len(keys) == 2, f"the driver reports {len(keys)} key lines, expected a press and a release")
        press, release = keys
        tally.require(press.group("action") == "press" and release.group("action") == "release", "the key lines are not a press, then a release")
        tally.require(ready.end() < press.start() and release.end() < run.halted.start(), "the key lines are not between the ready line and the halt")
        tally.require(
            int(press.group("usage"), 16) == arm.usage and bytes.fromhex(press.group("report")) == press_report(arm.usage),
            f"the press names usage {press.group('usage')} report {press.group('report')}",
        )
        tally.require(
            int(release.group("usage"), 16) == arm.usage and bytes.fromhex(release.group("report")) == zero,
            f"the release names usage {release.group('usage')} report {release.group('report')}",
        )
        tally.require([text for _offset, text in sent] == [f"(qemu) sendkey {arm.key}"], f"the monitor echoed {[text for _offset, text in sent]}")
        tally.require(ready.end() < sent[0][0] < press.start(), "the key was not sent between the ready line and the press")
        tally.require(lengths == [18, CONFIGURATION_HEADER, total, 0, 0, REPORT_BYTES, REPORT_BYTES], f"transfers of lengths {lengths}")
        tally.require([event.arguments for event in configures] == [f"slotid {slot}"], f"Configure Endpoint commands {[e.arguments for e in configures]}")
        # Address Device enables endpoint 0; Configure Endpoint enables endpoint 1 IN.
        tally.require(
            [event.arguments for event in endpoints] == [f"slotid {slot}, epid {CONTROL_EPID}", f"slotid {slot}, epid {KEYBOARD_EPID}"],
            f"enabled endpoints {[e.arguments for e in endpoints]}",
        )
        tally.require(
            transfers[2].index < configures[0].index < endpoints[1].index < transfers[3].index,
            "Configure Endpoint does not fall between the configuration read and SET_CONFIGURATION",
        )
        tally.require(all(event.arguments in (control, interrupt) for event in kicks), "a doorbell names another slot or endpoint")
        interrupt_kicks = [event for event in kicks if event.arguments == interrupt]
        tally.require(bool(interrupt_kicks) and interrupt_kicks[0].index > transfers[4].index, "the interrupt endpoint rang before SET_PROTOCOL completed")
        expected += [
            ("S", XFER_CONTROL, 0x00, 0, SET_CONFIGURATION, 0, 0, b""),
            ("C", XFER_CONTROL, 0x00, FLAG_NONE, zero, 0, 0, b""),
            ("S", XFER_CONTROL, 0x00, 0, SET_BOOT_PROTOCOL, 0, 0, b""),
            ("C", XFER_CONTROL, 0x00, FLAG_NONE, zero, 0, 0, b""),
        ]

    def seen(record: CaptureRecord) -> tuple[object, ...]:
        return (record.kind, record.xfer_type, record.epnum, record.flag_setup, record.setup, record.status, record.length, record.data)

    # The device's own record of every control transfer, at the driver's address.
    tally.require(len(run.records) >= len(expected), f"the device saw {len(run.records)} records, expected at least {len(expected)}")
    for index, (record, want) in enumerate(zip(run.records, expected, strict=False)):
        tally.require(record.devnum == address and seen(record) == want, f"capture record {index} is {seen(record)} at address {record.devnum}, expected {want}")
    rest = run.records[len(expected) :]
    if arm.usage is None:
        tally.require(not rest, f"the device saw {len(rest)} records after the configuration read")
        return tally.cases

    # Then the two interrupt transfers. QEMU records a submission each time it
    # retries a NAKed transfer, so each completion follows one or more identical
    # submissions; the number depends on when the key arrives. A second
    # submission before the press shows that the device NAKed the transfer
    # while it waited for the key.
    submitted = ("S", XFER_INTERRUPT, KEYBOARD_ENDPOINT, FLAG_NONE, zero, 0, 0, b"")
    groups: list[tuple[list[CaptureRecord], CaptureRecord]] = []
    waiting: list[CaptureRecord] = []
    for record in rest:
        if record.kind == "S":
            waiting.append(record)
        else:
            groups.append((waiting, record))
            waiting = []
    tally.require(not waiting, f"{len(waiting)} interrupt submissions never completed")
    tally.require(len(groups) == 2, f"the device completed {len(groups)} transfers after SET_PROTOCOL, expected the press and the release")
    tally.require(len(groups[0][0]) >= 2, f"the device saw {len(groups[0][0])} submission before the press: the transfer never waited for the key")
    for (submissions, completion), report in zip(groups, (press_report(arm.usage), zero), strict=True):
        tally.require(
            bool(submissions) and all(record.devnum == address and seen(record) == submitted for record in submissions),
            f"the submissions before a report are {[seen(record) for record in submissions]}",
        )
        tally.require(
            completion.devnum == address and seen(completion) == ("C", XFER_INTERRUPT, KEYBOARD_ENDPOINT, FLAG_NONE, zero, 0, REPORT_BYTES, report),
            f"the report is {seen(completion)} at address {completion.devnum}, expected {report.hex()}",
        )
    return tally.cases


# --------------------------------------------------------------------------- controls


def edit(text: str, pattern: re.Pattern[str], change: Callable[[re.Match[str]], str], index: int = 0) -> str:
    found = list(pattern.finditer(text))
    if len(found) <= index:
        fail(f"control needs line {index} matching {pattern.pattern!r}")
    match = found[index]
    return text[: match.start()] + change(match) + text[match.end() :]


def replace_group(match: re.Match[str], group: str, value: str) -> str:
    line = match.group(0)
    start, end = match.start(group) - match.start(), match.end(group) - match.start()
    return line[:start] + value + line[end:]


def insert_before(text: str, pattern: re.Pattern[str], line: str) -> str:
    match = pattern.search(text)
    if match is None:
        fail(f"control needs a line matching {pattern.pattern!r}")
    return text[: match.start()] + line + "\n" + text[match.start() :]


def set_word(transcript: str, read: MonitorRead, index: int, value: int) -> str:
    """Replace one word of one `xp` reply, keeping the reply's length."""
    pattern = re.compile(rf"^{read.address + 16 * (index // 4):x}: (?P<words>(?:0x[0-9a-f]{{8}} ?)+)$", re.M)

    def change(match: re.Match[str]) -> str:
        values = match.group("words").split()
        if index % 4 >= len(values):
            fail(f"control needs word {index} of {read.command()!r}")
        values[index % 4] = f"0x{value:08x}"
        return replace_group(match, "words", " ".join(values))

    return edit(transcript, pattern, change)


def get_word(transcript: str, read: MonitorRead, index: int) -> int:
    pattern = re.compile(rf"^{read.address + 16 * (index // 4):x}: (?P<words>(?:0x[0-9a-f]{{8}} ?)+)$", re.M)
    match = pattern.search(transcript)
    if match is None:
        fail(f"control needs word {index} of {read.command()!r}")
    return int(match.group("words").split()[index % 4], 16)


def spoof_reply(transcript: str, read: MonitorRead) -> str:
    """Guest output after the switch prints its own echo and reply for one read."""
    banner = MONITOR_BANNER.search(transcript)
    if banner is None:
        fail("control needs the monitor banner")
    spoofed = f"\n(qemu) {read.command()}\n{read.address:x}: 0x00000000"
    return transcript[: banner.end()] + spoofed + transcript[banner.end() :]


def trace_edit(trace: str, pattern: str, replacement: str, count: int = 1) -> str:
    changed, made = re.subn(pattern, replacement, trace, count=count, flags=re.M)
    if not made:
        fail(f"trace control needs a line matching {pattern!r}")
    return changed


def drop_event(trace: str, event: str, occurrence: int) -> str:
    """Remove the `occurrence`-th line (from 0) that records `event`."""
    lines = trace.splitlines(keepends=True)
    matching = [index for index, line in enumerate(lines) if line.split(" ", 1)[0].rstrip("\n") == event]
    if len(matching) <= occurrence:
        fail(f"trace control needs {occurrence + 1} {event} lines")
    del lines[matching[occurrence]]
    return "".join(lines)


def move_event(trace: str, event: str, anchor: str, after: bool) -> str:
    """Move the first `event` line next to the first `anchor` line: before it, or after it."""
    lines = trace.splitlines(keepends=True)

    def first(name: str) -> int:
        for index, line in enumerate(lines):
            if line.split(" ", 1)[0].rstrip("\n") == name:
                return index
        fail(f"trace control needs a {name} line")

    moved = lines.pop(first(event))
    target = first(anchor)
    lines.insert(target + 1 if after else target, moved)
    return "".join(lines)


def move_line_before(text: str, pattern: re.Pattern[str], anchor: re.Pattern[str]) -> str:
    """Move the first line matching `pattern` to just before the first line matching `anchor`."""
    match = pattern.search(text)
    if match is None:
        fail(f"control needs a line matching {pattern.pattern!r}")
    removed = text[: match.start()] + text[match.end() + 1 :]
    return insert_before(removed, anchor, match.group(0))


def set_field(line: str, key: str, value: int) -> str:
    changed, made = re.subn(rf"\b{key}=\d+", f"{key}={value}", line)
    if made != 1:
        fail(f"control needs one {key} field")
    return changed


def capture_edit(blob: bytes, record: int, change: Callable[[bytearray, int], None]) -> bytes:
    """Edit record `record` of the capture in place; `change` receives the usbmon header offset."""
    data = bytearray(blob)
    offset = 24
    for _ in range(record):
        included = PCAP_RECORD.unpack_from(data, offset)[2]
        offset += PCAP_RECORD.size + included
    change(data, offset + PCAP_RECORD.size)
    return bytes(data)


def move_trace_line(trace: str, pattern: str, anchor: str) -> str:
    """Move the first line matching `pattern` to just before the first line matching `anchor`."""
    lines = trace.splitlines(keepends=True)

    def first(expression: str) -> int:
        for index, line in enumerate(lines):
            if re.match(expression, line):
                return index
        fail(f"trace control needs a line matching {expression!r}")

    moved = lines.pop(first(pattern))
    lines.insert(first(anchor), moved)
    return "".join(lines)


def record_offset(blob: bytes, record: int) -> int:
    """The byte offset of record `record` of the capture."""
    offset = 24
    for _ in range(record):
        offset += PCAP_RECORD.size + PCAP_RECORD.unpack_from(blob, offset)[2]
    return offset


def sendkey_line(transcript: str) -> re.Match[str]:
    """The raw monitor line that echoes the key the harness sent."""
    for offset, text in monitor_echoes(transcript):
        if text.startswith("(qemu) sendkey"):
            match = re.compile(r"^.*$", re.M).match(transcript, offset)
            if match is not None:
                return match
    fail("control needs the echo of a sendkey")


def run_controls(mutations: tuple[tuple[str, Callable[[], object]], ...]) -> int:
    refused = 0
    for label, judge in mutations:
        try:
            judge()
        except Refusal:
            refused += 1
            continue
        fail(f"control accepted: {label}")
    return refused


def boot_controls(arm: Arm, boot: Boot, host: PcieHost, budget: Budget, version: str) -> int:
    reads = {read.label: read for read in monitor_reads(host)}
    # Controls corrupt the transcript the judge reads: with the monitor's prompt off driver lines.
    transcript, trace, capture = PROMPTED.sub("", boot.transcript), boot.trace, boot.capture
    port_index = 4 * (arm.xhci_port - 1)
    route = host.irq(DECLARED_SLOT, 1, refuse)
    empty_index = 4 * (arm.xhci_port - 2)

    def text(mutated: str) -> Boot:
        if mutated == transcript:
            fail("a transcript control did not change the transcript")
        return Boot(mutated, trace, capture)

    def word(label: str, index: int, change: Callable[[int], int]) -> Boot:
        return text(set_word(transcript, reads[label], index, change(get_word(transcript, reads[label], index))))

    def traced(pattern: str, replacement: str, count: int = 1) -> Boot:
        return Boot(transcript, trace_edit(trace, pattern, replacement, count), capture)

    def captured(record: int, change: Callable[[bytearray, int], None]) -> Boot:
        mutated = capture_edit(capture, record, change)
        if mutated == capture:
            fail("a capture control did not change the capture")
        return Boot(transcript, trace, mutated)

    def plus(value: str, step: int) -> str:
        return str(int(value) + step)

    def setup_byte(index: int, value: int) -> Callable[[bytearray, int], None]:
        return lambda data, header: data.__setitem__(header + 40 + index, value)

    def flip_last_data_byte(data: bytearray, header: int) -> None:
        included = PCAP_RECORD.unpack_from(data, header - PCAP_RECORD.size)[2]
        data[header + included - 1] ^= 0x01

    def duplicate_records(blob: bytes) -> bytes:
        return blob + blob[24:]

    def other_descriptor(match: re.Match[str]) -> str:
        other = TABLET if arm is KEYBOARD else KEYBOARD
        return replace_group(match, "bytes", other.descriptor.hex())

    cases: tuple[tuple[str, Boot], ...] = (
        ("binding without bus mastering", text(edit(transcript, BIND, lambda m: replace_group(m, "command", "0002")))),
        ("binding with another BAR size", text(edit(transcript, BIND, lambda m: replace_group(m, "size", f"{BAR_BYTES * 2:x}")))),
        ("binding off the window base", text(edit(transcript, BIND, lambda m: replace_group(m, "address", f"{host.mem32_base + 0x1000:x}")))),
        ("binding names another interrupt", text(edit(transcript, BIND, lambda m: replace_group(m, "irq", plus(m.group("irq"), 1))))),
        ("driver runs at another epoch", text(edit(transcript, RUNNING, lambda m: replace_group(m, "epoch", "2")))),
        ("port reported before the controller runs", text(move_line_before(transcript, CONNECTED, RUNNING))),
        ("addressed port differs from the connected port", text(edit(transcript, ADDRESSED, lambda m: replace_group(m, "port", plus(m.group("port"), -1))))),
        ("descriptor names another port", text(edit(transcript, DESCRIPTOR, lambda m: replace_group(m, "port", plus(m.group("port"), -1))))),
        ("completion reported after the reclaim", text(move_line_before(transcript, COMPLETE, HEALTHY))),
        ("driver held no interrupt", text(edit(transcript, RECLAIM, lambda m: set_field(m.group(0), "pre_irq_sources", 0)))),
        ("driver held no DMA mapping", text(edit(transcript, RECLAIM, lambda m: set_field(m.group(0), "pre_dma_mappings", 0)))),
        ("exit reclaim left the interrupt", text(edit(transcript, RECLAIM, lambda m: set_field(m.group(0), "post_irq_sources", 1)))),
        ("QEMU holds another function at the slot", word("declared id", 0, lambda _value: 0x00051B36)),
        ("declared function interrupts on INTB", word("declared interrupt", 0, lambda value: (value & ~0xFF00) | 0x0200)),
        ("controller register layout differs", word("capability", 6, lambda value: value + 0x1000)),
        ("controller error", word("operational", 1, lambda value: value | 0x1000)),
        ("device port at another speed", word("ports", port_index, lambda value: value ^ (0x2 << 10))),
        ("two event ring segments", word("interrupter", 2, lambda _value: 2)),
        ("event ring segment table never programmed", text(set_word(set_word(transcript, reads["interrupter"], 4, 0), reads["interrupter"], 5, 0))),
        ("event ring never consumed", text(set_word(set_word(transcript, reads["interrupter"], 6, 0), reads["interrupter"], 7, 0))),
        ("doorbell for another endpoint", traced(r"^(usb_xhci_ep_kick slotid \d+, epid )1", r"\g<1>2")),
        ("Enable Slot before the port reset", Boot(transcript, move_event(trace, "usb_xhci_slot_enable", "usb_xhci_port_reset", after=False), capture)),
        ("Address Device before Enable Slot", Boot(transcript, move_event(trace, "usb_xhci_slot_address", "usb_xhci_slot_enable", after=False), capture)),
        ("doorbell before Address Device", Boot(transcript, move_event(trace, "usb_xhci_ep_kick", "usb_xhci_slot_address", after=False), capture)),
        ("transfer after the stop", Boot(transcript, move_event(trace, "usb_xhci_xfer_success", "usb_xhci_stop", after=True), capture)),
        ("request on another endpoint direction", captured(0, lambda data, header: data.__setitem__(header + 10, 0x00))),
        ("completion claims 8 bytes", captured(1, lambda data, header: struct.pack_into("<I", data, header + 32, 8))),
        ("function decodes memory only", word("declared command", 0, lambda value: value & ~0x4)),
        ("driver reports another port count", text(edit(transcript, RUNNING, lambda m: replace_group(m, "ports", plus(m.group("ports"), -1))))),
        ("CONFIG holds another slot count", word("operational", 14, lambda value: value + 1)),
        ("driver reports a second connected port", text(insert_before(transcript, ADDRESSED, f"[{DRIVER}] port={arm.xhci_port - 1} connected speed={arm.speed}"))),
        ("driver reports the USB3 twin port", text(edit(transcript, CONNECTED, lambda m: replace_group(m, "port", str(arm.physical_port))))),
        ("driver reports another speed", text(edit(transcript, CONNECTED, lambda m: replace_group(m, "speed", plus(m.group("speed"), 1))))),
        ("driver names another slot", text(edit(transcript, ADDRESSED, lambda m: replace_group(m, "slot", plus(m.group("slot"), 1))))),
        (
            "driver names another address on both lines",
            text(
                edit(
                    edit(transcript, ADDRESSED, lambda m: replace_group(m, "address", plus(m.group("address"), 1))),
                    DESCRIPTOR,
                    lambda m: replace_group(m, "address", plus(m.group("address"), 1)),
                )
            ),
        ),
        (
            "driver reports address 0 on both lines",
            text(
                edit(
                    edit(transcript, ADDRESSED, lambda m: replace_group(m, "address", "0")),
                    DESCRIPTOR,
                    lambda m: replace_group(m, "address", "0"),
                )
            ),
        ),
        ("driver reports the other model's descriptor", text(edit(transcript, DESCRIPTOR, other_descriptor))),
        ("driver never halted", text(edit(transcript, HALTED, lambda _m: ""))),
        ("driver received no interrupt", text(edit(transcript, HALTED, lambda m: replace_group(m, "interrupts", "0")))),
        ("driver faulted", text(insert_before(transcript, RECLAIM, "SLIME_GRAPH component fault task=9 kind=VmFault address=Some(0)"))),
        ("explicit driver failure", text(insert_before(transcript, HEALTHY, f"[{DRIVER}] fail: injected control"))),
        ("driver held no DMA", text(edit(transcript, RECLAIM, lambda m: set_field(m.group(0), "pre_dma_pages", 0)))),
        ("DMA held past the budget", text(edit(transcript, RECLAIM, lambda m: set_field(m.group(0), "pre_dma_pages", budget.dma_pages + 1)))),
        ("exit reclaim left DMA pages", text(edit(transcript, RECLAIM, lambda m: set_field(m.group(0), "post_dma_pages", 1)))),
        ("exit reclaim missing", text(edit(transcript, RECLAIM, lambda _m: ""))),
        ("controller still running", word("operational", 1, lambda value: value & ~0x1)),
        ("controller interrupts disabled", word("operational", 0, lambda value: value & ~0x4)),
        ("host system error", word("operational", 1, lambda value: value | 0x4)),
        ("DCBAAP never programmed", text(set_word(set_word(transcript, reads["operational"], 12, 0), reads["operational"], 13, 0))),
        ("device port not enabled", word("ports", port_index, lambda value: value & ~0x2)),
        ("device port in another link state", word("ports", port_index, lambda value: value | (3 << 5))),
        ("empty port reports a device", word("ports", empty_index, lambda value: value | 0x1)),
        ("interrupter disabled", word("interrupter", 0, lambda value: value & ~0x2)),
        ("interrupt left pending", word("interrupter", 0, lambda value: value | 0x1)),
        ("event handler left busy", word("interrupter", 6, lambda value: value | 0x8)),
        ("guest output repeats a monitor command", text(spoof_reply(transcript, reads["declared command"]))),
        ("driver never reset the controller", Boot(transcript, drop_event(trace, "usb_xhci_reset", 1), capture)),
        ("controller never ran", traced(r"^usb_xhci_run.*\n", "")),
        ("controller never stopped", traced(r"^usb_xhci_stop.*\n", "")),
        ("another port reset", traced(r"^(usb_xhci_port_reset port )\d+", rf"\g<1>{arm.xhci_port - 1}")),
        ("Enable Slot missing", traced(r"^usb_xhci_slot_enable .*\n", "")),
        ("Address Device names another port", traced(r"^(usb_xhci_slot_address slotid \d+, port )\d+", rf"\g<1>{arm.physical_port + 1}")),
        ("transfer returned 8 bytes", traced(r"^(usb_xhci_xfer_success .*: len )18", r"\g<1>8")),
        ("a transfer failed", traced(r"^(usb_xhci_xfer_success .*)$", r"\1\nusb_xhci_xfer_error 0x1: ret -3")),
        ("line never raised", traced(rf"^gic_set_irq irq {route} level 1 .*\n", "", 0)),
        ("CPU never acknowledged the line", traced(rf"^gic_acknowledge_irq v?cpu \d+ acknowledged irq {route}\n", "", 0)),
        ("line never lowered", traced(rf"^gic_set_irq irq {route} level 0 .*\n", "", 0)),
        ("interrupt arrives on another line", traced(rf"^(gic_\w+ .*irq ){route}\b", rf"\g<1>{route + 1}", 0)),
        ("trace holds a foreign line", traced(r"^(usb_xhci_run.*)$", r"\1\nusb_xhci_port_link port 6, pls 0")),
        ("request at the default address", captured(0, lambda data, header: data.__setitem__(header + 11, 0))),
        ("request for another descriptor", captured(0, setup_byte(3, 0x02))),
        ("completion carries an error", captured(1, lambda data, header: struct.pack_into("<i", data, header + 28, -121))),
        ("device returned other bytes", captured(1, flip_last_data_byte)),
        ("device saw a second transfer", Boot(transcript, trace, duplicate_records(capture))),
        ("device saw the request alone", Boot(transcript, trace, capture[: record_offset(capture, 1)])),
    )
    slot = int(single(ADDRESSED, transcript, "addressed device").group("slot"))

    def data_byte(index: int, value: int) -> Callable[[bytearray, int], None]:
        return lambda data, header: data.__setitem__(header + USBMON.size + index, value)

    def other_configuration(match: re.Match[str]) -> str:
        other = TABLET if arm.key is not None else KEYBOARD
        return replace_group(match, "bytes", other.configuration.hex())

    hid_cases: tuple[tuple[str, Boot], ...] = (
        ("configuration names another port", text(edit(transcript, CONFIGURATION, lambda m: replace_group(m, "port", plus(m.group("port"), -1))))),
        ("configuration reported after the halt", text(move_line_before(transcript, HALTED, CONFIGURATION))),
        ("driver reports the other model's configuration", text(edit(transcript, CONFIGURATION, other_configuration))),
        ("driver reports the configuration header only", text(edit(transcript, CONFIGURATION, lambda m: replace_group(m, "bytes", arm.configuration[:CONFIGURATION_HEADER].hex())))),
        ("configuration header read for 18 bytes", captured(2, setup_byte(6, 18))),
        ("device returned another configuration", captured(5, flip_last_data_byte)),
        ("Configure Endpoint after the stop", traced(r"^(usb_xhci_stop.*)$", rf"\1\nusb_xhci_slot_configure slotid {slot}")),
        ("transfer of a malformed length", traced(r"^(usb_xhci_xfer_success \S+ len )9$", r"\g<1>x9")),
    )
    if arm.key is not None and arm.usage is not None:
        other = KEYBOARD_HIGH_SPEED if arm is KEYBOARD else KEYBOARD
        assert other.usage is not None
        healthy = HEALTHY.search(transcript)
        if healthy is None:
            fail("control needs the graph health line")
        healthy_last = transcript[: healthy.start()] + transcript[healthy.end() + 1 :] + "\n" + healthy.group(0)
        echo = sendkey_line(transcript)
        parsed = parse_capture(capture)
        submission, press, release = (
            next(index for index, record in enumerate(parsed) if record.kind == "S" and record.xfer_type == XFER_INTERRUPT),
            *[index for index, record in enumerate(parsed) if record.kind == "C" and record.xfer_type == XFER_INTERRUPT],
        )
        unsent = transcript[: echo.start()] + transcript[echo.end() + 1 :]
        hid_cases += (
            ("driver reports no boot keyboard", text(edit(transcript, READY, lambda _m: f"[{DRIVER}] no boot keyboard port={arm.xhci_port}"))),
            ("driver also reports no boot keyboard", text(insert_before(transcript, HALTED, f"[{DRIVER}] no boot keyboard port={arm.xhci_port}"))),
            ("ready names another slot", text(edit(transcript, READY, lambda m: replace_group(m, "slot", plus(m.group("slot"), 1))))),
            ("ready names endpoint 0x82", text(edit(transcript, READY, lambda m: replace_group(m, "endpoint", "82")))),
            ("ready names configuration 2", text(edit(transcript, READY, lambda m: replace_group(m, "configuration", "2")))),
            ("ready reported before the configuration", text(move_line_before(transcript, READY, CONFIGURATION))),
            ("press reported before ready", text(move_line_before(transcript, KEY, READY))),
            ("press names another usage", text(edit(transcript, KEY, lambda m: replace_group(m, "usage", f"{other.usage:02x}")))),
            ("press reports another key", text(edit(transcript, KEY, lambda m: replace_group(m, "report", press_report(other.usage).hex())))),
            ("release reports a held key", text(edit(transcript, KEY, lambda m: replace_group(m, "report", press_report(arm.usage).hex()), 1))),
            ("release missing", text(edit(transcript, KEY, lambda _m: "", 1))),
            ("a second press", text(insert_before(transcript, HALTED, f"[{DRIVER}] key press usage=0x{arm.usage:02x} report={press_report(arm.usage).hex()}"))),
            ("key sent before the ready line", text(insert_before(unsent, READY, echo.group(0)))),
            ("key never sent", text(unsent)),
            ("monitor read before the guest finished", text(healthy_last)),
            ("Configure Endpoint missing", traced(r"^usb_xhci_slot_configure .*\n", "")),
            ("Configure Endpoint before the configuration read", Boot(transcript, move_event(trace, "usb_xhci_slot_configure", "usb_xhci_xfer_success", after=False), capture)),
            ("a second Configure Endpoint", traced(r"^(usb_xhci_slot_configure .*)$", r"\1\n\1")),
            ("another endpoint enabled", traced(r"^(usb_xhci_ep_enable slotid \d+, epid )3$", r"\g<1>5")),
            ("interrupt doorbell before SET_PROTOCOL", Boot(transcript, move_trace_line(trace, r"usb_xhci_ep_kick slotid \d+, epid 3,", r"usb_xhci_xfer_success \S+ len 9$"), capture)),
            ("interrupt transfer never waited", Boot(transcript, trace, capture[: record_offset(capture, submission)] + capture[record_offset(capture, press - 1) :])),
            ("interrupt transfer returned 4 bytes", traced(r"^(usb_xhci_xfer_success \S+ len )8$", r"\g<1>4")),
            ("a third interrupt transfer", traced(r"^(usb_xhci_stop)", r"usb_xhci_xfer_success 0x1: len 8\n\1")),
            ("SET_CONFIGURATION selects configuration 2", captured(6, setup_byte(2, 2))),
            ("SET_CONFIGURATION failed", captured(7, lambda data, header: struct.pack_into("<i", data, header + 28, -121))),
            ("SET_PROTOCOL selects the report protocol", captured(8, setup_byte(2, 1))),
            ("SET_PROTOCOL to interface 1", captured(8, setup_byte(4, 1))),
            ("interrupt transfer on endpoint 0x82", captured(submission, lambda data, header: data.__setitem__(header + 10, 0x82))),
            ("interrupt transfer recorded as bulk", captured(press, lambda data, header: data.__setitem__(header + 9, 3))),
            ("press carries another key", captured(press, data_byte(2, other.usage))),
            ("release carries a held key", captured(release, data_byte(2, arm.usage))),
            ("a retried submission names another endpoint", captured(release - 1, lambda data, header: data.__setitem__(header + 10, 0x82))),
            ("device never returned the release", Boot(transcript, trace, capture[: record_offset(capture, release)])),
            ("device returned a third report", Boot(transcript, trace, capture + capture[record_offset(capture, release - 1) :])),
        )
    else:
        hid_cases += (
            ("driver claims a boot keyboard on the tablet", text(edit(transcript, NO_KEYBOARD, lambda _m: f"[{DRIVER}] boot keyboard slot={slot} port={arm.xhci_port} configuration=1 endpoint=0x81 ready"))),
            ("refusal names another port", text(edit(transcript, NO_KEYBOARD, lambda m: replace_group(m, "port", plus(m.group("port"), -1))))),
            ("refusal missing", text(edit(transcript, NO_KEYBOARD, lambda _m: ""))),
            ("harness sent a key to the tablet", text(insert_before(transcript, HEALTHY, "(qemu) sendkey a"))),
            ("Configure Endpoint on the tablet", traced(r"^(usb_xhci_stop)", rf"usb_xhci_slot_configure slotid {slot}\n\1")),
            ("device saw a record after the configuration read", Boot(transcript, trace, capture + capture[record_offset(capture, len(parse_capture(capture)) - 1) :])),
            ("doorbell for endpoint 1 IN on the tablet", traced(r"^(usb_xhci_stop)", rf"usb_xhci_ep_kick slotid {slot}, epid 3, streamid 0\n\1")),
            ("SET_CONFIGURATION on the tablet", traced(r"^(usb_xhci_stop)", r"usb_xhci_xfer_success 0x1: len 0\n\1")),
        )
    cases += hid_cases
    mutations = [(label, lambda mutated=mutated: judge_boot(arm, mutated, host, budget, version)) for label, mutated in cases]
    rotated = replace(host, interrupt_map=tuple((device, pin, (spi - 3 + 1) % 4 + 3) for device, pin, spi in host.interrupt_map))
    mutations.append(("judge model with another INTx route", lambda: judge_boot(arm, boot, rotated, budget, version)))
    return run_controls(tuple(mutations))


def manifest_controls(manifest: dict) -> int:
    def mutated(change: Callable[[dict], None]) -> dict:
        copy = json.loads(json.dumps(manifest))
        change(copy)
        return copy

    def hardware(copy: dict, kind: str) -> dict:
        return next(grant for grant in copy["grants"] if grant.get("capabilityKind") == kind)

    def declared(copy: dict) -> dict:
        return next(entry for entry in copy["ioResourceBudget"] if entry.get("pciFunction") is not None)

    cases: tuple[tuple[str, dict], ...] = (
        ("driver holds no DMA account", mutated(lambda c: c["grants"].remove(hardware(c, "dmaAccount")))),
        ("a hardware grant targets init", mutated(lambda c: hardware(c, "mmioRegion").update(target="init"))),
        ("budget declares no DMA pages", mutated(lambda c: declared(c).update(dmaPages=0))),
        ("budget declares another function", mutated(lambda c: declared(c)["pciFunction"].update(device=4))),
        ("a second declared function", mutated(lambda c: c["ioResourceBudget"].append(json.loads(json.dumps(declared(c)))))),
        ("a second driver instance", mutated(lambda c: c["instances"].append({**next(i for i in c["instances"] if i.get("executable") == DRIVER), "name": "xhci-driver-b"}))),
        ("the function's budget belongs to init", mutated(lambda c: declared(c).update(holder="init"))),
        ("the budget grants a 4 KiB BAR", mutated(lambda c: declared(c).update(mmioBytes=4096))),
    )
    return run_controls(tuple((label, lambda value=value: judge_manifest(value)) for label, value in cases))


# --------------------------------------------------------------------------- driver


def read_manifest() -> dict:
    if not MANIFEST.is_file():
        fail(f"{MANIFEST.relative_to(ROOT)} does not exist; the {XHCI_CLOSURE} composition has not landed")
    environment = dict(os.environ)
    environment["ZUTAI_STDLIB_ROOT"] = str(STDLIB)
    decoded = subprocess.run(
        [str(binary()), "json", str(MANIFEST)],
        cwd=ROOT,
        env=environment,
        check=False,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    if decoded.returncode:
        fail(f"cannot decode {MANIFEST.relative_to(ROOT)}: {decoded.stderr.strip()}")
    try:
        return json.loads(decoded.stdout)
    except json.JSONDecodeError as error:
        fail(f"cannot parse decoded {MANIFEST.relative_to(ROOT)}: {error}")


def build_image() -> Path:
    try:
        built = build_closure_image(XHCI_CLOSURE)
    except ClosureImageError as error:
        fail(str(error))
    if sha256_file(built.image, fail) != built.digest():
        fail(f"{built.image} changed after it was built")
    return built.image


def key_input(key: str) -> str:
    """Ctrl-A c to the monitor, one `sendkey`, and Ctrl-A c back to the guest."""
    return f"\x01csendkey {key}\n\x01c"


def boot(image: Path, arm: Arm, reads: tuple[MonitorRead, ...], version: str) -> Boot:
    with tempfile.TemporaryDirectory(prefix=f"slime-xhci-{arm.name}-") as directory:
        trace_path = Path(directory) / "trace.log"
        capture_path = Path(directory) / "device.pcap"
        tracing: list[str] = []
        for event in TRACE_EVENTS:
            tracing += ["-trace", event]
        terminal = re.compile(rf"^{re.escape(version)}$|" + "|".join(FAILURE_MARKERS))
        steps: list[tuple[tuple[re.Pattern[str], ...], str]] = []
        if arm.key is not None:
            # The key goes in only once the driver's interrupt transfer is queued:
            # the driver's port reset empties the device's event queue. It also
            # waits for init's teardown, so the monitor's banner and echo do not
            # split a root line.
            steps.append(((READY, INIT_RECLAIMED), key_input(arm.key)))
        steps.append(((HEALTHY,), monitor_input(tuple(read.command() for read in reads))))
        transcript = run_plane(
            image=image,
            timeout=TIMEOUT,
            terminal_condition=terminal,
            fail=fail,
            pins_path=PINS,
            additional_arguments=(*CONTROLLER, *arm.device_arguments(capture_path), *tracing, "-D", str(trace_path)),
            input_steps=tuple(steps),
        )
        if not trace_path.is_file() or not capture_path.is_file():
            fail(f"the {arm.name} boot left no trace or no device capture")
        return Boot(transcript, trace_path.read_text(), capture_path.read_bytes())


def main() -> None:
    parser = argparse.ArgumentParser(description="Boot and check the seL4 xHCI descriptor and boot keyboard plane")
    parser.parse_args()
    if Path.cwd().resolve() != ROOT:
        fail(f"run from repository root: {ROOT}")
    profile = load_qemu_profile(fail, PINS)
    version = str(profile["qemu_version"])
    host = parse_pcie_host(dump_device_tree(profile, fail), fail)
    manifest = read_manifest()
    image = build_image()
    reads = monitor_reads(host)
    boots = [(arm, boot(image, arm, reads, version)) for arm in ARMS]
    try:
        cases, budget = judge_manifest(manifest)
        for arm, result in boots:
            cases += judge_boot(arm, result, host, budget, version)
    except Refusal as error:
        fail(str(error))
    refused = manifest_controls(manifest)
    for arm, result in boots:
        refused += boot_controls(arm, result, host, budget, version)
    devloop_observations.record(casesObserved=cases, negativeControlsRefused=refused)
    print(
        "seL4 xHCI plane check: a userspace driver addressed one device per boot, read the descriptors its "
        "QEMU model holds, and read a boot keyboard's press and release, under interrupts and with DMA; "
        f"cases={cases} controls-refused={refused}"
    )


if __name__ == "__main__":
    main()
