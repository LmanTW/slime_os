#![no_std]
#![no_main]

//! A userspace xHCI driver that addresses the one device attached to a root
//! port, reads its device descriptor and its configuration, and, for a boot
//! keyboard, reads one key's press and release. For a bulk-only mass storage
//! device it reads the device's identity, its capacity, and its first and
//! last blocks.
//!
//! The driver holds one PCI function's BAR 0, its interrupt source and one DMA
//! account, all granted by its generation. It never learns the function's bus
//! address or interrupt number: it maps the BAR it was granted, places every
//! xHCI structure in pages its own DMA account mapped, and writes into the
//! controller only the device addresses that mapping returned.
//!
//! Events arrive by interrupt. The root dispatches each arrival of the line to
//! the driver's declared wait-set badge. On each wake the driver clears the
//! interrupter's pending bit, drains the event ring, releases the event
//! handler, and only then acknowledges the arrival: INTx is level-triggered,
//! so an acknowledgement before the clear would fire the line again.
//!
//! A boot keyboard is an interface of class 3, subclass 1 and protocol 1 with
//! an interrupt IN endpoint. For one, the driver configures that endpoint
//! before SET_CONFIGURATION and SET_PROTOCOL(boot), and queues exactly one
//! interrupt transfer at a time: the event loop keeps only the first event
//! that matches, so a second queued transfer could complete unseen. It rings
//! the endpoint's doorbell before it reports that the keyboard is ready, so the
//! device has no report when the transfer first runs.
//!
//! A mass storage device is an interface of class 8, subclass 6 and protocol
//! 0x50 with a bulk IN and a bulk OUT endpoint. The driver configures both,
//! then sends SCSI commands one at a time: each is a command block wrapper on
//! bulk OUT, an optional data stage and a command status wrapper on bulk IN,
//! with one transfer queued at a time for the same reason as the keyboard's.
//! For any other device it configures nothing.
//!
//! The driver stops the controller before it exits and keeps its DMA pages,
//! which the root's exit reclaim takes: a running controller could otherwise
//! write an event into a page the root had already reclaimed.

use core::sync::atomic::{Ordering, fence};

use slime_rt::console_line::Line;
use slime_rt::wait_set::Kind;
use slime_rt::{WaitSet, exit, io_device_bind, io_irq_ack, io_mmio_map, io_queue_map, yield_now};

mod block;

slime_rt::entry!(main);

const DEVICE_SLOT: u32 = 0;
const MMIO_SLOT: u32 = 1;
const INTERRUPT_SLOT: u32 = 2;
const DMA_SLOT: u32 = 3;
/// The driver's one declared notification, which the root signals.
const WAKE_SLOT: u32 = 0;

/// Where BAR 0 is mapped in this task, and its size: qemu-xhci's 16 KiB.
const BAR_BASE: u64 = 0x0000_0014_0000_0000;
const BAR_BYTES: u32 = 0x4000;
/// Where the DMA pages are mapped in this task.
const DMA_BASE: u64 = 0x0000_0020_0003_0000;
const PAGE: usize = 4096;
const DMA_PAGES: u32 = 4;

// The layout of the DMA pages. Every structure is 64-byte aligned, as xHCI
// requires of rings, contexts and the segment table.
/// Page 0: the device context base address array (one entry per slot).
const DCBAA: usize = 0;
/// Page 0: the event ring segment table, one entry.
const ERST: usize = 0x800;
/// Page 0: the buffer every control transfer reads into.
const BUFFER: usize = 0xC00;
/// Page 0: the buffer of the boot keyboard's reports.
const REPORT: usize = 0xE00;
/// Page 1: the command ring.
const COMMAND_RING: usize = PAGE;
/// Page 1: the boot keyboard endpoint's transfer ring.
const INTERRUPT_RING: usize = PAGE + 0x400;
/// Page 1: endpoint 0's transfer ring.
const EP0_RING: usize = PAGE + 0x800;
/// Page 1: the mass storage device's bulk OUT transfer ring.
const BULK_OUT_RING: usize = PAGE + 0xC00;
/// Page 1: the mass storage device's bulk IN transfer ring.
const BULK_IN_RING: usize = PAGE + 0xD00;
/// Page 2: the one event ring segment.
const EVENT_RING: usize = 2 * PAGE;
const EVENT_TRBS: usize = 64;
/// Page 2: the command block wrapper of one bulk-only transport command.
const CBW: usize = 2 * PAGE + 0x400;
/// Page 2: the command status wrapper of one bulk-only transport command.
const CSW: usize = 2 * PAGE + 0x440;
/// Page 2: the output device context of the addressed slot.
const OUTPUT_CONTEXT: usize = 2 * PAGE + 0x800;
/// Page 3: the input context of Address Device, then of Configure Endpoint.
/// At 64 bytes per context, its 33 contexts end at 0x840.
const INPUT_CONTEXT: usize = 3 * PAGE;
/// Page 3: the data stage buffer of one bulk-only transport command.
const BLOCK: usize = 3 * PAGE + 0xC00;
const BLOCK_MAX: usize = PAGE - 0xC00;
const RING_TRBS: usize = 16;
const TRB_BYTES: usize = 16;

// Capability registers.
const CAPLENGTH: usize = 0x00;
const HCSPARAMS1: usize = 0x04;
const HCSPARAMS2: usize = 0x08;
const HCCPARAMS1: usize = 0x10;
const DBOFF: usize = 0x14;
const RTSOFF: usize = 0x18;
// Operational registers, from the operational base.
const USBCMD: usize = 0x00;
const USBSTS: usize = 0x04;
const PAGESIZE: usize = 0x08;
const CRCR: usize = 0x18;
const DCBAAP: usize = 0x30;
const CONFIG: usize = 0x38;
const PORTSC: usize = 0x400;
// Interrupter 0, from the runtime base.
const IMAN: usize = 0x20;
const IMOD: usize = 0x24;
const ERSTSZ: usize = 0x28;
const ERSTBA: usize = 0x30;
const ERDP: usize = 0x38;

const USBCMD_RUN: u32 = 1 << 0;
const USBCMD_RESET: u32 = 1 << 1;
const USBCMD_INTERRUPTS: u32 = 1 << 2;
const USBSTS_HALTED: u32 = 1 << 0;
const USBSTS_EVENT: u32 = 1 << 3;
const USBSTS_NOT_READY: u32 = 1 << 11;
const IMAN_PENDING: u32 = 1 << 0;
const IMAN_ENABLE: u32 = 1 << 1;
const ERDP_BUSY: u64 = 1 << 3;
const CRCR_CYCLE: u64 = 1;

const PORTSC_CONNECTED: u32 = 1 << 0;
const PORTSC_ENABLED: u32 = 1 << 1;
const PORTSC_RESET: u32 = 1 << 4;
/// The bits a PORTSC write keeps as read: link state, power, indicator, and
/// the wake enables. Every other writable bit either clears on a written one
/// (the enable and change bits) or starts an action (reset).
const PORTSC_PRESERVE: u32 = (0xF << 5) | (1 << 9) | (0x3 << 14) | (0x7 << 25);
/// The change bits, each cleared by writing it as one.
const PORTSC_CHANGES: u32 = 0x7F << 17;

const TRB_NORMAL_CYCLE: u32 = 1;
const TRB_TOGGLE_CYCLE: u32 = 1 << 1;
const TRB_CHAIN: u32 = 1 << 4;
const TRB_IOC: u32 = 1 << 5;
const TRB_IDT: u32 = 1 << 6;
const TRB_NORMAL: u32 = 1;
const TRB_SETUP: u32 = 2;
const TRB_DATA: u32 = 3;
const TRB_STATUS: u32 = 4;
const TRB_LINK: u32 = 6;
const TRB_ENABLE_SLOT: u32 = 9;
const TRB_ADDRESS_DEVICE: u32 = 11;
const TRB_CONFIGURE_ENDPOINT: u32 = 12;
const TRB_TRANSFER_EVENT: u32 = 32;
const TRB_COMMAND_COMPLETION: u32 = 33;
const TRB_PORT_STATUS_CHANGE: u32 = 34;
const COMPLETION_SUCCESS: u32 = 1;
const COMPLETION_SHORT_PACKET: u32 = 13;
/// A setup or data stage's transfer direction: device-to-host.
const DIRECTION_IN: u32 = 1 << 16;
/// The setup stage's transfer type: no data stage, or an IN data stage.
const TRANSFER_NONE: u32 = 0;
const TRANSFER_IN: u32 = 3 << 16;
/// The device context index of endpoint 0.
const CONTROL_DCI: u32 = 1;
/// The endpoint context types of a bulk OUT, a bulk IN and an interrupt IN
/// endpoint.
const EP_BULK_OUT: u32 = 2;
const EP_BULK_IN: u32 = 6;
const EP_INTERRUPT_IN: u32 = 7;

const SPEED_FULL: u32 = 1;
const SPEED_HIGH: u32 = 3;
const SPEED_SUPER: u32 = 4;
/// USB 2.0 GET_DESCRIPTOR(DEVICE) for 18 bytes, device-to-host.
const GET_DEVICE_DESCRIPTOR: [u8; 8] = [0x80, 0x06, 0x00, 0x01, 0x00, 0x00, 0x12, 0x00];
const DESCRIPTOR_BYTES: usize = 18;
/// The configuration descriptor's own length, which holds wTotalLength.
const CONFIGURATION_HEADER: usize = 9;
/// The longest configuration the driver reads: its report line must fit one
/// console record.
const CONFIGURATION_MAX: usize = 64;
const DESCRIPTOR_INTERFACE: u8 = 4;
const DESCRIPTOR_ENDPOINT: u8 = 5;
const DESCRIPTOR_SUPERSPEED_COMPANION: u8 = 0x30;
const CLASS_HID: u8 = 3;
const SUBCLASS_BOOT: u8 = 1;
const PROTOCOL_KEYBOARD: u8 = 1;
/// Mass storage, the SCSI transparent command set, bulk-only transport.
const CLASS_MASS_STORAGE: u8 = 8;
const SUBCLASS_SCSI: u8 = 6;
const PROTOCOL_BULK_ONLY: u8 = 0x50;
const REPORT_BYTES: usize = 8;
const CBW_SIGNATURE: u32 = 0x4342_5355;
const CSW_SIGNATURE: u32 = 0x5342_5355;
const CBW_BYTES: usize = 31;
const CSW_BYTES: usize = 13;
const INQUIRY_BYTES: usize = 36;
const SENSE_BYTES: usize = 18;
const CAPACITY_BYTES: usize = 8;
/// The one block size the driver reads.
const BLOCK_BYTES: usize = 512;
/// The bytes of one block line: four lines hold a block within one record.
const BLOCK_LINE_BYTES: usize = 128;
/// Polls of a controller register before the driver gives up on it.
const MAX_POLLS: usize = 100_000;
/// Wakes one event may take before the driver gives up on it.
const MAX_WAKES: usize = 16;

fn main(_startup_arg: u32) {
    let device = io_device_bind(DEVICE_SLOT).unwrap_or_else(|_| fail(b"device bind"));
    let epoch = device.epoch;
    io_mmio_map(DEVICE_SLOT, MMIO_SLOT, epoch, BAR_BASE, 0, BAR_BYTES)
        .unwrap_or_else(|_| fail(b"map bar 0"));
    let dma =
        io_queue_map(DMA_SLOT, epoch, DMA_BASE, DMA_PAGES).unwrap_or_else(|_| fail(b"dma map"));
    dma_bytes().fill(0);
    let mut set = WaitSet::declared(WAKE_SLOT).unwrap_or_else(|_| fail(b"wait set"));
    let source = set
        .register_slot(Kind::Interrupt, INTERRUPT_SLOT)
        .unwrap_or_else(|_| fail(b"interrupt source"));
    io_irq_ack(INTERRUPT_SLOT, epoch, 0).unwrap_or_else(|_| fail(b"interrupt bind"));

    // A generation that wires a block client to this driver binds the
    // client's request notification. Without one, the driver reads its fixed
    // commands and serves nothing.
    let mut service = block::Service::bind(epoch, device.device);

    let mut xhci = Controller::new(dma.iova, epoch, set, source.badge);
    let (slots, ports) = xhci.reset_and_run();
    Line::<128>::new()
        .bytes(b"[xhci-driver] controller running slots=")
        .decimal(u64::from(slots))
        .bytes(b" ports=")
        .decimal(u64::from(ports))
        .bytes(b" epoch=")
        .decimal(epoch)
        .bytes(b"\n")
        .emit();

    let port = xhci.connected_port(ports);
    let speed = xhci.reset_port(port);
    Line::<96>::new()
        .bytes(b"[xhci-driver] port=")
        .decimal(u64::from(port))
        .bytes(b" connected speed=")
        .decimal(u64::from(speed))
        .bytes(b"\n")
        .emit();

    let slot = xhci.enable_slot();
    let address = xhci.address_device(slot, port, speed);
    Line::<96>::new()
        .bytes(b"[xhci-driver] slot=")
        .decimal(u64::from(slot))
        .bytes(b" port=")
        .decimal(u64::from(port))
        .bytes(b" address=")
        .decimal(u64::from(address))
        .bytes(b"\n")
        .emit();

    let descriptor = xhci.read_device_descriptor(slot);
    Line::<128>::new()
        .bytes(b"[xhci-driver] device descriptor port=")
        .decimal(u64::from(port))
        .bytes(b" address=")
        .decimal(u64::from(address))
        .bytes(b" bytes=")
        .hex_bytes(&descriptor)
        .bytes(b"\n")
        .emit();

    let (configuration, length) = xhci.read_configuration(slot);
    let configuration = &configuration[..length];
    Line::<192>::new()
        .bytes(b"[xhci-driver] configuration port=")
        .decimal(u64::from(port))
        .bytes(b" address=")
        .decimal(u64::from(address))
        .bytes(b" bytes=")
        .hex_bytes(configuration)
        .bytes(b"\n")
        .emit();

    if let Some(keyboard) = boot_keyboard(configuration) {
        read_key(&mut xhci, slot, port, speed, &keyboard);
    } else if let Some(storage) = mass_storage(configuration) {
        read_storage(&mut xhci, slot, port, speed, &storage, service.take());
    } else {
        Line::<96>::new()
            .bytes(b"[xhci-driver] no boot keyboard port=")
            .decimal(u64::from(port))
            .bytes(b"\n")
            .emit();
    }

    if service.is_some() {
        fail(b"block client without a mass storage device");
    }

    let interrupts = xhci.halt();
    Line::<96>::new()
        .bytes(b"[xhci-driver] controller halted interrupts=")
        .decimal(interrupts)
        .bytes(b"\n")
        .emit();
    Line::<96>::new()
        .bytes(b"[xhci-driver] xhci descriptor plane complete\n")
        .emit();
    exit(0);
}

/// Configure the boot keyboard, then report one key's press and release.
fn read_key(xhci: &mut Controller, slot: u8, port: u32, speed: u32, keyboard: &Keyboard) {
    // xHCI's interval is 2^n microframes: a full-speed bInterval counts
    // frames, a high-speed one is already the exponent plus one.
    let interval = match speed {
        SPEED_FULL => (u32::from(keyboard.interval).max(1) * 8)
            .ilog2()
            .clamp(3, 10),
        _ => u32::from(keyboard.interval).clamp(1, 16) - 1,
    };
    xhci.configure_endpoints(
        slot,
        port,
        speed,
        &[EndpointSetup {
            dci: keyboard.dci(),
            kind: EP_INTERRUPT_IN,
            max_packet: u32::from(keyboard.max_packet),
            burst: 0,
            interval,
            ring: INTERRUPT_RING,
            average: REPORT_BYTES as u32,
            payload: u32::from(keyboard.max_packet),
        }],
    );
    xhci.control(
        slot,
        [
            0x00,
            0x09,
            keyboard.configuration,
            0x00,
            0x00,
            0x00,
            0x00,
            0x00,
        ],
        0,
    );
    xhci.control(
        slot,
        [0x21, 0x0B, 0x00, 0x00, keyboard.interface, 0x00, 0x00, 0x00],
        0,
    );
    // The doorbell rings before the ready line: the key the harness sends
    // after that line must find the transfer already waiting.
    let pending = xhci.queue_report(slot, keyboard.dci());
    Line::<128>::new()
        .bytes(b"[xhci-driver] boot keyboard slot=")
        .decimal(u64::from(slot))
        .bytes(b" port=")
        .decimal(u64::from(port))
        .bytes(b" configuration=")
        .decimal(u64::from(keyboard.configuration))
        .bytes(b" endpoint=0x")
        .hex_bytes(&[keyboard.endpoint])
        .bytes(b" ready\n")
        .emit();

    let press = xhci.wait_report(slot, keyboard.dci(), pending);
    // One key and no modifier: every byte but the first key slot is zero.
    let usage = press[2];
    if usage == 0
        || press
            .iter()
            .enumerate()
            .any(|(at, byte)| at != 2 && *byte != 0)
    {
        fail(b"press report is not one key");
    }
    report_key(b"press", usage, &press);
    let pending = xhci.queue_report(slot, keyboard.dci());
    let release = xhci.wait_report(slot, keyboard.dci(), pending);
    if release != [0; REPORT_BYTES] {
        fail(b"release report holds a key");
    }
    report_key(b"release", usage, &release);
}

fn report_key(action: &[u8], usage: u8, report: &[u8; REPORT_BYTES]) {
    Line::<96>::new()
        .bytes(b"[xhci-driver] key ")
        .bytes(action)
        .bytes(b" usage=0x")
        .hex_bytes(&[usage])
        .bytes(b" report=")
        .hex_bytes(report)
        .bytes(b"\n")
        .emit();
}

/// The boot keyboard interface of a configuration and its interrupt IN endpoint.
struct Keyboard {
    configuration: u8,
    interface: u8,
    endpoint: u8,
    max_packet: u16,
    interval: u8,
}

impl Keyboard {
    /// The endpoint's device context index: twice its number, plus one for IN.
    fn dci(&self) -> u32 {
        2 * u32::from(self.endpoint & 0x0F) + 1
    }
}

/// The first interface of class 3, subclass 1 and protocol 1 that holds an
/// interrupt IN endpoint, or `None`.
fn boot_keyboard(configuration: &[u8]) -> Option<Keyboard> {
    let value = configuration[5];
    let mut at = 0;
    let mut interface = None;
    while at + 2 <= configuration.len() {
        let length = usize::from(configuration[at]);
        if length < 2 || at + length > configuration.len() {
            fail(b"configuration descriptor overruns");
        }
        let descriptor = &configuration[at..at + length];
        match descriptor[1] {
            DESCRIPTOR_INTERFACE if length >= 9 => {
                interface = (descriptor[5..8] == [CLASS_HID, SUBCLASS_BOOT, PROTOCOL_KEYBOARD])
                    .then_some(descriptor[2]);
            }
            DESCRIPTOR_ENDPOINT if length >= 7 => {
                if let Some(number) = interface
                    && descriptor[2] & 0x80 != 0
                    && descriptor[3] & 0x3 == 0x3
                {
                    return Some(Keyboard {
                        configuration: value,
                        interface: number,
                        endpoint: descriptor[2],
                        max_packet: u16::from_le_bytes([descriptor[4], descriptor[5]]) & 0x7FF,
                        interval: descriptor[6],
                    });
                }
            }
            _ => {}
        }
        at += length;
    }
    None
}

/// A bulk-only mass storage interface and its two bulk endpoints.
struct Storage {
    configuration: u8,
    interface: u8,
    bulk_in: BulkEndpoint,
    bulk_out: BulkEndpoint,
}

#[derive(Clone, Copy)]
struct BulkEndpoint {
    address: u8,
    max_packet: u16,
    /// bMaxBurst of the endpoint's SuperSpeed companion, or 0 without one.
    burst: u8,
}

impl BulkEndpoint {
    /// The endpoint's device context index: twice its number, plus one for IN.
    fn dci(&self) -> u32 {
        2 * u32::from(self.address & 0x0F) + u32::from(self.address >> 7)
    }
}

/// The first interface of class 8, subclass 6 and protocol 0x50 that holds a
/// bulk IN and a bulk OUT endpoint, or `None`.
fn mass_storage(configuration: &[u8]) -> Option<Storage> {
    let value = configuration[5];
    let mut at = 0;
    let mut interface = None;
    let mut bulk_in: Option<BulkEndpoint> = None;
    let mut bulk_out: Option<BulkEndpoint> = None;
    // Whether the endpoint the next SuperSpeed companion descriptor belongs
    // to is bulk IN, bulk OUT, or no bulk endpoint.
    let mut last_in = None;
    while at + 2 <= configuration.len() {
        let length = usize::from(configuration[at]);
        if length < 2 || at + length > configuration.len() {
            fail(b"configuration descriptor overruns");
        }
        let descriptor = &configuration[at..at + length];
        match descriptor[1] {
            DESCRIPTOR_INTERFACE if length >= 9 => {
                if let (Some(number), Some(bulk_in), Some(bulk_out)) =
                    (interface, bulk_in, bulk_out)
                {
                    return Some(Storage {
                        configuration: value,
                        interface: number,
                        bulk_in,
                        bulk_out,
                    });
                }
                interface = (descriptor[5..8]
                    == [CLASS_MASS_STORAGE, SUBCLASS_SCSI, PROTOCOL_BULK_ONLY])
                .then_some(descriptor[2]);
                bulk_in = None;
                bulk_out = None;
            }
            DESCRIPTOR_ENDPOINT if length >= 7 && interface.is_some() => {
                last_in = None;
                if descriptor[3] & 0x3 == 0x2 {
                    let endpoint = BulkEndpoint {
                        address: descriptor[2],
                        max_packet: u16::from_le_bytes([descriptor[4], descriptor[5]]) & 0x7FF,
                        burst: 0,
                    };
                    let is_in = descriptor[2] & 0x80 != 0;
                    let slot = if is_in { &mut bulk_in } else { &mut bulk_out };
                    if slot.is_none() {
                        *slot = Some(endpoint);
                        last_in = Some(is_in);
                    }
                }
            }
            DESCRIPTOR_SUPERSPEED_COMPANION if length >= 6 && interface.is_some() => {
                let endpoint = match last_in {
                    Some(true) => bulk_in.as_mut(),
                    Some(false) => bulk_out.as_mut(),
                    None => None,
                };
                if let Some(endpoint) = endpoint {
                    endpoint.burst = descriptor[2];
                }
            }
            _ => {}
        }
        at += length;
    }
    match (interface, bulk_in, bulk_out) {
        (Some(number), Some(bulk_in), Some(bulk_out)) => Some(Storage {
            configuration: value,
            interface: number,
            bulk_in,
            bulk_out,
        }),
        _ => None,
    }
}

/// Configure both bulk endpoints and the configuration, then read the
/// device's identity and its capacity through SCSI commands carried by the
/// bulk-only transport. With a block client, serve the client's ring until it
/// stops; without one, read the first and last blocks.
fn read_storage(
    xhci: &mut Controller,
    slot: u8,
    port: u32,
    speed: u32,
    storage: &Storage,
    service: Option<block::Service>,
) {
    let setup = |endpoint: &BulkEndpoint, kind: u32, ring: usize| EndpointSetup {
        dci: endpoint.dci(),
        kind,
        max_packet: u32::from(endpoint.max_packet),
        burst: u32::from(endpoint.burst),
        interval: 0,
        ring,
        average: BLOCK_BYTES as u32,
        payload: 0,
    };
    xhci.configure_endpoints(
        slot,
        port,
        speed,
        &[
            setup(&storage.bulk_out, EP_BULK_OUT, BULK_OUT_RING),
            setup(&storage.bulk_in, EP_BULK_IN, BULK_IN_RING),
        ],
    );
    xhci.control(
        slot,
        [
            0x00,
            0x09,
            storage.configuration,
            0x00,
            0x00,
            0x00,
            0x00,
            0x00,
        ],
        0,
    );
    Line::<160>::new()
        .bytes(b"[xhci-driver] mass storage slot=")
        .decimal(u64::from(slot))
        .bytes(b" port=")
        .decimal(u64::from(port))
        .bytes(b" configuration=")
        .decimal(u64::from(storage.configuration))
        .bytes(b" interface=")
        .decimal(u64::from(storage.interface))
        .bytes(b" in=0x")
        .hex_bytes(&[storage.bulk_in.address])
        .bytes(b" out=0x")
        .hex_bytes(&[storage.bulk_out.address])
        .bytes(b" packet=")
        .decimal(u64::from(storage.bulk_in.max_packet))
        .bytes(b"\n")
        .emit();

    let mut bot = Bot {
        slot,
        storage,
        tag: 0,
    };
    // INQUIRY: standard data, 36 bytes.
    let inquiry = bot.command(
        xhci,
        &[0x12, 0, 0, 0, INQUIRY_BYTES as u8, 0],
        INQUIRY_BYTES,
    );
    if inquiry.status != 0 || inquiry.length != INQUIRY_BYTES {
        fail(b"inquiry failed");
    }
    Line::<128>::new()
        .bytes(b"[xhci-driver] inquiry bytes=")
        .hex_bytes(&dma_bytes()[BLOCK..BLOCK + INQUIRY_BYTES])
        .bytes(b"\n")
        .emit();

    // TEST UNIT READY. A device reports a pending unit attention here; the
    // driver reads the sense data once and asks again.
    let ready = bot.command(xhci, &[0x00, 0, 0, 0, 0, 0], 0);
    if ready.status != 0 {
        let sense = bot.command(xhci, &[0x03, 0, 0, 0, SENSE_BYTES as u8, 0], SENSE_BYTES);
        if sense.status != 0 || sense.length < 14 {
            fail(b"request sense failed");
        }
        let data = &dma_bytes()[BLOCK..BLOCK + SENSE_BYTES];
        Line::<96>::new()
            .bytes(b"[xhci-driver] sense key=0x")
            .hex_bytes(&[data[2] & 0x0F])
            .bytes(b" asc=0x")
            .hex_bytes(&[data[12]])
            .bytes(b" ascq=0x")
            .hex_bytes(&[data[13]])
            .bytes(b"\n")
            .emit();
        if bot.command(xhci, &[0x00, 0, 0, 0, 0, 0], 0).status != 0 {
            fail(b"unit not ready");
        }
    }

    // READ CAPACITY(10): the last logical block address and the block length.
    let capacity = bot.command(xhci, &[0x25, 0, 0, 0, 0, 0, 0, 0, 0, 0], CAPACITY_BYTES);
    if capacity.status != 0 || capacity.length != CAPACITY_BYTES {
        fail(b"read capacity failed");
    }
    let data = &dma_bytes()[BLOCK..BLOCK + CAPACITY_BYTES];
    let last = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
    let block = u32::from_be_bytes([data[4], data[5], data[6], data[7]]);
    Line::<96>::new()
        .bytes(b"[xhci-driver] capacity last_lba=")
        .decimal(u64::from(last))
        .bytes(b" block_bytes=")
        .decimal(u64::from(block))
        .bytes(b"\n")
        .emit();
    if block as usize != BLOCK_BYTES {
        fail(b"unsupported block size");
    }

    if let Some(service) = service {
        block::serve(xhci, &mut bot, service, u64::from(last) + 1);
        return;
    }

    for lba in [0, last] {
        // READ(10) of one block.
        let [a, b, c, d] = lba.to_be_bytes();
        let read = bot.command(xhci, &[0x28, 0, a, b, c, d, 0, 0, 1, 0], BLOCK_BYTES);
        if read.status != 0 || read.length != BLOCK_BYTES {
            fail(b"read failed");
        }
        for offset in (0..BLOCK_BYTES).step_by(BLOCK_LINE_BYTES) {
            Line::<320>::new()
                .bytes(b"[xhci-driver] block lba=")
                .decimal(u64::from(lba))
                .bytes(b" offset=")
                .decimal(offset as u64)
                .bytes(b" bytes=")
                .hex_bytes(&dma_bytes()[BLOCK + offset..BLOCK + offset + BLOCK_LINE_BYTES])
                .bytes(b"\n")
                .emit();
        }
    }
}

/// The bulk-only transport of one mass storage interface: each command is a
/// command block wrapper on bulk OUT, an optional data stage on bulk IN, and
/// a command status wrapper on bulk IN, each waited for in turn.
struct Bot<'a> {
    slot: u8,
    storage: &'a Storage,
    tag: u32,
}

/// The outcome of one command: the status the device returned and the bytes
/// its data stage carried into `BLOCK`.
struct Outcome {
    status: u8,
    length: usize,
}

/// A command the bulk-only transport could not carry to its status: the
/// reason, as `fail` prints it. A served read answers its client and calls
/// `block::stop` with it; the storage stage, which serves no ring, exits.
struct Fault(&'static [u8]);

impl Bot<'_> {
    fn command(&mut self, xhci: &mut Controller, block: &[u8], length: usize) -> Outcome {
        if length > BLOCK_MAX {
            fail(b"command too long");
        }
        let buffer = xhci.iova + BLOCK as u64;
        self.command_into(xhci, block, length, buffer, true)
            .unwrap_or_else(|Fault(reason)| fail(reason))
    }

    /// One command whose data stage of `length` bytes lands at device address
    /// `buffer`. The driver clears `BLOCK` before its own reads; a client's
    /// buffer is the client's to clear. A failed transfer, a short status
    /// wrapper, or one that does not answer this command is a `Fault`.
    fn command_into(
        &mut self,
        xhci: &mut Controller,
        block: &[u8],
        length: usize,
        buffer: u64,
        own: bool,
    ) -> Result<Outcome, Fault> {
        if block.len() > 16 {
            fail(b"command too long");
        }
        self.tag += 1;
        let cbw = &mut dma_bytes()[CBW..CBW + CBW_BYTES];
        cbw.fill(0);
        cbw[0..4].copy_from_slice(&CBW_SIGNATURE.to_le_bytes());
        cbw[4..8].copy_from_slice(&self.tag.to_le_bytes());
        cbw[8..12].copy_from_slice(&(length as u32).to_le_bytes());
        cbw[12] = if length == 0 { 0 } else { 0x80 };
        cbw[13] = 0;
        cbw[14] = block.len() as u8;
        cbw[15..15 + block.len()].copy_from_slice(block);
        let out = self.storage.bulk_out.dci();
        let input = self.storage.bulk_in.dci();
        xhci.bulk(self.slot, out, CBW, CBW_BYTES, false)?;

        let mut carried = 0;
        if length != 0 {
            if own {
                dma_bytes()[BLOCK..BLOCK + length].fill(0);
            }
            carried = xhci.bulk_at(self.slot, input, buffer, length, true)?;
        }
        dma_bytes()[CSW..CSW + CSW_BYTES].fill(0);
        if xhci.bulk(self.slot, input, CSW, CSW_BYTES, false)? != CSW_BYTES {
            return Err(Fault(b"short command status"));
        }
        let csw = &dma_bytes()[CSW..CSW + CSW_BYTES];
        if u32::from_le_bytes([csw[0], csw[1], csw[2], csw[3]]) != CSW_SIGNATURE
            || u32::from_le_bytes([csw[4], csw[5], csw[6], csw[7]]) != self.tag
        {
            return Err(Fault(b"command status does not match"));
        }
        let residue = u32::from_le_bytes([csw[8], csw[9], csw[10], csw[11]]) as usize;
        if residue != length - carried {
            return Err(Fault(b"command residue does not match"));
        }
        Ok(Outcome {
            status: csw[12],
            length: carried,
        })
    }
}

/// One endpoint that Configure Endpoint adds.
struct EndpointSetup {
    dci: u32,
    kind: u32,
    max_packet: u32,
    burst: u32,
    /// The service interval exponent: 2^n microframes.
    interval: u32,
    ring: usize,
    average: u32,
    /// The endpoint's maximum payload per service interval, 0 for bulk.
    payload: u32,
}

/// One event TRB as the controller wrote it.
#[derive(Clone, Copy)]
struct Event {
    parameter: u64,
    status: u32,
    control: u32,
}

impl Event {
    fn kind(&self) -> u32 {
        (self.control >> 10) & 0x3F
    }

    fn completion(&self) -> u32 {
        self.status >> 24
    }

    fn slot(&self) -> u8 {
        (self.control >> 24) as u8
    }

    fn endpoint(&self) -> u32 {
        (self.control >> 16) & 0x1F
    }
}

/// A producer ring of TRBs in the DMA pages. When a transfer descriptor does
/// not fit before the ring's end, a link TRB at the next free position returns
/// the controller to the ring's start and toggles the producer cycle. Every
/// queued transfer is waited for before the next is queued, so the controller
/// has consumed each TRB the wrap reuses.
struct Ring {
    offset: usize,
    next: usize,
    cycle: u32,
}

impl Ring {
    const fn new(offset: usize) -> Self {
        Self {
            offset,
            next: 0,
            cycle: TRB_NORMAL_CYCLE,
        }
    }

    /// Wrap to the ring's start unless `count` TRBs and a link TRB still fit.
    /// `push` never fills the last position, so the link TRB always has one.
    fn reserve(&mut self, iova: u64, count: usize) {
        if count + 1 > RING_TRBS {
            fail(b"transfer longer than a ring");
        }
        if self.next + count < RING_TRBS {
            return;
        }
        let at = self.offset + self.next * TRB_BYTES;
        dma_write64(at, iova + self.offset as u64);
        dma_write32(at + 8, 0);
        fence(Ordering::Release);
        dma_write32(at + 12, (TRB_LINK << 10) | TRB_TOGGLE_CYCLE | self.cycle);
        self.next = 0;
        self.cycle ^= TRB_NORMAL_CYCLE;
    }

    /// Queue one TRB with the producer cycle bit, and return its offset. The
    /// last position of a ring is kept for a link TRB.
    fn push(&mut self, parameter: u64, status: u32, control: u32) -> usize {
        if self.next + 1 >= RING_TRBS {
            fail(b"ring full");
        }
        let at = self.offset + self.next * TRB_BYTES;
        self.next += 1;
        dma_write64(at, parameter);
        dma_write32(at + 8, status);
        // The cycle bit hands the TRB to the controller, so it is written last.
        fence(Ordering::Release);
        dma_write32(at + 12, control | self.cycle);
        at
    }
}

struct Controller {
    iova: u64,
    epoch: u64,
    set: WaitSet,
    badge: u64,
    operational: usize,
    runtime: usize,
    doorbells: usize,
    context_bytes: usize,
    commands: Ring,
    ep0: Ring,
    reports: Ring,
    bulk_out: Ring,
    bulk_in: Ring,
    event_index: usize,
    event_cycle: u32,
    interrupts: u64,
}

impl Controller {
    fn new(iova: u64, epoch: u64, set: WaitSet, badge: u64) -> Self {
        let operational = (mmio_read(CAPLENGTH) & 0xFF) as usize;
        let runtime = (mmio_read(RTSOFF) & !0x1F) as usize;
        let doorbells = (mmio_read(DBOFF) & !0x3) as usize;
        let parameters = mmio_read(HCCPARAMS1);
        if parameters & 0x1 == 0 && iova + u64::from(DMA_PAGES) * PAGE as u64 > u64::from(u32::MAX)
        {
            fail(b"controller cannot reach the dma pages");
        }
        let context_bytes = if parameters & (1 << 2) != 0 { 64 } else { 32 };
        Self {
            iova,
            epoch,
            set,
            badge,
            operational,
            runtime,
            doorbells,
            context_bytes,
            commands: Ring::new(COMMAND_RING),
            ep0: Ring::new(EP0_RING),
            reports: Ring::new(INTERRUPT_RING),
            bulk_out: Ring::new(BULK_OUT_RING),
            bulk_in: Ring::new(BULK_IN_RING),
            event_index: 0,
            event_cycle: 1,
            interrupts: 0,
        }
    }

    fn op_read(&self, register: usize) -> u32 {
        mmio_read(self.operational + register)
    }

    fn op_write(&self, register: usize, value: u32) {
        mmio_write(self.operational + register, value);
    }

    fn op_write64(&self, register: usize, value: u64) {
        self.op_write(register, value as u32);
        self.op_write(register + 4, (value >> 32) as u32);
    }

    fn portsc(&self, port: u32) -> usize {
        PORTSC + 0x10 * (port as usize - 1)
    }

    /// Reset the controller once, program its structures, and run it once.
    /// Returns the slot count it enabled and the port count.
    fn reset_and_run(&mut self) -> (u32, u32) {
        let structural = mmio_read(HCSPARAMS1);
        let max_slots = structural & 0xFF;
        let ports = structural >> 24;
        if mmio_read(HCSPARAMS2) & ((0x1F << 21) | (0x1F << 27)) != 0 {
            fail(b"controller needs scratchpad buffers");
        }
        if self.op_read(USBSTS) & USBSTS_HALTED == 0 {
            fail(b"controller running before reset");
        }
        self.poll(USBSTS, USBSTS_NOT_READY, 0);
        self.op_write(USBCMD, USBCMD_RESET);
        self.poll(USBCMD, USBCMD_RESET, 0);
        self.poll(USBSTS, USBSTS_NOT_READY, 0);
        if self.op_read(PAGESIZE) & 0x1 == 0 {
            fail(b"controller has no 4 KiB pages");
        }
        if max_slots == 0 || max_slots as usize * 8 >= ERST {
            fail(b"slot count");
        }
        self.op_write(CONFIG, max_slots);
        self.op_write64(DCBAAP, self.iova + DCBAA as u64);
        self.op_write64(CRCR, (self.iova + COMMAND_RING as u64) | CRCR_CYCLE);

        dma_write64(ERST, self.iova + EVENT_RING as u64);
        dma_write32(ERST + 8, EVENT_TRBS as u32);
        fence(Ordering::Release);
        let interrupter = self.runtime;
        mmio_write(interrupter + IMOD, 0);
        mmio_write(interrupter + ERSTSZ, 1);
        self.write_erdp(self.iova + EVENT_RING as u64);
        // The high half commits the segment table.
        let table = self.iova + ERST as u64;
        mmio_write(interrupter + ERSTBA, table as u32);
        mmio_write(interrupter + ERSTBA + 4, (table >> 32) as u32);
        mmio_write(interrupter + IMAN, IMAN_ENABLE);

        self.op_write(USBCMD, USBCMD_RUN | USBCMD_INTERRUPTS);
        self.poll(USBSTS, USBSTS_HALTED, 0);
        (max_slots, ports)
    }

    /// The one port that reports a connected device.
    fn connected_port(&self, ports: u32) -> u32 {
        let mut connected = None;
        for port in 1..=ports {
            if self.op_read(self.portsc(port)) & PORTSC_CONNECTED != 0 {
                if connected.is_some() {
                    fail(b"more than one connected port");
                }
                connected = Some(port);
            }
        }
        connected.unwrap_or_else(|| fail(b"no connected port"))
    }

    /// Reset `port` alone, wait for its status change, and return its speed.
    fn reset_port(&mut self, port: u32) -> u32 {
        let register = self.portsc(port);
        let status = self.op_read(register);
        self.op_write(register, (status & PORTSC_PRESERVE) | PORTSC_RESET);
        self.wait_event(|event| {
            event.kind() == TRB_PORT_STATUS_CHANGE && (event.parameter >> 24) as u32 & 0xFF == port
        });
        let status = self.op_read(register);
        self.op_write(
            register,
            (status & PORTSC_PRESERVE) | (status & PORTSC_CHANGES),
        );
        let status = self.op_read(register);
        if status & (PORTSC_CONNECTED | PORTSC_ENABLED) != PORTSC_CONNECTED | PORTSC_ENABLED {
            fail(b"port not enabled after reset");
        }
        (status >> 10) & 0xF
    }

    fn enable_slot(&mut self) -> u8 {
        let event = self.command(0, TRB_ENABLE_SLOT << 10);
        let slot = event.slot();
        if slot == 0 {
            fail(b"enable slot returned slot 0");
        }
        slot
    }

    /// Address `slot` on `port`, and return the USB address the controller
    /// assigned, read from the output slot context.
    fn address_device(&mut self, slot: u8, port: u32, speed: u32) -> u8 {
        let packet: u32 = match speed {
            SPEED_FULL => 8,
            SPEED_HIGH => 64,
            SPEED_SUPER => 512,
            _ => fail(b"unsupported port speed"),
        };
        dma_write64(
            DCBAA + 8 * usize::from(slot),
            self.iova + OUTPUT_CONTEXT as u64,
        );
        let size = self.context_bytes;
        // Input control context: add the slot context (A0) and endpoint 0 (A1).
        dma_write32(INPUT_CONTEXT + 4, 0x3);
        let slot_context = INPUT_CONTEXT + size;
        dma_write32(slot_context, (1 << 27) | (speed << 20));
        dma_write32(slot_context + 4, port << 16);
        let ep0 = INPUT_CONTEXT + 2 * size;
        // Error count 3, control endpoint, the speed's maximum packet size.
        dma_write32(ep0 + 4, (3 << 1) | (4 << 3) | (packet << 16));
        dma_write64(ep0 + 8, (self.iova + EP0_RING as u64) | 1);
        dma_write32(ep0 + 16, 8);
        self.command(
            self.iova + INPUT_CONTEXT as u64,
            (u32::from(slot) << 24) | (TRB_ADDRESS_DEVICE << 10),
        );
        let state = dma_read32(OUTPUT_CONTEXT + 12);
        if state >> 27 != 2 {
            fail(b"slot not addressed");
        }
        (state & 0xFF) as u8
    }

    /// GET_DESCRIPTOR for the 18-byte device descriptor.
    fn read_device_descriptor(&mut self, slot: u8) -> [u8; DESCRIPTOR_BYTES] {
        self.control(slot, GET_DEVICE_DESCRIPTOR, DESCRIPTOR_BYTES);
        let mut descriptor = [0u8; DESCRIPTOR_BYTES];
        descriptor.copy_from_slice(&dma_bytes()[BUFFER..BUFFER + DESCRIPTOR_BYTES]);
        descriptor
    }

    /// GET_DESCRIPTOR for the configuration's 9-byte header, then for the
    /// wTotalLength it states. Returns the configuration and its length.
    fn read_configuration(&mut self, slot: u8) -> ([u8; CONFIGURATION_MAX], usize) {
        self.control(
            slot,
            get_configuration(CONFIGURATION_HEADER),
            CONFIGURATION_HEADER,
        );
        let header = &dma_bytes()[BUFFER..BUFFER + CONFIGURATION_HEADER];
        let total = usize::from(u16::from_le_bytes([header[2], header[3]]));
        if header[1] != 2 || !(CONFIGURATION_HEADER..=CONFIGURATION_MAX).contains(&total) {
            fail(b"configuration length");
        }
        self.control(slot, get_configuration(total), total);
        let mut configuration = [0u8; CONFIGURATION_MAX];
        configuration[..total].copy_from_slice(&dma_bytes()[BUFFER..BUFFER + total]);
        (configuration, total)
    }

    /// One control transfer on endpoint 0, with an interrupt on the status
    /// stage alone. A nonzero `length` reads that many bytes into `BUFFER`.
    fn control(&mut self, slot: u8, setup: [u8; 8], length: usize) {
        let setup = u64::from_le_bytes(setup);
        let status = if length == 0 {
            self.ep0
                .push(setup, 8, TRANSFER_NONE | (TRB_SETUP << 10) | TRB_IDT);
            self.ep0
                .push(0, 0, DIRECTION_IN | (TRB_STATUS << 10) | TRB_IOC)
        } else {
            self.ep0
                .push(setup, 8, TRANSFER_IN | (TRB_SETUP << 10) | TRB_IDT);
            self.ep0.push(
                self.iova + BUFFER as u64,
                length as u32,
                DIRECTION_IN | (TRB_DATA << 10),
            );
            self.ep0.push(0, 0, (TRB_STATUS << 10) | TRB_IOC)
        };
        self.transfer(slot, CONTROL_DCI, status);
        fence(Ordering::Acquire);
    }

    /// Configure Endpoint for `endpoints` alone, each on its own ring.
    fn configure_endpoints(
        &mut self,
        slot: u8,
        port: u32,
        speed: u32,
        endpoints: &[EndpointSetup],
    ) {
        let size = self.context_bytes;
        let last = endpoints.iter().map(|e| e.dci).max().unwrap_or(1);
        dma_bytes()[INPUT_CONTEXT..INPUT_CONTEXT + (2 + last as usize) * size].fill(0);
        // Input control context: no drop, add the slot context (A0) and each
        // endpoint. Endpoint 0 (A1) must stay clear.
        let added = endpoints.iter().fold(1, |added, e| added | (1 << e.dci));
        dma_write32(INPUT_CONTEXT + 4, added);
        let slot_context = INPUT_CONTEXT + size;
        dma_write32(slot_context, (last << 27) | (speed << 20));
        dma_write32(slot_context + 4, port << 16);
        for setup in endpoints {
            let endpoint = INPUT_CONTEXT + (1 + setup.dci as usize) * size;
            dma_write32(endpoint, setup.interval << 16);
            dma_write32(
                endpoint + 4,
                (3 << 1) | (setup.kind << 3) | (setup.burst << 8) | (setup.max_packet << 16),
            );
            dma_write64(endpoint + 8, (self.iova + setup.ring as u64) | 1);
            dma_write32(endpoint + 16, (setup.payload << 16) | setup.average);
        }
        self.command(
            self.iova + INPUT_CONTEXT as u64,
            (u32::from(slot) << 24) | (TRB_CONFIGURE_ENDPOINT << 10),
        );
    }

    /// One bulk transfer of `length` bytes at DMA offset `at` on endpoint
    /// `dci`, waited for. Returns the bytes it carried: fewer than `length`
    /// only when `short` allows a short packet. Any other completion is a
    /// `Fault`.
    fn bulk(
        &mut self,
        slot: u8,
        dci: u32,
        at: usize,
        length: usize,
        short: bool,
    ) -> Result<usize, Fault> {
        self.bulk_at(slot, dci, self.iova + at as u64, length, short)
    }

    /// One bulk transfer of `length` bytes at device address `buffer`, which
    /// this driver's own DMA account mapped. A TRB's buffer must not cross a
    /// 64 KiB boundary, so the transfer is one TRB per 64 KiB segment, chained,
    /// with an interrupt on the last alone.
    fn bulk_at(
        &mut self,
        slot: u8,
        dci: u32,
        buffer: u64,
        length: usize,
        short: bool,
    ) -> Result<usize, Fault> {
        const SEGMENT: u64 = 0x1_0000;
        let end = buffer + length as u64;
        let count = if length == 0 {
            1
        } else {
            ((end - 1) / SEGMENT - buffer / SEGMENT + 1) as usize
        };
        let iova = self.iova;
        let ring = if dci & 1 == 1 {
            &mut self.bulk_in
        } else {
            &mut self.bulk_out
        };
        ring.reserve(iova, count);
        let mut start = buffer;
        let mut trb = 0;
        for index in 0..count {
            let stop = if index + 1 == count {
                end
            } else {
                (start / SEGMENT + 1) * SEGMENT
            };
            let flags = if index + 1 == count {
                TRB_IOC
            } else {
                TRB_CHAIN
            };
            trb = ring.push(start, (stop - start) as u32, (TRB_NORMAL << 10) | flags);
            start = stop;
        }
        fence(Ordering::SeqCst);
        mmio_write(self.doorbells + 4 * usize::from(slot), dci);
        let address = self.iova + trb as u64;
        let event = self.wait_event(|event| {
            event.kind() == TRB_TRANSFER_EVENT
                && event.slot() == slot
                && event.endpoint() == dci
                && event.parameter == address
        });
        let residue = (event.status & 0xFF_FFFF) as usize;
        match event.completion() {
            COMPLETION_SUCCESS if residue == 0 => {}
            COMPLETION_SHORT_PACKET if short && residue <= length => {}
            _ => return Err(Fault(b"bulk transfer failed")),
        }
        fence(Ordering::Acquire);
        Ok(length - residue)
    }

    /// Queue one 8-byte interrupt IN transfer and ring its doorbell. Returns
    /// the transfer's TRB offset.
    fn queue_report(&mut self, slot: u8, dci: u32) -> usize {
        dma_bytes()[REPORT..REPORT + REPORT_BYTES].fill(0);
        let at = self.reports.push(
            self.iova + REPORT as u64,
            REPORT_BYTES as u32,
            (TRB_NORMAL << 10) | TRB_IOC,
        );
        fence(Ordering::SeqCst);
        mmio_write(self.doorbells + 4 * usize::from(slot), dci);
        at
    }

    /// Wait for the queued interrupt transfer and return its whole report.
    fn wait_report(&mut self, slot: u8, dci: u32, pending: usize) -> [u8; REPORT_BYTES] {
        let event = self.transfer_event(slot, dci, pending);
        if event.status & 0xFF_FFFF != 0 {
            fail(b"short report");
        }
        fence(Ordering::Acquire);
        let mut report = [0u8; REPORT_BYTES];
        report.copy_from_slice(&dma_bytes()[REPORT..REPORT + REPORT_BYTES]);
        report
    }

    /// Ring the doorbell of endpoint `dci` and wait for the transfer that ends
    /// at `last`.
    fn transfer(&mut self, slot: u8, dci: u32, last: usize) {
        fence(Ordering::SeqCst);
        mmio_write(self.doorbells + 4 * usize::from(slot), dci);
        self.transfer_event(slot, dci, last);
    }

    /// Wait for the successful transfer event of the TRB at `at`.
    fn transfer_event(&mut self, slot: u8, dci: u32, at: usize) -> Event {
        let trb = self.iova + at as u64;
        let event = self.wait_event(|event| {
            event.kind() == TRB_TRANSFER_EVENT
                && event.slot() == slot
                && event.endpoint() == dci
                && event.parameter == trb
        });
        if event.completion() != COMPLETION_SUCCESS {
            fail(b"transfer failed");
        }
        event
    }

    /// Stop the controller and wait until it halts; returns the interrupts
    /// taken. Interrupts stay enabled, so the halted state shows them so.
    fn halt(&mut self) -> u64 {
        self.op_write(USBCMD, USBCMD_INTERRUPTS);
        self.poll(USBSTS, USBSTS_HALTED, USBSTS_HALTED);
        self.interrupts
    }

    /// Queue one command, ring the command doorbell, and wait for its
    /// successful completion.
    fn command(&mut self, parameter: u64, control: u32) -> Event {
        let at = self.commands.push(parameter, 0, control);
        fence(Ordering::SeqCst);
        mmio_write(self.doorbells, 0);
        let trb = self.iova + at as u64;
        let event = self
            .wait_event(|event| event.kind() == TRB_COMMAND_COMPLETION && event.parameter == trb);
        if event.completion() != COMPLETION_SUCCESS {
            fail(b"command failed");
        }
        event
    }

    /// Wait for interrupts until one drained event satisfies `wanted`.
    fn wait_event(&mut self, wanted: impl Fn(&Event) -> bool) -> Event {
        for _ in 0..MAX_WAKES {
            self.wait_interrupt();
            let mut found = None;
            while let Some(event) = self.next_event() {
                if found.is_none() && wanted(&event) {
                    found = Some(event);
                }
            }
            self.write_erdp(
                (self.iova + (EVENT_RING + self.event_index * TRB_BYTES) as u64) | ERDP_BUSY,
            );
            self.interrupts += 1;
            if io_irq_ack(INTERRUPT_SLOT, self.epoch, self.interrupts).is_err() {
                fail(b"interrupt ack refused");
            }
            if let Some(event) = found {
                return event;
            }
        }
        fail(b"event never arrived")
    }

    /// Block until the root signals the interrupt's badge, then clear the
    /// interrupter's pending bit and the controller's event status.
    fn wait_interrupt(&mut self) {
        loop {
            self.set.wait().unwrap_or_else(|_| fail(b"wait"));
            let mut woken = false;
            while let Some(ready) = self.set.next_ready() {
                woken |= ready.badge == self.badge;
            }
            if woken {
                break;
            }
        }
        mmio_write(self.runtime + IMAN, IMAN_ENABLE | IMAN_PENDING);
        self.op_write(USBSTS, USBSTS_EVENT);
    }

    /// Take the next event the controller published, if any.
    fn next_event(&mut self) -> Option<Event> {
        let at = EVENT_RING + self.event_index * TRB_BYTES;
        let control = dma_read32(at + 12);
        if control & 1 != self.event_cycle {
            return None;
        }
        fence(Ordering::Acquire);
        let event = Event {
            parameter: dma_read64(at),
            status: dma_read32(at + 8),
            control,
        };
        self.event_index += 1;
        if self.event_index == EVENT_TRBS {
            self.event_index = 0;
            self.event_cycle ^= 1;
        }
        Some(event)
    }

    /// Write the event ring dequeue pointer; the low half commits it.
    fn write_erdp(&self, value: u64) {
        mmio_write(self.runtime + ERDP + 4, (value >> 32) as u32);
        mmio_write(self.runtime + ERDP, value as u32);
    }

    /// Poll an operational register until `mask` reads `expected`.
    fn poll(&self, register: usize, mask: u32, expected: u32) {
        for _ in 0..MAX_POLLS {
            if self.op_read(register) & mask == expected {
                return;
            }
            yield_now();
        }
        fail(b"controller register never settled");
    }
}

/// USB 2.0 GET_DESCRIPTOR(CONFIGURATION 0) for `length` bytes, device-to-host.
fn get_configuration(length: usize) -> [u8; 8] {
    let [low, high] = (length as u16).to_le_bytes();
    [0x80, 0x06, 0x00, 0x02, 0x00, 0x00, low, high]
}

fn mmio_read(offset: usize) -> u32 {
    // SAFETY: the root mapped the whole 16 KiB BAR 0 at `BAR_BASE` for this
    // task, and every offset this driver reads is a 4-byte aligned register
    // inside it.
    unsafe { ((BAR_BASE as usize + offset) as *const u32).read_volatile() }
}

fn mmio_write(offset: usize, value: u32) {
    // SAFETY: as for `mmio_read`; the register belongs to this task's BAR.
    unsafe { ((BAR_BASE as usize + offset) as *mut u32).write_volatile(value) }
}

fn dma_bytes() -> &'static mut [u8] {
    // SAFETY: the root mapped `DMA_PAGES` contiguous pages at `DMA_BASE` for
    // this task, and nothing else in the task aliases them.
    unsafe { core::slice::from_raw_parts_mut(DMA_BASE as *mut u8, DMA_PAGES as usize * PAGE) }
}

fn dma_read32(offset: usize) -> u32 {
    // SAFETY: `offset` is 4-byte aligned and inside the DMA pages, which the
    // controller also writes, so the read is volatile.
    unsafe { ((DMA_BASE as usize + offset) as *const u32).read_volatile() }
}

fn dma_read64(offset: usize) -> u64 {
    u64::from(dma_read32(offset)) | (u64::from(dma_read32(offset + 4)) << 32)
}

fn dma_write32(offset: usize, value: u32) {
    // SAFETY: as for `dma_read32`.
    unsafe { ((DMA_BASE as usize + offset) as *mut u32).write_volatile(value) }
}

fn dma_write64(offset: usize, value: u64) {
    dma_write32(offset, value as u32);
    dma_write32(offset + 4, (value >> 32) as u32);
}

fn fail(reason: &[u8]) -> ! {
    Line::<128>::new()
        .bytes(b"[xhci-driver] fail: ")
        .bytes(reason)
        .bytes(b"\n")
        .emit();
    exit(1)
}
