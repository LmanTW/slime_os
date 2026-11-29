#![no_std]
#![no_main]

//! A userspace xHCI driver that addresses the one device attached to a root
//! port and reads its 18-byte device descriptor.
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
//! The driver stops the controller before it exits and keeps its DMA pages,
//! which the root's exit reclaim takes: a running controller could otherwise
//! write an event into a page the root had already reclaimed.

use core::sync::atomic::{Ordering, fence};

use slime_rt::console_line::Line;
use slime_rt::wait_set::Kind;
use slime_rt::{WaitSet, exit, io_device_bind, io_irq_ack, io_mmio_map, io_queue_map, yield_now};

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
/// Page 0: the buffer the device descriptor is read into.
const BUFFER: usize = 0xC00;
/// Page 1: the command ring.
const COMMAND_RING: usize = PAGE;
/// Page 1: endpoint 0's transfer ring.
const EP0_RING: usize = PAGE + 0x800;
/// Page 2: the one event ring segment.
const EVENT_RING: usize = 2 * PAGE;
const EVENT_TRBS: usize = 64;
/// Page 2: the output device context of the addressed slot.
const OUTPUT_CONTEXT: usize = 2 * PAGE + 0x800;
/// Page 3: the input context of Address Device.
const INPUT_CONTEXT: usize = 3 * PAGE;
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
const TRB_IOC: u32 = 1 << 5;
const TRB_IDT: u32 = 1 << 6;
const TRB_SETUP: u32 = 2;
const TRB_DATA: u32 = 3;
const TRB_STATUS: u32 = 4;
const TRB_ENABLE_SLOT: u32 = 9;
const TRB_ADDRESS_DEVICE: u32 = 11;
const TRB_TRANSFER_EVENT: u32 = 32;
const TRB_COMMAND_COMPLETION: u32 = 33;
const TRB_PORT_STATUS_CHANGE: u32 = 34;
const COMPLETION_SUCCESS: u32 = 1;

const SPEED_FULL: u32 = 1;
const SPEED_HIGH: u32 = 3;
/// USB 2.0 GET_DESCRIPTOR(DEVICE) for 18 bytes, device-to-host.
const GET_DEVICE_DESCRIPTOR: [u8; 8] = [0x80, 0x06, 0x00, 0x01, 0x00, 0x00, 0x12, 0x00];
const DESCRIPTOR_BYTES: usize = 18;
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
}

/// A producer ring of TRBs in the DMA pages. It never wraps: each ring holds
/// more TRBs than the driver ever queues on it, so it needs no link TRB.
struct Ring {
    offset: usize,
    next: usize,
}

impl Ring {
    const fn new(offset: usize) -> Self {
        Self { offset, next: 0 }
    }

    /// Queue one TRB with the producer cycle bit set, and return its offset.
    fn push(&mut self, parameter: u64, status: u32, control: u32) -> usize {
        if self.next == RING_TRBS {
            fail(b"ring full");
        }
        let at = self.offset + self.next * TRB_BYTES;
        self.next += 1;
        dma_write64(at, parameter);
        dma_write32(at + 8, status);
        // The cycle bit hands the TRB to the controller, so it is written last.
        fence(Ordering::Release);
        dma_write32(at + 12, control | TRB_NORMAL_CYCLE);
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

    /// One control transfer on endpoint 0: GET_DESCRIPTOR for the device
    /// descriptor, with an interrupt on the status stage alone.
    fn read_device_descriptor(&mut self, slot: u8) -> [u8; DESCRIPTOR_BYTES] {
        let setup = u64::from_le_bytes(GET_DEVICE_DESCRIPTOR);
        self.ep0
            .push(setup, 8, (3 << 16) | (TRB_SETUP << 10) | TRB_IDT);
        self.ep0.push(
            self.iova + BUFFER as u64,
            DESCRIPTOR_BYTES as u32,
            (1 << 16) | (TRB_DATA << 10),
        );
        self.ep0.push(0, 0, (TRB_STATUS << 10) | TRB_IOC);
        fence(Ordering::SeqCst);
        mmio_write(self.doorbells + 4 * usize::from(slot), 1);
        let event = self.wait_event(|event| {
            event.kind() == TRB_TRANSFER_EVENT
                && event.slot() == slot
                && (event.control >> 16) & 0x1F == 1
        });
        if event.completion() != COMPLETION_SUCCESS {
            fail(b"transfer failed");
        }
        fence(Ordering::Acquire);
        let mut descriptor = [0u8; DESCRIPTOR_BYTES];
        descriptor.copy_from_slice(&dma_bytes()[BUFFER..BUFFER + DESCRIPTOR_BYTES]);
        descriptor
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
