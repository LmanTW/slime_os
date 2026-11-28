#![no_std]
#![no_main]

//! Waits on one virtio-rng device's interrupt through the root-dispatched
//! `interrupt` source its generation declares.
//!
//! Each request offers one device-writable buffer, kicks the queue, and blocks
//! on the wait set until the root signals the declared badge. The probe then
//! reads and clears the device's interrupt status, and only then acknowledges
//! the arrival's sequence: the virtio-mmio line is level-triggered, so an
//! acknowledgement before the clear re-fires it.
//!
//! The root numbers arrivals from 1, one per acknowledged line, so the probe's
//! own request count is the sequence it acknowledges.

use core::sync::atomic::{Ordering, fence};

use slime_components::virtio_mmio::{
    DESC_F_WRITE, DESCRIPTOR_BYTES, MediatedMmio, observe_used, publish_available, read_u32,
    register, used_ring_progress, write_descriptor, write_u16,
};
use slime_rt::console_line::Line;
use slime_rt::wait_set::Kind;
use slime_rt::{WaitSet, exit, io_device_bind, io_irq_ack, io_queue_map};

slime_rt::entry!(main);

const DEVICE_SLOT: u32 = 0;
const MMIO_SLOT: u32 = 1;
const INTERRUPT_SLOT: u32 = 2;
const DMA_SLOT: u32 = 3;
/// The probe's one declared notification, which the root signals.
const WAKE_SLOT: u32 = 0;
const VIRTIO_DEVICE_RNG: u32 = 4;
const REQUEST_QUEUE: u16 = 0;
const QUEUE_BASE: u64 = 0x0000_0020_0003_0000;
const PAGE: u64 = 4096;
const QUEUE_PAGES: u32 = 2;
const QUEUE_SIZE: usize = 8;
const AVAIL_OFFSET: usize = QUEUE_SIZE * DESCRIPTOR_BYTES;
const USED_OFFSET: usize = 0x1000;
const BUFFER_OFFSET: usize = 0x1800;
/// Bytes one request offers: small enough that the device fills it in one push.
const REQUEST_BYTES: usize = 16;
const CYCLES: u64 = 3;
/// `InterruptStatus` bit 0: the device used a buffer.
const USED_BUFFER: u32 = 1;
/// Wakes one request may take before the probe gives up on its interrupt.
const MAX_WAKES: usize = 4;

fn main(_startup_arg: u32) {
    let device = io_device_bind(DEVICE_SLOT).unwrap_or_else(|_| fail(b"device bind"));
    let epoch = device.epoch;
    let mmio = MediatedMmio::new(DEVICE_SLOT, MMIO_SLOT, epoch);
    let queue_dma = io_queue_map(DMA_SLOT, epoch, QUEUE_BASE, QUEUE_PAGES)
        .unwrap_or_else(|_| fail(b"queue map"));
    let mut set = WaitSet::declared(WAKE_SLOT).unwrap_or_else(|_| fail(b"wait set"));
    let source = set
        .register_slot(Kind::Interrupt, INTERRUPT_SLOT)
        .unwrap_or_else(|_| fail(b"interrupt source"));

    let bound = io_irq_ack(INTERRUPT_SLOT, epoch, 0).unwrap_or_else(|_| fail(b"interrupt bind"));
    Line::<96>::new()
        .bytes(b"[irq-wait-probe] interrupt bound epoch=")
        .decimal(bound.epoch)
        .bytes(b"\n")
        .emit();
    // No arrival exists yet, so the root refuses this acknowledgement.
    if io_irq_ack(INTERRUPT_SLOT, epoch, 1).is_ok() {
        fail(b"early ack accepted");
    }
    Line::<96>::new()
        .bytes(b"[irq-wait-probe] early ack refused sequence=1\n")
        .emit();

    let handshake = mmio
        .begin(VIRTIO_DEVICE_RNG)
        .unwrap_or_else(|_| fail(b"virtio handshake"));
    handshake
        .configure_queue(
            REQUEST_QUEUE,
            QUEUE_SIZE as u16,
            PAGE as u32,
            PAGE as u32,
            queue_dma.iova,
        )
        .unwrap_or_else(|_| fail(b"virtqueue setup"));
    let mmio = handshake.finish();

    let mut used = 0u16;
    for sequence in 1..=CYCLES {
        offer(queue_dma.iova, sequence as u16);
        mmio.notify_queue(REQUEST_QUEUE);
        wait_for(&mut set, source.badge);
        let status = mmio.read32(register::INTERRUPT_STATUS).unwrap_or(0);
        if status != USED_BUFFER {
            fail(b"interrupt status");
        }
        fence(Ordering::Acquire);
        if !mmio.write32(register::INTERRUPT_ACK, status) {
            fail(b"interrupt clear");
        }
        let bytes = take_used(&mut used);
        if io_irq_ack(INTERRUPT_SLOT, epoch, sequence).is_err() {
            fail(b"ack refused");
        }
        Line::<128>::new()
            .bytes(b"[irq-wait-probe] interrupt sequence=")
            .decimal(sequence)
            .bytes(b" status=0x")
            .hex(u64::from(status))
            .bytes(b" bytes=")
            .decimal(bytes as u64)
            .bytes(b"\n")
            .emit();
    }
    // The last arrival is already acknowledged, so the root refuses it again.
    if io_irq_ack(INTERRUPT_SLOT, epoch, CYCLES).is_ok() {
        fail(b"duplicate ack accepted");
    }
    Line::<96>::new()
        .bytes(b"[irq-wait-probe] duplicate ack refused sequence=")
        .decimal(CYCLES)
        .bytes(b"\n")
        .emit();
    mmio.reset();
    Line::<96>::new()
        .bytes(b"[irq-wait-probe] interrupt wait plane complete cycles=")
        .decimal(CYCLES)
        .bytes(b"\n")
        .emit();
    exit(0);
}

fn queue() -> &'static mut [u8] {
    unsafe {
        core::slice::from_raw_parts_mut(QUEUE_BASE as *mut u8, QUEUE_PAGES as usize * PAGE as usize)
    }
}

/// Publish one device-writable buffer as available entry `next - 1`.
fn offer(iova: u64, next: u16) {
    let queue = queue();
    queue[BUFFER_OFFSET..BUFFER_OFFSET + REQUEST_BYTES].fill(0);
    let entry = usize::from(next.wrapping_sub(1)) % QUEUE_SIZE;
    if !write_descriptor(
        queue,
        0,
        0,
        iova + BUFFER_OFFSET as u64,
        REQUEST_BYTES as u32,
        DESC_F_WRITE,
        0,
    ) || !write_u16(queue, AVAIL_OFFSET + 4 + 2 * entry, 0)
        || !publish_available(queue, AVAIL_OFFSET + 2, next)
    {
        fail(b"offer");
    }
}

/// Block until the root signals the interrupt source's badge.
fn wait_for(set: &mut WaitSet, badge: u64) {
    for _ in 0..MAX_WAKES {
        set.wait().unwrap_or_else(|_| fail(b"wait"));
        let mut woken = false;
        while let Some(ready) = set.next_ready() {
            woken |= ready.badge == badge;
        }
        if woken {
            return;
        }
    }
    fail(b"no interrupt");
}

/// Take the one used entry the device published, returning the bytes it wrote.
fn take_used(used: &mut u16) -> usize {
    let queue = queue();
    let published = observe_used(queue, USED_OFFSET + 2).unwrap_or_else(|| fail(b"used ring"));
    if used_ring_progress(published, *used, 1) != Some(1) {
        fail(b"used ring progress");
    }
    let entry = USED_OFFSET + 4 + (usize::from(*used) % QUEUE_SIZE) * 8;
    let id = read_u32(queue, entry).unwrap_or_else(|| fail(b"used id"));
    let written = read_u32(queue, entry + 4).unwrap_or_else(|| fail(b"used length")) as usize;
    *used = used.wrapping_add(1);
    if id != 0 || written == 0 || written > REQUEST_BYTES {
        fail(b"used entry");
    }
    written
}

fn fail(reason: &[u8]) -> ! {
    Line::<128>::new()
        .bytes(b"[irq-wait-probe] fail: ")
        .bytes(reason)
        .bytes(b"\n")
        .emit();
    exit(1)
}
