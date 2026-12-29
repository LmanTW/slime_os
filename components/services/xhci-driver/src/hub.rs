//! The devices behind USB 2.0 hubs.
//!
//! The driver walks the bus depth first and in port order: it addresses a
//! device, reads its descriptors, and finishes every device behind it before
//! it reads the next port. Only a hub is configured, because no device behind
//! it is reachable otherwise. Every device keeps its slot until the controller
//! halts.
//!
//! A hub port's reset is a class request to the hub, and the hub reports the
//! result as port status. The driver reads that status once after the request
//! and fails when the port is not enabled by then.

use slime_rt::console_line::Line;

use crate::{
    BUFFER, Controller, Description, Device, HubShape, Place, SPEED_FULL, SPEED_HIGH, SPEED_LOW,
    SPEED_SUPER, dma_bytes, fail, set_configuration,
};

/// GET_DESCRIPTOR(HUB) for the 7 bytes that precede the per-port bitmaps.
const GET_HUB_DESCRIPTOR: [u8; 8] = [0xA0, 0x06, 0x00, 0x29, 0x00, 0x00, 0x07, 0x00];
const HUB_DESCRIPTOR_BYTES: usize = 7;
const DESCRIPTOR_HUB: u8 = 0x29;
/// A route string holds five hub ports of four bits each.
const MAX_TIERS: u32 = 5;
const MAX_PORTS: u32 = 15;

const CLEAR_FEATURE: u8 = 1;
const SET_FEATURE: u8 = 3;
const PORT_RESET: u8 = 4;
const PORT_POWER: u8 = 8;
const C_PORT_CONNECTION: u8 = 16;
const C_PORT_RESET: u8 = 20;

const STATUS_CONNECTED: u16 = 1 << 0;
const STATUS_ENABLED: u16 = 1 << 1;
const STATUS_LOW_SPEED: u16 = 1 << 9;
const STATUS_HIGH_SPEED: u16 = 1 << 10;

/// The devices and hubs of the bus, counted as the driver addresses them.
#[derive(Default)]
pub struct Tree {
    devices: u32,
    hubs: u32,
}

impl Tree {
    /// Report `device`. If it is a hub, configure it and visit the device on
    /// each of its ports. `configure` bounds the recursion at `MAX_TIERS`.
    pub fn visit(&mut self, xhci: &mut Controller, mut device: Device, description: &Description) {
        self.devices += 1;
        report_device(&device, description);
        if !description.is_hub() {
            return;
        }
        self.hubs += 1;
        let ports = configure(xhci, &mut device, description.configuration()[5]);
        for port in 1..=ports {
            let Some(speed) = reset_port(xhci, &mut device, port) else {
                continue;
            };
            let mut child = xhci.address_device(below(&device, port, speed));
            let description = xhci.describe(&mut child);
            self.visit(xhci, child, &description);
        }
    }

    /// Report the counts, unless one device alone took the single-device path.
    pub fn report(&self) {
        if self.devices == 0 {
            return;
        }
        Line::<96>::new()
            .bytes(b"[xhci-driver] tree devices=")
            .decimal(u64::from(self.devices))
            .bytes(b" hubs=")
            .decimal(u64::from(self.hubs))
            .bytes(b"\n")
            .emit();
    }
}

fn report_device(device: &Device, description: &Description) {
    let slot = u64::from(device.slot);
    let place = &device.place;
    Line::<160>::new()
        .bytes(b"[xhci-driver] device slot=")
        .decimal(slot)
        .bytes(b" root=")
        .decimal(u64::from(place.root))
        .bytes(b" route=0x")
        .hex_bytes(&place.route.to_be_bytes()[1..])
        .bytes(b" speed=")
        .decimal(u64::from(place.speed))
        .bytes(b" address=")
        .decimal(u64::from(device.address))
        .bytes(b" parent=")
        .decimal(u64::from(place.hub))
        .bytes(b" port=")
        .decimal(u64::from(place.port))
        .bytes(b"\n")
        .emit();
    Line::<96>::new()
        .bytes(b"[xhci-driver] descriptor slot=")
        .decimal(slot)
        .bytes(b" bytes=")
        .hex_bytes(&description.device)
        .bytes(b"\n")
        .emit();
    Line::<192>::new()
        .bytes(b"[xhci-driver] configuration slot=")
        .decimal(slot)
        .bytes(b" bytes=")
        .hex_bytes(description.configuration())
        .bytes(b"\n")
        .emit();
}

/// Make `hub` a hub in its slot context, select its configuration, and power
/// its ports. Returns the port count.
fn configure(xhci: &mut Controller, hub: &mut Device, configuration: u8) -> u32 {
    if hub.place.tier >= MAX_TIERS {
        fail(b"hub past the fifth tier");
    }
    if hub.place.speed == SPEED_SUPER {
        fail(b"unsupported hub speed");
    }
    xhci.control(hub, GET_HUB_DESCRIPTOR, HUB_DESCRIPTOR_BYTES);
    let descriptor = &dma_bytes()[BUFFER..BUFFER + HUB_DESCRIPTOR_BYTES];
    let ports = u32::from(descriptor[2]);
    if descriptor[1] != DESCRIPTOR_HUB || !(1..=MAX_PORTS).contains(&ports) {
        fail(b"hub descriptor");
    }
    // wHubCharacteristics bits 5 and 6, which a high-speed hub alone defines.
    let think_time = match hub.place.speed {
        SPEED_HIGH => u32::from(descriptor[3] >> 5) & 0x3,
        _ => 0,
    };
    hub.shape = Some(HubShape { ports, think_time });
    // The controller must know the hub before it addresses a device behind it.
    xhci.configure_endpoints(hub, &[]);
    xhci.control(hub, set_configuration(configuration), 0);
    for port in 1..=ports {
        xhci.control(hub, port_feature(SET_FEATURE, PORT_POWER, port), 0);
    }
    Line::<96>::new()
        .bytes(b"[xhci-driver] hub slot=")
        .decimal(u64::from(hub.slot))
        .bytes(b" ports=")
        .decimal(u64::from(ports))
        .bytes(b"\n")
        .emit();
    ports
}

/// Reset `port` of `hub` and return its device's speed, or `None` when the
/// port reports no device.
fn reset_port(xhci: &mut Controller, hub: &mut Device, port: u32) -> Option<u32> {
    if port_status(xhci, hub, port) & STATUS_CONNECTED == 0 {
        return None;
    }
    xhci.control(hub, port_feature(SET_FEATURE, PORT_RESET, port), 0);
    let status = port_status(xhci, hub, port);
    if status & STATUS_ENABLED == 0 {
        fail(b"hub port not enabled after reset");
    }
    xhci.control(hub, port_feature(CLEAR_FEATURE, C_PORT_RESET, port), 0);
    xhci.control(hub, port_feature(CLEAR_FEATURE, C_PORT_CONNECTION, port), 0);
    Some(if status & STATUS_LOW_SPEED != 0 {
        SPEED_LOW
    } else if status & STATUS_HIGH_SPEED != 0 {
        SPEED_HIGH
    } else {
        SPEED_FULL
    })
}

/// wPortStatus of `port`. The driver polls connections alone, so it reads no
/// change bit.
fn port_status(xhci: &mut Controller, hub: &mut Device, port: u32) -> u16 {
    xhci.control(
        hub,
        [0xA3, 0x00, 0x00, 0x00, port as u8, 0x00, 0x04, 0x00],
        4,
    );
    let status = &dma_bytes()[BUFFER..BUFFER + 2];
    u16::from_le_bytes([status[0], status[1]])
}

fn port_feature(request: u8, feature: u8, port: u32) -> [u8; 8] {
    [0x23, request, feature, 0x00, port as u8, 0x00, 0x00, 0x00]
}

/// The place of the device on `port` of `hub`.
fn below(hub: &Device, port: u32, speed: u32) -> Place {
    let place = &hub.place;
    // A high-speed device needs no translator. For any other, the nearest
    // high-speed hub above it translates.
    let translator = match (speed, place.speed) {
        (SPEED_HIGH, _) => (0, 0),
        (_, SPEED_HIGH) => (hub.slot, port),
        _ => place.translator,
    };
    Place {
        root: place.root,
        route: place.route | (port << (4 * place.tier)),
        tier: place.tier + 1,
        speed,
        hub: hub.slot,
        port,
        translator,
    }
}
