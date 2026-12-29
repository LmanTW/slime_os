//! Host test for a loopback listener row that admits two local clients, against the real engine over a loopback device.
//! It prints one `[net-exam] ...` line for each step, and `scripts/check/check-network-service-peers.py` judges the transcript.

extern crate std;

use super::tests::request;
use super::*;
use boot_contracts::network_application as app;
use boot_contracts::network_destination::{
    self as contract, NetworkDestinations, RIGHT_CONNECT, RIGHT_RECV, RIGHT_SEND,
};
use smoltcp::iface::Config;
use smoltcp::wire::{EthernetAddress, HardwareAddress, IpCidr};
use std::string::String;
use std::vec;
use std::vec::Vec;

const A: [u8; 32] = [1; 32];
const L: [u8; 32] = [2; 32];
const C: [u8; 32] = [3; 32];
const M: [u8; 32] = [4; 32];
const D: [u8; 32] = [5; 32];
const TWO_PORT: u16 = 8080;
const ONE_PORT: u16 = 8081;

fn status_name(status: Status) -> String {
    std::format!("{status:?}")
}

/// The application rows of a world. The format holds four rows, so a world is the clients `A`, `C` and `D` and the one listener it needs:
/// `L` of two holders, which names `A` and `C` and has room for two sockets, or `M` of one holder, which names `A`. `D` has a row and a
/// grant, so the listener's peer list is the only thing that refuses it.
fn applications(one_peer: bool) -> Vec<u8> {
    let listener = if one_peer { M } else { L };
    let mut holders = [A, C, D, listener];
    holders.sort();
    let mut bytes = vec![0; app::HEADER_BYTES + holders.len() * app::ENTRY_BYTES];
    bytes[..app::MAGIC.len()].copy_from_slice(&app::MAGIC);
    for (offset, value) in [
        (app::OFF_HEADER_FORMAT_VERSION, app::FORMAT_VERSION),
        (app::OFF_HEADER_HEADER_SIZE, app::HEADER_BYTES as u32),
        (app::OFF_HEADER_APPLICATION_COUNT, holders.len() as u32),
        (app::OFF_HEADER_TOTAL_LEN, bytes.len() as u32),
    ] {
        bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }
    for (index, holder) in holders.iter().enumerate() {
        let start = app::HEADER_BYTES + index * app::ENTRY_BYTES;
        let row = &mut bytes[start..start + app::ENTRY_BYTES];
        row[app::OFF_ENTRY_HOLDER_IDENTITY..app::OFF_ENTRY_HOLDER_IDENTITY_END]
            .copy_from_slice(holder);
        row[app::OFF_ENTRY_CONTROL_BINDING..app::OFF_ENTRY_CONTROL_BINDING + 7]
            .copy_from_slice(b"control");
        row[app::OFF_ENTRY_PROVISION_BINDING..app::OFF_ENTRY_PROVISION_BINDING + 9]
            .copy_from_slice(b"provision");
        row[app::OFF_ENTRY_BACKEND] = app::BACKEND_LOOPBACK;
        row[app::OFF_ENTRY_IDLE_TIMEOUT_MS..app::OFF_ENTRY_IDLE_TIMEOUT_MS_END]
            .copy_from_slice(&10_000u32.to_le_bytes());
        row[app::OFF_ENTRY_HOP_LIMIT] = 64;
        row[app::OFF_ENTRY_NAGLE] = 1;
        row[app::OFF_ENTRY_RX_BUFFER_BYTES..app::OFF_ENTRY_RX_BUFFER_BYTES_END]
            .copy_from_slice(&app::MIN_BUFFER_BYTES.to_le_bytes());
        row[app::OFF_ENTRY_TX_BUFFER_BYTES..app::OFF_ENTRY_TX_BUFFER_BYTES_END]
            .copy_from_slice(&app::MIN_BUFFER_BYTES.to_le_bytes());
        if *holder != listener {
            row[app::OFF_ENTRY_ROLE] = app::ROLE_CLIENT;
            continue;
        }
        row[app::OFF_ENTRY_ROLE] = app::ROLE_LISTENER;
        let (port, kind, sockets) = if one_peer {
            (ONE_PORT, app::PEER_HOLDER, 1u32)
        } else {
            (TWO_PORT, app::PEER_HOLDERS, 2)
        };
        row[app::OFF_ENTRY_PEER_KIND] = kind;
        row[app::OFF_ENTRY_ALLOWED_PEER_IDENTITY..app::OFF_ENTRY_ALLOWED_PEER_IDENTITY_END]
            .copy_from_slice(&A);
        if kind == app::PEER_HOLDERS {
            row[app::OFF_ENTRY_SECOND_PEER_IDENTITY..app::OFF_ENTRY_SECOND_PEER_IDENTITY_END]
                .copy_from_slice(&C);
        }
        row[app::OFF_ENTRY_LOCAL_IPV4..app::OFF_ENTRY_LOCAL_IPV4_END]
            .copy_from_slice(&[127, 0, 0, 1]);
        row[app::OFF_ENTRY_LOCAL_PORT..app::OFF_ENTRY_LOCAL_PORT + 2]
            .copy_from_slice(&port.to_le_bytes());
        row[app::OFF_ENTRY_RIGHTS..app::OFF_ENTRY_RIGHTS + 2]
            .copy_from_slice(&(app::RIGHT_LISTEN | app::RIGHT_RECV).to_le_bytes());
        for (offset, value) in [
            (app::OFF_ENTRY_BACKLOG, 1u32),
            (app::OFF_ENTRY_ACCEPTED_SOCKET_LIMIT, sockets),
            (app::OFF_ENTRY_BYTE_BUDGET, 8192),
            (app::OFF_ENTRY_TIMER_BUDGET, 2),
            (app::OFF_ENTRY_QUEUE_DEPTH, 2),
            (app::OFF_ENTRY_RETRY_LIMIT, 2),
        ] {
            row[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        }
    }
    bytes
}

/// One destination row for each client and each listener port, so no refusal in the exam is a missing grant.
fn grants() -> [([u8; 32], u16); 6] {
    [
        (A, TWO_PORT),
        (A, ONE_PORT),
        (C, TWO_PORT),
        (C, ONE_PORT),
        (D, TWO_PORT),
        (D, ONE_PORT),
    ]
}

fn destinations() -> Vec<u8> {
    let mut rows = grants();
    rows.sort();
    let mut object = vec![0; contract::HEADER_BYTES + rows.len() * contract::ENTRY_BYTES];
    object[contract::OFF_HEADER_MAGIC..contract::OFF_HEADER_MAGIC + contract::MAGIC.len()]
        .copy_from_slice(&contract::MAGIC);
    for (offset, value) in [
        (
            contract::OFF_HEADER_FORMAT_VERSION,
            contract::FORMAT_VERSION,
        ),
        (
            contract::OFF_HEADER_HEADER_SIZE,
            contract::HEADER_BYTES as u32,
        ),
        (contract::OFF_HEADER_DESTINATION_COUNT, rows.len() as u32),
        (contract::OFF_HEADER_TOTAL_LEN, object.len() as u32),
    ] {
        object[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }
    for (index, (holder, port)) in rows.iter().enumerate() {
        let start = contract::HEADER_BYTES + index * contract::ENTRY_BYTES;
        let entry = &mut object[start..start + contract::ENTRY_BYTES];
        entry[contract::OFF_ENTRY_HOLDER_IDENTITY..contract::OFF_ENTRY_HOLDER_IDENTITY_END]
            .copy_from_slice(holder);
        entry[contract::OFF_ENTRY_TRANSPORT] = contract::TRANSPORT_TCP;
        entry[contract::OFF_ENTRY_ADDRESS_KIND] = contract::ADDRESS_IPV4;
        entry[contract::OFF_ENTRY_ADDRESS..contract::OFF_ENTRY_ADDRESS + 4]
            .copy_from_slice(&[127, 0, 0, 1]);
        entry[contract::OFF_ENTRY_PORT..contract::OFF_ENTRY_PORT + 2]
            .copy_from_slice(&port.to_le_bytes());
        entry[contract::OFF_ENTRY_RIGHTS..contract::OFF_ENTRY_RIGHTS + 2]
            .copy_from_slice(&(RIGHT_CONNECT | RIGHT_SEND | RIGHT_RECV).to_le_bytes());
        for (offset, value) in [
            (contract::OFF_ENTRY_QUEUE_DEPTH, 4u32),
            (contract::OFF_ENTRY_BYTE_BUDGET, 8192),
            (contract::OFF_ENTRY_TIMER_BUDGET, 2),
            (contract::OFF_ENTRY_SOCKET_LIMIT, 2),
            (contract::OFF_ENTRY_RETRY_LIMIT, 2),
        ] {
            entry[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        }
    }
    object
}

fn local_request(op: u8, capability: u64, port: u16) -> WireNetworkRequest {
    let mut value = request(wire::OP_CONNECT, capability);
    value.op = op;
    value.port = port;
    if matches!(op, wire::OP_LISTEN | wire::OP_CONNECT) {
        value.endpoint[..4].copy_from_slice(&[127, 0, 0, 1]);
    }
    if op == wire::OP_ACCEPT {
        value.transport = wire::TRANSPORT_TCP;
    }
    value
}

fn complete(outcome: Outcome) -> Completion {
    match outcome {
        Outcome::Complete(value) => value,
        other => panic!("{other:?}"),
    }
}

fn holder_named(name: &str) -> [u8; 32] {
    match name {
        "A" => A,
        "L" => L,
        "C" => C,
        "M" => M,
        "D" => D,
        other => panic!("a holder the exam does not name: {other}"),
    }
}

/// The engine, a loopback device and the two objects, built once for each case. The storage is leaked, so a case owns a fresh engine.
struct World {
    engine: Engine<'static>,
    device: crate::loopback::Loopback,
    iface: Interface,
    destinations: &'static [u8],
    applications: &'static [u8],
    listeners: [Option<u64>; 2],
    now: i64,
}

impl World {
    /// `one_peer` starts the listener `M` of one holder, and otherwise the listener `L` of two. The engine holds four sockets, and a
    /// loopback connection takes two of them, so a case that needs two connections of `L` cannot also hold a second listener.
    fn new(one_peer: bool) -> Self {
        let storage: &'static mut [SocketStorage<'static>] =
            std::boxed::Box::leak(std::boxed::Box::new([SocketStorage::EMPTY; SOCKETS]));
        let rx: &'static mut [u8] = vec![0u8; SOCKETS * BUFFER_BYTES].leak();
        let tx: &'static mut [u8] = vec![0u8; SOCKETS * BUFFER_BYTES].leak();
        let engine = Engine::new(storage, rx, tx, 44, 1).unwrap();
        let mut device = crate::loopback::Loopback::new();
        let mut iface = Interface::new(
            Config::new(HardwareAddress::Ethernet(EthernetAddress([
                2, 0, 0, 0, 0, 1,
            ]))),
            &mut device,
            Instant::ZERO,
        );
        iface.update_ip_addrs(|addresses| {
            addresses
                .push(IpCidr::new(IpAddress::v4(127, 0, 0, 1), 8))
                .unwrap();
        });
        let mut world = Self {
            engine,
            device,
            iface,
            destinations: destinations().leak(),
            applications: applications(one_peer).leak(),
            listeners: [None, None],
            now: 0,
        };
        let listening = if one_peer {
            (1, M, ONE_PORT)
        } else {
            (0, L, TWO_PORT)
        };
        for (slot, holder, port) in [listening] {
            let applications = NetworkApplications::decode(world.applications).unwrap();
            let destinations = NetworkDestinations::decode(world.destinations).unwrap();
            let outcome = world.engine.handle_local(
                &destinations,
                &applications,
                holder,
                local_request(wire::OP_LISTEN, 0, port),
                &mut [],
                Instant::ZERO,
                &mut world.iface,
            );
            world.listeners[slot] = Some(complete(outcome).capability);
        }
        world
    }

    fn pump(&mut self) {
        for _ in 0..20 {
            self.now += 1;
            let now = Instant::from_millis(self.now);
            self.engine.tick(now);
            self.iface
                .poll(now, &mut self.device, self.engine.sockets());
            let engine = &mut self.engine;
            self.device.flush(|frame| engine.permit_egress(frame));
        }
    }

    /// One operation by one holder. A connect is pumped until it settles, so the answer is the connect's own final status.
    fn step(&mut self, holder: &str, operation: &str) -> String {
        let applications = NetworkApplications::decode(self.applications).unwrap();
        let destinations = NetworkDestinations::decode(self.destinations).unwrap();
        let now = Instant::from_millis(self.now);
        match operation {
            "connect-two" | "connect-one" => {
                let port = if operation == "connect-two" {
                    TWO_PORT
                } else {
                    ONE_PORT
                };
                let who = holder_named(holder);
                let outcome = self.engine.handle_local(
                    &destinations,
                    &applications,
                    who,
                    local_request(wire::OP_CONNECT, 0, port),
                    &mut [],
                    now,
                    &mut self.iface,
                );
                match outcome {
                    Outcome::Pending { capability } => {
                        self.pump();
                        match self.engine.poll_pending(
                            who,
                            capability,
                            Instant::from_millis(self.now),
                        ) {
                            Some(done) => status_name(done.status),
                            None => String::from("StillPending"),
                        }
                    }
                    Outcome::Complete(done) => status_name(done.status),
                }
            }
            "handles" => std::format!("handles={}", self.engine.allocated()),
            "accept" => {
                let who = holder_named(holder);
                let listener = self.listeners.iter().flatten().next().copied().unwrap();
                match self.engine.accept(who, listener, now) {
                    Outcome::Complete(done) => status_name(done.status),
                    Outcome::Pending { .. } => String::from("Pending"),
                }
            }
            other => panic!("an operation the exam does not name: {other}"),
        }
    }
}

fn short(identity: &[u8; 32]) -> String {
    if *identity == [0; 32] {
        return String::from("-");
    }
    std::format!("{:02x}", identity[0])
}

fn letter(identity: &[u8; 32]) -> &'static str {
    match *identity {
        A => "A",
        L => "L",
        C => "C",
        M => "M",
        D => "D",
        _ => "?",
    }
}

/// What the test decoded for each world: every application row and every destination grant, so a test that declares other rows prints
/// other lines. The exam states these lines from the rows it declares.
fn print_world(name: &str, one_peer: bool) {
    let applications_bytes = applications(one_peer);
    let destinations_bytes = destinations();
    let table = NetworkApplications::decode(&applications_bytes).unwrap();
    let mut rows: Vec<_> = (0..table.application_count())
        .map(|index| table.application(index).unwrap())
        .collect();
    rows.sort_by_key(|row| row.holder_identity[0]);
    for row in rows {
        let role = match row.role {
            Role::Client => "client",
            Role::Listener => "listener",
        };
        let port = if row.role == Role::Listener {
            row.local_port
        } else {
            0
        };
        let sockets = if row.role == Role::Listener {
            row.accepted_socket_limit
        } else {
            0
        };
        std::println!(
            "[net-exam] netservice world={name} row={} role={role} kind={} first={} second={} sockets={sockets} port={port}",
            letter(&row.holder_identity),
            row.peer_kind,
            short(&row.allowed_peer_identity),
            short(&row.second_peer_identity),
        );
    }
    let destinations = NetworkDestinations::decode(&destinations_bytes).unwrap();
    let mut grants: Vec<_> = (0..destinations.destination_count())
        .map(|index| destinations.destination(index).unwrap())
        .collect();
    grants.sort_by_key(|grant| (grant.holder_identity[0], grant.port));
    for grant in grants {
        std::println!(
            "[net-exam] netservice world={name} grant={}:{}",
            letter(&grant.holder_identity),
            grant.port
        );
    }
}

#[test]
fn two_holder_listener_exam() {
    print_world("two", false);
    print_world("one", true);
    for (label, steps) in CASES {
        let one_peer = steps
            .iter()
            .any(|(_, operation)| *operation == "connect-one");
        let mut world = World::new(one_peer);
        std::println!(
            "[net-exam] netservice {label} world={}",
            if one_peer { "one" } else { "two" }
        );
        for (index, (holder, operation)) in steps.iter().enumerate() {
            let answer = world.step(holder, operation);
            std::println!(
                "[net-exam] netservice {label} step={index} holder={holder} op={operation} {answer}"
            );
        }
    }
}

/// The steps of each case. The answers are the engine's, and `scripts/lib/network_service_peers_exam.py` states what each must be.
const CASES: &[(&str, &[(&str, &str)])] = &[
    (
        "first-holder-connects",
        &[("A", "connect-two"), ("L", "accept"), ("L", "handles")],
    ),
    (
        "second-holder-connects",
        &[("C", "connect-two"), ("L", "accept"), ("L", "handles")],
    ),
    (
        "both-holders-connect",
        &[
            ("A", "connect-two"),
            ("L", "accept"),
            ("C", "connect-two"),
            ("L", "accept"),
            ("L", "handles"),
        ],
    ),
    (
        "third-connection-from-the-first-holder",
        &[
            ("A", "connect-two"),
            ("L", "accept"),
            ("C", "connect-two"),
            ("L", "accept"),
            ("A", "connect-two"),
            ("L", "handles"),
        ],
    ),
    (
        "third-connection-from-the-second-holder",
        &[
            ("C", "connect-two"),
            ("L", "accept"),
            ("A", "connect-two"),
            ("L", "accept"),
            ("C", "connect-two"),
            ("L", "handles"),
        ],
    ),
    (
        "undeclared-holder-is-refused",
        &[("D", "connect-two"), ("L", "handles")],
    ),
    (
        "second-holder-on-a-one-peer-row",
        &[("C", "connect-one"), ("M", "handles")],
    ),
    (
        "first-holder-on-a-one-peer-row",
        &[("A", "connect-one"), ("M", "accept")],
    ),
    (
        "accept-by-the-second-holder",
        &[("A", "connect-two"), ("C", "accept")],
    ),
    (
        "accept-by-the-first-holder",
        &[("A", "connect-two"), ("A", "accept")],
    ),
    (
        "accept-by-an-unnamed-holder",
        &[("A", "connect-two"), ("D", "accept")],
    ),
];
