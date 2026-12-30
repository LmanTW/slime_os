#![no_std]
#![no_main]

//! The router caller: a Zenoh Profile 0 connector link with the client role, which dials the router pair node and makes one ROS
//! service call.
//!
//! The caller connects second, because the pair node takes the second connection as the caller's. Once its session is open and
//! the router has had time to hold the server's queryable, it calls `add_two_ints` with two integers, reads the reply the session
//! holds, prints the sum, and closes the session.
//!
//! Nothing in this crate runs on the host. The link and the client role are graded by `zenoh_rmw_router_link_check`, the service
//! and the call by `zenoh_rmw_service_link_check` and `zenoh_rmw_link_caller_check`, and this crate is graded by the booted
//! composition that runs it.

use slime_components::network_io::{
    Connection as ServiceConnection, NetworkError, NetworkIo, NetworkNotifications, NetworkReply,
};
use slime_components::tick_clock::TickClock;
use slime_components::zenoh_link::{LinkError, LinkOf};
use slime_components::zenoh_node::{self as node, Connection, Reply, Stream};
use slime_components::zenoh_profile0::session::{CallRequest, Config, Params, Role};
use slime_components::zenoh_profile0::{Bounds, STREAM_LENGTH_BYTES};
use slime_proto::network_service as net;
use slime_rt::console_line::Line;
use slime_rt::{exit, monotonic_frequency, monotonic_read, resolve_binding, yield_now};

slime_rt::entry!(main);

const NAME: &[u8] = b"zenoh-router-caller";
const RING_BASE: u64 = 0x0000_001c_0000_0000;
const DATA_BASE: u64 = RING_BASE + 4096;
const DEADLINE_MS: i64 = 30_000;
const ZID: [u8; 8] = [0xb1; 8];
/// The sizes the plain link is configured at: a 253-byte key holds the service key, and a 32-byte payload holds the request and
/// the reply of one `add_two_ints` call.
const FRAMED: usize = 512;
const KEY: usize = 253;
const PAYLOAD: usize = 32;
const NOTICES: usize = 8;
/// The service, as an rmw_zenoh peer names it.
const SERVICE_KEY: &str = "0/add_two_ints/example_interfaces::srv::dds_::AddTwoInts_/RIHS01_e118de6bf5eeb66a2491b5bda11202e7b68f198d6f67922cf30364858239c81a";
/// How many connection attempts the client makes before it fails, one for each time the router is not yet listening.
const CONNECT_ATTEMPTS: u32 = 64;
/// How many pumps the client gives the link to flush its last batch before it exits.
const CLOSE_PUMPS: usize = 64;

type Link<'a, 'b> = LinkOf<Stream<Wire<'a, 'b>>, FRAMED, 1, 2, KEY, PAYLOAD, NOTICES>;

/// One connection of the network service, driven without blocking.
struct Wire<'a, 'b> {
    io: &'a mut NetworkIo<'b>,
    connection: &'a ServiceConnection,
}

fn reply_of(reply: &NetworkReply) -> Reply {
    Reply {
        success: reply.is_success(),
        status: reply.status_detail,
        transferred: reply.transferred,
        end_of_stream: reply.flags == net::FLAG_END_OF_STREAM,
    }
}

impl Connection for Wire<'_, '_> {
    fn send(&mut self, bytes: &[u8]) -> Result<Reply, LinkError> {
        self.io
            .send_nonblocking(self.connection, bytes)
            .map(|reply| reply_of(&reply))
            .map_err(|_| LinkError::Reset)
    }

    fn recv(&mut self, bytes: &mut [u8]) -> Result<Reply, LinkError> {
        self.io
            .recv_nonblocking(self.connection, bytes)
            .map(|reply| reply_of(&reply))
            .map_err(|_| LinkError::Reset)
    }
}

/// The plain link's parameters: the demo's, with a 253-byte key and a 32-byte payload.
fn params() -> Params {
    let mut params = Params::DEMO;
    params.bounds = Bounds {
        batch: FRAMED - STREAM_LENGTH_BYTES,
        key: KEY,
        payload: PAYLOAD,
        wildcards: false,
    };
    params.announced = FRAMED as u16;
    params.samples = NOTICES / 2;
    params
}

fn main(_: u32) {
    let rate = monotonic_frequency().unwrap_or_else(|_| fail(b"clock rate"));
    let base = monotonic_read().unwrap_or_else(|_| fail(b"clock read"));
    let clock = TickClock::new(rate, base).unwrap_or_else(|_| fail(b"clock rate too slow"));
    let notifications = NetworkNotifications {
        request_signal: binding(b"notification:zenoh-network-request+signal"),
        completion_wait: binding(b"notification:zenoh-router-caller-done+wait"),
        timeout_ticks: rate.checked_mul(5).unwrap_or_else(|| fail(b"timer range")),
    };
    // SAFETY: these distinct page-aligned regions are reserved solely for this adapter, and the two declared
    // endpoints belong to the network service.
    let mut io = unsafe {
        NetworkIo::attach_with_notifications(
            binding(b"zenoh-router-caller-control"),
            binding(b"zenoh-router-caller-provision"),
            RING_BASE,
            DATA_BASE,
            notifications,
        )
    }
    .unwrap_or_else(|error| fail(attach_reason(error)));

    while clock.millis(monotonic_read().unwrap_or_else(|_| fail(b"clock read"))) < DIAL_DELAY_MS {
        yield_now();
    }
    let connection = connect(&mut io, &clock);
    {
        let wire = Wire {
            io: &mut io,
            connection: &connection,
        };
        let config = Config {
            zid: &ZID,
            lease_ms: node::LEASE_MS,
            initial_sn: 0,
            cookie: b"",
        };
        let mut link = Link::with_params(Stream::new(wire), Role::Connector, &config, params(), 1)
            .unwrap_or_else(|_| fail(b"session config"))
            .with_client_role()
            .unwrap_or_else(|_| fail(b"client role"));
        Line::<96>::new()
            .bytes(b"[zenoh-router-caller] role client\n")
            .emit();
        run(&mut link, &clock);
    }
    if !io
        .close(connection)
        .unwrap_or_else(|_| fail(b"close request"))
        .is_success()
    {
        fail(b"close");
    }
    io.finish().unwrap_or_else(|_| fail(b"finish"));
    Line::<96>::new()
        .bytes(b"[zenoh-router-caller] session closed\n")
        .emit();
    exit(0)
}

/// Dials the router, trying again while it is not yet listening.
fn connect(io: &mut NetworkIo<'_>, clock: &TickClock) -> ServiceConnection {
    for _ in 0..CONNECT_ATTEMPTS {
        let mut reply = io
            .connect_ipv4(node::ENDPOINT, node::PORT)
            .unwrap_or_else(|_| fail(b"connect request"));
        if let Some(connection) = reply.take_connection() {
            return connection;
        }
        if !matches!(
            reply.status_detail,
            net::STATUS_REFUSED | net::STATUS_WOULD_BLOCK
        ) {
            fail(b"connect refused");
        }
        idle(clock);
    }
    fail(b"connect attempts")
}

fn idle(clock: &TickClock) {
    let now = clock.millis(monotonic_read().unwrap_or_else(|_| fail(b"clock read")));
    if now >= DEADLINE_MS {
        fail(b"deadline");
    }
    yield_now();
}

fn binding(name: &[u8]) -> u32 {
    resolve_binding(name).unwrap_or_else(|_| fail(b"binding"))
}

fn attach_reason(error: NetworkError) -> &'static [u8] {
    match error {
        NetworkError::Setup => b"attach: setup",
        NetworkError::BadRequest => b"attach: bad request",
        NetworkError::Malformed => b"attach: malformed",
        NetworkError::Lost => b"attach: lost",
    }
}

fn fail(reason: &[u8]) -> ! {
    Line::<128>::new()
        .bytes(b"[")
        .bytes(NAME)
        .bytes(b"] fail: ")
        .bytes(reason)
        .bytes(b"\n")
        .emit();
    exit(1)
}

/// The call: `add_two_ints` of 3 and 4, as classic CDR (a 4-byte encapsulation header, then two little-endian `int64` values).
const A: i64 = 3;
const B: i64 = 4;
/// The identity the call carries: the attachment's GID, its sequence number and its timestamp.
const CALL_GID: [u8; 16] = [0xc4; 16];
const CALL_SEQUENCE: i64 = 1;
const CALL_TIMESTAMP: i64 = 1_000_000_000;
const CALL_ID: u32 = 1;
const CALL_TIMEOUT_MS: u32 = 10_000;
/// How many pumps the caller waits after its session opens before it calls, so the router holds the server's queryable. A
/// call that arrives first is answered by the router itself with an empty RESPONSE_FINAL, and the caller prints `no server`.
const SETTLE_MS: i64 = 500;
/// How long the caller waits after boot before it dials. The pair node takes the first connection it accepts as the server's, and the
/// server dials at once, so a caller that dials a full second later is the second. The wait is a guess that the server's first
/// attempt lands within it; nothing in the generation orders the two components.
const DIAL_DELAY_MS: i64 = 1000;

/// Drives the link: opens the session, calls the service once the router has had time to hold the server's queryable, prints the
/// sum the reply holds, and closes the session.
fn run(link: &mut Link<'_, '_>, clock: &TickClock) {
    let handle = link.handle();
    let mut opened = false;
    let mut opened_at = 0i64;
    let mut called = false;
    let mut closing = false;
    loop {
        let now = clock.millis(monotonic_read().unwrap_or_else(|_| fail(b"clock read")));
        if !opened {
            link.open(handle, now as u64)
                .unwrap_or_else(|_| fail(b"open"));
            opened = true;
        }
        link.pump(handle, now as u64)
            .unwrap_or_else(|_| fail(b"link"));
        if link.is_closed() {
            break;
        }
        while link.next_notice().is_some() {}
        if link.is_open() && opened_at == 0 {
            opened_at = now.max(1);
            Line::<96>::new()
                .bytes(b"[zenoh-router-caller] session open\n")
                .emit();
        }
        if opened_at != 0 && !called && now - opened_at >= SETTLE_MS && !link.send_pending() {
            let mut body = [0u8; 20];
            body[..4].copy_from_slice(&[0x00, 0x01, 0x00, 0x00]);
            body[4..12].copy_from_slice(&A.to_le_bytes());
            body[12..20].copy_from_slice(&B.to_le_bytes());
            let call = CallRequest {
                id: CALL_ID,
                key: SERVICE_KEY,
                timeout_ms: CALL_TIMEOUT_MS,
                sequence: CALL_SEQUENCE,
                timestamp: CALL_TIMESTAMP,
                gid: &CALL_GID,
                body: &body,
            };
            link.call_service(handle, &call)
                .unwrap_or_else(|_| fail(b"call"));
            called = true;
            Line::<96>::new()
                .bytes(b"[zenoh-router-caller] call sent\n")
                .emit();
        }
        if called && !closing && !link.send_pending() {
            let session = link.session();
            if session.own_request().is_none() {
                match (session.reply_sequence(), session.reply_payload()) {
                    (Some(CALL_SEQUENCE), Some(payload)) if payload.len() == 12 => {
                        let sum = i64::from_le_bytes(
                            payload[4..12].try_into().unwrap_or_else(|_| fail(b"reply")),
                        );
                        let sum = u64::try_from(sum).unwrap_or_else(|_| fail(b"negative sum"));
                        Line::<96>::new()
                            .bytes(b"[zenoh-router-caller] reply sum=")
                            .decimal(sum)
                            .bytes(b"\n")
                            .emit();
                    }
                    _ => {
                        Line::<96>::new()
                            .bytes(b"[zenoh-router-caller] no reply\n")
                            .emit();
                    }
                }
                link.close(handle, 0)
                    .unwrap_or_else(|_| fail(b"close session"));
                closing = true;
                Line::<96>::new()
                    .bytes(b"[zenoh-router-caller] session closing\n")
                    .emit();
            }
        }
        if closing && !link.send_pending() {
            break;
        }
        idle(clock);
    }
    for _ in 0..CLOSE_PUMPS {
        let now = clock.millis(monotonic_read().unwrap_or_else(|_| fail(b"clock read")));
        let _ = link.pump(handle, now as u64);
        if !link.send_pending() {
            break;
        }
        yield_now();
    }
}
