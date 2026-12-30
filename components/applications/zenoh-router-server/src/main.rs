#![no_std]
#![no_main]

//! The router server: a Zenoh Profile 0 connector link with the client role, which dials the router pair node and serves one ROS
//! service call.
//!
//! The server connects first, because the pair node takes the first connection as the server's. It declares the `add_two_ints`
//! queryable, answers the one call the router forwards with the sum of its two integers, and closes the session.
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
use slime_components::zenoh_profile0::session::{Config, Params, Role};
use slime_components::zenoh_profile0::{Bounds, STREAM_LENGTH_BYTES};
use slime_proto::network_service as net;
use slime_rt::console_line::Line;
use slime_rt::{exit, monotonic_frequency, monotonic_read, resolve_binding, yield_now};

slime_rt::entry!(main);

const NAME: &[u8] = b"zenoh-router-server";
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
        completion_wait: binding(b"notification:zenoh-router-server-done+wait"),
        timeout_ticks: rate.checked_mul(5).unwrap_or_else(|| fail(b"timer range")),
    };
    // SAFETY: these distinct page-aligned regions are reserved solely for this adapter, and the two declared
    // endpoints belong to the network service.
    let mut io = unsafe {
        NetworkIo::attach_with_notifications(
            binding(b"zenoh-router-server-control"),
            binding(b"zenoh-router-server-provision"),
            RING_BASE,
            DATA_BASE,
            notifications,
        )
    }
    .unwrap_or_else(|error| fail(attach_reason(error)));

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
            .bytes(b"[zenoh-router-server] role client\n")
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
        .bytes(b"[zenoh-router-server] session closed\n")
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

/// The node's identity in the reply: the attachment's GID and the reply's key.
const REPLY_GID: [u8; 16] = [0x53; 16];
const REPLY_TIMESTAMP: i64 = 1_000_000_000;
const QUERYABLE: u32 = 1;
const ALIAS: u32 = 1;
/// The sum the server answers: `add_two_ints` of the call's two integers, as classic CDR (a 4-byte encapsulation header, then one
/// little-endian `int64`). A call whose body is not that many bytes is not answered.
const REQUEST_BYTES: usize = 4 + 16;

/// Drives the link: opens the session, declares the service queryable once it is open, answers the one call the router forwards
/// with the sum of its two integers, and closes the session once the answer is written.
fn run(link: &mut Link<'_, '_>, clock: &TickClock) {
    let handle = link.handle();
    let mut opened = false;
    let mut declared = false;
    let mut answered = false;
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
        if link.is_open() && !declared && !link.send_pending() {
            link.declare_queryable(handle, QUERYABLE, ALIAS, SERVICE_KEY)
                .unwrap_or_else(|_| fail(b"declare queryable"));
            declared = true;
            Line::<96>::new()
                .bytes(b"[zenoh-router-server] service declared\n")
                .emit();
        }
        if declared && !answered && !link.send_pending() {
            let session = link.session();
            if session.peer_request().is_some()
                && let Some(body) = session.peer_call()
            {
                let mut reply = [0u8; 12];
                let used = sum_reply(body, &mut reply).unwrap_or_else(|| fail(b"call body"));
                Line::<96>::new()
                    .bytes(b"[zenoh-router-server] call served\n")
                    .emit();
                link.answer_service(
                    handle,
                    SERVICE_KEY,
                    &ZID,
                    REPLY_TIMESTAMP,
                    &REPLY_GID,
                    &reply[..used],
                )
                .unwrap_or_else(|_| fail(b"answer"));
                answered = true;
            }
        }
        if answered && !link.send_pending() {
            link.close(handle, 0)
                .unwrap_or_else(|_| fail(b"close session"));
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

/// The reply to an `add_two_ints` request: the encapsulation header and the sum of the two `int64` values the request holds.
fn sum_reply(body: &[u8], out: &mut [u8; 12]) -> Option<usize> {
    if body.len() != REQUEST_BYTES {
        return None;
    }
    let first = i64::from_le_bytes(body[4..12].try_into().ok()?);
    let second = i64::from_le_bytes(body[12..20].try_into().ok()?);
    out[..4].copy_from_slice(&body[..4]);
    out[4..12].copy_from_slice(&first.checked_add(second)?.to_le_bytes());
    Some(12)
}
