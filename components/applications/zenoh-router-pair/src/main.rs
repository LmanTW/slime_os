#![no_std]
#![no_main]

//! The router pair node: two Profile 0 listener links with the router role, over two connections of the network service, joined by
//! the router core.
//!
//! The node listens once and accepts two connections: the first is the server's, the second the caller's, by position. It opens
//! one router-role link on each, over one `Shared<NetworkIo>`, and steps `Pair` until the caller's session closes. It prints one
//! line for each thing the pair moved, and it forwards no byte of its own.
//!
//! Nothing in this crate runs on the host. The pair is graded by `zenoh_rmw_router_pair_check` and the shared transport by
//! `zenoh_rmw_shared_io_check`, and this crate is graded by the booted composition that runs it.

use slime_components::network_io::{
    Connection as ServiceConnection, Listener, NetworkError, NetworkIo, NetworkNotifications,
};
use slime_components::tick_clock::TickClock;
use slime_components::zenoh_link::LinkOf;
use slime_components::zenoh_node::{self as node, Stream};
use slime_components::zenoh_profile0::session::MAX_EVENTS;
use slime_components::zenoh_profile0::session::{Config, Params, Role};
use slime_components::zenoh_profile0::{Bounds, STREAM_LENGTH_BYTES};
use slime_components::zenoh_rmw_router_pair::{Moved, Pair, PairError};
use slime_components::zenoh_rmw_shared_io::{Shared, Wire};
use slime_proto::network_service as net;
use slime_rt::console_line::Line;
use slime_rt::{exit, monotonic_frequency, monotonic_read, resolve_binding, yield_now};

slime_rt::entry!(main);

const NAME: &[u8] = b"zenoh-router-pair";
const RING_BASE: u64 = 0x0000_001c_0000_0000;
const DATA_BASE: u64 = RING_BASE + 4096;
const DEADLINE_MS: i64 = 30_000;
const ZID: [u8; 16] = [
    0x52, 0x11, 0xaa, 0x0b, 0xb0, 0xcc, 0x0d, 0xd0, 0xee, 0x0f, 0xf0, 0x01, 0x12, 0x23, 0x34, 0x46,
];
const COOKIE: &[u8] = b"slime-pair-ck001";
/// The sizes the pair's links are configured at: a 253-byte key holds the service key of `add_two_ints`, and a 32-byte payload holds
/// the request and the reply of one call.
const FRAMED: usize = 512;
const KEY: usize = 253;
const PAYLOAD: usize = 32;
const NOTICES: usize = 8;
/// How many pumps the pair gives its links to flush before it exits.
const CLOSE_PUMPS: usize = 64;

type Link<'a, 'b> =
    LinkOf<Stream<Wire<'a, NetworkIo<'b>>>, FRAMED, 1, 2, KEY, PAYLOAD, NOTICES, MAX_EVENTS, 1, 1>;
type Both<'a, 'b> =
    Pair<Stream<Wire<'a, NetworkIo<'b>>>, FRAMED, 1, 2, KEY, PAYLOAD, NOTICES, MAX_EVENTS, 1, 1>;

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
    Line::<96>::new()
        .bytes(b"[zenoh-router-pair] role router\n")
        .emit();
    let rate = monotonic_frequency().unwrap_or_else(|_| fail(b"clock rate"));
    let base = monotonic_read().unwrap_or_else(|_| fail(b"clock read"));
    let clock = TickClock::new(rate, base).unwrap_or_else(|_| fail(b"clock rate too slow"));
    let notifications = NetworkNotifications {
        request_signal: binding(b"notification:zenoh-network-request+signal"),
        completion_wait: binding(b"notification:zenoh-router-pair-done+wait"),
        timeout_ticks: rate.checked_mul(5).unwrap_or_else(|| fail(b"timer range")),
    };
    // SAFETY: these distinct page-aligned regions are reserved solely for this adapter, and the two declared
    // endpoints belong to the network service.
    let mut io = unsafe {
        NetworkIo::attach_with_notifications(
            binding(b"zenoh-router-pair-control"),
            binding(b"zenoh-router-pair-provision"),
            RING_BASE,
            DATA_BASE,
            notifications,
        )
    }
    .unwrap_or_else(|error| fail(attach_reason(error)));

    // The listener and both connections are made before the transport is shared: `listen`, `accept` and `close` are not
    // `Transport` operations, so `Shared` offers no way to run them.
    let listener = io
        .listen_ipv4(node::ENDPOINT, node::PORT)
        .unwrap_or_else(|_| fail(b"listen request"))
        .take_listener()
        .unwrap_or_else(|| fail(b"listen"));
    let server = accept(&mut io, &listener, &clock);
    Line::<96>::new()
        .bytes(b"[zenoh-router-pair] server connected\n")
        .emit();
    let caller = accept(&mut io, &listener, &clock);
    Line::<96>::new()
        .bytes(b"[zenoh-router-pair] caller connected\n")
        .emit();
    let shared = Shared::new(io);
    {
        let config = Config {
            zid: &ZID,
            lease_ms: node::LEASE_MS,
            initial_sn: 0,
            cookie: COOKIE,
        };
        let server_link = Link::with_params(
            Stream::new(shared.wire(&server)),
            Role::Listener,
            &config,
            params(),
            1,
        )
        .unwrap_or_else(|_| fail(b"server session config"))
        .with_router_role()
        .unwrap_or_else(|_| fail(b"server router role"));
        let caller_link = Link::with_params(
            Stream::new(shared.wire(&caller)),
            Role::Listener,
            &config,
            params(),
            1,
        )
        .unwrap_or_else(|_| fail(b"caller session config"))
        .with_router_role()
        .unwrap_or_else(|_| fail(b"caller router role"));
        let mut pair: Both<'_, '_> = Pair::new(server_link, caller_link);
        run(&mut pair, &clock);
    }
    let mut io = shared.into_inner();
    for connection in [server, caller] {
        if !io
            .close(connection)
            .unwrap_or_else(|_| fail(b"close request"))
            .is_success()
        {
            fail(b"close");
        }
    }
    if !io
        .close_listener(listener)
        .unwrap_or_else(|_| fail(b"listener close request"))
        .is_success()
    {
        fail(b"listener close");
    }
    io.finish().unwrap_or_else(|_| fail(b"finish"));
    Line::<96>::new()
        .bytes(b"[zenoh-router-pair] session closed\n")
        .emit();
    exit(0)
}

/// Accepts the next connection, waiting while none has arrived.
fn accept(io: &mut NetworkIo<'_>, listener: &Listener, clock: &TickClock) -> ServiceConnection {
    loop {
        let mut reply = io
            .accept(listener)
            .unwrap_or_else(|_| fail(b"accept request"));
        if let Some(connection) = reply.take_connection() {
            return connection;
        }
        if reply.status_detail != net::STATUS_WOULD_BLOCK {
            fail(b"accept status");
        }
        idle(clock);
    }
}

/// Steps the pair until the caller's session closes. It prints one line for each kind of thing the pair moved, once, so the
/// transcript names what the pair did and not how often it was asked.
fn run(pair: &mut Both<'_, '_>, clock: &TickClock) {
    let mut seen = [false; 4];
    let server = pair.server.handle();
    let caller = pair.caller.handle();
    let mut opened = (false, false);
    loop {
        let now = clock.millis(monotonic_read().unwrap_or_else(|_| fail(b"clock read")));
        match pair.step(now as u64) {
            Ok(Moved::Idle) => {}
            Ok(Moved::Declared) => once(&mut seen[0], b"queryable declared"),
            Ok(Moved::Forwarded) => once(&mut seen[1], b"call forwarded"),
            Ok(Moved::Ended) => once(&mut seen[2], b"call ended"),
            Ok(Moved::Answered) => once(&mut seen[3], b"call answered"),
            Err(error) => fail(pair_reason(error)),
        }
        if !opened.0 && pair.server.is_open() {
            opened.0 = true;
            Line::<96>::new()
                .bytes(b"[zenoh-router-pair] server session open\n")
                .emit();
        }
        if !opened.1 && pair.caller.is_open() {
            opened.1 = true;
            Line::<96>::new()
                .bytes(b"[zenoh-router-pair] caller session open\n")
                .emit();
        }
        if pair.caller.is_closed() {
            break;
        }
        idle(clock);
    }
    for _ in 0..CLOSE_PUMPS {
        let now = clock.millis(monotonic_read().unwrap_or_else(|_| fail(b"clock read")));
        let _ = pair.server.pump(server, now as u64);
        let _ = pair.caller.pump(caller, now as u64);
        if !pair.server.send_pending() && !pair.caller.send_pending() {
            break;
        }
        yield_now();
    }
}

fn once(seen: &mut bool, text: &[u8]) {
    if !*seen {
        *seen = true;
        Line::<96>::new()
            .bytes(b"[zenoh-router-pair] ")
            .bytes(text)
            .bytes(b"\n")
            .emit();
    }
}

fn pair_reason(error: PairError) -> &'static [u8] {
    match error {
        PairError::Link(_) => b"pair: link",
        PairError::Core(_) => b"pair: core",
        PairError::Answer => b"pair: answer",
    }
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
