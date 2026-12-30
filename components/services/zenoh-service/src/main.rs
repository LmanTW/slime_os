#![no_std]
#![no_main]

//! The Zenoh service: one Zenoh session served to local holders by their grants.
//!
//! The grants come only from the authenticated `zenoh-service-grants-table` resource, read through the root. A holder
//! is the one whose control endpoint a request arrived on, so no request can name another holder. The service owns the
//! link to the peer through the network service, and the holders hold no network authority of their own. Each holder
//! gets a ring and a data page as shared-buffer loans, the way the network service provisions its applications, and
//! `slime_components::zenoh_service_server` answers each request.
//!
//! Nothing in this crate runs on the host. The server half, the core and the link are graded by their host tests, and
//! this crate is graded by the booted composition.

mod holders;
mod stack;

use slime_components::network_io::{
    Connection as ServiceConnection, NetworkIo, NetworkNotifications,
};
use slime_components::tick_clock::TickClock;
use slime_components::zenoh_link::LinkOf;
use slime_components::zenoh_link_limits_v3::SERVICE;
use slime_components::zenoh_node::{self as node, Connection, Stream};
use slime_components::zenoh_profile0::session::{Config, Role};
use slime_components::zenoh_service::Core;
use slime_components::zenoh_service::{OverLink, Row};
use slime_components::zenoh_service_server_v2::{STAGE_BYTES, ServerV2};
use slime_proto::network_service as net;
use slime_proto::zenoh_service_grants_table::Table;
use slime_proto::zenoh_service_grants_table_wire as grants;
use slime_proto::zenoh_service_limits::{Ceilings, Limits};
use slime_proto::zenoh_service_limits_wire as limits_wire;
use slime_rt::console_line::Line;
use slime_rt::{
    exit, monotonic_frequency, monotonic_read, resolve_binding, yield_now, zenoh_grants_read,
};

slime_rt::entry!(main);

/// What the service was built to hold. `Core` is sized by them, so the generation's grants may hold at most `ROWS` rows
/// for at most `HOLDERS` holders. The generation declares its own limits. A declaration above any of these is refused at
/// start, and so is one below `SLOTS`, which the core cannot enforce. A sample size below `PAYLOAD` is honored by the limits
/// record, and the service holds samples of `PAYLOAD` bytes.
pub const HOLDERS: usize = count(option_env!("SLIME_ZENOH_HOLDERS"), 4);
pub const ROWS: usize = count(option_env!("SLIME_ZENOH_ROWS"), 6);
pub const SLOTS: usize = 4;
pub const PAYLOAD: usize = 8176;
const STACK_BYTES: u32 = 65536;

/// The count a build was given, or `default` when it was given none. The image builder sets the variable from the manifest. A
/// value that is not digits only, or is zero, fails the build: a size must not fall back to a default.
const fn count(value: Option<&str>, default: usize) -> usize {
    let Some(text) = value else {
        return default;
    };
    let bytes = text.as_bytes();
    let mut total = 0usize;
    let mut index = 0;
    while index < bytes.len() {
        let digit = bytes[index];
        assert!(digit.is_ascii_digit(), "not a positive integer");
        total = total * 10 + (digit - b'0') as usize;
        index += 1;
    }
    assert!(total > 0, "not a positive integer");
    total
}
/// The cursor of the grants read that returns the limits record and no row.
const ZENOH_LIMITS_CURSOR: usize = limits_wire::LIMITS_CURSOR;
const CEILINGS: Ceilings = Ceilings {
    holders: HOLDERS as u32,
    ring_slots: SLOTS as u32,
    sample_bytes: PAYLOAD as u32,
    key_bytes: grants::MAX_KEY_BYTES as u32,
    local_subscriptions: 3,
    stack_bytes: STACK_BYTES,
};
const PAGE_ROWS: usize = 6;
const TABLE_BYTES: usize = grants::HEADER_BYTES + ROWS * grants::ENTRY_BYTES;
const RING_BASE: u64 = 0x0000_001c_0000_0000;
const DATA_BASE: u64 = RING_BASE + 4096;
const DEADLINE_MS: i64 = 20_000;
/// How many pumps the service gives the link to flush its CLOSE before it exits.
const CLOSE_PUMPS: usize = 64;

/// The bytes of every ring slot's cell, and the cell of a publication waiting for the link. The core stores no payload.
const ARENA_BYTES: usize = (HOLDERS * SLOTS + 1) * PAYLOAD;
/// The heap the link joins fragments in: what the arithmetic of `SERVICE` requires, which its configuration declares.
const HEAP_BYTES: usize = SERVICE.lanes.limits.heap_bytes as usize;

// The arena, the reassembly heap and the stage of each holder are sized at build, and none is in the frame of `main`: together
// they are many times the stack the component declares. `main` takes each once.
static mut ARENA: [u8; ARENA_BYTES] = [0; ARENA_BYTES];
static mut HEAP: [u8; HEAP_BYTES] = [0; HEAP_BYTES];
static mut STAGES: [[u8; STAGE_BYTES]; HOLDERS] = [[0; STAGE_BYTES]; HOLDERS];

type Holders<'k> = Core<'k, HOLDERS, SLOTS, ROWS>;
pub type Link<'a, 'b> = LinkOf<Stream<Wire<'a, 'b>>, 2048, 2, 5, 129, 0, 8, 4>;

/// One connection of the network service, driven without blocking.
pub struct Wire<'a, 'b> {
    io: &'a mut NetworkIo<'b>,
    connection: &'a ServiceConnection,
}

impl Connection for Wire<'_, '_> {
    fn send(
        &mut self,
        bytes: &[u8],
    ) -> Result<node::Reply, slime_components::zenoh_link::LinkError> {
        self.io
            .send_nonblocking(self.connection, bytes)
            .map(|reply| reply_of(&reply))
            .map_err(|_| slime_components::zenoh_link::LinkError::Reset)
    }

    fn recv(
        &mut self,
        bytes: &mut [u8],
    ) -> Result<node::Reply, slime_components::zenoh_link::LinkError> {
        self.io
            .recv_nonblocking(self.connection, bytes)
            .map(|reply| reply_of(&reply))
            .map_err(|_| slime_components::zenoh_link::LinkError::Reset)
    }
}

fn reply_of(reply: &slime_components::network_io::NetworkReply) -> node::Reply {
    node::Reply {
        success: reply.is_success(),
        status: reply.status_detail,
        transferred: reply.transferred,
        end_of_stream: reply.flags == net::FLAG_END_OF_STREAM,
    }
}

fn main(_startup_arg: u32) {
    let painted = stack::paint(stack::PAINT_DEPTH);
    // The limits come first. A generation that declares more than the service was built to hold is refused before any
    // storage is sized by the rows.
    let mut record = [0u8; limits_wire::RECORD_LEN];
    let read = zenoh_grants_read(ZENOH_LIMITS_CURSOR, &mut record)
        .unwrap_or_else(|_| fail(b"limits read"));
    if read != limits_wire::RECORD_LEN {
        fail(b"limits length");
    }
    let limits = Limits::decode(&record).unwrap_or_else(|_| fail(b"limits decode"));
    // The core's ring depth is fixed in its type, so a record that declares less than it cannot be enforced. It is refused, as
    // one that declares more is. A smaller sample size is honored.
    if !limits.honored_by(&CEILINGS) {
        fail(b"limits the service cannot honor");
    }
    let mut object = [0u8; TABLE_BYTES];
    let len = read_grants(&mut object);
    let table = Table::decode(&object[..len]).unwrap_or_else(|_| fail(b"grants decode"));
    let mut names = [[0u8; grants::HOLDER_NAME_BYTES]; HOLDERS];
    let mut name_lens = [0usize; HOLDERS];
    let mut keys = [[0u8; grants::MAX_KEY_BYTES]; ROWS];
    let mut key_lens = [0usize; ROWS];
    let mut stored: [(usize, bool, bool); ROWS] = [(0, false, false); ROWS];
    let mut holder_count = 0;
    for index in 0..table.row_count() {
        let row = table.row(index).unwrap_or_else(|_| fail(b"grants row"));
        if index >= ROWS {
            fail(b"grants rows");
        }
        let at = (0..holder_count)
            .find(|at| &names[*at][..name_lens[*at]] == row.holder)
            .unwrap_or_else(|| {
                if holder_count == HOLDERS {
                    fail(b"grants holders");
                }
                names[holder_count][..row.holder.len()].copy_from_slice(row.holder);
                name_lens[holder_count] = row.holder.len();
                holder_count += 1;
                holder_count - 1
            });
        keys[index][..row.key.len()].copy_from_slice(row.key);
        key_lens[index] = row.key.len();
        stored[index] = (at, row.publish, row.subscribe);
    }
    let rows: [Row<'_>; ROWS] = core::array::from_fn(|index| Row {
        holder: stored[index].0,
        key: core::str::from_utf8(&keys[index][..key_lens[index]]).unwrap_or(""),
        publish: stored[index].1,
        subscribe: stored[index].2,
    });
    // The core accepts a table of at most `ROWS` rows, and the rows past the table's own are not passed to it.
    let live = &rows[..table.row_count()];
    Line::<128>::new()
        .bytes(b"[zenoh-service] grants rows=")
        .decimal(table.row_count() as u64)
        .bytes(b" holders=")
        .decimal(holder_count as u64)
        .bytes(b"\n")
        .emit();

    let rate = monotonic_frequency().unwrap_or_else(|_| fail(b"clock rate"));
    let base = monotonic_read().unwrap_or_else(|_| fail(b"clock read"));
    let clock = TickClock::new(rate, base).unwrap_or_else(|_| fail(b"clock rate too slow"));
    let params = SERVICE.params();
    let mut core = Holders::new(live, [0xe0; 16], &params).unwrap_or_else(|_| fail(b"grants core"));
    // SAFETY: `main` runs once, on one thread, and these are the only references to the three statics.
    let arena = unsafe { &mut *core::ptr::addr_of_mut!(ARENA) };
    let heap = unsafe { &mut *core::ptr::addr_of_mut!(HEAP) };
    let stages = unsafe { &mut *core::ptr::addr_of_mut!(STAGES) };
    if arena.len() < core.arena_bytes() {
        fail(b"arena");
    }
    let mut over = OverLink::new();
    let mut server = ServerV2::<HOLDERS>::new();

    let notifications = NetworkNotifications {
        request_signal: binding(b"notification:zenoh-network-request+signal"),
        completion_wait: binding(b"notification:zenoh-service-done+wait"),
        timeout_ticks: rate.checked_mul(5).unwrap_or_else(|| fail(b"timer range")),
    };
    // SAFETY: these distinct page-aligned regions are reserved solely for this adapter, and the two declared
    // endpoints belong to the network service.
    let mut io = unsafe {
        NetworkIo::attach_with_notifications(
            binding(b"zenoh-service-control"),
            binding(b"zenoh-service-provision"),
            RING_BASE,
            DATA_BASE,
            notifications,
        )
    }
    .unwrap_or_else(|_| fail(b"network attach"));
    let connection = connect(&mut io, &clock);
    let wire = Wire {
        io: &mut io,
        connection: &connection,
    };
    let config = Config {
        zid: &[0xb2; 8],
        lease_ms: node::LEASE_MS,
        initial_sn: 0,
        cookie: &[0xc0; 32],
    };
    let mut link: Link<'_, '_> =
        LinkOf::with_params(Stream::new(wire), Role::Connector, &config, params, 1)
            .unwrap_or_else(|_| fail(b"session config"));
    let handle = link.handle();
    // The lease runs from this time, so it must be read after the connection is ready.
    let opened = clock.millis(monotonic_read().unwrap_or_else(|_| fail(b"clock read")));
    link.open(handle, opened as u64)
        .unwrap_or_else(|_| fail(b"link open"));
    let names = holders::Names {
        bytes: names,
        lens: name_lens,
        count: holder_count,
    };
    holders::serve(
        &mut core,
        arena,
        heap,
        stages,
        &mut over,
        &mut server,
        &mut link,
        handle,
        &clock,
        &names,
    );
    // The CLOSE the link queues is flushed by later pumps, and the peer ends its session on receiving it.
    if link.close(handle, 0).is_ok() {
        for _ in 0..CLOSE_PUMPS {
            let now = clock.millis(monotonic_read().unwrap_or_else(|_| fail(b"clock read")));
            let _ = link.pump_with(handle, now as u64, heap);
            if !link.send_pending() {
                break;
            }
            yield_now();
        }
    }
    if !io
        .close(connection)
        .unwrap_or_else(|_| fail(b"close request"))
        .is_success()
    {
        fail(b"close");
    }
    io.finish().unwrap_or_else(|_| fail(b"finish"));
    Line::<128>::new()
        .bytes(b"[zenoh-service] stack used=")
        .decimal(painted.used().unwrap_or(painted.above()) as u64)
        .bytes(b" span=")
        .decimal(painted.span() as u64)
        .bytes(b" above=")
        .decimal(painted.above() as u64)
        .bytes(b" declared=")
        .decimal(STACK_BYTES as u64)
        .bytes(b"\n")
        .emit();
    exit(0)
}

fn connect(io: &mut NetworkIo<'_>, clock: &TickClock) -> ServiceConnection {
    let start = monotonic_read().unwrap_or_else(|_| fail(b"clock read"));
    loop {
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
        let now = monotonic_read().unwrap_or_else(|_| fail(b"clock read"));
        if clock.millis(now) - clock.millis(start) >= DEADLINE_MS {
            fail(b"deadline");
        }
        yield_now();
    }
}

fn read_grants(object: &mut [u8; TABLE_BYTES]) -> usize {
    let mut rows = 0usize;
    loop {
        let mut page = [0u8; PAGE_ROWS * grants::ENTRY_BYTES];
        let read = zenoh_grants_read(rows, &mut page).unwrap_or_else(|_| fail(b"grants read"));
        if read == 0 {
            break;
        }
        if read > PAGE_ROWS || rows + read > ROWS {
            fail(b"grants page");
        }
        let bytes = read * grants::ENTRY_BYTES;
        let start = grants::HEADER_BYTES + rows * grants::ENTRY_BYTES;
        object[start..start + bytes].copy_from_slice(&page[..bytes]);
        rows += read;
    }
    let header = grants::WireGrantsHeader {
        magic: grants::TABLE_MAGIC,
        format_version: grants::FORMAT_VERSION,
        header_size: grants::HEADER_BYTES as u32,
        required_flags: 0,
        row_count: rows as u32,
        total_len: (grants::HEADER_BYTES + rows * grants::ENTRY_BYTES) as u32,
    };
    object[..grants::HEADER_BYTES].copy_from_slice(&header.encode());
    grants::HEADER_BYTES + rows * grants::ENTRY_BYTES
}

pub fn binding(name: &[u8]) -> u32 {
    resolve_binding(name).unwrap_or_else(|_| fail(b"binding"))
}

pub fn fail(reason: &[u8]) -> ! {
    Line::<128>::new()
        .bytes(b"[zenoh-service] fail: ")
        .bytes(reason)
        .bytes(b"\n")
        .emit();
    exit(1)
}
