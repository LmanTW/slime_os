//! Bounded, holder-bound TCP connections over the service's smoltcp interface.

use crate::{dns, resolver};
use boot_contracts::network_application::{
    Application, Backend, NetworkApplications, Role, SocketOptions, valid_buffer_bytes,
};
use boot_contracts::network_destination::{
    Address, NetworkDestinations, RIGHT_CONNECT, RIGHT_RECV, RIGHT_SEND, Transport,
};
use slime_proto::network_service::{self as wire, WireNetworkRequest};
use smoltcp::iface::{Interface, SocketHandle, SocketSet, SocketStorage};
use smoltcp::socket::tcp::{CongestionControl, Socket, SocketBuffer, State};
use smoltcp::socket::udp;
use smoltcp::time::{Duration, Instant};
use smoltcp::wire::{
    EthernetFrame, EthernetProtocol, IpAddress, IpEndpoint, IpProtocol, Ipv4Address, Ipv4Packet,
    TcpPacket, TcpSeqNumber,
};

pub const SOCKETS: usize = 4;
/// The buffer size every row declared before rows could declare one, and the
/// size a holder without a row gets.
pub const BUFFER_BYTES: usize = boot_contracts::network_application::MIN_BUFFER_BYTES as usize;
pub const MAX_INCARNATION: u64 = (1 << 30) - 1;
pub const OPERATION_TIMEOUT: Duration = Duration::from_secs(10);
const FIRST_EPHEMERAL_PORT: u16 = 49152;
/// What a socket gets when no application row declares its options: smoltcp's
/// defaults with the service's ten-second idle timeout.
pub const DEFAULT_OPTIONS: SocketOptions = SocketOptions {
    keepalive_ms: 0,
    idle_timeout_ms: OPERATION_TIMEOUT.total_millis() as u32,
    hop_limit: 64,
    nagle: true,
    rx_buffer_bytes: BUFFER_BYTES as u32,
    tx_buffer_bytes: BUFFER_BYTES as u32,
};

/// Apply one row's declared options and the fixed service policy. Every open
/// applies all of them, since a pooled socket keeps its configuration across
/// connections and holders.
fn apply(socket: &mut Socket<'_>, options: SocketOptions) {
    socket.set_ack_delay(None);
    socket.set_congestion_control(CongestionControl::Reno);
    socket.set_nagle_enabled(options.nagle);
    // smoltcp panics on zero; a decoded row is never zero.
    socket.set_hop_limit(Some(options.hop_limit.max(1)));
    socket.set_timeout(Some(Duration::from_millis(u64::from(
        options.idle_timeout_ms,
    ))));
    socket.set_keep_alive(
        (options.keepalive_ms != 0).then(|| Duration::from_millis(u64::from(options.keepalive_ms))),
    );
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Success,
    Denied,
    Malformed,
    Unsupported,
    Exhausted,
    WouldBlock,
    Refused,
    Timeout,
    Reset,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Completion {
    pub status: Status,
    pub capability: u64,
    pub capability_kind: u8,
    pub transferred: usize,
    pub eof: bool,
}

impl Completion {
    fn status(status: Status) -> Self {
        Self {
            status,
            capability: 0,
            capability_kind: wire::CAPABILITY_NONE,
            transferred: 0,
            eof: false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Complete(Completion),
    Pending { capability: u64 },
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Resolving,
    Connecting,
    Connected,
    Closing,
}

#[derive(Clone, Copy)]
struct Connection {
    id: u64,
    holder: [u8; 32],
    destination: usize,
    rights: u16,
    phase: Phase,
    deadline: Instant,
    retry_limit: u32,
    retries: u32,
    sent_end: Option<TcpSeqNumber>,
    terminal: Option<Status>,
    peer_fin_seen: bool,
    listener: Option<u64>,
    shutdown: bool,
    /// Receive and transmit queue depths when the holder requested close.
    close_queues: (usize, usize),
    options: SocketOptions,
    /// The tuple, kept because smoltcp forgets it as it sends a timeout reset.
    endpoints: Option<(IpEndpoint, IpEndpoint)>,
}

/// Whom a listener admits: one or two declared loopback client holders, or one
/// exact remote address on an external interface.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Peer {
    Holder([u8; 32]),
    Holders([u8; 32], [u8; 32]),
    Address([u8; 4]),
}

/// How an accepted connection's close settled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Terminal {
    TimeWait,
    Closed,
    Reset,
    Timeout,
}

/// Engine observations the service reports, in the order they happened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event {
    /// An accepted connection's close settled; the queues are those at the
    /// close request, and its whole socket reservation was returned.
    AcceptedClose {
        unread: usize,
        unsent: usize,
        terminal: Terminal,
        bytes: usize,
    },
    ListenerClosed {
        children: usize,
    },
    /// A connection began on pool socket `socket` with the holder's declared
    /// buffer sizes.
    Opened {
        holder: [u8; 32],
        socket: usize,
        local_port: u16,
        rx_bytes: u32,
        tx_bytes: u32,
    },
}

const EVENTS: usize = 2 * SOCKETS;

/// One external listener's ingress rule: TCP to `local:port` reaches the stack
/// only from `admitted`. Anything else is dropped before smoltcp can answer it
/// or hold it in the listener's backlog slot.
#[derive(Clone, Copy)]
pub struct ListenerRule {
    pub local: [u8; 4],
    pub port: u16,
    pub admitted: [u8; 4],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ingress {
    Deliver,
    /// Dropped; `syn` marks a bare SYN, an unadmitted connection attempt.
    Drop {
        syn: bool,
    },
}

/// Classify one received Ethernet frame against the listener rules. Frames
/// that are not IPv4 TCP to a ruled endpoint pass; smoltcp validates them.
pub fn listener_ingress(rules: &[Option<ListenerRule>], frame: &[u8]) -> Ingress {
    let Ok(ethernet) = EthernetFrame::new_checked(frame) else {
        return Ingress::Deliver;
    };
    if ethernet.ethertype() != EthernetProtocol::Ipv4 {
        return Ingress::Deliver;
    }
    let Ok(ip) = Ipv4Packet::new_checked(ethernet.payload()) else {
        return Ingress::Deliver;
    };
    if ip.next_header() != IpProtocol::Tcp {
        return Ingress::Deliver;
    }
    let Ok(tcp) = TcpPacket::new_checked(ip.payload()) else {
        return Ingress::Deliver;
    };
    let destination = ip.dst_addr().octets();
    let Some(rule) = rules
        .iter()
        .flatten()
        .find(|rule| rule.local == destination && rule.port == tcp.dst_port())
    else {
        return Ingress::Deliver;
    };
    if rule.admitted == ip.src_addr().octets() {
        return Ingress::Deliver;
    }
    Ingress::Drop {
        syn: tcp.syn() && !tcp.ack(),
    }
}

#[derive(Clone, Copy)]
struct Listener {
    id: u64,
    holder: [u8; 32],
    peer: Peer,
    address: [u8; 4],
    port: u16,
    rights: u16,
    accepted_limit: u32,
    byte_budget: u32,
    timer_budget: u32,
    queue_depth: u32,
    retry_limit: u32,
    options: SocketOptions,
    socket: Option<usize>,
    active: bool,
    retries: u32,
    sent_end: Option<TcpSeqNumber>,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Reclaimed {
    pub handles: usize,
    pub sockets: usize,
    pub bytes: usize,
}

#[derive(Clone, Copy)]
struct Reset {
    local: IpEndpoint,
    remote: IpEndpoint,
    deadline: Instant,
}

#[derive(Clone, Copy)]
pub struct DnsObservation {
    pub name: [u8; 24],
    pub name_len: usize,
    pub addresses: [[u8; 4]; dns::MAX_ADDRESSES],
    pub count: usize,
    pub ttl_seconds: u32,
    pub selected: [u8; 4],
    pub attempt: usize,
    pub port: u16,
}

#[derive(Clone, Copy)]
struct NameConnect {
    index: usize,
    port: u16,
    addresses: [[u8; 4]; dns::MAX_ADDRESSES],
    count: usize,
    next: usize,
    deadline: Instant,
    expiry: Instant,
}

pub struct Engine<'a> {
    sockets: SocketSet<'a>,
    handles: [SocketHandle; SOCKETS],
    /// Socket `i` owns bytes `[i * rx_capacity, (i + 1) * rx_capacity)` of
    /// `pool_rx` and the same range of `pool_tx` for the engine's lifetime;
    /// its live socket borrows the declared prefix of each range.
    pool_rx: *mut u8,
    pool_tx: *mut u8,
    rx_capacity: usize,
    tx_capacity: usize,
    /// The receive and transmit sizes each pool socket was built with.
    shapes: [(usize, usize); SOCKETS],
    _pool: core::marker::PhantomData<&'a mut [u8]>,
    connections: [Option<Connection>; SOCKETS],
    listeners: [Option<Listener>; SOCKETS],
    namespace: u64,
    serial: u32,
    next_port: u16,
    resets: [Option<Reset>; SOCKETS],
    last_now: Instant,
    resolver: Option<resolver::Resolver>,
    dns_capacity: bool,
    name_connect: Option<NameConnect>,
    dns_observation: Option<DnsObservation>,
    peaks: Peaks,
    /// The socket bytes of each connection ended by a typed timeout whose
    /// release is unreported, oldest first.
    timeout_reclaimed: [usize; SOCKETS],
    timeouts: usize,
    loopback: bool,
    excess_refusals: u32,
    events: [Option<Event>; EVENTS],
}

/// The most bytes any socket held queued at once in each direction.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Peaks {
    pub rx: usize,
    pub tx: usize,
}

impl<'a> Engine<'a> {
    /// `rx` and `tx` are the pool: [`SOCKETS`] equal ranges each, whose
    /// length is the largest buffer any socket of this engine may be given.
    pub fn new(
        storage: &'a mut [SocketStorage<'a>],
        rx: &'a mut [u8],
        tx: &'a mut [u8],
        epoch: u64,
        backend: u8,
    ) -> Result<Self, Status> {
        let (rx_capacity, tx_capacity) = (rx.len() / SOCKETS, tx.len() / SOCKETS);
        if epoch == 0
            || epoch > MAX_INCARNATION
            || backend > 1
            || storage.len() < SOCKETS
            || !rx.len().is_multiple_of(SOCKETS)
            || !tx.len().is_multiple_of(SOCKETS)
            || !valid_buffer_bytes(rx_capacity as u32)
            || !valid_buffer_bytes(tx_capacity as u32)
        {
            return Err(Status::Exhausted);
        }
        let dns_capacity = storage.len() > SOCKETS && backend == 0;
        let mut engine = Self {
            sockets: SocketSet::new(&mut storage[..]),
            handles: [SocketHandle::default(); SOCKETS],
            pool_rx: rx.as_mut_ptr(),
            pool_tx: tx.as_mut_ptr(),
            rx_capacity,
            tx_capacity,
            shapes: [(rx_capacity, tx_capacity); SOCKETS],
            _pool: core::marker::PhantomData,
            connections: [None; SOCKETS],
            listeners: [None; SOCKETS],
            // The caller must durably allocate a fresh incarnation before admission.
            // Checked disjoint fields prevent aliasing across incarnations/backends.
            namespace: (1 << 63) | (epoch << 33) | (u64::from(backend) << 32),
            serial: 0,
            next_port: FIRST_EPHEMERAL_PORT,
            resets: [None; SOCKETS],
            last_now: Instant::ZERO,
            resolver: None,
            dns_capacity,
            name_connect: None,
            dns_observation: None,
            peaks: Peaks::default(),
            timeout_reclaimed: [0; SOCKETS],
            timeouts: 0,
            loopback: backend == 1,
            excess_refusals: 0,
            events: [None; EVENTS],
        };
        for index in 0..SOCKETS {
            // SAFETY: socket `index` is built over its own pool ranges exactly once here.
            let mut socket = unsafe { engine.socket_over(index, rx_capacity, tx_capacity) };
            apply(&mut socket, DEFAULT_OPTIONS);
            engine.handles[index] = engine.sockets.add(socket);
        }
        Ok(engine)
    }

    /// The largest receive and transmit buffer a socket of this engine may get.
    pub const fn capacity(&self) -> (usize, usize) {
        (self.rx_capacity, self.tx_capacity)
    }

    /// A socket over the first `rx` and `tx` bytes of socket `index`'s pool ranges.
    ///
    /// # Safety
    ///
    /// No other live socket may borrow socket `index`'s ranges: the caller has
    /// removed and dropped the socket previously built over them, if any.
    unsafe fn socket_over(&self, index: usize, rx: usize, tx: usize) -> Socket<'a> {
        debug_assert!(index < SOCKETS && rx <= self.rx_capacity && tx <= self.tx_capacity);
        // SAFETY: `new` received both ranges as `&'a mut` and kept no other
        // reference; the ranges of distinct indices are disjoint, and the caller
        // guarantees no live socket aliases these.
        let (rx, tx) = unsafe {
            (
                core::slice::from_raw_parts_mut::<'a, u8>(
                    self.pool_rx.add(index * self.rx_capacity),
                    rx,
                ),
                core::slice::from_raw_parts_mut::<'a, u8>(
                    self.pool_tx.add(index * self.tx_capacity),
                    tx,
                ),
            )
        };
        Socket::new(SocketBuffer::new(rx), SocketBuffer::new(tx))
    }

    /// Give the free socket `index` the buffers `options` declare, rebuilding
    /// it when its current buffers differ. smoltcp fixes a socket's buffers and
    /// its window scale at construction, so a pooled socket that served one
    /// row must be rebuilt before it serves a row of another size.
    fn shape(&mut self, index: usize, options: SocketOptions) -> bool {
        let declared = (
            options.rx_buffer_bytes as usize,
            options.tx_buffer_bytes as usize,
        );
        if declared.0 > self.rx_capacity || declared.1 > self.tx_capacity {
            return false;
        }
        if self.shapes[index] != declared {
            // The removed socket's borrow of this slot's ranges ends here.
            let _ = self.sockets.remove(self.handles[index]);
            // SAFETY: the socket over these ranges was removed and dropped above.
            let socket = unsafe { self.socket_over(index, declared.0, declared.1) };
            self.handles[index] = self.sockets.add(socket);
            self.shapes[index] = declared;
        }
        true
    }

    /// The bytes socket `index` reserves: both of its buffers.
    const fn socket_bytes(&self, index: usize) -> usize {
        self.shapes[index].0 + self.shapes[index].1
    }

    fn record_open(&mut self, index: usize, holder: [u8; 32]) {
        let local_port = self
            .sockets
            .get::<Socket>(self.handles[index])
            .local_endpoint()
            .map_or(0, |endpoint| endpoint.port);
        self.record(Event::Opened {
            holder,
            socket: index,
            local_port,
            rx_bytes: self.shapes[index].0 as u32,
            tx_bytes: self.shapes[index].1 as u32,
        });
    }

    #[allow(clippy::too_many_arguments)]
    pub fn enable_dns(
        &mut self,
        destinations: &NetworkDestinations<'_>,
        seed: [u8; 32],
        rx_meta: &'a mut [udp::PacketMetadata; 1],
        rx: &'a mut [u8; resolver::BUFFER_BYTES],
        tx_meta: &'a mut [udp::PacketMetadata; 1],
        tx: &'a mut [u8; resolver::BUFFER_BYTES],
    ) -> Result<(), Status> {
        if self.resolver.is_some() || !self.dns_capacity {
            return Err(Status::Denied);
        }
        let socket = udp::Socket::new(
            udp::PacketBuffer::new(&mut rx_meta[..], &mut rx[..]),
            udp::PacketBuffer::new(&mut tx_meta[..], &mut tx[..]),
        );
        let handle = self.sockets.add(socket);
        match resolver::Resolver::new(handle, destinations, seed) {
            Ok(resolver) => {
                self.resolver = Some(resolver);
                Ok(())
            }
            Err(error) => {
                self.sockets.remove(handle);
                Err(error)
            }
        }
    }

    /// The congestion controller every socket runs; `apply` selects it on
    /// every open, so the first socket speaks for the pool.
    pub fn congestion_control(&self) -> &'static [u8] {
        match self
            .sockets
            .get::<Socket>(self.handles[0])
            .congestion_control()
        {
            CongestionControl::Reno => b"reno",
            CongestionControl::None => b"none",
        }
    }

    /// The oldest unreported engine observation.
    pub fn take_event(&mut self) -> Option<Event> {
        let event = self.events[0].take()?;
        self.events.rotate_left(1);
        Some(event)
    }

    /// Admitted-peer SYNs refused with a reset because no listening socket
    /// was armed: the backlog slot was occupied or the accepted limit reached.
    pub const fn excess_refusals(&self) -> u32 {
        self.excess_refusals
    }

    fn record(&mut self, event: Event) {
        // A full queue keeps the oldest observations; the service drains it
        // after every dispatch, so it holds at most one event per socket.
        if let Some(slot) = self.events.iter_mut().find(|slot| slot.is_none()) {
            *slot = Some(event);
        }
    }

    fn backend(&self) -> Backend {
        if self.loopback {
            Backend::Loopback
        } else {
            Backend::External
        }
    }

    /// Whether a listener's peer policy admits the socket at `remote`.
    fn admits(&self, peer: Peer, local: Option<IpEndpoint>, remote: Option<IpEndpoint>) -> bool {
        match peer {
            Peer::Address(address) => remote
                .is_some_and(|remote| remote.addr == IpAddress::Ipv4(Ipv4Address::from(address))),
            Peer::Holder(holder) => self.holder_connected(holder, local, remote),
            Peer::Holders(first, second) => {
                self.holder_connected(first, local, remote)
                    || self.holder_connected(second, local, remote)
            }
        }
    }

    /// Whether `holder` owns the connecting socket that is the other end of the
    /// accepted pair `(local, remote)`.
    fn holder_connected(
        &self,
        holder: [u8; 32],
        local: Option<IpEndpoint>,
        remote: Option<IpEndpoint>,
    ) -> bool {
        self.connections
            .iter()
            .enumerate()
            .any(|(peer_index, connection)| {
                connection.is_some_and(|connection| connection.holder == holder)
                    && self
                        .sockets
                        .get::<Socket>(self.handles[peer_index])
                        .local_endpoint()
                        == remote
                    && self
                        .sockets
                        .get::<Socket>(self.handles[peer_index])
                        .remote_endpoint()
                        == local
            })
    }

    pub fn take_dns_observation(&mut self) -> Option<DnsObservation> {
        self.dns_observation.take()
    }

    /// The resources one connection that ended in a typed timeout released
    /// when its holder disposed of the handle; one report per connection.
    pub fn take_timeout_reclamation(&mut self) -> Option<Reclaimed> {
        self.timeouts = self.timeouts.checked_sub(1)?;
        let bytes = self.timeout_reclaimed[0];
        self.timeout_reclaimed.rotate_left(1);
        Some(Reclaimed {
            handles: 1,
            sockets: 1,
            bytes,
        })
    }

    /// Fold the current receive and transmit queue depths into the peaks.
    /// Every socket owns fixed buffers, so a peak can never exceed them.
    pub fn observe_peaks(&mut self) {
        for handle in self.handles {
            let socket = self.sockets.get::<Socket>(handle);
            self.peaks.rx = self.peaks.rx.max(socket.recv_queue());
            self.peaks.tx = self.peaks.tx.max(socket.send_queue());
        }
    }

    pub const fn peaks(&self) -> Peaks {
        self.peaks
    }

    fn cancel_dns(&mut self) {
        self.name_connect = None;
        if let Some(resolver) = self.resolver.as_mut() {
            resolver.cancel(&mut self.sockets);
        }
    }

    /// Advance only the pending service-owned name-to-connect transaction.
    /// The original destination row remains attached to the connection; answers
    /// never mint numeric authority or authorize any other holder/name/port.
    pub fn advance_dns(
        &mut self,
        destinations: &NetworkDestinations<'_>,
        iface: &mut Interface,
        now: Instant,
    ) {
        self.last_now = now;
        let Some(mut pending) = self.name_connect else {
            return;
        };
        let mut observed_answer = None;
        let Some(connection) = self.connections[pending.index] else {
            self.cancel_dns();
            return;
        };
        if now >= pending.deadline || (pending.count != 0 && now >= pending.expiry) {
            self.fail_dns(pending.index, Status::Timeout);
            return;
        }
        if connection.phase == Phase::Resolving {
            let Some(result) = self
                .resolver
                .as_mut()
                .expect("pending resolver")
                .poll(&mut self.sockets, now)
            else {
                return;
            };
            self.resolver
                .as_mut()
                .expect("pending resolver")
                .cancel(&mut self.sockets);
            let answer = match result {
                Ok(answer) => answer,
                Err(status) => {
                    self.fail_dns(pending.index, status);
                    return;
                }
            };
            let Some(destination) = destinations.destination(connection.destination) else {
                self.fail_dns(pending.index, Status::Denied);
                return;
            };
            if answer.ttl_seconds == 0 || answer.count > destination.dns_record_limit as usize {
                self.fail_dns(pending.index, Status::Denied);
                return;
            }
            // A controlled fixture is an exact additional numeric grant, not a
            // private-range escape hatch. Reject a mixed allowed/forbidden set.
            if answer.addresses[..answer.count].iter().any(|address| {
                !(dns::is_public_address(*address)
                    || (self
                        .resolver
                        .as_ref()
                        .is_some_and(resolver::Resolver::controlled)
                        && destinations.authorizes(
                            &connection.holder,
                            Transport::Tcp,
                            Address::Ipv4(*address),
                            pending.port,
                            boot_contracts::network_destination::Right::Connect,
                        )))
            }) {
                self.fail_dns(pending.index, Status::Denied);
                return;
            }
            observed_answer = Some(answer);
            pending.addresses = answer.addresses;
            pending.count = answer.count;
            pending.expiry = match answer
                .expires_at_millis(now.total_millis() as u64)
                .and_then(|value| i64::try_from(value).ok())
            {
                Some(expiry) => Instant::from_millis(expiry).min(now + Duration::from_secs(60)),
                None => {
                    self.fail_dns(pending.index, Status::Timeout);
                    return;
                }
            };
        } else {
            let state = self
                .sockets
                .get::<Socket>(self.handles[pending.index])
                .state();
            if matches!(state, State::Established | State::CloseWait)
                && connection.terminal.is_none()
            {
                self.sockets
                    .get_mut::<Socket>(self.handles[pending.index])
                    .set_timeout(Some(Duration::from_millis(u64::from(
                        connection.options.idle_timeout_ms,
                    ))));
                self.name_connect = None;
                return;
            }
            if connection.terminal.is_none() && state != State::Closed && now < connection.deadline
            {
                return;
            }
        }
        if pending.next == pending.count {
            self.fail_dns(pending.index, Status::Refused);
            return;
        }
        // No application data has been sent: address fallback occurs only while
        // connecting, never as transparent replay of a partially sent request.
        self.sockets
            .get_mut::<Socket>(self.handles[pending.index])
            .abort();
        self.resets[pending.index] = None;
        let Some(port) = self.ephemeral_port() else {
            self.fail_dns(pending.index, Status::Exhausted);
            return;
        };
        let socket = self.sockets.get_mut::<Socket>(self.handles[pending.index]);
        if socket
            .connect(
                iface.context(),
                (
                    IpAddress::Ipv4(Ipv4Address::from(pending.addresses[pending.next])),
                    pending.port,
                ),
                port,
            )
            .is_err()
        {
            self.fail_dns(pending.index, Status::Refused);
            return;
        }
        apply(socket, connection.options);
        socket.set_timeout(Some(Duration::from_secs(2)));
        let endpoints = socket.local_endpoint().zip(socket.remote_endpoint());
        self.next_port = port.checked_add(1).unwrap_or(FIRST_EPHEMERAL_PORT);
        self.record_open(pending.index, connection.holder);
        if let Some(destination) = destinations.destination(connection.destination)
            && let Address::Dns(name) = destination.address
        {
            let mut query_name = [0; 24];
            let Some(target) = query_name.get_mut(..name.len()) else {
                self.fail_dns(pending.index, Status::Denied);
                return;
            };
            target.copy_from_slice(name);
            self.dns_observation = Some(DnsObservation {
                name: query_name,
                name_len: name.len(),
                addresses: pending.addresses,
                count: observed_answer.map_or(0, |answer| answer.count),
                ttl_seconds: observed_answer.map_or(0, |answer| answer.ttl_seconds),
                selected: pending.addresses[pending.next],
                attempt: pending.next + 1,
                port: pending.port,
            });
        }
        pending.next += 1;
        self.connections[pending.index] = Some(Connection {
            phase: Phase::Connecting,
            deadline: now + Duration::from_secs(2),
            terminal: None,
            sent_end: None,
            endpoints,
            ..connection
        });
        self.name_connect = Some(pending);
    }

    fn fail_dns(&mut self, index: usize, status: Status) {
        self.cancel_dns();
        self.abort_socket(index);
        if let Some(connection) = self.connections[index].as_mut() {
            connection.terminal = Some(status);
        }
    }

    /// Poll this set before draining every produced frame through `permit_egress`.
    /// Drain before handling requests that can release or reuse a connection.
    pub fn sockets(&mut self) -> &mut SocketSet<'a> {
        &mut self.sockets
    }

    /// Call after interface polling and before publishing each queued frame.
    /// Only TCP has holder accounting; interface ARP and ICMP bypass this guard.
    /// A segment overlapping an already-transmitted sequence consumes one retry;
    /// the budget is conservative and applies over the whole connection lifetime.
    pub fn permit_egress(&mut self, frame: &[u8]) -> bool {
        let Ok(ethernet) = EthernetFrame::new_checked(frame) else {
            return false;
        };
        if ethernet.ethertype() != EthernetProtocol::Ipv4 {
            return true;
        }
        let Ok(ip) = Ipv4Packet::new_checked(ethernet.payload()) else {
            return false;
        };
        if ip.next_header() == IpProtocol::Udp {
            return self
                .resolver
                .as_mut()
                .is_some_and(|resolver| resolver.permit_egress(&ip));
        }
        if ip.next_header() != IpProtocol::Tcp {
            return true;
        }
        let Ok(tcp) = TcpPacket::new_checked(ip.payload()) else {
            return false;
        };
        let local = IpEndpoint::new(IpAddress::Ipv4(ip.src_addr()), tcp.src_port());
        let remote = IpEndpoint::new(IpAddress::Ipv4(ip.dst_addr()), tcp.dst_port());
        if tcp.rst() {
            if !tcp.payload().is_empty() || tcp.syn() || tcp.fin() {
                return false;
            }
            if let Some(index) = self.resets.iter().position(|reset| {
                reset.is_some_and(|reset| reset.local == local && reset.remote == remote)
            }) {
                self.resets[index] = None;
                return true;
            }
            // smoltcp aborts a connection whose peer stayed silent past its
            // declared idle timeout with one reset, forgetting the tuple as it
            // sends it; that reset ends the connection with a typed timeout.
            if let Some(index) = self.connections.iter().position(|connection| {
                connection.is_some_and(|connection| {
                    connection.terminal.is_none()
                        && matches!(connection.phase, Phase::Connected | Phase::Closing)
                        && connection.endpoints == Some((local, remote))
                })
            }) && self.sockets.get::<Socket>(self.handles[index]).state() == State::Closed
            {
                self.connections[index]
                    .as_mut()
                    .expect("located connection")
                    .terminal = Some(Status::Timeout);
                return true;
            }
            // smoltcp acknowledges only a bare SYN it refuses. Publish that
            // refusal solely for an external listener's admitted peer at its
            // declared endpoint, where no socket was armed to take it.
            let unknown = !self.handles.iter().any(|handle| {
                let socket = self.sockets.get::<Socket>(*handle);
                socket.local_endpoint() == Some(local) && socket.remote_endpoint() == Some(remote)
            });
            if tcp.ack()
                && unknown
                && self.listeners.iter().flatten().any(|listener| {
                    listener.active
                        && listener.peer == Peer::Address(ip.dst_addr().octets())
                        && listener.address == ip.src_addr().octets()
                        && listener.port == tcp.src_port()
                })
            {
                self.excess_refusals += 1;
                return true;
            }
            return false;
        }
        let Some(index) = self.handles.iter().position(|handle| {
            let socket = self.sockets.get::<Socket>(*handle);
            socket.local_endpoint() == Some(local) && socket.remote_endpoint() == Some(remote)
        }) else {
            return false;
        };
        if let Some(listener_index) = self
            .listeners
            .iter()
            .position(|listener| listener.is_some_and(|listener| listener.socket == Some(index)))
        {
            let listener = self.listeners[listener_index].expect("located listener");
            if !self.admits(listener.peer, Some(local), Some(remote)) {
                return false;
            }
            let length = tcp.payload().len() + usize::from(tcp.syn()) + usize::from(tcp.fin());
            if length != 0 {
                let listener = self.listeners[listener_index]
                    .as_mut()
                    .expect("located listener");
                if listener.sent_end.is_some_and(|end| tcp.seq_number() < end) {
                    if listener.retries >= listener.retry_limit {
                        self.abort_socket(index);
                        return false;
                    }
                    listener.retries += 1;
                }
                let end = tcp.seq_number() + length;
                listener.sent_end = Some(listener.sent_end.map_or(end, |old| old.max(end)));
            }
            return true;
        }
        let Some(connection) = self.connections[index].as_mut() else {
            // TIME-WAIT may acknowledge duplicate FINs, but cannot initiate data.
            return self.sockets.get::<Socket>(self.handles[index]).state() == State::TimeWait
                && tcp.payload().is_empty()
                && !tcp.syn()
                && !tcp.fin()
                && !tcp.rst();
        };
        if connection.terminal.is_some() {
            return tcp.rst();
        }
        let length = tcp.payload().len() + usize::from(tcp.syn()) + usize::from(tcp.fin());
        if length == 0 {
            return true;
        }
        let end = tcp.seq_number() + length;
        // A keep-alive probe repeats one null byte just below the transmitted
        // edge while nothing is queued; it is no retransmission of data.
        let keep_alive = tcp.payload() == [0]
            && !tcp.syn()
            && !tcp.fin()
            && connection.sent_end == Some(end)
            && self.sockets.get::<Socket>(self.handles[index]).send_queue() == 0
            && self
                .sockets
                .get::<Socket>(self.handles[index])
                .keep_alive()
                .is_some();
        if keep_alive {
            return true;
        }
        if connection
            .sent_end
            .is_some_and(|sent| tcp.seq_number() < sent)
        {
            if connection.retries >= connection.retry_limit {
                connection.terminal = Some(Status::Timeout);
                self.abort_socket(index);
                return false;
            }
            connection.retries += 1;
        }
        connection.sent_end = Some(connection.sent_end.map_or(end, |sent| sent.max(end)));
        true
    }

    fn abort_socket(&mut self, index: usize) {
        let socket = self.sockets.get_mut::<Socket>(self.handles[index]);
        if let (Some(local), Some(remote)) = (socket.local_endpoint(), socket.remote_endpoint()) {
            self.resets[index] = Some(Reset {
                local,
                remote,
                deadline: self.last_now + OPERATION_TIMEOUT,
            });
        }
        socket.abort();
    }

    pub fn tick(&mut self, now: Instant) {
        self.last_now = now;
        for reset in &mut self.resets {
            if reset.is_some_and(|reset| now >= reset.deadline) {
                *reset = None;
            }
        }
        self.refresh_listeners();
    }

    pub fn reset_all(&mut self, now: Instant) -> Reclaimed {
        self.last_now = now;
        let handles = self.allocated();
        let mut sockets = 0;
        let mut bytes = 0;
        for index in 0..SOCKETS {
            if self.connections[index].is_some()
                || self.resets[index].is_some()
                || self.sockets.get::<Socket>(self.handles[index]).state() != State::Closed
                || self
                    .listeners
                    .iter()
                    .flatten()
                    .any(|listener| listener.socket == Some(index))
            {
                self.abort_socket(index);
                sockets += 1;
                bytes += self.socket_bytes(index);
            }
        }
        self.cancel_dns();
        self.connections.fill(None);
        self.listeners.fill(None);
        Reclaimed {
            handles,
            sockets,
            bytes,
        }
    }

    fn free_socket(&self) -> Option<usize> {
        (0..SOCKETS).find(|index| {
            self.connections[*index].is_none()
                && self.resets[*index].is_none()
                && !self
                    .listeners
                    .iter()
                    .flatten()
                    .any(|listener| listener.socket == Some(*index))
                && self.sockets.get::<Socket>(self.handles[*index]).state() == State::Closed
        })
    }

    fn ephemeral_port(&self) -> Option<u16> {
        let mut port = self.next_port;
        loop {
            // Retain both ends: a loopback peer can outlive its released client.
            // Closed sockets may still hold a tuple for a queued reset.
            let occupied = self.handles.iter().any(|handle| {
                let socket = self.sockets.get::<Socket>(*handle);
                socket
                    .local_endpoint()
                    .is_some_and(|endpoint| endpoint.port == port)
                    || socket
                        .remote_endpoint()
                        .is_some_and(|endpoint| endpoint.port == port)
            }) || self
                .resets
                .iter()
                .flatten()
                .any(|reset| reset.local.port == port || reset.remote.port == port)
                || self
                    .listeners
                    .iter()
                    .flatten()
                    .any(|listener| listener.port == port);
            if !occupied {
                return Some(port);
            }
            port = port.checked_add(1).unwrap_or(FIRST_EPHEMERAL_PORT);
            if port == self.next_port {
                return None;
            }
        }
    }

    fn next_id(&mut self) -> Option<u64> {
        self.serial = self.serial.checked_add(1)?;
        Some(self.namespace | u64::from(self.serial))
    }

    fn children(&self, listener: u64) -> usize {
        self.connections
            .iter()
            .flatten()
            .filter(|connection| connection.listener == Some(listener))
            .count()
    }

    fn arm_listener(&mut self, index: usize) -> bool {
        let listener = self.listeners[index].expect("listener exists");
        let children = self.children(listener.id) as u32;
        if !listener.active
            || listener.socket.is_some()
            || children >= listener.accepted_limit
            || children + 1 > listener.timer_budget
            || children + 1 > listener.queue_depth
            || (children + 1) * listener.options.socket_bytes() > listener.byte_budget
        {
            return false;
        }
        let Some(socket_index) = self.free_socket() else {
            return false;
        };
        if !self.shape(socket_index, listener.options) {
            return false;
        }
        let socket = self.sockets.get_mut::<Socket>(self.handles[socket_index]);
        if socket
            .listen((
                IpAddress::Ipv4(Ipv4Address::from(listener.address)),
                listener.port,
            ))
            .is_err()
        {
            return false;
        }
        apply(socket, listener.options);
        self.listeners[index] = Some(Listener {
            socket: Some(socket_index),
            retries: 0,
            sent_end: None,
            ..listener
        });
        true
    }

    fn refresh_listeners(&mut self) {
        for index in 0..SOCKETS {
            let Some(listener) = self.listeners[index] else {
                continue;
            };
            if listener.socket.is_some_and(|slot| {
                self.sockets.get::<Socket>(self.handles[slot]).state() == State::Closed
            }) {
                self.listeners[index]
                    .as_mut()
                    .expect("listener exists")
                    .socket = None;
            }
            if !listener.active && self.children(listener.id) == 0 {
                self.listeners[index] = None;
            } else {
                self.arm_listener(index);
            }
        }
    }

    pub fn listen(
        &mut self,
        holder: [u8; 32],
        policy: &Application<'_>,
        request: WireNetworkRequest,
        now: Instant,
        iface: &Interface,
    ) -> Outcome {
        self.last_now = now;
        let fail = |status| Outcome::Complete(Completion::status(status));
        if !slime_proto::valid_network_request(&request) || request.op != wire::OP_LISTEN {
            return fail(Status::Malformed);
        }
        if policy.holder_identity != holder
            || policy.role != Role::Listener
            || policy.backend != self.backend()
            || policy.backlog != 1
            || policy.rights & boot_contracts::network_application::RIGHT_LISTEN == 0
            || request.transport != wire::TRANSPORT_TCP
            || request.address_kind != wire::ADDRESS_IPV4
            || request.endpoint[..4] != policy.local_ipv4
            || request.port != policy.local_port
        {
            return fail(Status::Denied);
        }
        let peer = match policy.backend {
            Backend::Loopback
                if policy.peer_kind == boot_contracts::network_application::PEER_HOLDERS =>
            {
                Peer::Holders(policy.allowed_peer_identity, policy.second_peer_identity)
            }
            Backend::Loopback => Peer::Holder(policy.allowed_peer_identity),
            Backend::External => {
                // An external listener needs an address this interface owns.
                if !iface.has_ip_addr(IpAddress::Ipv4(Ipv4Address::from(policy.local_ipv4))) {
                    return fail(Status::Denied);
                }
                Peer::Address(policy.admitted_peer_ipv4)
            }
        };
        self.refresh_listeners();
        if self.listeners.iter().flatten().any(|listener| {
            listener.address == policy.local_ipv4 && listener.port == policy.local_port
        }) {
            return fail(Status::Exhausted);
        }
        let Some(index) = self.listeners.iter().position(Option::is_none) else {
            return fail(Status::Exhausted);
        };
        let Some(id) = self.next_id() else {
            return fail(Status::Exhausted);
        };
        self.listeners[index] = Some(Listener {
            id,
            holder,
            peer,
            address: policy.local_ipv4,
            port: policy.local_port,
            rights: policy.rights,
            accepted_limit: policy.accepted_socket_limit,
            byte_budget: policy.byte_budget,
            timer_budget: policy.timer_budget,
            queue_depth: policy.queue_depth,
            retry_limit: policy.retry_limit,
            options: policy.options,
            socket: None,
            active: true,
            retries: 0,
            sent_end: None,
        });
        if !self.arm_listener(index) {
            self.listeners[index] = None;
            return fail(Status::Exhausted);
        }
        Outcome::Complete(Completion {
            capability: id,
            capability_kind: wire::CAPABILITY_TCP_LISTENER,
            ..Completion::status(Status::Success)
        })
    }

    pub fn accept(&mut self, holder: [u8; 32], listener_id: u64, now: Instant) -> Outcome {
        self.last_now = now;
        let fail = |status| Outcome::Complete(Completion::status(status));
        let Some(index) = self.listeners.iter().position(|listener| {
            listener.is_some_and(|listener| {
                listener.id == listener_id && listener.holder == holder && listener.active
            })
        }) else {
            return fail(Status::Denied);
        };
        self.refresh_listeners();
        let listener = self.listeners[index].expect("active listener");
        let Some(slot) = listener.socket else {
            return fail(Status::WouldBlock);
        };
        let socket = self.sockets.get::<Socket>(self.handles[slot]);
        if !matches!(socket.state(), State::Established | State::CloseWait) {
            return fail(Status::WouldBlock);
        }
        let (local, remote) = (socket.local_endpoint(), socket.remote_endpoint());
        let endpoints = local.zip(remote);
        if !self.admits(listener.peer, local, remote) {
            return fail(Status::Denied);
        }
        let Some(id) = self.next_id() else {
            return fail(Status::Exhausted);
        };
        self.connections[slot] = Some(Connection {
            id,
            holder,
            destination: usize::MAX,
            rights: listener.rights,
            phase: Phase::Connected,
            deadline: now + OPERATION_TIMEOUT,
            retry_limit: listener.retry_limit,
            retries: listener.retries,
            sent_end: listener.sent_end,
            terminal: None,
            peer_fin_seen: false,
            listener: Some(listener.id),
            shutdown: false,
            close_queues: (0, 0),
            options: listener.options,
            endpoints,
        });
        self.listeners[index]
            .as_mut()
            .expect("active listener")
            .socket = None;
        self.record_open(slot, holder);
        self.arm_listener(index);
        Outcome::Complete(Completion {
            capability: id,
            capability_kind: wire::CAPABILITY_TCP_CONNECTION,
            ..Completion::status(Status::Success)
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn handle_local(
        &mut self,
        destinations: &NetworkDestinations<'_>,
        applications: &NetworkApplications<'_>,
        holder: [u8; 32],
        request: WireNetworkRequest,
        payload: &mut [u8],
        now: Instant,
        iface: &mut Interface,
    ) -> Outcome {
        let fail = |status| Outcome::Complete(Completion::status(status));
        self.last_now = now;
        if !slime_proto::valid_network_request(&request) {
            return fail(Status::Malformed);
        }
        let Some(policy) = applications
            .by_holder(&holder)
            .filter(|policy| policy.backend == self.backend())
        else {
            return fail(Status::Denied);
        };
        if request.op == wire::OP_LISTEN {
            return self.listen(holder, &policy, request, now, iface);
        }
        if request.op == wire::OP_ACCEPT {
            return self.accept(holder, request.capability, now);
        }
        // External connects take the destination-authority path in `handle`.
        if request.op == wire::OP_CONNECT && self.loopback {
            if policy.role != Role::Client
                || request.transport != wire::TRANSPORT_TCP
                || request.address_kind != wire::ADDRESS_IPV4
            {
                return fail(Status::Denied);
            }
            let Some(listener_policy) = (0..applications.application_count())
                .filter_map(|index| applications.application(index))
                .find(|listener| {
                    listener.role == Role::Listener
                        && listener.local_ipv4 == request.endpoint[..4]
                        && listener.local_port == request.port
                        && (listener.allowed_peer_identity == holder
                            || (listener.peer_kind
                                == boot_contracts::network_application::PEER_HOLDERS
                                && listener.second_peer_identity == holder))
                })
            else {
                return fail(Status::Denied);
            };
            if !destinations.authorizes(
                &holder,
                Transport::Tcp,
                Address::Ipv4(listener_policy.local_ipv4),
                request.port,
                boot_contracts::network_destination::Right::Connect,
            ) {
                return fail(Status::Denied);
            }
            self.refresh_listeners();
            let Some(listener) = self.listeners.iter().flatten().find(|listener| {
                listener.active
                    && listener.holder == listener_policy.holder_identity
                    && listener.address == listener_policy.local_ipv4
                    && listener.port == listener_policy.local_port
            }) else {
                return fail(Status::Refused);
            };
            if !listener.socket.is_some_and(|slot| {
                self.sockets.get::<Socket>(self.handles[slot]).state() == State::Listen
            }) || self.connections.iter().enumerate().any(|(slot, entry)| {
                entry.is_some_and(|connection| connection.phase == Phase::Connecting)
                    && self
                        .sockets
                        .get::<Socket>(self.handles[slot])
                        .remote_endpoint()
                        .is_some_and(|endpoint| {
                            endpoint.addr == IpAddress::Ipv4(Ipv4Address::from(listener.address))
                                && endpoint.port == listener.port
                        })
            }) {
                return fail(Status::Exhausted);
            }
        }
        if request.op == wire::OP_CLOSE
            && let Some(index) = self.listeners.iter().position(|listener| {
                listener.is_some_and(|listener| {
                    listener.active
                        && listener.id == request.capability
                        && listener.holder == holder
                })
            })
        {
            let listener = self.listeners[index].as_mut().expect("located listener");
            listener.active = false;
            let id = listener.id;
            if let Some(slot) = listener.socket.take() {
                self.abort_socket(slot);
            }
            let children = self.children(id);
            self.record(Event::ListenerClosed { children });
            self.refresh_listeners();
            return fail(Status::Success);
        }
        self.handle_with(
            destinations,
            holder,
            request,
            payload,
            now,
            iface,
            policy.options,
        )
    }

    /// At least one live connection exists, and all of its queued bytes have
    /// been acknowledged. smoltcp retains transmitted bytes until their ACK.
    pub fn transmit_drained(&self) -> bool {
        let mut connected = false;
        for (index, connection) in self.connections.iter().enumerate() {
            let Some(connection) = connection else {
                continue;
            };
            let socket = self.sockets.get::<Socket>(self.handles[index]);
            if connection.phase != Phase::Connected
                || connection.terminal.is_some()
                || !matches!(socket.state(), State::Established | State::CloseWait)
                || socket.send_queue() != 0
            {
                return false;
            }
            connected = true;
        }
        connected
    }

    pub fn allocated(&self) -> usize {
        self.connections.iter().flatten().count()
            + self
                .listeners
                .iter()
                .flatten()
                .filter(|listener| listener.active)
                .count()
    }

    pub fn release_holder(&mut self, holder: [u8; 32]) -> Reclaimed {
        if self.name_connect.is_some_and(|pending| {
            self.connections[pending.index].is_some_and(|connection| connection.holder == holder)
        }) {
            self.cancel_dns();
        }
        let mut reclaimed = Reclaimed::default();
        let mut slots = [false; SOCKETS];
        for (index, entry) in self.connections.iter().enumerate() {
            if entry.is_some_and(|connection| connection.holder == holder) {
                slots[index] = true;
                reclaimed.handles += 1;
            }
        }
        for listener in self
            .listeners
            .iter()
            .flatten()
            .filter(|listener| listener.holder == holder)
        {
            reclaimed.handles += usize::from(listener.active);
            if let Some(slot) = listener.socket {
                slots[slot] = true;
            }
        }
        for (index, owned) in slots.iter().enumerate() {
            if !owned {
                continue;
            }
            let socket = self.sockets.get::<Socket>(self.handles[index]);
            if let (Some(local), Some(remote)) = (socket.local_endpoint(), socket.remote_endpoint())
            {
                for (other, connection) in self.connections.iter_mut().enumerate() {
                    if other != index
                        && !slots[other]
                        && self
                            .sockets
                            .get::<Socket>(self.handles[other])
                            .local_endpoint()
                            == Some(remote)
                        && self
                            .sockets
                            .get::<Socket>(self.handles[other])
                            .remote_endpoint()
                            == Some(local)
                        && let Some(connection) = connection
                    {
                        connection.terminal = Some(Status::Reset);
                    }
                }
            }
            self.abort_socket(index);
            self.connections[index] = None;
            reclaimed.sockets += 1;
            reclaimed.bytes += self.socket_bytes(index);
        }
        for listener in &mut self.listeners {
            if listener.is_some_and(|listener| listener.holder == holder) {
                *listener = None;
            }
        }
        reclaimed
    }

    /// Serve a holder without a declared application row: its sockets get
    /// [`DEFAULT_OPTIONS`].
    pub fn handle(
        &mut self,
        destinations: &NetworkDestinations<'_>,
        holder: [u8; 32],
        request: WireNetworkRequest,
        payload: &mut [u8],
        now: Instant,
        iface: &mut Interface,
    ) -> Outcome {
        self.handle_with(
            destinations,
            holder,
            request,
            payload,
            now,
            iface,
            DEFAULT_OPTIONS,
        )
    }

    /// `options` are the holder's declared row; the request cannot name any.
    #[allow(clippy::too_many_arguments)]
    fn handle_with(
        &mut self,
        destinations: &NetworkDestinations<'_>,
        holder: [u8; 32],
        request: WireNetworkRequest,
        payload: &mut [u8],
        now: Instant,
        iface: &mut Interface,
        options: SocketOptions,
    ) -> Outcome {
        self.last_now = now;
        if !slime_proto::valid_network_request(&request) {
            return Outcome::Complete(Completion::status(Status::Malformed));
        }
        if request.op == wire::OP_CONNECT {
            return self.connect(destinations, holder, request, now, iface, options);
        }
        if !matches!(
            request.op,
            wire::OP_SEND | wire::OP_RECV | wire::OP_CLOSE | wire::OP_SHUTDOWN
        ) {
            return Outcome::Complete(Completion::status(Status::Unsupported));
        }
        let Some(index) = self.find(holder, request.capability) else {
            return Outcome::Complete(Completion::status(Status::Denied));
        };
        let connection = self.connections[index].expect("located connection");
        let required = match request.op {
            wire::OP_SEND => RIGHT_SEND,
            wire::OP_RECV => RIGHT_RECV,
            _ => 0,
        };
        if connection.rights & required != required {
            return Outcome::Complete(Completion::status(Status::Denied));
        }
        if connection.phase != Phase::Connected {
            return Outcome::Complete(Completion::status(Status::WouldBlock));
        }
        let socket = self.sockets.get_mut::<Socket>(self.handles[index]);
        if request.op == wire::OP_CLOSE {
            let queues = (socket.recv_queue(), socket.send_queue());
            if connection.terminal.is_none() && queues.0 != 0 {
                // Unread bytes would be lost silently behind a FIN; abort so
                // the peer learns they were not consumed. Close still reports
                // local disposal.
                self.abort_socket(index);
                self.connections[index] = None;
                if connection.listener.is_some() {
                    self.record(Event::AcceptedClose {
                        unread: queues.0,
                        unsent: queues.1,
                        terminal: Terminal::Reset,
                        bytes: self.socket_bytes(index),
                    });
                }
                return Outcome::Complete(Completion::status(Status::Success));
            }
            // LAST-ACK follows a shutdown after the peer's FIN.
            let peer_fin_seen = matches!(socket.state(), State::CloseWait | State::LastAck);
            socket.close();
            self.connections[index] = Some(Connection {
                phase: Phase::Closing,
                peer_fin_seen,
                deadline: now + OPERATION_TIMEOUT,
                close_queues: queues,
                ..connection
            });
            return Outcome::Pending {
                capability: connection.id,
            };
        }
        if let Some(status) = connection.terminal {
            return Outcome::Complete(Completion::status(status));
        }
        if request.op == wire::OP_SHUTDOWN {
            // FIN follows the bytes already queued; receive continues to EOF.
            if !connection.shutdown {
                socket.close();
                self.connections[index] = Some(Connection {
                    shutdown: true,
                    ..connection
                });
            }
            return Outcome::Complete(Completion::status(Status::Success));
        }
        if request.op == wire::OP_SEND && connection.shutdown {
            return Outcome::Complete(Completion::status(Status::Refused));
        }
        let mut completion = Completion::status(Status::Success);
        match request.op {
            wire::OP_SEND => {
                if !socket.may_send() {
                    completion.status = Status::Reset;
                } else if !payload.is_empty() && !socket.can_send() {
                    completion.status = Status::WouldBlock;
                } else {
                    match socket.send_slice(payload) {
                        Ok(count) => completion.transferred = count,
                        Err(_) => completion.status = Status::Reset,
                    }
                }
            }
            wire::OP_RECV => {
                if socket.can_recv() {
                    match socket.recv_slice(payload) {
                        Ok(count) => {
                            completion.transferred = count;
                            completion.eof = !socket.may_recv() && socket.state() != State::Closed;
                        }
                        Err(_) => completion.status = Status::Reset,
                    }
                } else if socket.state() == State::Closed {
                    completion.status = Status::Reset;
                } else if !socket.may_recv() {
                    completion.eof = true;
                } else if !payload.is_empty() {
                    completion.status = Status::WouldBlock;
                }
            }
            _ => unreachable!(),
        }
        Outcome::Complete(completion)
    }

    // reconnect_limit bounds automatic recovery only; each call is an explicit
    // holder request and this engine never schedules an automatic reconnect.
    fn connect(
        &mut self,
        destinations: &NetworkDestinations<'_>,
        holder: [u8; 32],
        request: WireNetworkRequest,
        now: Instant,
        iface: &mut Interface,
        options: SocketOptions,
    ) -> Outcome {
        let fail = |status| Outcome::Complete(Completion::status(status));
        if request.transport != wire::TRANSPORT_TCP
            || !matches!(request.address_kind, wire::ADDRESS_IPV4 | wire::ADDRESS_DNS)
        {
            return fail(Status::Unsupported);
        }
        let named = request.address_kind == wire::ADDRESS_DNS;
        let address: [u8; 4] = request.endpoint[..4].try_into().expect("IPv4 prefix");
        let requested = if named {
            Address::Dns(&request.endpoint[..request.name_len as usize])
        } else {
            Address::Ipv4(address)
        };
        let Some((destination_index, destination)) = (0..destinations.destination_count())
            .find_map(|index| {
                let destination = destinations.destination(index)?;
                (destination.holder_identity == holder
                    && destination.transport == Transport::Tcp
                    && destination.address == requested
                    && destination.port == request.port
                    && destination.rights & RIGHT_CONNECT != 0)
                    .then_some((index, destination))
            })
        else {
            return fail(Status::Denied);
        };
        if named && (destination.dns_record_limit == 0 || self.resolver.is_none()) {
            return fail(Status::Unsupported);
        }
        if named && self.name_connect.is_some() {
            return fail(Status::Exhausted);
        }
        let charged = self
            .connections
            .iter()
            .flatten()
            .filter(|connection| connection.destination == destination_index)
            .count() as u32;
        // Every admitted connection reserves both entire buffers, one work slot,
        // and one timer until close or a failed connect returns its resources.
        if charged >= destination.socket_limit
            || charged >= destination.queue_depth
            || charged >= destination.timer_budget
            || (charged + 1) * options.socket_bytes() > destination.byte_budget
        {
            return fail(Status::Exhausted);
        }
        let Some(index) = self.free_socket() else {
            return fail(Status::Exhausted);
        };
        if !self.shape(index, options) {
            return fail(Status::Exhausted);
        }
        let Some(serial) = self.serial.checked_add(1) else {
            return fail(Status::Exhausted);
        };
        let Some(port) = (if named {
            Some(0)
        } else {
            self.ephemeral_port()
        }) else {
            return fail(Status::Exhausted);
        };
        let socket = self.sockets.get_mut::<Socket>(self.handles[index]);
        if !named
            && socket
                .connect(
                    iface.context(),
                    (IpAddress::Ipv4(Ipv4Address::from(address)), request.port),
                    port,
                )
                .is_err()
        {
            return fail(Status::Refused);
        }
        apply(socket, options);
        let endpoints = if named {
            None
        } else {
            socket.local_endpoint().zip(socket.remote_endpoint())
        };
        if !named {
            self.next_port = port.checked_add(1).unwrap_or(FIRST_EPHEMERAL_PORT);
            self.record_open(index, holder);
        }
        self.serial = serial;
        let id = self.namespace | u64::from(serial);
        self.connections[index] = Some(Connection {
            id,
            holder,
            destination: destination_index,
            rights: destination.rights,
            phase: if named {
                Phase::Resolving
            } else {
                Phase::Connecting
            },
            deadline: now + OPERATION_TIMEOUT,
            retry_limit: destination.retry_limit,
            retries: 0,
            sent_end: None,
            terminal: None,
            peer_fin_seen: false,
            listener: None,
            shutdown: false,
            close_queues: (0, 0),
            options,
            endpoints,
        });
        if named {
            if let Err(status) = self.resolver.as_mut().expect("enabled resolver").start(
                &mut self.sockets,
                &request.endpoint[..request.name_len as usize],
                now,
            ) {
                self.connections[index] = None;
                return fail(status);
            }
            self.name_connect = Some(NameConnect {
                index,
                port: request.port,
                addresses: [[0; 4]; dns::MAX_ADDRESSES],
                count: 0,
                next: 0,
                deadline: now + Duration::from_secs(15),
                expiry: now,
            });
        }
        Outcome::Pending { capability: id }
    }

    pub fn poll_pending(
        &mut self,
        holder: [u8; 32],
        capability: u64,
        now: Instant,
    ) -> Option<Completion> {
        self.last_now = now;
        let Some(index) = self.find(holder, capability) else {
            return Some(Completion::status(Status::Denied));
        };
        let connection = self.connections[index].expect("located connection");
        if self
            .name_connect
            .is_some_and(|pending| pending.index == index)
        {
            return None;
        }
        let socket = self.sockets.get_mut::<Socket>(self.handles[index]);
        let status = match connection.phase {
            Phase::Resolving | Phase::Connecting | Phase::Closing
                if connection.terminal.is_some() =>
            {
                connection.terminal.expect("terminal status")
            }
            Phase::Connecting
                if matches!(socket.state(), State::Established | State::CloseWait) =>
            {
                self.connections[index] = Some(Connection {
                    phase: Phase::Connected,
                    ..connection
                });
                return Some(Completion {
                    capability,
                    capability_kind: wire::CAPABILITY_TCP_CONNECTION,
                    ..Completion::status(Status::Success)
                });
            }
            Phase::Connecting if now >= connection.deadline => Status::Timeout,
            Phase::Connecting if socket.state() == State::Closed => Status::Refused,
            Phase::Closing if socket.state() == State::TimeWait => Status::Success,
            Phase::Closing if socket.state() == State::Closed => {
                if connection.peer_fin_seen {
                    Status::Success
                } else {
                    Status::Reset
                }
            }
            Phase::Closing if now >= connection.deadline => Status::Timeout,
            _ => return None,
        };
        let socket_state = socket.state();
        if status != Status::Success {
            self.abort_socket(index);
        }
        if connection.phase == Phase::Closing && connection.listener.is_some() {
            let terminal = match (status, socket_state) {
                (Status::Success, State::TimeWait) => Terminal::TimeWait,
                (Status::Success, _) => Terminal::Closed,
                (Status::Timeout, _) => Terminal::Timeout,
                _ => Terminal::Reset,
            };
            self.record(Event::AcceptedClose {
                unread: connection.close_queues.0,
                unsent: connection.close_queues.1,
                terminal,
                bytes: self.socket_bytes(index),
            });
        }
        if status == Status::Timeout && self.timeouts < SOCKETS {
            self.timeout_reclaimed[self.timeouts] = self.socket_bytes(index);
            self.timeouts += 1;
        }
        self.connections[index] = None;
        Some(Completion::status(status))
    }

    fn find(&self, holder: [u8; 32], capability: u64) -> Option<usize> {
        self.connections.iter().position(|entry| {
            entry.is_some_and(|connection| {
                connection.id == capability && connection.holder == holder
            })
        })
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use boot_contracts::network_destination as contract;
    use smoltcp::iface::Config;
    use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
    use smoltcp::wire::{EthernetAddress, HardwareAddress, IpCidr};
    use std::collections::VecDeque;
    use std::vec;
    use std::vec::Vec;

    pub(super) const HOLDER: [u8; 32] = [1; 32];
    pub(super) const PEER: [u8; 4] = [10, 0, 0, 2];

    #[derive(Default)]
    pub(super) struct Link {
        pub(super) rx: VecDeque<Vec<u8>>,
        pub(super) tx: VecDeque<Vec<u8>>,
    }
    pub(super) struct Rx(Vec<u8>);
    pub(super) struct Tx<'a>(&'a mut VecDeque<Vec<u8>>);
    impl RxToken for Rx {
        fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
            f(&self.0)
        }
    }
    impl TxToken for Tx<'_> {
        fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
            let mut bytes = vec![0; len];
            let result = f(&mut bytes);
            self.0.push_back(bytes);
            result
        }
    }
    impl Device for Link {
        type RxToken<'a> = Rx;
        type TxToken<'a> = Tx<'a>;
        fn receive(&mut self, _: Instant) -> Option<(Rx, Tx<'_>)> {
            self.rx
                .pop_front()
                .map(|bytes| (Rx(bytes), Tx(&mut self.tx)))
        }
        fn transmit(&mut self, _: Instant) -> Option<Tx<'_>> {
            Some(Tx(&mut self.tx))
        }
        fn capabilities(&self) -> DeviceCapabilities {
            let mut caps = DeviceCapabilities::default();
            caps.medium = Medium::Ethernet;
            caps.max_transmission_unit = 1514;
            caps
        }
    }
    pub(super) fn interface(link: &mut Link, host: u8) -> Interface {
        let mut iface = Interface::new(
            Config::new(HardwareAddress::Ethernet(EthernetAddress([
                2, 0, 0, 0, 0, host,
            ]))),
            link,
            Instant::ZERO,
        );
        iface.update_ip_addrs(|addresses| {
            addresses
                .push(IpCidr::new(
                    IpAddress::Ipv4(Ipv4Address::new(10, 0, 0, host)),
                    24,
                ))
                .unwrap();
        });
        iface
    }
    pub(super) fn declarations(rights: u16, bytes: u32, timers: u32, sockets: u32) -> Vec<u8> {
        use contract::*;
        let mut object = vec![0; HEADER_BYTES + ENTRY_BYTES];
        object[OFF_HEADER_MAGIC..OFF_HEADER_MAGIC + MAGIC.len()].copy_from_slice(&MAGIC);
        for (offset, value) in [
            (OFF_HEADER_FORMAT_VERSION, FORMAT_VERSION),
            (OFF_HEADER_HEADER_SIZE, HEADER_BYTES as u32),
            (OFF_HEADER_DESTINATION_COUNT, 1),
            (OFF_HEADER_TOTAL_LEN, (HEADER_BYTES + ENTRY_BYTES) as u32),
        ] {
            object[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        }
        let entry = &mut object[HEADER_BYTES..];
        entry[OFF_ENTRY_HOLDER_IDENTITY..OFF_ENTRY_HOLDER_IDENTITY_END].copy_from_slice(&HOLDER);
        entry[OFF_ENTRY_TRANSPORT] = TRANSPORT_TCP;
        entry[OFF_ENTRY_ADDRESS_KIND] = ADDRESS_IPV4;
        entry[OFF_ENTRY_ADDRESS..OFF_ENTRY_ADDRESS + 4].copy_from_slice(&PEER);
        entry[OFF_ENTRY_PORT..OFF_ENTRY_PORT + 2].copy_from_slice(&8080u16.to_le_bytes());
        entry[OFF_ENTRY_RIGHTS..OFF_ENTRY_RIGHTS + 2].copy_from_slice(&rights.to_le_bytes());
        for (offset, value) in [
            (OFF_ENTRY_QUEUE_DEPTH, 4),
            (OFF_ENTRY_BYTE_BUDGET, bytes),
            (OFF_ENTRY_TIMER_BUDGET, timers),
            (OFF_ENTRY_SOCKET_LIMIT, sockets),
            (OFF_ENTRY_RETRY_LIMIT, 2),
        ] {
            entry[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        }
        object
    }
    pub(super) fn request(op: u8, capability: u64) -> WireNetworkRequest {
        let mut request = WireNetworkRequest {
            magic: wire::NETWORK_MAGIC,
            version: wire::FORMAT_VERSION,
            op,
            transport: wire::TRANSPORT_NONE,
            flags: 0,
            port: 0,
            name_len: 0,
            capability,
            address_kind: wire::ADDRESS_NONE,
            reserved: [0; 7],
            endpoint: [0; 24],
        };
        if op == wire::OP_CONNECT {
            request.transport = wire::TRANSPORT_TCP;
            request.port = 8080;
            request.address_kind = wire::ADDRESS_IPV4;
            request.endpoint[..4].copy_from_slice(&PEER);
        }
        request
    }
    pub(super) fn pending(outcome: Outcome) -> u64 {
        match outcome {
            Outcome::Pending { capability } => capability,
            other => panic!("{other:?}"),
        }
    }
    fn complete(outcome: Outcome) -> Completion {
        match outcome {
            Outcome::Complete(value) => value,
            other => panic!("{other:?}"),
        }
    }

    fn local_applications(rights: u16) -> Vec<u8> {
        use boot_contracts::network_application as app;
        let mut bytes = vec![0; app::HEADER_BYTES + 3 * app::ENTRY_BYTES];
        bytes[..app::MAGIC.len()].copy_from_slice(&app::MAGIC);
        for (offset, value) in [
            (app::OFF_HEADER_FORMAT_VERSION, app::FORMAT_VERSION),
            (app::OFF_HEADER_HEADER_SIZE, app::HEADER_BYTES as u32),
            (app::OFF_HEADER_APPLICATION_COUNT, 3),
            (app::OFF_HEADER_TOTAL_LEN, bytes.len() as u32),
        ] {
            bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        }
        for (index, holder) in [[1; 32], [2; 32], [3; 32]].iter().enumerate() {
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
            row[app::OFF_ENTRY_ROLE] = if index == 1 {
                app::ROLE_LISTENER
            } else {
                app::ROLE_CLIENT
            };
            if index == 1 {
                row[app::OFF_ENTRY_PEER_KIND] = app::PEER_HOLDER;
                row[app::OFF_ENTRY_ALLOWED_PEER_IDENTITY..app::OFF_ENTRY_ALLOWED_PEER_IDENTITY_END]
                    .copy_from_slice(&HOLDER);
                row[app::OFF_ENTRY_LOCAL_IPV4..app::OFF_ENTRY_LOCAL_IPV4_END]
                    .copy_from_slice(&[127, 0, 0, 1]);
                row[app::OFF_ENTRY_LOCAL_PORT..app::OFF_ENTRY_LOCAL_PORT + 2]
                    .copy_from_slice(&8080u16.to_le_bytes());
                row[app::OFF_ENTRY_RIGHTS..app::OFF_ENTRY_RIGHTS + 2]
                    .copy_from_slice(&rights.to_le_bytes());
                for (offset, value) in [
                    (app::OFF_ENTRY_BACKLOG, 1u32),
                    (app::OFF_ENTRY_ACCEPTED_SOCKET_LIMIT, 1),
                    (app::OFF_ENTRY_BYTE_BUDGET, 8192),
                    (app::OFF_ENTRY_TIMER_BUDGET, 2),
                    (app::OFF_ENTRY_QUEUE_DEPTH, 2),
                    (app::OFF_ENTRY_RETRY_LIMIT, 2),
                ] {
                    row[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
                }
            }
        }
        bytes
    }

    fn local_request(op: u8, capability: u64) -> WireNetworkRequest {
        let mut value = request(
            if op == wire::OP_LISTEN {
                wire::OP_CONNECT
            } else {
                op
            },
            capability,
        );
        value.op = op;
        if matches!(op, wire::OP_LISTEN | wire::OP_CONNECT) {
            value.endpoint[..4].copy_from_slice(&[127, 0, 0, 1]);
        }
        if op == wire::OP_ACCEPT {
            value.transport = wire::TRANSPORT_TCP;
        }
        value
    }

    #[test]
    fn local_listener_preallocation_limits_and_authority_refuse_without_output() {
        use boot_contracts::network_application::{RIGHT_LISTEN, RIGHT_RECV};
        let mut storage = [SocketStorage::EMPTY; SOCKETS];
        let mut rx = [[0; BUFFER_BYTES]; SOCKETS];
        let mut tx = [[0; BUFFER_BYTES]; SOCKETS];
        let mut engine = Engine::new(
            &mut storage,
            rx.as_flattened_mut(),
            tx.as_flattened_mut(),
            44,
            1,
        )
        .unwrap();
        let mut device = crate::loopback::Loopback::new();
        let iface = Interface::new(
            Config::new(HardwareAddress::Ethernet(EthernetAddress([
                2, 0, 0, 0, 0, 1,
            ]))),
            &mut device,
            Instant::ZERO,
        );
        let bytes = local_applications(RIGHT_LISTEN | RIGHT_RECV);
        let applications = NetworkApplications::decode(&bytes).unwrap();
        let policy = applications.by_holder(&[2; 32]).unwrap();
        for mutation in 0..7 {
            let mut denied = policy;
            match mutation {
                0 => denied.byte_budget = 4095,
                1 => denied.timer_budget = 0,
                2 => denied.queue_depth = 0,
                3 => denied.accepted_socket_limit = 0,
                4 => denied.rights = RIGHT_RECV,
                5 => denied.backlog = 0,
                _ => denied.backlog = 2,
            }
            let status = complete(engine.listen(
                [2; 32],
                &denied,
                local_request(wire::OP_LISTEN, 0),
                Instant::ZERO,
                &iface,
            ))
            .status;
            assert_eq!(
                status,
                if mutation >= 4 {
                    Status::Denied
                } else {
                    Status::Exhausted
                }
            );
            assert_eq!(engine.allocated(), 0);
            assert!(engine.sockets.iter().all(|(_, socket)| matches!(socket, smoltcp::socket::Socket::Tcp(socket) if socket.state()==State::Closed)));
        }
        assert_eq!(
            complete(engine.listen(
                HOLDER,
                &policy,
                local_request(wire::OP_LISTEN, 0),
                Instant::ZERO,
                &iface,
            ))
            .status,
            Status::Denied
        );
        let id = complete(engine.listen(
            [2; 32],
            &policy,
            local_request(wire::OP_LISTEN, 0),
            Instant::ZERO,
            &iface,
        ))
        .capability;
        let listener = engine.listeners.iter_mut().flatten().next().unwrap();
        listener.port = FIRST_EPHEMERAL_PORT;
        assert_eq!(engine.ephemeral_port(), Some(FIRST_EPHEMERAL_PORT + 1));
        assert_eq!(engine.release_holder([2; 32]).handles, 1);
        assert_eq!(
            complete(engine.accept([2; 32], id, Instant::ZERO)).status,
            Status::Denied
        );
    }

    #[test]
    fn local_listener_real_connect_accept_rights_close_and_rearm() {
        local_listener_flow(false);
    }

    #[test]
    fn holder_loss_reflects_one_authorized_reset_and_reclaims_exact_charges() {
        local_listener_flow(true);
    }

    fn local_listener_flow(reset_case: bool) {
        use crate::loopback::Loopback;
        use boot_contracts::network_application::RIGHT_LISTEN;
        let mut storage = [SocketStorage::EMPTY; SOCKETS];
        let mut rx = [[0; BUFFER_BYTES]; SOCKETS];
        let mut tx = [[0; BUFFER_BYTES]; SOCKETS];
        let mut engine = Engine::new(
            &mut storage,
            rx.as_flattened_mut(),
            tx.as_flattened_mut(),
            44,
            1,
        )
        .unwrap();
        let mut device = Loopback::new();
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
        let mut destinations_bytes =
            declarations(RIGHT_CONNECT | RIGHT_SEND | RIGHT_RECV, 8192, 2, 2);
        let offset = contract::HEADER_BYTES + contract::OFF_ENTRY_ADDRESS;
        destinations_bytes[offset..offset + 4].copy_from_slice(&[127, 0, 0, 1]);
        let destinations = NetworkDestinations::decode(&destinations_bytes).unwrap();
        let application_bytes = local_applications(RIGHT_LISTEN | RIGHT_RECV);
        let applications = NetworkApplications::decode(&application_bytes).unwrap();
        let listener_holder = [2; 32];
        let result = complete(engine.handle_local(
            &destinations,
            &applications,
            HOLDER,
            local_request(wire::OP_CONNECT, 0),
            &mut [],
            Instant::ZERO,
            &mut iface,
        ));
        assert_eq!(result.status, Status::Refused);
        assert_eq!(engine.allocated(), 0);
        let mut wrong = local_request(wire::OP_LISTEN, 0);
        wrong.port += 1;
        assert_eq!(
            complete(engine.handle_local(
                &destinations,
                &applications,
                listener_holder,
                wrong,
                &mut [],
                Instant::ZERO,
                &mut iface
            ))
            .status,
            Status::Denied
        );
        let listener = complete(engine.handle_local(
            &destinations,
            &applications,
            listener_holder,
            local_request(wire::OP_LISTEN, 0),
            &mut [],
            Instant::ZERO,
            &mut iface,
        ));
        assert_eq!(listener.status, Status::Success);
        assert_eq!(listener.capability_kind, wire::CAPABILITY_TCP_LISTENER);
        assert_eq!(
            complete(engine.accept(HOLDER, listener.capability, Instant::ZERO)).status,
            Status::Denied
        );
        assert_eq!(
            complete(engine.accept(listener_holder, listener.capability, Instant::ZERO)).status,
            Status::WouldBlock
        );
        assert_eq!(
            complete(engine.handle_local(
                &destinations,
                &applications,
                [3; 32],
                local_request(wire::OP_CONNECT, 0),
                &mut [],
                Instant::ZERO,
                &mut iface
            ))
            .status,
            Status::Denied
        );
        assert_eq!(
            complete(engine.handle_local(
                &destinations,
                &applications,
                listener_holder,
                local_request(wire::OP_LISTEN, 0),
                &mut [],
                Instant::ZERO,
                &mut iface
            ))
            .status,
            Status::Exhausted
        );
        assert_eq!(device.egress_count(), 0);
        let client = pending(engine.handle_local(
            &destinations,
            &applications,
            HOLDER,
            local_request(wire::OP_CONNECT, 0),
            &mut [],
            Instant::ZERO,
            &mut iface,
        ));
        assert_eq!(
            complete(engine.handle_local(
                &destinations,
                &applications,
                HOLDER,
                local_request(wire::OP_CONNECT, 0),
                &mut [],
                Instant::ZERO,
                &mut iface
            ))
            .status,
            Status::Exhausted
        );
        for time in 0..20 {
            iface.poll(Instant::from_millis(time), &mut device, engine.sockets());
            device.flush(|frame| engine.permit_egress(frame));
        }
        assert_eq!(
            engine
                .poll_pending(HOLDER, client, Instant::from_millis(20))
                .unwrap()
                .status,
            Status::Success
        );
        let accepted = complete(engine.accept(
            listener_holder,
            listener.capability,
            Instant::from_millis(20),
        ));
        assert_eq!(accepted.status, Status::Success);
        assert_eq!(accepted.capability_kind, wire::CAPABILITY_TCP_CONNECTION);
        assert_eq!(engine.allocated(), 3);
        assert_eq!(
            complete(engine.handle_local(
                &destinations,
                &applications,
                listener_holder,
                local_request(wire::OP_SEND, accepted.capability),
                &mut [1],
                Instant::from_millis(20),
                &mut iface
            ))
            .status,
            Status::Denied
        );
        assert_eq!(
            complete(engine.handle_local(
                &destinations,
                &applications,
                HOLDER,
                local_request(wire::OP_RECV, accepted.capability),
                &mut [0; 32],
                Instant::from_millis(20),
                &mut iface
            ))
            .status,
            Status::Denied
        );
        if reset_case {
            let mut received = [0; 32];
            assert_eq!(
                complete(engine.handle_local(
                    &destinations,
                    &applications,
                    listener_holder,
                    local_request(wire::OP_RECV, accepted.capability),
                    &mut received,
                    Instant::from_millis(20),
                    &mut iface
                ))
                .status,
                Status::WouldBlock
            );
            let released = engine.release_holder(HOLDER);
            assert_eq!(
                released,
                Reclaimed {
                    handles: 1,
                    sockets: 1,
                    bytes: 4096
                }
            );
            assert_eq!(
                complete(engine.handle_local(
                    &destinations,
                    &applications,
                    HOLDER,
                    local_request(wire::OP_SEND, client),
                    &mut [1],
                    Instant::from_millis(20),
                    &mut iface
                ))
                .status,
                Status::Denied
            );
            assert_eq!(
                complete(engine.handle_local(
                    &destinations,
                    &applications,
                    listener_holder,
                    local_request(wire::OP_RECV, accepted.capability),
                    &mut received,
                    Instant::from_millis(20),
                    &mut iface
                ))
                .status,
                Status::Reset
            );
            let mut resets = 0;
            for time in 20..40 {
                engine.tick(Instant::from_millis(time));
                iface.poll(Instant::from_millis(time), &mut device, engine.sockets());
                device.flush(|frame| {
                    let ethernet = EthernetFrame::new_checked(frame).unwrap();
                    let reset = if ethernet.ethertype() == EthernetProtocol::Ipv4 {
                        let ip = Ipv4Packet::new_checked(ethernet.payload()).unwrap();
                        ip.next_header() == IpProtocol::Tcp
                            && TcpPacket::new_checked(ip.payload()).unwrap().rst()
                    } else {
                        false
                    };
                    if reset {
                        let mut wrong = frame.to_vec();
                        let mut ethernet = EthernetFrame::new_unchecked(&mut wrong[..]);
                        let mut ip = Ipv4Packet::new_unchecked(ethernet.payload_mut());
                        ip.set_dst_addr(Ipv4Address::new(127, 0, 0, 2));
                        assert!(!engine.permit_egress(&wrong));
                    }
                    let allowed = engine.permit_egress(frame);
                    if reset {
                        assert!(allowed);
                        assert!(!engine.permit_egress(frame));
                        resets += 1;
                    }
                    allowed
                });
            }
            assert_eq!(resets, 1);
            assert_eq!(device.reset_count(), 1);
            let accepted_slot = engine.find(listener_holder, accepted.capability).unwrap();
            assert_eq!(
                engine
                    .sockets
                    .get::<Socket>(engine.handles[accepted_slot])
                    .state(),
                State::Closed
            );
            pending(engine.handle_local(
                &destinations,
                &applications,
                listener_holder,
                local_request(wire::OP_CLOSE, accepted.capability),
                &mut [],
                Instant::from_millis(40),
                &mut iface,
            ));
            assert_eq!(
                engine
                    .poll_pending(
                        listener_holder,
                        accepted.capability,
                        Instant::from_millis(40)
                    )
                    .unwrap()
                    .status,
                Status::Reset
            );
            engine.tick(Instant::from_millis(41));
            let fresh = pending(engine.handle_local(
                &destinations,
                &applications,
                HOLDER,
                local_request(wire::OP_CONNECT, 0),
                &mut [],
                Instant::from_millis(41),
                &mut iface,
            ));
            assert_ne!(fresh, client);
            for time in 41..61 {
                iface.poll(Instant::from_millis(time), &mut device, engine.sockets());
                device.flush(|frame| engine.permit_egress(frame));
            }
            assert_eq!(
                engine
                    .poll_pending(HOLDER, fresh, Instant::from_millis(61))
                    .unwrap()
                    .status,
                Status::Success
            );
            let fresh_peer = complete(engine.accept(
                listener_holder,
                listener.capability,
                Instant::from_millis(61),
            ));
            assert_eq!(fresh_peer.status, Status::Success);
            let mut payload = *b"fresh";
            assert_eq!(
                complete(engine.handle_local(
                    &destinations,
                    &applications,
                    HOLDER,
                    local_request(wire::OP_SEND, fresh),
                    &mut payload,
                    Instant::from_millis(61),
                    &mut iface
                ))
                .transferred,
                5
            );
            for time in 61..81 {
                iface.poll(Instant::from_millis(time), &mut device, engine.sockets());
                device.flush(|frame| engine.permit_egress(frame));
            }
            let got = complete(engine.handle_local(
                &destinations,
                &applications,
                listener_holder,
                local_request(wire::OP_RECV, fresh_peer.capability),
                &mut received,
                Instant::from_millis(81),
                &mut iface,
            ));
            assert_eq!(&received[..got.transferred], b"fresh");
            assert_eq!(
                engine.reset_all(Instant::from_millis(81)),
                Reclaimed {
                    handles: 3,
                    sockets: 2,
                    bytes: 8192
                }
            );
            assert_eq!(engine.allocated(), 0);
            assert!(engine.resets.iter().flatten().count() >= 1);
            engine.tick(Instant::from_millis(81) + OPERATION_TIMEOUT);
            assert!(engine.resets.iter().all(Option::is_none));
            return;
        }
        let mut payload = *b"opaque local stream";
        assert_eq!(
            complete(engine.handle_local(
                &destinations,
                &applications,
                HOLDER,
                local_request(wire::OP_SEND, client),
                &mut payload,
                Instant::from_millis(20),
                &mut iface
            ))
            .transferred,
            payload.len()
        );
        for time in 20..40 {
            iface.poll(Instant::from_millis(time), &mut device, engine.sockets());
            device.flush(|frame| engine.permit_egress(frame));
        }
        let mut received = [0; 32];
        let got = complete(engine.handle_local(
            &destinations,
            &applications,
            listener_holder,
            local_request(wire::OP_RECV, accepted.capability),
            &mut received,
            Instant::from_millis(40),
            &mut iface,
        ));
        assert_eq!(&received[..got.transferred], &payload);
        assert_eq!(
            complete(engine.handle_local(
                &destinations,
                &applications,
                listener_holder,
                local_request(wire::OP_CLOSE, listener.capability),
                &mut [],
                Instant::from_millis(40),
                &mut iface
            ))
            .status,
            Status::Success
        );
        assert_eq!(
            complete(engine.accept(
                listener_holder,
                listener.capability,
                Instant::from_millis(40)
            ))
            .status,
            Status::Denied
        );
        assert_eq!(
            complete(engine.handle_local(
                &destinations,
                &applications,
                listener_holder,
                local_request(wire::OP_LISTEN, 0),
                &mut [],
                Instant::from_millis(40),
                &mut iface
            ))
            .status,
            Status::Exhausted
        );
        pending(engine.handle_local(
            &destinations,
            &applications,
            HOLDER,
            local_request(wire::OP_CLOSE, client),
            &mut [],
            Instant::from_millis(40),
            &mut iface,
        ));
        for time in 40..60 {
            iface.poll(Instant::from_millis(time), &mut device, engine.sockets());
            device.flush(|frame| engine.permit_egress(frame));
        }
        pending(engine.handle_local(
            &destinations,
            &applications,
            listener_holder,
            local_request(wire::OP_CLOSE, accepted.capability),
            &mut [],
            Instant::from_millis(60),
            &mut iface,
        ));
        for time in 60..80 {
            iface.poll(Instant::from_millis(time), &mut device, engine.sockets());
            device.flush(|frame| engine.permit_egress(frame));
        }
        assert_eq!(
            engine
                .poll_pending(HOLDER, client, Instant::from_millis(80))
                .unwrap()
                .status,
            Status::Success
        );
        assert_eq!(
            engine
                .poll_pending(
                    listener_holder,
                    accepted.capability,
                    Instant::from_millis(80)
                )
                .unwrap()
                .status,
            Status::Success
        );
        let again = complete(engine.handle_local(
            &destinations,
            &applications,
            listener_holder,
            local_request(wire::OP_LISTEN, 0),
            &mut [],
            Instant::from_millis(80),
            &mut iface,
        ));
        assert_eq!(again.status, Status::Success);
        assert_ne!(again.capability, listener.capability);
        assert_eq!(engine.release_holder(listener_holder).handles, 1);
        assert_eq!(engine.allocated(), 0);
        assert_eq!(device.rejected_count(), 0);
    }

    #[test]
    fn ephemeral_ports_wrap_skip_live_and_reset_tuples_and_preserve_failed_cursor() {
        let mut storage = [SocketStorage::EMPTY; SOCKETS];
        let mut rx = [[0; BUFFER_BYTES]; SOCKETS];
        let mut tx = [[0; BUFFER_BYTES]; SOCKETS];
        let mut engine = Engine::new(
            &mut storage,
            rx.as_flattened_mut(),
            tx.as_flattened_mut(),
            1,
            0,
        )
        .unwrap();
        let mut link = Link::default();
        let mut iface = interface(&mut link, 1);
        let mut bytes = declarations(RIGHT_CONNECT, 16384, 4, 4);
        let mut other = bytes[contract::HEADER_BYTES..].to_vec();
        other[contract::OFF_ENTRY_HOLDER_IDENTITY..contract::OFF_ENTRY_HOLDER_IDENTITY_END].fill(2);
        bytes.extend_from_slice(&other);
        let length = bytes.len() as u32;
        for (offset, value) in [
            (contract::OFF_HEADER_DESTINATION_COUNT, 2u32),
            (contract::OFF_HEADER_TOTAL_LEN, length),
        ] {
            bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        }
        let destinations = NetworkDestinations::decode(&bytes).unwrap();
        engine.next_port = u16::MAX;
        let first = pending(engine.handle(
            &destinations,
            HOLDER,
            request(wire::OP_CONNECT, 0),
            &mut [],
            Instant::ZERO,
            &mut iface,
        ));
        assert_eq!(engine.next_port, FIRST_EPHEMERAL_PORT);
        engine.next_port = u16::MAX;
        let second = pending(engine.handle(
            &destinations,
            [2; 32],
            request(wire::OP_CONNECT, 0),
            &mut [],
            Instant::ZERO,
            &mut iface,
        ));
        let second_slot = engine.find([2; 32], second).unwrap();
        assert_eq!(
            engine
                .sockets
                .get::<Socket>(engine.handles[second_slot])
                .local_endpoint()
                .unwrap()
                .port,
            FIRST_EPHEMERAL_PORT
        );
        assert_ne!(first, second);
        engine.release_holder(HOLDER);
        engine.release_holder([2; 32]);
        engine.next_port = u16::MAX;
        assert_eq!(engine.ephemeral_port(), Some(FIRST_EPHEMERAL_PORT + 1));
        // A retained reset alone quarantines either end even without a socket tuple.
        let mut storage = [SocketStorage::EMPTY; SOCKETS];
        let mut rx = [[0; BUFFER_BYTES]; SOCKETS];
        let mut tx = [[0; BUFFER_BYTES]; SOCKETS];
        let mut engine = Engine::new(
            &mut storage,
            rx.as_flattened_mut(),
            tx.as_flattened_mut(),
            2,
            0,
        )
        .unwrap();
        engine.resets[0] = Some(Reset {
            local: IpEndpoint::new(IpAddress::v4(10, 0, 0, 1), FIRST_EPHEMERAL_PORT),
            remote: IpEndpoint::new(IpAddress::v4(10, 0, 0, 2), FIRST_EPHEMERAL_PORT + 1),
            deadline: Instant::ZERO + OPERATION_TIMEOUT,
        });
        assert_eq!(engine.ephemeral_port(), Some(FIRST_EPHEMERAL_PORT + 2));
        engine.tick(Instant::ZERO + OPERATION_TIMEOUT);
        assert_eq!(engine.ephemeral_port(), Some(FIRST_EPHEMERAL_PORT));
        iface.update_ip_addrs(|addresses| addresses.clear());
        for _ in 0..=u16::MAX - FIRST_EPHEMERAL_PORT {
            assert_eq!(
                complete(engine.handle(
                    &destinations,
                    HOLDER,
                    request(wire::OP_CONNECT, 0),
                    &mut [],
                    Instant::ZERO,
                    &mut iface
                ))
                .status,
                Status::Refused
            );
        }
        assert_eq!(engine.next_port, FIRST_EPHEMERAL_PORT);
        assert_eq!(engine.serial, 0);
        assert_eq!(engine.allocated(), 0);
        iface.update_ip_addrs(|addresses| {
            addresses
                .push(IpCidr::new(IpAddress::v4(10, 0, 0, 1), 24))
                .unwrap()
        });
        pending(engine.handle(
            &destinations,
            [2; 32],
            request(wire::OP_CONNECT, 0),
            &mut [],
            Instant::ZERO,
            &mut iface,
        ));
    }

    #[test]
    fn local_listener_accepts_two_live_connections_with_independent_payloads() {
        use crate::loopback::Loopback;
        use boot_contracts::network_application as app;
        let mut storage = [SocketStorage::EMPTY; SOCKETS];
        let mut rx = [[0; BUFFER_BYTES]; SOCKETS];
        let mut tx = [[0; BUFFER_BYTES]; SOCKETS];
        let mut engine = Engine::new(
            &mut storage,
            rx.as_flattened_mut(),
            tx.as_flattened_mut(),
            1,
            1,
        )
        .unwrap();
        let mut device = Loopback::new();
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
                .unwrap()
        });
        let mut bytes = declarations(RIGHT_CONNECT | RIGHT_SEND | RIGHT_RECV, 8192, 2, 2);
        let offset = contract::HEADER_BYTES + contract::OFF_ENTRY_ADDRESS;
        bytes[offset..offset + 4].copy_from_slice(&[127, 0, 0, 1]);
        let destinations = NetworkDestinations::decode(&bytes).unwrap();
        let mut bytes = local_applications(app::RIGHT_LISTEN | app::RIGHT_SEND | app::RIGHT_RECV);
        let offset = app::HEADER_BYTES + app::ENTRY_BYTES + app::OFF_ENTRY_ACCEPTED_SOCKET_LIMIT;
        bytes[offset..offset + 4].copy_from_slice(&2u32.to_le_bytes());
        let applications = NetworkApplications::decode(&bytes).unwrap();
        let listener = complete(engine.handle_local(
            &destinations,
            &applications,
            [2; 32],
            local_request(wire::OP_LISTEN, 0),
            &mut [],
            Instant::ZERO,
            &mut iface,
        ))
        .capability;
        let mut pairs = [(0, 0); 2];
        for (ordinal, pair) in pairs.iter_mut().enumerate() {
            let now = Instant::from_millis(ordinal as i64 * 20);
            pair.0 = pending(engine.handle_local(
                &destinations,
                &applications,
                HOLDER,
                local_request(wire::OP_CONNECT, 0),
                &mut [],
                now,
                &mut iface,
            ));
            assert_eq!(
                complete(engine.handle_local(
                    &destinations,
                    &applications,
                    HOLDER,
                    local_request(wire::OP_CONNECT, 0),
                    &mut [],
                    now,
                    &mut iface
                ))
                .status,
                Status::Exhausted
            );
            for _ in 0..20 {
                iface.poll(now, &mut device, engine.sockets());
                device.flush(|frame| engine.permit_egress(frame));
            }
            assert_eq!(
                engine.poll_pending(HOLDER, pair.0, now).unwrap().status,
                Status::Success
            );
            let accepted = complete(engine.accept([2; 32], listener, now));
            assert_eq!(accepted.status, Status::Success);
            pair.1 = accepted.capability;
        }
        assert_eq!(engine.children(listener), 2);
        assert_eq!(engine.allocated(), 5);
        assert_eq!(
            complete(engine.handle_local(
                &destinations,
                &applications,
                HOLDER,
                local_request(wire::OP_CONNECT, 0),
                &mut [],
                Instant::from_millis(40),
                &mut iface
            ))
            .status,
            Status::Exhausted
        );
        for (ordinal, (client, _)) in pairs.iter().enumerate() {
            assert_eq!(
                complete(engine.handle_local(
                    &destinations,
                    &applications,
                    HOLDER,
                    local_request(wire::OP_SEND, *client),
                    &mut [ordinal as u8 + 1],
                    Instant::from_millis(40),
                    &mut iface
                ))
                .transferred,
                1
            );
        }
        for _ in 0..20 {
            iface.poll(Instant::from_millis(40), &mut device, engine.sockets());
            device.flush(|frame| engine.permit_egress(frame));
        }
        for (ordinal, (_, accepted)) in pairs.iter().enumerate() {
            let mut received = [0];
            assert_eq!(
                complete(engine.handle_local(
                    &destinations,
                    &applications,
                    [2; 32],
                    local_request(wire::OP_RECV, *accepted),
                    &mut received,
                    Instant::from_millis(40),
                    &mut iface
                ))
                .transferred,
                1
            );
            assert_eq!(received, [ordinal as u8 + 1]);
        }
    }

    #[test]
    fn incarnation_backend_and_serial_fields_are_checked_and_disjoint() {
        let mut identities = Vec::new();
        for epoch in [1, 2, MAX_INCARNATION] {
            for backend in [0, 1] {
                let mut storage = [SocketStorage::EMPTY; SOCKETS];
                let mut rx = [[0; BUFFER_BYTES]; SOCKETS];
                let mut tx = [[0; BUFFER_BYTES]; SOCKETS];
                let mut engine = Engine::new(
                    &mut storage,
                    rx.as_flattened_mut(),
                    tx.as_flattened_mut(),
                    epoch,
                    backend,
                )
                .unwrap();
                let first = engine.next_id().unwrap();
                assert_eq!(
                    first,
                    (1u64 << 63) | (epoch << 33) | (u64::from(backend) << 32) | 1
                );
                assert!(identities.iter().all(|id| *id != first));
                identities.push(first);
                engine.serial = u32::MAX - 1;
                let last = engine.next_id().unwrap();
                assert_eq!(last & u64::from(u32::MAX), u64::from(u32::MAX));
                assert!(identities.iter().all(|id| *id != last));
                identities.push(last);
                assert_eq!(engine.next_id(), None);
                assert_eq!(engine.next_id(), None);
            }
        }
        for (epoch, backend) in [
            (0, 0),
            (MAX_INCARNATION + 1, 0),
            (u64::MAX, 0),
            (1, 2),
            (1, u8::MAX),
        ] {
            let mut storage = [SocketStorage::EMPTY; SOCKETS];
            let mut rx = [[0; BUFFER_BYTES]; SOCKETS];
            let mut tx = [[0; BUFFER_BYTES]; SOCKETS];
            assert!(matches!(
                Engine::new(
                    &mut storage,
                    rx.as_flattened_mut(),
                    tx.as_flattened_mut(),
                    epoch,
                    backend
                ),
                Err(Status::Exhausted)
            ));
        }
    }

    #[test]
    fn authority_budget_timeout_and_stale_handles() {
        let mut storage = [SocketStorage::EMPTY; SOCKETS];
        let mut rx = [[0; BUFFER_BYTES]; SOCKETS];
        let mut tx = [[0; BUFFER_BYTES]; SOCKETS];
        let mut engine = Engine::new(
            &mut storage,
            rx.as_flattened_mut(),
            tx.as_flattened_mut(),
            7,
            0,
        )
        .unwrap();
        let mut link = Link::default();
        let mut iface = interface(&mut link, 1);
        let bytes = declarations(RIGHT_CONNECT | RIGHT_SEND | RIGHT_RECV, 4096, 1, 4);
        let destinations = NetworkDestinations::decode(&bytes).unwrap();
        for holder in [[2; 32], [0; 32]] {
            assert_eq!(
                complete(engine.handle(
                    &destinations,
                    holder,
                    request(wire::OP_CONNECT, 0),
                    &mut [],
                    Instant::ZERO,
                    &mut iface
                ))
                .status,
                Status::Denied
            );
        }
        let mut wrong = request(wire::OP_CONNECT, 0);
        wrong.port += 1;
        assert_eq!(
            complete(engine.handle(
                &destinations,
                HOLDER,
                wrong,
                &mut [],
                Instant::ZERO,
                &mut iface
            ))
            .status,
            Status::Denied
        );
        wrong = request(wire::OP_CONNECT, 0);
        wrong.endpoint[3] += 1;
        assert_eq!(
            complete(engine.handle(
                &destinations,
                HOLDER,
                wrong,
                &mut [],
                Instant::ZERO,
                &mut iface
            ))
            .status,
            Status::Denied
        );
        iface.poll(Instant::ZERO, &mut link, engine.sockets());
        assert!(link.tx.is_empty());
        assert_eq!(engine.allocated(), 0);
        let id = pending(engine.handle(
            &destinations,
            HOLDER,
            request(wire::OP_CONNECT, 0),
            &mut [],
            Instant::ZERO,
            &mut iface,
        ));
        assert_ne!(id >> 63, 0);
        assert_eq!(
            complete(engine.handle(
                &destinations,
                HOLDER,
                request(wire::OP_CONNECT, 0),
                &mut [],
                Instant::ZERO,
                &mut iface
            ))
            .status,
            Status::Exhausted
        );
        assert_eq!(
            engine
                .poll_pending([2; 32], id, Instant::ZERO)
                .unwrap()
                .status,
            Status::Denied
        );
        assert_eq!(engine.allocated(), 1);
        assert_eq!(
            engine
                .poll_pending(HOLDER, id, Instant::ZERO + OPERATION_TIMEOUT)
                .unwrap()
                .status,
            Status::Timeout
        );
        assert_eq!(engine.allocated(), 0);
        assert_eq!(
            complete(engine.handle(
                &destinations,
                HOLDER,
                request(wire::OP_SEND, id),
                &mut [1],
                Instant::ZERO,
                &mut iface
            ))
            .status,
            Status::Denied
        );
        let next = pending(engine.handle(
            &destinations,
            HOLDER,
            request(wire::OP_CONNECT, 0),
            &mut [],
            Instant::ZERO,
            &mut iface,
        ));
        assert_ne!(id, next);
        assert_eq!(engine.release_holder([2; 32]).handles, 0);
        assert_eq!(engine.release_holder(HOLDER).handles, 1);
        assert_eq!(engine.allocated(), 0);
    }

    #[test]
    fn independent_resource_bounds_and_missing_rights() {
        let mut storage = [SocketStorage::EMPTY; SOCKETS];
        let mut rx = [[0; BUFFER_BYTES]; SOCKETS];
        let mut tx = [[0; BUFFER_BYTES]; SOCKETS];
        let mut engine = Engine::new(
            &mut storage,
            rx.as_flattened_mut(),
            tx.as_flattened_mut(),
            1,
            0,
        )
        .unwrap();
        let mut link = Link::default();
        let mut iface = interface(&mut link, 1);
        for (budget, timers) in [(4095, 4), (16384, 0)] {
            let bytes = declarations(RIGHT_CONNECT, budget, timers, 4);
            let destinations = NetworkDestinations::decode(&bytes).unwrap();
            assert_eq!(
                complete(engine.handle(
                    &destinations,
                    HOLDER,
                    request(wire::OP_CONNECT, 0),
                    &mut [],
                    Instant::ZERO,
                    &mut iface
                ))
                .status,
                Status::Exhausted
            );
            assert_eq!(engine.allocated(), 0);
        }
        for limit in [
            contract::OFF_ENTRY_SOCKET_LIMIT,
            contract::OFF_ENTRY_QUEUE_DEPTH,
            contract::OFF_ENTRY_TIMER_BUDGET,
        ] {
            let mut bytes = declarations(RIGHT_CONNECT, 16384, 4, 4);
            let offset = contract::HEADER_BYTES + limit;
            bytes[offset..offset + 4].copy_from_slice(&1u32.to_le_bytes());
            let destinations = NetworkDestinations::decode(&bytes).unwrap();
            pending(engine.handle(
                &destinations,
                HOLDER,
                request(wire::OP_CONNECT, 0),
                &mut [],
                Instant::ZERO,
                &mut iface,
            ));
            assert_eq!(
                complete(engine.handle(
                    &destinations,
                    HOLDER,
                    request(wire::OP_CONNECT, 0),
                    &mut [],
                    Instant::ZERO,
                    &mut iface
                ))
                .status,
                Status::Exhausted
            );
            assert_eq!(engine.release_holder(HOLDER).handles, 1);
            engine.tick(Instant::ZERO + OPERATION_TIMEOUT);
        }
        let bytes = declarations(RIGHT_SEND | RIGHT_RECV, 16384, 4, 4);
        let destinations = NetworkDestinations::decode(&bytes).unwrap();
        assert_eq!(
            complete(engine.handle(
                &destinations,
                HOLDER,
                request(wire::OP_CONNECT, 0),
                &mut [],
                Instant::ZERO,
                &mut iface
            ))
            .status,
            Status::Denied
        );
        let bytes = declarations(RIGHT_CONNECT, 16384, 4, 4);
        let destinations = NetworkDestinations::decode(&bytes).unwrap();
        let mut first = 0;
        for _ in 0..SOCKETS {
            let id = pending(engine.handle(
                &destinations,
                HOLDER,
                request(wire::OP_CONNECT, 0),
                &mut [],
                Instant::ZERO,
                &mut iface,
            ));
            if first == 0 {
                first = id;
            }
            for op in [wire::OP_SEND, wire::OP_RECV] {
                assert_eq!(
                    complete(engine.handle(
                        &destinations,
                        HOLDER,
                        request(op, id),
                        &mut [0; 1],
                        Instant::ZERO,
                        &mut iface
                    ))
                    .status,
                    Status::Denied
                );
            }
        }
        assert_eq!(
            complete(engine.handle(
                &destinations,
                HOLDER,
                request(wire::OP_CONNECT, 0),
                &mut [],
                Instant::ZERO,
                &mut iface
            ))
            .status,
            Status::Exhausted
        );
        let index = engine.find(HOLDER, first).unwrap();
        engine
            .sockets
            .get_mut::<Socket>(engine.handles[index])
            .abort();
        assert_eq!(
            engine
                .poll_pending(HOLDER, first, Instant::ZERO)
                .unwrap()
                .status,
            Status::Refused
        );
        assert_eq!(engine.release_holder(HOLDER).handles, SOCKETS - 1);
        engine.serial = u32::MAX;
        assert_eq!(
            complete(engine.handle(
                &destinations,
                HOLDER,
                request(wire::OP_CONNECT, 0),
                &mut [],
                Instant::ZERO,
                &mut iface
            ))
            .status,
            Status::Exhausted
        );
    }

    #[test]
    fn interface_icmp_echo_is_not_charged_to_a_holder() {
        use smoltcp::phy::ChecksumCapabilities;
        use smoltcp::wire::{Icmpv4Packet, Icmpv4Repr, Ipv4Repr};
        let mut storage = [SocketStorage::EMPTY; SOCKETS];
        let mut rx = [[0; BUFFER_BYTES]; SOCKETS];
        let mut tx = [[0; BUFFER_BYTES]; SOCKETS];
        let mut engine = Engine::new(
            &mut storage,
            rx.as_flattened_mut(),
            tx.as_flattened_mut(),
            1,
            0,
        )
        .unwrap();
        let mut link = Link::default();
        let mut iface = interface(&mut link, 1);
        let icmp = Icmpv4Repr::EchoRequest {
            ident: 7,
            seq_no: 1,
            data: b"interface traffic",
        };
        let ip = Ipv4Repr {
            src_addr: Ipv4Address::from(PEER),
            dst_addr: Ipv4Address::new(10, 0, 0, 1),
            next_header: IpProtocol::Icmp,
            payload_len: icmp.buffer_len(),
            hop_limit: 64,
        };
        let mut frame =
            vec![0; EthernetFrame::<&[u8]>::buffer_len(ip.buffer_len() + icmp.buffer_len())];
        let mut ethernet = EthernetFrame::new_unchecked(&mut frame[..]);
        ethernet.set_ethertype(EthernetProtocol::Ipv4);
        ethernet.set_src_addr(EthernetAddress([2, 0, 0, 0, 0, 2]));
        ethernet.set_dst_addr(EthernetAddress([2, 0, 0, 0, 0, 1]));
        let mut packet = Ipv4Packet::new_unchecked(ethernet.payload_mut());
        ip.emit(&mut packet, &ChecksumCapabilities::default());
        icmp.emit(
            &mut Icmpv4Packet::new_unchecked(packet.payload_mut()),
            &ChecksumCapabilities::default(),
        );
        let mut peer_link = Link::default();
        let mut peer_iface = interface(&mut peer_link, 2);
        let mut peer_storage = [];
        let mut peer_sockets = SocketSet::new(&mut peer_storage[..]);
        let mut reply = None;
        for _ in 0..4 {
            link.rx.push_back(frame.clone());
            iface.poll(Instant::ZERO, &mut link, engine.sockets());
            while let Some(outgoing) = link.tx.pop_front() {
                assert!(engine.permit_egress(&outgoing));
                let ethernet = EthernetFrame::new_checked(&outgoing[..]).unwrap();
                if ethernet.ethertype() == EthernetProtocol::Ipv4 {
                    reply = Some(outgoing);
                } else {
                    assert_eq!(ethernet.ethertype(), EthernetProtocol::Arp);
                    peer_link.rx.push_back(outgoing);
                }
            }
            peer_iface.poll(Instant::ZERO, &mut peer_link, &mut peer_sockets);
            link.rx.extend(peer_link.tx.drain(..));
        }
        let reply = reply.expect("automatic ICMP echo reply after ARP resolution");
        let ethernet = EthernetFrame::new_checked(&reply[..]).unwrap();
        let packet = Ipv4Packet::new_checked(ethernet.payload()).unwrap();
        assert_eq!(packet.next_header(), IpProtocol::Icmp);
        assert_eq!(
            Icmpv4Repr::parse(
                &Icmpv4Packet::new_checked(packet.payload()).unwrap(),
                &ChecksumCapabilities::default()
            )
            .unwrap(),
            Icmpv4Repr::EchoReply {
                ident: 7,
                seq_no: 1,
                data: b"interface traffic"
            }
        );
        assert_eq!(engine.allocated(), 0);
        assert_eq!(engine.serial, 0);
    }

    #[test]
    fn retry_budget_covers_syn_data_fin_and_sequence_wrap() {
        use smoltcp::phy::ChecksumCapabilities;
        use smoltcp::wire::{Ipv4Repr, TcpControl, TcpRepr};
        for control in [TcpControl::Syn, TcpControl::None, TcpControl::Fin] {
            let mut storage = [SocketStorage::EMPTY; SOCKETS];
            let mut rx = [[0; BUFFER_BYTES]; SOCKETS];
            let mut tx = [[0; BUFFER_BYTES]; SOCKETS];
            let mut engine = Engine::new(
                &mut storage,
                rx.as_flattened_mut(),
                tx.as_flattened_mut(),
                1,
                0,
            )
            .unwrap();
            let mut link = Link::default();
            let mut iface = interface(&mut link, 1);
            let bytes = declarations(RIGHT_CONNECT, 4096, 1, 1);
            let destinations = NetworkDestinations::decode(&bytes).unwrap();
            let id = pending(engine.handle(
                &destinations,
                HOLDER,
                request(wire::OP_CONNECT, 0),
                &mut [],
                Instant::ZERO,
                &mut iface,
            ));
            let socket = engine.sockets.get::<Socket>(engine.handles[0]);
            let local = socket.local_endpoint().unwrap();
            let remote = socket.remote_endpoint().unwrap();
            let tcp = TcpRepr {
                src_port: local.port,
                dst_port: remote.port,
                control,
                seq_number: TcpSeqNumber(i32::MAX),
                ack_number: None,
                window_len: 2048,
                window_scale: None,
                max_seg_size: None,
                sack_permitted: false,
                sack_ranges: [None; 3],
                timestamp: None,
                payload: b"payload",
            };
            let ip = Ipv4Repr {
                src_addr: Ipv4Address::new(10, 0, 0, 1),
                dst_addr: Ipv4Address::from(PEER),
                next_header: IpProtocol::Tcp,
                payload_len: tcp.buffer_len(),
                hop_limit: 64,
            };
            let mut frame =
                vec![0; EthernetFrame::<&[u8]>::buffer_len(ip.buffer_len() + tcp.buffer_len())];
            let mut ethernet = EthernetFrame::new_unchecked(&mut frame[..]);
            ethernet.set_ethertype(EthernetProtocol::Ipv4);
            let mut packet = Ipv4Packet::new_unchecked(ethernet.payload_mut());
            ip.emit(&mut packet, &ChecksumCapabilities::default());
            tcp.emit(
                &mut TcpPacket::new_unchecked(packet.payload_mut()),
                &local.addr,
                &remote.addr,
                &ChecksumCapabilities::default(),
            );
            assert!(engine.permit_egress(&frame));
            assert!(engine.permit_egress(&frame));
            assert!(engine.permit_egress(&frame));
            assert!(!engine.permit_egress(&frame));
            assert_eq!(engine.take_timeout_reclamation(), None);
            assert_eq!(
                engine
                    .poll_pending(HOLDER, id, Instant::ZERO)
                    .unwrap()
                    .status,
                Status::Timeout
            );
            assert_eq!(engine.allocated(), 0);
            assert_eq!(
                engine.take_timeout_reclamation(),
                Some(Reclaimed {
                    handles: 1,
                    sockets: 1,
                    bytes: 2 * BUFFER_BYTES,
                })
            );
            assert_eq!(engine.take_timeout_reclamation(), None);
        }
    }

    #[test]
    fn real_peer_partial_io_eof_and_close_reclaims() {
        real_peer(false);
    }

    #[test]
    fn active_close_quarantines_time_wait_ports_until_tuple_reclamation() {
        real_peer(true);
    }

    fn real_peer(active_close: bool) {
        let mut storage = [SocketStorage::EMPTY; SOCKETS];
        let mut rx = [[0; BUFFER_BYTES]; SOCKETS];
        let mut tx = [[0; BUFFER_BYTES]; SOCKETS];
        let mut engine = Engine::new(
            &mut storage,
            rx.as_flattened_mut(),
            tx.as_flattened_mut(),
            9,
            0,
        )
        .unwrap();
        let mut local_link = Link::default();
        let mut peer_link = Link::default();
        let mut local_iface = interface(&mut local_link, 1);
        let mut peer_iface = interface(&mut peer_link, 2);
        let mut peer_storage = [SocketStorage::EMPTY];
        let mut peer_rx = [0; 4096];
        let mut peer_tx = [0; 4096];
        let mut peer_sockets = SocketSet::new(&mut peer_storage[..]);
        let mut peer = Socket::new(
            SocketBuffer::new(&mut peer_rx[..]),
            SocketBuffer::new(&mut peer_tx[..]),
        );
        peer.listen(8080).unwrap();
        peer.set_ack_delay(None);
        let peer_handle = peer_sockets.add(peer);
        let bytes = declarations(RIGHT_CONNECT | RIGHT_SEND | RIGHT_RECV, 4096, 1, 1);
        let destinations = NetworkDestinations::decode(&bytes).unwrap();
        let id = pending(engine.handle(
            &destinations,
            HOLDER,
            request(wire::OP_CONNECT, 0),
            &mut [],
            Instant::ZERO,
            &mut local_iface,
        ));
        let mut pump = |engine: &mut Engine<'_>, peer_sockets: &mut SocketSet<'_>, time: i64| {
            for _ in 0..12 {
                local_iface.poll(
                    Instant::from_millis(time),
                    &mut local_link,
                    engine.sockets(),
                );
                while let Some(frame) = local_link.tx.pop_front() {
                    assert!(engine.permit_egress(&frame));
                    peer_link.rx.push_back(frame);
                }
                peer_iface.poll(Instant::from_millis(time), &mut peer_link, peer_sockets);
                local_link.rx.extend(peer_link.tx.drain(..));
            }
        };
        pump(&mut engine, &mut peer_sockets, 0);
        assert_eq!(
            engine
                .poll_pending(HOLDER, id, Instant::ZERO)
                .unwrap()
                .capability,
            id
        );
        // Keep the interface in the pump closure while handle only needs a context on CONNECT.
        let mut dummy_link = Link::default();
        let mut context = interface(&mut dummy_link, 3);
        let mut payload = [0x5a; BUFFER_BYTES + 91];
        let sent = complete(engine.handle(
            &destinations,
            HOLDER,
            request(wire::OP_SEND, id),
            &mut payload,
            Instant::ZERO,
            &mut context,
        ));
        assert_eq!(sent.transferred, BUFFER_BYTES);
        assert!(!engine.transmit_drained());
        engine.observe_peaks();
        assert_eq!(engine.peaks().tx, BUFFER_BYTES);
        assert_eq!(
            complete(engine.handle(
                &destinations,
                HOLDER,
                request(wire::OP_SEND, id),
                &mut payload,
                Instant::ZERO,
                &mut context
            ))
            .status,
            Status::WouldBlock
        );
        assert_eq!(
            complete(engine.handle(
                &destinations,
                [2; 32],
                request(wire::OP_RECV, id),
                &mut payload,
                Instant::ZERO,
                &mut context
            ))
            .status,
            Status::Denied
        );
        pump(&mut engine, &mut peer_sockets, 10);
        assert!(engine.transmit_drained());
        if active_close {
            let local_port = engine
                .sockets
                .get::<Socket>(engine.handles[0])
                .local_endpoint()
                .unwrap()
                .port;
            pending(engine.handle(
                &destinations,
                HOLDER,
                request(wire::OP_CLOSE, id),
                &mut [],
                Instant::from_millis(10),
                &mut context,
            ));
            pump(&mut engine, &mut peer_sockets, 20);
            peer_sockets.get_mut::<Socket>(peer_handle).close();
            pump(&mut engine, &mut peer_sockets, 30);
            assert_eq!(
                engine.sockets.get::<Socket>(engine.handles[0]).state(),
                State::TimeWait
            );
            assert_eq!(
                engine
                    .poll_pending(HOLDER, id, Instant::from_millis(30))
                    .unwrap()
                    .status,
                Status::Success
            );
            assert_eq!(engine.allocated(), 0);
            assert_eq!(
                engine.sockets.get::<Socket>(engine.handles[0]).state(),
                State::TimeWait
            );
            pump(&mut engine, &mut peer_sockets, 40);
            engine.next_port = local_port;
            let next = pending(engine.handle(
                &destinations,
                HOLDER,
                request(wire::OP_CONNECT, 0),
                &mut [],
                Instant::from_millis(40),
                &mut context,
            ));
            let index = engine.find(HOLDER, next).unwrap();
            assert_ne!(index, 0);
            assert_ne!(
                engine
                    .sockets
                    .get::<Socket>(engine.handles[index])
                    .local_endpoint()
                    .unwrap()
                    .port,
                local_port
            );
            assert_eq!(engine.release_holder(HOLDER).handles, 1);
            let reclaimed = engine.reset_all(Instant::from_millis(40));
            assert_eq!(
                reclaimed,
                Reclaimed {
                    handles: 0,
                    sockets: 2,
                    bytes: 8192
                }
            );
            assert!(engine.sockets.iter().all(|(_,socket)| matches!(socket, smoltcp::socket::Socket::Tcp(socket) if socket.state()==State::Closed)));
            // Drain the aborts so no socket retains an old reset tuple.
            pump(&mut engine, &mut peer_sockets, 41);
            engine.tick(Instant::from_millis(40) + OPERATION_TIMEOUT);
            assert!(engine.resets.iter().all(Option::is_none));
            engine.next_port = local_port;
            let fresh = pending(engine.handle(
                &destinations,
                HOLDER,
                request(wire::OP_CONNECT, 0),
                &mut [],
                Instant::from_millis(10041),
                &mut context,
            ));
            let slot = engine.find(HOLDER, fresh).unwrap();
            assert_eq!(
                engine
                    .sockets
                    .get::<Socket>(engine.handles[slot])
                    .local_endpoint()
                    .unwrap()
                    .port,
                local_port
            );
            return;
        }
        let peer = peer_sockets.get_mut::<Socket>(peer_handle);
        let mut received = [0; 4096];
        assert_eq!(peer.recv_slice(&mut received).unwrap(), BUFFER_BYTES);
        assert_eq!(&received[..BUFFER_BYTES], &payload[..BUFFER_BYTES]);
        assert_eq!(peer.send_slice(b"external peer bytes").unwrap(), 19);
        peer.close();
        pump(&mut engine, &mut peer_sockets, 20);
        let mut received = [0; 7];
        let first = complete(engine.handle(
            &destinations,
            HOLDER,
            request(wire::OP_RECV, id),
            &mut received,
            Instant::from_millis(20),
            &mut context,
        ));
        assert_eq!(first.transferred, 7);
        assert!(!first.eof);
        assert_eq!(&received, b"externa");
        let mut rest = [0; 32];
        let last = complete(engine.handle(
            &destinations,
            HOLDER,
            request(wire::OP_RECV, id),
            &mut rest,
            Instant::from_millis(20),
            &mut context,
        ));
        assert_eq!(&rest[..last.transferred], b"l peer bytes");
        assert!(last.eof);
        assert_eq!(
            pending(engine.handle(
                &destinations,
                HOLDER,
                request(wire::OP_CLOSE, id),
                &mut [],
                Instant::from_millis(20),
                &mut context
            )),
            id
        );
        pump(&mut engine, &mut peer_sockets, 30);
        assert_eq!(
            engine
                .poll_pending(HOLDER, id, Instant::from_millis(30))
                .unwrap()
                .status,
            Status::Success
        );
        assert_eq!(engine.allocated(), 0);
        assert!(!engine.transmit_drained());
        assert_eq!(
            complete(engine.handle(
                &destinations,
                HOLDER,
                request(wire::OP_RECV, id),
                &mut rest,
                Instant::from_millis(30),
                &mut context
            ))
            .status,
            Status::Denied
        );
    }
}

#[cfg(test)]
#[path = "dns_tests.rs"]
mod dns_integration_tests;

#[cfg(test)]
#[path = "listener_tests.rs"]
mod listener_tests;

#[cfg(test)]
#[path = "options_tests.rs"]
mod options_tests;

#[cfg(test)]
#[path = "two_peer_tests.rs"]
mod two_peer_tests;
