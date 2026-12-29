# Network service

The userspace network service: exact per-holder destination authority over a
smoltcp stack, an external backend on the userspace `virtio-net-driver`'s
`LinkDevice`, a loopback backend without a NIC, bounded TCP streams carried
through application IO0 payload slices, and a bounded HTTP/1.x GET client with
service-owned DNS. It is a consumer of the [I/O substrate](io-substrate.md):
queue, epoch, lease, and reset semantics are that page's; this page owns what
the service adds.

Owners:

- service: `components/services/network-service/src/main.rs`; driver:
  `components/services/virtio-net-driver/src/main.rs`;
- client adapters: `components/lib/src/network_io.rs` (typed synchronous TCP
  over one provisioned ring), `components/lib/src/http.rs` (HTTP/1.x framing,
  transport-independent), `components/lib/src/link_frames.rs`;
- contracts: `contracts/network-service/v1/` (operations, bounds, waiting,
  retry, timeout, cleanup — see its [README](../../contracts/network-service/README.md)),
  `contracts/network-application/v5/`, `contracts/network-destination/v1/`,
  `contracts/network-interface/v1/`, `contracts/link-device/v1/`;
- compositions: `sel4-io-network`, `sel4-io-tcp`, `sel4-io-tcp-impairment`,
  `sel4-io-tcp-listener`, `sel4-io-tcp-options`, `sel4-io-tcp-buffers`,
  `sel4-io-local`, `sel4-io-lifetime`, `sel4-io-service-fault`,
  `sel4-io-driver-reset`, `sel4-http`, `sel4-http-public` under
  `contracts/system-spec/v1/`;
- plan: [`../plans/network-data-plane.md`](../plans/network-data-plane.md).

## Boundary

The current network service enforces exact per-holder destination authority and
bounded socket/listener/DNS-record accounting. Its application-facing contract
names TCP/UDP operations and typed capability results without NIC identity or raw
packet authority.

## External backend and the TCP stream

When generation data declares a network interface, the service attaches a
`LinkDevice`, replenishes receive buffers, and polls a smoltcp interface.
The `sel4-io-tcp` composition connects it to `virtio-net-driver` and supplies a
real bounded TCP client stream through application IO0 payload slices. Its gate
compares 4096 echoed bytes independently at the application and external frame
peer, verifies handshake and FIN closure, refuses an undeclared address/port,
observes a reset from a second declared port, and retains ARP/ICMP and link
reset/release checks.

## Loss, reordering, retransmission and window bounds

Each external socket gets the receive and transmit buffers its holder's row
declares ([Declared socket buffers](#declared-socket-buffers)); the qualified
impairment composition declares 2048 bytes each. smoltcp's out-of-order
assembler holds four disjoint ranges
(`assembler-max-segment-count-4`); a fifth range is dropped and recovered only
by the peer's retransmission. The service states these bounds and its 10 s
operation timeout at attach (`tcp bounds …`) and, at shutdown, the deepest
receive and transmit queues any socket reached (`tcp peaks …`). A peer that
stops acknowledging exhausts the destination's `retryLimit` or the row's
declared idle timeout: the socket is aborted with one reset, the holder's
operations and its close report `timeout`, and the close releases the
connection's reservation (`tcp timeout handles=1 sockets=1 bytes=4096`).

Received frames reach smoltcp in the order the device completed them, however
recycling placed them in receive slots. smoltcp discards a segment whose
acknowledgment another frame has already overtaken, so reordering inside the
service would turn into loss. A notification-enabled client may send with
`FLAG_NONBLOCKING` to observe a full transmit buffer as `would-block` instead
of waiting through it.

The `sel4-io-tcp-impairment` composition qualifies these bounds behind a
scripted frame peer (`scripts/lib/tcp_impairment_peer.py`) that judges each
scenario from the wire: reordering within and one range beyond the assembler
capacity, guest and peer loss with injected duplicate acknowledgments, a
silent peer followed by a fresh exchange on a single-connection destination,
an application stall that closes the receive window, and a peer that opens
with a zero window. Its probe and service use the notification-backed waiting
profile; the polling profile's clock reads would exhaust a finite plane's
root-request watchdog long before the scenarios finish. TIME-WAIT keeps closed
sockets in the fixed four-socket pool for ten seconds, so the probe retries a
connect refused as `exhausted`. The declared values are in the
[plan](../plans/network-data-plane.md#tcp-loss-reordering-retransmission-and-window-bounds).

## Declared TCP options

Every application row, client or listener, declares the TCP options the
service applies to each socket that row opens or accepts: keep-alive interval
(or off), Nagle, the IPv4 hop limit and the idle timeout after which a
connection that hears nothing from its peer, while it has unacknowledged data
or keep-alive on, is aborted. A pooled socket keeps smoltcp's configuration
across connections, so every open applies the whole row together with the
fixed policy: no delayed ACK and Reno, the one congestion controller the
service enables. No request names an option, and an operation code outside
`network-service/v1` is refused as `unsupported`. At activation the service
states each row's options (`tcp options holder=…`), naming a row by its
control binding's stem only when that stem hashes to the row's holder
identity, and its controller (`tcp congestion control=reno`).

The egress guard charges no retry for a keep-alive probe, which repeats one
null byte just below the transmitted edge while nothing is queued. smoltcp
forgets a connection's tuple as it sends the one reset that ends an idle
timeout, so the engine records each connection's tuple at open and attributes
that reset: it is published, and the connection ends with a typed `timeout`.
The `sel4-io-tcp-options` composition qualifies both settings of every option
behind a scripted frame peer (`scripts/lib/tcp_options_peer.py`); the declared
values are in the
[plan](../plans/network-data-plane.md#tcp-socket-options-and-congestion-control).

## Declared socket buffers

Every application row also declares the receive and transmit buffer of each
socket it opens or accepts: a power of two from 2048 to 65536 bytes each, 2048
for a holder without a row. The transmit buffer bounds a connection's
unacknowledged bytes, so it bounds the bytes one round trip can carry. A
receive buffer above 65535 bytes makes the SYN announce window scale shift 1.
Where the generation declares it, the virtio-net driver also signals the
service's own wait Notification on every TX and RX completion, declared as one
`device` wait-set source (`wait-set/v2`). The driver resolves that binding as
its fourth signal binding by slot (`notification:@3+signal`), and the service
registers the source when its wait set declares one. A frame that arrives with no
client request pending is then handled on that wake rather than at the 10 ms idle
timer, and at shutdown the service reports `wait device wakes=N` beside
`wait wakes=`. `sel4-io-tcp-buffers`, `sel4-io-tcp-listener`,
`sel4-io-tcp-options` and `sel4-zenoh-external` declare it.
The external link declares no burst size to smoltcp, which would otherwise
clamp every advertised window to four segments; a burst past the four RX slots
waits in the device queue, and on a lossy link the peer retransmits it.

Each backend's four-socket pool gives every slot the largest receive and
transmit buffer of that backend's rows. A pool at 2048 bytes uses the static
arenas, so a generation whose rows all declare 2048 runs unchanged and holds
no private memory. A larger pool is allocated once at attach from the
service's private memory, and a generation that declares one must give the
`network-service` instance a quota that covers it. smoltcp fixes a socket's
buffers and window scale when it is built, so the engine rebuilds a free pooled
socket over the declared prefix of its slot whenever the next connection's row
declares other sizes. Every connection reserves both of its buffers against its
destination's or listener's byte budget, and a release, reset or timeout
returns exactly those bytes.

At activation the service states each row's sizes
(`tcp buffers holder=… rx_bytes=… tx_bytes=…`) and each backend's pool
(`tcp pool backend=… sockets=4 rx_bytes=… tx_bytes=…`); `tcp bounds` reports
the external pool. Every connection it opens or accepts is reported with its
pool slot (`tcp open holder=… socket=… local_port=… rx_bytes=… tx_bytes=…`).
The `sel4-io-tcp-buffers` composition qualifies a 65536-byte and a 2048-byte
holder behind a scripted frame peer (`scripts/lib/tcp_buffers_peer.py`); the
declared values are in the
[plan](../plans/network-data-plane.md#declared-tcp-socket-buffer-sizes).

## Application authority and listeners

`network-application/v5` declares each application's control/provisioning
bindings, backend, optional readiness/supervision bindings, and separate exact
listener authority. A loopback listener row permits only `127.0.0.1`, a nonzero
port and one declared local client holder, or two; local-peer admission
precedes SYN publication, and localhost alone grants no authority. An
authority-only composition may still omit the interface; its legacy endpoint
results are bookkeeping, not transport.

### A listener that admits two local clients

A row of the admitted-peer kind two-holders (3) names a first holder in
`allowed_peer_identity` and a second in `second_peer_identity`, bytes 286 to
318 of the 320-byte entry. A router uses it to accept a server and a caller on
one port. The second holder is a declared loopback client row. It is not the
listener and not the first holder, and the row has room for two accepted
sockets. The manifest field is `secondAdmittedPeer`, and it needs a first peer.

Version 5 keeps every version 4 field. The two bytes after the second identity
stay zero. A row of any other kind keeps both zero, so a row that admits one
peer or none differs from its version 4 bytes only in the header's version
word. The decoder refuses an object whose version word is 4. The builder
writes the layout from the generated module
`scripts/build/network_application_contract.py`. It refuses a second peer on a
client row, on an external listener or on a row with no first peer. It refuses
a second peer that is the listener, is the first holder, or is not a declared
loopback client row. It refuses a row of two holders with room for one socket.

The network service serves both holders. A connect to the listener's address
and port finds the row when the connecting holder is either named holder, and
any other holder is refused. The listener's accept admits a connection whose
other end belongs to either named holder. A row of one holder behaves as it
did. The service adds no bound of its own: the row's accepted-socket limit and
its byte, timer and queue budgets bound the connections, and a third connection
to a listener that holds two is refused with `Exhausted`. The engine has four
sockets in all, and two connections take all four, so that refusal does not
show the row's limit apart from the socket count.

The host test `two_holder_listener_exam` drives the real engine over a loopback
device and judges these answers. It does not judge the accept-side check on its
own, because a connection reaches it only after the connect lookup admitted its
holder. It does not boot, so the request loop is judged by the network plane
gates.

## External listener

An external listener row names an address the service's declared interface
owns, a nonzero port and one exact remote IPv4 address; the builder, the
decoder and the service each refuse anything else. At attach the service
states the declaration (`tcp listener backend=external …`) and installs an
ingress rule on its `LinkDevice`: TCP to that endpoint from any other source
is dropped before smoltcp sees it, so it is never answered and never takes
the backlog slot, and bare SYNs so dropped are counted. A SYN to an undeclared
port draws smoltcp's reset, which the egress guard withholds. The listener has
one backlog slot; accepted connections, up to the declared limit, use the same
typed handles, readiness and lifetime as loopback ones. An admitted peer's SYN
that finds no armed socket, because the slot is held or the accepted limit is
reached, gets smoltcp's reset; the egress guard publishes that single
`RST|ACK` only for the admitted address at the declared endpoint and counts it.
At shutdown the service reports both counts (`tcp listener refusals
unadmitted=… excess=…`).

Every TCP connection, external or loopback, closes the same way. `OP_SHUTDOWN`
queues a FIN after the bytes already queued and refuses later sends, while
receive continues to EOF. A close with unread receive bytes aborts with one
reset and reports success, meaning local disposal; any other close queues a FIN
after the unsent bytes and completes in TIME-WAIT, or closed once a peer that
closed first acknowledges ours. For each accepted connection the service
reports the unread and unsent bytes at the close request, the terminal state
and the returned reservation (`tcp accepted close …`), and a listener close
reports its live children.

The `sel4-io-tcp-listener` composition qualifies this behind a scripted frame
peer (`scripts/lib/tcp_listener_peer.py`) that opens every listener connection
itself and reads the probe's progress from a control connection; the declared
values are in the
[plan](../plans/network-data-plane.md#external-tcp-listener-and-close-semantics).
The TIME-WAIT quarantine applies here too: the four-socket pool holds the
control connection, closed connections in TIME-WAIT, live children and the
armed listener socket.

The service owns distinct application ring and payload buffers. A nontransferable
control endpoint authorizes provisioning and teardown; a separate transferable
endpoint carries receiver-bound loans, not application commands. The typed
`network_io.rs` adapter preserves partial counts, would-block, EOF and explicit
teardown. External and local backends have separate fixed four-socket pools and
static service-owned RX/TX storage. Limits are authority ceilings, not guarantees
that every declared maximum can be allocated simultaneously; TIME-WAIT retains
pool capacity after handle disposal.

## Local loopback backend

Local TCP uses smoltcp loopback without a NIC. The local QEMU path has observed
connect/listen/accept, 4096/2048-byte bidirectional delivery, EOF, teardown and
coalesced readiness draining. Declared notification profiles use wait sets and
stack deadlines, with a maximum 10 ms idle control deadline for native endpoint
rendezvous. The external polling profile remains supported without readiness
bindings. Blocking send/receive/accept retain validated request descriptors,
not borrowed Rust payload references, for at most four seconds; the readiness
client's five-second bound limits waiting for an absent completion. The local gate has
observed seven authority refusals and a typed four-second receive timeout followed
by successful traffic on the same connection; timeout need not poison a session.

## Lifetime, faults, and reset

The supervised lifetime path has observed a client VM fault after payload
exchange, reclamation of its socket and two session buffers, an actual loopback
RST/reset at the surviving client, and same-boot supervised restart followed by
a fresh exchange and EOF. Handle identity packs a checked service incarnation,
backend and serial; incarnation comes from an explicitly authorized, single-writer
root lifecycle parameter, not a timestamp. It persists across service restarts
within one boot, not across boots. The AArch64 QEMU service-fault profile has also
observed an actual service VM fault with payload work pending, root reclamation,
client faults on revoked mappings, and supervised restart at incarnation 2 with
fresh traffic and EOF. Both restart paths reject raw sends using predecessor
handles and admit fresh identities.

The external driver-reset QEMU profile has observed reset with application receive
work pending, typed `RESET`, socket/session reclamation, and supervised driver,
service and client restart followed by a fresh 4096-byte exchange. Link epochs
come from the root device incarnation: the observed device epochs advanced 1 to 2,
then 2 to 3 on subsequent reset. Reset must consume and settle valid queued IO0
submissions as well as already-admitted requests; leaving a published RX request
outside the admitted table cannot make it disappear. The gate exercises that
queued-RX path, while host tests cover the production settlement helper.

Its controlled external peer acknowledges and withholds echo for the first
1024 bytes, then discards that server session when the restarted client sends a
new SYN with a new initial sequence number. That abandonment is not FIN/RST
closure or transparent TCP continuation. Driver/root markers establish actual
reset and reclamation independently of the peer's fresh-session byte comparison.
Neither this reset path nor the local failure paths qualify physical-device
recovery or ordinary-server interoperability across reset.

## Bounded HTTP client and DNS

The bounded HTTP client uses the same application queues, a launch-supplied URL,
and incremental HTTP/1.x framing. Its exact-name connect path resolves A records
inside the service under separate resolver authority, without turning answers
into numeric client grants. Fresh host-launch entropy is required for DNS query
IDs/source ports. Controlled QEMU networking uses ordinary host TCP/UDP sockets,
not the TCP echo frame peer; public retrieval remains a separate opt-in check.
The network contract owns the precise DNS subset, bounds and authority policy.

## Limits

General application UDP, wildcard or multi-peer external listeners, IPv6, DHCP, multicast,
routers, and broad smoltcp coverage remain unfinished. Neither the loopback
path nor any QEMU profile qualifies a physical NIC; the controlled external
peer's reset behavior is not ordinary-server interoperability across reset.

## Verification

- `just io_network_check` — all six arms: authority, external TCP, local TCP,
  client lifetime, service fault and driver reset; `just io_tcp_check` selects
  the external stream and its host engine tests;
- `just io_local_check` — declared local listen/accept, duplex bytes and readiness;
- `just io_network_lifetime_check` — client death, reclamation and supervised restart;
- `just io_network_service_fault_check` — service VM fault with in-flight local
  application work, mapping revocation and fresh-incarnation recovery;
- `just io_network_driver_reset_check` — external-link reset with pending payload
  work, root-device epoch advance and controlled-peer fresh-session recovery;
- `just io_network_qualification_check` — aggregate network, link, host, contract,
  image-closure and repository quality gates;
- `just io_http_check` — controlled ordinary host-stack HTTP/DNS, independent body
  and packet comparisons, framing/authority refusals and explicit cleanup;
- `just io_http_public_check` — opt-in native public DNS and `example.com` HTTP,
  with no fixed-address substitution or host HTTP client;
- `just io_http_qualification_check` — network regression plus controlled HTTP
  and a fresh public observation; public unavailability is a failure, not a pass;
- `just io_tcp_host_check` — production TCP engine against real host smoltcp peers,
  independent authority/resource limits, partial I/O, retries and close quarantine;
- `just io_tcp_impairment_check` — scripted reordering, loss, a silent peer and
  zero windows in both directions against the declared bounds, judged from the
  wire, after the peer's own host controls;
- `just io_tcp_buffers_check` — a 65536-byte and a 2048-byte holder: the
  transmit in-flight limit, SYN window scale, zero-window point and socket
  reuse judged from the wire, throughput recorded, after the impairment and
  options exams;
- `just io_tcp_listener_check` — one exact external listener: silent and reset
  refusals, half-close both ways, simultaneous close and close with unread or
  unsent bytes, judged from the wire, after the peer's own host controls;
