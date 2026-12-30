# Zenoh Profile 0 transport

The bounded Zenoh subset two ROS 2 demo nodes use to exchange one topic: the
wire codec, a pure session machine, a runtime that carries a session over a byte
stream, and the two node components that run it on `sel4-zenoh`. It is a
userspace consumer of the [network service](network-service.md): the service
carries bytes and parses nothing, and every Zenoh concept lives in these
modules.

Owners:

- wire vocabulary and bounds: `contracts/zenoh-profile/v1/` (generated
  `components/proto/src/zenoh_profile.rs`); the wire records themselves belong
  to eclipse-zenoh wire version `0x09` and are not declared here;
- decoder and `StreamFramerOf`: `components/lib/src/zenoh_profile0.rs`; encoder:
  `zenoh_profile0/encode.rs`; session machine: `zenoh_profile0/session.rs`;
- graph session: `zenoh_profile0/graph.rs`; the graph its liveliness tokens build:
  `components/lib/src/zenoh_rmw_graph.rs`; the link that carries them:
  `components/lib/src/zenoh_rmw_link.rs`; their exam fixtures:
  `contracts/zenoh-rmw-session/v1/`, `contracts/zenoh-rmw-graph/v1/` and, for the samples,
  `contracts/zenoh-rmw-data/v1/`;
- scouting datagrams: `components/lib/src/zenoh_scouting.rs` (see [Scouting](#scouting));
- link-state body of an OAM, the gossip of a stock node: `components/lib/src/zenoh_linkstate.rs` (see [Link-state gossip](#link-state-gossip));
- link configurations: `contracts/zenoh-link-limits/v1/` judges a named configuration, and
  `zenoh_profile0/limits.rs` states the same arithmetic in Rust; FRAGMENT:
  `zenoh_profile0/fragment.rs`; reassembly into storage the component lends:
  `zenoh_profile0/reassembly.rs`; slot tables: `zenoh_profile0/tables.rs`;
- classic CDR for `Counter`: `components/lib/src/ros_cdr.rs`;
- transport runtime: `components/lib/src/zenoh_link.rs`;
- the nodes' shared exchange logic: `components/lib/src/zenoh_node.rs`;
- nodes: `components/applications/ros2-demo-publisher` and
  `components/applications/ros2-demo-subscriber`;
- composition: `contracts/system-spec/v1/systems/sel4-zenoh.zti` (generation 168),
  from which `contracts/generation-manifest/v1/compositions/sel4-zenoh.zti` is
  derived;
- the external variant: `contracts/system-spec/v1/systems/sel4-zenoh-external.zti`
  (generation 169) and the nodes `components/applications/ros2-demo-publisher-external`
  and `ros2-demo-subscriber-external` (see [External listener](#external-listener));
- the demo it serves: [`contracts/rpi5-ros2-demo/v2`](../../contracts/rpi5-ros2-demo/v2/README.md);
- plan and decision: [`../plans/ros2-wire-compatibility.md`](../plans/ros2-wire-compatibility.md),
  [`../decisions/zenoh-profile0-transport.md`](../decisions/zenoh-profile0-transport.md).

## Boundary

Profile 0 admits one static peer link over one TCP connection: the
`INIT`/`OPEN` handshake as connector or listener, reliable `FRAME` batches
carrying `DECLARE_SUBSCRIBER`, `UNDECLARE_SUBSCRIBER` and a `PUSH` with a `Put`
body and the 33-byte `rmw_zenoh` attachment, `KEEP_ALIVE`, and `CLOSE`. A stock
eclipse-zenoh 1.0.0 peer on the plain demo topic is also taken
([decision](../decisions/zenoh-stock-peer.md)): the optional QoS extension on
`INIT_SYN` and, only where it was observed, on `OAM`, on the outer `DECLARE` and on a `PUSH`; an
`OAM` and a `DeclareFinal` after `OPEN`; and one numeric key-expression alias for the
demo key, in the declaring peer's mapping only (a reference in the receiver's mapping
names an alias this side declared, and it declares none, so it is `invalid-keyexpr`); and its
`UndeclareSubscriber`, which names the subscriber by id alone behind the network QoS extension
(`9e 21 08 03 <id>`, [decision](../decisions/zenoh-stock-undeclare.md)). The session removes the
remote subscriber it holds under that id, and an id it does not hold is `unknown-subscriber`; the
full form still matches on id and key, and the bare form without the QoS extension stays
`malformed-message`. Everything else is refused with a class from the closed vocabulary in
`contracts/zenoh-profile/v1`, never tolerated: routers and clients, wildcard key
expressions, other resolutions, unknown extensions and messages. A second alias is
refused as over-bound and an undeclared one as `invalid-keyexpr`.

One wildcard form is taken when the session opts in: `Bounds.wildcards`, which is `false` in
`Bounds::DEMO`, in `Params::from_limits` and in `Params::GRAPH`. With it set, a peer's
`DeclareSubscriber`, and an `UndeclareSubscriber` that names its expression, may carry a canonical key
expression of exact chunks, `*` and `**`. `*` is one chunk, `**` is any number of chunks, none included,
and a chunk that starts with `@` is verbatim, so neither wildcard takes it. The session sends a Put to a
key that a peer subscription includes (`zenoh_profile0/keyexpr.rs`), and refuses a Put to any other key as
`undeclared-key`. Every other wildcard form a peer sends is still `wildcard-keyexpr`: `$*`, a `*` inside a
chunk, a `**` followed by a wildcard chunk, a verbatim chunk beside a wildcard, a wildcard behind an alias,
and a wildcard in the key of a peer's Put, whole or fragmented. This side writes no wildcard. The encoder
refuses a wildcard in this side's own subscription and in its Put as `EncodeError::WildcardKey`.
`SessionError::class` names that error `encode`, and the wildcard exam labels it `wildcard-key`. No component
sets the option, and no composition boots it. Only `just zenoh_wildcard_check` runs it.

A `PUSH` carries the network QoS extension between its key expression and its `Put`, as eclipse-zenoh
1.0.0 writes it. The value is a priority of 0 to 7 in bits 0 to 2, Block congestion control in bit 3
and express in bit 4. The decoder keeps it as `Qos` on `Network::PushPut` and `PushPutAlias`. A
`PUSH` with no extension has the default `Qos`: priority 5, drop, not express. The encoder writes no
extension for the default, and `FrameEncoder::push_put_qos` writes the extension for any other value.
A value over `0x1F` is `malformed-message`, and an extension other than the optional network QoS is
`unsupported-extension`. Congestion control is the one part of the value the link acts on, through
`Link::publish_qos`: with the send slot busy, a Block publication is refused as `SendBusy` and any
other is discarded and counted by `Link::dropped`, and a discarded publication builds no frame, so
the session spends no sequence number. A Put the link could never send, one that needs fragments,
or that the session refuses for its key, attachment or size, or that arrives before the session is
open, is refused with the class `Link::publish` gives it and is not counted, whether the slot is
busy or not. `Link::publish` keeps refusing every publication on a busy
slot. The link keeps a window of send slots, one unless its type says otherwise, so a publication that goes through
`publish_qos` and is discarded is lost and not queued. The `Put` still refuses the extension, and an express message is batched like any
other: the link writes one message in each `FRAME`.

A caller that wants priority to order its sends queues them in a `PriorityQueue` and lends it to
`Link::drain`. The queue is the caller's type, with its own depth, key and payload bounds as const
generics, so `contracts/zenoh-link-limits` does not count it. It holds one ring for each priority. A
full ring discards a Drop publication and counts it in `PriorityQueue::dropped`, and refuses a Block
one as `PushError::QueueFull`. A ring that is full does not stop another priority. `drain` writes one
publication into the send slot and stops: it takes the oldest of the lowest priority number that holds
any, so priority 0 leaves before priority 7 and a priority keeps its queue order. With the slot busy it
writes nothing, is refused as `SendBusy`, and the publication stays queued. A publication refused as
`NotOpen` or `UndeclaredKey` stays queued too, because the handshake or the peer's declaration may still
arrive. A refusal of the handle, `SendAfterClose` or `StaleHandle`, also leaves the queue as it is. Any refusal
of the publication itself takes it off the queue, so it cannot block the ones behind it.

A publication takes its sequence number when it leaves the queue, not when it is queued. A session that
negotiated lanes (`Session::lanes`) then sends it in a `FRAME` of lane (priority, reliable). The header
has no extension for priority 5 and the mandatory transport QoS extension `31 <priority>` for any other,
as `zenoh-codec` 1.0.0 writes it, and each priority counts its own numbers from the one the connector's
`OPEN` announced. A session without lanes sends every `FRAME` on the default lane with one counter,
whatever the priority, and numbers them in the order they leave the queue. `Link::drain` writes reliable
lanes only, and `publish_part` still writes the default lane, so a Put too large for one `FRAME` is sent as
before.

A publication that may be lost goes through `Link::publish_best_effort`, which writes a `FRAME` of lane
(priority, best-effort). The header is the one of the reliable lane with the reliable flag, bit 5, clear, so a
priority other than 5 still carries `31 <priority>`. Each priority has a best-effort send counter of its own,
apart from the reliable counter of the same priority, and each counts from the number the connector's `OPEN`
announced. A best-effort number is spent only when the frame is built. The congestion control is the one of
`publish_qos`: with the send slot busy, a Block publication is refused as `SendBusy` and any other is discarded and
counted by `Link::dropped`, and a discarded publication spends no number. A closed link or a handle of an earlier
generation is refused first, as `SendAfterClose` or `StaleHandle`. Three more refusals do not depend on the slot.
A link that is not open yet is `NotOpen`. An open link whose peer did not offer the QoS unit extension is
`unexpected-message`, because upstream reads a best-effort `FRAME` only on a connection that negotiated it, and the
link does not send the publication on the reliable default lane instead. A Put too large for one `FRAME` is
refused whole, and no best-effort fragment is written, because it would need a run and fragment numbers of its own.
A link that reassembles, built from a heap configuration, refuses it as `needs-fragments`, as `Link::publish` does.
A fixed link refuses it as `over-bound`, and the exam pins the first. `publish_best_effort` writes into the send
window and has no queue.

The link holds up to `W` framed batches for send. `W` is a defaulted const generic of `LinkOf`, so `Link` and every
configuration of `zenoh-link-limits/v1` keep `W = 1`, the one send slot, and write the bytes they write without it.
A frame occupies a slot from the moment the link frames it until the stream has taken its last byte, and each frame
frees its own slot, so frames leave in the order they were framed and a frame holds its sequence number from the
moment it is built. A window of 0 is refused as an invalid configuration. `Link::send_free` reads the free slots.

The send slot is busy when the window is full. At a full window `publish_qos` and `publish_best_effort` follow the
congestion control of the publication, as they do for one slot: a Block publication is refused as `SendBusy`, and any
other is discarded and counted, and spends no number. `publish`, `drain` and `close` return `SendBusy` for every
publication, as they do with one slot busy. `drain` leaves its publication in the `PriorityQueue` and `close` leaves
the link open. The control batches, an `INIT`, an `OPEN`, a `CLOSE`, a keep-alive and a reply to the peer, share the
window and keep the refusals they have: a control call that finds the window full is refused or skipped, the link
remembers nothing about it, and the owner pumps until a slot frees. The link reserves no slot for them.

The window counts what the stream took. It is back-pressure from the stream and not a credit from the peer. Zenoh
1.0.0 has no acknowledgement for a reliable `FRAME`, so a frame leaves the window when the stream has taken its bytes,
which is before the peer read them, and the link reads no peer message as credit and writes none. A peer that reads
slowly is not slowed by the window. A configuration of `zenoh-link-limits/v1` cannot declare a window above 1, which
needs a new version of that contract. [The decision record](../decisions/zenoh-send-window.md) gives the reasons.

Bounds are enforced before any byte is taken. The first release's are the demo
contract's: a 512-byte batch, 129-byte key expression, 33-byte attachment, 12-byte
payload, 64-byte cookie, one subscriber, four outstanding samples and three retries,
and `Link`, `Session` and `decode_batch` still mean exactly that. A link may instead
be built from a named configuration that `contracts/zenoh-link-limits/v1` judges
(batch, key, payload, key and subscriber counts, outstanding samples, stack and heap),
in one of two modes. The arrays of a link and its session equal what the configuration
declares: storage larger or smaller than that is refused at construction as
`InvalidConfig`.

- **fixed**: no heap, every buffer an array sized from the configuration, and a message
  must fit one batch. A Put that does not fit is refused as `over-bound`, and a
  FRAGMENT is refused as `unsupported-message` whatever its form;
- **heap**: the owning component lends the storage a fragmented message is joined into
  (`LinkOf::pump_with`), and a Put larger than a batch is sent and received as reliable
  `FRAGMENT`s. One message is reassembled at a time, a run's first fragment must be the
  session's next expected sequence number, a gap is `fragment-sequence`, a run that
  outlives its declared timeout is `reassembly-timeout`, and the joined message is held
  to what a whole-frame Put is held to. Best-effort fragments and fragments with
  extensions are still refused.

What a link sends is bounded by the smaller of its own batch and the one the peer
announced in its `INIT`. Nothing in these modules allocates.

`limits::LIDAR` is the heap configuration `lidar-publisher` uses. Its batch is 4096
bytes including the stream length, one network-service data operation. It admits a
payload of 512 KiB, so a 494,889-byte PointCloud2 frame crosses as 121 fragments.

`tools/foxglove-bridge/bridge.py` is the host side of that topic. It listens as a stock eclipse-zenoh
peer on `127.0.0.1`, forwards each sample on a frame store's data key unchanged to one channel of a
foxglove-sdk server (`foxglove.sdk.v1`). It subscribes that key in full: no guest sets `Bounds.wildcards`, so
its Profile 0 session still refuses a wildcard key declaration. A sample's log time
is its rmw_zenoh attachment timestamp. Both dependencies are hash-pinned wheels it reinstalls on every
start; it refuses a host with no pin, a pin pip refuses, and an invalid store before it listens.

## Layers

| Layer | What it owns | What it does not own |
| --- | --- | --- |
| Decoder, encoder | Bytes to and from `Message`, under the `Bounds` they are given; every length checked against its bound first; decoded values borrow from the batch | Session state, time, the link |
| Fragment codec, reassembly | Cutting a message into FRAGMENT bodies, reading one, joining a run into lent storage with a deadline measured from its first fragment | The session's sequence number, any clock, any memory of its own |
| Session machine | Handshake, cookie, frame sequence numbers, lease, subscriber and alias tables, delivery, the effective batch; time is an argument | I/O, allocation, any clock capability |
| `Link` over `ByteLink` | One framed batch awaiting send, partial writes, backpressure, the retry limit, reassembly, notices, generation-checked handles | A socket or a capability: the node passes it the connection the generation granted |
| Node exchange (`zenoh_node`) | The publisher and subscriber control flow as steppable state machines, the console lines, the service-reply-to-error mapping, the denied requests | Bindings, the connection, the console: those are the component's |
| Node components | Their bindings, the service connection, the clock and the console, handed to `zenoh_node` through two small traits | Any control flow worth testing |
| Service core (`zenoh_service`) | The grant rows, one ring of samples for each holder, the subscriptions it declares to the peer, and the routing of a publication and of a peer's sample by the rows | A session of its own (the caller lends one on each call), a link, a clock, network authority |

The session keeps slot tables of the sizes its type states (`SessionOf<K, S, B, E>`:
`K` key aliases, `S` subscribers of both sides, keys of up to `B` bytes, and `E`
events one batch can yield; `Session` is the first release's one alias and one
subscriber of each side). A subscriber *this side* declared is delivered to: a
received `PUSH` reaches only its key. A subscriber *the peer* declared is published
to: a `Put` this side sends must name its key. A `FRAME`'s changes to the tables are
journaled and undone if a later message in it is refused, and a frame that changes
more than the journal holds is refused before it changes anything. A publisher therefore learns the subscriber's key from its
declaration before it may publish, and a subscriber never accepts a `Put` for a
key it did not declare. Frames the session sends use the sender key mapping,
as the upstream encoder writes them.

`Params::local` is the number of subscriptions this side may declare, and the table
holds `per_side + local` slots. `Params::DEMO` and `Params::from_limits` set it to 1, so
the first release and every link built from `contracts/zenoh-link-limits/v1` keep one.
A side that declares a subscription beyond `local`, or one under an id it already
holds, is refused as `subscriber-limit`. A `local` below 1, or a table of any other
size, is refused at construction as `InvalidConfig`. Two subscriptions on one key
deliver a `Put` once, and the `Put` is refused as `undeclared-key` once the last
subscription on that key is undeclared. A link configuration cannot yet declare more
than one; that needs a new version of the limits contract.

An open session sends a one-byte `KEEP_ALIVE` (message id 4) every quarter of the
lease this side announced when it has sent nothing else, floored at one millisecond,
and takes the peer's as traffic that renews the lease. Before `OPEN` a `KEEP_ALIVE`
is `unexpected-message` and changes nothing, and it is exactly the one byte: a
trailing byte is `trailing-bytes`. The peer expires a link on the lease announced to it,
so that lease sets the send cadence; the lease the peer announced bounds the silence
tolerated from it. A link quiet for longer than the peer's lease is
closed by `tick` with the expiry reason. The demo exchanges its samples well inside
the 2 s lease. A link whose send window is full runs only the expiry half
(`tick_lease`), so a keep-alive is never framed behind a full window. With a free slot it is framed behind the
batches waiting.

A refused call leaves the session unchanged. The only transitions into
`Closed` are a received `CLOSE`, a local `close()` and lease expiry; a caller
that wants the link gone after a refusal says so.

## rmw_zenoh graph

A ROS 2 node that uses `rmw_zenoh_cpp` declares its graph before it publishes. The graph session
(`zenoh_profile0/graph.rs`) takes those declarations. Its type is `GraphSessionOf<A, D, B>`, and
`Params::GRAPH` configures it. `Params::graph` is `false` in every other constructor. `SessionOf::with_params`
refuses a configuration that sets it. The plain decoder, `Network`, `Event` and
`SessionError` gain no variant, so the stock-peer, undeclare and subscribers exams keep every pinned
refusal.

A graph session takes these. The plain session takes a narrower form of the first two rows and refuses the rest:

- **Declarations.** It takes a subscriber, a queryable and a token, and the withdrawal of each. A subscriber or a
  queryable names its key in full or through an alias, and a token names its key in full. A wildcard key is refused as
  `wildcard-keyexpr`, where a graph session takes one for a subscriber or a queryable. A plain session takes a peer's
  `*` and `**` subscription only with `Bounds.wildcards`, as the first section says. See Queries and Peer tokens.
- **Refused.** The INIT extensions, a `Put` with a timestamp, and an `INTEREST`. A client-role session takes the
  timestamp and the `INTEREST`.

The table gives what the graph session does with each:

| The peer sends | The graph session |
| --- | --- |
| Key aliases | Holds up to `A` aliases of up to `B` bytes. A repeated id or a scope on an alias is `invalid-keyexpr`. `UndeclareKeyExpr` is `unsupported-message`. |
| `DeclareSubscriber`, `DeclareQueryable` and `DeclareToken`, and the undeclaration of a queryable or a token | Records each declaration in a table of `D` slots. An undeclaration of one it does not hold is `unknown-declaration`. `UndeclareSubscriber` is `unsupported-message`. |
| The INIT extensions: a unit extension with id 1, then optionally id 7 with a value of at most 1 | Accepts that chain only. Any other extension, or a mandatory one, is `unsupported-extension`. |
| A `Put` with a timestamp, and the source-info and attachment extensions | Parses it. A Put on the session's own subscription is a `Sample`. Every other push whose key is valid is dropped and counted. |
| An `INTEREST` of mode 1 (current) with options `0x79` over `@ros2_lv/<domain>/**` | Takes it and writes one `FRAME` for it: a `DECLARE` with the interest flag, the interest id and a `DeclareFinal`. |

A subscriber or a queryable may name a wildcard key, as the peer's `@/<zid>/peer/config/**` does. A token
key or the key of a push may not, and is `wildcard-keyexpr`.

The session announces a 512-byte batch in its `INIT_ACK`. It bounds keys at 253 bytes, the longest alias
an rmw_zenoh peer declared. It answers no query and declares no token. A `FRAME` applies whole or not at
all, as in the plain session.

### Samples and the INTEREST

A graph session holds at most one subscription of its own, declared with `send_declare_subscriber`. A Put
that names that key reaches the owner through `on_batch_samples` as a `Sample` with its subscription id,
sequence number, timestamp and payload. The Put must carry the 33-byte attachment. Without a readable
attachment the whole `FRAME` is refused. The session stays open, and the graph link ends on a refusal.
A second subscription is `subscriber-limit`.

`send_put` writes a Put with the sender mapping and the attachment. The peer must have declared a subscriber
on that key. Without one the Put is `undeclared-key`, and a payload over the bound is `over-bound`. A session with the
client role skips the declared-key check, because a router declares no subscriber to a client. The graph session holds the
peer's subscribers in its own table, and the inner session's table holds none. `session.rs` therefore gains a method that
writes the Put after the graph session made that check.

A peer sends one `INTEREST` for `@ros2_lv/<domain>/**` before it sends data. A peer that gets no answer
holds its first publication for about 10 s. The session answers it with a `DeclareFinal` that
carries the interest id and declares no token, queryable or key alias in reply. The answer is written
before the `FRAME` that asked for it is committed, so a `FRAME` whose answer cannot be written is undone.
The answer restarts the keep-alive cadence from the time of that `FRAME`. The session takes one
`INTEREST`. Any other mode, any other options byte, a key that is not `@ros2_lv/<domain>/**` and a second
`INTEREST` are `unsupported-message`. A peer that reconnects opens a new session. In one run, a reconnecting
peer sent no second `INTEREST`.

`zenoh_rmw_graph.rs` reads each `@ros2_lv` token into an `Entity` and holds the live ones in
`Graph<N>`. A token is `@ros2_lv/<domain>/<zid>/<nid>/<id>/<kind>/<enclave>/<namespace>/<node>`, and a
node, publisher, subscription, service server or service client token adds
`/<topic>/<type>/<hash>/<qos>`. A `%` in a name field reads as `/`. An empty field of the QoS
substring is rmw_zenoh's default. The graph refuses the `N + 1`th entity as `graph-full` and never evicts.

The rules are those of `rmw_zenoh_cpp` 0.6.10, with one difference. Upstream reads three things loosely,
and the graph refuses each. A token may not have more or fewer parts than its kind. A number must be
canonical decimal. A Zenoh ID must be 1 to 32 lowercase hexadecimal digits. A graph serves one domain and
refuses another as `wrong-domain`. A key outside `@ros2_lv` is ignored and counted.

`Graph::matched_subscriptions` counts the subscriptions a publisher matches, and `Graph::matched_publishers` counts
the publishers a subscription matches. A pair matches when both name one topic and one type, whatever their QoS. The
type hash, the enclave, the namespace, the node and the Zenoh ID are not compared. This is the rule of `rmw_zenoh_cpp`
0.6.10 `graph_cache.cpp`, which counts every pair that `rmw_qos_profile_check_compatible` does not report as an error.
The check in rmw_zenoh's own `rmw_qos.cpp` never reports an error. It reports a warning for a transient-local publisher
against a volatile subscription, and the warning does not change a count. The stricter ROS 2 rule of `rmw_dds_common`,
which excludes a best-effort publisher from a reliable subscription, is not the rule here. A service server or client is
not counted. `just zenoh_rmw_graph_match_check` judges the counts. No live `ros2` count is judged.

### Graph link

`zenoh_rmw_link.rs` carries a graph session over a `ByteLink`. Its type is
`GraphLinkOf<L, FRAMED, A, D, B, N>`. The parameters are the batch with its stream length, the aliases and
declarations of its session, the longest key, and the entities of its graph.

The plain link matches `Event` exhaustively, so the graph link is a separate type. It reuses the plain
link's `ByteLink`, `PumpReport`, stream framer, encoder and retry limit.

A pump flushes the single send slot and reads whatever chunks the stream gives. It decodes each complete
batch and feeds every token the batch carries into the graph. Then it checks the lease.

The link writes the handshake, a `KEEP_ALIVE` a quarter of its own lease after it last sent, and a `CLOSE`.
It declares nothing and answers no query. It does not deliver a sample, because it drives `on_batch_visit`,
which has no sample callback. A frame the session writes in answer to an `INTEREST` is queued as any other
reply, and no test here holds that.

| Event | What the link does |
| --- | --- |
| A token the graph refuses, or has no room for | Counts it in `refused_tokens` and stays open. |
| A bad length prefix, an unreadable batch, a full buffer with no whole batch or a session refusal | Ends and empties the graph. It queues a `CLOSE` of reason 0 into a free send slot. |
| A receive error, or the end of the stream at a batch boundary | Ends and empties the graph. It queues a `CLOSE` of reason 0 into a free slot, and a stream that takes no byte never writes it. |
| A send that stalls more than `MAX_RETRIES` times in a row, or a send error | Ends as `retry-limit` or a link error and empties the graph. The slot still holds the unsent batch, so no `CLOSE` is queued. |
| The peer's `CLOSE`, a local `close`, or the peer's lease running out | Ends, with that reason or `CLOSE_EXPIRED`, and empties the graph. `close_reason` says which. |

A link that ends has an empty graph: a graph of a session that ended describes nothing. A link whose single
send slot is occupied when it ends writes no `CLOSE`, and the peer finds out by its own lease. The plain
link has the same limit. A plain link with a window of 2 and one free slot writes its held batch and then the
`CLOSE`; with both slots full it writes the two batches and no `CLOSE`. The link never queues the `CLOSE`
after a slot frees.

`zenoh_close_full_check` holds this. It ends a plain link with a window of 1 and of 2, a graph link and a link
with the router role by a stream refusal, a send that stalls past `MAX_RETRIES`, and the peer's lease running
out. It ends each with 0 to W slots held and reads the bytes the stream took. A stall needs a batch to stall
on, so the exam judges it with 1 to W slots held, and only the window of 2 writes a `CLOSE` after a stall. The
reason of the `CLOSE` is 0 after a refusal or a stall and 5 after the lease. The exam judges 23 cases and refuses 135 controls. It asks
for no `CLOSE` after the slot frees, and a link that writes one would fail it. No stock peer ran against
these links, so the exam does not say what a peer does when it reads no `CLOSE`.

## Service core

The service core (`components/lib/src/zenoh_service.rs`) serves one session to several local holders by
the rows of `contracts/zenoh-service-grants/v1`. A row names a holder, one exact key and the rights to
publish and to subscribe, and a key in a request grants nothing. The core is declared with its rows and
the session's parameters. It does not own the session. The caller lends one on each call, and the core
refuses a session declared with other parameters, so its size is its own and stays under the overheads
the contract states.

After the session opens, the core declares one subscription for each distinct subscribe key, numbered
from 1 in the order the keys first appear in the rows. A publication needs a row that grants the holder
the right to publish the key. It reaches every holder with a subscribe row on the key, the publisher
included, and it is written to the peer only if the peer declared a subscriber on the key. Otherwise the
core reports the peer's copy as not subscribed and the local copies still arrive. A refused publication
reaches no ring and writes nothing. A peer's sample reaches every holder with a subscribe row on the
subscription that matched, and `Event::SampleDelivered` names that subscription. A Put for a key no
subscription holds is refused as `undeclared-key`.

Each holder has a ring of fixed slots. A holder that does not take never blocks another. A full ring
keeps its newest samples and counts what it dropped, and the next take reports the count once.

A session that reassembles fragments is served too. A link built from a heap configuration joins a peer's Put
in a heap the owner lends, and reports it as a stored sample that names the subscription that matched and where
it lies in the heap. `Event::SampleStored` and `StoredSample` carry that subscription, and a Put for a key no
subscription holds is refused as `undeclared-key` before any event. The link reuses a heap cell for a later
message once the core has taken the notice, so `Core::drain_notices_with(link, heap, arena)` copies each stored
sample from the heap into the arena cell of every holder with a subscribe row on its subscription, before it
reads the next notice. A stored sample the lent heap does not cover is taken off the link and reaches no holder.
`Core::drain_notices` is the same call with an empty heap, so a link of whole-frame samples is drained as before.
`OverLink::publish` refuses a publication above the whole-frame size as the link's `needs-fragments`, and no ring
changes. `OverLink::publish_large` sends it instead, with the same checks as `publish`. It queues the first fragment
with the link's `publish_part` and keeps the payload in the arena's waiting cell. `settle` takes the link by a shared
reference, so it cannot queue a fragment: `OverLink::advance` queues each later one when the send slot is free, and
settles the publication after the last. `settle` and `advance` both say `Settled::Waiting` until the last fragment has
left the link, and the local copies reach the holders' rings only after it. A link that closes with fragments still to
go makes `advance` refuse as `link-closed`, drops the waiting copies, and frees the core. `Server` still calls
`publish`, so it refuses a payload above the frame and never reaches `publish_large`. Its loop pumps the link and calls
`settle` up to `PUMP_BOUND` times, 8, and `settle` queues no fragment, so a call of `publish_large` followed by that loop
would send the first fragment and no other. A caller needs `advance` in the loop, and a round sends one fragment at most,
so a publication needs at least one round for each of its fragments. The service component does not run `Server`: it builds
a heap link and answers every request with `ServerV2`, which pumps with the heap, calls `publish_large` for a payload above
the frame and `advance` for each later fragment. The four booted compositions declare 12-byte samples, so no boot of them
sends a sample above one frame. Their peer, `zenoh-peer`, declares a subscriber and publishes nothing, so no boot has
shown a Put from the peer, fragmented or not, reach a holder through `drain_notices_with`. `just zenoh_service_receive_check` and `just zenoh_service_send_check` judge the core's paths on the host.

The core holds no payload bytes. A ring slot holds a sample's length and where its cell starts, and the bytes
live in an arena that the caller lends on each call that stores or reads a sample. A cell is as long as the
session's payload bound. `Core::new` builds the core with that length, and `Core::with_cell` refuses another cell
length as `invalid-grants`.
The arena is one cell for each slot of each holder, then one more cell for a publication that waits for the
link, so `Core::arena_bytes` is `(holders * slots + 1) * cell`. An arena shorter than that is refused as
`arena-too-small` before any ring changes, on every call that stores a sample. The size of the core therefore
does not depend on the payload bound: at 4 holders and 6 rows it is 824 bytes at a 12-byte cell and at a 64-byte
cell. A sample taken from a ring is read from the arena with `Sample::payload`, which returns an empty slice for
an arena that does not cover the cell. The server half's take does not check the arena first, so a caller must
lend the length the core asks for.

## Grants path and the service component

The grants reach the service in four steps. A system spec declares them with the keys `zenohGrants` and `zenohGrantsObject`,
at most `maxZenohGrants` of 64 rows. The generation builder encodes them as the resource object `zenoh-grants`, in the
layout of `contracts/zenoh-service-grants-table/v1`. The root reads that object on the label `ZENOH_GRANTS_READ`, 75. The
reader serves 168-byte rows, at most six for one call, from a row cursor, and only to a
[declared reader](runtime-authority.md#declared-table-readers). The builder declares the instance named `zenoh-service`.
The root decides no grant. It copies authenticated bytes. The runtime wrapper `zenoh_grants_read` makes the call.

The same read serves a second record at one cursor value, 4294967295. A system spec declares the service's six limits as
`zenohLimits` on the instance named `zenoh-service`, and the spec refuses them on any other instance. The spec derives the
object `zenoh-limits` from that declaration, so it has no flag. The builder encodes the object in the 48-byte layout of
`contracts/zenoh-service-limits/v1`. A read at that cursor returns the record and no row, so its count is 48 bytes and not
a number of rows. `graph_runtime/services.rs` has its own branch for it, because the row branch would slice a count of
168-byte rows. The caller gate and the record's own checks are the same as for rows, and a record that does not decode is
not served. The service reads the record before the rows and refuses to start when a limit is above what it was built to
hold, or when the ring depth is not equal to it (`Limits::honored_by`). The ring depth is a constant of the core's type, so
a smaller declaration cannot be enforced. Every other limit may be below its ceiling, and the service accepts it. The
service does not yet size its cells from the declaration: `main.rs` builds its ceilings with a sample size of 12 bytes,
the session's payload bound, so a smaller sample size is accepted and not enforced. The builder checks each limit against its bound and does not check the stack against the rows. The service checks the
declared stack against its own, and `zenoh-service-grants/v1` is not a generation input.

The server half (`components/lib/src/zenoh_service_server.rs`) answers the client protocol of
`contracts/zenoh-service-client/v1`. It takes one request, the payload that travelled with it and the time, and returns the
completion the client checks. It makes no runtime call, so a host test drives it. A request must be exactly 32 bytes. It
names a grant row by an index below the holder's own row count and never a key. The holder is the one whose endpoint the
request arrived on. A refused request changes no ring and writes nothing to the peer. A publication pumps the link and settles
up to eight times, and a link that has not flushed by then is reported as closed.

The component (`components/services/zenoh-service`) reads its grants, attaches to the network service and opens the link. It
lends each holder a ring and a data page as shared-buffer loans, and serves them with the server half. A detach or an abort counts
only when the server accepted it. A holder whose buffers could not be created is put back to having no session. The service
ends when every holder the grants name has detached, died or expired. It then closes the link, gives the link bounded pumps to flush
its CLOSE, and closes its connection through the network service.

`zenoh_service_server_roster.rs` holds where each holder stands: idle, attached, detached, dead or expired. A holder settles once.
The component resolves a supervision binding for each holder and polls it, as `network-service` does for a client. When the root
reports a holder's task dead, the service closes that holder's session and calls `Server::lose`. The server then refuses that
holder every later request and attach. A holder that has not detached 30000 ms after the service read its clock base expires the
same way. The other holders, the link and the session stay up. The wait includes the time the service spends in `connect`, which
it bounds at 20000 ms. A holder with no supervision binding is bounded by the wait alone.

The service keeps each holder's endpoints for the rest of the run. The service still reads the control endpoint of a holder that
settled. The server answers each of its requests as denied, so its call does not block. The loop ends once every holder has
settled. After that no settled holder gets an answer, so the denial holds only while the service still runs.

The service prints one line for a publication, a taken sample and a publication refused for a row the holder may not publish.
`exchange_line` in the server half builds them from the request and the answer, and a host test drives it. The booted exchange is
judged on these lines.

The composition `sel4-zenoh-service` (generation 171) runs the service, a peer, and two holders named `alpha` and `beta`. The
peer listens on 127.0.0.1:7447 over the network service's loopback backend. It declares one subscriber on the exchange key once
its session is open and its send slot is free. It prints one line for each sample it receives. A publication therefore
reaches the holders and the peer. `alpha` may publish the key and `beta` may subscribe to it. `beta` then asks to publish and is refused.
The grants-table contract and encoder are release inputs of every closure, so a change to either changes each closure identity.

What is shown under QEMU: one boot of this composition. In it `alpha` published four samples and `beta` was delivered all four.
The peer received all four once. The service refused `beta`'s publish, and every instance exited with status 0.
`just zenoh_service_peer_check` judges the peer's lines beside the service's.

The composition `sel4-zenoh-service-four` (generation 174) runs the service, the peer and four holders. `alpha` may publish the
exchange key. `beta` holds one row and subscribes to it. `gamma` and `delta` each hold two rows: the command key as row 0 and the
exchange key as row 1. A delivery to `gamma` or `delta` therefore names row 1, and the booted judge resolves that row against the
grants of the composition. The peer declares one subscriber. Its session takes up to three subscriptions from the service,
because the service declares one subscription for each distinct subscribe key. The system spec pins the provision
endpoints of `delta` and `gamma` at slots 28 and 27 of the service. A boot without those pins refused the loan to `delta`. The
cause is not isolated. In one boot of this composition `alpha` published four samples, each reached three holders, and the peer
received each once. The service refused `beta`'s publish once, and every instance exited with status 0.
`just zenoh_service_four_check` judges it.

The service measures its own stack on seL4. `main` fills the runtime's stack with `0xa5`, from 512 bytes below its frame down
to 61440 bytes below the top. At exit the service reads the lowest byte the run changed and prints
`[zenoh-service] stack used=<n> span=61440 above=<a> declared=65536`. `used` counts from the top of the stack, so it includes
the frame of `main`. `above` is the part the fill does not cover. The top is the value of `__sel4_runtime_common__stack_bottom`,
because the entry code loads that value into the stack pointer. A first prototype took the address of the symbol and faulted.
In one boot of `sel4-zenoh-service-four` the line read `used=20176`, against the 32768 the service declared then. Three boots of an
earlier build read 19840. In one boot at the declared 49152 the line read `used=22368`. In one boot of `sel4-zenoh-service-four` at the declared 65536, with the heap link and `ServerV2`, it read `used=34448`, and `just zenoh_stack_compositions_check` read the same figure in `sel4-zenoh-service` and `sel4-zenoh-service-fault`. Those compositions declare 12-byte samples, so no boot of them moved a large one. `just zenoh_stack_boot_check` judges the line: `used` must exceed `above` and must not exceed the declared stack. The
judge does not pin the number. The image builds in release with `opt-level = "s"`, so the figure is not the host test's figure.
The service prints the line in every composition that runs it. `just zenoh_stack_compositions_check` boots
`sel4-zenoh-service` and `sel4-zenoh-service-fault` and judges the line in each. It requires the line to be the last line of the
service and requires each transcript to pass the judge of its composition as well. In one boot of each of those two compositions
on an earlier base the line read `used=20176`. The run of the recipe on a later base read `used=21312` in both. The base moved
between the runs, so the two figures are not comparable. The judge does not pin the number.

The composition `sel4-zenoh-service-fault` (generation 175) runs a holder that faults. A supervision handle must come from the
instance that owns the holder, and `root` is not an instance a binding can name. A component `zenoh-supervisor` therefore owns
the service, the peer, the network service and three holders: `alpha`, `beta` and `victim`. It derives a handle for `victim` and
passes it to the service at spawn, where the generation declares it as the minted binding `victim-supervision`. `victim`
attaches and writes through a null pointer. The supervisor reads the fault, and then spawns `alpha`. The service prints
`holder reclaimed holder=victim cause=dead`. In three boots of this composition `alpha` then published four samples. Each reached
2 holders, because the core counts rows and not sessions, so the dead holder's row stays in the reach. `beta` was delivered all
four, the peer received each once, and `beta` was refused once. Every survivor exited with status 0. The supervisor's line came
before the service's line in each boot, and the judge requires that order. `just zenoh_service_fault_check` judges it.

The composition `sel4-zenoh-service-hostile` (generation 179) runs a holder that breaks the protocol. A component
`zenoh-hostile-supervisor` owns the service, the peer, the network service and three holders: `alpha`, `beta` and `mallory`. It
declares no supervision binding, because no holder dies. The supervisor spawns `mallory` before `alpha` and waits for its exit.
`beta` has not settled while `mallory` runs, so the service still reads `mallory`'s endpoint. `mallory` attaches with one row and
takes four steps. It sends 31 bytes on its control endpoint, and the service answers the status -1, a denial. It writes a ring
slot with the magic 0 and the right epoch, and the service completes it with the status 4, malformed. It detaches and is
answered 0, and the service prints the detach. It sends an attach, and the service answers -1, because the session has ended.
The service prints no reclaim, and `mallory` exits with the status 0. `alpha` then attaches and publishes four samples. Each
reaches 2 holders, as in the faulting composition, and `beta` is delivered all four. `just zenoh_service_hostile_check` judges
it. In four boots on four heads of the branch the four statuses were the same.

The last request is an attach, not a publish. The control endpoint answers a publish as unsupported in every state, so a publish
would not show a settled holder. The ring slot was written by hand into the mapped ring, with the adapter kept alive and never
used. The service did not mark its driver dead, and it answered the slot.

The root and the service print what they release when `victim` is reclaimed. The root records the termination of the task
with the cause `fault`. It prints `holder reclaimed task=<n> charges=2 actions=2` once and `quota released` once. The charge is the
victim's own two mappings, of the loans the service lent it for its ring and its data page. The root charges a loan to its lender, so
the service's loans are not in that count. The service made two buffers for the victim, and after its own reclaim line it made the
buffers of `alpha` in the same two slots. That reuse shows the service freed the victim's ring and data page. The service's revoke
of the victim's loans is refused with the class `absent`. No root line names those loans, so the cause is not shown.
`just zenoh_reclaim_release_check` judges these lines. It reads each task from the root's `quota` line. It matches a buffer to its
loan by order, because the root numbers buffers and loans from two counters. In two boots the lines were identical in order, and
the recipe passed on two later heads. The judge does not show that the root freed the memory behind the buffers or that it
removed the service's own loans. It does not read the root's memory census,
because no line states what the census counts.

What is shown on the host only: a host test of the server half runs a second server, core and link after the first run ended.
It also sends 28 malformed requests and stalls the link. A second run repeats the first. A malformed request changes no ring,
session or stream byte. A publication that the stream does not take is answered `link-closed`. A stream that takes one byte in
two offers leaves the link open after 16 refused offers. The holder is told the publication failed, although the frame stays
queued. No test shows whether a later pump delivers it. A host test of the roster replays
eight scripted scenarios of a holder that dies, never attaches or never detaches. A host test measures the stack. At the built
size of 4 holders and 6 rows, with the heap link, `ServerV2`, and samples of 8176 bytes, the need is 50152 bytes: frames of 15822
bytes and a depth of 34330. The sample size does not change it, because the arena, the heap and the stages are statics of the
component, and the stated size of 64-byte samples measures the same. The figure leaves out the 4096-byte copy of the data page
that `drive` holds in `holders.rs`, which the host test does not run; with it the need is 54248 bytes by arithmetic.
The declared stack is 65536 bytes, which is what the runtime reserves. The measured depth of the call path varies by tens of bytes between runs, and the judge
bounds it and does not pin it. The measurement is a debug build on x86_64 and covers the frames of the core, the link, the
server and the arrays of `main`.

A holder that faults another way is reclaimed the same way. One boot of `sel4-zenoh-service-fault` ran with `victim` changed to
execute an undefined instruction in place of the null write. The root reported `kind=UserException`, where a null write is
`kind=VirtualMemory`. It then printed `terminated cause=fault` and `holder reclaimed task=4 charges=2 actions=2`. The supervisor read
the fault, and the service printed `holder reclaimed holder=victim cause=dead`. seL4 printed no `Caught` line for either kind, so
the arm's failure markers did not change. The service learns of a death through its supervision handle and never reads the kind.
That boot ran on a working tree with the change and was not committed, so no recipe grades it. The composition keeps its null write.

What is not shown: a second boot, a boot with more than four holders, or a stalled
link under QEMU. A malformed request from a holder component is shown by one composition, `sel4-zenoh-service-hostile`, with four statuses. No boot has a holder that faults during an exchange, because the supervisor spawns `alpha` after it has read the
fault. No graded boot has a fault of another kind than a null write, and no boot of any kind has an unknown syscall or a
capability fault. The release of the memory behind a reclaimed holder's
buffers is not graded. The stack depth on seL4 is measured in one run of each of three compositions, with
four samples each. A fault during an exchange, a stalled link or more rows can need more. A run that overflows the stack prints no line. The host test
does not cover the network attachment, `holders::serve` or `holders::drive`. The seL4 line counts them, in those runs.

Known limits of the component:

- It is built for the holder and row counts of its manifest. The closure builder reads `holders` from the `zenohLimits` of the `zenoh-service` instance and counts the `zenohGrants`. `main.rs` reads both as `HOLDERS` and `ROWS`. A build with no count uses four holders and six rows. It refuses a table above its built counts, and it serves a table below them.
- The service declares a stack of 65536 bytes, and no check bounds a count by it. A host measure put the need at 58978 bytes for 16 holders and 24 rows. It put the need at 70714 bytes for 32 holders and 48 rows.
- A settled holder gets no answer once every holder has settled, because the service returns when the roster is done.
  One boot shows a settled holder sending while another holder is still attached: `mallory` detaches, sends an attach, and is
  refused. No boot shows a settled holder sending after the service has returned.
- A configuration judged by `contracts/zenoh-link-limits/v1` cannot declare more than one local subscription. Version 3 of
  that contract adds `localSubscriptions` beside `maxRuns`. The component opens its link with `SERVICE`, a constant of
  `zenoh_link_limits_v3` that the contract's decoder accepts. The configuration declares 2 keys, 2 subscribers of the peer
  and 3 local subscriptions. It is a heap configuration of one run: a batch of 2048 bytes, samples of up to 8176 bytes, a
  reassembly timeout of 5000 ms, a heap of 75123 bytes, and a stack of 65536 bytes. The service announces that batch in its
  INIT. Its link type declares 2 aliases and copies no payload into a notice. The arena, the heap and one stage for each holder
  are `static mut` arrays of the component, sized at build, and `holders.rs` answers every request with `ServerV2`. The
  service builds for samples of 8176 bytes whatever sample size the generation declares: it honors a smaller declaration and
  does not size its cells from it. No boot has moved a sample above 12 bytes through it. No component reads a version 3 record file, and `zenoh-peer`, `zenoh-rmw-peer` and `lidar-publisher`
  keep their own `Params`.
- A publisher receives its own publications, and a holder cannot exclude them. Lazy declaration and reliable delivery with
  credits are not implemented. [The decision record](../decisions/zenoh-service.md) gives the reasons.

## Link behaviour

- `Link::pump` flushes the pending send, reads, decodes and replies, then checks
  the lease. A send that accepts nothing counts as a stall; more than
  `MAX_RETRIES` consecutive stalls end the link with `RetryLimit`, and any
  progress resets the count.
- Reassembly takes a length prefix as soon as both bytes arrive, so a zero or
  oversized prefix is refused before its body. A received batch is never dropped:
  while the send slot or the notice queue is full the batch stays in the
  framer, and a full buffer with no complete batch is `ReceiveQueueFull`.
- A heap link takes its storage on every `pump_with`, cut into cells of one message
  each. A sample, whole or fragmented, stays in its cell until its notice is taken, so
  a batch waits until the queue has room for every notice it can raise and, for each
  sample, a free cell. `LinkOf` sizes its buffers and notice queue from its type; a Put
  larger than one frame is sent a fragment per `publish_part`, resuming where the last
  call left off.
- A pass that raised notices ends there, so `last_received_batch` names the batch
  behind the notices the owner is about to take; `last_sent_batch` names the
  batch most recently queued. Nodes print both as evidence.
- A `LinkHandle` carries the generation of the link that issued it. A restart
  builds a new link under the next generation, and an operation through an old
  handle is `StaleHandle`.

## Node exchange

The nodes are thin. Everything that decides what a node does lives in
`components/lib/src/zenoh_node.rs`, which builds on the host: `Publisher` and
`Subscriber` are steppable state machines over a `Link`, and a component supplies
only a `Host` (clock, yield, console) and a `Connection` (non-blocking send and
receive on one service connection). The host tests run the real publisher and
subscriber against each other over a scripted stream, so the order a node acts in
and every line it prints are judged without QEMU.

`Line` collects a console line in a fixed buffer and emits it by a single write. A
line that does not fit is refused whole and never truncated, so a clipped hex line
cannot reach the judge. The demo's frames are 184 bytes (368 hex digits); a full
512-byte batch would clip and is refused.

## Node authority

`sel4-zenoh` contains `init`, `network-service` and the two nodes over the
loopback backend. The publisher holds one destination, exact IPv4 TCP to
`127.0.0.1:7447` with `connect`, `send` and `recv` and no listener or DNS
authority. The subscriber is the one loopback listener on that endpoint with
`listen`, `send` and `recv`, admitting exactly the publisher's holder. Each
node attempts requests it was not granted, checks that each reply is a denial
(status `denied`, nothing moved, no capability), and only then reports it by name.
The publisher attempts an undeclared host, a port the endpoint does not name, a
listen, and a *scouting* request: a well-formed UDP connect to Zenoh's multicast
scouting group, which no destination row names. The subscriber attempts a connect.
The Profile 0 session has no scouting message, and no node links the [scouting codec](#scouting). The denial is the
service refusing the request, not a codec. A refusal of a malformed request would prove nothing about authority.
Each console line is written in one `debug_write`, because the two nodes run
concurrently and a line built from several writes can be interleaved.

## External listener

`sel4-zenoh-external` (generation 169) is the same demo with the publisher dialling a
stock `eclipse-zenoh` 1.0.0 listener on the host through a virtio NIC, so a packet
leaves the VM and can be captured. It contains `init`, `network-service`,
`virtio-net-driver`, `ros2-demo-publisher` and `ros2-demo-subscriber` and one network
interface (`10.0.2.15/24`, gateway `10.0.2.2`, MAC `52:54:00:53:4c:01`). The publisher
holds one destination, exact IPv4 TCP to `10.0.2.2:17447` with `connect`, `send` and
`recv`, and is a rightless client on the `external` backend. The subscriber holds no
network authority and its executable exits at once.

The instance names stay `ros2-demo-publisher` and `ros2-demo-subscriber`, which the exam
pins; only their `executable` differs (`ros2-demo-publisher-external`,
`ros2-demo-subscriber-external`). The publisher reuses `zenoh_node` and `zenoh_link`
unchanged; the subscriber links only `slime-rt` and exits at once, so no Zenoh code runs
on its side. The publisher's endpoint is a compile-time constant; the network service enforces the real
destination row, so a wrong constant is refused there and grants nothing. The publisher
still sends its four refused requests. The scouting probe, a UDP connect, is refused by
the external backend as `unsupported` and not `denied`, because its TCP-only engine
checks the transport before the destination table; the publisher accepts that reply for
that probe only and prints the same `denial class=scouting` line.

`just zenoh_external_check` judges one run from three witnesses held against each other:
the derived composition, a QEMU `filter-dump` capture at the virtio-net device (one TCP
connection to `10.0.2.2:17447`, ARP only besides it), and the record the stock listener
wrote of what its own subscriber delivered. The guest's batches are held to
`scripts/lib/zenoh_wire.py`. The listener is a hash-pinned wheel from a registry, so the
recipe is explicit and in no aggregate. See the
[decision](../decisions/zenoh-external-listener.md).

## rmw_zenoh node and native peer

Two components exercise the graph link and the data path in one composition, `sel4-zenoh-rmw`. The
composition holds the network service, the node and the peer. It has no Zenoh service, grants table or limits.

| Component | Link | Role |
| --- | --- | --- |
| `zenoh-rmw-node` | Graph link, 512-byte batch | Listens on 127.0.0.1:7447, declares one subscription and publishes four Puts. |
| `zenoh-rmw-peer` | Plain Profile 0 link | Dials the node, declares one subscription and publishes four Puts. |

Both links are built for a key of at most 253 bytes and a payload of at most 32 bytes. The chatter key is 110 bytes, and a sample is at most 22 bytes.
The graph session answers an `rmw_zenoh` peer's one `INTEREST` with a `DeclareFinal`, because that peer waits about 10 seconds without it.
The native peer is a plain link and sends no `INTEREST`, so this boot does not perform that answer.

Each component prints `published sequence=N` and `received sequence=N` for N from 1 to 4. The node
closes the session after it has published 4 and received 4. One side's close ends the session for both, and the node's link
empties its sample queue when the peer closes. The peer does not close.

The two components are separate tasks. A component's publications and receptions have no fixed order, and the boot gate
holds no order between the two components' lines. `scripts/lib/zenoh_rmw_arm.py` judges each component's lines against its own order only.

Known limits:

- `check-sel4-boot-layout.py` freezes init's table for this composition, and the table is empty (0 slots).
  The layout block lists init's own slots only, so it does not freeze the components' grant slots.
- The node drops samples that arrive in the same pump as a peer `CLOSE`. The boot closes after four of each, so it does not reach that case.
- No live `rmw_zenoh` peer runs in this composition. The exchange is between two Slime components over loopback.

## Client role

A Profile 0 session announces itself as a peer. `rmw_zenohd` answers a peer's `INIT_SYN` as a router, and a session
with no client role refuses that answer as `unsupported-whatami`. A connector takes the client role with
`SessionOf::with_client_role`, and a plain link takes it with `LinkOf::with_client_role`. `Params` and `Config` do not
carry it.

| Side | With no client role | With the client role |
| --- | --- | --- |
| `INIT_SYN` it writes | `whatami` 1 | `whatami` 2, and no other byte differs |
| `INIT_ACK` it takes | `whatami` 1 | `whatami` 0 only |
| `INIT_ACK` it refuses | `whatami` 0 and 2 | `whatami` 1 and 2 |

A refused `INIT_ACK` leaves the connector awaiting its `INIT_ACK`. A listener, and a connector that has written its
`INIT_SYN`, get `invalid-config` when they ask for the role.

A Put that `rmw_zenoh_cpp` publishes carries a timestamp, and a router forwards it unchanged. The `PUT` header carries
the timestamp flag, and a 64-bit time and an ID of 1 to 16 bytes follow it, before the attachment extension. Zenoh drops the
trailing zero bytes of an ID, so about one ID in 256 is shorter than 16 bytes.

| Decoder | A `PUT` with the timestamp flag |
| --- | --- |
| Plain, with no client role | refused as `unsupported-message` |
| Plain, with the client role | taken with an ID of 1 to 16 bytes; an ID of 0 or of 17 bytes is `malformed-message` |
| Fragment | refused as `unsupported-message` |
| Graph | taken, as it always was |

Every session refuses the encoding flag. The client decoder reads the time and the ID and delivers neither. A sample keeps
the source timestamp of its attachment.

The time is a 64-bit unsigned integer in the form `zenoh-codec` 1.0.0 writes. It takes at most 9 bytes, and the ninth byte
carries 8 bits. Below 2^63 this equals the standard LEB128. The client decoder, the graph decoder and `history_response` use
this form. The decoders end the integer at the ninth byte and look for no tenth. A ninth byte of zero and a padded integer are
`leb128-noncanonical`, although the real reader takes both. The standard 10-byte form of 2^64-1 is refused, because its tenth byte
reads as the length of the ID. Before this form a time of 2^63 or more was `leb128-overflow`, and the writer wrote 10 bytes
for it.

`scripts/lib/zenoh_rmw_leb64_exam.py` judges this form. The Rust test `zenoh_profile0::leb64_tests::the_leb64_exam` writes a
reply stamped with each of nine values and reads a forwarded Put stamped with each, through both decoders. The bytes are those
the real codec wrote, held in `scripts/lib/zenoh_rmw_leb64_data.py`. The exam judges 27 cases and 8 refusals, and refuses 105
corrupted records. The decoders drop the time, so the exam judges where the integer ends and not its value. A stock peer did not
run in it.

`scripts/lib/zenoh_rmw_router.py` holds two handshakes that `rmw_zenohd` 0.6.10-r1 wrote to a client on one host.
Each is a 72-byte `INIT_ACK` of `whatami` 0 with a 49-byte cookie, then an `OPEN_ACK` of a 60 s lease. The session role
is judged against those two captures by `scripts/lib/zenoh_rmw_client_exam.py`.

`scripts/lib/zenoh_rmw_router_data.py` holds two further runs of the same router with a `demo_nodes_cpp` talker. Each
has the handshake and the first four forwarded frames. The frames' own sequence numbers are consecutive, and the first
equals the `OPEN_ACK`'s. The attachments carry the samples' sequence numbers 3 to 6. In both runs the timestamp's ID is not the router's ZID. Its time is
within 1 µs of the attachment's source timestamp, so the publisher stamped it.

`scripts/lib/zenoh_rmw_router_link_exam.py` judges a client-role link against those runs. The link writes the client
`INIT_SYN`, the `OPEN_SYN` that echoes the router's cookie, and the subscription on the chatter key. It delivers the four
samples whole, one byte at a time and all at once.

A router declares no subscription to a client. A session with no client role refuses a Put on a key its peer did not
declare, as `undeclared-key`. A session with the client role writes a whole Put on any key that validates. It still
validates the key, the attachment and the payload, and the other session errors apply.

| Put | A session with no client role | A session with the client role |
| --- | --- | --- |
| Whole, on a key the peer declared | written | written |
| Whole, on a key the peer did not declare | refused as `undeclared-key` | written |
| In fragments, on a key the peer did not declare, in a session that fragments | refused as `undeclared-key` | refused as `undeclared-key` |

The Put the link writes is the peer form: the sender mapping, the `PUT` header with the attachment extension, and no
timestamp. `scripts/lib/zenoh_rmw_client_put_exam.py` judges a client-role link through the two handshakes of
`zenoh_rmw_router_data`, fed whole, one byte at a time and all at once. The link publishes four Puts on the chatter key,
and the exam compares each with the bytes `scripts/lib/zenoh_wire.py` writes. The router is not in that exam.

A key is `<domain>/<name>/<type>/<hash>`: the name without its leading slash, the DDS type name with a trailing underscore,
and the type hash. `scripts/lib/zenoh_rmw_topics_exam.py` judges three rounds of four Puts, one on each topic below. Each
payload is classic CDR little-endian: a 4-byte header and the value.

| Topic | Type | Key after the domain | Payload bytes |
| --- | --- | --- | --- |
| `/counter` | `std_msgs/Int32` | `counter/std_msgs::msg::dds_::Int32_/<hash>` | 8 |
| `/ratio` | `std_msgs/Float64` | `ratio/std_msgs::msg::dds_::Float64_/<hash>` | 12 |
| `/flag` | `std_msgs/Bool` | `flag/std_msgs::msg::dds_::Bool_/<hash>` | 5 |
| `/robot/chatter` | `std_msgs/String` | `robot/chatter/std_msgs::msg::dds_::String_/<hash>` | 16 for `typed 0`: 4, a 4-byte length and the text |

A namespaced topic keeps its slashes in a data key. It writes them as `%` only in a token key. A key is at most 129 bytes, the
first release's `MAX_KEY_BYTES`. The link refuses a key over it as `encode`, and the exam judges the line the test prints.

Each publisher numbers its own messages. The Puts on one topic carry the attachment sequence numbers 1, 2 and 3. The link
copies the attachment the caller builds, so no library code numbers a message, and the exam judges the numbers the test passes
in. A probe numbered every Put from one counter, and `ros2 topic echo` printed `A message was lost!!!` on each topic, because it
saw `/counter` numbered 1, 5 and 9. The exam refuses that as a corrupted record. It judges 25 cases and refuses 85 corrupted
records. No router runs in it.

A probe with a throwaway edit of the Rust link published on these four topics through a live `rmw_zenohd`. One `ros2 topic echo`
for each topic printed every value in order. The edit is not in the repository, and no checked-in run shows it. A payload over
32 bytes was not probed.

The live run, `zenoh_rmw_live_check`, is the first run of this link against a router. The checker starts `rmw_zenohd` and a
`demo_nodes_cpp` node for each of two directions and runs `verification/zenoh-live` against them. The program is a host
binary built from the library, outside the root workspace. It prints only `live` lines. The checker reads the listener's
own log and adds the `ros` lines, and it fails the run on any program line of another kind.

| Direction | ROS node | What the link did | What shows it |
| --- | --- | --- | --- |
| Inbound | `talker` | Subscribed on the chatter key and delivered at least 4 samples | The program's `sample` lines. Each carries a sequence number that agrees with its `Hello World: N` string, and the numbers rise by one |
| Outbound | `listener` | Wrote 6 Puts on the chatter key, 0.5 s apart | The listener's own `I heard: [Hello Slime N]` lines, read by the checker |

`scripts/lib/zenoh_rmw_live_exam.py` judges the transcript and refuses 38 corrupted ones. The controls show that a bad
transcript is refused. They do not show that a router ran.

A client-role link also writes liveliness tokens. `ros2 node list` and `ros2 topic list` build their graph from tokens under
`@ros2_lv`. A link that writes none is invisible to them, although a ROS node still hears its Puts.
`LinkOf::declare_token` declares a token by id and key, and `LinkOf::withdraw_token` withdraws one by id. A session with no
client role refuses both as `invalid-config`.

| Call | What the link writes | What the session holds |
| --- | --- | --- |
| Declare token `id` under `key` | A `DECLARE` with a named token, the sender mapping, the id, the global scope and the key in full | The id, up to 6 at once |
| Withdraw token `id` | A `DECLARE` with an `UNDECLARE_TOKEN`, the id and the extension `5f 02 00 00` | The other ids stay |
| Close | A `CLOSE` and nothing for the tokens | None |

A repeated id and a seventh token are refused as `token-limit`, and a withdrawal of an id never declared as `unknown-token`.
The key is written in full and with no QoS wrapper. A real `rmw_zenoh_cpp` peer declares a key alias first and wraps each declaration, and the plain
link has no alias writer.

`scripts/lib/zenoh_rmw_token_exam.py` judges a client-role link through the two handshakes of `zenoh_rmw_router_data`, fed
whole, one byte at a time and all at once. The link declares the node token and the publisher token of `slime_node`, withdraws
the publisher token and closes. The exam compares every byte with `zenoh_rmw_graph.build_token` and `zenoh_rmw_wire`. The `held`
line prints the tokens the link holds after the withdrawal, which is the node token alone. The Rust test reads it from the
link. The judge refuses 87 corrupted records, and the router is not in the exam.

The link writes a token of any entity kind, because the call takes the key. `scripts/lib/zenoh_rmw_entity_exam.py` judges five
tokens of one node `slime_node`: the node, a publisher, a subscription, a service server and a service client.

| Entity | Kind in the key | Topic or service | QoS substring |
| --- | --- | --- | --- |
| Node | `NN` | None | None |
| Publisher | `MP` | `/chatter` | `::,:,:,:,,` |
| Subscription | `MS` | `/chatter` | `::,10:,:,:,,`, a history depth of 10 |
| Service server | `SS` | `/add_two_ints` | `::,:,:,:,,` |
| Service client | `SC` | `/add_two_ints` | `::,:,:,:,,` |

The exam withdraws the subscription token and closes. The `held` line prints the other four tokens, read from the link. The
Rust test asserts that the cap is 6. It also asserts that a declaration refused for a busy send slot holds no token and
spends no sequence number. The exam judges 33 cases and refuses 99 corrupted records. No router runs in it.

A probe with a throwaway edit of the Rust link declared the subscription, service server and service client tokens through a
live `rmw_zenohd`. `ros2 topic info /chatter -v` listed one subscription with a depth of 10. `ros2 node info /slime_node`
listed the service on both sides. This ROS install has no `ros2 service` command. The edit is not in the repository, and
no checked-in run shows it.

A node has a node id and a namespace in its key. `scripts/lib/zenoh_rmw_nodes_exam.py` judges a second node, `other_node`,
with node id 1 and the namespace `/robot`. The key writes the namespace as `%robot` and a topic in it as `%robot%chatter`.

| Token | Wire id | Node id | Entity id | Key after the session id |
| --- | --- | --- | --- | --- |
| Node `slime_node` | 10 | 0 | 0 | `0/0/NN/%/%/slime_node` |
| Publisher in it | 11 | 0 | 1 | `0/1/MP/%/%/slime_node/%chatter/...` |
| Node `other_node` | 20 | 1 | 1 | `1/1/NN/%/%robot/other_node` |
| Publisher in it | 21 | 1 | 2 | `1/2/MP/%/%robot/other_node/%robot%chatter/...` |

The link withdraws a token by its wire id. It does not read the entity id in a key, and it cannot tell the two numbers apart.
The first node's publisher and the second node's node both have entity id 1, so a withdrawal by entity id would be ambiguous.
Each of the six sessions withdraws the second publisher by its wire id, 21. The `held` line prints the other three tokens,
read from the link. A separate link then holds all four tokens and is asked to withdraw the second publisher's entity id, 2. It
refuses that as `unknown-token` because no token holds that wire id. A token declared under wire id 2 would be withdrawn. The
exam judges 28 cases and refuses 92 corrupted records. No router runs in it.

A probe with a throwaway edit of the Rust link declared these four tokens through a live `rmw_zenohd`. `ros2 node list` printed
`/robot/other_node` and `/slime_node`. `ros2 topic info /robot/chatter -v` printed the node name `other_node` and the namespace
`/robot`. The edit is not in the repository, and no checked-in run shows it.

Two host probes used the Python wire library and the repo's token builder. They declared a node token and a publisher token for
`slime_node` through a live `rmw_zenohd`. A separate `ros2` listed `/slime_node` and `/chatter`, and `ros2 topic info /chatter`
showed one publisher. A client that closed its session lost both, and a client that withdrew the publisher token while
connected lost `/chatter` and kept the node. A node token alone listed the node, and a publisher token alone listed the node
and the topic. The probes are not fixtures, and the Rust link took no part in them.

`zenoh_rmw_discover_check` runs the Rust link. Its checker starts `rmw_zenohd` and the program in `verification/zenoh-live`
with `discover`. The program opens a client-role link with a 253-byte key bound. It declares the node token with id 10 and
the publisher token with id 11. It then holds the session open. The checker ends that with a line on the program's stdin.

| When | Command the checker runs | What it read in one run |
| --- | --- | --- |
| Session open | `ros2 node list --no-daemon` | `/slime_node` and no other node |
| Session open | `ros2 topic list --no-daemon` | `/chatter`, `/parameter_events` and `/rosout` |
| After the close | `ros2 node list --no-daemon` | No node |
| After the close | `ros2 topic list --no-daemon` | `/parameter_events` and `/rosout` |

The checker reads each list from `ros2` itself, and keeps a line as a name only when it starts with `/`. `ros2` once wrote a
zenoh warning to stdout before its list. The program withdraws no token before it closes, and no line of the transcript
observes that. `scripts/lib/zenoh_rmw_discover_exam.py` judges 8 cases and refuses 39 corrupted transcripts. The target is an
operator target, and one run on one host is not a signed record.

### A checked-in `ros2` run of six tokens

`zenoh_rmw_parity_live_check` runs the six tokens of the entity, node and topic slices through a live `rmw_zenohd`. Before
it, no checked-in run showed what `ros2` lists for them. Each earlier exam judged the bytes the link writes. Its checker starts
`rmw_zenohd` and the program in `verification/zenoh-live` with `entities`. The program declares six tokens and holds the session
open until a line arrives on its stdin:

| Id | Token |
| --- | --- |
| 10 | The node `slime_node` |
| 12 | A subscription in it on `/chatter` |
| 13 | A service server of `/add_two_ints` in it |
| 14 | A service client of `/add_two_ints` in it |
| 20 | The node `other_node` with node id 1 in the namespace `/robot` |
| 21 | A publisher in it on `/robot/chatter` |

The checker runs four `ros2` commands with `--no-daemon` while the session is open, and two after the close:

| When | Command | What it read in one run |
| --- | --- | --- |
| Session open | `ros2 node list` | `/robot/other_node` and `/slime_node` |
| Session open | `ros2 topic list` | `/chatter`, `/robot/chatter`, `/parameter_events` and `/rosout` |
| Session open | `ros2 topic info /chatter -v` | No publisher and one subscription, in node `slime_node` and namespace `/` |
| Session open | `ros2 topic info /robot/chatter -v` | One publisher and no subscription, in node `other_node` and namespace `/robot` |
| Session open | `ros2 node info /slime_node` | The subscriber `/chatter`, and the service server and the service client `/add_two_ints` |
| Session open | `ros2 node info /robot/other_node` | The publisher `/robot/chatter` and no service |
| After the close | `ros2 node list` | No node |
| After the close | `ros2 topic list` | `/parameter_events` and `/rosout` |

The checker reduces each `info` text to fields: the counts, the node and the namespace, or the entity names of each section.
The reader skips a zenoh log line that `ros2` writes around its text. The install of the run has no `ros2 service` command, so
`ros2 node info` is the only place a service entry shows. `scripts/lib/zenoh_rmw_parity_live_exam.py` judges 17 cases and
refuses 60 corrupted records. The program withdraws no token before it closes. The target is an operator target, and one run
on one host is not a signed record.

### The graph link with the client role

`GraphSessionOf::with_client_role` and `GraphLinkOf::with_client_role` give the graph session and the graph link the
same role. The graph session reads a handshake message through its own decoder, which took an `INIT_ACK` of `whatami` 1
and no other. A graph session with the role passes a flag to that decoder, and the decoder then takes `whatami` 0 only,
as the plain decoder does. A `FRAME` is read the same way with or without the role. `Params` and `Config` do not carry the
role.

| Side | With no client role | With the client role |
| --- | --- | --- |
| `INIT_SYN` it writes | `whatami` 1 | `whatami` 2, from the encoder the plain link uses |
| `INIT_ACK` it takes | `whatami` 1 | `whatami` 0 only |
| `INIT_ACK` it refuses | `whatami` 0 and 2 | `whatami` 1 and 2, as `unsupported-whatami` |

A listener, and a connector that has written its `INIT_SYN`, get `invalid-config` when they ask for the role. A graph link
ends on any session refusal. A refused `INIT_ACK` therefore closes the graph link, where the plain client-role link stays
awaiting its `INIT_ACK`.

The graph link with the role writes the client `INIT_SYN`, the `OPEN_SYN` that echoes the router's cookie and the
subscription of its owner. It delivers the samples a router forwards. It writes an `INTEREST` only when asked, through
`ask_for_tokens`. It writes a Put through
`send_put` on a key its peer declared no subscriber for. A graph session with no client role still refuses that Put as
`undeclared-key`.

`GraphLinkOf::declare_token` and `withdraw_token` write a liveliness token and withdraw it. Both defer to the inner session.
That session holds the cap, the duplicate check and the key table. It refuses a session with no client role as
`invalid-config`. The graph session reads `tokens_held` from the same table. A router lists a node from the tokens its client
writes. A graph link with the role is therefore visible to `ros2` once it declares one.

`scripts/lib/zenoh_rmw_graph_token_exam.py` judges those calls. The Rust test `zenoh_rmw_link::token_tests::the_graph_token_exam`
opens the link with each captured handshake. It feeds the handshake whole, one byte at a time, and with both batches in one
read. It declares the node token and the publisher token of `slime_node`, withdraws the publisher token and closes. The bytes
equal what the plain client-role link writes, because the exam builds them from `zenoh_rmw_token_exam`. The `held` line is
read from the link's own token set. The exam judges 26 cases and 6 refusals, and refuses 87 corrupted records. A probe against
a live `rmw_zenohd` showed the need. A graph link with the role declared a node token and a publisher token. `ros2` listed
`/slime_node` and `/chatter` while the session was open, and it listed no node after the close. The probe is not a checked-in
run.

`scripts/lib/zenoh_rmw_graph_client_exam.py` judges the link through the two handshakes of `zenoh_rmw_router_data`, fed
whole, one byte at a time and all at once. It builds the expected bytes from `zenoh_rmw_router_link_exam`, so the plain
client-role link and the graph link are held to one reference. The exam judges 50 cases and 4 refusals, and refuses 113
corrupted records. No router runs in it.

`scripts/lib/zenoh_rmw_graph_put_exam.py` judges the Put path of the graph link with the role. The Rust test
`zenoh_rmw_link::put_tests::the_graph_put_exam` opens the link with each captured handshake. It feeds the handshake whole,
one byte at a time, and with both batches in one read. It writes four Puts on the chatter key, closes, and prints one line
for each step. The bytes equal what the plain client-role link writes, because the exam builds them from `zenoh_rmw_client_put_exam`.
The exam judges 20 cases and 5 refusals, and refuses 68 corrupted records. A probe against a live `rmw_zenohd` showed the
need. Before the change the first Put was `undeclared-key` and a stock `listener` heard none. After it the link wrote six
Puts and the listener heard all six. The probe is not a checked-in run.

`GraphLinkOf::ask_for_tokens` asks a router which liveliness tokens exist. It writes one `FRAME` at the next sequence number.
The caller names the interest id and the key. The `FRAME` holds one `INTEREST` with that id and key, mode current and future,
options `0x79`, behind the QoS extension `21 08`. The exam asks with id 4 and the key `@ros2_lv/0/**`. A router answers an `INTEREST` of that mode with each token once. Each token carries its own key
alias and the interest id. The link writes no `INTEREST` of mode current, because the answer to the mode current carries the same tokens
under id 0. The call refuses a link with no client role as `invalid-config`. It refuses a link not yet open as `not-open`. It
refuses a link with a held batch as `send-busy`. A call made while an `INTEREST` is outstanding gets `request-limit`, which no exam judges. A
refused call writes no byte.

After an interest flag, a graph session with the client role takes a `DECLARE_TOKEN` as well as a `DeclareFinal`. A session
with no client role still takes the `DeclareFinal` alone and refuses a token as `unsupported-message`. The session holds one
outstanding `INTEREST`, and the `DeclareFinal` with that id ends it. A session with the role takes a token under any
interest id, so the role gates the token and the outstanding id does not.

`scripts/lib/zenoh_rmw_graph_interest_exam.py` judges the call. The Rust test
`zenoh_rmw_link::interest_tests::the_graph_interest_exam` feeds the capture of one `rmw_zenohd` run. The capture holds a stock
`talker`, seven answer `FRAME`s, 11 key aliases, 11 tokens and one `DeclareFinal`. The link holds the 11 token keys the
capture names. The exam also prints what a decoder with no client role does with each of the seven answer batches. The exam
judges 13 cases and 4 refusals, and refuses 86 corrupted records. The capture is one run on one host. It holds no answer to the
mode current and no token declared after the answer, and it is not a stock client. The slice runs on the host with no router.

### Answering an INTEREST

A router asks a client which tokens it holds with an `INTEREST`. A session with the client role answers it. A session with
no client role refuses every `INTEREST` as `unsupported-message`. The decoder reads an `INTEREST` apart from the network
messages, through `Frame::interests`. Every other consumer of a frame sees it as an `OAM` and ignores it.

| Options byte | Meaning | Answered |
| --- | --- | --- |
| `0x08` | Tokens, every key | Yes |
| `0x78`, `0x79` | Tokens under `<prefix>/**`, with the key after the options byte | Yes |
| `0x09` | Key expressions and tokens, every key | Refused as `unsupported-message` |
| Any other | Subscribers, queryables, key expressions only, or a mix with them | Refused as `unsupported-message` |

A restricted key must end in `/**` and have no wildcard before it, in the global scope. The network QoS extension `21 08` may
follow the `INTEREST`. Any other extension is `unsupported-extension`. A second `INTEREST` in one frame is
`too-many-messages`, and the frame is applied to nothing.

The mode in the header bits 5 and 6 decides the answer.

| Mode | Answer |
| --- | --- |
| Current, current and future | One `FRAME` at the next sequence number: a `DECLARE_TOKEN` for each held token the `INTEREST` selects, in the order declared, each carrying the interest id, then a `DeclareFinal` with that id |
| Future, final | Nothing |

A restricted `INTEREST` selects a token whose key is `<prefix>/` followed by more. A token whose key equals the prefix is
not selected. The session writes the answer while it applies the frame that asked, so the answer is in the batch the call
returns. The session spends the sequence number only when it built the answer. An answer that does not fit the peer's batch
is refused as `encode`, and the next frame the session writes takes the number the answer would have taken.

The answer is the form eclipse-zenoh 1.0.0 writes: each `DECLARE` has the interest flag and the QoS extension, and the
`DeclareFinal` is `be <id> 21 08 1a`. The token `DECLARE` the link writes unasked is the bare form, and the graph session's
`DeclareFinal` is `3e <id> 1a`. The three forms differ on purpose. The session stores the key of each token it declares, in
a table of the cap of 6 and the key bound, because the answer carries the key. A withdrawn token leaves the table, so it is
not answered.

A listener takes a client with `SessionOf::with_client_admission`. The link has no such call.

| `INIT_SYN` `whatami` | Listener with no admission | Listener with admission | Listener with the router role |
| --- | --- | --- | --- |
| 1, a peer | Taken | Taken | Taken, and the `INIT_ACK` is a router's |
| 2, a client | `unsupported-whatami` | Taken, and the `INIT_ACK` is a peer's | Taken, and the `INIT_ACK` is a router's |
| 0, a router | `unsupported-whatami` | `unsupported-whatami` | `unsupported-whatami` |
| 3, reserved | `malformed-message` | `malformed-message` | `malformed-message` |

The router role exam drives the first two rows of the router column and the first three rows of the no-admission column. The last
two rows of the router column follow from the decoder that the admission column also uses. No exam drives them.

`scripts/lib/zenoh_liveliness_exam.py` judges 19 cases and 15 refusals, and refuses 128 corrupted records. The Rust test drives a client-role
session through a router's handshake and prints the answer frames, the token counts and the refusals. The judge compares
every frame with the bytes `scripts/lib/zenoh_wire.py` writes, and that reference reproduces 23 batches written by the
eclipse-zenoh 1.0.0 encoder. The exam runs the session. It does not run a link, and no router sent a client an `INTEREST`
in any capture here.

Known limits:

- The plain session, the plain link, the graph session and the graph link take the role. The graph link subscribes,
  receives, writes a Put and declares a token under it, and writes no `INTEREST`.
- A third node, an enclave other than `/`, a domain other than 0, and a subscription or service token of the second node are
  not judged. A type outside `std_msgs`, a payload over 32 bytes, and a payload in fragments are not judged on a topic. The link has no alias writer. The token is in the plain form, and `ros2` accepted it in the run above.
- A router writes nothing back, so the link cannot tell a matched Put from a dropped one.
- The live target is an operator target in `specs/targets.toml`, and CI does not run it. The router and the nodes come
  from packages `flake.nix` does not pin, which the operator names in four environment variables. The item closes only
  when an operator in `specs/allowed_signers` signs a record of a run. No such record exists, and the runs behind this page
  are the author's, on one host with `rmw_zenoh_cpp` 0.6.10-r1 and `demo_nodes_cpp` 0.36.6-r1.
- The handshake line prints `whatami=0` as a literal, because the library does not expose the router's `whatami`. A
  client-role session reaches `Open` only after an `INIT_ACK` of `whatami` 0, so the line follows from the decoder and is
  not a reading. The outbound direction prints no router line of its own.
- Two host probes, with the Python wire library, ran a client behind `rmw_zenohd` and a ROS `listener`. The router
  delivered a Put only to a listener whose subscription had the same key, type hash included, and dropped the others
  without a reply. The probes are not fixtures.
- A Put in fragments keeps the declared-key check for every session that fragments, because no exam observes a client
  writing fragments. A session that does not fragment refuses a Put in fragments as over the bound, before the key check.
- A client-role session reads a FRAME through the plain decoder, including one that negotiated lanes. The session sends a
  FRAME down the lane path only when it is not a client.
- The captures show no liveliness token, no `Put` with the encoding flag, no sample larger than one frame and no router
  with a non-default configuration.

## Router role

A listener announces itself as a peer. `rmw_zenohd` is a router and answers with `whatami` 0. A listener takes the router
role with `SessionOf::with_router_role`. The call also turns on the admission above. `SessionOf::is_router` reads the role.
`Params` and `Config` do not carry it, and `contracts/zenoh-profile/v1` is unchanged.

The `INIT_ACK` of a listener with the router role is the peer's `INIT_ACK` with `whatami` 0. It differs from the peer form in
the low two bits of the packed byte at offset 2, and in no other byte. For a 16-byte ZID the byte is `0xf0` against `0xf1`. It carries no QoS extension, even when the
listener holds two or more runs. Such a listener does not record the peer's QoS offer, so `lanes()` is false on both sides.

Only a listener that has read nothing takes the role. A connector refuses it, and so does a listener that has read an
`INIT_SYN`. Both refusals are `invalid-config`. A listener with no router role writes what it wrote before.

`scripts/lib/zenoh_router_exam.py` judges the role against the two handshakes in `scripts/lib/zenoh_rmw_router.py`. A
listener built with the ZID, cookie, lease and initial sequence number of a capture writes that router's 72-byte
`INIT_ACK` and 6-byte `OPEN_ACK` byte for byte, in both runs. The exam judges 12 cases and 4 refusals, and it refuses 65
corrupted records. A client-role connector opens a session with the listener.

### The link with the router role

A plain listener link takes the role with `LinkOf::with_router_role`. The call changes only the session of the link, with
the same refusals as the session. The link adds no state. It writes the `INIT_ACK` and the `OPEN_ACK` of the session behind
the 2-byte length prefix of the stream, so each batch is 2 bytes longer than the session's batch.

`scripts/lib/zenoh_router_link_exam.py` judges the link against the same two captures. A link built from the ZID, cookie,
lease and initial sequence number of a capture, and fed the `INIT_SYN` of the client, writes the router's `INIT_ACK` and
`OPEN_ACK` byte for byte behind that prefix. The stream gives the link its bytes in three ways: whole batches, one byte at a
time, and both batches in one write. The bytes written are the same in all three, and the session is `Open` after each. The
`OPEN_ACK` follows the `OPEN_SYN` that the client writes after the `INIT_ACK`.

A plain link with no router role refuses the `INIT_SYN` of a client as `unsupported-whatami`. It queues a `CLOSE` of reason 0
when the session refuses, and it writes `02002300` on the next pump. The send slot is then empty. A link with a full send slot
at the refusal writes no `CLOSE`, as the graph link section says, and `zenoh_close_full_check` holds that case. A connector link refuses the
role as `invalid-config`, as the session does.

The exam judges 18 cases and 2 refusals, and it refuses 68 corrupted records.
`scripts/lib/zenoh_router_link_exam.py` reads the lines that the host test `zenoh_link::router_role_tests` prints.

Known limits:

- The listener keeps one session. It forwards nothing and keeps no subscription table of other sessions.
- The reference is two captures of one router version, `rmw_zenohd` 0.6.10-r1. No stock client has been run against the
  listener or the link.
- Both exams run on the host. The link exam feeds the link through a scripted byte stream. The booted router below is the
  one composition that carries the role.
- The link test does not feed a batch longer than the receive buffer.
- The `CLOSE` of the plain link is pinned against `zenoh_wire.close` and one run of the link, not against a router capture.
- `just zenoh_router_check` and `just zenoh_router_link_check` are in no aggregate.

### The booted router

The composition `sel4-zenoh-router` (generation 180) runs `init`, `network-service` and two components over the loopback
backend of the network service. It declares no network interface. `zenoh-router-node` listens on 127.0.0.1:7447 and takes the
router role with `with_router_role`. `zenoh-router-client` dials it and takes the client role with `with_client_role`. Both
build a plain link at the chatter key's bounds.

The client declares one subscription. The router publishes four `std_msgs/String` samples once it has seen that declaration.
The client prints each sample and closes the session after the fourth, because only the client knows it has them all. The
router ends when it reads that `CLOSE`. A client-role session opens only against a router, so an open session shows that the
router answered as one.

Each component prints its role first, then `session open`. The router prints `peer subscribed` and `published sequence=1` to
`4`. The client prints `subscription declared`, `received sequence=1` to `4` and `session closing`. Each ends with `session
closed`. The router prints its role line before it attaches and listens, so that line shows no role call. The client prints
its line after `with_client_role` returns.

`scripts/lib/zenoh_router_boot_exam.py` judges the composition's files and the transcript, and `just zenoh_router_boot_check`
boots the image under QEMU. The exam holds 19 file facts and 48 transcript mutations: 20 cases and 67 controls. It orders each
component's lines against its own only, so it accepts any order of the two. The controls require it to accept four named
interleavings of the honest transcript.

One boot of the arm printed 17 lines that the judge accepted. All four components exited with status 0, and the graph ended
`HEALTHY` with no failure. The recipe boots once each time it runs, so the evidence is one boot per head.

Known limits:

- The exchange crosses loopback. No NIC carries it, no packet is captured and no byte is compared with a router capture.
  `zenoh_router_link_check` compares the handshake bytes on the host.
- No stock client has run against the router. The reference is still two captures of `rmw_zenohd` 0.6.10-r1.
- The router forwards nothing and holds one session. The router core below forwards a service call between two sessions on the host, and no component carries it.
- `just zenoh_router_boot_check` is in no aggregate.

### Forwarding a ROS service call

`zenoh_rmw_router::Core` forwards one ROS service call the way `rmw_zenohd` does. It holds one server queryable and one call in
flight. It holds no session, token or graph, because the router forwarded a call with no token declared. The core takes a
message from its header byte on and writes a message into a buffer the owner lends. The sessions on each side own the
handshake, the sequence numbers and the stream.

| Input | What the core writes |
| --- | --- |
| A call, with a complete queryable declared | A `REQUEST` for the server. The header is `0x9c`, the id is the one the core issues, counted from 1, and the key is the alias the server declared. Every byte after the key is the caller's. |
| A call, with no complete queryable declared | The caller gets a `RESPONSE_FINAL` alone, `9a 07 21 0d` for caller id 7. The server gets nothing, and the call is not in flight. |
| The server's `RESPONSE` and `RESPONSE_FINAL` | Both go to the caller with the id replaced by the caller's. The answer ends the call. |

A queryable is complete when its declaration carries the info extension `21 01`. The core refuses a second queryable, a call
while one is in flight, an answer with no call, an answer under another id, a call with a scope, and a buffer too small. It
refuses a caller id, a router id and an alias over 127, because a one-byte LEB128 holds no more. A refused call leaves the
core as it found it.

`just zenoh_rmw_router_forward_check` judges the core against three captured runs of `rmw_zenohd` 0.6.10-r1 with a
host-script server and a host-script caller as two sessions. The exam judges 28 cases and 7 refusals, and it refuses 120
corrupted records. No capture declares an alias other than 1, so the exam builds the request for alias 2 from the captured
request. The exam judges a caller id over 127. Two tests in `zenoh_rmw_router_tests.rs` cover an alias and a router id over 127, and the exam does not.

What the exam does not show:

- The server and the caller are host scripts, not ROS nodes. No component, boot or QEMU run carries the core.
- Two calls were seen, each answered before the next was sent. How the router numbers ids with two calls in flight or after
  an unanswered call is not observed.
- A call to a key no queryable declared, and a complete queryable under another key, were not observed. The exam judges the
  queryable declared without the info extension.
- The core judges one request form: the key in full behind a scope of 0. It passes every byte after the key on.
- No component feeds the core from two sessions yet. The router node above keeps one connection.

### Reading a service call as a router

A session with the router role reads two forms that no other session reads, and holds what the core needs. `decode_batch_router`
is the decoder it uses. Every other session decodes as it did, and `zenoh_queries_check` still pins those refusals.

| Form | What a router-role session does | What any other session does |
| --- | --- | --- |
| A queryable declaration with the info extension `21 01` | Takes it. `peer_queryable_route()` reports the alias of the queryable's key and that it is complete. | Refuses the extension as `unsupported-extension`. |
| A queryable declaration with no extension | Takes it and reports it incomplete. | Takes it and reports nothing. |
| A service `REQUEST` | Takes it with no queryable of its own, and holds the bytes after the key as the caller wrote them. | A client-role session takes it only with a queryable of its own, and refuses it with `undeclared-key` otherwise. A session with neither role refuses it as `unsupported-extension`. |

The decoder reports the first form as a `complete` field on `DeclareQueryable`, and the service call's bytes as a `passed_on`
field on `Request`. A new `Network` variant would break seven exhaustive matches in six files, four of them exams, so both are
fields. A queryable withdrawn by the server leaves no alias and no complete flag.

The session holds one call. `peer_request()` reports its id, and `peer_passed_on()` reports the bytes after its key, up to 96
(`MAX_PASSED_ON_BYTES`). The longest call the decoder admits holds 81, so a longer one is refused as `over-bound` and never cut.
The session raises the same `QueryReceived` event as for any call and adds no `Event` variant. The owner forwards the call, and
then `release_routed_call` frees the session for the next. A second call while one is held is `request-limit`. A release with no
call held is `unexpected-message`, and a release by a session with no router role is `invalid-config`. The key of a call must
still resolve, so a call under an alias nobody declared is `invalid-keyexpr`.

The bytes after the key are held as written, not rebuilt from the parsed call. The five captured calls equal the encoder's output
for their parsed fields, but a rebuilt call would vouch for bytes the session did not pass through. A frame that is refused after
it took a call undoes the call and its bytes, and the `Request` arm claims both of its journal slots before it changes either.

`just zenoh_rmw_router_decoder_check` judges this. It drives listeners with the router role through the handshake of the three
runs of `zenoh_rmw_router_forward_data` and feeds them the declarations the server wrote and the calls the caller wrote. The
exam judges 23 cases and 9 refusals, and it refuses 82 corrupted records. The undo of a refused frame is judged by assertions in
the Rust test, not by the exam.

What the exam does not show:

- The server and the caller are host scripts, not ROS nodes. No component, boot or QEMU run carries the session.
- Every captured queryable is under alias 1, and every captured call has the timeout 600000 ms. A session that hardcodes either
  passes the exam.
- A call under an alias and a queryable that names its key in full are not observed.
- A guard that refuses a call to a client-role session with no queryable of its own repeats the check after it, so no input tells
  the two apart. The 96-byte bound is never reached.
- The router node still keeps one connection and forwards nothing. The pair in "Moving a call between two links" joins the core to
  two links on the host, and no component carries it.

### Writing a forwarded call and taking the answer

A session with the router role writes the messages the core builds and takes the answer of the server. Each side of a router counts
its own sequence number from its OPEN_ACK, so the session numbers a FRAME and the core does not.

| Call | What the session does |
| --- | --- |
| `send_routed(message, out)` | Writes one FRAME that holds `message` as the owner built it, at the session's next sequence number, and spends the number. A session with no router role refuses it as `invalid-config`, a session that is not open as `not-open`, and an empty message as `encode`. |
| `forwarded_request()` | Reports the id of the `REQUEST` the session wrote with `send_routed` and has not seen end. |

When the message is a `REQUEST`, `send_routed` reads its id and holds it as the forwarded id. A router-role session takes the
`RESPONSE` of a service call, whose put carries the attachment, and its `RESPONSE_FINAL`, under that id and no other. It
resolves the key of the `RESPONSE`, makes no request of its own, and raises the `ReplyDelivered` and `QueryFinished` events a
stock query raises. The end clears the forwarded id. The owner reads the bytes of the answer from the batch it received, so the
`Response` and `ResponseFinal` variants carry no raw field.

| Input to a router-role session | Result |
| --- | --- |
| A `RESPONSE` or an end, with no call forwarded | `unexpected-message` |
| A `RESPONSE` or an end under another id than the forwarded one | `unexpected-message` |
| A second `RESPONSE` after the end | `unexpected-message` |
| A `RESPONSE` with no attachment | `unexpected-message` |
| A `RESPONSE` under a key the session cannot resolve | `invalid-keyexpr` |

A session with no router role refuses the `RESPONSE` of a service call as `unsupported-message` and an end with no request
outstanding as `unexpected-message`. A frame that is refused after it changed the forwarded id undoes the change. An end under
an id the session did not forward falls through to the check of the session's own question, so a router-role session that asked
a question with `send_request` still takes the end of it. An id that does not fit 32 bits is not held.

A first design took an answer under any id. That made a router raise `QueryFinished` for a call it never forwarded, and the
decoder exam's Rust test stopped refusing a stray end, so the session holds the forwarded id.

`just zenoh_rmw_router_session_check` judges this. It opens a router-role listener for the server and one for the caller of each
of the three runs of `zenoh_rmw_router_forward_data`, from the router's own INIT_ACK and OPEN_ACK, so each session's first FRAME
is at the sequence number the router used. The exam judges 19 cases and 12 refusals, and it refuses 113 corrupted records. The
FRAMEs, the sequence numbers, the event counts, the payload and the state after each refusal come from the session. A router that
asked its own question, the undo of a refused frame and an id over 32 bits are judged by assertions in the Rust test, not by the
exam.

What the exam does not show:

- The server and the caller are host scripts, not ROS nodes. No component, boot or QEMU run carries the session.
- The `response=` and `final=` fields of the `answered` line are the checker's own bytes, split in the test and printed back, so
  nothing the session produces judges that the messages equal the server's. The payload, the ids and the event counts do come
  from the session.
- The guard that refuses the answer of a service call in a session with no router role repeats the decoder, which refuses it
  first, so no input tells the two apart.
- How a side's sequence numbers interleave with its own keep-alives and declarations is not observed.
- The router node still keeps one connection. The session and the link carry a forwarded call. The pair in "Moving a call between
  two links" joins two links to the core on the host, and no component carries it.

### Queuing a forwarded call over a link

A link with the router role carries the session's writes over a byte stream. It adds two methods and no notice.

| Call | What the link queues |
| --- | --- |
| `send_routed(handle, message)` | One batch for a message the owner built, as `send_routed` writes it in the session, behind the 2-byte length prefix of the stream. A link with no router role refuses it as `invalid-config`, and a link that is not open as `not-open`. |
| `release_routed_call(handle)` | Nothing. It frees the call the session holds, once the owner has written the reply. A release with no call held is `unexpected-message`, and a release by a link with no router role is `invalid-config`. |

The link checks the handle, then its send slot, then asks the session, and queues what the session wrote. A handle of another
generation is `stale-handle`, whatever else is wrong. A link with a batch waiting refuses a write as `send-busy`. The session
spends a sequence number when it writes, so a link that asked it before it looked at its send slot would spend a number on a batch
it then refused, and the peer would see a gap. A write refused as busy spends no number: the write that follows it, once the
waiting batch has gone, takes the number after the first. A refusal of a write or of a release writes no byte of its own and frees
nothing.

The link raises no notice for the call it holds, the queryable it read or the answer it took. The owner reads them from
`session()` after a pump: `peer_request()` for the call, `peer_passed_on()` for the bytes after its key, `peer_queryable_route()`
for the alias and the complete flag, and `forwarded_request()` for the id it forwarded. `Notice` keeps its shape. The client-role
link leaves its query events to the owner in the same way.

An answer nobody forwarded ends the link. The session refuses it as `unexpected-message`, and the link queues a CLOSE that waits
for the next pump. That refusal is the only one in this section that queues a batch.

`just zenoh_rmw_router_link_forward_check` judges this. It opens a router-role link for the server and one for the caller of the
two runs in which `rmw_zenohd` forwarded a call, from the router's own INIT_ACK and OPEN_ACK, over a scripted stream. The third
run forwarded nothing, so the exam does not judge it. It feeds the stream in three ways, and the exam fixes how many pumps read
for each: a whole feed writes one batch at a time, a bytewise feed is one pump per byte, and a coalesced feed writes the server's
declaration batches in one write and reads them in one pump. The first run has three such batches, so only it tells the coalesced
feed from the whole one. The second has one. The batches, the sequence numbers, the held call and the id the
link forwarded come from the link. The exam judges 83 cases and 10 refusals, and it refuses 156 corrupted records.

What the exam does not show:

- The server and the caller are host scripts, not ROS nodes, and the stream is scripted, not a socket. No component, boot or QEMU
  run carries the link.
- The `response=` and `final=` bytes of an answer are the checker's own, fed through the stream. The link adds no field for
  them, so the exam judges the id the link holds and the batch it writes, and not the bytes it read.
- The router node still keeps one connection. A serving component and a calling component are later items, and the boot is for
  an operator. The pair of the next section joins two links to the router core on the host.

### Moving a call between two links

`Pair` in `zenoh_rmw_router_pair` holds two links with the router role and the router core. The first link is the server's and
the second the caller's, by position. It owns no stream and no session: each link carries its own session over its own stream.
`step` pumps both links, then does the first thing the links hold that it has not yet moved.

| What the links hold | What the pair does |
| --- | --- |
| The server's session holds a queryable route | Declares the queryable to the core, with its alias and its complete flag. It is declared once. |
| The caller's session holds a call, and neither link has a batch waiting | Builds the REQUEST the core reads from the call's id and the bytes after its key, and hands it to the core. |
| The core answers with a REQUEST for the server | Writes it on the server's link with `send_routed`. The core now holds the id it issued. |
| The core answers with a RESPONSE_FINAL alone | Writes it on the caller's link and releases the call. The server's link is written nothing. |
| The server's forwarded id has ended | Cuts the answer into its RESPONSE and its 4-byte RESPONSE_FINAL, hands both to the core, writes the core's output on the caller's link, and releases the call. |

The session keeps only the call's id and the bytes after its key, so the pair writes the key as empty. The core reads only the
key's length. A call under a key other than the queryable's therefore reaches the server. The core reads the id as a LEB128, so
the pair refuses an id over `0x7F` as `IdTooLarge` before it builds the REQUEST: a byte above that would read as the start of a
longer id and shift every field after it.

The pair copies the answer in the step in which the forwarded id ends, and not when it writes it. A link keeps only the latest
batch it received. If the caller's link still holds a batch of its owner's when the answer arrives, the pair waits, and a
KEEP_ALIVE that follows the answer would replace the batch before the pair cut it. The pair then refused the answer and left the
call in flight. With the copy, the owner's batch goes out first at its sequence number and the reply follows at the next.

A call waits while either link holds a batch, so the core never takes a call the pair cannot write. A call that arrives before
the server has declared is ended by the core, as a call to a queryable that is not complete is.

`just zenoh_rmw_router_pair_check` judges this. It opens a router-role link for the server and one for the caller of each of the
three runs of `zenoh_rmw_router_forward_data`, from the router's own INIT_ACK and OPEN_ACK, over scripted streams. The Rust test
is given the handshakes, the declarations, the answers and the calls, and not the router's own FRAMEs: the exam holds the
expected bytes and the pair must produce them. Four edge cases follow the three runs. Two of them concern a batch that follows the
server's answer: a batch behind the answer in the same write, and a stalled caller's stream with a KEEP_ALIVE behind the answer.
They judge the copy of the answer. The other two concern a call: a call before the server declared, which the core ends, and a call
that arrives while the server's link holds a batch of its owner's, which waits. The exam judges 22 cases and refuses 75 corrupted
records. The id bound is judged by an assertion in the Rust test, which prints no line.

What the exam does not show:

- The server and the caller are host scripts, not ROS nodes, and the streams are scripted, not sockets. No component, boot or
  QEMU run carries the pair.
- The pair never sees the key of a call, so the exam cannot show a call under a key the queryable does not name being refused.
  The captures hold one key.
- The cut of the answer into its two messages is judged only through the bytes the caller's link writes.
- One call is in flight at a time, as in the core. The pair declares one queryable and does not pass the core a second.
- The node's own stream wrapper holds `&mut NetworkIo`, so two links over one `NetworkIo` do not compile with it. The shared
  transport of the next section answers that, and no node uses it yet. A router node with two connections, a serving component, a
  calling component and the boot are later items.

### Sharing one transport between two links

A node that holds two connections of the network service drives two links, and each link owns a connection that reaches the
service through one `NetworkIo`. `NetworkIo` takes `&mut self` for every operation, so two links that each held `&mut NetworkIo`
would not compile. Every node today keeps a private `Wire` that does. `zenoh_rmw_shared_io` replaces it with three pieces and
changes no node, no `network_io.rs` and no file of the network service.

| Piece | What it does |
| --- | --- |
| `Transport` | Names a connection's two non-blocking operations, `send` and `recv`, on a transport that names its connections. It is implemented for `NetworkIo` behind `component-runtime`, and a host test implements it for a scripted transport. |
| `Shared` | Owns a transport behind a `RefCell`. |
| `Wire` | One connection's view of a `Shared`, as the connection a `Stream` drives. It borrows the cell for one operation and releases it. |
| `reply_from` | Reduces a service reply to its success, its status, the bytes it moved and whether it ended the stream. |

A link never holds the transport between two calls, so the other link can run. A `Wire` that finds the cell already borrowed
ends its stream as a reset and does not panic: a panic in a booted component has no recovery. The stream works again once the
borrow is free. The module keeps no state per connection, so a reset on one connection ends that connection's stream and nothing
else, and an end of stream sets the end flag of that stream only.

A reply carries the end of stream when its flags equal the end flag, whatever its status says. Flags that merely contain that bit
do not. A `Stream` sets its own end only when such a reply moved no bytes, so a reply that moved bytes and carries the end flag is
data and the stream stays open.

`just zenoh_rmw_shared_io_check` judges this. A scripted transport serves two connections, a `Wire` for each is the connection
of a `Stream`, and the test is given two byte strings from the first captured run of `zenoh_rmw_router_forward_data`. The exam
holds every expected line. It judges 19 cases and refuses 73 corrupted records: the bytes each stream reads and writes and the
order in which the transport saw the connections, an idle read, a reset on one connection, an end on the other, a borrow held
across a send and across a receive, and the reduction of seven replies with the flags as fed. A reply whose flags contain the end
bit without equalling it, and a failed reply that carries the end flag, are among the seven.

What the exam does not show:

- The adapter that implements `Transport` for `NetworkIo` needs `component-runtime` and a service, so no host test reaches it. The
  exam judges the reduction of a reply that the adapter calls. Only a build with the default features compiles the adapter, and the
  seL4 lint job does.
- The transport is scripted, not the network service, and the connections carry bytes of one captured run. No component, boot or
  QEMU run carries the wrapper.
- The `order` line lists the first four operations only. The idle read, the reset, the end and the held operations print no
  connection.
- The wrapper guards one thread's use of one transport. A borrow held across an operation is refused and not waited for.
- Opening, accepting and closing connections stay with the owner, on the transport.

## Scouting

`components/lib/src/zenoh_scouting.rs` reads and writes the two datagrams of Zenoh scouting. A SCOUT asks which nodes are on a
group. A HELLO names a node: its role, its ZID and the locators it listens on. Both sit outside a session, so the module shares
only the refusal classes of `contracts/zenoh-profile/v1` with the session. It opens no socket, joins no group, reads no clock
and keeps no state. Nothing allocates, and a decoded message borrows from the datagram.

No component links the codec. The network service still refuses UDP and the scouting group, and the demo nodes still report
`denial class=scouting`. A locator in a HELLO is text that the sender chose. It grants no authority, and no node connects to it.

The bounds hold before any byte is taken:

| Bound | Value |
| --- | --- |
| Datagram | 512 bytes |
| Locators in a HELLO | 4, each at most 64 bytes |
| ZID | 1 to 16 bytes, not ending in a zero byte |
| Version byte | 9 |

A SCOUT carries `what`, a bitmap of the roles it asks for: 1 router, 2 peer and 4 client. A HELLO carries `whatami`, a number:
0 router, 1 peer and 2 client. The value 3 is reserved and refused as `unsupported-whatami`. `answers(what, whatami)` is true
only when the role's own bit is set. A SCOUT for nobody, with `what` 0, is decoded and no role answers it.

The codec is stricter than the stock peer. A stock eclipse-zenoh 1.0.0 peer answered a SCOUT with each of these six faults. The
codec refuses each, and the exam records the stock answer on the same line:

| Fault | Refusal class |
| --- | --- |
| A trailing byte | `trailing-bytes` |
| An extension | `unsupported-extension` |
| A reserved header bit | `malformed-message` |
| A version other than 9 | `unsupported-version` |
| A ZID length with no ZID flag | `malformed-message` |
| A ZID that ends in a zero byte | `malformed-message` |

The stock peer stayed silent for a truncated SCOUT, an empty datagram, a ZID of zero and a short ZID. The codec refuses all
four. It also refuses 13 hostile HELLOs. They hold a reserved role, a locator flag with no locators, a non-canonical locator
count, an empty locator, a locator that is not UTF-8, five locators, a locator of 65 bytes and a datagram of 513 bytes. A
locator count or length above 32 bits is refused as `over-bound`.

`scripts/lib/zenoh_scouting_exam.py` judges the codec against `scripts/lib/zenoh_scouting_capture.py`. The capture holds what a
stock eclipse-zenoh 1.0.0 peer put on 224.0.0.224 port 7446. The peer ran on `lo`, with multicast scouting on and gossip off.
It holds 2 SCOUTs and 3 HELLOs, 19 datagrams sent to the peer and the 8 values of `what`. One SCOUT, `010903`, comes from a
peer-mode run. The other, `010901`, comes from a client-mode run of the same wheel. Every HELLO and every answer comes from the
peer-mode run. A reference codec in the
exam writes each captured message byte for byte. The host test `zenoh_scouting::tests::the_scouting_exam` receives every
datagram it judges in `ZENOH_SCOUTING_CAPTURES` and prints the bytes with each verdict. The exam judges 78 cases and 29
refusals, and it refuses 276 corrupted records.

Known limits:

- Every byte comes from one wheel, `eclipse-zenoh` 1.0.0, on the loopback of one x86_64 Linux host. Only one SCOUT is from a
  client-mode run. No router or client answered a SCOUT, and no peer sent a HELLO unprompted.
- The captured SCOUTs carry no ZID. The forms that carry one are judged against the reference codec and the stock peer's answer.
- For the locator count `220901aaffffffffff`, five continuation bytes and no last byte, the codec says `leb128-overflow` and the
  reference says `truncated`. Both refuse it, and no exam row holds it.
- The exam runs on the host. No socket, component, composition or QEMU boot carries scouting, and the codec answers no SCOUT.
- Scouting does not carry gossip. The [link-state codec](#link-state-gossip) reads the gossip of a connected node.
- `just zenoh_scouting_check` is in no aggregate.

## Link-state gossip

`components/lib/src/zenoh_linkstate.rs` reads and writes the body of the gossip that stock eclipse-zenoh 1.0.0 peers and routers
send after the handshake. Each telling is an `OAM` message of id 1. Its body lists link-state records. A record holds a node id
(`psid`) and a sequence number (`sn`). It may hold a ZID, a role and a list of locators. It always holds a list of links, and a
link is the node id of a neighbour.

The session still accepts that `OAM` and ignores its body, as the Boundary section says. The codec is a pure function of the
body. It keeps no routing table, sends nothing, reads no clock and opens no socket. No component links it. A locator in a record
is text that the sender chose. It grants no authority, and no node connects to it.

The bounds hold before the bytes they name are taken:

| Bound | Value |
| --- | --- |
| Body | 512 bytes |
| Records in a body | 8 |
| Links in a record | 8 |
| Locators in a record | 4, each 1 to 64 bytes of UTF-8 |
| ZID | 1 to 16 bytes, not ending in a zero byte |
| Node id, sequence number, link | 32 bits |

A role is the byte 1 for a router, 2 for a peer or 4 for a client. A HELLO uses another encoding.

A record with no ZID names no node. An empty locator list differs from no locator list, and the codec keeps them apart in both
directions. Each fault below is a refusal:

| Fault | Refusal class |
| --- | --- |
| A body with no record | `malformed-message` |
| A record with an option bit the codec does not name | `malformed-message` |
| A ZID of length 0, or a ZID that ends in a zero byte | `malformed-message` |
| An empty locator, or a locator that is not UTF-8 | `malformed-message` |
| A role byte other than 1, 2 or 4 | `unsupported-whatami` |
| A count, length, node id, sequence number or link above its bound | `over-bound` |
| A number that does not fit 32 bits | `over-bound` |
| A number of 5 bytes with a continuation bit on the last byte | `leb128-overflow` |
| A non-canonical number | `leb128-noncanonical` |
| A body that ends inside a record | `truncated` |
| A byte after the last record | `trailing-bytes` |

The upstream source reads a body with no record and an unknown option bit as accepted. No run observed the stock reader on
either. The codec refuses both on purpose.

Each class belongs to `contracts/zenoh-profile/v1`. The codec adds none.

`encode` writes as it checks. It refuses with the class of the first fault it reaches in record order. A body that passes 512
bytes before a later record's own fault is therefore `over-bound`.

`scripts/lib/zenoh_linkstate_exam.py` judges the codec against `scripts/lib/zenoh_linkstate_capture.py`. The capture holds 21
bodies from four runs of stock nodes on `lo`, with multicast scouting off and gossip on. A recording TCP proxy sat on each
link. The runs are three peers, two routers and a peer, a router and two peers, and two peers where one has no listener. The
widest captured body is 109 bytes and holds 3 records.

The judge names the node each record describes. It reads the ZID of a record in reverse byte order and pads it to 32 digits. The
result equals the printed ZID of exactly one node of the run, and the role byte equals that node's role. A reference codec in
the exam writes each captured body byte for byte. The host test `zenoh_linkstate::tests::the_linkstate_exam` receives every body and node it judges,
26 hostile bodies, 12 encoder inputs and 3 widest bodies in `ZENOH_LINKSTATE_CAPTURES`. It prints the bytes with each verdict. The
widest bodies include one of exactly 512 bytes, and a body of 513 bytes is refused in both directions. The exam judges 118
cases and 38 refusals, and it refuses 385 corrupted records.

Known limits:

- Every byte comes from one wheel, `eclipse-zenoh` 1.0.0, in four runs on the loopback of one x86_64 Linux host.
- No record of a client node, and no run where a node sends a second link-state after its first, was captured.
- The captured ZIDs are all 16 bytes. The shorter forms are judged against the reference codec only.
- No node sends gossip, builds a routing table or acts on a record. The session ignores the body.
- `just zenoh_linkstate_check` is in no aggregate.

## Queries

A Profile 0 session carries one query. It takes a queryable declaration, a request, its responses and the final response
that a stock eclipse-zenoh 1.0.0 peer sends. It reads two captures of that peer, in peer mode, on the plain key
`slime_demo/query`: one where the peer answers a query and one where it asks.

- **Our queryable.** `send_declare_queryable` declares the queryable through an alias with the sender mapping, as the
  stock peer does. The alias takes a slot of the alias table. A second queryable is refused as `queryable-limit`.
  `send_undeclare_queryable` withdraws it by id and keeps the alias.
- **Their query.** The session reports `QueryReceived` for a request on a key our queryable holds. A request with no
  queryable declared is refused as `undeclared-key`. `send_response` answers with one payload, and
  `send_response_final` ends the replies.
- **Our query.** `send_request` asks for the latest value on a key or an alias. One request is outstanding each way, and a
  second is refused as `request-limit`. The session reports `ReplyDelivered` for each response and `QueryFinished` for the final
  response. A response or final response nobody asked for is refused.
- **Stays refused.** For every session with no client role: a wildcard key, query parameters, a target, a budget, a consolidation other than latest, an
  error reply, a Delete reply and a fragmented reply. A session with the client role reads one request that carries a
  target, a ROS service call, as the next section says. No exam judges a request or response on a best-effort lane of
  a session with negotiated lanes. That session applies such a frame as it applies a reliable one.
- **No service.** The plain link raises no notice for a query, and the Zenoh service answers no query. A session with the
  client role serves a ROS service call, which carries a target and a consolidation of none (see A ROS service call), and
  calls one (see Calling a ROS service). A link with the client role serves a call (see Serving a call over a link) and makes one (see Calling a service over a link).
  A session with the client role also answers a history query (see Answering a history query).
  A link with the client role does too (see Answering a history query over a link).

### A ROS service call

A ROS 2 service call over `rmw_zenoh_cpp` is a Zenoh query, and a session with the client role can serve one and make one.
A session with no client role refuses every form below as it always did, so the stock refusals above hold for it. This
subsection describes serving a call, and the next one describes calling.

| Message | What a client-role session reads or writes |
| --- | --- |
| The queryable | `send_declare_queryable` writes the info extension `21 01` after the queryable. A router forwards a request that names every complete queryable only to a queryable that carries it. A session with no client role writes the declaration it wrote before. |
| The request | A `REQUEST` whose extensions are the network QoS, a mandatory target of `AllComplete`, then the timeout, followed by consolidation `None`, a body extension and a 33-byte attachment. The session reports `QueryReceived` with the timeout. |
| The answer | `send_service_answer` writes one `FRAME` at the next sequence number: a `RESPONSE` whose put is `0x81` and carries an attachment, then a `RESPONSE_FINAL`, both under the request's own id. |

The attachment of the answer repeats the sequence number of the request's attachment, which is how the caller matches the
reply to its call. The caller passes the timestamp and the 16-byte GID of the reply and the CDR of the payload, and the
session parses no message. `peer_call()` returns the request's body and `peer_attachment()` its 33 bytes, while the request
is being served. The answer finishes the request.

A call is read only when the extension after the network QoS is the target. Any other `REQUEST` is read as it was.

- **Refused by name.** A target other than `AllComplete` is `unsupported-extension`. A query without consolidation `None`, or
  with no extension at all, is `unsupported-message`. A query whose extensions are not the body and then the attachment
  is `unsupported-extension`. An attachment shorter than 33 bytes is `malformed-message`, and a
  longer one `over-bound`. A body over `MAX_CALL_BODY_BYTES`, 32 bytes, is `over-bound`.
- **The answer.** A session with no client role gets `invalid-config`. With no request being served it gets
  `unexpected-message`. An answer that does not fit the peer's batch is `encode`, and it leaves the request and spends no
  sequence number.
- **One at a time.** The session serves one request, as the queries above do. A second is `request-limit`.
- **No event of its own.** A call raises the `QueryReceived` event a stock query raises, so the exams that match `Event`
  are unchanged. The owner reads the body and the attachment from the session.

`just zenoh_rmw_service_check` judges this. `scripts/lib/zenoh_rmw_service_data.py` holds two runs of `rmw_zenohd` 0.6.10-r1
with a stock `add_two_ints_client` that called a service a host script declared. The caller printed `Result of
add_two_ints: 5` in both runs. The router's `INIT_ACK`, `OPEN_ACK` and forwarded `REQUEST` are the captured bytes. The two
requests are both id 1 with sequence number 1, so the exam adds a third, derived from the first under id 7 and sequence
number 41, to tell a reply that copies the request from one that writes a constant. The exam judges 27 cases and 9
refusals, and it refuses 96 corrupted records. The six refusals the decoder makes are fed bytes the exam builds, and the
test prints them.

What the capture does not show:

- The server in both runs is a host script on `zenoh_wire`, not a ROS node, so no capture shows a ROS server's own
  declaration or reply.
- A router forwarded the request only to a queryable declared with `21 01`, and only while the node held a service-server
  token. Without either, the caller printed `service not available`. The exam pins `21 01` and does not explain its value.
  The first byte of the 21-byte body is carried and not explained.
- A link with the client role serves a call, as the subsection after the next says, and makes one, as the subsection
  after that says. A session calls a service, as the next subsection says, and no component serves or calls one.

### Calling a ROS service

A session with the client role can also call a ROS service. A session with no client role writes no call and refuses the
reply, as it always did.

| Message | What a client-role session writes or reads |
| --- | --- |
| The call | `send_service_call` writes one `FRAME` at the next sequence number: a `REQUEST` under the service key in full, with the sender mapping. Its extensions are the network QoS, the mandatory target `AllComplete` and the timeout. Its query is consolidation `None`, the owner's body and a 33-byte attachment. |
| The reply | One `FRAME` holds a `RESPONSE` whose put is `0x81` and carries a 33-byte attachment, then a `RESPONSE_FINAL`. The session reports `ReplyDelivered` with the request id and the payload, then `QueryFinished`. |

The owner states the call in a `CallRequest`: the request id, the key, the timeout, the sequence number, the timestamp, the
16-byte GID and the body. The session writes those values and numbers nothing. It holds the call's sequence number, and it
accepts a reply only when two things match. The reply's request id is the call's, and its attachment repeats the call's
sequence number. A refused reply leaves the call outstanding and holds no sequence number.

`reply_sequence()` returns the sequence number of the last accepted reply, and `reply_payload()` returns its payload. The
session keeps at most `MAX_REPLY_BYTES`, 32 bytes, of a payload and refuses a longer reply as `over-bound`, so the payload
an owner reads is whole or absent. `ReplyDelivered` has no field for either, because adding one breaks the matches on
`Event` in the exams. The `RESPONSE` and the `RESPONSE_FINAL` arrive in one `FRAME`, so both outlive the call. The next call
clears them.

- **Refused by name.** A session with no client role refuses a reply with an attachment as `unsupported-message`. A
  client-role session refuses a reply with an attachment shorter than 33 bytes as `malformed-message`.
- **A reply that does not match.** A reply with no call outstanding, to another request id, with another sequence number,
  or with no attachment is `unexpected-message`. A reply whose payload is over `MAX_REPLY_BYTES` is `over-bound`.
- **The call.** A session with no client role gets `invalid-config`. A second call while one is outstanding is
  `request-limit`. A call that does not fit the peer's batch is `encode`, and it spends no sequence number and leaves
  nothing outstanding. A body over `MAX_CALL_BODY_BYTES`, 32 bytes, is refused at the encoder.
- **One at a time.** The session holds one call, as the queries above do.

`just zenoh_rmw_caller_check` judges this. `scripts/lib/zenoh_rmw_service_client_data.py` holds three runs of
`rmw_zenohd` 0.6.10-r1 with a host script as the caller and a stock `add_two_ints_server` as the server. The server logged
`Incoming request` once in each run. The first two runs call with request id 1 and sequence number 1. The third calls with
id 7 and sequence number 41, so a reply that repeats a constant, or one that swaps the id for the sequence number, fails
it. The exam requires the call it builds from named values to equal the bytes the stock server accepted. It judges 27
cases and 8 refusals, and it refuses 99 corrupted records. The five refusals made on a batch are fed bytes the exam
builds, and the test prints them.

The exam's batch for a reply to another call changes the request id of the `RESPONSE` and of the `RESPONSE_FINAL`
together. A session with no check on the `RESPONSE` still refuses that batch at the `RESPONSE_FINAL`, and a refused frame
changes nothing, so the batch does not judge the `RESPONSE`'s own check. The Rust test feeds a second frame that changes the
`RESPONSE`'s id alone, which only the `RESPONSE`'s own check refuses, and the printed transcript does not show it.

What the capture does not show:

- The caller in all three runs is a host script, not a ROS node. The stock server is real. The call names the key in full
  with the sender mapping, where the stock client names it through an alias the server declared, so no capture shows the
  stock client's own call from this side.
- A fourth run with the caller declaring no token got the same reply, so the router routed without the tokens. The exam
  does not claim it needs them. The capture does not show whether `ros2 service list` or `ros2 node list` lists a caller
  without them.
- The first byte of the 21-byte body is carried and not explained.
- No component calls a ROS service. A link makes a call, as the subsection after the next says, and the session holds the
  reply payload for it, because only the `ReplyDelivered` event carried it and a notice for it would break the matches
  on `Notice`.

### Serving a call over a link

A link with the client role serves a ROS service call. A link with no client role refuses the answer and declares its
queryable plain, as the session does.

| Call | What the link queues |
| --- | --- |
| `declare_queryable(handle, id, alias, key)` | One `FRAME` with the declaration of the key under the alias and of the queryable on it. The session writes the queryable complete, with the info extension `21 01`, because a router forwards a service request only to such a queryable. |
| `answer_service(handle, key, zid, timestamp, gid, payload)` | One `FRAME` with the answer to the call the session holds: a `RESPONSE` whose put carries the attachment that repeats the call's sequence number, then a `RESPONSE_FINAL`. |

The link raises no notice for a call, so `Notice` has no variant for one. After a pump the owner reads the call from the
session: `session().peer_request()`, `peer_call()` and `peer_attachment()`. The owner passes the key, the responder id, the
timestamp, the GID and the payload of the answer, and the link writes them. Neither the link nor the session parses a message.
The answer finishes the request, and the session then holds none.

Both calls check the handle, then the send slot, then ask the session, and queue what it wrote. A refusal writes no byte of
its own and leaves nothing behind.

- **Refused by name.** An answer with no client role is `invalid-config`. An answer with no request held is
  `unexpected-message`. A queryable before the session is open is `not-open`, and a second queryable is `queryable-limit`.
  A key over the bound is `over-bound`. A queryable or an answer while the send slot holds a batch is `send-busy`.
- **A refusal leaves no trace.** After a refused queryable the same declaration is queued once the cause is gone: after the
  session opens, after a key over the bound, and after the send slot frees. After a refused answer the request is still
  held. A busy refusal leaves the batch already waiting in the slot and no byte more, and the stream takes that batch when it
  is free.
- **One at a time.** The link holds one queryable and one request, as the session does.

`just zenoh_rmw_service_link_check` judges this. It drives a link through the handshake of the runs of
`scripts/lib/zenoh_rmw_service_data.py`, with the service exam's derived third request, over a scripted byte stream, fed
whole and one byte at a time. The link declares the service and the tokens of the node and of its service server, takes the
router's `REQUEST`, and answers it. The exam builds the bytes from the service exam's builders and requires the link to write
them. It judges 44 cases and 7 refusals, and it refuses 128 corrupted records. The Rust test drains the notices before the
request and counts none after it.

What the exam does not show:

- A host script was the server in both captured runs, so no capture shows a link of ours serving a call, and the third
  request is derived and not captured.
- The exam judges the link over a scripted byte stream, not a socket and not a component. No component serves a ROS service,
  no QEMU gate runs the link, and no live ROS run is checked in.
- A link that makes a call is described in the next subsection.

### Calling a service over a link

A link with the client role calls a ROS service. A link with no client role refuses the call as `invalid-config`, as the
session does.

| Call | What the link queues |
| --- | --- |
| `call_service(handle, &CallRequest)` | One `FRAME` with the call, as `send_service_call` writes it: a `REQUEST` under the service key with the target `AllComplete`, the owner's body and a 33-byte attachment built from the owner's sequence number, timestamp and GID. |

The owner states the call in a `CallRequest`, and the link writes the values and checks nothing about them. The link raises no
notice for the reply, so `Notice` has no variant for one. After a pump the owner reads the reply from the session:
`session().reply_sequence()` and `session().reply_payload()`, and `session().own_request()` is `None` once the call has
finished. The owner drains the notices of the handshake before the reply, and the reply raises none.

The call checks the handle, then the send slot, then asks the session, and queues what the session wrote. A refusal writes no
byte of its own.

- **Refused by name.** A call with no client role is `invalid-config`. A call before the session is open is `not-open`. A
  second call while one is outstanding is `request-limit`. A call while the send slot holds a batch is `send-busy`. A call
  that does not fit the peer's batch is `encode`.
- **A refusal leaves no call outstanding.** After a call refused before the session opened, or while the send slot was busy,
  the same call is queued, at the next sequence number. A call beyond the peer's batch cannot be queued again as the same
  call, because a peer's batch is fixed at the handshake, so a call with an empty body, which fits, shows that the refusal left
  no call outstanding. A busy refusal leaves the batch already waiting in the slot and no byte more.
- **A reply the session refuses ends the link.** A reply with no call outstanding or with another sequence number is
  `unexpected-message`, and a reply whose payload is over 32 bytes is `over-bound`. The link then holds neither a payload
  nor a sequence number, because closing the session clears its query state.
- **One at a time.** The link holds one call, as the session does.

`just zenoh_rmw_link_caller_check` judges this. It drives a link through the handshake of the three runs of
`scripts/lib/zenoh_rmw_service_client_data.py`, over a scripted byte stream, fed whole and one byte at a time. The link
declares the tokens of the node and of its service client, calls the service, and takes the reply the router forwarded. The
exam builds the bytes from the caller exam's builders and requires the link to write them. It judges 48 cases and 8 refusals,
and it refuses 158 corrupted records. A second call in the same session, derived from the first run, shows that a call clears
the payload and the sequence number the first reply left.

What the exam does not show:

- A host script was the caller in all three captured runs, so no capture shows a link of ours calling. The second call and its
  reply are derived and not captured.
- The `sequence=none` the transcript prints after a refused reply states the claim and does not show the journal reverting a refused frame.
  A refused reply ends the link, and closing the session clears its query state, so a leak after a refusal is not reachable
  through the link.
- The exam judges the link over a scripted byte stream, not a socket and not a component. No component calls a ROS service, no
  QEMU gate runs the link, and no live ROS run is checked in.

### Answering a history query

A ROS publisher with `transient_local` durability keeps its last samples. A late subscriber asks for them with two queries, and
the publisher answers each with the cached samples. A session with the client role answers those queries. A session with no
client role refuses both, as it always did.

The publisher declares two aliases and a queryable. One alias names the topic key. The other names
`<topic>/@adv/pub/<zid>/<entity>/_`, and the queryable sits on it. The subscriber then sends two `REQUEST` messages.

| Message | What a client-role session reads or writes |
| --- | --- |
| The declarations | `send_declare_topic_alias` writes the alias of the topic key. `send_declare_queryable` writes the history alias and the queryable. A session that never declared the topic alias refuses a query that names it as `invalid-keyexpr`. |
| The wildcard query | A `REQUEST` that names the topic alias and the suffix `/@adv/**`. The session resolves them to one wildcard key. It answers only when that key includes the key of its queryable. A key that does not is `undeclared-key`. |
| The direct query | A `REQUEST` that names the alias of the history queryable. |
| The extensions | Both queries carry the network QoS, the target `All` (1) and a timeout of nine bytes of `0xff`. The session reports that timeout as `u32::MAX` milliseconds, and refuses any other value over 32 bits as `leb128-overflow`. |
| The query body | Consolidation `None` and a parameter string, such as `_max=3;_anyke`. `peer_parameters` returns it. |
| The answer | `send_history_sample` writes one `RESPONSE` for each cached sample, then `send_response_final` ends the request. Each put carries a timestamp, a source-info extension and a 33-byte attachment. |

The owner holds the cache. It passes each sample as a `HistorySample`: the key, the responder, the stamp, the source, the
attachment values and the payload. The session numbers nothing and keeps no sample. A sample stays one `RESPONSE`, and the
request stays open until the owner ends it. `send_history_sample` with no client role is `invalid-config`. With no request
open it is `unexpected-message`.

A request takes this path only when its extensions and its query body have the history form. A request with target 1 and a
service body keeps the refusal it always drew. The decoder reads the key ahead for that reason, and the check is why the
service exam is unchanged.

- **Refused by name.** The plain decoder refuses the wildcard key as `wildcard-keyexpr` and the direct query as
  `unsupported-extension`. A client-role session refuses a parameter string over the bound as `over-bound`, and a history
  query with the service target as `unsupported-message`.
- **The parameter bound.** The session keeps at most `MAX_QUERY_PARAMETER_BYTES`, 32 bytes, of the string. It shares the
  buffer a service call's body uses, because the session holds one request at a time. `peer_call` returns nothing for a history
  query, and `peer_parameters` returns nothing for a service call.
- **An entity id over `0x7F`.** `history_response` refuses it as `encode`, because the field is one byte of a LEB128 integer.
  The check runs before the writer takes a byte, so a refused sample leaves the request open.

`just zenoh_rmw_durability_check` judges this. `scripts/lib/zenoh_rmw_durability_data.py` holds the two `REQUEST` frames that
`rmw_zenohd` 0.6.10-r1 forwarded to a stock `ros2 topic pub` of depth 3. It also holds the three `RESPONSE` messages the
publisher answered each with, and its own declarations. A stock `ros2 topic echo` started late printed `data: hello`.

The exam rebuilds each alias and each `RESPONSE` from named values and requires it to equal the stock bytes. It requires the
queryable to equal the stock queryable once the info extension is removed. A client-role session writes that extension, and
the stock publisher's declaration carries none. It judges 18 cases and 9 refusals, and it refuses 103 corrupted
records. The history key names the publisher's ZID in reverse byte order, and the exam requires that form.

What the capture does not show:

- The capture has depth 3 and a full cache. It does not show depth 1, keep-all history, a cache shorter than `_max`, or a
  queryable that refuses another parameter.
- No router accepted the session's declarations, and no stock subscriber was served by the session. The exam compares the
  declarations with the stock publisher's.
- The INIT_ACK is borrowed from the service capture, because the stock publisher's carries an extension a Slime client never
  receives. The exam's parameter bound constant differs from the product's 32 bytes, and its 65-byte input is refused under
  either.
- A link carries the query, as the next section says. No component holds a cache, and no live ROS run is checked in.

### Answering a history query over a link

A link with the client role answers a history query. A link with no client role refuses the sample as `invalid-config`, as the
session does.

| Call | What the link queues |
| --- | --- |
| `declare_topic_alias(handle, alias, key)` | One `FRAME` with the declaration of the topic key under `alias`, as `send_declare_topic_alias` writes it. |
| `declare_queryable(handle, id, alias, key)` | The history alias and its queryable, as a link serves a ROS service. A client-role link declares the queryable complete. |
| `send_history_sample(handle, &HistorySample)` | One `FRAME` with one `RESPONSE` for a cached sample. The request stays open. |
| `end_history_query(handle)` | One `FRAME` with the `RESPONSE_FINAL`. The session then holds no request. |

The link raises no notice for a query, so `Notice` has no variant for one. After a pump the owner reads the query from the
session. `session().peer_request()` returns its id, and `session().peer_parameters()` returns its parameter string. The owner
drains the notices of the handshake before the request, and the request raises none.

The owner holds the cache. It calls `send_history_sample` once for each cached sample and then `end_history_query`. The link
writes the sample and keeps nothing. Each call checks the handle, then the send slot, then asks the session, and queues what
the session wrote. A refusal writes no byte of its own.

- **Refused by name.** A sample with no client role is `invalid-config`. A sample or an end with no request held is
  `unexpected-message`. A topic alias before the session is open is `not-open`. A sample while the send slot holds a batch is
  `send-busy`. A topic alias with a key over the bound is `over-bound`. A sample whose entity id is over `0x7F` is `encode`.
- **A refusal leaves nothing behind.** After a refusal that can be retried, the same call is queued. A refused sample leaves the
  request held and spends no sequence number, so its retry takes the number after the batch that filled the slot. A refused
  topic alias takes no alias slot.
- **One at a time.** The link holds one request, as the session does.

`just zenoh_rmw_durability_link_check` judges this. It drives a link over a scripted byte stream, fed whole and one byte at a
time. The stream carries the handshake and the two `REQUEST` frames of `scripts/lib/zenoh_rmw_durability_data.py`. The link
declares the topic alias and the history queryable. It takes each `REQUEST` the router forwarded and answers it with three cached samples and
the end. The exam builds the bytes from the session exam's builders and requires the link to write them. It judges 30 cases and
7 refusals, and it refuses 123 corrupted records. The test prints one line for each thing it did, and the exam compares the
lines with the transcript it builds.

What the exam does not show:

- A second request that arrives while the first is open is not judged. The session refuses it as `request-limit`, and the link
  closes on that refusal. The capture shows the publisher ending the first request before the second reached it.
  So the exam feeds the second request after the first is ended. A slow publisher could meet the overlap.
- No stock subscriber was served by a link, and no router accepted the link's declarations. The exam compares the bytes with the
  stock publisher's.
- The capture has depth 3 and a full cache. It does not show depth 1, keep-all history or a cache shorter than `_max`.
- The exam judges the link over a scripted byte stream, not a socket and not a component. No component holds a cache, no QEMU
  gate runs the link, and no live ROS run is checked in.

## Peer tokens

A Profile 0 session takes the liveliness tokens a peer declares and withdraws, and holds them by id. It holds no key,
so the storage arithmetic of `contracts/zenoh-link-limits` does not move. The decoder reads `Network::DeclareToken` and
`Network::UndeclareToken`, whose ids are in `contracts/zenoh-profile/v1`.

- **Declaration.** A token names its key in full, with the named bit set and no extension. The sender or the receiver
  mapping is read. A key alias is refused as `unsupported-message`, a wildcard key as `wildcard-keyexpr`, and an
  extension as `unsupported-extension`.
- **Withdrawal.** The decoder reads the two forms upstream writes: the wire-expression extension, null or restating the key,
  and the bare form behind the network QoS extension. A reserved flag is `malformed-message`, and an unnamed
  expression with a suffix is `invalid-keyexpr`. The session ignores any key a withdrawal carries.
- **Table.** `MAX_PEER_TOKENS` is 2. The session reports `TokenDeclared` and `TokenUndeclared`. A declaration under a held
  id, or past the table, is refused as `declaration-limit`. A withdrawal of an id not held is `unknown-declaration`.
- **Frames.** The table is journaled with the rest of a frame's changes. A frame refused midway leaves it as it was.
  Closing the session empties it.
- **Stays refused.** An INTEREST. A client-role session reads and answers it (see Answering an INTEREST), and a plain
  session still refuses it.

`just zenoh_tokens_check` judges this. The judge `scripts/lib/zenoh_tokens_exam.py` builds six frames from named values, and
the Rust test `zenoh_tokens::the_peer_tokens_exam` prints the values it decoded. Two frames carry bytes the
eclipse-zenoh 1.0.0 encoder wrote. No exam compares a token frame with the upstream crates in both directions;
`zenoh-peer-tokens-xcheck` plans that.

## Serial link

`SerialLink` in `components/lib/src/zenoh_serial_link.rs` is a `ByteLink` over a serial device. It sits between `LinkOf` and the
device, so the link and the session are unchanged. A serial line carries one z-serial frame for each batch and no length
prefix. The adapter removes the 2-byte length from each batch the link sends and restores it on each frame it delivers.

- **Send.** The adapter collects a batch, frames it with `zenoh_serial::encode`, and writes the frame in pieces of at most 52
  bytes, the payload of `serial-device` v2. A prefix of 0 or above 1500 resets the link before any byte reaches the device.
- **Partial write.** The adapter keeps the rest of a frame the device took in part. It writes the rest on the next `send` or
  `recv`. An open link calls `recv` on every pump. A closed link and a link with a full framer do not. While `write_pending()`
  is true, the owner calls `recv` with an empty buffer until it is false.
- **Receive.** The adapter reads at most 48 bytes, the data of `serial-device` v2, and feeds the framer's `Receiver` up to each
  sentinel. A frame that fails its checks is dropped and counted. A frame with no data is dropped and counted, because the
  link reads a zero length as an empty batch and ends.
- **Failure.** Any device error resets the link. An empty read is a would-block, not a failure.
- **No ring.** The adapter holds the last reply of the device and no more. QEMU's PL011 holds back host bytes until the guest
  reads, so a booted run cannot overrun it. A receive ring is a later item for a real UART.

`Device` is a trait with `write` and `read`. `just zenoh_serial_link_check` judges the adapter over a scripted device, and not
the driver.

### Device binding

`SerialDevice` in `components/lib/src/zenoh_serial_device.rs` implements `Device` over `serial-device` v2. It takes a `Peer`, the
trait of `pl011_probe`, which answers one 64-byte request with one 64-byte reply. A component supplies a peer over its endpoint
call. `serial-link-node` does so (see Serial link node).

- **Write.** A write of 1 to 52 bytes is one OP_WRITE request. A timeout reply is a prefix, so the call returns its count. A
  count over the length of the request is a bad reply.
- **Read.** A read is one OP_READ request whose length is the buffer, capped at 48. A count over that length is a bad reply.
- **Empty calls.** A call with no byte sends no request.
- **Refusals.** A reply of no-device is `NoDevice`. Every other refusal, and a read that times out, is `Fault`.
- **Invalid replies.** A missing reply, a reply that is not a valid v2 reply, and a count the request could not have moved are
  `BadReply`.
- **No wait.** The binding never waits and never retries. The adapter resumes the rest of a frame from the count of a write.

`just zenoh_serial_device_check` judges the binding. The judge builds each request from the layout of
`contracts/serial-device/v2`. It cannot tell a scripted peer from `pl011_serve::serve`, so no line shows which one the test's
`end` lines use.

### Serial link node

`serial-link-node` is a component of the composition `sel4-serial-link`, generation 181. It is `sel4-serial` with the probe replaced
by the node and the 16550 driver removed. The node holds one endpoint to the PL011 driver, `link-pl011-rpc`, and supplies it as the
`Peer` of a `SerialDevice`. The logic is `run` in `components/lib/src/zenoh_serial_node.rs`, and a host test judges it.

- **Session.** The node opens a connector session with the ZID `0102..10`, a lease of 10 seconds and the first sequence number 0. It
  writes the INIT_SYN, reads the INIT_ACK, writes the OPEN_SYN and reads the OPEN_ACK. It then queues a session CLOSE of reason 0.
  It publishes and subscribes to nothing.
- **Lines.** The component prints `role connector`, `session open`, `session closing` and `session closed`, each behind
  `[serial-link]`. A failure prints `[serial-link] fail:` and exits 1.
- **Resident.** After `session closed` the node yields forever, because `init` ends the boot when a resident instance ends.
- **Closed link.** A closed link does not call `recv`, so the node finishes a part-written CLOSE itself.
- **Limit.** If the OPEN_ACK reaches the node 2500 ms or more after the OPEN_SYN, the link writes a KEEP_ALIVE before the CLOSE.
  One `pump` call receives and ticks, so the node cannot close in between. The host acceptor requires three frames, so the gate
  fails closed on it.

The host end of the plane is `scripts/lib/zenoh_serial_acceptor.py`. It reads the three frames as z-serial frames. It requires the
INIT_SYN of the `links` exam for a batch of 512 bytes. It requires the OPEN_SYN that echoes its cookie, and then the CLOSE. It
answers an INIT_ACK and an OPEN_ACK. `just zenoh_serial_acceptor_check` judges it on the host and refuses 79 corrupted connectors.
`just sel4_serial_link_graph_check` boots the composition under QEMU with the second serial port attached to the acceptor. The gate
requires the bytes the guest wrote to equal the three frames and the answer to equal the two. It pins no count of executables,
grants or slots for the root.

The evidence branch holds signed CI records of `sel4_serial_link_graph_check` with `passed = true`, the first observed on 2026-12-24.
Each counts 3 cases and 110 bytes, so the booted node wrote the three frames and read the two answers. The branch keys a record by
closure digest, so a later change to a closure input adds another record. The stack of 32768 bytes comes from the
host sizes of the link and the adapter and is not measured on seL4. The runs passed with it, and no run measures the margin. The
arm does not show that the node is running when the shell answers.

## Limitations

- `sel4-zenoh` crosses the loopback backend, so there is no packet capture there. The
  nodes' reported batches observe their codecs and session at the service's
  application boundary, not the stack's wire, and the guest chooses what it
  prints. `sel4-zenoh-external` is the composition with a capture.
- `sel4-zenoh`'s evidence is the nodes' own reports at the service boundary. Under
  QEMU the exam accepts the booted guest.
- The external exam runs on QEMU user networking, not a physical NIC. Its translation
  of the guest's connection to the host's loopback is not the wire a real network
  shows. It covers one peer: `eclipse-zenoh` 1.0.0, peer mode, scouting and gossip off.
- A Zenoh ID ending in `0x00`, or all zero, is refused: upstream holds it as a
  little-endian integer, drops trailing zero bytes and refuses zero, so the bytes
  would not round-trip.
- The graph session and graph are observed by replaying three captured sessions of one peer, `rmw_zenoh_cpp`
  0.6.10 on zenoh 1.10.1, on one host. No live rmw_zenoh peer runs in CI. The captured peer's graph was
  visible over one direct link with no router and no gossip, in one run.
- The plain link, `zenoh_link.rs`, cannot carry a graph session, because it matches `Event` exhaustively.
  The graph link does. No component, composition or QEMU gate runs it, so it is judged on the host over a
  scripted byte stream.
- The graph counts the subscriptions a publisher matches and the publishers a subscription matches, and raises no
  matched event. The link answers
  no query, and neither does the service. A client-role plain link declares tokens, as the client role section says, and
  serves a ROS service call, as the section on serving a call over a link says. In one earlier run,
  with no token declared, `ros2 topic list` and `ros2 node list` showed no Slime node, and `ros2 topic echo` received the
  Puts of a Slime publisher.
- The data session is observed by replaying two captured sessions, one talker and one listener, of
  `std_msgs/String` over a direct link. Live probes on one host showed more, with no CI evidence. A
  best-effort subscriber received the Puts. A peer that reconnected sent no second `INTEREST`. A Slime
  peer that dialed `rmw_zenohd` as a peer got no sample through, and one that announced itself as a client
  got all 12. A session writes a client `INIT` only with the client role, which the link a component uses does not take yet.
- A peer waits about 10 s for the answer to its `INTEREST`. A `FRAME` whose answer the session cannot write
  is refused whole. `ZENOH_ROUTER_CHECK_ATTEMPTS=0` stopped the one peer from exchanging data in the probes, and a
  value of 1 did not.
- No router, scouting, service or action interoperability, or transport security, and no Raspberry Pi 5
  claim. The scouting codec is host-only: no node sends or answers a SCOUT. The ROSIDL importer and RIHS01 generator are not here: the demo contract's checker derives
  those values.

## Verification

- `just zenoh_encoder_check` — all 17 upstream-encoded corpus batches
  reproduced byte for byte, after the host reference `scripts/lib/zenoh_wire.py`
  reproduces them; 7 named refusals;
- `just zenoh_session_check` — 5 scenarios and 7 refusals;
- `just zenoh_cdr_check` — the demo fixture's 4 samples and 7 malformed inputs;
- `just zenoh_transport_check` — 6 scenarios and 7 refusals over a scripted link;
- `just zenoh_composition_check` — 15 authority facts on the derived manifest;
- `just zenoh_stock_check` — the session against the batches a stock eclipse-zenoh
  1.0.0 peer put on a TCP stream;
- `just zenoh_links_check` — a link built from each named configuration: the stock
  peer's fragments reproduced byte for byte, payloads up to 256 MiB reassembled, the
  tables and notice queue filled to their limits at 9, 256, 65535 and 65536, and 94
  refusals by name and class, each judged on a link and on its session;
- `just zenoh_undeclare_check` — the whole session a stock eclipse-zenoh 1.0.0 peer sent,
  including its `UndeclareSubscriber` that names the subscriber by id alone behind the
  network QoS extension, which the host reference reproduces byte for byte, and ten
  variants of it refused by name and class;
- `just zenoh_qos_check` — the 12 QoS values a `PUSH` can state (each priority, then Block and express alone
  and together), each written by the encoder as the host reference `scripts/lib/zenoh_wire.py` writes it
  and decoded to the same value, and 3 malformed extensions refused by name and class;
- `just zenoh_congestion_check` — a Drop publication discarded and counted when the send slot is busy, a Block
  one refused as `SendBusy`, the frame before and the frame after three discards equal to the host reference
  with the next sequence number, and the retry limit on the fourth stalled send with Block publications
  refused between the pumps;
- `just zenoh_priorities_check` — 5 frames on a link that negotiated lanes (priorities 0, 2, 2, 5 and an express 7),
  each compared with the host reference `scripts/lib/zenoh_lanes_exam.py` and `scripts/lib/zenoh_wire.py` byte for
  byte, 2 frames on a link without lanes, 2 frames that leave a queue, the drain orders `4,2,3,1,5` and `12,11`, 2
  counts of a full queue, and 3 refusals by name and class. The judge refuses 88 corrupted records;
- `just zenoh_best_effort_check` — 4 best-effort frames and one reliable frame, each compared with the host references
  `scripts/lib/zenoh_lanes_exam.py` and `scripts/lib/zenoh_wire.py` byte for byte, among them the second frame of a
  lane, the first of another and the frame after a discard, the reliable lane of priority 2 still counting from the
  `OPEN` number, 2 counts of discarded publications, and 4 refusals by name and class (a busy Block publication, a
  link without lanes, a closed link and, on a link that reassembles, a Put that needs fragments). The judge refuses
  59 corrupted records;
- `just zenoh_send_window_check` — a link with a window of 1 and one with a window of 2, over a scripted stream that
  takes at most the bytes it is given. Four frames, each read from the stream's own log and compared with the host
  reference `scripts/lib/zenoh_wire.py` byte for byte, and the order the stream took them, 9000, 9001 and 9002, with
  the frame after two discards carrying the next number. Eight counts: a discard at a window of 1, a discard and a
  refused Block publication at a window of 2, the queue held after a refused `drain`, the link open after a refused
  `close`, and the free slots after 10 bytes of the first frame, after exactly the first frame and after both. Four
  refusals by name and class. The judge refuses 67 corrupted records;
- `just zenoh_queries_check` — the 14 batches two stock eclipse-zenoh 1.0.0 peers sent, one answering a query and one
  asking it, replayed into sessions of ours, with the host reference `scripts/lib/zenoh_queries_exam.py`
  reproducing the queryable declaration, request, both responses, final response and undeclaration byte for byte,
  and 15 variants refused by name and class;
- `just zenoh_tokens_check` — six token frames built from named values and decoded to those values, three scenarios of
  the session's token table by id, and eight variants refused by name and class. Two frames carry bytes the
  eclipse-zenoh 1.0.0 encoder wrote. The judge `scripts/lib/zenoh_tokens_exam.py` refuses 43 corrupted records;
- `just zenoh_serial_acceptor_check` — the host acceptor of the serial link plane reads an honest connector in 5 chunkings and refuses
  79 corrupted ones. They include a flip of every byte of the three frames, a CLOSE of another reason, and a frame after the CLOSE;
- `just sel4_serial_link_graph_check` — boots `sel4-serial-link` and judges the node's four lines and both ends of the second serial
  port: 3 frames read and 110 bytes verified. The gate-control suite refuses 12 corrupted records of that evidence. Signed CI
  records show it passing;
- `just zenoh_serial_device_check` — 35 lines a Rust test prints from the device binding: 16 writes, 15 reads and 4 end lines. One
  write and one read send no byte. The first end line runs a connector link, and the second runs the adapter, both over
  `pl011_serve::serve` and a fake port. The last two call the binding over `serve` with no port. The judge builds each request from the
  layout of `contracts/serial-device/v2` and refuses 293 corrupted records;
- `just zenoh_serial_link_check` — 49 lines a Rust test prints from the adapter over a scripted device: 21 sends, 16 receives,
  a partial write, 2 bad length prefixes, and the first batch of a connector link. It also prints 8 device lines: 6 failures,
  an empty read and the end-of-stream answer. The judge derives each
  line from the z-serial host reference `scripts/lib/zserial_wire.py`, which reproduces 56 stock vectors first. It
  requires the connector's first batch to be the INIT_SYN of `scripts/lib/zenoh_links_exam.py`. The judge refuses 250
  corrupted records;
- `just zenoh_rmw_check` — 60 batches from three sessions of an `rmw_zenoh_cpp` peer, replayed into a graph
  session. The host reference `scripts/lib/zenoh_rmw_wire.py` writes every captured frame again byte for
  byte. The session's `INIT_ACK` and its silence after the handshake are judged. 11 variants are
  refused. It records 75 cases and 182 negative controls;
- `just zenoh_rmw_graph_check` — the 26 liveliness tokens of those sessions, read into a graph. The
  transcript is built from `scripts/lib/zenoh_rmw_graph.py`. It covers 12 QoS substrings, 8 synthetic
  tokens, 25 refused keys and a graph filled to its capacity. It records 106 cases and 196 negative
  controls;
- `just zenoh_rmw_link_check` — the same three sessions written to a graph link three ways: whole batches,
  one byte at a time and all at once. The bytes the link writes are judged to the byte. They are an
  `INIT_ACK` of 512 bytes, an `OPEN_ACK`, a `KEEP_ALIVE` at each quarter lease from 7500 ms, and a
  `CLOSE` of reason 5 at 60001 ms. A refused token is counted and the link stays open. A stream fault ends it, and every ending
  leaves 0 entities. It records 133 cases and 236 negative controls;
- `just zenoh_rmw_data_check` — two captured data sessions replayed into a graph session that holds one
  subscription. A talker's 11 samples are delivered and 28 other pushes are dropped. The `INTEREST` is
  answered with a `DeclareFinal`, and the 8 Puts a listener asks for equal what `scripts/lib/zenoh_wire.py`
  writes. 7 variants are refused. The captured batches reach the Rust through
  `contracts/zenoh-rmw-data/v1`. It records 140 cases and 208 negative controls;
- `just zenoh_xcheck_check` — the codec and session against the real eclipse-zenoh 1.0.0
  crates: the 17 corpus batches as upstream's encoder produces them, a 6000-case sweep
  (5993 compared, 7 refused as a non-canonical Zenoh ID, none differing), our decoder
  reading what upstream encodes, upstream reading and re-encoding ours, one 11-batch
  session, and eight Zenoh ID probes; 17 mutations of an honest transcript refused first.
  The harness is `verification/zenoh-xcheck`, a standalone crate outside the root
  workspace, so the upstream crates stay out of `Cargo.lock`, `just deny` and the
  closures. It fetches them from a registry, so the recipe is explicit and not in CI;
  `cargo deny` run on that crate reports `paste` as unmaintained (RUSTSEC-2024-0436) and
  Zlib-licensed transitive crates, which the root `deny.toml` does not allow;
- `just zenoh_rmw_client_check` — a connector with the client role against two handshakes of `rmw_zenohd`: 13 cases
  and 52 controls. A connector with no role still refuses them; explicit, not part of `all`;
- `just zenoh_rmw_token_check` — a client-role link declares the node and publisher tokens of a node, withdraws one and
  closes: 32 cases and 87 controls. No router runs, and a link with no role refuses a token; explicit, not part of `all`;
- `just zenoh_rmw_entity_check` — a client-role link declares the node, publisher, subscription, service server and service
  client tokens of a node, withdraws one and closes: 33 cases and 99 controls. No router runs; explicit, not part of `all`;
- `just zenoh_rmw_topics_check` — a client-role link writes three rounds of Puts on four topics of four `std_msgs` types, each
  publisher numbering its own messages: 25 cases and 85 controls. No router runs; explicit, not part of `all`;
- `just zenoh_rmw_nodes_check` — a client-role link declares the tokens of two nodes, one with node id 1 in the namespace
  `/robot`, withdraws one and closes: 28 cases and 92 controls. No router runs; explicit, not part of `all`;
- `just zenoh_rmw_discover_check` — a client-role link declares the node and publisher tokens of `slime_node` through a live
  `rmw_zenohd`, and `ros2` lists them while the session is open and not after it closes: 8 cases and 39 controls; an
  operator target, explicit, not part of `all`;
- `just zenoh_rmw_parity_live_check` — a client-role link declares six tokens through a live `rmw_zenohd`, and `ros2` shows
  two nodes, a subscription, a service server and client, and a namespaced publisher while the session is open and none
  after it closes: 17 cases and 60 controls; an operator target, explicit, not part of `all`;
- `just zenoh_rmw_live_check` — a client-role link against a live `rmw_zenohd`, a talker and a listener: at least 12
  cases and 38 controls. The checker starts the router and the nodes, the operator names them in four environment
  variables, and CI does not run it; an operator target, explicit, not part of `all`;
- `just zenoh_rmw_client_put_check` — a client-role link writes four Puts through the handshakes of two `rmw_zenohd` runs:
  25 cases and 66 controls. No router runs, and a link with no role still refuses an undeclared key; explicit, not part of
  `all`;
- `just zenoh_rmw_graph_put_check` — a graph link with the client role writes four Puts through the handshakes of two
  `rmw_zenohd` runs: 20 cases, 5 refusals and 68 controls. No router runs, and a graph link with no role still refuses an
  undeclared key; explicit, not part of `all`;
- `just zenoh_rmw_graph_token_check` — a graph link with the client role declares the node and publisher tokens of
  `slime_node` and withdraws one, through the handshakes of two `rmw_zenohd` runs: 26 cases, 6 refusals and 87 controls. No
  router runs, and a graph link with no role still writes none; explicit, not part of `all`;
- `just zenoh_rmw_graph_interest_check` — a graph link with the client role writes one `INTEREST` for the liveliness tokens
  and takes a router's answer of seven `FRAME`s: 13 cases, 4 refusals and 86 controls. No router runs, and a graph session
  with no role still refuses a token; explicit, not part of `all`;
- `just zenoh_rmw_leb64_check` — a Put's 64-bit time in the 9-byte form of `zenoh-codec` 1.0.0, for nine values up to
  2^64-1. The client and graph decoders read it and `history_response` writes it. The exam judges 27 cases and 8 refusals, and
  refuses 105 controls. No router runs, and a padded form and the standard 10-byte form stay refused; explicit, not part of
  `all`;
- `just zenoh_rmw_router_link_check` — a client-role link against two runs of `rmw_zenohd` with a talker: 52 cases, 5
  refusals and 120 controls. The plain decoder still refuses the timestamp without the role; explicit, not part of `all`;
- `just zenoh_scouting_check` — a codec for the SCOUT and HELLO datagrams of Zenoh scouting against the bytes a stock
  eclipse-zenoh 1.0.0 peer wrote and answered: 78 cases, 29 refusals and 276 controls. No socket runs; explicit, not part
  of `all`;
- `just zenoh_linkstate_check` — a codec for the link-state body of an `OAM` message against 21 bodies that stock
  eclipse-zenoh 1.0.0 peers and routers wrote while they gossiped: 118 cases, 38 refusals and 385 controls. No socket runs;
  explicit, not part of `all`;
- `just zenoh_rmw_booted_check` — the `sel4-zenoh-rmw` boot: 17 cases and 65 controls, and the arm under QEMU;
  explicit, not part of `all`;
- `just zenoh_router_boot_check` — the `sel4-zenoh-router` boot: 20 cases and 67 controls, and the arm under QEMU;
  explicit, not part of `all`;
- `just rpi5_ros2_zenoh_check` — the QEMU exchange; explicit, not part of `all`;
- `just zenoh_external_check` — the guest connecting out to a stock listener, judged
  from the composition, a packet capture and the listener's record; explicit, not part
  of `all`.
