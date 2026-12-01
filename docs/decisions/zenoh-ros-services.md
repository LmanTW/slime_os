# Zenoh Profile 0 carrying ROS services

**Status:** Proposed
**Related work items:** none yet for the services items. The planning PR that lands the first one follows this record.
`zenoh-parity-tokens` (`01a2169e-731e-71ab-bfb9-8323b3b7fa10`) already writes the service server and service client
tokens. `zenoh-queryables` (`01a208f8-8fee-75a7-a7db-ea499dafbd6a`) carries one stock query and is pinned to that form.
`zenoh-parity-topics` (`01a22d1c-7aea-7045-b543-9b5297fd0333`) gives the key a service name and a type hash need.
[The Profile 0 transport record](zenoh-profile0-transport.md) owns the session.

## Context

A ROS 2 service call over `rmw_zenoh_cpp` is a Zenoh query. The server declares a queryable and a liveliness token of
kind `SS`. The client sends a `REQUEST`, and the server answers with a `RESPONSE` and a `RESPONSE_FINAL`.

One run on this host, with `rmw_zenohd` 0.6.10-r1, `demo_nodes_cpp` 0.36.6 and a real `add_two_ints_server` and
`add_two_ints_client`, gave the client `Result of add_two_ints: 5`. A packet capture of the loopback stream shows what
the call writes. The run is a probe and not a fixture: the bytes are in no checked-in file.

| Message | What the capture shows |
| --- | --- |
| `REQUEST` | The header carries the extension flag. The extensions are the network QoS, a mandatory target of value 2, and a timeout of 600000 ms. The target is `AllComplete` in Zenoh's `QueryTarget`. |
| Query body | The header carries the consolidation flag with value 1, which is `None`, and the extension flag. The extensions are a body of 21 bytes and a 33-byte attachment. The body is one byte of `0x00`, a 4-byte CDR header, and `a = 2` and `b = 3` as two 8-byte integers. The probe did not establish what the leading byte means. |
| `RESPONSE` | The key in full, the network QoS, and the responder extension. The reply is `0x04`. The put is `0x81`, which carries the attachment extension, then the 12-byte CDR of the sum. |
| `RESPONSE_FINAL` | The request id and the network QoS. |

The attachment of the `REQUEST` and the attachment of the `RESPONSE` hold the same sequence number, which is the
client's own. This is how the client matches a reply to its call.

The Profile 0 decoder refuses this exchange in four places. `request_extensions` takes the QoS and the timeout and
refuses the target. `query_body` refuses any extension on the query and any consolidation but latest. `response`
takes a put with no extension and refuses `0x81`. The graph session reads no `REQUEST`, `RESPONSE` or
`RESPONSE_FINAL` at all. The queries exam pins one of the four, the target on the `REQUEST`, as `refuse-request-target-extension`. The query
extension, a consolidation other than latest and the put of `0x81` are refused by the decoder with no case that judges
them, and the item `zenoh-queryables` binds only the exam's 15 cases.

## Decision

The human chose to carry the server direction first. The decisions below hold for both directions.

1. **ROS services are carried by the plain session with the client role.** The role already gates the timestamp of a
   Put and the INTEREST. Gating the ROS forms the same way leaves every stock refusal as it is, so no pinned
   requirement is superseded. A session with no client role refuses the forms as it does today. Only one of those
   refusals has a case in the queries exam, so the first services item adds a case for each of the other three before
   it relies on this promise.
2. **The graph session is not extended.** It has no query path, and a second one would repeat the first.
3. **A slice has one direction.** The server and the client each need new bytes in both directions, and the two
   are judged by two different ROS demo nodes.
4. **The exam replays one capture of each demo node.** The bytes come from a run of `rmw_zenohd` with the pinned
   demo nodes, checked in as a fixture with its provenance, as `zenoh_rmw_router_data` is. Until it exists, no
   judge can tell whether the Rust writes what ROS reads.

## Alternatives considered

- **Server first, chosen.** A Slime component answers `add_two_ints`. The plain session already declares a queryable and
  answers a request, so the new bytes are the target, the query body and attachment on the request, and the attachment
  on the response. The stock `add_two_ints_client` would call it, so the result is visible without a Slime client. It is
  not yet known whether a router forwards that client's `REQUEST` to a queryable declared through an alias, because
  the queries item judges only a stock peer. The human chose it.
- **Client first.** A Slime component calls a ROS service. It writes the `REQUEST` with the target, the body and the
  attachment, and reads the `RESPONSE`. It needs the `SC` token and a way to number its calls, and the stock
  `add_two_ints_server` is the peer that checks it. It reuses less of what the session has.
- **Both in one item.** One item and one exam hold the two directions. It is the larger change, and a failure in one
  direction blocks the other.
- **Extend the stock query path.** Admitting the ROS forms for every session saves the role gate. It retires
  refusals the queries item binds, such as `refuse-request-target-extension`, and changes what a stock peer is told,
  so it is rejected.
- **Wait for the graph session to read queries.** It would give one path for ROS and for the stock peer. No item plans
  it, and it blocks services on an unrelated change.

## Consequences

- Services come in two items, each with its own exam, capture and recipe. Actions follow from them, because an action is
  three services and two topics.
- The first item changes the encoder and the decoder of the plain session behind the client role. A session with no
  role keeps its bytes and its refusals.
- The CDR of a request and of a reply is the caller's. The link carries bytes and a type hash and parses no message.
- A service name and a type hash are keys. The key builder of `zenoh-parity-topics` and the `SS` token of
  `zenoh-parity-tokens` give them, and this record adds no builder.
- The attachment is the 33-byte form of a Put. The client numbers its calls, so two calls in flight must not share a
  number.
- A call has a timeout of 600000 ms in the capture. A request that gets no answer is the caller's to cancel, and the
  link holds one request at a time, as the queries item does.

## Revisit when

- A capture of a router that forwards a `REQUEST` to a Slime queryable shows a form this record did not read.
- The queries item is superseded, so that the role gate is no longer needed.
- Actions need a concurrent request that the one-request limit refuses.
