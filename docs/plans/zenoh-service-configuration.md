# Zenoh service configuration

This plan names every value the Zenoh service fixes in code today, says who should own each one, and orders the work that
moves them. It describes no current behavior beyond the inventory. The work items own identity and state.

## Conclusion

A sample of the service is at most 12 bytes, and five layers fix that size. A 13-byte sample needs a change in the core, the
service, the link configuration and the limits record. The holder wire stops at 4080 bytes, so it needs a change only
above that.

The link library supports larger samples: a link in heap mode reassembles fragments. The service does not use it, because
`SERVICE` declares a fixed link of 12 bytes. The core cannot take a larger sample or a heap-mode link at all.

| Layer | What fixes the size | Where |
|---|---|---|
| Core | `Sample<P>` holds `[u8; P]` inline, and `Core::new` requires `P == params.bounds.payload` and refuses `params.fragments` | `components/lib/src/zenoh_service.rs` |
| Service | `PAYLOAD` is 12 and sizes `Core`, `OverLink` and the `Link` type | `components/services/zenoh-service/src/main.rs` |
| Link configuration | `SERVICE.lanes.limits.payload_bytes` is 12 in a fixed link | `components/lib/src/zenoh_link_limits_v3.rs` |
| Limits record | `Limits::honored_by` requires `ring_slots` and `sample_bytes` to equal the ceilings | `components/proto/src/zenoh_service_limits.rs` |
| Holder transfer | One 4096-byte data page carries a sample of at most 4080 bytes | `contracts/zenoh-service-client/v1` |

## Inventory

Owner names who decides the value after the work. `generation` is the limits record or the grants table the root serves.
`link` is a `LinkLimits` value. `build` is a ceiling the binary is compiled for. `contract` is a Zutai contract. `code` is
a value that stays in the component, and the reason is in the last column.

| Value | Now | Where | Owner after | Note |
|---|---|---|---|---|
| `HOLDERS` | 4 | `main.rs` | build ceiling, generation declares at most | Sizes `Core`, `Server`, rosters and name tables. |
| `ROWS` | 6 | `main.rs` | build ceiling, generation declares at most | Also sizes `TABLE_BYTES` and `PAGE_ROWS`. |
| `SLOTS` | 4 | `main.rs` | build ceiling, generation declares at most | Equal to the record now, because the core fixes it. |
| `PAYLOAD` | 12 | `main.rs` | link, then generation | A second literal 12 is `SERVICE.payload_bytes`. `CEILINGS.sample_bytes`, `Core`, `OverLink`, the `Link` type and `holders.rs` use the constant. |
| `STACK_BYTES` | 32768 | `main.rs` | link | Repeated in `SERVICE.stack_bytes`. |
| `CEILINGS.local_subscriptions` | 3 | `main.rs` | link | Repeated in `SERVICE.local_subscriptions`. |
| `Link` type arguments | 514, 2, 5, 129, 12, 8, 4 | `main.rs` | build | Repeat `SERVICE` by hand. `with_params` refuses a mismatch at start. |
| `max_keys`, `max_subscribers`, `outstanding_samples` | 2, 2, 4 | `zenoh_link_limits_v3.rs` | link | Already one place. |
| `local_subscriptions` | 3 | `zenoh_link_limits_v3.rs` | link | Already one place. |
| `zid` | `[0xb2; 8]` | `main.rs` | generation | The peer sees it. Two services would collide. |
| `cookie` | `[0xc0; 32]` | `main.rs` | code | A handshake nonce. It should vary, not be configured. |
| `gid` | `[0xe0; 16]` | `main.rs` | generation | Written into the attachment of each publication. |
| `lease_ms` | 2000 | `zenoh_node.rs` | link | Shared with the demo peer. |
| Peer address and port | `node::ENDPOINT`, `node::PORT` | `zenoh_node.rs` | generation | The service reaches one fixed peer. |
| `DEADLINE_MS` | 20000 | `main.rs` | code | A connect retry bound. |
| `CLOSE_PUMPS` | 64 | `main.rs` | code | A flush bound at exit. |
| `HOLDER_WAIT_MS` | 30000 | `holders.rs` | generation | How long a holder may stay unattached. |
| Network request timeout | 5 s | `main.rs` | code | One request to the network service. |
| `PUMP_BOUND` | 8 | `zenoh_service_server.rs` | code | A fairness bound for one pass. |
| `RING_BASE`, `DATA_BASE` | fixed addresses | `main.rs` | build | The network adapter's regions. |
| `BASE`, `STRIDE` | fixed addresses | `holders.rs` | build | One region pair for each holder. |
| Holder name length | 32 | `holders.rs` | contract | `Names` writes the literal 32. `main.rs` sizes its table from `grants::HOLDER_NAME_BYTES`. The two must agree. |
| `RING_BYTES`, `DATA_BYTES`, `QUEUE_SLOTS` | 4096, 4096, from wire | `zenoh-service-client/v1` | contract | The holder wire. |
| `maxSamplePayloadBytes` | 4080 | `zenoh-service-client/v1` | contract | The holder-facing cap. |

Read this table with three cautions:

- The `SERVICE` constant already holds the link figures in one place. `main.rs` repeats `payload`, `stack` and the
  subscription count beside it, and the `Link` type repeats the rest. Those repeats are the first thing to remove.
- A value marked `build` cannot become fully run-time. The link buffers are const generics. The binary is built for a
  ceiling, and the generation declares a value at or below it.
- A value marked `generation` needs a record field or a grants column that does not exist yet.

## Work

Two lanes run in parallel. Lane A covers the service core, the link and the limits record. Lane B covers the holder
transfer. A work item is named here only after it exists.

| Step | Change | After |
|---|---|---|
| A1 | The core holds a range into a buffer the owner lends, and `Core` loses `P`. | none |
| A2 | The core accepts a heap-mode link: it stores a peer's fragmented sample and sends a large publish as fragments. | A1 |
| A3 | `honored_by` accepts a `ring_slots` and `sample_bytes` at or below the ceiling. | A1 |
| A4 | The service builds its parameters from the declared limits and takes the reassembly heap from a root-granted region. | A2, A3 |
| A5 | The values marked `generation` in the inventory move into the record or the grants table. | A4 |
| B1 | Holders take and publish a sample of up to 8176 bytes in chunks over the 4096-byte page. | none for the contract and the adapter; A1 for the server half |

Lane B starts with the client contract and the adapter at once. Its server half waits for A1, because
`zenoh_service_server.rs` is written over `Core<P>`. A booted exchange of a sample above 12 bytes also needs A4.

## Known limits of this plan

- The 8176 figure is 8192 less 16. It is not two chunks of 4080 bytes, which is 8160. B1 must find what the 16 bytes
  are before it fixes a chunk size.
- A5 needs a human choice for each value marked `generation`: which belong in the limits record, which in the grants
  table, and which stay in code.
- A fifth holder is a separate decision. The roadmap holds it under `zenoh-service-gaps`.
