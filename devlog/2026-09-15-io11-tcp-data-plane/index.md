# IO11 — QEMU TCP client byte stream over virtio-net: real data plane behind `network-service`

| Field | Value |
|---|---|
| Date | 2026-09-15 |
| Kind | Change |
| Status | Verified |
| Scope | `contracts/network-service/v1/` (schema, generated bindings), `components/proto/src/{lib,network_service}.rs`, `components/services/network-service/src/main.rs`, `components/testkit/io-tcp-probe/src/main.rs`, `components/lib/src/link_frames.rs`, `scripts/lib/link_peer.py`, `scripts/check/check-sel4-io-network-plane.py`, `scripts/check/check-sel4-gate-controls.py`, `contracts/system-spec/v1/systems/sel4-io-tcp.zti`, `contracts/component-spec/v1/components/io-tcp-probe.zti`, derived generation-manifest and system-image-closure artifacts |
| Work items | 01a08ff0-0bae-741e-9318-331fdafe0b96 |
| Gates | `just io_tcp_check`, `just io_network_check`, `just io_link_check`, `just link_peer_check`, `just sel4_gate_control_check`, `just contracts_check`, `just test_host`, `just test_sel4_root` |
| Trigger | Implementing `IO11`'s real TCP data plane, the last dependency blocking `RP5` |
| Baseline | `sel4-io-tcp` (generation 54) previously existed only as IO3/IO0's link-attach composition (`devlog/2026-09-11-io11-link-attach/`); `network-service` had no real transfer path and no `DataDescriptor` wire type — `OP_SEND`/`OP_RECV` were authority-only accounting operations inherited from the IO4 design |

## Summary

`network-service` now runs a real smoltcp TCP client behind `virtio-net-driver` on the `sel4-io-tcp` composition: ARP, IPv4, ICMP echo reply, and a bounded byte-exact TCP client to `io-tcp-probe`'s one literal-IPv4 declared destination, with a second declared destination the QEMU peer itself refuses and a separate holder (`io-network-intruder`) proving an undeclared destination is denied locally before any frame leaves. A new `DataDescriptor` wire type (`contracts/network-service/v1/schema.zt`) carries a shared-buffer loan naming the exact TCP capability and byte length between client and service in both directions, replacing the previous bare-accounting `OP_SEND`/`OP_RECV`. `just io_tcp_check` observes the full claim end to end: interface up, ARP and ICMP echo answered, a 4096-byte payload sent and echoed back byte-for-byte across several TCP segments, the connection closed cleanly, the second destination refused by the peer, and the plane ending healthy — while `just io_network_check`'s authority-only arm (a different composition, generation 53) continues to pass unchanged. Four independent, real defects were found and fixed in the course of this work, each recorded in its own sibling Defect entry (`RxSlots` delivery order, the QEMU peer's repeated IPv4 identification, a shared-buffer loan's page-alignment, and a missing composition grant/slot for the service-to-client delegation), plus two further defects found only once the production checker itself — as opposed to the extended-timeout debug harness used for most of the investigation — was run to completion (an ICMP-timing hold regression and an IO4 authority-only `OP_SEND`/`OP_RECV` regression), plus one conformance gap against the work item's own exit-condition text (the second destination's refusal semantics). All seven are recorded as this entry's siblings; this entry covers the feature's final, correct, and fully verified shape.

## Changes

| Area | Change |
|---|---|
| `contracts/network-service/v1/schema.zt`, `gen_rust.zt` | New `DataDescriptor` wire type (64 bytes): `magic`, `version`, `flags` (`dataFlagLast`), `capability_kind` (`descriptorKindLoan`), `capability`, `loan_id`, `offset`, `length`, reserved. New constants `dataMagic`, `dataDescriptorBytes`, `descriptorKindLoan`, `dataFlagLast`, `knownDataFlags`. Regenerated `components/proto/src/network_service.rs`. |
| `components/proto/src/lib.rs` | New `valid_data_descriptor(...)` validator. |
| `components/services/network-service/src/main.rs` | `Capability` gained `socket: Option<SocketHandle>`; four pre-allocated `tcp::Socket`s with fixed 4096-byte rx/tx buffers registered in one `SocketSet` at startup. `OP_CONNECT`/`OP_LISTEN` claim a real socket only for an outbound TCP connect to a literal IPv4 destination — `OP_LISTEN`, UDP, and DNS-resolved TCP destinations remain authority-only, exactly as before this change. `OP_SEND`/`OP_RECV` dispatch to `transfer_send`/`transfer_recv` for capabilities with a real socket, deny `CAPABILITY_TCP_LISTENER`, and otherwise succeed as accounting-only (preserving IO4's contract). `transfer_recv` calls `send_data_descriptor`, which seals a shared buffer, loans it page-aligned, and delegates it to the client naming the exact TCP capability. `OP_CLOSE` closes the socket if the capability carries one. |
| `components/testkit/io-tcp-probe/src/main.rs` | Rewritten: connects to its literal destination, sends and receives 4096 bytes with byte-for-byte verification across however many TCP segments the exchange takes, closes the connection, exercises a second declared destination the peer itself refuses, holds the link resident long enough for the peer's own ARP/ICMP-echo schedule to finish, and shuts the session down. |
| `components/lib/src/link_frames.rs` | `RxSlots::take_ready` now returns frames in true delivery order (see the sibling `RxSlots` defect entry), required for TCP correctness under burst receive. |
| `scripts/lib/link_peer.py` | Full TCP responder: handshake, RFC 793 closed-port RST for any undeclared or peer-refused port, byte-exact multi-segment echo, clean FIN/ACK close, per-peer monotonic IPv4 identification, and a `Ledger.tcp_bytes_received`/`count_sent` surface for frame-level proof. |
| `scripts/check/check-sel4-io-network-plane.py` | TCP-arm marker chains and post-transcript assertions updated for the real byte-exact exchange, the peer-refused second destination, and a shape (not fixed-value) `cross_holder_refusals` count now that request/response timing is no longer artificially stretched by the fixed defects. |
| `scripts/check/check-sel4-gate-controls.py` | Pinned expected marker count for `sel4_io_network_plane` updated from 39 to 42 to match the combined authority+tcp chain growth. |
| `contracts/system-spec/v1/systems/sel4-io-tcp.zti` | New `io-tcp-probe-buffer-factory` grant (client's own send-side buffer factory); `network-tcp-probe-service` grant made `transferable = true` with a new `network-service`-side `slotPins` entry (see the sibling grant/slot defect entry); placement resource budgets raised to cover the new buffer/loan traffic. |
| `contracts/component-spec/v1/components/io-tcp-probe.zti` | `purpose`, `test.expectedResult`/`passFailCriteria`, and `runtime.resource` updated to match the rewritten component. |
| Derived artifacts | `contracts/generation-manifest/v1/compositions/sel4-io-tcp.zti` and every `contracts/system-image-closure/v2/closures/*.zti` regenerated from the above sources. |

## Regression guards

| Risk | Guard | Failure signal |
|---|---|---|
| The TCP data plane regresses (byte loss, reordering, wrong destination, undeclared destination reachable) | `just io_tcp_check` | Marker chain, byte-exact payload assertion, or frame-level ledger checks fail. |
| `network-service`'s shared dispatch code regresses IO4's authority-only contract | `just io_network_check` (both arms via `--arm all`) | `io-network-probe`'s `fail: tcp transfer` or an analogous authority-arm marker mismatch. |
| The IO3/IO0 link-attach plane regresses under the new receive-slot ordering | `just io_link_check` | Link-plane marker chain fails. |
| The QEMU test peer's own frame-level TCP responder regresses | `just link_peer_check` | Peer-side unit assertions fail. |
| Any seL4 plane gate (including this one) silently loses coverage | `just sel4_gate_control_check` | Mutation count or marker-count pin mismatch. |

## Verification

| Command/scenario | Result | Evidence class |
|---|---|---|
| `just io_tcp_check` | Passed: interface up, ARP answered, 5 ICMP echoes answered, 4096-byte payload sent and echoed back byte-exact across multiple segments, connection closed cleanly (FIN), second destination refused by the peer (RST), plane ends healthy | Direct |
| `just io_network_check` (`--arm all`: authority + tcp) | Both arms pass | Direct |
| `just io_link_check` | Passed | Direct |
| `just link_peer_check` | Passed | Direct |
| `just sel4_gate_control_check` | Passed: 45 gates reject 1835 mutated transcripts/layouts; 8 identity cases and 4 runtime cases pass | Direct |
| `just contracts_check` | Passed: all 42 generation-v5 manifests, protocol/component-spec/system-spec bindings current, zutai model-checks pass | Direct |
| `just test_host` | 343 passed, 0 failed | Direct |
| `just test_sel4_root` | 243 passed, 0 failed | Direct |
| `just fmt_check_all` | Clean | Direct |
| `just lint_all` | Clean (0 clippy warnings across components, boot-contracts, and both aarch64/x86_64 seL4 root/child targets) | Direct |
| `just machete` | Clean | Direct |
| `just deny` | Clean | Direct |
| `just typos` | Clean | Direct |
| `ruff check scripts/lib/link_peer.py scripts/check/check-sel4-io-network-plane.py` | Clean | Direct |

## Decisions

- Decision: Claim a real smoltcp socket only for an outbound TCP connect to a literal IPv4 destination, leaving `OP_LISTEN`, UDP, and DNS-resolved TCP destinations authority-only.
- Rationale: IO11's own scope is exactly "TCP client... to one exact generation-declared destination"; DNS resolution, listening, and UDP remain explicitly out of scope, and the existing IO4 authority-plane tests (a separate composition) already depend on those capability kinds staying accounting-only.
- Rejected alternative: A generic "claim a socket for any TCP connect" rule — rejected because `io-network-intruder`'s own destination-refusal tests use DNS-named TCP destinations specifically to prove the *local* authority boundary without ever touching the link; a generic rule would have required those destinations to also resolve to something, conflating two different proofs.
- Decision: Loan-back shared buffers in `send_data_descriptor` are never released.
- Rationale: The `NetworkCompletion` reply follows the descriptor immediately, before the client has mapped the loan, so there is no safe round-trip point to release at (unlike C7.6's `sample-lender`, which waits for an explicit "done" message). Acceptable because IO11's payload is bounded (4096 bytes each way, a handful of rounds), not an unbounded stream — reflected in the placement budget increase for `network-service`.
- Rejected alternative: Waiting for an explicit client acknowledgment before releasing the buffer — rejected as unnecessary protocol complexity for a bounded, already-budgeted exchange; revisit if IO11's scope grows to an unbounded stream.

## Open risks and follow-ups

- [ ] `send_data_descriptor`'s buffers are never released for the life of the task (see Decisions); acceptable only under IO11's bounded-payload scope, not an unbounded one.
- [ ] `network-service`'s TCP socket pool is a fixed `TCP_SOCKETS = 4`; socket exhaustion behavior beyond that bound is covered by `io-network-probe`'s existing socket-budget-refusal test on the authority plane, not independently re-verified here for the real-transfer path.
- [ ] Backend independence is explicitly not claimed, per IO11's own scope: one QEMU UDP-socket-backend peer is exercised, not real host networking or a second backend.

## Artifacts and provenance

- Focused report: none.
- Raw transcript: `/tmp/opencode/io_tcp_transcript_devlog.txt`, captured from the final clean `--arm all` run; not committed to the repository.
- Serial/debugger/model output: none captured as a repository sibling file.
- Related work item: `IO11` (01a08ff0-0bae-741e-9318-331fdafe0b96), closed by this entry's evidence together with its six sibling Defect entries dated the same day.
- Predecessor entry: [`devlog/2026-09-11-io11-link-attach/`](../2026-09-11-io11-link-attach/index.md), which established the IO3/IO0 link-attach composition this change adds a real data plane behind.
- Sibling entries (same investigation, same day): `2026-09-15-io11-rxslots-delivery-order`, `2026-09-15-io11-peer-ip-identification`, `2026-09-15-io11-shared-buffer-loan-page-alignment`, `2026-09-15-io11-tcp-probe-service-grant-slot`, `2026-09-15-io11-tcp-probe-icmp-timing-hold`, `2026-09-15-io11-authority-only-send-recv-regression`, `2026-09-15-io11-second-destination-peer-refusal`.
