# IO11 TCP: `RxSlots::take_ready` picked the lowest slot index, not delivery order

| Field | Value |
|---|---|
| Date | 2026-09-15 |
| Kind | Defect |
| Status | Verified |
| Scope | `components/lib/src/link_frames.rs` (`RxSlots`, `RxSlot::Ready`) |
| Work items | 01a08ff0-0bae-741e-9318-331fdafe0b96 |
| Gates | `just test_host`, `just io_tcp_check` |
| Trigger | Implementing IO11's real TCP data plane over `virtio-net-driver`'s receive rings, first end-to-end burst-receive test |
| Baseline | `RxSlots::take_ready` returned the first `Ready` slot found by ascending array index; every prior IO3/IO0 consumer of this tracker only ever had one frame in flight per poll, so slot index and arrival order were always the same sequence |

## Summary

`RxSlots<N>` tracks which of `network-service`'s four fixed receive-frame slots are free, provisioned to the driver, or holding a delivered frame. Its `take_ready` handed the *lowest-index* `Ready` slot to the caller, not the one that arrived first. Under IO11's real TCP load a single poll round can leave more than one slot `Ready` at once, and slot reuse means a later-arriving frame can land in a lower-numbered slot than an earlier one still outstanding — so `take_ready` could hand the interface a newer segment before an older one, reordering the byte stream smoltcp's TCP socket sees. smoltcp then read the delayed segment as a stale duplicate and silently dropped it and its payload, which surfaced as the receiver hanging indefinitely waiting for bytes that had already crossed the wire. Root-caused by adding a delivery-order counter to `RxSlot::Ready` and making `take_ready` pick by that counter instead of array position; a regression test drives the exact reordering shape and the fix is directly verified by the passing `just io_tcp_check` byte-exact 4096-byte transfer.

## Observable symptom

- Command: `python3 scripts/check/check-sel4-io-network-plane.py --arm tcp` (via the debug harness at `/tmp/opencode/debug_tcp_run.py`, since the production checker's 240s timeout gave no transcript on failure)
- Expected: `io-tcp-probe` receives its echoed 4096-byte payload and reports `received bytes=4096 verified=1`.
- Observed: the client's `OP_RECV` loop never accumulated the full payload; the QEMU boot ran to the harness's extended watchdog timeout with `io-tcp-probe` still retrying `OP_RECV`.
- Exit/fault/serial evidence: no panic or fault marker — the guest was live-locked in a legitimate retry loop, waiting on bytes the peer had already sent and `network-service` had already received from the driver, just handed to the interface out of order.

## Investigation log

| Step | Observation | Consequence |
|---|---|---|
| 1 | Compared the peer's ledger (every frame it sent, in send order) against the bytes `io-tcp-probe` reported receiving; the client stalled partway through a multi-segment echo. | Ruled out a peer-side or checksum bug: the peer's own frames were correct and in order. |
| 2 | Added temporary `DEBUG`-prefixed instrumentation to `network-service`'s link/dispatch path and to the vendored `smoltcp-0.13.0` TCP socket (`slime_debug_window`/`slime_debug_history`/`slime_debug_ack_reject` history buffers), since the real checker's timeout gave no transcript to inspect. | Showed smoltcp rejecting a segment as a stale duplicate ACK on a sequence number lower than one it had already advanced past. |
| 3 | Traced the sequence number back through `network-service`'s receive-poll loop to `RxSlots::take_ready`, which iterates `self.slots` in ascending index and returns the first `Ready` match. | With four reusable slots and burst delivery, a later frame reusing a lower-numbered slot could be marked `Ready` and picked up before an earlier frame still sitting `Ready` in a higher-numbered slot — array position was standing in for arrival order and the two are not the same under reuse. |
| 4 | Reverted all vendored-smoltcp and component debug instrumentation (`rm -rf` of the vendored crate source, re-extracted clean from cargo's cache; confirmed `grep -c DEBUG` returns 0 across touched component sources) before writing the fix, to keep the change isolated to the actual defect. | Confirmed the regression is entirely inside `RxSlots`, not a smoltcp or driver defect. |

## Root cause

`RxSlot::Ready` carried only `len: usize`, with no record of when a slot transitioned into that state. `take_ready` (`components/lib/src/link_frames.rs:94`) used `self.slots.iter().enumerate().find(...)`-style ascending scan, implicitly treating physical slot index as a FIFO order. That invariant held only because every prior consumer of `RxSlots` never had more than one `Ready` slot at a time. IO11's TCP receive path can provision, fill, and re-provision the four slots fast enough that two or more are `Ready` simultaneously, and slot reuse (`provide`'s free-slot allocation) does not preserve index-to-arrival correspondence: a fresh provision can claim a lower index than an older, still-outstanding one. Handing the interface the lower-index slot regardless of when it actually filled reorders the byte stream before it ever reaches smoltcp.

## Changes

| Area | Change | Restored invariant |
|---|---|---|
| `components/lib/src/link_frames.rs`, `RxSlot::Ready` | Added an `order: u64` field, the slot's position in a strictly increasing delivery sequence. | A `Ready` slot now records *when* it filled, not just *that* it filled. |
| `components/lib/src/link_frames.rs`, `RxSlots<N>` | Added a `next_order: u64` counter, incremented and stamped onto the slot each time it is marked `Ready`. | The tracker, not the caller, is the single source of delivery order. |
| `components/lib/src/link_frames.rs::take_ready` | Changed from an ascending-index scan to `min_by_key` over `order` across every `Ready` slot. | `take_ready` always returns the earliest-arrived frame, independent of which physical slot holds it. |
| `components/lib/src/link_frames.rs`, `RxSlots` doc comment | Corrected: it previously asserted FIFO delivery order as an existing property: it was not, until this change made it one. | Documentation matches observed and now-tested behavior instead of an unverified claim. |

## Regression guards

| Risk | Guard | Failure signal |
|---|---|---|
| `take_ready` regresses to index order under slot reuse | `just test_host` (`cargo test -p slime-components --no-default-features`), new test `take_ready_returns_delivery_order_not_slot_index` | The new test drives a lower-index slot filling after a higher-index one and asserts the higher-index (earlier) delivery is returned first; a regression to index order fails it directly. |
| TCP byte-stream reordering under burst receive | `just io_tcp_check` | The gate's frame-level `ledger.tcp_bytes_received(echo_port)` assertion requires the exact 4096-byte pattern the client sent, in order; reordering at the slot layer would corrupt this even if the client's own self-report passed. |

## Verification

| Command/scenario | Result | Evidence class |
|---|---|---|
| `cargo test --manifest-path components/lib/Cargo.toml --lib --no-default-features link_frames` | 4/4 tests pass, including the new regression test | Direct |
| `just test_host` | 343 passed, 0 failed (includes the `slime-components` host crate) | Direct |
| `just io_tcp_check` | Passed: `received bytes=4096 verified=1`, frame-level ledger byte-exact match on the echo port | Direct |
| `cargo fmt --manifest-path components/lib/Cargo.toml -- --check` | Clean | Direct |

## Decisions

- Decision: Record delivery order on the slot itself (`RxSlot::Ready { order, .. }`) rather than in a separate parallel array or queue.
- Rationale: Keeps the state and its ordering key in the same enum variant, so a slot cannot be `Ready` without a valid order, and `min_by_key` is a direct, allocation-free scan over the fixed-size array this `no_std` tracker already owns.
- Rejected alternative: A separate FIFO queue of slot indices alongside the state array — rejected as a second source of truth that could desynchronize from `slots` under a future bug, where the enum-embedded counter cannot.

## Open risks and follow-ups

- [ ] `next_order` is a `u64` that never resets; not a practical exhaustion risk at any boot's lifetime, but not formally bounded either.

## Artifacts and provenance

- Focused report: none.
- Raw transcript: none retained; the vendored-smoltcp debug instrumentation used to root-cause this was reverted before this entry was written, per this repository's rule against leaving investigation scaffolding in source.
- Serial/debugger/model output: none captured as a sibling file; see the Investigation log for what was observed via the (since-reverted) instrumentation.
- Related work item: `IO11` (01a08ff0-0bae-741e-9318-331fdafe0b96), still `active` pending the remaining IO11 devlog entries and closure in this same session.
