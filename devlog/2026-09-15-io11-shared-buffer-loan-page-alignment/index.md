# IO11 TCP: `network-service` loaned the exact payload byte count instead of a page-rounded length

| Field | Value |
|---|---|
| Date | 2026-09-15 |
| Kind | Defect |
| Status | Verified |
| Scope | `components/services/network-service/src/main.rs` (`send_data_descriptor`), `components/testkit/io-tcp-probe/src/main.rs` (`recv_payload`) |
| Work items | 01a08ff0-0bae-741e-9318-331fdafe0b96 |
| Gates | `just io_tcp_check` |
| Trigger | First end-to-end `OP_RECV` round in IO11's real TCP data plane, receiving the echoed payload back from the peer |
| Baseline | `slime-root`'s shared-buffer table (`shared_buffer.rs`'s `validate_page_range`) requires every loan's `length` to be a multiple of `PAGE_SIZE`; IO11 is the first `network-service` code path to loan a buffer sized by an arbitrary received-byte count rather than a fixed page multiple |

## Summary

`send_data_descriptor` (`network-service`'s path for handing a received TCP payload to its client) sealed a page-rounded shared buffer but then loaned exactly `payload.len()` bytes — 1608, 2144, 344, or whatever the actual received segment length happened to be — instead of the buffer's own page-rounded size. `slime-root`'s shared-buffer table rejects any loan whose `length` is not a multiple of the page size, so every receive round after the client's own first (page-aligned, 4096-byte) send failed with `SharedBufferError::BadRange` (`class=range`, syscall code `-4`). Fixed by loaning the full page-rounded buffer size while keeping the `DataDescriptor.length` field as the exact byte count, so the receiver still knows how much of the mapped page is real payload; `io-tcp-probe`'s `recv_payload` was updated to map a full page but copy out only `descriptor.length` bytes.

## Observable symptom

- Command: `python3 scripts/check/check-sel4-io-network-plane.py --arm tcp` (via the debug harness, `/tmp/opencode/debug_tcp_run.py`)
- Expected: every `OP_RECV` round after the client's first successful send completes and hands the client a `DataDescriptor` naming a valid loan.
- Observed: `network-service`'s serial log showed repeated `SLIME_GRAPH ... class=range` denials on the loan syscall issued from `send_data_descriptor`, one per receive round after the first; the client's `OP_RECV` retry loop never made further progress.
- Exit/fault/serial evidence: `class=range` marker with syscall code `-4` from `slime-root`'s shared-buffer loan validation, observed directly in the QEMU serial transcript via the debug harness.

## Investigation log

| Step | Observation | Consequence |
|---|---|---|
| 1 | Confirmed the client's own outbound `OP_SEND` (a fixed 4096-byte, already page-aligned payload) succeeded every time, but the service's own `OP_RECV` replies toward the client failed intermittently after the first round. | Narrowed the defect to the receive-direction loan specifically, not the shared-buffer mechanism generally. |
| 2 | Read `shared_buffer.rs`'s `validate_page_range` in `slime-root` directly rather than guessing from the syscall error code alone. | Confirmed `length` must be `.is_multiple_of(PAGE_SIZE)` for any loan, with no exception for a loan shorter than one page. |
| 3 | Read `send_data_descriptor`'s loan call and found it passed `length` (the exact received byte count, e.g. 1608) directly as the loan's `length` argument, while the buffer itself had already been created and mapped at the page-rounded size. | The loan request and the buffer's actual size had silently diverged; the loan's own declared range was the bug, not the buffer's allocation. |
| 4 | Fixed the loan call to use `pages.max(1) as u64 * TRANSFER_PAGE` (the same page-rounded size already used to create and map the buffer) and re-ran. | Loan denials stopped; receive rounds began succeeding, exposing the next defect in the same investigation chain (the composition grant/slot-pin gap, recorded separately). |

## Root cause

`send_data_descriptor` (`components/services/network-service/src/main.rs`) created and mapped its shared buffer at a page-rounded size (`pages.max(1)` pages, via `shared_buffer_create`/`shared_buffer_map`), correctly sized for whatever byte count it was about to copy in. But its subsequent `shared_buffer_loan` call passed the exact byte length (`length`, i.e. `payload.len() as u64`) as the loan's own range, not the buffer's actual page-rounded extent. `slime-root`'s loan-validation path (`shared_buffer.rs`) requires every loan's `length` to be page-aligned regardless of how much of that range the receiver actually treats as meaningful data — a loan is a page-granularity capability over memory, and a sub-page-aligned range is simply not a representable loan. This function had never previously been exercised with a byte count that was not already a whole multiple of the page size, so the mismatch between "bytes actually received" and "pages actually mapped" had no prior path to surface.

## Changes

| Area | Change | Restored invariant |
|---|---|---|
| `components/services/network-service/src/main.rs::send_data_descriptor` | Loan call now uses `loan_length = pages.max(1) as u64 * TRANSFER_PAGE` (the buffer's actual page-rounded size) instead of the exact byte count. | Every loan this function issues is page-aligned, matching the buffer it actually created. |
| `components/services/network-service/src/main.rs::send_data_descriptor` | `WireDataDescriptor.length` still carries the exact byte count (`payload.len()`), unchanged. | The receiver still learns exactly how many of the mapped page's bytes are real payload, independent of the loan's own page-granular range. |
| `components/testkit/io-tcp-probe/src/main.rs::recv_payload` | Maps a full `TRANSFER_PAGE` via `shared_buffer_loan_map`, but copies out only `descriptor.length` bytes. | The client's own mapping matches what the service actually loans; it never assumes the loan's range equals the payload length. |

## Regression guards

| Risk | Guard | Failure signal |
|---|---|---|
| A future receive-direction loan reintroduces an exact-byte-count (non-page-aligned) `length` | `just io_tcp_check` | The gate's multi-round byte-exact transfer requires every `OP_RECV` round to succeed; a `class=range` denial on any round after the first would surface immediately as a stalled or failed receive. |

## Verification

| Command/scenario | Result | Evidence class |
|---|---|---|
| `just io_tcp_check` | Passed: multiple `OP_RECV` rounds succeed, byte-exact 4096-byte echo received | Direct |
| `cargo build` (aarch64-sel4-minimal target, `network-service` and `io-tcp-probe`) | 0 warnings | Direct |
| `cargo fmt --check` (both crates) | Clean | Direct |

## Decisions

- Decision: Keep `DataDescriptor.length` as the exact byte count and let the loan's own range be the page-rounded size, rather than changing the loan validator to accept sub-page ranges.
- Rationale: The shared-buffer table's page-granularity invariant is load-bearing elsewhere (mapping, accounting, reclamation all operate in whole pages); a receiver that needs the exact payload length already has a dedicated field for it in the descriptor, so nothing is lost by loaning the full page.
- Rejected alternative: Truncating or re-copying the payload into an exactly-page-sized buffer before loaning — unnecessary, since the buffer was already page-sized; only the loan call's own argument was wrong.

## Open risks and follow-ups

- [ ] This fix is scoped to `network-service`'s one receive-direction call site. A generic helper that always derives loan length from the buffer's own page count, rather than trusting each call site to compute it correctly, would close this class of bug repository-wide; not attempted here to keep the change narrow to IO11's own defect.

## Artifacts and provenance

- Focused report: none.
- Raw transcript: none retained.
- Serial/debugger/model output: none captured as a sibling file; the `class=range` marker was observed directly in an interactive QEMU serial stream via the debug harness and not saved.
- Related work item: `IO11` (01a08ff0-0bae-741e-9318-331fdafe0b96).
