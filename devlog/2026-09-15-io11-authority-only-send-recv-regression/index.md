# IO11 TCP: real-transfer dispatch regressed IO4's authority-only `OP_SEND`/`OP_RECV` accounting

| Field | Value |
|---|---|
| Date | 2026-09-15 |
| Kind | Defect |
| Status | Verified |
| Scope | `components/services/network-service/src/main.rs` (`dispatch`, `OP_SEND`/`OP_RECV` arm) |
| Work items | 01a08ff0-0bae-741e-9318-331fdafe0b96 |
| Gates | `just io_network_check` |
| Trigger | First run of the production checker's `authority` arm (`check-sel4-io-network-plane.py --arm authority`) after `network-service`'s dispatch logic was extended with IO11's real TCP transfer path |
| Baseline | Before IO11, `OP_SEND`/`OP_RECV` on any capability other than a `TCP_LISTENER` succeeded unconditionally as pure accounting (no real socket, no real transfer) once rights and holder/epoch checks passed; IO4's `io-network-probe` depends on exactly this for its DNS-resolved TCP, UDP, and DNS-record capabilities |

## Summary

`network-service`'s IO4 authority-plane composition (`sel4-io-network`, generation 53) binds the service to a loopback that performs no link operation at all; its own test component, `io-network-probe`, connects to a DNS-resolved TCP destination and expects both `OP_SEND` and `OP_RECV` to succeed as pure capability accounting, never a real transfer. IO11's dispatch rewrite added a real transfer path gated on `cap.socket.is_some()`, but for the `None` case (a listener, UDP endpoint, or DNS-resolved TCP capability, all of which never claim a real smoltcp socket) it returned `STATUS_UNSUPPORTED` instead of the prior unconditional success. This broke `io-network-probe`'s own `fail: tcp transfer` check on the authority-only plane the IO11 change was never meant to touch. Fixed by narrowing the `STATUS_UNSUPPORTED` case to exactly `CAPABILITY_TCP_LISTENER` (the one case the pre-IO11 code already special-cased), and treating every other no-socket capability's `OP_SEND`/`OP_RECV` as an accounting-only success, exactly as before.

## Observable symptom

- Command: `python3 scripts/check/check-sel4-io-network-plane.py --arm authority` (the `authority` arm of `just io_network_check`, run directly after `--arm tcp` was confirmed passing, to check whether IO11's `network-service` changes affected the unrelated IO4 plane)
- Expected: `io-network-probe`'s full sequence (TCP-over-DNS connect, `OP_SEND`, `OP_RECV`, exact-destination refusal, DNS resolution and budget refusal, UDP connect, socket-budget refusal, close, shutdown) completes and reports `closed capabilities=4 shutdown=1`.
- Observed: `seL4 I/O network plane check: failure marker in serial transcript: '[io-network-probe] fail: '`; a dedicated debug run (`run_plane` invoked directly, bypassing the checker's lack of a transcript path for this arm) showed the exact line `[io-network-probe] fail: tcp transfer`, immediately after `[io-network-probe] tcp capabilities=1 rights=connect,send,recv`.
- Exit/fault/serial evidence: `io-network-probe`'s own `fail()` handler writes `[io-network-probe] fail: <reason>` and exits 1; the reason string `tcp transfer` pins the failure to its `OP_SEND`/`OP_RECV` loop over the DNS-resolved TCP capability.

## Investigation log

| Step | Observation | Consequence |
|---|---|---|
| 1 | Ran `--arm authority` directly after confirming `--arm tcp` passed, specifically to check whether `network-service`'s shared dispatch code (used by both compositions) had regressed the unrelated authority-only plane. | Immediate failure, confirming a cross-composition regression from a change scoped to IO11 alone. |
| 2 | The checker itself has no `--transcript` option or `report_transcript` call for the `authority` arm (`run_authority_arm` passes no `before_reject` to `match_marker_contract`), so the failing serial output was not visible from the checker's own output. Wrote a small standalone script directly calling `run_plane` with the same image and terminal condition to capture the full transcript. | Found `io-network-probe`'s exact fail reason: `tcp transfer`, immediately after its own `OP_CONNECT` to a DNS-resolved destination succeeded. |
| 3 | Read `io-network-probe/src/main.rs` and confirmed it holds no literal-IPv4 destination at all — every one of its capabilities is DNS-resolved (`address_kind: ADDRESS_DNS`) — and that it expects `OP_SEND`/`OP_RECV` on its TCP capability to return `status_detail == 0`. | Established the exact contract IO11's dispatch rewrite needed to preserve for this capability shape. |
| 4 | Read `dispatch`'s `OP_SEND`/`OP_RECV` arm as rewritten for IO11 and found the `cap.socket` `None` branch (added for IO11, covering any capability without a real smoltcp socket) unconditionally returned `STATUS_UNSUPPORTED`, where the pre-IO11 code only did that for `CAPABILITY_TCP_LISTENER` specifically and otherwise fell through to an unconditional accounting-only success. | Isolated the exact line: the `None`-socket branch had over-generalized the listener-only special case to every authority-only capability kind. |

## Root cause

Before IO11, `dispatch`'s `OP_SEND`/`OP_RECV` arm denied only `CAPABILITY_TCP_LISTENER` with `STATUS_UNSUPPORTED`; every other capability that passed the holder/epoch/rights checks succeeded unconditionally as pure accounting, because no capability kind before IO11 ever carried a real transfer to attempt. IO11 added `cap.socket: Option<SocketHandle>` and gated the new real-transfer path on `cap.socket.is_some()`. The `None` arm — meant to catch listeners, UDP endpoints, and DNS-resolved TCP destinations, none of which claim a real socket under IO11's own literal-IPv4-only gating — was written as `STATUS_UNSUPPORTED` by analogy to the old listener-specific case, rather than preserving the old code's actual behavior (deny only listeners; succeed as accounting for everything else without a socket). This silently broke IO4's authority-only contract for every capability kind except `TCP_LISTENER`.

## Changes

| Area | Change | Restored invariant |
|---|---|---|
| `components/services/network-service/src/main.rs`, `dispatch`'s `OP_SEND`/`OP_RECV` arm | `STATUS_UNSUPPORTED` is now returned only when `cap.kind == CAPABILITY_TCP_LISTENER`, checked before the socket-presence branch. | Listener capabilities are denied exactly as before IO11. |
| Same | The `cap.socket == None` branch (for any non-listener capability without a real socket: UDP endpoint, DNS-resolved TCP, DNS record) now increments `observed.packets` and returns `(0, CAPABILITY_NONE, 0)` — accounting-only success — instead of `STATUS_UNSUPPORTED`. | IO4's authority-only `OP_SEND`/`OP_RECV` contract is restored exactly as it existed before IO11's dispatch rewrite. |

## Regression guards

| Risk | Guard | Failure signal |
|---|---|---|
| A future change to `dispatch`'s shared `OP_SEND`/`OP_RECV` path again over-generalizes a listener-specific or TCP-specific case to authority-only capabilities | `just io_network_check` (both arms, `authority` and `tcp`) | `io-network-probe`'s `fail: tcp transfer` (or an analogous fail marker) on the authority arm; both arms are run together via `--arm all` specifically to catch this class of cross-composition regression. |

## Verification

| Command/scenario | Result | Evidence class |
|---|---|---|
| `python3 scripts/check/check-sel4-io-network-plane.py --arm authority` | Passed: `io-network-probe`'s full sequence completes, `closed capabilities=4 shutdown=1` | Direct |
| `python3 scripts/check/check-sel4-io-network-plane.py --arm tcp` | Still passed after this fix (re-run to confirm no new regression from narrowing the `STATUS_UNSUPPORTED` case) | Direct |
| `cargo build` (aarch64-sel4-minimal target, `network-service`) | 0 warnings | Direct |
| `cargo fmt --check` | Clean | Direct |

## Decisions

- Decision: Special-case `CAPABILITY_TCP_LISTENER` explicitly by kind, rather than inferring "listener" from some other property of a socket-less capability.
- Rationale: Matches the pre-IO11 code's own check exactly (`cap.kind == CAPABILITY_TCP_LISTENER`), preserving byte-for-byte the one denial IO4's tests actually depend on, while every other socket-less capability kind returns to its pre-IO11 accounting-only success.
- Rejected alternative: Adding a `#[allow]`-style special case only for the specific DNS-resolved-TCP shape `io-network-probe` exercises — rejected as narrower than necessary; the pre-IO11 contract covered every non-listener capability kind, and the fix should restore that whole contract, not just the one shape a single test component happens to exercise.

## Open risks and follow-ups

- [ ] This regression was caught only because the `authority` and `tcp` arms were both run together (`--arm all`) as part of this session's own verification discipline; a change touching `network-service`'s shared dispatch code that runs only `--arm tcp` in isolation would not have caught it. `just io_network_check` (the default `--arm all` invocation) remains the correct narrow gate for any future `network-service` dispatch change.

## Artifacts and provenance

- Focused report: none.
- Raw transcript: none retained; the failure was diagnosed via a standalone script calling `run_plane` directly, not saved as a repository artifact.
- Serial/debugger/model output: none captured as a sibling file.
- Related work item: `IO11` (01a08ff0-0bae-741e-9318-331fdafe0b96).
