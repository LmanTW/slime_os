# IO11 TCP: `network-service`'s side of the client endpoint grant carried no slot, so it could never be resolved as a delegation receiver

| Field | Value |
|---|---|
| Date | 2026-09-15 |
| Kind | Defect |
| Status | Verified |
| Scope | `contracts/system-spec/v1/systems/sel4-io-tcp.zti` (`network-tcp-probe-service` grant and `slotPins`) |
| Work items | 01a08ff0-0bae-741e-9318-331fdafe0b96 |
| Gates | `just contracts_check`, `just io_tcp_check` |
| Trigger | First attempt to have `network-service` send a `DataDescriptor` loan back to `io-tcp-probe` over the same endpoint the client's requests arrive on |
| Baseline | The `network-tcp-probe-service` grant previously carried `transferable = false` and only `io-tcp-probe`'s (the client's) side was pinned to a slot; the endpoint had only ever been used client-to-service, never for the service to delegate a capability back |

## Summary

IO11's real TCP receive path requires `network-service` to delegate a fresh shared-buffer loan back to `io-tcp-probe` over their shared endpoint — something the composition's original authority-only design never needed, since the pre-IO11 protocol carried no capability transfer server-to-client. Two composition gaps blocked this: the `network-tcp-probe-service` grant was `transferable = false` (its capability could never carry `capability_delegate`'s onward transfer), and `network-service`'s own side of that same grant had no `slotPins` entry at all — only `io-tcp-probe`'s side was pinned. Without a pinned slot, `receiver_for()` (`slime-root/src/peer_endpoint.rs`/`capability.rs`) could never resolve `network-service` as the delegation's receiver, so every `send_data_descriptor` attempt failed closed with `class=absent`. Fixed by setting `transferable = true` on the grant and adding a `network-service`-side `slotPins` entry at slot 30, chosen to avoid colliding with `network-service`'s other declared slot bindings and the dynamic buffer/loan allocator's range.

## Observable symptom

- Command: `python3 scripts/check/check-sel4-io-network-plane.py --arm tcp` (via the debug harness), after the page-alignment loan-length defect was fixed
- Expected: `network-service`'s `capability_delegate` call in `send_data_descriptor` succeeds, and `io-tcp-probe` receives the loaned buffer's `DataDescriptor`.
- Observed: every `send_data_descriptor` attempt denied at the root with `SLIME_GRAPH ... class=absent`, before the loan-length fix's own `class=range` denial had even been reached in earlier attempts, and again immediately after it once that fix landed.
- Exit/fault/serial evidence: `class=absent` marker from `slime-root`'s capability-delegation path, observed directly in the QEMU serial transcript via the debug harness.

## Investigation log

| Step | Observation | Consequence |
|---|---|---|
| 1 | After fixing the loan-length page-alignment defect, the receive path still failed, now at the `capability_delegate` call itself rather than the loan call. | The defect was in capability delegation, not the shared-buffer table. |
| 2 | Read `slime-root/src/peer_endpoint.rs` and `capability.rs`'s `receiver_for()` to see how a delegation's target holder is resolved, and cross-referenced against `sel4-io-tcp.zti`'s `slotPins`. | Found only `io-tcp-probe`'s side of the `network-tcp-probe-service` grant pinned to a slot; `network-service`'s own side had no entry, so it could never be resolved as a receiver for a delegation flowing in that direction. |
| 3 | Also found the grant itself declared `transferable = false`, which independently would have refused any `capability_delegate` over it regardless of slot resolution. | Two separate, compounding gaps: the grant's own transfer right, and the missing slot pin needed to resolve the receiving holder. |
| 4 | Set `transferable = true` and added a `network-service`-side `slotPins` entry. First attempt at slot 2 collided with `network-service`'s existing bindings (`SLIME_GRAPH DEBUG authority occupied at slot=2`); a later attempt at slot 31 collided with the dynamic buffer/loan allocator's own range and failed closure builds. Slot 30 avoided both. | A pinned slot for a dynamically-used holder must be chosen with the same care as any other slot: outside both the holder's own static bindings and the ranges the runtime allocates from dynamically. |

## Root cause

The `network-tcp-probe-service` grant existed from the composition's original authority-only design, where the client sends requests and the service only ever replies with a bare `WireNetworkCompletion` — no capability ever moved over this endpoint in the service-to-client direction. IO11 changed that: `send_data_descriptor` now delegates a fresh shared-buffer loan from `network-service` to `io-tcp-probe` over this same endpoint. Two properties the original design never needed were consequently missing: the grant's `transferable` flag (governing whether *any* capability may move over it at all) and a `slotPins` entry naming the slot at which `network-service` itself holds this grant (needed so the delegation's receiver can be resolved by holder identity, not just by the sender's own slot).

## Changes

| Area | Change | Restored invariant |
|---|---|---|
| `contracts/system-spec/v1/systems/sel4-io-tcp.zti`, `network-tcp-probe-service` grant | `transferable` changed from `false` to `true`. | A capability may now move over this endpoint in the service-to-client direction. |
| `contracts/system-spec/v1/systems/sel4-io-tcp.zti`, `slotPins` | Added `{ holder = "network-service"; grant = "network-tcp-probe-service"; slot = 30; reason = "encodedLayout"; }`. | `network-service`'s own side of this grant now resolves to a concrete slot, letting `receiver_for()` identify it as a valid delegation receiver. |
| `contracts/generation-manifest/v1/compositions/sel4-io-tcp.zti` | Regenerated from the system-spec via `generate-generation-from-spec.py`. | The derived composition matches its hand-authored source; confirmed no other composition file changed. |

## Regression guards

| Risk | Guard | Failure signal |
|---|---|---|
| A future grant intended for bidirectional capability flow is left `transferable = false` or missing a receiver-side slot pin | `just contracts_check`, `just io_tcp_check` | `contracts_check`'s `zutai-cli model-check` and manifest validation catch structurally invalid slot/reason declarations at build time; `io_tcp_check`'s receive path would fail closed with `class=absent` if the delegation path regressed. |

## Verification

| Command/scenario | Result | Evidence class |
|---|---|---|
| `just contracts_check` | Passed (all 42 generation-v5 manifests, protocol bindings, model checks) | Direct |
| `just io_tcp_check` | Passed: `send_data_descriptor` delegation succeeds every round | Direct |
| `git status --short contracts/generation-manifest/v1/compositions/` after regeneration | Only `sel4-io-tcp.zti` changed | Direct |

## Decisions

- Decision: Pin `network-service`'s receiving side at slot 30 rather than reusing or adjusting one of its existing three static bindings (slots 0–2).
- Rationale: Slots 0–2 are `network-service`'s existing, independently load-bearing bindings (its link-peer endpoint and buffer factory); slot 31 collided with the dynamic buffer/loan allocator's own range. Slot 30 was the first value tried that collided with neither.
- Rejected alternative: None seriously considered beyond finding a free slot — this is a mechanical composition detail, not a design choice with real alternatives.

## Open risks and follow-ups

- [ ] Slot 30's placement was found by trial (occupied-slot and allocator-range errors from two earlier attempts), not derived from a documented allocation scheme for this composition. A future grant needing a new pinned slot on `network-service` in this same composition should re-check for collisions the same way rather than assuming a contiguous free range above 2.

## Artifacts and provenance

- Focused report: none.
- Raw transcript: none retained.
- Serial/debugger/model output: none captured as a sibling file; the `class=absent` and slot-collision markers were observed directly in an interactive QEMU/build session via the debug harness and build logs, not saved.
- Related work item: `IO11` (01a08ff0-0bae-741e-9318-331fdafe0b96).
