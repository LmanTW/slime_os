# RP4 split: separate the QEMU-only leg from the physical-board leg blocked on RP3

| Field | Value |
|---|---|
| Date | 2026-09-14 |
| Kind | Decision |
| Status | Proposed |
| Scope | `.tasks/items/` (new item `RP4-QEMU`, dependency edges on `RP4`) |
| Work items | 01a0724c-5400-7019-a587-694c834f91cc, 01a09ef7-58bd-775e-a696-1aead739c9ee, 01a0724c-5400-7cb4-ab51-0bcb23a882b5, 01a00b4d-2400-7987-93d6-19201c397dff, 01a0724c-5400-7b6b-ad3a-f388c30d5ed1 |
| Gates | `just tasks_check` |
| Trigger | Request to make progress toward `R0` (bounded Zenoh ROS 2 topic profile) without waiting on `RP3`'s physical Raspberry Pi 5 serial-boot blocker |
| Baseline | `RP4`'s single exit condition required both an `aarch64-qemu-virt` run and a physical Raspberry Pi 5 run before closing; `RP4` depended on `RP3`, which is `blocked` on a working USB-UART adapter, so no `RP4` evidence — QEMU or physical — could be recorded as closing anything |

## Summary

`R0`'s and `RP5`'s own exit conditions are scoped to `aarch64-qemu-virt` and name no physical Raspberry Pi 5 requirement. The only reason work toward them was blocked was that they depend (transitively, through `RP5` → `RP4`) on `RP4`, whose *own* exit condition bundles a QEMU leg and a physical-board leg into one milestone — and `RP4` in turn depends on `RP3`, which is `blocked` on hardware unrelated to anything this track can fix from inside the repository. This entry splits `RP4`'s QEMU-only leg into a new item, `RP4-QEMU`, so it can be worked and closed independently, while `RP4` itself stays open and still requires `RP3`'s physical evidence before it closes. No architectural invariant changes: a QEMU pass still cannot complete a physical Raspberry Pi 5 milestone, and `RP4-QEMU`'s own exit condition says so explicitly.

## Changes

| Area | Change | Restored invariant |
|---|---|---|
| `.tasks/items/01a09ef7-58bd-775e-a696-1aead739c9ee.md` (new, key `RP4-QEMU`) | New milestone: `RP4`'s scope narrowed to the `aarch64-qemu-virt` leg only, depending on `C7`, `C8`, `RP2`, `CP5` (all `done`) and nothing blocked. Its own exit condition states explicitly that it makes no physical Raspberry Pi 5 claim. | Work whose own exit condition is QEMU-only is not blocked by a dependency chain that only needs physical evidence for a *different*, still-open claim |
| `.tasks/items/01a0724c-5400-7019-a587-694c834f91cc.md` (`RP4`) | Gained `RP4-QEMU` as a child and as an added dependency, alongside its existing `RP3 (blocked)` dependency. `RP4`'s own text, scope, and exit condition are unchanged: it still requires both legs. | `RP4` cannot be closed by `RP4-QEMU`'s evidence alone; the physical-board claim stays exactly as unproven as before |

## Decisions

- Decision: Split `RP4` into `RP4-QEMU` (the `aarch64-qemu-virt` leg, now actionable) and leave `RP4` itself depending on both `RP4-QEMU` and `RP3` (the physical-board leg, still `blocked`).
- Rationale: `RP4`'s two legs have independent evidence requirements and no shared blocker — the QEMU leg needs only already-`done` dependencies, while the physical leg needs a working USB-UART adapter, which is entirely outside this repository's control. Coupling them into one item meant the hardware blocker transitively blocked `R0`/`RP5` even though neither of *their* exit conditions names physical hardware at all. Splitting the item lets the store's own dependency graph say precisely what is and is not blocked, rather than a single coarse-grained milestone hiding that distinction.
- Rationale (why not just start RP4's QEMU work without a store change): the canonical work-item store is the sole state authority (`AGENTS.md`); doing QEMU-leg work under `RP4`'s existing identity would either leave `RP4` incorrectly closed on partial evidence, or leave real, evidence-backed QEMU work with nowhere honest to record itself as done. A new item is the mechanism the store already provides for exactly this (`myque new`, `parent`, `depend`).
- Rejected alternative: Reopen or reprioritize `RP3` itself (i.e., attempt to unblock the physical Raspberry Pi 5 boot). Rejected because `RP3`'s blocker — a working USB-UART adapter — is a hardware-acquisition problem with no code-level or planning-level resolution available inside this repository; forcing it would not be a real fix.
- Rejected alternative: Reinterpret `RP4`'s exit condition as QEMU-only, dropping the physical-board requirement entirely. Rejected because that would silently weaken a standing claim (`RP4`'s existing text, migrated verbatim from `roadmap/09-rpi5-ros2-demo.md`) rather than adding a narrower, separately true one; the architectural invariant that a QEMU pass cannot complete a physical Raspberry Pi 5 milestone is explicit project policy (`roadmap/README.md`'s invariant list) and applies to `RP4` specifically, not just to a demo-wide claim.
- Rejected alternative: Have `R0`/`RP5` depend directly on `RP2`/`CP5`/etc., bypassing `RP4` entirely. Rejected because `RP4`'s own scope — proving the CP5 out-of-tree data path on Arm, below the transport/ROS layer, before those layers are introduced — is real, load-bearing work that `R0`/`RP5` do actually need; the fix is to make that provable leg reachable, not to remove the dependency.

## Open risks and follow-ups

- [ ] `RP4-QEMU` is newly created and has no implementation yet; this entry records only the tracker restructuring, not any landed code or observed evidence. No gate currently exercises it.
- [ ] Once `RP4-QEMU` closes, `RP5` and `R0` still separately depend on `IO4`'s network data plane (tracked under `IO10`/`IO11`, `IO11` currently `active`), which is unrelated to this split and must close on its own evidence.
- [ ] `RP3` remains `blocked` and unaddressed by this entry; `RP4` itself cannot close until it does. This entry does not claim otherwise.
- [ ] Whether `RP6`'s own dependency on `RP4` (not just `RP5`) should also be reconsidered in light of this split was not evaluated here; `RP6` still names `RP4` in full and was left untouched.

## Artifacts and provenance

- Focused report: none.
- Raw transcript: none.
- Serial/debugger/model output: none. This entry is tracker restructuring only; no code was built or run under QEMU or on hardware.
- Related work item: `RP4` (01a0724c-5400-7019-a587-694c834f91cc), `RP4-QEMU` (01a09ef7-58bd-775e-a696-1aead739c9ee), `RP3` (01a0724c-5400-7cb4-ab51-0bcb23a882b5), `R0` (01a00b4d-2400-7987-93d6-19201c397dff), `RP5` (01a0724c-5400-7b6b-ad3a-f388c30d5ed1).
