# RP5's dependency edges named RP4 and IO4 where its own text needs RP4-QEMU and IO11

| Field | Value |
|---|---|
| Date | 2026-09-14 |
| Kind | Decision |
| Status | Proposed |
| Scope | `.tasks/items/` (`RP5`'s dependency edges) |
| Work items | 01a0724c-5400-7b6b-ad3a-f388c30d5ed1, 01a09ef7-58bd-775e-a696-1aead739c9ee, 01a0724c-5400-7019-a587-694c834f91cc, 01a04919-7400-75da-bdab-760af8f246f1, 01a08ff0-0bae-741e-9318-331fdafe0b96, 01a08ff0-0b99-7315-99b0-7e7f340fa6f9 |
| Gates | `just tasks_check` |
| Trigger | Checking `RP5`'s readiness immediately after closing `RP4-QEMU` on CP5's existing evidence (`devlog/2026-09-14-rp4-qemu-evidence-from-cp5/`), to determine whether RP5 was actually next in the Zenoh dependency chain |
| Baseline | `RP5` depended on `RP4` (full item, `deferred`, blocked on `RP3`'s physical hardware) and `IO4` (`done`, but only for destination-authority admission) |

## Summary

`RP5`'s own exit condition and Verification section never mention physical Raspberry Pi 5 hardware — they describe a bounded runtime envelope (allocator, wait-set, clock, resource bounds) for two local nodes, entirely a QEMU-observable claim. Its dependency edge on `RP4` nonetheless pointed at the *full* `RP4` item, which cannot close without `RP3`'s physical-board evidence — the same mismatch the `RP4`/`RP4-QEMU` split (`devlog/2026-09-14-rp4-qemu-split/`) already corrected for `R0`, but the correction was not propagated to `RP5`'s own edge when `RP4-QEMU` was created. Separately, `RP5`'s own Scope text names "the exact IO4 bounded byte-stream path the transport needs... one TCP connection carrying length-prefixed batches" — but `IO4`'s own item text is explicit that `IO4` itself never built that byte-stream path: it closed only the destination-authority admission boundary, and states directly, "R0/RP5 cannot yet obtain a TCP byte stream from this service and must treat IO4 as unfinished." The actual TCP data plane is `IO11` (a child of the `IO10` epic), currently `active`. `RP5` depended on `IO4` alone, never on `IO11`, so nothing in the tracker actually named the real blocking work.

Both edges are corrected: `RP5` now depends on `RP4-QEMU` (`done`) instead of `RP4`, and gains a dependency on `IO11` (`active`) alongside the existing `IO4` dependency. This does not change what `RP5` requires — the corrected edges match what `RP5`'s own text already said — it only makes the tracker's dependency graph agree with that text, so `RP5`'s readiness can be read off the graph rather than re-derived by hand each time, which is exactly what caused this to be missed once already.

## Changes

| Area | Change | Restored invariant |
|---|---|---|
| `.tasks/items/01a0724c-5400-7b6b-ad3a-f388c30d5ed1.md` (`RP5`) | `undepend RP5 RP4`, `depend RP5 RP4-QEMU`, `depend RP5 IO11`. Body gained a `## Notes` paragraph explaining both corrections. | `RP5`'s dependency graph matches the claims its own Scope/Exit-conditions/Verification text makes, rather than a broader or narrower set inherited from an earlier, less granular tracker state. |

## Decisions

- Decision: Repoint `RP5`'s dependency from `RP4` to `RP4-QEMU`.
- Rationale: Identical reasoning to the original `RP4`/`RP4-QEMU` split — `RP5`'s own exit condition names no physical-board claim, so a dependency on the full `RP4` item (which cannot close without `RP3`) would transitively block `RP5` on hardware it does not need, exactly the problem the split was created to solve. The split's own devlog entry already anticipated this by name: R0 and RP5 were the two items named as depending on RP4 through RP5, and R0's edge was corrected implicitly by RP5's, but RP5's own edge was never re-pointed when `RP4-QEMU` was created.
- Decision: Add `IO11` as a dependency of `RP5`, alongside the existing `IO4` dependency.
- Rationale: `RP5`'s own scope text describes needing an actual bounded TCP byte-stream path, and `IO4`'s own text says plainly that `IO4` does not provide one. `IO11` is the item that does. Leaving `RP5`'s dependency graph naming only `IO4` (already `done`) would have made `RP5` appear ready before the byte-stream path it actually needs exists — the same class of graph/text mismatch as the `RP4` edge, just on the IO side.
- Rejected alternative: Leave `IO4` as `RP5`'s only network dependency and rely on `IO4`'s own Context/Exit-condition prose to catch a reader before they proceeded. Rejected because the dependency graph, not prose embedded in a different item, is what `myque next`/`myque query` and this project's own tracker-first workflow (`AGENTS.md`) treat as authoritative for "is this ready" — a correct graph should not depend on a reader also reading a neighboring item's caveats.

## Open risks and follow-ups

- [ ] `RP5` itself remains `state: deferred` (its own field, not a dependency-derived state) and was not reopened by this change; only its dependency edges were corrected. Whether to reopen `RP5` as actionable is a separate decision from whether its graph is accurate.
- [ ] `IO11` is `active`, not `done`; `RP5` is genuinely still blocked on it finishing, unlike `RP4-QEMU`'s edge which resolved immediately. This entry does not close or advance `IO11`.
- [ ] Whether any other item still carries a stale `RP4` (rather than `RP4-QEMU`) dependency edge, inherited the same way, was not exhaustively checked beyond `RP5` and `R0` (verified separately: `R0` already depends on `RP5`, not `RP4`, directly).

## Artifacts and provenance

- Focused report: none.
- Raw transcript: none.
- Serial/debugger/model output: none; this entry is tracker restructuring only.
- Related work item: `RP5` (01a0724c-5400-7b6b-ad3a-f388c30d5ed1), `RP4-QEMU` (01a09ef7-58bd-775e-a696-1aead739c9ee, `done`), `RP4` (01a0724c-5400-7019-a587-694c834f91cc, unchanged, `deferred`), `IO4` (01a04919-7400-75da-bdab-760af8f246f1, `done` for authority admission only), `IO11` (01a08ff0-0bae-741e-9318-331fdafe0b96, `active`), `IO10` (01a08ff0-0b99-7315-99b0-7e7f340fa6f9, the parent epic).
- Related entry: [`devlog/2026-09-14-rp4-qemu-split/`](../2026-09-14-rp4-qemu-split/index.md), whose split this entry propagates to `RP5`'s own edge.
