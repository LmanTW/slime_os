# RP4-QEMU's evidence is CP5's existing out-of-tree gate, run and observed directly

| Field | Value |
|---|---|
| Date | 2026-09-14 |
| Kind | Audit |
| Status | Verified |
| Scope | none (no repository code changed; this entry records direct observation of an existing gate) |
| Work items | 01a09ef7-58bd-775e-a696-1aead739c9ee, 01a0250c-f000-78cb-8be4-6a0f1e8259d9, 01a0724c-5400-7019-a587-694c834f91cc |
| Gates | `just component_sdk_out_of_tree_check` |
| Trigger | Starting implementation work on `RP4-QEMU` (the QEMU-only leg split from `RP4`, see `devlog/2026-09-14-rp4-qemu-split/`) |
| Baseline | `RP4-QEMU` was `open (ready)` with no implementation and no gate of its own; `CP5` (`done`, closed 2026-08-22) already claims "two RP4 data-path components... admitted into a demo-scoped generation... observed exchanging the bounded C7/C8 sample under `aarch64-qemu-virt`" |

## Summary

Before writing any new component or composition for `RP4-QEMU`, its own text was compared word for word against `CP5`'s already-`done` exit condition and against `CP5`'s own original devlog entry (`devlog/2026-08-22-cp5-out-of-tree-component-sdk/`). They describe the same claim: two of RP4's Arm data-path components (a bounded-sample producer and consumer), authored and built entirely in a separate git checkout against a published/vendored SDK with zero edits to this repository's `components/` tree, admitted through CP4's external-artifact path into a demo-scoped generation, and observed exchanging the bounded C7/C8 sample under `aarch64-sel4-qemu-virt` — with the same route-authority and resource-reclamation properties RP4-QEMU's own Verification section lists (publisher cannot receive or re-delegate subscriber authority; subscriber cannot publish unless granted; malformed descriptors, wrong type tags, quota exhaustion, peer death, and route denial all fail closed and reclaim). CP5's own devlog entry states its own open risk in almost RP4-QEMU's exact words: "CP5 proves the Arm data path on `aarch64-sel4-qemu-virt`; RP4 still requires the corresponding observed Raspberry Pi 5 run after RP3/P4 physical qualification" — i.e. CP5's authors already flagged that CP5 closes the QEMU leg of RP4 but not the physical-board leg, which is exactly the split `RP4-QEMU`/`RP4` now make explicit as two separate tracker items.

Rather than trust this reading alone, `just component_sdk_out_of_tree_check`'s underlying script (`scripts/check/check-component-sdk-out-of-tree.py`) was run directly and observed to pass in full: five QEMU boots (baseline, peer-death, malformed-descriptor, wrong-type, and the in-tree fallback), each asserting the full marker chain CP5's devlog entry describes. No new component, composition, or gate is needed for `RP4-QEMU`'s own exit condition — it is already satisfied by evidence that predates this item's creation. `RP4-QEMU` is closed on that basis.

## Observable symptom

Not applicable in the literal sense (no failure was reproduced); this section records what was directly run and what was observed, per the Audit template's required shape.

- Command: `python3 scripts/check/check-component-sdk-out-of-tree.py` (the script `just component_sdk_out_of_tree_check` invokes, after its dependency chain — `just contracts_check` etc. — separately confirmed clean this session)
- Expected (per `RP4-QEMU`'s own Exit conditions and Verification text): two out-of-tree-built components exchange the demo-shaped bounded C7/C8 data path on `aarch64-sel4-qemu-virt`, with the listed authority/resource properties holding and no physical-board claim made.
- Observed: exit 0, final message: "a pinned git SDK built the RP4 large-sample producer and bounded consumer from a distinct repository with no `components/` path dependency; their content-bound ELFs entered one verified signed demo generation, passed the AArch64 QEMU authority and reclamation gate, and the in-tree fallback still passed."
- Exit/fault/serial evidence: five real `qemu-system-aarch64` boots observed in the run's own log output (baseline, peer-death, malformed, wrong-type scenarios, plus the in-tree fallback rebuild/boot); no raw transcript file retained from this run.

## Investigation log

| Step | Observation | Consequence |
|---|---|---|
| 1 | Read `RP4-QEMU`'s own scope/exit-condition/verification text (written when it was split from `RP4`, `devlog/2026-09-14-rp4-qemu-split/`) side by side with `CP5`'s `done` item text and its original devlog entry. | The two describe the identical claim: out-of-tree-built RP4 data-path components, CP4-admitted, booting on `aarch64-sel4-qemu-virt`, with the same named authority/resource properties. |
| 2 | Noted `CP5`'s own devlog entry's *Open risks and follow-ups* line: "CP5 proves the Arm data path on `aarch64-sel4-qemu-virt`; RP4 still requires the corresponding observed Raspberry Pi 5 run after RP3/P4 physical qualification" — written 2026-08-22, well before `RP4`/`RP4-QEMU` existed as separate tracker items. | CP5's own authors had already distinguished the QEMU-leg claim (which they made) from the physical-board leg (which they explicitly did not), independently converging on the same split this session made explicitly via `RP4-QEMU`. |
| 3 | Rather than rely on the textual comparison alone, ran `python3 scripts/check/check-component-sdk-out-of-tree.py` directly under a full working dev shell (after fixing the sandbox and two unrelated stale-generated-artifact defects blocking it this session — see the two preceding devlog entries). First attempt failed on an unrelated false positive: `component_sdk.py`'s `host_path_needles()` includes `str(Path.home())` as a leak-detection needle, and in this container `$HOME=/root`, which is a substring of legitimate upstream text in `deps/rust-sel4/Cargo.toml` (`"crates/examples/root-task/..."`). | Confirmed this is a container-specific false positive (the leak-detector is correct and load-bearing on a normal host where `$HOME` is not a prefix of an innocent path), not a Slime OS defect; worked around locally by pointing `$HOME` at a directory containing only symlinks to the real `~/.rustup` and `~/.cargo` (so rustup's toolchain state stayed visible) for this one verification run, with no repository change. |
| 4 | Re-ran the check with the workaround in place. Passed in full: baseline scenario (bounded sample exchange, subscriber-authority re-delegation refusal, buffer-count quota refusal, healthy reclamation), three failure scenarios (producer peer death, malformed descriptor rejection, wrong-type rejection, each with the rejected loan returned and a fresh valid terminal sample following), and the in-tree fallback (external checkout deleted, ordinary demo rebuilt and booted, no leaked external marker). | Direct, current-session confirmation that CP5's claim still holds against the present tree (after this session's closure and test-run regenerations), not merely an inherited claim from the original 2026-08-22 run. |
| 5 | Confirmed the check makes no persistent repository change (`git status` clean before and after) — it materializes and tears down its own temporary SDK export and external checkout entirely under a temp directory. | Nothing needed to be committed as a result of running this gate; it is read-only evidence against the current tree. |

## Changes

No repository files changed as a result of this audit. (The sandbox, closure, and test-run-record fixes that made this run possible are recorded in their own preceding devlog entries and commits, not here.)

## Verification

| Command/scenario | Result | Evidence class |
|---|---|---|
| `python3 scripts/check/check-component-sdk-out-of-tree.py`, baseline arm | Passed: bounded sample exchange, publisher re-delegation denied, buffer quota denied, healthy reclamation | Direct |
| Same, peer-death arm | Passed: producer death observed by the external consumer, graph completion preserved | Direct |
| Same, malformed-descriptor arm | Passed: malformed descriptor rejected, loan returned, fresh valid terminal sample followed | Direct |
| Same, wrong-type arm | Passed: wrong-type descriptor rejected, loan returned, fresh valid terminal sample followed | Direct |
| Same, in-tree fallback arm | Passed: external checkout removed, ordinary demo rebuilt and booted, no external marker leaked | Direct |
| `git status` before/after the run | Clean both times | Direct |

## Open risks and follow-ups

- [ ] `RP4` itself (the parent item, as distinct from `RP4-QEMU`) still requires the physical Raspberry Pi 5 leg, which remains blocked on `RP3`'s USB-UART hardware problem — unchanged by this audit and not claimed here.
- [ ] This audit re-observed CP5's claim against the current tree once, in this session; it did not re-run CP5's own full gate dependency chain (`fmt_check_all`, `lint_all`, `machete`, `test_host`, `ruff`) that CP5's original devlog entry lists as part of its own evidence — those were not re-verified in this pass and are assumed to still hold from CP5's own closure, not independently re-confirmed here.
- [ ] The `$HOME`-needle false positive encountered in step 3 was worked around locally for this one verification run and not fixed in the repository, since it is environment-specific (this container runs as `root` with `$HOME=/root`) and the underlying check is correct and load-bearing for the intended threat model on a normal host. If this container's `$HOME` is a recurring obstacle for other checks, it may be worth a documented workaround rather than a repeated ad hoc one.

## Artifacts and provenance

- Focused report: none.
- Raw transcript: none retained; the passing run was observed interactively.
- Serial/debugger/model output: none captured as a sibling file.
- Related work item: `RP4-QEMU` (01a09ef7-58bd-775e-a696-1aead739c9ee, closed by this entry's evidence), `CP5` (01a0250c-f000-78cb-8be4-6a0f1e8259d9, `done`, whose evidence this entry attributes), `RP4` (01a0724c-5400-7019-a587-694c834f91cc, unchanged, still open pending `RP3`).
- Predecessor entry: [`devlog/2026-08-22-cp5-out-of-tree-component-sdk/`](../2026-08-22-cp5-out-of-tree-component-sdk/index.md), whose own *Open risks and follow-ups* anticipated exactly this item's scope.
