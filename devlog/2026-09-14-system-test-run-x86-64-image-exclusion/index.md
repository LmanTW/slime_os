# generate-system-test-runs.py could not run at all: check-sel4-x86-64-image.py boots no image

| Field | Value |
|---|---|
| Date | 2026-09-14 |
| Kind | Defect |
| Status | Fixed |
| Scope | `scripts/generate/generate-system-test-runs.py`, `contracts/system-test-run/v1/runs/*.zti` (49 files, regenerated content only) |
| Work items | none |
| Gates | `just system_test_run_check` |
| Trigger | Regenerating `contracts/system-test-run/v1/runs/` after an unrelated `contracts/system-image-closure/v2/closures/` regeneration (see `devlog/2026-09-14-stale-closures-after-history-rewrite/`), needed because `component-proto`'s tree identity changed and several closures embed it |
| Baseline | `generate-system-test-runs.py --check`/`--bless` previously ran to completion (assumed, since `contracts/system-test-run/v1/runs/` is a checked-in generated corpus); reproduced failing identically against a clean checkout of `0361bff4`, the commit that started this session, so the defect predates any change made this session |

## Summary

`scripts/generate/generate-system-test-runs.py` (both `--check` and `--bless`) aborted immediately with `check-sel4-x86-64-image.py: boots no build/slime-*.elf image`, before writing or checking any record. The generator's `booted_image()` helper regex-scans every plane checker under `scripts/check/check-sel4-*.py` for a literal `build/slime-*.elf` path reference, to attribute each checker to the image it boots; any checker not in the generator's own `NOT_A_PLANE` exclusion set is assumed to boot exactly one such image, and the generator fails loudly if it finds none. `check-sel4-x86-64-image.py` is P6.1's checker, and its own docstring states it is "deliberately not a QEMU check": P6.1's exit condition is a reproducible x86-64 build and admission, not a boot, which is P6.2's separate claim — so it legitimately references no `build/slime-*.elf` path and was never going to match the regex. It was simply never added to `NOT_A_PLANE`. Reproduced identically against a clean checkout of this session's own starting commit (`0361bff4`), confirming the defect predates and is unrelated to any work done this session; it was only encountered because an unrelated closure regeneration needed a fresh `system-test-run` regeneration to stay consistent with it.

## Observable symptom

- Command: `python3 scripts/generate/generate-system-test-runs.py --check` (and `--bless`, and plain invocation with neither flag)
- Expected: enumerates every plane checker, resolves each to a `system-test-run/v1` record, and either verifies (`--check`) or re-freezes (`--bless`) the checked-in corpus.
- Observed: `SystemExit: system test run generation: check-sel4-x86-64-image.py: boots no build/slime-*.elf image`, before any record is read or written.
- Exit/fault/serial evidence: non-zero exit from the Python script; no QEMU process is ever involved, since the failure is pure static analysis over checker source text.

## Investigation log

| Step | Observation | Consequence |
|---|---|---|
| 1 | While closing out `devlog/2026-09-14-stale-closures-after-history-rewrite/`, `component_sdk_system.py`'s `sel4-channel` consistency check (part of CP5's own `check-component-sdk-out-of-tree.py`) failed with `source test run does not reference the source closure`. | Indicated a second, independent generated-artifact family (`contracts/system-test-run/v1/runs/`) was also stale relative to the just-regenerated closures. |
| 2 | Recomputed `sel4-channel.zti`'s closure identity directly (`system_image_closure.compile_closure`) and compared it to the checked-in `contracts/system-test-run/v1/runs/sel4-channel.zti`'s `imageClosureIdentity` field: `14d32a07...` (recomputed) vs. `cde6de41...` (checked in) — genuinely different, confirming the test-run record is stale, not a false positive. | The fix required regenerating `contracts/system-test-run/v1/runs/`, not just the closures. |
| 3 | Ran `generate-system-test-runs.py --check` — failed with `check-sel4-x86-64-image.py: boots no build/slime-*.elf image`, before touching any actual record. | The generator itself could not run at all, for a reason unrelated to closure staleness. |
| 4 | Read `booted_image()` (`generate-system-test-runs.py:159-179`): it regex-scans a checker's source for `"build" / "slime-*.elf"` or `build/slime-*.elf` literals and fails if none are found, unless the checker's filename is listed in `NOT_A_PLANE`. | The mechanism is intentional and well-motivated (attribute each test-run record to a real image); the specific failure is a checker that legitimately has neither, missing from the exclusion list. |
| 5 | Read `scripts/check/check-sel4-x86-64-image.py`'s own docstring: "Deliberately not a QEMU check. P6.1's exit condition is that the repository reproducibly builds an *admitted* x86-64 seL4 kernel, root task, child fixture, and generation for one pinned pc99 profile; booting them is P6.2's [...] this platform has no packaged image to boot because it is on seL4's native Multiboot2 route." Grepped every other `scripts/check/check-sel4-*.py` for a `boot(...)` function or `qemu-system-*` invocation and confirmed `check-sel4-x86-64-image.py` has neither. | Confirmed this checker genuinely, by design, boots nothing — it belongs in `NOT_A_PLANE` alongside the other host-only/aggregate checkers already listed there (`check-sel4-pins.py`, `check-sel4-trace-plane.py`, etc.), and was simply omitted. |
| 6 | Reproduced the identical failure against a clean checkout of `0361bff4` (this session's own starting commit, before any change made in this session), confirming the defect predates and is unrelated to the closure regeneration or the Zenoh-transport work. | Scoped correctly as a standalone, pre-existing defect rather than something introduced or caused by other work this session. |
| 7 | Added `"check-sel4-x86-64-image.py"` to `NOT_A_PLANE` (one line). Ran `generate-system-test-runs.py --bless` — completed, writing 52 records; `--check` afterward passed cleanly ("52 system test-run records are current"). | Fix applied and self-verified via the generator's own drift check. |

## Root cause

`generate-system-test-runs.py`'s plane-to-image attribution assumes every `scripts/check/check-sel4-*.py` file either boots exactly one `build/slime-*.elf` image or is explicitly listed in `NOT_A_PLANE`. `check-sel4-x86-64-image.py` (P6.1) is a build-and-admission-only checker with no boot step by design — its own docstring says so — but was never added to that exclusion list when it was written, so the generator's assumption silently failed the very first time anyone tried to run it end to end (regeneration is otherwise idempotent and rarely re-run in full).

## Changes

| Area | Change | Restored invariant |
|---|---|---|
| `scripts/generate/generate-system-test-runs.py` | Added `"check-sel4-x86-64-image.py"` to `NOT_A_PLANE`, with a comment stating the reason (P6.1: reproducible build/admission only, no packaged image to boot). | Every checker the generator visits either resolves to a real booted image or is explicitly declared to have none; the generator no longer aborts before producing any output. |
| `contracts/system-test-run/v1/runs/*.zti` (49 files) | Regenerated via `--bless` against current repository state (including the closure regeneration from `devlog/2026-09-14-stale-closures-after-history-rewrite/`). | Every test-run record's `imageClosureIdentity` (where applicable) matches the closure it actually names, restoring the property `component_sdk_system.py`'s consistency check depends on. |

## Regression guards

| Risk | Guard | Failure signal |
|---|---|---|
| A future checker with no boot step (like `check-sel4-x86-64-image.py`) is added without updating `NOT_A_PLANE` | Running `generate-system-test-runs.py --check` (or `--bless`) at all | `SystemExit`: `<checker>: boots no build/slime-*.elf image`, naming the exact offending file |
| `contracts/system-test-run/v1/runs/` drifts from the closures/checkers it describes | `just system_test_run_check` | `generate-system-test-runs.py --check` reporting the specific stale record names |

## Verification

| Command/scenario | Result | Evidence class |
|---|---|---|
| Reproduction against a clean checkout of `0361bff4` (pre-session) | Failed identically: `check-sel4-x86-64-image.py: boots no build/slime-*.elf image` | Direct — confirms pre-existing, not introduced this session |
| `python3 scripts/generate/generate-system-test-runs.py --bless` (post-fix) | Exit 0; wrote 52 records | Direct |
| `python3 scripts/generate/generate-system-test-runs.py --check` (post-fix) | Passed: "52 system test-run records are current" | Direct |
| `sel4-channel.zti`'s `imageClosureIdentity` after regeneration, compared against a freshly recomputed closure identity | Matches | Direct |

## Decisions

- Decision: Add `check-sel4-x86-64-image.py` to `NOT_A_PLANE` rather than adding a synthetic `build/slime-*.elf` reference to the checker itself.
- Rationale: The checker's own docstring is explicit that it deliberately does not boot anything — adding a fake path reference would make the generator's attribution correct by coincidence while asserting something false about what the checker does. `NOT_A_PLANE` already exists as the mechanism for exactly this case (host-only, build-only, or aggregate checkers with no single image of their own), and every other entry in it is justified the same way.
- Rejected alternative: Give P6.1 a boot step so it fits the generator's assumption uniformly. Rejected because P6.1's own exit condition is deliberately build/admission-only, with booting reserved for P6.2 as a separately observed claim (per the checker's docstring); manufacturing a boot here would blur that boundary for the generator's convenience.

## Open risks and follow-ups

- [ ] No other `scripts/check/check-sel4-*.py` file was found missing from `NOT_A_PLANE` in this pass (the regeneration ran to completion after this one fix), but the check is purely reactive — a similarly-shaped future checker will fail the same way until someone runs the generator and adds it.

## Artifacts and provenance

- Focused report: none.
- Raw transcript: none retained.
- Serial/debugger/model output: none; this defect and its fix involve no QEMU boot.
- Related work item: none. Encountered as a prerequisite of closing `devlog/2026-09-14-stale-closures-after-history-rewrite/`'s verification, not itself scoped to a tracked milestone.
