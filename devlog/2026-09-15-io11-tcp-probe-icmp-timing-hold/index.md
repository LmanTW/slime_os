# IO11 TCP: the real data transfer completes too fast for the peer's own ICMP echo schedule to finish before shutdown

| Field | Value |
|---|---|
| Date | 2026-09-15 |
| Kind | Defect |
| Status | Verified |
| Scope | `components/testkit/io-tcp-probe/src/main.rs`, `scripts/check/check-sel4-io-network-plane.py` (TCP chain assertions) |
| Work items | 01a08ff0-0bae-741e-9318-331fdafe0b96 |
| Gates | `just io_tcp_check` |
| Trigger | First run of the real production checker (`check-sel4-io-network-plane.py --arm tcp`), rather than the extended-timeout debug harness used up to that point, after all prior IO11 defects in this session were fixed |
| Baseline | The pre-IO11 `io-tcp-probe` held the link resident for a fixed `HOLD_MS = 3000` after its authority-only work finished, specifically so the peer's own ARP-then-five-ICMP-echo probe schedule (paced at 250ms per probe) had time to complete; this hold was dropped when the component was rewritten for IO11's real data transfer |

## Summary

Once every other defect in this session's IO11 investigation was fixed, the production checker (as opposed to the ad hoc debug harness used throughout the earlier root-causing work) surfaced a genuine, previously-unobserved regression: `io-tcp-probe`'s real TCP exchange (connect, send 4096 bytes, receive them back, close, exercise a second destination) now completes in well under a second — fast enough that the guest shuts the whole plane down before the peer's own background ARP-then-5×ICMP-echo probe schedule (at least 1.25 seconds, paced 250ms apart) has a chance to finish. The checker's `echo_replies_matching` assertion, requiring every sequence 1..5, failed with an empty list. This was masked throughout the session's earlier debugging because the ad hoc debug harness never asserted on ICMP echo counts at all — it only confirmed the TCP byte exchange. Fixed by reintroducing a fixed `HOLD_MS = 3000` hold after the TCP work completes, mirroring the pre-IO11 design's own reason for holding, which this rewrite had silently dropped without replacing.

## Observable symptom

- Command: `python3 scripts/check/check-sel4-io-network-plane.py --arm tcp` (the actual `just io_tcp_check` target, run for the first time to completion in this session after the debug-harness-verified fixes above)
- Expected: `run_tcp_arm`'s post-transcript assertion `ledger.echo_replies_matching(link_peer.ECHO_IDENTIFIER) == list(range(1, link_peer.ECHO_COUNT + 1))` (sequences 1 through 5).
- Observed: `seL4 I/O tcp plane check: echo replies from the guest were [], expected every sequence 1..5`; the peer's own ledger summary showed no `icmp-echo-reply` entries at all for that run.
- Exit/fault/serial evidence: no fault or panic marker — the guest completed its own work, including a clean `SLIME_GRAPH HEALTHY` terminal, well before the peer's paced probe schedule had sent, let alone received a reply to, its fifth ICMP echo request.

## Investigation log

| Step | Observation | Consequence |
|---|---|---|
| 1 | Compared this failing run's peer-ledger summary against the debug harness's own successful runs from earlier in the session; the harness's summaries also never listed `icmp-echo-reply`, matching this one. | Confirmed the debug harness never actually exercised this assertion, so this regression was real and present throughout the session's earlier "passing" debug-harness runs, simply unobserved until the production checker's assertions ran for the first time. |
| 2 | Read `io-tcp-probe`'s current `main()` end to end and found no delay of any kind between the last TCP close and the final shutdown call. | The full TCP exchange (connect, 4096-byte send, 4096-byte receive, close, second-destination connect/close) completes in milliseconds, far short of the peer's `serve()` pacing loop, which sends one ICMP probe every 250ms up to `ECHO_COUNT = 5`. |
| 3 | Checked the component's git history for a prior hold mechanism and found the pre-IO11 authority-only version held the link for a fixed `HOLD_MS = 3000` via a `TickClock`, specifically to give the peer's probe schedule time to finish — this rewrite for IO11's real data transfer had dropped it without a replacement, apparently on the (incorrect) assumption that the real transfer's own duration would be sufficient. | The hold was not incidental scaffolding; it was load-bearing for an assertion this rewrite had stopped satisfying. |

## Root cause

`io-tcp-probe`'s rewrite for IO11 replaced the earlier authority-only test sequence (which held the link open for a fixed `HOLD_MS` after its own work) with a real TCP data exchange, on the implicit assumption that exchanging 4096 bytes would itself take long enough for the peer's background ICMP probe schedule to complete. In practice the real exchange, once every other IO11 defect in this session was fixed, completes in well under a second — the peer's own pacing (one probe per 250ms, five probes, so at least 1.25 seconds even before the initial ARP round trip) was never actually bounded by the client's own workload duration, and nothing in the rewritten component reintroduced an equivalent wait.

## Changes

| Area | Change | Restored invariant |
|---|---|---|
| `components/testkit/io-tcp-probe/src/main.rs` | Added `const HOLD_MS: u64 = 3000;`, a `TickClock` built from `monotonic_frequency()`/`monotonic_read()`, and a yield loop after the second destination's close but before the final shutdown call, holding the link resident for that duration. | The guest no longer shuts the link down before the peer's own ARP-and-echo schedule has time to complete. |
| `components/testkit/io-tcp-probe/src/main.rs` | Added `[io-tcp-probe] held ms=3000` marker after the hold. | The hold's completion is directly observable in the serial transcript, not merely inferred from timing. |
| `scripts/check/check-sel4-io-network-plane.py`, `TCP_CHAINS` | Added the `held ms=3000` marker to the `"tcp client"` causal chain, between "second destination admitted and closed" and "closed capabilities=2 shutdown=1". | The gate's own marker-order assertion enforces that the hold actually happens where the client claims it does. |

## Regression guards

| Risk | Guard | Failure signal |
|---|---|---|
| A future change speeds up or removes the hold again while the peer's probe pacing stays fixed | `just io_tcp_check` | `ledger.echo_replies_matching` requiring sequences 1..5 fails with a shorter or empty list, exactly as observed here. |

## Verification

| Command/scenario | Result | Evidence class |
|---|---|---|
| `just io_tcp_check` | Passed: `icmp-echo-reply=5` in the peer's ledger, `held ms=3000` marker observed in order | Direct |
| `cargo build` (aarch64-sel4-minimal target, `io-tcp-probe`) | 0 warnings | Direct |
| `cargo fmt --check` | Clean | Direct |

## Decisions

- Decision: Reintroduce a fixed-duration hold rather than making the client wait for an explicit signal that the peer's probe schedule finished.
- Rationale: Matches the pre-IO11 design's own approach exactly, keeps the client's own logic simple (no new IPC or synchronization primitive needed for a QEMU-only test peer's own internal pacing), and the fixed 3000ms duration has comfortable margin over the peer's minimum ~1.25s requirement.
- Rejected alternative: Speeding up the peer's own probe pacing instead of holding the guest — rejected because the 250ms pacing is not itself a defect; there is no requirement that the guest process ICMP echo requests within any particular interval, only that it eventually answers all five, so slowing nothing and instead giving the guest more time to stay resident is the narrower fix.

## Open risks and follow-ups

- [ ] The 3000ms figure is not derived from a documented formula relating it to the peer's own pacing constants (`250ms * ECHO_COUNT` plus margin); it is copied from the pre-IO11 design's own value, which already had comfortable margin. A future change to `ECHO_COUNT` or the peer's pacing interval would need this constant revisited by hand.

## Artifacts and provenance

- Focused report: none.
- Raw transcript: `/tmp/opencode/io_tcp_transcript_devlog.txt` was captured from a later, fully clean run of both arms together after this and the following defect's fixes; not committed to the repository, referenced here as the run this entry's Verification section describes.
- Serial/debugger/model output: none captured as a repository sibling file.
- Related work item: `IO11` (01a08ff0-0bae-741e-9318-331fdafe0b96).
