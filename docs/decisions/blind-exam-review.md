# A blind reviewer replays each new exam before it freezes

**Status:** Accepted
**Decided by:** the project's human owner, 2026-12-08
**Amends:** [`.agents/skills/work-item-authoring/SKILL.md`](../../.agents/skills/work-item-authoring/SKILL.md),
sections 11 and 12, and its pre-flight

## Context

One session writes the draft implementation, the exam, and the control
audits of a work item. The exam freezes when the planning PR merges. Until
then, no reader of the exam is independent of the draft.

Three observations show the gap:

- For `usb-mass-storage-read`, the implementation PR #1351 carried every
  driver line of the draft unchanged. The draft commit stayed local and is
  not in this repository. The exam was written
  against that draft and passed it. No second implementation tested whether
  the exam accepts other outputs that its requirements allow.
- The planning PR #1345 reported two control audits. They ran on cached boot
  records outside the repository, so no reviewer could run them again.
- The review agent in `.github/workflows/agent-review.yml` reads files and
  calls `gh`. It runs no checker, so its verdict on an exam rests on reading
  alone.

The review agent did find two exam gaps in #1345 before the merge. Review
before the freeze works when the reviewer can find the gap.

## Decision

1. Before a planning PR opens, a new local session reviews the exam. It reads
   the item, the area file, and the exam files at the head of the planning
   branch. It never reads the draft, the author's conversation, or the PR body.
2. The reviewer replays the draft's saved run. It builds its own clause table,
   disables each assertion in turn, and names each output the requirements
   accept and the checker refuses.
3. A new checker that boots QEMU separates its boot part from its judge and
   control parts. It supports `--save <dir>` and `--replay <dir>`. The replay
   bundle stays in the author's `build/replay/<target>/` and is copied into
   the reviewer's worktree. No bundle is committed.
4. The bundle index is a Zutai contract, `contracts/exam-replay/v1`. The first
   item whose exam boots QEMU lands it with `scripts/lib/exam_replay.py` in its
   planning PR.
5. Frozen exams keep their form. Replay applies to exams written after this
   decision.

The owner chose three things, each from two options listed below: who reviews,
where the bundle stays, and that frozen exams keep their form. The rest follows
from those choices. A reviewer without the draft needs saved records, and a
saved index crosses a persistence boundary.

## Alternatives

- **The CI review agent replays the exam.** Every PR would get the same
  reviewer. `agent-review.yml` would need a Python tool and a V4 approval.
  The agent could read the bundle only if the PR carried it.
- **Commit the bundle in the planning PR.** Anyone could replay it. A PR would
  carry traces and captures of several MB, produced from an uncommitted draft.
- **Retrofit `check-usb-mass-storage.py` first.** It already separates
  `boot()` from `judge_boot()`, so the change is small. It grades a promise, so
  the change needs a new item and a V4 approval.

## Consequences

- Each planning PR costs one more session, and each new QEMU checker carries
  the save and replay options.
- Until the first QEMU item lands `scripts/lib/exam_replay.py`, a reviewer of
  a QEMU exam has no bundle to replay. It then does steps 1 and 4 of the brief
  only, and the PR body says so.
- A replay tests the checker, not the product. It writes no observation, and
  the `Evidence` workflow never runs one.
- A blind review is review, not evidence. Its runs stay out of a PR's
  verification table.
- The reviewer replays the draft's own output, so it still sees one
  implementation's format. Step 4 of the brief, outputs the checker wrongly
  refuses, rests on reading alone until an exam carries controls it must
  accept.
- A local session can read other sessions' transcripts, and an item's
  provenance names the author's session. The brief forbids both channels.
  Nothing enforces the ban.

## Revisit when

- An implementation PR's exam rejects an output that its requirements allow.
  The blind review missed the case it exists to find.
- Three planning PRs in a row get a blind review with no finding. The cost may
  then exceed the return.
- A second implementation of an exam's item appears. Run its output through
  the exam, and record whether the exam accepted it.
