---
name: neckbeard-rerun
description: "Verify mitigations against a prior NeckBeard audit findings file and emit a remediation receipt via /neckbeard-rerun."
argument-hint: "[original_findings.md]"
disable-model-invocation: true
---

# Neckbeard rerun

Remediation receipt against the gates in `skills/neckbeard/SKILL.md`. Changes no product code. The receipt is the only file you write.

This is not `/neckbeard-audit complete`. A new audit re-reads the tree. A rerun starts from the original findings and answers three things:

- **Not resolved:** a **Must fix** or **Should fix** whose cited line did not change (`untouched`, `partial`, `line-miss`, `relocated`, `missing`, `unlocated`, `doc-papered`). Call these out. They are still open.
- **Unvalidated:** the cited line changed. That is not proof the finding is resolved. Read the diff and mark it `resolved` or `not resolved`.
- **New issues:** files and commits since the audit commit that no finding cited. Say whether each is a new bug or part of a fix.

`hooks/rerun-plan.js` leaves Compliance `unproven` until you finish the receipt.

## 1. Produce the draft receipt

From the repository root, pass the original findings file:

`node <neckbeard-root>/hooks/rerun-plan.js original_findings.md`

Also `/neckbeard-rerun original_findings.md`. `--since <git-ref>` overrides the stamp. `--no-worktree` skips uncommitted edits. `--no-write` prints only. `--out <path>` chooses the receipt path.

- The findings file should contain `Audit commit:`, `Audit tree:`, and `Audit dirty:` from the audit. The diff starts at that commit. Without the stamp, the baseline is the commit that last changed the findings file.
- Default receipt: `<findings-basename>.receipt.md` beside the findings file.
- Coverage is the cited-line check. Exit `0` means every required finding's cited line changed and the audit commit is a clean ancestor with a matching tree stamp. Exit `1` means a required finding is not resolved, or the notice says the history diverged, the tree stamp mismatches, or the audit was dirty. Exit `2` means the findings file or baseline could not be read.
- Paste the command stdout and the exit code. Prose alone fails.

## 2. Finish the receipt

Edit the draft receipt in place. Do not re-read the rest of the tree. Do not recompute `E_patch` vs `E_rewrite`.

For each **Must fix** and **Should fix** still marked `unvalidated`:

- **Root, not a symptom.** The diff matches the finding's **Fix**, or a smaller fix at the same root. A comment or a doc edit does not resolve a code finding (`doc-papered` stays not resolved).
- **Variants.** Every cited location is covered, or the file is gone and the behavior did not move.
- **Done.** A Must-fix trust or data-loss finding needs one hostile test that fails when the check is removed.
- Then set that row to `resolved` or `not resolved` with one sentence of proof.

For **Possible new issues**, review every unexplained file and every commit since the audit. Record each new bug, or write `No new findings in the mitigation diff.` A notice that the history diverged or the stamp does not match is an issue: say so in the verdict. Do not mark the receipt clean while that notice is open.

**Nice to have** rows do not fail the receipt.

## 3. Verdict

The finished receipt starts with `Rerun: remediation (not a complete audit)` and ends with `Not resolved: N`, `Resolved: M`, `New findings:`, and `Not checked: the rest of the tree`.

`diff-touched` and `unvalidated` are not `resolved`.
