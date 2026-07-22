# CLAUDE.md — AndroidBulletin session guide

Guide for a Claude session opening this repo. Read this before touching anything.

## Role split (do not violate)

- **Maintainer** (kernelcide, stdnoerr@gmail.com): hand-picks the litmus corpus, reviews design, authorizes commits. Writes no code in this repo.
- **Reviewer Claude**: writes briefs, corrections, analysis. Does not edit source. Does not run `absp` commands that mutate state.
- **Implementer Claude** (separate session, same repo): edits code, runs the pipeline, commits and pushes.

If you are the reviewer, drop briefs into `absp/sinks/.briefs/` or `absp/codeql/.briefs/`. The implementer picks them up.

## Standing constraints (verbatim, from maintainer)

- "You don't make changes to that repo. I will get the other agent to do them." — applies to the reviewer role.
- "Maintainer hand-picks litmus corpus (auto-selection is circular)."
- "You keep missing it and it is costing precious time." — verify the artifact (patch, SARIF, catalog row) before any technical claim.
- Held-out CVE failures are data, not defects. Never modify catalog, gate predicate, or query to make a held-out pass.
- Two-step protocol for calibration-affecting changes: describe in chat prose first with a calibration-impact header; only preformat an agent-handoff block after the maintainer says "go" / "send it" / "tell the agent X".

Details and failure examples in `.claude/memory/feedback_*.md`.

## Resuming on a new machine

1. `git log --oneline -20` — see what shipped last.
2. `.claude/memory/MEMORY.md` — index of standing feedback and project state. Read every file it points to.
3. `data/pr<latest>_smoke_report.md` — most recent PR's calibration verdict.
4. `FOLLOWUP.md` — deferred gaps with concrete repair actions.
5. `absp/sinks/.briefs/2026-05-16-multi-catalog-pivot.md` — architecture context (Q1 / SM1 / CT1 multi-catalog pivot).
6. `scripts/codeql_litmus.yml` — per-query calibration CVE lists.

## Auto-loading memory on a new machine

Claude Code auto-loads memory from `~/.claude/projects/-<abs-path-slashes-as-dashes>/memory/`. For this repo at `/home/USER/VR/AndroidBulletin` on a new machine:

```sh
mkdir -p ~/.claude/projects/-home-$(whoami)-VR-AndroidBulletin/memory
cp -r .claude/memory/* ~/.claude/projects/-home-$(whoami)-VR-AndroidBulletin/memory/
```

If the repo lives elsewhere, adjust the path prefix accordingly.

## Where things live

| purpose | path |
| --- | --- |
| Session memory (portable copy) | `.claude/memory/` |
| Project agents | `.claude/agents/` — `bulletin-validator.md`, `fix-finder.md` |
| Reviewer → implementer briefs | `absp/sinks/.briefs/`, `absp/codeql/.briefs/` |
| Smoke reports | `data/pr<N>[.<sub>]_smoke_report.md` |
| Calibration manifest | `scripts/codeql_litmus.yml` |
| FOLLOWUP tracker | `FOLLOWUP.md` |
| Cached CVE patches | `data/manifest_cache/patches/android.googlesource.com/platform/<project>/<sha>.patch` (~968 patches, gitignored — refetch via `absp` commands) |
| SQLite source of truth | `data/absp.sqlite` (gitignored — rebuild via `absp ingest` / `resolve` / `fixfinder`) |
| Production CodeQL DB | `data/codeql/android-16.0.0_r4` (gitignored — build via `absp codeql create-db`) |

## Pipeline state pointer

`git log` is the source of truth. Below is a snapshot at the last portability commit; verify by reading the log.

- PR 1–3: bulletin ingest, fix recovery, file_uri catalog.
- PR 4: Q1 (file_uri) — production candidates.
- PR 4.5: SM1 (state_mutation) — catalog + query.
- PR 4.6 series: CT1 (control_transfer).
  - 4.6: catalog + CT1 + validate-harness perf refactor.
  - 4.6.1: `@kind path-problem` + per-path validate acceptance.
  - 4.6.2: ActivityStarter + addFlags catalog rules (5/5 calibration but held-out was contaminated).
  - 4.6.3: held-out de-contamination + blind re-validation.
- PR 5 (Cuttlefish verifier): unblocked, brief pending.

Open FOLLOWUP items at last check: notification_policy_write service-side rewrite (SM1), file_uri write-action variant (Q1.c).

## Rules for committing / pushing

- No `--no-verify`, no `--no-gpg-sign`, no `--force` push, no amending shipped commits.
- Before staging: `git status`; if uncommitted work in the tree isn't yours (from another session or agent), stash before continuing.
- Commit messages match the log style: `codeql PR X.Y: <what>` for pipeline work; `docs:` / `chore:` for meta.
- Maintainer authorizes every push. Direct authorization ("push", "ship it") is required.

## What NOT to do

- Don't push to `origin/main` without maintainer authorization.
- Don't modify `scripts/codeql_litmus.yml` to make a held-out CVE pass.
- Don't preformat an agent-handoff block for calibration-affecting changes before the maintainer has explicitly approved the scope.
- Don't invent method names, permission names, or gate idioms. Read the `+` lines of the fix commit first.
- Don't use `DataFlow::localFlow` for in-query propagation (Q1.b PathGraph OOM precedent). Use BB-dominance + AST-arg-position + lift local-var capture into the source predicate.
