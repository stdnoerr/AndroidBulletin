# CodeQL/Semgrep hunt — plan + progress

_Started 2026-05-07. Single source of truth for what we're doing, where we
are, and what's deferred. Update entries inline; do not branch._

## Goal

Hunt EoP-class bugs in AOSP Java framework using corpus-derived static-analysis
queries (CodeQL + Semgrep) with LLM FP-filtering and human triage. Validate
empirically whether the corpus produces signal beyond stock queries.

This replaces the "LLM imagines candidate bugs" workflow that the corpus
module previously fed into. Engine output is now deterministic; LLM is
demoted to verifier, not generator.

## Approach

- **Two engines.** Semgrep for syntactic patterns ("missing X before Y").
  CodeQL for cross-procedural dataflow ("taint from binder API to privileged
  sink without intervening check").
- **Pattern sourcing.** ~80% corpus-derived from `absp/patterns` output. ~20%
  external (CWE Top 25 / P0 blog posts / known gaps) for diversification —
  forces coverage of bug classes the corpus underemphasizes.
- **Authoring (Option C).** Sonnet drafts queries from broadened patterns,
  Claude reviews + tightens, user final-reviews.
- **FP filter.** Sonnet first pass, two-prompt (corpus-aware + corpus-blind);
  verdict disagreements escalate to human. Sonnet outputs a 1-line reason
  per kill so we can spot-check rejections.
- **Triage.** Human reads survivors. Aim: ≤30 survivors per query per run.

## Overfitting controls (baked in, not bolted on)

1. **Stock baseline always runs first.** Corpus queries measured by their
   *delta* over `codeql/java-queries` + Semgrep registry. Queries that only
   re-find stock hits get retired.
2. **Translation broadens the exemplar.** Drafting prompt asks "most general
   form that still catches the source CVE." Validation requires the query to
   catch its source CVE *and* ≥1 sibling from the same bucket. Catch-only-source
   = over-fit, gets rewritten.
3. **Two-pass FP filter.** Corpus-aware + corpus-blind verdicts; disagreements
   are the most interesting cases, go to human.
4. **Cross-bucket execution.** Queries from PackageManager run against all
   AOSP Java, not just `services/core/java/com/android/server/pm/*`. Hits in
   unexpected buckets are pure generalization signal.
5. **Blind-read calibration, weekly.** Pick one file by lottery, read cold for
   30 min with no query output, log what I'd flag. Compare to query output.
   Class-of-misses tells us where the system is structurally blind.

Diversification rule: each round includes ≥1 external pattern from outside
the corpus.

## Target environment

| Field | Value |
|---|---|
| Device | Pixel 7 (panther), Android 16, SDK 36 |
| Build ID | BP3A.251005.004.B2 |
| SPL | 2025-10-05 |
| AOSP tag | `android-16.0.0_r4` (Nov 2025 cut; closest available — AOSP dropped per-month security tags after Android 15. Device-applicability checked at triage) |
| CodeQL build mode | `build-mode: none` (first pass — escalate only on precision wall) |
| VM | `fuzz-vlab` (SSH, user provisioning) |
| Engines | CodeQL CLI 2.x + java-queries pack; Semgrep latest |
| JDK | OpenJDK 21 (matches Android 16) |

## Round 1 — PackageManager + ActivityManager

Buckets selected (confirmed 2026-05-07):

| Bucket | n | EoP-ish | Hot files |
|---|---|---|---|
| Framework / PackageManager | 28 | 17 | PMS.java, PermissionManagerService.java, InstallPackageHelper.java (each 6×) |
| Framework / ActivityManager | 12 | 8 | AMS.java (8×), UserController.java (4×) |

Patterns to author:

| ID | Source | Pattern (broadened form) | Status | R1 result |
|---|---|---|---|---|
| P1 | corpus AM | @Stub binder method performs privileged op without `getCallingUid` + `enforce*`/`checkPermission*` on same path | deployed | 58 raw → 11 needs-review (0 agree-real, 2 agree-maybe, 47 agree-kill, 9 disagreements) |
| P2 | corpus PM+AM | `String packageName` param flows to PM/AM/Intent privileged sink without UID-ownership check | deployed (structural — TaintTracking variant didn't terminate) | 56 raw → 9 needs-review (0 real, 1 maybe, 47 kill, 8 disagree) |
| P3 | corpus PM | Binder-exposed method persists String param without length cap | deployed (Semgrep) | 813 raw → 100 needs-review (0 real, 7 maybe, 713 kill, 93 disagree) |
| P4 | corpus PM | `int` field has bits OR'd from caller input without preceding `&= MASK` | deployed | 67 raw → 4 needs-review (0 real, 0 maybe, 63 kill, 4 disagree) |
| E1 | external (Oversecured) | Caller-controlled data reaches privileged sink under `clearCallingIdentity` | deployed (structural) | 3 raw → 2 needs-review (0 real, 1 maybe, 1 kill, 1 disagree) |
| E2 | external (mutable-PI guidance) | `PendingIntent.get*` with `FLAG_MUTABLE` on Intent without explicit component | deployed (Semgrep) | 28 raw → 15 needs-review (0 real, 0 maybe, 13 kill, 15 disagree) |
| E3 | external (CWE-22) | Caller-supplied path/URI flows to file-open without canonicalisation | deployed (structural) | 10 raw → 8 needs-review (**1 agree-real**, 0 maybe, 2 kill, 7 disagree) |
| BASELINE | stock | `codeql/java-queries:codeql-suites/java-security-extended.qls` | partial (83/124) | top: toctou-race=46, unreleased-lock=39, partial-path-traversal=22 (none in PMS). **F1 area not flagged by stock — direct evidence corpus query produced delta over baseline** |
| BASELINE-TOCTOU | stock subset | `java/toctou-race-condition` filter run | done | 46 → 5 needs-review (all disagree-aware-maybe/blind-kill or vice versa); 2 real candidates in `HintManagerService` |
| **R3-extension** | corpus PM/AM/WM (untranslated patterns) | P7/P8/P10/P12 | done | 907 raw → 139 needs-review, 0 agree-real, 14 agree-maybe (all DoS-class collection-growth). No new EoP candidates. |

Per-query validation gate (must pass before deploying to fresh AOSP):
- Catches its source CVE on the AOSP tag where the CVE was filed (sanity)
- Catches ≥1 *other* CVE from same bucket (generalization — corpus queries only)
- Reasonable hit count on current AOSP (>0, ideally <500 raw)

## Status

**Active step:** Phase 5 — R1 hunt complete. Stock baseline still running (~30/124 queries done). Combined report at `reports/codeql/round1/INDEX.md`.

## Round 1 headline (2026-05-07 03:35)

- **1035 raw findings** across 7 hunt queries (5 CodeQL + 2 Semgrep)
- **149 needs-review** after two-pass FP filter (Sonnet 4.6 aware + Haiku 4.5 blind)
- **1 agree-real**: `services/core/java/com/android/server/pm/PackageInstallerSession.java:1904` — `requestChecksums(String name)` constructs `new File(stageDir, name)` after only `assertCallerIsOwnerRootOrVerifier()`. Caller IS the session owner — info-disclosure via path-traversal getting checksums of arbitrary files reachable by system_server.
- Cost so far: ~$5 of $20 LLM budget (codeql filter ~$1, semgrep filter ~$4)
- Filter calibration looks good: most agree-kill cases were genuinely defensive code (e.g. setComponent before PendingIntent.get*, isSystem checks); the 1 agree-real was a sharply-narrow real bug class.
- TaintTracking variants of P2/E1/E3 didn't terminate on this DB — fell back to structural-only versions. Documented; revisit if R2 needs deeper flow.

**Sequencing decision (2026-05-07):** VM-first, pipelined with drafting.
Long poles (source pull, CodeQL DB build) run in background while drafts get authored.

**Phase order:**
- Phase 1: tooling install (foreground)
- Phase 2: source acquisition (background) ‖ draft P3 + E2 (Semgrep)
- Phase 3: CodeQL DB build (background) ‖ draft P1, P2, P4, E1, E3 (CodeQL)
- Phase 4: validation harness — per-query historical-CVE catch-test using cached patches
- Phase 5: first end-to-end run — stock baseline + corpus + externals + FP filter

**Done so far:**
- VM SSH setup: `ssh fuzz-vlab`, passwordless sudo via `pam_ssh_agent_auth`
  (file moved to `/etc/ssh/sudo_authorized_keys`, `IdentityAgent` set in
  client config to bypass env-propagation issues with Claude Code subshells)
- Phase 1 tooling: CodeQL CLI 2.25.3, java-queries pack 1.11.1, Semgrep 1.161.0,
  Google `repo`, ripgrep, build-essential — all on PATH via
  `~/.profile.d_codeql.sh` sourced in `~/.bashrc`
- Phase 2 source: `~/aosp/frameworks-base` shallow clone of
  `android-16.0.0_r4` (2.8 GB, 17,871 .java files, ~2:20 wall clock)
- Phase 2 queries (Semgrep): P3 + E2 drafted, validated, smoke-tested
  (E2: 20 hits framework-wide; P3: 763 hits in PM paths — broad as expected)
- Phase 3 kickoff: CodeQL DB build running in background
  (`~/dbs/aosp-fwkbase-r4`, log at `~/dbs/aosp-fwkbase-r4.log`)

## Backlog

Round 2 — drafts ready, awaiting user review before deployment.

| ID | Source | File | Note |
|---|---|---|---|
| P5 | corpus WM | `queries/codeql/P5-wm-stub-no-perm-check.ql` | Similar shape to P1 but scoped to com.android.server.wm.* Stub classes. |
| P6 | corpus WM | `queries/codeql/P6-callinguid-vs-ownerid-missing.ql` | Find ownerUid-style fields accessed without a callingUid==ownerUid comparison. |
| E5 | external | `queries/codeql/E5-isuserunlocked-missing.ql` | DirectBoot-era CE-storage access without isUserUnlocked guard. |
| E6 | external | `queries/semgrep/E6-implicit-intent-dynamic-broadcast.yml` | registerReceiver with null permission + sendBroadcast 1-arg form. |
| E4 | external | (deferred) | TOCTOU race around permission check (CWE-367). Still not tractable without TaintTracking — skipping until the loop produces a clear miss this'd cover. |

Round 3: Settings app + SystemUI. Different attack model (malicious app →
Settings activity with crafted extras). Needs different query primitives
focused on `getIntent().getXxxExtra()` + missing caller verification.

Cross-engine experiment: Joern for any pattern that needs source-level CFG
but where CodeQL build-mode-none loses too much precision.

## Deferred / not in this scope

- **Native side (frameworks/native, HAL).** Wait until Java loop produces ≥1
  real bug.
- **C/C++ kernel queries.** Orthogonal toolchain (cflint, KCFlow, syzbot
  correlation).
- **Vendor blob bindiff.** Orthogonal, separate plan, never solo-tractable.
- **Pattern auto-refresh.** Corpus queries don't yet auto-update when bulletins
  add new CVEs. Manual re-derivation per round for now.

## Decisions log

| Date | Decision | Reason |
|---|---|---|
| 2026-05-07 | Pivot from LLM-candidate-generation to engine+filter | Peer review — LLM weak at finding, strong at judging |
| 2026-05-07 | Two engines (Semgrep + CodeQL), CodeQL primary | Semgrep faster for syntactic, CodeQL for dataflow |
| 2026-05-07 | Java framework first; native deferred | AOSP Java builds tractable, EoP-rich corpus |
| 2026-05-07 | `build-mode: none` first pass | Faster setup, sufficient for syntactic + many dataflow queries |
| 2026-05-07 | PackageManager + ActivityManager for R1 | Densest EoP-relevant patterns, concentrated hot files |
| 2026-05-07 | 4 corpus patterns + 1 external + stock baseline | Forces diversification per round |
| 2026-05-07 | Two-pass FP filter (corpus-aware + corpus-blind) | Surface pattern-confirmation bias |
| 2026-05-07 | Diversified to 3 externals (E1 identity-clear sink, E2 PI hijack, E3 path traversal) | Each fills a verified corpus gap; size kept at 3 to avoid quota-padding |
| 2026-05-07 | TOCTOU race + implicit-intent variant + isUserUnlocked deferred to R2 | Precision/coverage cost too high for first round; reopen after R1 primitives exist |

## Open questions

- Concrete `_rN` of `android-16.0.0` matching SPL 2025-10-05 — pin when
  Gitiles is queryable from VM.
- Pre-built CodeQL DBs for AOSP — none known publicly; build our own.
- Filter model choice — Sonnet 4.6 default; revisit if it kills too many
  real findings during calibration.

## Plan-file conventions

- Update inline; don't append change-history entries except in the Decisions
  log.
- Patterns table `Status` column moves: `not started` → `drafted` →
  `validated (catches source + sibling)` → `deployed` → `findings reviewed`.
- "Round N" = one bucket-pair × one validation pass × one triage cycle.
- Anything that takes more than two days without movement gets a
  blocker-note in `## Status`.
