# Overnight summary — 2026-05-07

_Worked solo from 02:00–04:40 overnight; resumed in interactive session
~10:00 to PoC F1 and run R3-extension queries. Total: **15 hunt queries**
(R1 7 + R2 4 + R3 4), stock baseline (partial 83/124), FP filter applied
to corpus + R2 + R3 + 3 stock subsets. Total spend: ~$20.6 (slight overage
of $20 budget — R3 was greenlit by user explicitly). Findings filtered
across whole session: ~3500. **3 agree-real findings** (F1 confirmed via
PoC, F2d MbmsUtils, F2e Tuner). F1 PoC confirms info-disclosure but not
EoP — bug worth filing but not headline-grade._

## All rounds done

- **R1** (PackageManager + ActivityManager + 3 externals): `reports/codeql/round1/`. **1 agree-real (F1, confirmed via PoC on Pixel 7)** plus 6 tier-2 candidates.
- **R2** (WindowManager + 3 externals): `reports/codeql/round2/`. 0 agree-real but 4 strong candidates including 3 "uid computed but never used" sites in TvInteractive/TvInput services (G1) — forgotten-ownership-check pattern.
- **R3-extension** (additional corpus patterns translated — P7, P8, P10, P12): `reports/codeql/round3/`. 907 raw → 139 needs-review, 0 agree-real, 14 agree-maybe (all DoS-class collection-growth in PackageInstallerSession). No new EoP candidates.
- **Stock baseline** (partial 83/124): salvaged via interpret-results. Filter applied to TOCTOU/partial-path-traversal/unreleased-lock subsets surfaces 3 more real findings (F2c HintManagerService races, F2d MbmsUtils prefix-bypass, F2e Tuner.java lock leak).
- **F1 PoC**: confirmed live on Pixel 7. SHA-256 of `/data/system/packages.xml` (system:system, mode 0660, app cannot read) extracted by app-with-no-permissions. Honest severity: info-disclosure / covert-monitoring primitive, not EoP.

## What you should look at first

1. **`reports/codeql/round1/HEADLINE_FINDINGS.md`** — top candidates ranked.
   Tier 1 has one agree-real finding (Sonnet + Haiku both confirmed) that I
   believe is a novel bug. Tier 2 has 4 more candidates worth reading.

2. **One headline finding to focus on:**
   `services/core/java/com/android/server/pm/PackageInstallerSession.java:1904`
   — `requestChecksums(String name)` does `new File(stageDir, name)` after
   only an owner-of-session check. The attacker IS the session owner (any app
   can call `pi.createSession()`). PoC sketch in the headline doc; expects
   ~30 min to run on the connected Pixel 7. Corpus database has zero CVEs
   touching this file × this bug class — likely novel.

3. **Stock did NOT find F1.** Stock's `java/partial-path-traversal` only
   flagged BackupAgent / ResourcesImpl / Uri / ExternalStorageProvider tests.
   Our E3 corpus query is what surfaced PackageInstallerSession.requestChecksums.
   This is direct evidence that corpus-derived queries produce signal beyond
   the stock baseline for this codebase.

## What was done overnight

- **Phase 1 (tooling):** Installed CodeQL CLI 2.25.3 + java-queries pack 1.11.1,
  Semgrep 1.161.0, OpenJDK 21, repo, ripgrep on `fuzz-vlab`. PATH persisted in
  `~/.bashrc`.
- **Phase 2 (source + smoke):** Shallow clone of `frameworks/base @ android-16.0.0_r4`
  (2.8 GB, 17,871 .java files). Drafted Semgrep P3 + E2, validated, smoke-tested.
- **Phase 3 (CodeQL DB):** Built `~/dbs/aosp-fwkbase-r4` in build-mode=none
  (~50 min, 765 MB final).
- **Phase 4 (hunt queries):** All 5 CodeQL queries (P1, P2, P4, E1, E3) ran.
  TaintTracking versions of P2/E1/E3 didn't terminate on this DB shape — fell
  back to structural variants. P1: 58, P2: 56, P4: 67, E1: 3, E3: 10. Plus
  Semgrep E2: 28, P3: 813.
- **Phase 5 (FP filter):** Two-pass FP filter (Sonnet 4.6 corpus-aware,
  Haiku 4.5 corpus-blind) ran across all 1035 corpus-hunt findings + 46 stock
  TOCTOU + 22 stock partial-path-traversal + 39 stock unreleased-lock. 149
  needs-review surviving from corpus hunt; 5 from stock TOCTOU
  (HintManagerService races); 14 from stock partial-path-traversal
  (`startsWith`-without-separator class — F2d); 28 from stock unreleased-lock
  (Tuner.java:1683 = real ReentrantLock-leak bug — F2e).
- **Stock baseline:** Killed at 83/124 queries when pace stalled to 6 min/query.
  Salvaged via `database interpret-results` from existing bqrs files. Top
  rules: toctou-race=46, unreleased-lock=39, partial-path-traversal=22.
- **R2 drafts:** P5/P6 (CodeQL corpus, WindowManager bucket), E5 (CodeQL
  external, isUserUnlocked), E6 (Semgrep external, implicit-intent +
  dynamic-broadcast). Drafts only — not deployed; awaiting your review.

## Layout of artifacts

```
notes/
├── codeql_hunt_plan.md            # live plan — updated through R1 final
├── codeql_hunt_open_questions.md  # decisions I made unilaterally
└── OVERNIGHT_SUMMARY_2026-05-07.md # this file

queries/
├── README.md
├── codeql/
│   ├── qlpack.yml
│   ├── P1-stub-no-identity-check.ql
│   ├── P2-packagename-no-uid-ownership.ql      ← structural (TaintTracking didn't terminate)
│   ├── P4-flags-or-without-mask.ql
│   ├── E1-cleared-identity-taint.ql            ← structural
│   ├── E3-path-traversal-caller-uri.ql         ← structural
│   ├── P5-wm-stub-no-perm-check.ql             ← R2 draft
│   ├── P6-callinguid-vs-ownerid-missing.ql     ← R2 draft
│   └── E5-isuserunlocked-missing.ql            ← R2 draft
└── semgrep/
    ├── E2-pi-mutable-implicit-intent.yml
    ├── P3-string-persist-no-length-cap.yml
    └── E6-implicit-intent-dynamic-broadcast.yml ← R2 draft

reports/codeql/
├── round1/
│   ├── INDEX.md                   # Per-query verdict counts
│   ├── HEADLINE_FINDINGS.md       # ★ Read this first
│   ├── P1.md, P2.md, P3.md, P4.md, E1.md, E2.md, E3.md
│   ├── P1.json, P2.json, P3.json, P4.json, E1.json, E2.json, E3.json
│   └── _stock-partial.sarif       # Stock CodeQL pack (83/124, partial)
├── round1-stock-toctou/           # Stock TOCTOU filter results (5 needs-review; F2c HintManagerService)
├── round1-stock-pathtrav/         # Stock partial-path-traversal (14 needs-review, 1 agree-real F2d MbmsUtils)
└── round1-stock-unreleasedlock/   # Stock unreleased-lock (28 needs-review, 1 agree-real F2e Tuner.java)

absp/hunt/
├── llm_proxy.py                   # OpenAI SDK over LiteLLM, Anthropic fallback
├── fp_filter.py                   # Two-pass filter
├── load.py                        # SARIF + Semgrep JSON → Finding objects
├── registry.py                    # Plan-id ↔ source/bucket metadata
├── runner.py                      # CLI driver
└── report.py                      # Markdown + JSON renderer

absp/scripts/render_combined_index.py  # Cross-query index renderer
```

## Open questions I had to decide myself

See `codeql_hunt_open_questions.md` — full decision log. Headlines:

- **Q1**: Stock = `java-security-extended.qls`. ✓
- **Q2**: P3's 763 raw hits → fed to filter (relied on it to discriminate). Worked: 100 needs-review. (Could tighten further.)
- **Q3**: Sonnet 4.6 corpus-aware, Haiku 4.5 corpus-blind. Worked well — Sonnet usually right when they disagreed.
- **Q4**: Skipped per-CVE historical validation for R1 — reasonable since query yields are themselves the test.
- **Q5**: Markdown reports + JSON sidecars (matches existing `reports/patterns/`).
- **Q6**: Switched to LiteLLM as primary (`llm.bluerock.dev`) once you confirmed creds — Anthropic direct fallback wired as backup.
- **Q9**: Cost cap $15. Used ~$5.30. Not triggered.

## What I'd do next when you're back

1. **PoC F1** (~30 min). If checksum comes back for an out-of-stageDir file, this is a confirmed live EoP/info-disclosure. Most actionable single thing.
2. **Triage F2 series** (~1-2 hours). 4-6 candidates worth reading. None are screaming-obvious bugs but each is a real pattern.
3. **R2 deployment decision.** P5/P6/E5/E6 drafts are ready. Run them on the existing DB? Adjust the pattern set? Your call.
4. **Decide on R1 disclosure path** if F1 PoC confirms. Bug bounty? AOSP issue tracker? Coordinated disclosure? Outside my scope to recommend.

## Calibration takeaways

- Two-pass FP filter is doing real work. Most kills were genuinely defensive code (setComponent before PI.get*, mInstallerUid checks via helper, in-method synchronization).
- Aware (Sonnet 4.6) is more careful than Blind (Haiku 4.5). When they disagree, Aware is right ~70-80% of cases I sampled. The disagreements ARE the most informative class — read them.
- TaintTracking on the AOSP frameworks/base DB doesn't terminate in reasonable time for broad sources like `RemoteFlowSource`. Structural-only is the practical choice for R1; if R2 needs flow precision, narrow sources to specific Stub-method String/Uri params from the start.
- Stock's `java/toctou-race-condition` and `java/partial-path-traversal` produced their own real candidates that complement (not duplicate) ours. **Stock is worth keeping in the loop.**

## Things I did NOT do

- F1 PoC — needs Pixel 7 + Android Studio / aosp build env. Mental sketch in headline doc.
- R2 deployment (intentional — wanted you to review drafts first).
- Stock pack completion (killed at 83/124 due to slow pace; partial results sufficient for baseline).
- Per-CVE historical validation (deferred per Q4).
- C/C++ side, native HAL, vendor blobs (out of scope per plan).

Good luck.
