# Peer review — AndroidBulletin / corpus-driven bug hunting

_Written 2026-05-04, after closing M1-M4 + Phase A + n=14 validation. Captured in response to "is this plan good, am I executing it right, what would you do differently?"_

---

## Verdict on the plan

**Good but unoriginal.** The "use prior bugs to find similar bugs" thesis is well-trodden — Coverity, semgrep, CodeQL, every recent LLM-augmented SAST product. What makes this version defensible isn't the corpus itself; it's two pieces that have been talked about but not built yet:

1. **De-dup against known CVEs.** Telling a researcher "this might be a bug, but it's CVE-2023-X and the device patched in May" is genuinely under-served. *This is the moat.* Currently deferred to Phase C — should move forward.
2. **Coupling priors to specific physical devices** — the recon → hunt → bindiff loop on actual Pixel 7 / A34 firmware. That's where corpus + device-specific surface combines into something nobody else is doing at this granularity.

Most of what's been built (M1-M4 + Phase A) is table-stakes infrastructure. The differentiated work hasn't started.

## Execution

**Solid for prototype, weak for durable system.**

Working:
- Set milestones (M1-M4) and validated empirically. Most prototypers ship without testing.
- Sharp scope cuts (Arm parser deferred, bindiff deferred, no GPT-4o-mini reclassify). Not letting perfect block good.
- Pivots fast when data dictates (H2H benchmark drove the Sonnet decision; n=14 validation will inform priors-filter design).

Weak:
- **Validation isn't rigorous enough to bet on.** n=14, single seed, no temporal holdout, no baseline against CodeQL/semgrep, manual scoring. The 78%/28% number is suggestive, not publication-worthy. Before committing infra to scale, a proper validation needs: 50+ cases, temporal split (train ≤2024, test 2025+), blinded scoring, real SAST baseline. Otherwise you're optimizing on noise.
- **No "is this finding real?" verification.** When the model said "matches CVE-2024-23373 pattern" in the Display case, no one checked if that's a real bug or a hallucination. At scale this becomes confident-sounding nonsense.
- **The corpus is static.** Patterns extracted today won't refresh when bulletins add 50 more CVEs in 3 months. Need re-extraction policy.

## Reliance on Claude

Yes, too much for a durable system.

- I (Claude) designed the schema, module layout, LLM dispatch, retry helper, JSON sidecar format, validation harness. The user has been driving direction and quality-gating.
- Risk: when subtle architectural mistakes get baked in, they're hard to rip out. When the user wants to pivot in a week, they need me back to context-load.
- Counter-balance: this is a research prototype. Fast iteration matters more than deep ownership *now*. Pay down the debt later by reading + rewriting one module solo, or by building the next major feature without me. **Specific suggestion: build Phase C (de-dup) yourself** — it's the most novel piece, has clear logic, and forces ownership of the schema.

## Flaws being ignored

1. **Corpus bias toward bulletin-published bugs.** Parser OOBs and obvious memory bugs dominate because that's what fuzzers find. Subtle logic / privilege boundary bugs are underrepresented. The corpus steers the AI toward where it already looks, away from "researcher reads 500 lines of state machine and notices an inconsistency" bugs.
2. **The most exploitable surface on real devices isn't in the corpus.** Pixel 7's Adreno HAL, Tensor security tooling, Samsung TZ blobs — these don't appear in AOSP source bulletins. Source-code priors only address ~30-50% of device-level bug surface. Bindiff is the elephant.
3. **LLMs are weak exactly where the highest-impact Android bugs live.** Long-range data flow across binder, concurrency reasoning, stateful protocol logic. Corpus + LLM combo finds more "missing length check"-class bugs and misses most "race in unwind path" / "missing capability check on rare codepath" bugs.
4. **Hot files / hot functions go stale fast.** AOSP reorganizes regularly. A brief pointing at `MediaCodec.cpp` stays wrong after a rename. No detection.
5. **No baseline.** "AI-with-corpus beats AI-without-corpus" is internal comparison; tells nothing about whether the system beats CodeQL + 5 hours of senior researcher time.

## Automatability honest table

| task | LLM-driven? | reality |
| --- | --- | --- |
| Bulletin ingest, reference resolution, vuln-type labeling | yes | done; works |
| Pattern extraction from CVE clusters | yes | works for dense buckets, useless for thin ones |
| File/function localization in priors | partial | hot-files usable; LLM can't extract more reliably |
| De-dup vs known CVEs by file+function intersection | yes | trivial DB query; no LLM needed |
| Triage of LLM findings (real vs hallucination) | NO | needs verification *not via another LLM*: compile, run tests, attempt PoC, or expert eyeball |
| Deciding what to hunt | NO | always human |
| Bindiff of vendor blobs | NO | Ghidra/IDA territory; LLMs bad at semantic binary reasoning today |
| PoC construction | partial | LLM gets ~20-30% of the way; final mile is human |
| Cross-bucket pattern transfer | partial | possible, not built yet |
| Refreshing corpus when bulletins change | yes | policy not built |

**Biggest unmanaged risk:** no human-in-the-loop verification step. If you scale the hunt loop without triage, you'll spend more time discarding hallucinations than finding bugs. Plan for ~1 researcher-hour per 10-20 candidate findings.

## Recommended priorities

1. **Stop building infrastructure. Start hunting.** Pick one specific goal ("UAF in Bluetooth on Pixel 7" or "EoP in System Framework"), pull current AOSP source for that subsystem, run the existing corpus against it, see what comes out. Don't need Phase B or embeddings for one goal.
2. **Build de-dup (Phase C) yourself, end-to-end.** It's the moat, it's small, it forces ownership.
3. **Run a real baseline.** Take the same goal, run CodeQL's published Android queries on the same source, compare. One data point = strong calibration.
4. **Then decide whether to scale.** If the hunt loop produces signal beyond CodeQL with a tractable triage rate, build out Phase B. If not, the corpus is a nice artifact but not a force multiplier.

**Headline:** don't over-invest in infra before evidence the workflow earns its keep on one real target.

## Validation evidence (n=14, 2026-05-04)

- vt-match: with-corpus 11/14 (78%), without-corpus 4/14 (28%). Suggestive but inflated by label-conformity.
- 2 clean wins for corpus (Bluetooth SMP `smp_proc_rand`, Display Adreno UAF in `process_context_hw_fences_after_reset`)
- 1 loss (pKVM, sparse priors over-anchored) — fixed in v4 by min-priors filter
- 2 ties (WLAN broad parser surface, PackageManager wrong-file artifact)
- All 14 with-corpus runs cited a corpus pattern; corpus is *consulted*, but consultation ≠ proof of bug-finding gain.

Real validation needs n=50+, temporal split, blinded scoring, baselines.
