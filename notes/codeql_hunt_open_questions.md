# Open questions for user — CodeQL hunt

_Started 2026-05-07. Things I had to decide unilaterally overnight; you can
overrule any of these and I'll redo. Each entry: decision I made, why,
alternatives considered, what to look for to reverse the call._

## Q1: Stock CodeQL suite — which to run?

**Decision:** `codeql/java-queries:codeql-suites/java-security-extended.qls`
(the bigger suite, ~180 queries) rather than `java-security-and-quality.qls`
(everything) or `java-code-scanning.qls` (smaller).

**Why:** security-extended gives the strongest baseline-vs-corpus comparison
without drowning in code-quality findings. Code-scanning is too small to be a
meaningful baseline.

**Reverse if:** baseline produces >5000 findings (then dial back to
code-scanning) or finds nothing in our buckets (then go up to
security-and-quality).

## Q2: P3 has 763 raw Semgrep hits — tighten rule or feed all to filter?

**Decision:** feed all 763 to the LLM FP filter and triage what survives.

**Why:** the corpus pattern explicitly says "broaden over exemplar" — too-tight
rules over-fit. The LLM filter is supposed to handle volume.

**Reverse if:** LLM filter survival rate is >50% (means the rule is too
loose for the filter to discriminate) — then add a Stub-class scope
constraint (`pattern-inside: class $C extends $X.Stub { ... }`).

**Cost note:** 763 findings × ~5K tokens for FP-filter context × 2 passes ≈
7.6M tokens per Semgrep rule run. At Sonnet 4.6 input pricing this is ≈$23
just for P3. Will record per-pass cost.

## Q3: LLM model for FP filter

**Decision:** Sonnet 4.6 for the default filter, Haiku 4.5 for the
corpus-blind pass (cheaper, sanity-check duplicate).

**Why:** The corpus-aware pass needs the careful judgment Sonnet brings.
The corpus-blind pass is a sanity check — Haiku's good enough for "does
this look like a bug independent of priors". Disagreement detection still
works because we just need verdicts to compare.

**Reverse if:** Haiku's "kill" rate disagrees too aggressively with Sonnet's
("false-disagree" inflation) — then bump corpus-blind to Sonnet too.

## Q4: Historical-CVE validation

**Decision:** for round 1, skip the per-CVE catch-source-on-tag validation.
Run queries on the current DB only, triage real findings, and validate
post-hoc by checking against historical bulletins.

**Why:** Per-CVE validation needs per-CVE mini-DBs (build CodeQL DB on the
parent-of-fix commit's affected files), which requires a non-trivial harness
plus repeat extraction work. Round 1 is a smoke test — if the hunt loop
produces no signal, validation doesn't matter; if it does, we can then build
the validation infra to make queries durable.

**Reverse if:** any query fires on >100 findings and we can't tell from
inspection whether they're real or query-broken. Then per-CVE validation
becomes necessary to recalibrate.

## Q5: Triage output format

**Decision:** one markdown file per query under `reports/codeql/round1/`,
plus an INDEX.md. Each finding entry has: file:line, source CVE link
(if from corpus), 30-line code snippet, both LLM verdicts with reasons,
my own quick assessment.

**Why:** matches the existing `reports/patterns/` format, easy to read sequentially,
greppable, version-controllable.

**Reverse if:** you'd rather have JSON for easier downstream agent
consumption — say so and I'll add a sidecar.

## Q6: Use of LiteLLM proxy?

**Decision (updated 2026-05-07 02:21):** USE LiteLLM as primary —
`LITELLM_BASE_URL` + `LITELLM_API_KEY` confirmed in `.env`. Use OpenAI SDK
with custom base_url. Anthropic direct remains the fallback if proxy fails.

**Why:** higher concurrency tolerated, single bill, all models accessible
in one place.

**Reverse if:** proxy returns rate-limit errors that don't honor `retry-after`,
or model identifiers we want aren't routable.

## Q7: SystemServer C++ side — same VM, same DB?

**Decision:** out of scope for round 1. Java-only.

**Why:** keeps round 1 focused. C/C++ extraction needs build configs we
don't have and would block on too many setup tasks.

**Reverse if:** Java-side hunt produces no signal — then we'd want to
broaden to native code anyway.

## Q8: Should I keep going beyond round 1 if I have time?

**Decision:** if R1 finishes cleanly tonight, I'll start R2 prep
(WindowManager bucket draft + R2 externals from backlog). I will NOT
auto-validate or auto-deploy R2 — just have drafts ready for your review.

**Why:** drafts are cheap, deployment is what should pause for review.

## Q9: Cost cap?

**Decision:** if API costs reach ~$15 (≈75% of the new credits), I'll pause
and wait for you. Recorded in this file when triggered.

**Why:** leaves you ~$5 buffer to react to anything I find.

**Triggered 2026-05-07 ~04:40.** Total filter spend: ~$15.11 across 1836
findings (R1 corpus + R2 + 3 stock subsets). No further LLM filter runs
overnight. Read-only consolidation only from here. Budget left: ~$4.89 for
your interactive session in the morning.

---

## Things you should answer when you wake

1. Did any Q1-Q9 decision feel wrong? (replace with your call)
2. **Most important:** look at the round-1 triage output at
   `reports/codeql/round1/INDEX.md` — does the FP filter's judgment seem
   calibrated, or is it killing too aggressively / leniently?
3. LiteLLM proxy URL/auth if you want me to switch.
