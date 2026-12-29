# Change log

One file per significant change, named `YYYY-MM-DD-short-slug.md`. Dates are
UTC, which is why an entry can be dated a day ahead of the local clock it was
written on.

Each entry says what changed, **why it was the right call**, and what was
verified — including what was *not* run. They are written to be read months
later by someone who has lost the context, so an entry that only lists files is
not finished.

Read newest-first. Every entry from 2026-10-26 on is listed below. Older entries are
self-describing, and some appear only by filename.

## Start here

| If you want | Read |
|---|---|
| **What we learned building First Moves**, 0.3.0 to 0.4.0, in one page | [Lessons summary](2026-12-28-first-moves-lessons.md) |
| What changed after that | [0.5.0, proof before disruption](2026-12-29-first-moves-proof-before-disruption.md) and [0.6.0, answers from the organisation](2026-12-29-first-moves-answers-from-the-organisation.md) |
| How First Moves works today | [Plugin README](../../plugins/incident_response/first_moves/README.md). Entries here record what was true on their date |
| Why a design was chosen | The decision records below |

### Current decision records

All are accepted. Entries say what changed; these say why, and what would reopen the question.

| ADR | Decides |
|---|---|
| [0001](../adr/0001-grade-the-standard-and-the-log-against-fixed-categories.md) | Log compliance: grade the standard and the log on fixed categories, and treat model differences as auditors' opinions |
| [0002](../adr/0002-the-model-assesses-code-authorises.md) | First Moves: the model assesses, code authorises, a person acts |
| [0003](../adr/0003-disruption-options-before-recommendations.md) | Disruption options come first, smallest step first, no self-inflicted lockout. Decisions 8 and 9: confidence alone never disrupts, and the organisation sets how careful to be |
| [0004](../adr/0004-record-when-evidence-can-be-seen.md) | Record when evidence can be seen. An empty result may only be early |
| [0005](../adr/0005-product-records-for-queries.md) | Product tables and queries are reviewed data. Old means stale, not invalid |
| [0006](../adr/0006-a-person-in-every-turn.md) | A person in every turn, general direction over a fitted answer, and more alerts are not more risk. Decision 9: what the organisation knows is its own kind of evidence |

## Version 0.1.3 — 2026-12-29

| Date | Entry | What landed |
|---|---|---|
| 12-29 | [2026-12-29-anthropic-and-openai-models](2026-12-29-anthropic-and-openai-models.md) | Claude 5.6, and GPT-6.2 Sol with GPT-6.3 Astra. `openai_cyber` stays on older models that a Daybreak Blue approval reaches. Version 0.1.3 throughout, and two robot banners. Both tiers of four providers answered a live ping |
| 12-29 | [2026-12-29-foundation-probe-and-agents-notes](2026-12-29-foundation-probe-and-agents-notes.md) | The standalone model probe reads the provider files and is labelled an experiment. AGENTS.md describes the current state |
| 12-29 | [2026-12-29-first-moves-readme-history](2026-12-29-first-moves-readme-history.md) | READMEs describe First Moves 0.6.0 only. The older rules are kept here, with what replaced each. Documentation only |

## First Moves 0.3.3 to 0.6.0 — 2026-12-28/29

Live sequence tests drove most of these. Each fix is meant to hold for other alerts, not only the
one that showed the fault. 0.6.0 is a beta: no further changes until it has been tried in the real
world and with other models.

**Responses**

| Date | Entry | What landed |
|---|---|---|
| 12-29 | [2026-12-29-first-moves-answers-from-the-organisation](2026-12-29-first-moves-answers-from-the-organisation.md) | **0.6.0.** `result --from org` for people and company records. A missing record releases nothing; a denial can. Walkthroughs and swap-in answers for all seven sequences. Not yet run with a model |
| 12-29 | [2026-12-29-first-moves-proof-before-disruption](2026-12-29-first-moves-proof-before-disruption.md) | **0.5.0.** Isolation, takedown and resets wait at READY for a line that shows an attacker, or an answer. Open questions per case, undo steps, and postures each organisation sets |
| 12-28 | [2026-12-28-first-moves-last-resort-block](2026-12-28-first-moves-last-resort-block.md) | **0.4.2.** Another alert is not an answer to the check, and a Conditional Access block comes last |
| 12-28 | [2026-12-28-first-moves-two-step-reset](2026-12-28-first-moves-two-step-reset.md) | **0.4.1.** For a person's account, end sessions first and reset only when evidence calls for it |
| 12-28 | [2026-12-28-first-moves-card-wording](2026-12-28-first-moves-card-wording.md) | Part of 0.4.0. Three misleading lines on otherwise correct cards |
| 12-28 | [2026-12-28-first-moves-account-advice-carries-over](2026-12-28-first-moves-account-advice-carries-over.md) | **0.3.6.** A bad paste no longer withdraws an account action already justified |
| 12-28 | [2026-12-28-first-moves-sequence-test-fixes](2026-12-28-first-moves-sequence-test-fixes.md) | **0.3.5.** The database check no longer reads an attacker on the application server as clear; the right contact; decision text that says what waits |
| 12-28 | [2026-12-28-first-moves-sessions-delay-usage](2026-12-28-first-moves-sessions-delay-usage.md) | **0.3.4.** `end_sessions`, the evidence delay under each check, and model usage and cost on the card |

**Pack, products and evidence**

| Date | Entry | What landed |
|---|---|---|
| 12-28 | [2026-12-28-first-moves-product-records](2026-12-28-first-moves-product-records.md) | **0.4.0.** 14 product records with published tables, fields and example queries, chosen per system. Not run on live products |
| 12-28 | [2026-12-28-first-moves-pack-cloud-applications](2026-12-28-first-moves-pack-cloud-applications.md) | Ending sessions does nothing to a cloud application, so the pack says what does |
| 12-28 | [2026-12-28-first-moves-observation-delays](2026-12-28-first-moves-observation-delays.md) | **0.3.3.** Optional profiles of how late, and how completely, evidence can be seen |

**Examples, shell and export**

| Date | Entry | What landed |
|---|---|---|
| 12-28 | [2026-12-28-first-moves-harmless-sequences](2026-12-28-first-moves-harmless-sequences.md) | Two sequences that look bad and end harmless |
| 12-28 | [2026-12-28-alert-sequences-current-times](2026-12-28-alert-sequences-current-times.md) | Example sequences moved to the present by `scripts/refresh_alert_times.py`, gaps kept |
| 12-28 | [2026-12-28-shell-paste-with-command](2026-12-28-shell-paste-with-command.md) | `alert --note` or `result --from` pasted together with its evidence runs as that command |
| 12-28 | [2026-12-28-export-all-session-folder](2026-12-28-export-all-session-folder.md) | `export --all` uploads to one folder per session |
| 12-28 | [2026-12-28-export-all-includes-test-log](2026-12-28-export-all-includes-test-log.md) | `export --all` includes that session's test log |
| 12-28 | [2026-12-28-first-moves-lessons](2026-12-28-first-moves-lessons.md) | The lessons summary: how we work, bad input and advice caught, stack changes |

## Test log — 2026-12-20

| Date | Entry | What landed |
|---|---|---|
| 12-20 | [2026-12-20-test-log-cost-and-turns](2026-12-20-test-log-cost-and-turns.md) | `testlog on`: per model call, tokens, estimated cost and time; per turn, the analyst's input and the shell's output, joined by a request ID. Prices in each provider manifest's new `pricing` block. Fake-client tests only; no live call yet |

## First Moves, versioned deployments and model providers — 2026-12-13/22

A paste-in incident assist (`incident_response` pillar, `first_moves` tool),
and a way to run several branches side by side in one GCP project. Branch
`first-moves-prototype`, early alpha.

| Date | Entry | What landed |
|---|---|---|
| 12-13 | [2026-12-13-first-moves-incident-response-pillar](2026-12-13-first-moves-incident-response-pillar.md) | New pillar, the `first_moves` tool with a JSON pack and a code validator, and the `alert` command. 12-15 addendum: live runs on Gemini, Anthropic and OpenAI, and three validator fixes |
| 12-17 | [2026-12-17-versioned-deployments](2026-12-17-versioned-deployments.md) | `cloud_install/version/`: per-version config, version guard, provisioning of every pillar bucket, guarded deploy. Deploy preflight checks every bucket of the version. 12-20 fix: the template no longer pins `EVENTMILL_LLM_PROVIDERS`, which had dropped `anthropic_cyber` from v03 (verified live). **Used live for v03** |
| 12-17 | [2026-12-17-first-moves-paste-at-prompt](2026-12-17-first-moves-paste-at-prompt.md) | Paste detection in `precmd`: in `incident_response`, an alert pasted at the prompt is read as one alert. **Verified live in the v03 web TTY.** Next: the same pattern for log samples |
| 12-19 | [2026-12-19-first-moves-assessment-and-branches](2026-12-19-first-moves-assessment-and-branches.md) | First Moves v0.2: intrusion assessment at high or lower confidence, the next check with positive and negative meanings, a response capability catalog gating each action, protected targets, optional `policy.json` floors, and `result` for the next branch. Local tests only |
| 12-22 | [2026-12-22-first-moves-ai-attack-examples](2026-12-22-first-moves-ai-attack-examples.md) | 20 mock alerts modelled on reported AI-assisted attacks, 18 more systems in the demo pack, and a guide to finding the same records in your own SIEM and EDR. One live pass on Gemini Helium |
| 12-22 | [2026-12-22-gemini-carbon-and-helium](2026-12-22-gemini-carbon-and-helium.md) | Gemini tiers move to Helium (light) and Carbon (heavy), with a newer `google-genai` minimum. Helium verified live; **Carbon blocked 8 of 20 security prompts**, open |
| 12-22 | [2026-12-22-model-refusals](2026-12-22-model-refusals.md) | A provider's refusal is recorded with its reason, shown to the analyst, and never read as an empty answer |
| 12-22 | [2026-12-22-openai-cyber-provider](2026-12-22-openai-cyber-provider.md) | `openai_daybreak_blue` becomes `openai_cyber` on `OPENAI_CYBER_API_KEY`, and requests now ask for Daybreak access. **Needs operator steps before the next deploy** |
| 12-22 | [2026-12-22-first-moves-accuracy](2026-12-22-first-moves-accuracy.md) | First Moves 0.3.0, phase 1: revokes name one credential, blocks name a real source, results say where they came from. **Own packs need new fields** |

## Projector document mix-ups — 2026-10-27

| Date | Entry | What landed |
|---|---|---|
| 10-27 | [2026-10-27-misplaced-document-errors](2026-10-27-misplaced-document-errors.md) | The designer and the projector name a run record, validate result, graph or seed passed in the wrong slot, and say what to pass instead. No error code changed |

## Threat intel ingester — 2026-10-26

| Date | Entry | What landed |
|---|---|---|
| 10-26 | [2026-10-26-ingester-url-input](2026-10-26-ingester-url-input.md) | `threat_intel_ingester --url` fetches one public report and reads it in one pass. The page is kept as an artifact, so a re-run reads the same bytes |
| 10-26 | [2026-10-26-user-agent-ioc-type](2026-10-26-user-agent-ioc-type.md) | `user_agent` is an indicator type, on by default |

## Anthropic CVP workspace provider — 2026-10-27

An Anthropic key from an approved Cyber Verification Program workspace, bound
as its own provider so the classifier adjustment reaches only the calls that
choose it.

| Date | Entry | What landed |
|---|---|---|
| 10-27 | [2026-10-27-anthropic-cyber-provider](2026-10-27-anthropic-cyber-provider.md) | `anthropic_cyber`: same models as `anthropic` on `ANTHROPIC_CYBER_API_KEY`, full Daybreak-style wiring, UNVERIFIED until probed |

## Log compliance audit — 2026-10-10/12

Whether a log holds what an investigation needs, judged against the
organization's own logging standard. Spec:
`docs/specs/log_compliance_audit.md`. Decision record:
`docs/adr/0001-grade-the-standard-and-the-log-against-fixed-categories.md`.

| Date | Entry | What landed |
|---|---|---|
| 10-12 | [2026-10-12-log-compliance-operator-acceptance](2026-10-12-log-compliance-operator-acceptance.md) | **No code changed.** Merged as pull request #6. The operator confirmed both plugins on Gemini, Anthropic and OpenAI, against the database audit log and the Linux syslog sample. Lists what that closes and what is still unverified |
| 10-11 | [2026-10-11-audit-report-run-record](2026-10-11-audit-report-run-record.md) | Every audit report opens with a run record (date, models, calls, tokens) and a note on reliance worded for the owner of the business risk. The profiler stores the tokens an extraction took |
| 10-11 | [2026-10-11-clarity-graded-on-one-clause](2026-10-11-clarity-graded-on-one-clause.md) | The clarity grade rests on the strongest single clause, which is named, instead of pooling criteria across clauses. A prose list in a quote is no longer taken as `allowed_values` |
| 10-11 | [2026-10-11-investigation-coverage-and-standard-clarity](2026-10-11-investigation-coverage-and-standard-clarity.md) | Seven investigation categories. The audit reports coverage of each in five bins, counted from the records, and the profiler grades the standard's wording on the same categories. Two models had scored the same log 70% and 82% by counting requirements |
| 10-10 | [2026-10-10-requirement-kinds](2026-10-10-requirement-kinds.md) | A requirement carries a `kind`. Only presence rules are counted; prohibitions, quality rules, event-selection rules and permissions are listed for a person |
| 10-10 | [2026-10-10-profile-alternative-elements](2026-10-10-profile-alternative-elements.md) | `any_of` groups, so a requirement can accept any one of several elements |
| 10-10 | [2026-10-10-log-compliance-repeatability](2026-10-10-log-compliance-repeatability.md) | Five runs of four logs on two providers. Scope set to a first-look tool with no cross-run state. The tool parses the syslog header itself |
| 10-10 | [2026-10-10-log-compliance-live-runs](2026-10-10-log-compliance-live-runs.md) | First live runs, three defects fixed |
| 10-10 | [2026-10-10-log-compliance-audit](2026-10-10-log-compliance-audit.md) | The build: `logging_standard_profiler` and `log_compliance_auditor` |
| 10-10 | [2026-10-10-daybreak-red-removed](2026-10-10-daybreak-red-removed.md) | The `openai_daybreak_red` provider removed; Blue kept |
| 10-10 | [2026-10-10-anthropic-5-5-models](2026-10-10-anthropic-5-5-models.md) | Anthropic tiers moved to Sonnet 5.5 and Opus 5.5 |

## Report processing integrity — 2026-09-15

Whether a long threat report survives chunking with its evidence intact. Plan:
`docs/specs/report_processing_integrity.md`.

| Date | Entry | What landed |
|---|---|---|
| 09-15 | [2026-09-15-threat-report-analyzer-pdf-alignment](2026-09-15-threat-report-analyzer-pdf-alignment.md) | Provider limits out of plugin code; provider refusals no longer downgrade silently; page coverage reported; stamped exports; the plugin's first 18 tests |
| 09-15 | [2026-09-15-chunking-integrity-review](2026-09-15-chunking-integrity-review.md) | **Review only, no code changed.** Eight findings verified against the tree, four corrections to the external analysis, and the budget-starvation cause it missed |
| 09-15 | [2026-09-15-analyzer-output-budgets](2026-09-15-analyzer-output-budgets.md) | **Stage 1.1.** Every analyzer call was sized *below* the thinking reserve for the level it requested, so thinking could consume the whole budget and return empty text with `ok=True`. Budgets now read the provider manifest. Also corrects the plan's own recommendation: its native `"medium"` was Gemini's default, which would have silently demoted Anthropic |
| 09-15 | [2026-09-15-truncation-is-recorded](2026-09-15-truncation-is-recorded.md) | **Stage 1.2.** Four call sites discarded `LLMResponse.truncated`; the ingester's text path also dropped the bracket-repair flag. Both signals are read now, and the affected chunk or page range is named |
| 09-15 | [2026-09-15-section-status-and-substitution](2026-09-15-section-status-and-substitution.md) | **Stage 1.3.** Raw pypdf text was initialised into `summary`, so a failed section was persisted to a file named `.summary.md` and fed to synthesis as though a model had written it. Sections now carry `complete/partial/empty/failed`, and substitutions are labelled everywhere they travel |
| 09-15 | [2026-09-15-analysis-status](2026-09-15-analysis-status.md) | **Stage 1.4.** One `analysis_status` per run, stated *first* — `summarize_for_llm` is capped at 2000 characters and truncates from the end, so the warnings were the part being cut |
| 09-15 | [2026-09-15-chunk-failures-and-rejection](2026-09-15-chunk-failures-and-rejection.md) | **Stage 1.5.** `if not refined_iocs:` reinstated the exact indicators the model had rejected, as a regex baseline. Split from "refinement never ran". Per-chunk failures also reach the result now, closing a Goal A gap 1.4 left open |
| 09-15 | [2026-09-15-persisted-provenance-and-page-outcomes](2026-09-15-persisted-provenance-and-page-outcomes.md) | **Stages 1.6 + 1.7.** Coverage and status are written into the exports, not just the result; an unreadable page no longer counts as read, and a blank one is not a defect. **Stage 1 complete** |
| 09-15 | [2026-09-15-unassessed-candidates-and-units](2026-09-15-unassessed-candidates-and-units.md) | **Post-Stage-1, found by running the tools.** The rejection note counted verdicts returned and called them "all candidates"; coverage counted lines and named them pages; the analyzer's export stated no page count on the native path. Three Goal A failures a deterministic review could not catch |
| 09-15 | [2026-09-15-submitted-baseline](2026-09-15-submitted-baseline.md) | **Stage 2.0.** The reconciliation is measured against what actually reached a prompt, with `candidates_not_submitted` reported separately from the model's silence. **Changes no output today** — the defect it was written against turned out to be unreachable, and the entry says so; kept as the invariant tripwire 2.5 needs |
| 09-15 | [2026-09-15-retry-supersedes-partial](2026-09-15-retry-supersedes-partial.md) | **Stage 2.1 + 2.2.** A truncated partial beat its own bisected retry in the merge — the one finding whose behaviour was the opposite of what the logs reported — and every sighting of an entity after the first was discarded. Supersession is by page-range containment, canonical scalars stay first-wins, and disagreements are recorded rather than resolved |
| 09-15 | [2026-09-15-stage-2-live-runs](2026-09-15-stage-2-live-runs.md) | **Stage 2 live runs.** Five runs on Gemini light. Supersession fired on real traffic by both routes, including the cannot-split fall-through — but changed no value, because the model agreed with itself. Found two defects in the 2.1/2.2 code: a dropped false positive took its dissent out of the output, and a MITRE naming variant set whole runs to `partial` |
| 09-15 | [2026-09-15-stage-2-second-half](2026-09-15-stage-2-second-half.md) | **Stage 2.3–2.6.** Three more places a *name* cost evidence: a second batch's attack path was dropped because it reused a slug, a second actor was dropped because metadata was taken object-at-a-time, and the analyzer's technique list kept an arbitrary twenty of twenty-five — differently on each identical run. **2.5 is the behavioural one**: candidates and text were split independently and paired by index, so an appendix indicator went out beside the introduction. Built and mutation-checked; **no live run, so Stage 2 is still not signed off** |
| 09-15 | [2026-09-15-report-integrity-results](2026-09-15-report-integrity-results.md) | **Results to date, no new work.** Stage 1 and Stage 2-so-far measured against the plan's three goals: suite 1,177 → 1,380, and **5 of 16 defects were found by running the tools rather than by review or tests** — twice on code that had just passed both. Says plainly what is still unverified |
| 09-16 | [2026-09-16-stage-2-live-run-154-page](2026-09-16-stage-2-live-run-154-page.md) | **The Stage 2 live run.** Both tools against the 154-page report. Confirmed 2.2 conflicts on genuine material (8, where every previous one came from a fixture built to contradict itself) and 2.4 collecting ~30 actors that were previously dropped. **Found a regression**: 2.4's unbounded attribution narration reached 3,712 characters against a 2,000 contract, putting the IOC counts and the analyst-action line past the cut wherever it is enforced. Carries an inline correction — the first version claimed data was lost, and it was not |
| 09-16 | [2026-09-16-manifest-summary-budget](2026-09-16-manifest-summary-budget.md) | **`summary_budget` moves to the manifest**, default doubled to 4000 and set to 8000 for both report tools. A tool that reads a 154-page report has more to say than one that lists files. Records that **`PluginExecutor` is instantiated nowhere** — the cap, its timeout and its input validation are a contract nothing reaches at runtime |
| 09-16 | [2026-09-16-one-attack-taxonomy](2026-09-16-one-attack-taxonomy.md) | **Both report tools answer to ATT&CK v19.2.** The analyzer had no MITRE mapping at all — a raw regex scrape of model prose, ungrounded and unvalidated, which published `Defense Evasion \| T1027` and cited "v14+". Now grounded *and* reconciled, with a checked technique table in the export. **Live-confirmed for the analyzer**, including the curated-map remap `T1562.001 → T1685` firing on real traffic. Found a second dead mechanism: the ingester's grounding read a reference_data key nothing writes |
| 09-16 | [2026-09-16-unknown-flags-and-afc](2026-09-16-unknown-flags-and-afc.md) | **A mistyped flag is named.** `--ignore_cap` for `--ignore_caps` was accepted in silence and the run did the opposite of what was asked. Warns and lists the tool's real arguments — deliberately no correction and no guess, with a mutation that fails if anyone adds one. Also silences the per-run AFC notice, which described a code path that ran once and did nothing |

**Stage 1 is complete.** Goal A — *incomplete work is never reported as
complete* — holds for both plugins. Suite went 1177 → 1319.

**Stage 2 is code-complete and partly live-verified.** 2.0-2.2 were verified
on Gemini light; 2.3, 2.4 and 2.6 were confirmed by the 154-page run on 09-16.
Suite 1319 → 1513. **Results through 2.2 are consolidated in
`2026-09-15-report-integrity-results.md`.**

**Three things remain unrun, and each is named rather than assumed:**

1. **Whether 2.5 executed at all.** It rewrote only the chunked text path. The
   154-page run was batched, but `native_batched` and `chunked_text` are both
   batched and only the second calls `_build_chunk_units`. A `[CHUNK] n/m done`
   log line settles it; `ingestion_plan` is on the ToolResult and not in the
   persisted artifact, so the log is the only place to look.
2. **The ingester's ATT&CK grounding.** Baseline to beat, same document:
   4 tactic auto-corrections and 2 analyst flags.
3. **The analyzer's section and synthesis prompts.** A PDF that succeeds
   natively sets `chunk_count = 1` and skips both, so all three 154-page runs
   left them unexercised while looking complete. A non-PDF report reaches them.

**The live runs found two more defects, both in the code that had just passed a
green suite and a mutation check** (last row above). That is twice in two
stages: Stage 1 was signed off on control flow and a live run found three, and
Stage 2's deterministic verification missed two. The lesson is holding — run
the tools. What remains unmeasured is scale: these ran against a 3-page probe
and a synthetic text fixture, not the 154-page report, and against one provider
of the three that are keyed.

**The seven steps were verified on control flow alone, and the first live run
found three more Goal A failures** (last row above). A deterministic review is
necessary and not sufficient: **run the tools before calling a stage done.**
That run also gave Stage 3.1 its first calibration point — a 154-page document
estimated at 2105s finished in ~260s, 8.1x pessimistic.

**Next:** the plan's recommended stopping point is here, before Stage 2
(*evidence the model produced is never destroyed* — the first-wins merge, the
partial that beats its own successful retry, `path_id` collisions across
batches). Stage 3 stays hard-gated on the Appendix A fixture set.

Two items carried out of Stage 1 and still open: native batch outcomes sit
outside `analysis_status` (Stage 2.1's subject), and the
`adversary_path_projector` run-group ordering defect diagnosed in
`2026-09-15-analysis-status.md`, which is unrelated to this plan.

## Multi-provider LLM support — 2026-09-13/14

The thread that took Event Mill from one vendor to three. Plans:
`docs/specs/multi_provider_llm_clients.md` (the framework) and
`docs/specs/projector_three_vendor_run.md` (the demonstration).

| Date | Entry | What landed |
|---|---|---|
| 09-13 | `provider-seam-stage-0.md` | The seam pinned with 7 `xfail(strict=True)` tests |
| 09-13 | `provider-seam-stage-1.md` | `GeminiClient` extracted; dispatcher made vendor-free |
| 09-13 | `multi-vendor-concurrency-correction.md` | **Premise corrected**: concurrent providers and per-module override were requirements, not out of scope. Only automatic failover is forbidden |
| 09-13 | `three-vendor-secret-wiring.md` | All four LLM keys reach the container; unadopted vendors hold `placeholder` |
| 09-13 | `three-provider-connectivity-probe.md` | `probe()` — auth and ping, reported separately |
| 09-13 | `three-provider-clients.md` | Anthropic and OpenAI clients; all six tier clients green live |
| 09-14 | `llm-sdks-to-current-stable.md` | Every LLM SDK pinned to current stable with a major ceiling |
| 09-14 | `provider-tier-rekey.md` | `_clients` keyed by `(provider_id, tier)`; cross-vendor fallback forbidden in code |
| 09-14 | `cloud-run-three-provider-verification.md` | All six tier clients verified **in the container** |
| 09-14 | `connect-binds-every-provider.md` | `connect` binds every configured provider, not just Gemini |
| 09-14 | `use-provider-per-module.md` | `use <provider> [for <tool>]` — the runtime A/B control |
| 09-14 | `run-record-attribution.md` | Projector run record names the vendor that served it; `prompt_sha256` (schema v4) |
| 09-14 | `all-providers-configured-by-default.md` | `EVENTMILL_LLM_PROVIDERS` defaults to all three on every deploy path |
| 09-14 | `group-summary-provider-dimension.md` | Recurrence per provider, agreement across them |

**Next:** the live three-vendor run — Stage E of
`docs/specs/projector_three_vendor_run.md`. Nothing in the code blocks it.

## Attack path detection guidance — 2026-09-16/17

Turning projected attack paths into per-node detection drafts. Plans:
`docs/specs/attack_path_detection_designer.md` (the workbook and draft format),
`docs/specs/attack_path_detection_normalization.md` (the node context the
workbook is generated from, and the active one — it replaces the designer
plan's section 3).

Two entries below are code; four are planning or fixtures. The projector
export pairs these fixtures refer to live **outside the repository**, in
`C:/projects/eventmill_v02/test_data/path_projector/`, so git records neither
them nor their history; the inventory of what each one exercises is §1.1b of
the normalization spec, and the shape of the documents themselves is
`docs/specs/projector_export_shapes.md`.

**The corpus was replaced on 2026-09-17** — four pairs, 43 nodes, one code
revision, three applications (`2026-09-17-projector-corpus-refresh.md`). Counts
in entries below that date are historical; the three pairs they measure are
retired.

**N1 is built** (`2026-09-17-n1-adapters-and-identity.md`, commit `bbd4384`),
and **artifacts are the confirmed input and output route** for the first
version of detection generation (decision 8,
`2026-09-17-artifact-input-route.md`). **N2 is closed**
(`2026-09-19-n2-flow-map-lineage.md`, decision 9): a flow map's hash records
lineage and never refuses a map. **N3 is complete**, built in four slices:
N3a (the flow-map join and the five completeness grades) and N3b (controls) on
09-19, N3c (mitigations) and N3d (taxonomy) on 09-20. N2 and N3a/N3b were
live-confirmed on Cloud Run on 09-20.

**G1a and G1b are implemented and hardened over four days of live runs**
(09-20 to 09-23), committed at `cc2da9c`. Seven runs across Gemini, Anthropic
and an openai-family provider; the 09-23 Opus run is the first output judged
good enough to hand a detection engineer as a starting guide. Every defect
found in those runs was **ours** — the prompt skeleton's placeholders, a
candidate projection that withheld the field names it was asking the model to
fill in, and four separate errors in the annotation checks themselves. The
measures that came out of it are written up in the plugin README under
*Keeping a generated record honest*, with the descriptor notation explained
under *Descriptors: a language, not a vocabulary*.

**Next: a live run against `03db790` or later.** Nothing since the 09-23
changes has been exercised by a model — the pattern all week has been that each fix
working is what exposes the next defect, so the run matters more than it
sounds. Then **G1c** (repair) and **G1d** (the rendered workbook; PyYAML is
still undeclared in `pyproject.toml`). **N4 is retired, unbuilt** (09-23,
decision 12): the pack is re-derived on every run because normalization is
byte-identical on repeat, and the input identity it would have implied moves
to G1d's sidecar. N5, the projector's own `normalize_flow_map`, can run
in parallel.

**A new input route is planned, not started:** Attack Flow STIX import and
adaptation to a local flow map (`docs/specs/attack_flow_environment_adaptation_plan.md`,
reviewed against the code on 09-23). Five decisions in it, D1 to D5, are open
for the operator.

**09-24: native PDF on OpenAI and Anthropic** (the three 09-24 entries below;
the first two are in `bcd949c`, the crash fix is not yet committed). **Next:**
rerun the 91-page report on Cloud Run with `use threat_intel_ingester openai`.
It should finish and save its artifact, and its `[SHAPE]` lines will show what
the model actually returned. Compare `candidates_rejected` against a Gemini run
of the same report. Two items are open for the operator: the prompt's Section 4
contradiction, and the probe's domains never becoming regex candidates.

| Date | Entry | What landed |
|---|---|---|
| 09-24 | [2026-09-24-untrusted-shape-crash](2026-09-24-untrusted-shape-crash.md) | **Code, found by a live run.** The 91-page OpenAI run completed all nine native batches, then died with `unhashable type: 'dict'`, and **no artifact was saved**. The model's JSON is untrusted in shape, and the post-merge code hashes fields it controls. Each batch is now normalised where results enter the merge, with a `[SHAPE]` warning naming every field corrected, and Cloud Run logs now carry stack traces. The prompt's Section 4 asks for a tactic on `related_mitre`, which contradicts its own format; an edit was tried and **reverted**, because live results were inconclusive (edited 0/0/62, original 62/62/52). That decision is the operator's. **Corrects** the native-PDF entry: OpenAI's probe results vary from run to run. Suite 1886 → 1889 |
| 09-24 | [2026-09-24-openai-anthropic-native-pdf](2026-09-24-openai-anthropic-native-pdf.md) | **Stage 3 documents, built and run live.** OpenAI and Anthropic now read PDFs natively, sent inline (no Files API, per D1) through a new dispatcher step that reads the bytes for any tier without `remote_uri_gs`. On the probe, whole-document runs on all three providers match (12/12 techniques, 62 non-technique; the probe's 20 domains never became candidates, a pre-existing regex gap). The placeholder PDF limits were wrong: Anthropic costs **2407 tokens a page**, not 1500, and its 32 MB limit **includes base64** (24 MB file, measured). OpenAI costs 605 a page, and 600 pages were verified. Finding: **batched on OpenAI, 56 of 65 indicators were marked false positive**, where Anthropic kept them all; this looks like the probe's documentation-range addresses seen without report context, so check it on the 91-page rerun. Suite 1864 → 1886 |
| 09-24 | [2026-09-24-provider-scoped-native-check](2026-09-24-provider-scoped-native-check.md) | **Code, found by a live run.** The ingester on OpenAI planned 9 native PDF batches that OpenAI refused one by one. OpenAI having no document path is expected (Stage 3). Two defects made it look broken. `supports_native_document` answered for *any* bound provider, so Gemini's PDF support was reported to an OpenAI-pinned plugin. Both report tools also sized replies with Gemini's cap and reserve whatever the operator chose. Both are now scoped to the provider that will serve, via a new `output_limits()` on the wrapper; the plugin still cannot name or choose a vendor. Found alongside: `anthropic.json` declares `native_pdf` while its client is a stub, so Anthropic runs still show the old symptom; this is D2 of the new `docs/specs/openai_document_path_plan.md`. Suite 1844 → 1864 |
| 09-23 | [2026-09-23-training-lab-deploy](2026-09-23-training-lab-deploy.md) | **Deploy tooling.** `cloud_install/lab/` builds, provisions, deploys, verifies and tears down `event-mill-2`..`19` for a training lab: 18 logins shared by two students each (36 seats), `max-instances=2`, a peak of 72 vCPU against a quota of 100. `lab-build-image.sh` builds a dedicated `event-mill-lab:<sha>` image and pins it, so rebuilding the primary service never changes the lab. It refuses uncommitted changes in image paths, because the runtime truncates the build id to 12 characters. `deploy-cloudrun-secrets.sh` gains `EVENTMILL_IMAGE_NAME`, `EVENTMILL_IMAGE_TAG`, `CLOUD_RUN_MIN/MAX_INSTANCES` and `EVENTMILL_MOUNT_DAYBREAK`, all defaulting to previous behaviour. Daybreak is unmounted on lab services. The password prefix lives in `~/.eventmill/lab.env`, not the repo. Stub-tested only |
| 09-23 | [2026-09-23-attack-flow-plan-review](2026-09-23-attack-flow-plan-review.md) | **Planning only.** The Attack Flow import plan (`66445c1`) checked against the code before any implementation. Most claims held. Four would have gone wrong: mapping validation split across two plugins, which may not import each other; the designer reading any `attack_graph` document as an actor projection, which would grade a Berserk Bear adaptation against G0035 Dragonfly's catalogue; tactic ids with no local table to resolve them; and six OT telemetry sources that see no RTU, firmware or ICS-protocol activity. Also added: neither real bundle has any `effect_refs`; most of the sample is ICS, which the local reference supports; a second fixture (TwoNet); `jsonschema`, not `stix2`. Five decisions are left open with recommendations |
| 09-23 | [2026-09-23-n4-retired](2026-09-23-n4-retired.md) | **Decision 12, small code change.** Stage N4 (a stored context pack behind `normalize_paths`, its schema and `metadata.kind`, and a pack-id input to generation) is **retired unbuilt**. `validate_input` and `digest` cover review, the shell's auto-persist covers registration, and normalization is **byte-identical on repeat**, checked on all four fixture pairs, so re-deriving the pack reproduces what generation saw. The one real gap is that a generation result does not record the supplied flow map's hash or the designer's code identity; that moves to G1d's sidecar. `normalize_paths` is now rejected as retired, naming `validate_input`. Revive N4 only when something must read a pack without the exports. Suite unchanged at 1844 |
| 09-23 | [2026-09-23-path-tool-readmes](2026-09-23-path-tool-readmes.md) | **Documentation, plus two fixes.** One narrative across the projector, visualizer and designer: a detection engineer answering *"how well protected is Application B against Scattered Spider?"*, from `profile_actor` to drafts compared across models. The projector gets its first plugin-level README (with the walkthrough); the visualizer's is rewritten around what it does with a projector graph; the designer's gains a "Where this sits" section. Six issues found. Three are fixed: a partial `generate_detections` result is now saved and registered (the shell persists only successes), the designer's `LLM_UNAVAILABLE` message names the real `use` syntax, and the three manifests describe current behaviour (projector chains to the designer). Documented only: the visualizer's ASCII `Unprotected stages` line lists every technique on a projector graph. Suite 1840 → 1844 |
| 09-23 | [2026-09-23-parameters-stay-parameters](2026-09-23-parameters-stay-parameters.md) | **Code.** The Opus run is the first output good enough to hand a detection engineer: 0 invented fields of 13 citations, **all five derived indicators used**, attribution clean. The clearest measure is that its T1210 keys on a `client_addr` *"present but outside the approved egress set"* plus audited statements — the same technique and node type as the 09-20 draft whose rule excluded its own modelled source, done correctly. Four defects, all in the machine-readable fields: **prose in `thresholds` and `join_keys`** (the third time after `limitations` and `review_flags` — a model says the useful thing in whichever field is nearest), which also caused the run's one **wrong `LOGIC_KIND_CORRECTED`**, a threshold reading *"alert on the first event"* rewriting a correct `single_event`. Prose now moves to `threshold_notes`/`join_notes` and only numeric thresholds count. Relocating it then exposed the mirror defect — a two-source temporal correlation derived as a threshold once its explanatory join key was stripped — so multi-source over a window is a correlation regardless of keys: **relocating an explanation must never change what the record claims.** `LOGIC_KIND_AMBIGUOUS` retired after firing on 8 of 9 drafts. Suite 1829 → 1840 |
| 09-22 | [2026-09-22-prose-pseudocode-caveats-and-attribution](2026-09-22-prose-pseudocode-caveats-and-attribution.md) | **Code.** Second live run, on `gpt-daybreak-red-latest`. **The field fix holds: 0 invented names across 10 source citations, from 14 of 14**, and three derived indicators are now in use — including `rows_touched_estimate`, closing the 09-20 *count queries vs. measure rows* finding. `LOGIC_KIND_AMBIGUOUS` preserved both declared kinds; no null-as-match, one draft writing "any **present** auth.display_name" straight from the new rule. Three findings the fix exposed: **all four `FIELD_FROM_UNCITED_SOURCE` flags were false** — this model writes pseudocode as prose, which the contract permits, and `command`/`request`/`status` are ordinary words that are also fields somewhere, so the library checks now report only distinctive names (`_` or `.`); the model was **writing its own `review_flags` as bare strings**, good content in a reserved field, so `caveats` exists and the strings are moved rather than discarded; and `model_attribution` was the **projector's** model, not the drafting one, which misled a reader into taking a Gemini projection for the generating vendor — now `projection_model` beside a new `generation_model`, both named in the summary. Two later runs found a **second defect in the field check itself**: an identity mapping (`{"name": "actor", "from": "actor"}`) had its native reference subtracted as though it were an alias, so five plainly-read fields came back as unused. Suite 1815 → 1829 |
| 09-22 | [2026-09-22-fields-are-offered-not-invented](2026-09-22-fields-are-offered-not-invented.md) | **Code.** First live run on the annotated build. The 09-21 prompt fix **worked** — `kind` now varies (`baseline_deviation`, `correlation`, `threshold`) and windows arrive canonical — which exposed what was underneath: **all six drafts invented their field names, 14 in total**, because `_candidate` passed `absent_without_enrichment` while withholding `native` and `derived`. The model was told what each source lacks and never what it has. Proof in the same drafts: `prerequisites` match the library **verbatim, 3/3**, so it used what it was given and fabricated the rest — ours again, not a model failure. It also cost the run every purpose-built derived indicator, including `rows_touched_estimate`, which is exactly the *count queries vs. measure data read* gap the 09-20 review named. Candidates now carry the fields and an unoffered field is a **rejection** naming what the source does offer. Two defects in the annotation itself: a draft's own normalized alias read as a foreign field, and `derive_kind` **overwriting a correct `threshold`** because `join_keys` was being used as GROUP BY — the 09-21 entry's own warning, reproduced in its own code. Thresholds now outrank keys and a genuinely ambiguous shape keeps the author's answer with `LOGIC_KIND_AMBIGUOUS`. All six drafts are refused on replay, which is correct. Also adds `LOGIC_NULL_AS_MATCH`: a draft alerting on `auth_identity IS NULL` to mean "unauthenticated" fires on every record when the field simply is not collected. Deliberately a **flag, not a rejection** — rejections are checkable facts about the record, and this is a pattern read out of prose where the same words express the defect and the handling the contract asks for. Suite 1787 → 1815 |
| 09-21 | [2026-09-21-draft-field-closure-and-derived-logic-shape](2026-09-21-draft-field-closure-and-derived-logic-shape.md) | **Code.** An external review of the 09-20 live run found four issues; all four reproduce. The flagship: the T1210 draft places the actor "from web console" and alerts on `client_ip NOT IN known_web_console_ips`, so its only discriminator excludes its own modelled source. A path-aware check was drafted and **rejected** — pseudocode is generated and then tested, and a validator that reviews the rule rather than describing it will be wrong in its own turn. The same draft declares `username` and never reads it, so one mechanical check catches it with no understanding of the attack. G1b now **annotates after validation**: `kind` derived from `join_keys`/`thresholds`/`window` (a declared `baseline_deviation` is never overwritten); windows canonical as `value_timeunit` (`60_sec`, `10_min`), a bare number being seconds; and field closure in both directions, grounded in the telemetry library so only real field names are reported. `review_flags` becomes a closed catalogue and no code rejects a draft. The `single_event` every live draft declared was the **prompt skeleton's own placeholder** — both placeholders are now enumerations. Replayed over the nine drafts: no false positives, and draft 6 is worse than the review scored it, reading `file_path` from a source the library says has no such field. Known gap: a field the library has never heard of (draft 8's `db_user`) is still invisible. Flags reach `summarize_for_llm` by code and count (09-22): the first version left them reachable only by opening the JSON, which is a flag nobody acts on. Suite 1757 → 1787 |
| 09-20 | [2026-09-20-g1a-g1b-telemetry-join-and-generation](2026-09-20-g1a-g1b-telemetry-join-and-generation.md) | **Code. G1a + G1b.** The telemetry library joins to nodes — 38 `stream_available`, 2 `periodic_only`, 3 `none_declared` across the corpus, where the bare three are exactly the components declaring no technologies. Readiness is a **separate axis** from the completeness grade, and a `protocol: physical` hop draws badge and door sources rather than the network telemetry its technologies match. The join exposed seven unmatched components, so the library gained `application.runtime_log` and `edge.waf_decision` (v0.2.0, 36 sources). `generate_detections` is implemented: batched by path with the full path outline, `provenance_by_field` and `uncovered_mitigations` withheld from the prompt, and validation that refuses an un-offered telemetry source, any `DS####`, a product named below `component_bound`, a changed technique id, or `missing_data_behaviour` that lets absent data read as benign. Coverage is a set comparison; a partial run returns `ok: false` **with** its output. Per the operator: `actor_evidence: false` never excludes a node — asserted by test. Scripted replies only, no live call yet. **Generation works end to end.** Suite 1705 → 1757. **Five live runs, five defects, all ours, no model failures**: a crash on reply shape; loyalty sources leaking onto a telemetry warehouse, which validation would have accepted; a contract naming required keys without their shapes; and `logsource.product` filled with our own source_id instead of a vendor name. The drafts themselves read as real work |
| 09-20 | [2026-09-20-projector-scoring-observations](2026-09-20-projector-scoring-observations.md) | **Planning only, no code.** Two projector scoring findings that modelling a physical estate exposed, written up rather than folded into feature work because both change numbers the committed fixtures already carry. **(1)** A component with no outbound flow can rank first as an entry point — `oob_cellular`, the *exfiltration* path, scores 155 against the lobby badge reader's 130, and the ranking reaches the projection prompt. The obvious fix, suppressing dead ends, was **killed by checking it**: `idp` and `okta` are exposed with no outbound edge and are real entry points whose maps simply do not draw the return flow. Recommends annotating first, then ranking by reachable value. **(2)** `unauthenticated_hops` counts a badge-line door and an unauthenticated ethernet jack identically, so the narration reports "2 unauthenticated hops" for one network finding and one physical one. Plus a G1 item: a `protocol: physical` hop should draw physical telemetry, not the network sources its technologies match |
| 09-20 | [2026-09-20-reserved-vocabulary](2026-09-20-reserved-vocabulary.md) | **Documentation.** `docs/specs/reserved_vocabulary.md`: every enforced enum and reserved spelling across the flow map, projector, designer, telemetry library and manifest, in one place, with a debugging-by-symptom table. Started from `protocol: physical` and extended on the operator's point that `rdp`/3389, `mqtt` and `modbus` each signify a kind of interchange rather than a transport — so each row says what its presence implies for detection. Also fixes the number-in-protocol trap (`protocol: rdp, port: 3389`). Linked from CLAUDE.md. No code changed |
| 09-20 | [2026-09-20-telemetry-library-seed](2026-09-20-telemetry-library-seed.md) | **Code + reference data.** `framework/reference_data/telemetry_library.json` (v0.1.0, **34 sources** across the five estates) with a loader and validator. Every `collection.status` is `unknown` on purpose — the entries say what these products emit, not what anyone collects. `validate_library()` refuses an invented ATT&CK id (two candidates were dropped while writing: `T1562.001` retired, `T0855` absent), requires a `relation_kind` and rationale on every `adjacent`, and forbids a `decision_support` entry from claiming a detection. 15 unmapped behaviours with `EM-` ids; both audits classified `variance_management`; CCTV `on_request`; NetFlow states it cannot see the cellular path; the ledger records `join_keys` for actor and approver; and a test enforces that Kubernetes API audit does not claim to see in-container file reads. No `EM-AGENT-` entries and no consumer yet. Suite 1681 → 1705 |
| 09-20 | [2026-09-20-telemetry-library-spec-and-two-maps](2026-09-20-telemetry-library-spec-and-two-maps.md) | **Spec + fixtures, no code.** `docs/specs/telemetry_reference_library.md`, written against two new flow maps built for it: a branch office where an implant on a meeting-room wall port exfiltrates over cellular, and a loyalty estate where theft needs two accounts because dual approval separates duties. Three mapping states — `exact`, `adjacent` (with `broader`/`narrower`/`precursor`/`consequence`/`variant`), `unmapped` with local `EM-PHYS-`/`EM-OT-`/`EM-FRAUD-`/`EM-PROC-` ids — so a badge alert is never forced into a `T####`; and check the 97 local ICS techniques before calling anything unmapped. Artefact, cadence, latency and owner are first-class, because a quarterly clipboard audit and a live alarm both read `detection_capability: medium` in a flow map. Building the maps found that **the entry surface is network-only** — the branch's crown jewels validated as unreachable until physical movement was modelled as a flow with `protocol: physical`. Four schema gaps recorded, none patched by widening an enum. **Revised the same day with FAIR-CAM control function** (`loss_event` / `variance_management` / `decision_support`) plus `supports[]` edges, which reclassify the quarterly asset audit and the monthly badge audit as variance management rather than attack detection, and make "a control whose trigger depends on missing decision support" a reportable finding. Agent behaviour is the same problem operationally — commission, delegation, provenance, baseline are all decision support — and this repo already emits that record. Explicitly stops short of risk quantification: taxonomy borrowed, arithmetic not |
| 09-20 | [2026-09-20-digest-and-g1-grounding](2026-09-20-digest-and-g1-grounding.md) | **Code. A readable digest, and G1's deterministic half.** The pack measured 187k characters on a 13-node pair, 58% of it `provenance_by_field`, so the pack stays machine-facing and a `digest` action renders three lines per node for a person. G1 grounding adds the versioned `assessment` tuple (`actor_evidence`, `multistep_access`, with reason codes and basis) and up to three local procedure examples carrying source ids, content hashes and an explicit "index reference, not a recovered citation" limitation. **The digest found a defect on its first render**: `access_source: model` is on all 43 nodes, so treating it as a trigger made `multistep_access` true 43 of 43 — a constant, not an assessment. It is a qualifier now and the distribution is 10/33, asserted by test. `actor_evidence` is true 43 of 43 by construction (the projector's actor filter is upstream) and that is recorded rather than presented as a finding. Suite 1668 → 1681 |
| 09-20 | [2026-09-20-n3c-n3d-mitigations-and-taxonomy](2026-09-20-n3c-n3d-mitigations-and-taxonomy.md) | **Code. N3c and N3d, completing N3.** Mitigation names from the local reference data, `mitigations_covered[]`, the 1–2 narrowest `mitigation_focus[]` and the coverage ratio; `tag_caveat` recomputed from the map per decision 11, or null **with a reason**, since a silent null would read as "every control is tagged". Both of the spec's independent figures reproduce from code: the M1016 (5) / M1048 (14) cut excluding M1026 (112), and 6 covered of 169. Taxonomy against v19.2 gives `technique:current` and `tactic:as_supplied` on every node — the expected result, since the projector already reconciled — with `Stealth` intact and `Defense Evasion` nowhere. A retired technique id is never rewritten: `technique_id_current` sits beside it. Four advisory codes added, caught missing from the spec by the catalogue test. Suite 1652 → 1668 |
| 09-19 | [2026-09-19-n3a-n3b-join-grades-controls](2026-09-19-n3a-n3b-join-grades-controls.md) | **Code + decisions 10 and 11. N3a and N3b.** The flow-map join (zone, exposure, technologies, authentication, data classification, crown jewel, and `port`, which exists only on the map's flow), the five completeness grades, and controls per node with a derived `monitoring_claim`. The gate holds on the whole corpus: 38 `component_bound` + 5 partial with the map, 43 `asset_named` without, 43 `asset_text_only` from the seed. Two spec assumptions failed against the documents — the control catalogue has no component key (decision 10: structural from the map, else name **plus** the component id in the description, since `WAF` protects two components) and `tag_caveat`'s counts are in no export (decision 11: compute from the map, else null). A derived field records the fields it was computed from in place of a pointer; an unenriched field is absent, not null. N3c mitigations and N3d taxonomy outstanding. Suite 1635 → 1652 |
| 09-19 | [2026-09-19-n2-flow-map-lineage](2026-09-19-n2-flow-map-lineage.md) | **Code + decision 9. N2 closed.** A flow map is an analyst-editable working document tracked in git, not a forensic copy, so its hash is lineage — `same_map` / `edited_map` / `unhashed` — and never refuses enrichment or withholds `component_bound`. What the hash had stood in for is asked directly: the map's application against the export's, and every node component against the map, where only an unresolved component withholds anything, from its own nodes. The projector's hash is reproduced without a cross-plugin import and held to all eight fixture documents. Warning, review-flag and error codes become closed catalogues with a severity each (§4.4). The pair rows of §4.2 are unchanged. Suite 1597 → 1635 |
| 09-17 | [2026-09-17-artifact-input-route](2026-09-17-artifact-input-route.md) | **Code + decision 8.** The designer takes `artifact_ids` resolved through `context.artifacts`, not file paths: in the container an export is auto-exported to a bucket and only the registry knows where it landed. Also accepts the singular `artifact_id` the shell injects `file_path`/`path` beside, without reading that path a second time as a phantom pair. A registered artifact with unreadable bytes is `ARTIFACT_UNAVAILABLE` naming its `storage_uri`, never a missing file. Confirmed in a real shell run. Corrects a claim made earlier the same day: the shell already auto-persists a result that registers nothing, so N4 adds the pack's schema, not persistence. Suite 1589 → 1597 |
| 09-17 | [2026-09-17-n1-adapters-and-identity](2026-09-17-n1-adapters-and-identity.md) | **Code. Stage N1.** New `attack_path_detection_designer` plugin: graph/seed/single-scenario adapters, the three identities of §4.2a, `(projection_identity, path_id, node_index)` keys, deterministic `draft_id`, the union merge with `provenance_by_field`, and the `state_check` / `transition` canonicalizations. The gate passes — graph-only, seed-only and joined input give identical ordered keys and draft ids on all four pairs (9, 11, 10, 13 = 43), 0 conflicts. Ships one working deterministic action, `validate_input`; `normalize_paths` and `generate_detections` are named as planned. The library is loaded as a sibling by file location, because the loader gives a plugin a flat module name and no package. Suite 1523 → 1589 |
| 09-17 | [2026-09-17-normalize-paths-plugin-shape](2026-09-17-normalize-paths-plugin-shape.md) | **Planning only, and the last thing blocking N1.** `normalize_paths` and `generate_detections` become two actions of one plugin at `safe_for_auto_invoke: false`; §2's per-action `true` was unimplementable, since the field is whole-plugin and the schema has no `actions` property. Two plugins would have forced the normalization library into `framework/`, duplicated it, or reversed decision 2 — no plugin in the repo imports another. The cost is currently unobservable: nothing in the framework reads the flag. Widening the schema for a per-action form was rejected for now, on the same grounds as the `stability` enum |
| 09-17 | [2026-09-17-projector-corpus-refresh](2026-09-17-projector-corpus-refresh.md) | **Documentation only.** Three fresh runs (Scattered Spider/telemetry, APT29/Application B, Volt Typhoon/Claims Portal) join Fox Kitten to give four pairs on one code revision — 43 nodes, 3 applications, and run records for the first time. Every pair binds to a flow map already in the repo, which resolves the commit blocker. `component_bound_partial` gains 5 real instances. The `state_check` join reconfirms 43/43 and the mitigation split 163/169 uncovered on data sharing no run with the original measurement. New: `transition` needs the same canonicalization as `state_check` — the seed's prose drops `crosses_boundary`, so every non-null transition would otherwise join as a conflict. The producer's shape moves into its own document, `docs/specs/projector_export_shapes.md` |
| 09-17 | [2026-09-17-n1-contract-fixes](2026-09-17-n1-contract-fixes.md) | **Planning only.** Six issues found by re-reading the four fixtures against the normalization spec, fixed before N1 encodes them. Two were self-contradictions: `source_identity` (document hash + filename) could never satisfy the N1 gate requiring graph-only and seed-only to yield the same node keys — split into artifact / projection / occurrence identity; and `state_check` equality would have rejected all 58 nodes, since the graph splits it across two fields where the seed combines them on an em dash (58/58 match under the canonical rule, 6 gap nodes exercise the note branch). Also: §4.1 named `actor_attck_id` and `provider` where the export has `actor_attack_id` and `model`, and no `provider` key exists to read; a `flow_map_sha256` alone no longer confers `component_bound`, and `component_bound_partial` is added for a bound component with no technologies; and §1.1's within-path repeat claim was wrong — no `(technique, component)` pair repeats within any path, so a synthetic case now covers the rule |
| 09-17 | [2026-09-17-mitigation-focus](2026-09-17-mitigation-focus.md) | **Planning only.** `uncovered_mitigations` measured across the fixtures: ~95% identical to `mitigations` (7 of 154 covered), its most frequent members are ATT&CK's broadest (M1018 at 119 techniques), and it repeats verbatim wherever a technique repeats. Neither a telemetry filter nor an actor filter exists locally — mitigations carry no data-source link, and the actor constraint is already applied when the path is built. The pack keeps the full lists; generation reads only `mitigation_focus[]` (1–2 narrowest by technique breadth), `mitigations_covered[]` and the ratio |
| 09-17 | [2026-09-17-fox-kitten-fixture](2026-09-17-fox-kitten-fixture.md) | Fourth fixture (Fox Kitten G0117, 2 paths, 9 nodes, from Cloud Run). The first that is `component_bound` **and** carries a `state_check: gap`, so the inherited-gap route to `multistep_access: true` can be tested at full context grade. Also the only one with a live tactic reconciliation to `Stealth` and `code_id_source: build_env` |
| 09-17 | [2026-09-17-code-identity-on-cloud-run](2026-09-17-code-identity-on-cloud-run.md) | A container has no `.git`, so every Cloud Run export carried an empty `git_sha` — and the manifest version deliberately does not move, leaving those exports with no code identity at all. The deploy now forwards the image tag it already computes, and `code_id_source` distinguishes unavailable from unpopulated. **Live-confirmed** on the redeployed container. Suite 1519 → 1523 |
| 09-16 | [2026-09-16-component-bound-fixture](2026-09-16-component-bound-fixture.md) | A live projection against the example flow map produced the first `component_bound` fixture — 2 paths, 10 nodes, every node binding to a component with technologies, authentication and zone — and live-confirmed the provenance block, including real provider attribution |
| 09-16 | [2026-09-16-projector-export-provenance](2026-09-16-projector-export-provenance.md) | Both projector exports now carry a `provenance` block — `run_id`, flow map and prompt hashes, ATT&CK release, actor ID, tool version, provider — minted once so the graph, the seed and the run record share it. Previously a graph and a seed could only be paired by filename stamp. Additive; the visualizer is unaffected. Suite 1513 → 1519 |
| 09-16 | [2026-09-16-attack-path-normalization-plan](2026-09-16-attack-path-normalization-plan.md) | **Planning only.** The designer plan's normalization was reviewed against the real exports: the second fixture repeats a technique three times inside one path, the exports carry no `run_id` or flow-map hash to join on, the scenario seed is not a subset of the graph, and `technologies`/`authentication`/`zone` exist in no export. Normalization becomes a deterministic provider-free `normalize_paths` action, and the projector's Phase 4 `normalize_flow_map` becomes part of the same seam |

## Earlier threads

- **`adversary_path_projector`** (09-09 to 09-12): phases 1, 2, 3, 3b and 3c,
  the live-run findings, run records, step state, the run-group summary and the
  group report. Phase 4 (`normalize_flow_map`, the plugin README, the manifest
  bump to 0.3.0) is still outstanding.
- **Document handling** (09-04 to 09-06): the profiler, page-range batching,
  and truncation-aware batching.
- **Routing and discovery** (09-05 to 09-08): the `also_useful_in` manifest
  field, pillar-scoped listings, pillar adjacency removed, expansion mode.
- **Model interchange** (09-12): the light tier moved to Gemini 3.8 Flash.
