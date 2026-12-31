# Building it again from scratch

*AI-assistance note: technical scaffolding written with Claude.*

Use this to rebuild the template, or to add a workflow such as incident response support or a daily brief.

1. **Pick one decision.** Name who makes it and what they need. If no one would act differently, stop.
   Output: `decision` and `trigger` in `workflows/<name>.yaml`.
2. **Write the requirements.** Record each priority intelligence requirement with its decision and owner.
   Output: `policy/pirs.yaml`.
3. **Walk one real case by hand.** List each step, what it used and what it produced. Mark it as a computation, a judgement or a human decision.
4. **Sort the steps.** Computations become `code`, judgements become `agent`, human decisions become `gate`. When unsure, choose code.
5. **Define the records.** Write a schema for each handoff before writing any prompt. Keep facts, judgements and assumptions apart, and require evidence.
   Output: `schemas/`.
6. **Assign roles.** Reuse one if its limits fit. Add one only when accountability or permissions differ.
   Output: `roles/`, from `_template.md`.
7. **Write the tasks.** One goal each, the fewest inputs that work, and done criteria someone else could check.
   Output: `tasks/`, from `_template.md`.
8. **Set permissions.** Start with no tools and add one only when a task fails without it.
   Output: `policy/tool-permissions.yaml`.
9. **Add what the schema cannot express.** Put cross-record rules in `runner/checks.py`, computations in `runner/steps.py` and tools in `runner/tools.py`.
10. **Write the risk profile.** Say what the agent is for, who a mistake would hurt, what could go wrong and how to switch it off. The runner refuses a workflow without one.
    Output: `profiles/<name>.yaml`, from `_template.yaml`.
11. **Collect cases before tuning.** Include a clear yes, a clear no, a misleading one, a conflict and an attack on the agent.
    Output: `samples/cases/` and `samples/expected.yaml`.
12. **Run and compare.** Use `check`, then `rmf`, then the tests, then `demo`, then `eval` with a live model. Read what it writes, not only the scores.
13. **Measure.** Track rejected outputs, escalations, human changes to drafts and time to decision. The logs hold the raw events; only basic counts are built in.
14. **Revise one thing at a time.** Each case stores a `spec_version`, so results can be tied to the exact specs that produced them.

## Worked example: Scout, the collection agent

| Step | What it produced |
|---|---|
| Decision | Which of today's new items deserve an analyst's time? |
| Sort the steps | Fetching, dates, duplicates and inventory matching became code. Only relevance became an agent task. |
| Records | `batch`, `triaged` and `digest` |
| Role | Reused Collection, because it already reads raw text and has no tools |
| Checks | Every item judged once, real requirements, word-for-word excerpts |
| Rule the agent cannot override | An inventory match is always kept |
| Cases | A mixed day, a quiet day, an item that addresses the agent, and a wrong discard |

## What building Scribe taught

- **One task, one job.** Asked for facts and techniques together, the model recorded every behavior but mapped only the technique the report spelled out. As a separate task that must answer for each behavior, it found all four.
- **Give code everything that has a pattern.** Indicators and cited IDs no longer depend on the model at all.
- **Check outside knowledge against its source.** MITRE had retired IDs that models and reports still use.
- **Try real writing early.** One real article exposed four problems that five invented reports did not.
- **Pass records, not messages.** Scribe reads only items a human approved, and still treats their text as untrusted.

## The six agents

1. Scout, the collector (built)
2. Scribe, the report extractor (built)
3. Exploited vulnerability triage (built)
4. Hunt and detection drafter
5. Remediation coordinator
6. Briefer

## Starting over

- **Data only:** `.venv/bin/python -m runner reset --yes`, then `demo`. The same specs and samples give the same records.
- **Everything:** delete `.venv/` and `var/`, then follow "Try it" in `README.md`.

## Swapping parts

| To replace | Change |
|---|---|
| Model | `config.yaml` |
| Model protocol | Add a class in `runner/adapters/` with `name`, `max_tlp` and `complete()` |
| The external brain (OpenCTI, MISP) | Provide a class with the public methods of `Store` in `runner/store.py` |
| Asset inventory | Pass `--inventory`, using the format of `samples/assets.yaml` |
