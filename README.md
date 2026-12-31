# CTI agent template

A reusable structure for agents that support threat intelligence and continuous threat exposure management (CTEM), with three working agents:

- **Scout**, the collection agent (`daily-collection`): sorts new public items against your intelligence requirements.
- **Scribe**, the report extractor (`report-extraction`): records what one report says as facts, ATT&CK techniques and indicators.
- **Exploited vulnerability triage** (`exploited-vuln-triage`): decides what to do about one vulnerability.

*AI-assistance note: the files in this repository are technical scaffolding written with Claude.*

## How it is organized

[DIAGRAMS.md](DIAGRAMS.md) shows how the pieces fit together.

Management work is ordinary code plus a human. Agents get one bounded subtask each and hand over validated records.

| Path | What it holds |
|---|---|
| `roles/` | Who is accountable, and what they must not do. `_template.md` is the blank. |
| `tasks/` | Inputs, steps, output schema and done criteria. `_template.md` is the blank. |
| `workflows/` | The order of steps, and what sends a case to a human |
| `policy/` | Intelligence requirements, sources, priority rules, tool permissions, NIST AI RMF mapping |
| `profiles/` | An AI risk profile for each agent. `_template.yaml` is the blank. |
| `schemas/` | The exact shape of every record |
| `runner/` | The code that enforces all of the above |
| `samples/` | Invented cases, assets and recorded replies |

Only `runner/` and `tests/` are Python. Everything else is Markdown, YAML or JSON.

**This repository is public.** The requirements, domains and assets in it are examples. Never commit real ones. Git ignores `config.yaml`, `local/` and `var/`, but it does not ignore `policy/` or `samples/`.

## Try it

Needs Python 3.12 or later and, on Debian or Ubuntu, the matching venv package (`sudo apt install python3.12-venv`). Run these from this directory.

```bash
python3 -m venv .venv
```

```bash
.venv/bin/pip install -r requirements.txt
```

```bash
.venv/bin/python -m unittest
```

```bash
.venv/bin/python -m runner demo
```

The demo runs offline using recorded replies. Those replies were written by hand to test the workflow; they show nothing about how well any model performs.

| Command (after `.venv/bin/python -m runner`) | Does |
|---|---|
| `fetch` | Downloads the sources in `policy/sources.yaml` into a snapshot |
| `collect [BATCH]` | Sorts the latest snapshot, or a named sample, into a digest. A real snapshot needs `--live`. |
| `inbox` | Lists approved items that Scribe has not read yet |
| `extract ITEM --text FILE` | Turns one report into a record. A real report needs `--live`. |
| `update-attack` | Rebuilds the ATT&CK technique list from MITRE's site (about 56 MB) |
| `rmf` | Reports NIST AI RMF alignment and what is still open |
| `check` | Confirms the specs agree with each other |
| `run CASE` | Runs a case up to the human gate |
| `list`, `show CASE` | Lists cases, or prints a brief, digest or record |
| `approve CASE --by NAME`, `reject CASE --by NAME` | Records the decision. Approval releases the brief or digest to `var/released/`. |
| `export CASE` | Prints the case as a STIX 2.1 bundle. A report record must be approved first. |
| `eval` | Tries the model in `config.yaml` on the invented cases. Add `--mode chain` for full cases, or `--case` and `--step` to narrow it. Add `--workflow daily-collection` for Scout or `--workflow report-extraction` for Scribe. |
| `metrics` | Counts cases, rejected outputs, tool calls and decisions |
| `reset --yes` | Permanently deletes the store, logs, snapshots, evaluations and released files in `var/` |

Put `--home FOLDER` before a command to keep its records somewhere other than `var/`.

## Scout, the collection agent

Which of today's new items deserve an analyst's time?

```bash
.venv/bin/python -m runner collect mixed-day
```

```bash
.venv/bin/python -m runner show mixed-day
```

That uses an invented batch. For real items, run `fetch`, then `collect --live`.

| Step | Done by |
|---|---|
| Download sources, drop old and already covered items | Code |
| Match KEV entries to the inventory by vendor and product name | Code. The model never sees the inventory. |
| Judge each item `relevant`, `unsure` or `not_relevant` | Agent, with no tools |
| Keep every inventory match, whatever the agent said | Code |
| Approve the digest | Human |

A run reads items from the last 7 days, 20 at most. Items over the limit wait for the next run. Items from a rejected or blocked digest come back. The digest carries the inventory's marking, because it shows what you run.

`collect` uses the invented inventory until you pass your own with `--inventory`, so real items will not match anything before then.

## Scribe, the report extractor

What from this report should we keep and reuse?

```bash
.venv/bin/python -m runner extract clear-intrusion
```

```bash
.venv/bin/python -m runner show clear-intrusion
```

That uses an invented report. For a real one, approve a digest, run `inbox`, save the article as text, Markdown or HTML, and pass its item:

```bash
.venv/bin/python -m runner extract CASE/ITEM --text article.html --live
```

For a report that did not come from Scout, leave out the item and add `--source NAME --reliability B --tlp clear`.

| Step | Done by |
|---|---|
| Find IPs, domains, URLs, emails, hashes, CVEs and technique IDs | Code, so none can be invented |
| Record facts and names | Agent, with an excerpt for each |
| Map each attacker behavior to ATT&CK, or say why none fits | Agent. IDs and names are checked against MITRE's list. |
| Add any technique the report cites, updating retired IDs | Code |
| Judge each indicator `malicious`, `legitimate`, `victim` or `unsure` | Agent |
| Undo a `malicious` verdict on a protected domain or private address | Code, and the record is escalated |
| Approve the record | Human |

Approval turns malicious indicators and techniques into STIX objects. Nothing is sent anywhere.

- Add your own domains to `policy/never-malicious.yaml` before using real reports.
- A report over 30,000 characters or with more than 60 indicators is refused. Split it.
- Links inside HTML are not read, only visible text.
- Indicators do not expire. Check how old one is before acting on it.
- ATT&CK® is a trademark of MITRE. Its licence is in `policy/attack-techniques.json`.

## NIST AI Risk Management Framework

The template maps every agent to AI RMF 1.0. `policy/ai-rmf.yaml` covers all 72 subcategories, and `profiles/` holds the purpose, limits, risks, controls and off switch of each agent. The runner refuses a workflow with no complete profile.

```bash
.venv/bin/python -m runner rmf
```

The framework is voluntary and has no certification, so do not call an agent compliant. Code can check that a profile is filled in, not that it is right. Risk tolerance, accountability, training and legal review belong to your organization, and `rmf` lists each one until someone decides it.

NIST published a draft 2.0 on 9 December 2026. Review the mapping when it is final.

## Use a live model

Copy `config.example.yaml` to `config.yaml`, set the server and model, then run a case with `--live`. Any server with an OpenAI-compatible chat endpoint should work. Keep the API key in an environment variable or a private file, as shown there. Check the model with `eval` first. `MODEL-TRIAL.md` has results for three models.

`max_tlp` is the highest marking that server may receive. The sample asset inventory is TLP:AMBER+STRICT, so at the default of `clear` a case stops before any asset data is sent.

## What the runner enforces

- Every claim cites evidence that exists. Every excerpt appears word for word in its source.
- The rule table sets priority, and a brief may not contradict it. An agent cannot lower a known exploited listing or an internet-facing record.
- The role that reads raw reports has no tools. No role has a tool that writes.
- "Confirmed" exploitation needs a source rated A or B.
- Source reliability and TLP come from the source entry, not from the model.
- Conflicting sources, embedded instructions, denied tool calls and low confidence go to a human, who must write a note to approve.
- Nothing is released without a recorded decision.

## Limits

- Checking that evidence is cited is not checking that it supports the claim. That rests on the reviewer agent and the human.
- `--by` records a typed name. It does not prove who typed it.
- Prompt injection is contained, not prevented. A manipulated report can still skew what an agent writes.
- Asset matching compares vendor, product and simple numeric versions. It does not use CPE.
- Logs in `var/logs/` hold full prompts, including asset data. Protect them like the inventory.
- Priority deadlines and thresholds are examples. Set your own.
- A blocked case waits until someone runs `list`. Nothing sends an alert.
- Nothing runs on a schedule. If the collector is not run for longer than its date window, items are skipped.
- KEV entries are matched by name only. Other sources are not matched to the inventory at all.

## Licence

This project is under the [MIT License](LICENSE). `policy/attack-techniques.json` is derived from MITRE ATT&CK® and stays under MITRE's terms, which are reproduced in that file.
