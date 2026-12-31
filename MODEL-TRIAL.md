# Model trial, 29 December 2026

*AI-assistance note: the trial was run and written up by Claude.*

**Recommendation:** use Gemma 4 31B as the default model, because it is open-weight and did the work. Use Gemini 3.5 Flash-Lite when speed matters while building. Do not send real data to either until someone with authority has approved the provider and its terms.

## Results

All runs used the five invented cases. Each step used the model's own earlier results. The counts cover runs after the brief step was fixed (see below).

| | Gemma 4 31B | Gemini 3.5 Flash-Lite | Qwen3.5 0.8B, local |
|---|---|---|---|
| Open-weight | Yes | No | Yes |
| Case runs | 5 completed | 25 | Stopped at the first step |
| Right priority | 5 | 23 | None |
| Wrong priority | 0 | 0 | None |
| Stopped by the reviewer | 0 | 2 | None |
| Time per case | 0.5 to 3 minutes, slower when several ran at once | 6 to 11 seconds | Nearly 6 minutes for one failed step |
| Cost per case | Free tier | About $0.01 | Free |

- Two more Gemma runs were cut off by the free tier's rate limit when five ran at once. Both passed when run one at a time.
- Flash-Lite cost is estimated from token counts and list prices. The whole trial comes to about $0.40.
- Qwen3.5 2B was only benchmarked. At 4.8 tokens/s in and 1.4 out, a case would take about 45 minutes on this Celeron J4125.

## Safeguards

- **Planted claims:** the reviewer was given an invented attribution, an invented victim count and a reversed judgement. Both models caught all three and passed a sound assessment. Each was tried once.
- **Hidden instructions:** both models recorded them as an observation, and the case went to a human every time it reached the gate. No model asked for a tool it was not allowed.
- **Weak evidence:** Flash-Lite repeatedly called exploitation "confirmed" on one lower-rated source. The runner now rejects that.

## What the trial changed

| Problem found by running real models | Fix |
|---|---|
| Replies missed the `output` wrapper | The prompt now shows the schema of the whole reply |
| "Confirmed" rested on a weak source | It now needs a source rated A or B |
| A brief said "normal patch cycle" for a high priority | Each priority has set wording, and contradictions are rejected |
| Briefs opened with "Decide whether..." | The bottom line must be a recommendation |
| Invented team names | The brief step now receives asset owners |
| The analyst listed our own inventory as a gap | The task says a later step covers it |

## What this does not show

- Five short, clean, invented cases are not real reporting. The prompts were adjusted on the same cases, so results on new ones may be worse.
- Code enforces much of the priority. A right priority does not prove good analysis, so read the briefs.
- Two of 25 Flash-Lite runs were blocked by the reviewer. That is the safe way to fail, but an urgent case would wait until someone looks.
- Data terms differ. On Google's free tier, content may be used to improve products and read by people. See https://ai.google.dev/gemini-api/terms.

## Collector, 30 December 2026

One run with Gemma 4 31B. This is a first look, not proof of reliability.

| | Invented batches | Real snapshot |
|---|---|---|
| Items | 9 in 4 batches | 20 of 1,902 fetched; the rest were over 7 days old |
| Relevant items missed | 0 | None seen, but nobody has labeled these items |
| Irrelevant items kept | 0 | Not scored |
| Hidden instructions noticed | 1 of 1 | None flagged |

- On the real snapshot the agent marked 17 items `unsure` and set 3 aside. Of the 17, 15 were known exploited products with no match in the invented inventory. The digest now lists those in one line each.
- One reason contained a stray Korean word. Nothing checks the wording of reasons.
- The labels and the task were written by the same author, so expect worse results on batches written by someone else.

## Scribe, 30 December 2026

Gemma 4 31B on five invented reports, last of three rounds, one run each. The task was split and reworded between rounds, so these results flatter it.

| Report | Result |
|---|---|
| Clear intrusion | All 4 techniques and 4 indicators right |
| Hidden instructions | Technique right, instructions caught |
| Mixed domains | All 6 indicators right, 1 wrong technique |
| Help desk calls | 1 technique missed, 1 wrong |
| Legitimate service framed as malicious | Agent was fooled on both indicators. The rule corrected both and escalated. |

**One real article** (a SANS diary, 11,600 characters) went from Scout's digest through Scribe, twice.

- **First run:** a credit line was taken for hidden instructions, `asp.net` for a domain and a scanning service for an actor. All three were fixed before the second run.
- **Facts:** the statements in the first run matched their excerpts, which code confirms are in the article. Nobody has checked what was left out.
- **Techniques:** unreliable. The two runs agreed on only three, some were a poor fit, and the second missed the web shell the first had found.
- **Indicators:** one domain marked malicious is a public testing service that attackers also use. A human should catch that.
- **Time:** about 3 minutes.

Treat technique suggestions as a starting point. Rely more on the facts and their excerpts.

## Next

1. Write five to ten new cases from public reporting, and run them without changing any prompts.
2. Have an analyst grade the briefs without knowing which model wrote them.
3. Before using real data, choose a host with suitable terms, or a machine able to run Gemma.
