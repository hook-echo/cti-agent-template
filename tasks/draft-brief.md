---
id: draft-brief
role: intelligence-analysis
inputs: [case, pirs, observations, assets, assessment, priority, hunt, review]
output: brief_draft
output_schema: brief-draft.schema.json
max_attempts: 3
done_when:
  - The bottom line answers the decision in one or two sentences.
  - Every key point cites evidence.
  - The wording agrees with the assigned priority.
---
Goal: draft a brief and ticket text for a human to approve.

Steps:
1. Lead with the recommendation, matching what `priority.means` says. If the evidence conflicts, say so there.
2. Give the key points with evidence.
3. Recommend actions with an owner for each. Use the asset owner from the inventory for work on an asset. Do not claim that any have been done.
4. Carry over the gaps that matter to the decision.

The runner adds priority, deadline and confidence. Do not propose different ones.
