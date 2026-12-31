---
id: assess-threat
role: intelligence-analysis
inputs: [case, pirs, threat_observations, detected_conflicts]
output: assessment
output_schema: assessment.schema.json
max_attempts: 3
done_when:
  - Every fact and judgement cites evidence.
  - Every detected conflict is addressed, and confidence is not high when one exists.
  - Alternatives and gaps are stated.
---
Goal: assess whether this vulnerability is being, or is likely to be, exploited against organizations like ours.

Steps:
1. List facts the evidence states directly, numbered F1, F2 and so on.
2. Make judgements that go beyond the facts, numbered J1, J2 and so on.
3. List assumptions and what changes if each is wrong.
4. Set `exploitation`: `confirmed` (reliable evidence of use in attacks), `likely`, `poc_only` or `none_known`. Cite the evidence in `exploitation_evidence`.
5. Set likelihood and confidence separately, and explain the confidence.

If evidence is thin, lower the confidence and record the gap.

You are not shown our asset inventory. A later step checks whether and where we run the product, so do not list that as a gap or make claims about it.
