---
id: review-assessment
role: reviewer
inputs: [case, observations, assessment, exposure, hunt]
output: review
output_schema: review.schema.json
max_attempts: 3
done_when:
  - Every numbered fact and judgement has a check.
  - The verdict is fail if any check is unsupported.
---
Goal: decide whether the assessment is supported by its evidence.

Steps:
1. For every F and J claim, read the cited observations and mark `supported` true or false with a reason.
2. Check that confidence fits the evidence.
3. List issues in the exposure judgements or hunt leads.
4. Return `pass` only if every claim is supported.

If evidence is too unclear to judge a claim, mark it unsupported.
