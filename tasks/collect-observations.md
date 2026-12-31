---
id: collect-observations
role: collection
inputs: [case, reports]
output: collected
output_schema: collected.schema.json
max_attempts: 3
done_when:
  - Every relevant claim in every report is an observation.
  - Every excerpt appears word for word in the report it cites.
---
Goal: extract observations about this vulnerability from the reports.

Steps:
1. Read each report and find claims about exploitation, proof-of-concept code, affected versions, mitigations and attacker behavior.
2. For each, write a neutral statement and copy the exact excerpt.
3. For `exploitation_status`, set `value` to `exploited` or `none_observed`. Otherwise set it to null.
4. Rate credibility from 1 (confirmed elsewhere) to 6 (cannot be judged). Source reliability is already set by a human; do not rate it.

If a report has nothing relevant, return no observations for it.
