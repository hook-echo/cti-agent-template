---
id: propose-hunts
role: security-operations
inputs: [case, observations, assets, assessment]
output: hunt
output_schema: hunt.schema.json
max_attempts: 3
done_when:
  - Each lead can be run by someone who has not read the reports.
  - Each lead cites evidence and names false positives.
---
Goal: propose checks that confirm exposure and hunts that would reveal exploitation.

Steps:
1. Write validation checks that confirm the asset is really affected.
2. Write hunt leads based on observed attacker behavior.
3. Mark everything as a draft for a human to run.

If no attacker behavior is in evidence, return checks only and an empty lead list.
