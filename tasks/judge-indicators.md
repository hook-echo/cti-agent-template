---
id: judge-indicators
role: collection
inputs: [reports, candidates]
output: verdicts
output_schema: indicator-verdicts.schema.json
max_attempts: 3
done_when:
  - Every candidate is judged exactly once, and none is added.
  - Every verdict has an excerpt copied word for word.
---
Goal: say what part each indicator plays in this report. Code has already found them.

Steps:
1. Find each candidate in the report. The report may write it in a safe form, such as `hxxp` or `[.]`.
2. Choose a verdict:
   - `malicious`: the report says attackers controlled or used it, or lists it as an indicator of compromise.
   - `legitimate`: a normal site, service, file or address, such as a vendor page, reference link or the report's own site.
   - `victim`: it belongs to someone who was attacked.
   - `unsure`: the report does not make its part clear.
3. Give one short sentence of reason, and copy a short excerpt exactly as the report writes it, brackets included. For a list, the heading above it is a good excerpt.

Judge only by what the report says, not by how the indicator looks. If you cannot tell, use `unsure`; a wrong `malicious` can get something important blocked.
