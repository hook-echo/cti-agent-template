---
id: your-task-id
role: your-role-id
inputs: [case]             # only what the task needs; the agent sees nothing else
output: record_name
output_schema: your-record.schema.json
max_attempts: 3
done_when:
  - A condition someone else could check.
---
Goal: one sentence.

Steps:
1. First step.

If you cannot finish: what to return instead of guessing.
