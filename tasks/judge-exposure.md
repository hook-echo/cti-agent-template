---
id: judge-exposure
role: exposure-management
inputs: [case, observations, assets, assessment]
output: exposure
output_schema: exposure.schema.json
max_attempts: 3
done_when:
  - Every matched asset is judged exactly once.
  - No control is credited that the inventory does not record.
---
Goal: judge reachability and control strength for each matched asset.

Steps:
1. For each asset, decide who can reach the vulnerable function: `internet`, `internal`, `isolated` or `unknown`.
2. Judge recorded controls against this attack path: `effective`, `partial`, `none` or `unknown`.
3. Explain the reasoning and cite the asset match plus any relevant observation.

If the inventory is silent, use `unknown`.
