---
id: map-techniques
role: collection
inputs: [behaviors]
output: mapping
output_schema: technique-mapping.schema.json
max_attempts: 4
done_when:
  - Every behavior is answered exactly once.
  - Every technique has the ID and name that MITRE ATT&CK gives it.
---
Goal: name the enterprise MITRE ATT&CK techniques that match each attacker behavior.

Steps:
1. Take each behavior in turn. Read its statement and excerpt.
2. List the techniques the attackers used, with the ID, its official name and one sentence of reason. One behavior often shows more than one technique. Use a sub-technique when the text supports it.
3. If none fits, leave `techniques` empty and say why in `none_because`. Otherwise set `none_because` to null.

Map only what the excerpt describes, not what attackers usually do next. If you are not sure of an ID, give the one you believe is right; it is checked against the current ATT&CK list, and you will be told if it is wrong.
