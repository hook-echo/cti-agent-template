"""Checks and reports on NIST AI RMF alignment. Presence is checked, not quality."""

from . import SpecError

# How many subcategories AI RMF 1.0 has in each category.
CORE = {"GOVERN": (7, 3, 2, 3, 2, 2), "MAP": (6, 3, 5, 2, 2), "MEASURE": (3, 13, 3, 3), "MANAGE": (4, 4, 2, 3)}
SUBCATEGORIES = [f"{f} {c}.{s}" for f, sizes in CORE.items() for c, n in enumerate(sizes, 1) for s in range(1, n + 1)]
STATUSES = ("built_in", "profile", "partial", "organization", "not_covered")


def check(specs):
    """Refuse a workflow with no usable profile, or a mapping that skips part of the framework."""
    def need(ok, message):
        if not ok:
            raise SpecError(message)

    def exists(path, where):
        need((specs.root / path).exists(), f"{where}: {path} does not exist")

    name = specs.workflow["id"]
    need(specs.profile is not None, f"workflow {name} has no profiles/{name}.yaml. Copy profiles/_template.yaml.")
    problems = specs.errors("ai-profile.schema.json", specs.profile)
    need(not problems, f"profile {name}: " + "; ".join(problems))
    need(specs.profile["id"] == name, f"profile {name}: id must match the workflow")
    for risk in specs.profile["risks"]:
        for control in risk["controls"]:
            exists(control["where"], f"profile {name}, risk {risk['id']}")
    mapped = specs.rmf["subcategories"]
    need(set(mapped) == set(SUBCATEGORIES), f"ai-rmf.yaml must cover every subcategory. Differs on: {sorted(set(mapped) ^ set(SUBCATEGORIES))}")
    for key, entry in mapped.items():
        need(set(entry) <= {"status", "where", "note"} and entry["status"] in STATUSES and entry.get("note"),
             f"ai-rmf.yaml {key}: needs a known status and a note, and nothing else")
        need(entry["status"] in ("organization", "not_covered") or entry.get("where"), f"ai-rmf.yaml {key}: say where")
        for path in entry.get("where", []):
            exists(path, f"ai-rmf.yaml {key}")


def gaps(rmf, profiles):
    """Everything still missing, most basic first."""
    found = [f"organization: {k.replace('_', ' ')} is undecided" for k, v in rmf["organization"].items() if not v]
    for p in profiles:
        found += [f"{p['id']}: no owner"] if not p["owner"] else []
        found += [f"{p['id']}: no review interval"] if not p["review"]["every_days"] else []
        found += [f"{p['id']}: no target for \"{m['name']}\"" for m in p["measures"] if not m["target"]]
    return found


def report(rmf, profiles):
    entries = rmf["subcategories"]
    counts = {s: sum(e["status"] == s for e in entries.values()) for s in STATUSES}
    lines = [f"{rmf['framework']}, mapping reviewed {rmf['reviewed']}",
             f"{len(entries)} subcategories: " + ", ".join(f"{n} {s.replace('_', ' ')}" for s, n in counts.items()),
             "", "Agents:"]
    lines += [f"  {p['name']} ({p['id']}): {'enabled' if p['enabled'] else 'DISABLED'}, {len(p['risks'])} risks, owner {p['owner'] or 'not named'}" for p in profiles]
    lines += ["", "Decisions still open:"] + [f"  - {g}" for g in gaps(rmf, profiles)]
    for status, title in (("partial", "Partly done"), ("organization", "For the organization"), ("not_covered", "Not covered")):
        lines += ["", f"{title}:"] + [f"  - {k}: {e['note']}" for k, e in entries.items() if e["status"] == status]
    return "\n".join(lines)
