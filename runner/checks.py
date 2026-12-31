"""Rules a JSON Schema cannot express. Each returns a list of problems."""

from . import attack as attack_list


def cited(value):
    """Yield every evidence ID anywhere in an output."""
    if isinstance(value, dict):
        for key, item in value.items():
            if key in ("evidence", "exploitation_evidence"):
                yield from item
            else:
                yield from cited(item)
    elif isinstance(value, list):
        for item in value:
            yield from cited(item)


def squash(text):
    return " ".join(text.split())


def evidence_exists(output, ctx, visible):
    return [f"{e} is not evidence you were given" for e in sorted(set(cited(output)) - visible)]


def collected(output, ctx):
    reports = {r["source_id"]: squash(r["text"]) for r in ctx["reports"]}
    problems = []
    for i, obs in enumerate(output["observations"]):
        if obs["source_id"] not in reports:
            problems.append(f"observation {i}: unknown source {obs['source_id']}")
        elif squash(obs["excerpt"]) not in reports[obs["source_id"]]:
            problems.append(f"observation {i}: excerpt is not word for word in {obs['source_id']}")
        is_status = obs["claim_type"] == "exploitation_status"
        if is_status and obs["value"] is None:
            problems.append(f'observation {i}: claim_type is exploitation_status, so set value to "exploited" or "none_observed"')
        if not is_status and obs["value"] is not None:
            problems.append(f"observation {i}: claim_type is {obs['claim_type']}, so set value to null")
    return problems


def assessment(output, ctx):
    problems = []
    ids = [c["id"] for c in output["facts"] + output["judgements"]]
    if len(ids) != len(set(ids)):
        problems.append("claim ids must be unique")
    covered = [set(c["evidence"]) for c in output["conflicts"]]
    for conflict in ctx["detected_conflicts"]:
        if not any(set(conflict) <= c for c in covered):
            problems.append(f"the conflict between {', '.join(conflict)} is not addressed")
    if (ctx["detected_conflicts"] or output["conflicts"]) and output["confidence"] == "high":
        problems.append("confidence cannot be high while sources conflict")
    if output["exploitation"] == "confirmed":
        reliable = {o["evidence_id"] for o in ctx["threat_observations"] if says_exploited(o) and o["reliability"] in "AB"}
        if not reliable & set(output["exploitation_evidence"]):
            problems.append("confirmed exploitation must cite a report of exploitation from a source rated A or B; otherwise use likely")
    return problems


def says_exploited(obs):
    return (obs["claim_type"], obs["value"]) in (("kev", True), ("exploitation_status", "exploited"))


def exposure(output, ctx):
    assets = {a["asset_id"]: a for a in ctx["assets"]}
    judged = [a["asset_id"] for a in output["assets"]]
    problems = []
    if sorted(judged) != sorted(assets):
        problems.append(f"judge each of these assets exactly once: {', '.join(sorted(assets))}")
    for item in output["assets"]:
        asset = assets.get(item["asset_id"])
        if asset and item["controls"] in ("effective", "partial") and not asset["controls"]:
            problems.append(f"{item['asset_id']}: the inventory records no controls to credit")
    return problems


def hunt(output, ctx):
    known = {a["asset_id"] for a in ctx["assets"]}
    return [f"unknown asset {c['asset_id']}" for c in output["checks"] if c["asset_id"] not in known]


def review(output, ctx):
    claims = {c["id"] for c in ctx["assessment"]["facts"] + ctx["assessment"]["judgements"]}
    checked = [c["claim_id"] for c in output["claim_checks"]]
    problems = []
    if sorted(checked) != sorted(claims):
        problems.append(f"check each of these claims exactly once: {', '.join(sorted(claims))}")
    clean = output["confidence_ok"] and all(c["supported"] for c in output["claim_checks"])
    if output["verdict"] == "pass" and not clean:
        problems.append("the verdict cannot be pass with an unsupported claim or unsuitable confidence")
    return problems


def brief_draft(output, ctx):
    priority, problems = ctx["priority"], []
    parts = {"bottom_line": output["bottom_line"]["text"], "ticket": output["ticket"]["title"] + " " + output["ticket"]["body"],
             "actions": " ".join(a["text"] for a in output["actions"])}
    for part, text in parts.items():
        for phrase in ctx["never_say"]:
            if phrase in text.lower():
                problems.append(f'{part} says "{phrase}", but the priority is {priority["priority"]}: {priority["means"]}')
    if output["bottom_line"]["text"].lower().startswith(("decide", "determine", "consider whether")):
        problems.append("bottom_line must state the recommendation, not ask the reader to decide")
    return problems


def triaged(output, ctx):
    items = {i["item_id"]: i for i in ctx["items"]}
    known, problems = {p["id"] for p in ctx["pirs"]}, []
    if sorted(i["item_id"] for i in output["items"]) != sorted(items):
        problems.append(f"judge each of these items exactly once: {', '.join(items)}")
    for judged in output["items"]:
        name, item, excerpt = judged["item_id"], items.get(judged["item_id"]), judged["excerpt"]
        if item is None:
            continue
        if unknown := set(judged["pirs"]) - known:
            problems.append(f"{name}: unknown requirement {', '.join(sorted(unknown))}")
        if judged["verdict"] == "not_relevant":
            if judged["pirs"]:
                problems.append(f"{name}: not_relevant items must have no requirements")
        elif not judged["pirs"] or excerpt is None:
            problems.append(f"{name}: {judged['verdict']} needs at least one requirement and an excerpt")
        if excerpt is not None and (not squash(excerpt) or not any(squash(excerpt) in squash(item[k]) for k in ("title", "text"))):
            problems.append(f"{name}: excerpt is not word for word in the title or text")
    return problems


def current_technique(attack, number):
    """The ID to use for one written in a report, or None if ATT&CK has no current equivalent."""
    return number if number in attack["techniques"] else attack["retired"].get(number)


def quoted(entries, text, label):
    """Every excerpt must appear word for word in the report."""
    text = squash(text)
    return [f"{label} {i}: excerpt is not word for word in the report" for i, e in enumerate(entries)
            if not squash(e["excerpt"]) or squash(e["excerpt"]) not in text]


def extraction(output, ctx):
    text, stated = ctx["reports"][0]["text"], ctx["stated"]
    problems = quoted(output["facts"], text, "fact") + quoted(output["names"], text, "name")
    problems += quoted([{"excerpt": e} for e in output["embedded_instructions"]], text, "embedded_instructions")
    for i, fact in enumerate(output["facts"]):
        if (fact["claim_type"] == "exploitation_status") != (fact["value"] is not None):
            problems.append(f'fact {i}: set value to "exploited" or "none_observed" for exploitation_status, and to null otherwise')
        if extra := set(fact["cves"]) - set(stated["cves"]):
            problems.append(f"fact {i}: {', '.join(sorted(extra))} is not in the report")
    if missing := set(stated["cves"]) - {c for f in output["facts"] for c in f["cves"]}:
        problems.append(f"the report names {', '.join(sorted(missing))}, but no fact lists it in cves")
    for i, name in enumerate(output["names"]):
        if squash(name["name"]).lower() not in squash(name["excerpt"]).lower():
            problems.append(f"name {i}: the excerpt does not contain {name['name']}")
    return problems


def mapping(output, ctx):
    wanted, problems = [b["behavior_id"] for b in ctx["behaviors"]], []
    if sorted(b["behavior_id"] for b in output["behaviors"]) != sorted(wanted):
        problems.append(f"answer each of these behaviors exactly once: {', '.join(wanted)}")
    for answer in output["behaviors"]:
        if bool(answer["techniques"]) == bool(answer["none_because"]):
            problems.append(f"{answer['behavior_id']}: give techniques, or say why none fits in none_because, but not both")
        problems += [f"{answer['behavior_id']}: {p}" for t in answer["techniques"]
                     if (p := attack_list.problem(ctx["attack"], t["technique_id"], t["name"]))]
    return problems


def verdicts(output, ctx):
    wanted = [c["indicator_id"] for c in ctx["candidates"]]
    problems = []
    if sorted(v["indicator_id"] for v in output["indicators"]) != sorted(wanted):
        problems.append(f"judge each of these indicators exactly once and add no others: {', '.join(wanted)}")
    return problems + quoted(output["indicators"], ctx["reports"][0]["text"], "indicator")


CHECKS = {"extraction": extraction, "mapping": mapping, "verdicts": verdicts, "triaged": triaged, "brief_draft": brief_draft, "collected": collected, "assessment": assessment, "exposure": exposure, "hunt": hunt, "review": review}


def run(task, output, ctx, visible):
    problems = [] if task["output"] in ("collected", "triaged") else evidence_exists(output, ctx, visible)
    extra = CHECKS.get(task["output"])
    return problems + (extra(output, ctx) if extra else [])
