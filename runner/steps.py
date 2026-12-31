"""The deterministic steps. Anything that can be computed is computed here."""

import hashlib
import re
from datetime import datetime, timedelta

from . import Blocked, checks, indicators, tlp

# What a workflow starts with, by its `unit`.
INITIAL_INPUTS = {"case": ("case", "pirs", "reports"), "batch": ("case", "pirs"),
                  "report": ("case", "reports")}
CONDITIONS = {"assets_matched": lambda ctx: bool(ctx["assets"]), "items_found": lambda ctx: bool(ctx["items"]),
              "indicators_found": lambda ctx: bool(ctx["candidates"]),
              "behaviors_found": lambda ctx: bool(ctx["behaviors"])}
CODE_STEPS = {}


def step(*produces):
    def register(function):
        function.produces = produces
        CODE_STEPS[function.__name__] = function
        return function
    return register


def observe(engine, ctx, **fields):
    obs = {"evidence_id": f"E{len(ctx['observations']) + 1}", "value": None, "excerpt": None,
           "credibility": None, "observed_at": ctx["case"]["as_of"], **fields}
    engine.validate("observation.schema.json", obs)
    ctx["observations"].append(obs)
    engine.store.put(ctx["case"], "observation", obs["evidence_id"], obs, obs["tlp"])
    return obs


@step("observations", "threat_observations")
def normalize_records(engine, ctx):
    """Structured feeds need no model: copy them into observations."""
    ctx["observations"] = []
    records = ctx["raw"]["records"]
    cve = records["cve"]

    def add(source, claim_type, statement, value=None):
        observe(engine, ctx, claim_type=claim_type, statement=statement, value=value,
                **{k: source[k] for k in ("source_id", "reliability", "tlp")})

    fixed = f"before {cve['fixed_in']}" if cve["fixed_in"] else "(no fixed version published)"
    add(cve, "affected_product", f"{cve['vendor']} {cve['product']} {fixed} is affected. {cve['summary']}")
    add(cve, "cvss", f"The CVSS base score is {cve['cvss']}.", cve["cvss"])
    if kev := records.get("kev"):
        text = f"Listed as known exploited since {kev['date_added']}." if kev["listed"] else "Not listed as known exploited."
        add(kev, "kev", text, kev["listed"])
    if epss := records.get("epss"):
        add(epss, "epss", f"The EPSS probability is {epss['probability']}.", epss["probability"])
    ctx["threat_observations"] = list(ctx["observations"])


@step("observations", "threat_observations")
def record_observations(engine, ctx):
    """Save what Collection extracted. Reliability and TLP come from the source
    entry, never from the model or the text."""
    reports = {r["source_id"]: r for r in ctx["reports"]}
    for item in ctx["collected"]["observations"]:
        source = reports[item["source_id"]]
        observe(engine, ctx, **item, reliability=source["reliability"], tlp=source["tlp"])
        if item["claim_type"] == "embedded_instructions":
            engine.flag(ctx, "embedded_instructions")
    ctx["threat_observations"] = list(ctx["observations"])


def version(text):
    try:
        parts = [int(p) for p in str(text).split(".")]
    except ValueError:
        return None
    while parts and parts[-1] == 0:
        parts.pop()
    return parts


def is_affected(installed, fixed_in):
    """True, False, or None when the versions cannot be compared."""
    if fixed_in is None:
        return None
    have, fixed = version(installed), version(fixed_in)
    return None if have is None or fixed is None else have < fixed


@step("assets", "observations")
def match_assets(engine, ctx):
    cve, inventory = ctx["raw"]["records"]["cve"], engine.inventory
    ctx["assets"] = []
    common = {"claim_type": "asset_match", "source_id": inventory["source_id"],
              "reliability": inventory["reliability"], "tlp": inventory["tlp"]}
    for asset in inventory["assets"]:
        if (asset["vendor"].lower(), asset["product"].lower()) != (cve["vendor"].lower(), cve["product"].lower()):
            continue
        affected = is_affected(asset["version"], cve["fixed_in"])
        if affected is False:
            continue
        ctx["assets"].append(asset)
        doubt = "" if affected else " The version could not be compared, so it is treated as affected."
        observe(engine, ctx, value=asset["asset_id"], **common, statement=(
            f"{asset['asset_id']} runs {asset['vendor']} {asset['product']} {asset['version']}.{doubt}"))
    if not ctx["assets"]:
        observe(engine, ctx, **common, statement=(
            f"The inventory dated {inventory['as_of']} has no affected {cve['vendor']} {cve['product']} asset."))


@step("detected_conflicts")
def detect_conflicts(engine, ctx):
    yes = [o["evidence_id"] for o in ctx["threat_observations"] if checks.says_exploited(o)]
    no = [o["evidence_id"] for o in ctx["threat_observations"]
          if (o["claim_type"], o["value"]) == ("exploitation_status", "none_observed")]
    ctx["detected_conflicts"] = [yes + no] if yes and no else []
    if ctx["detected_conflicts"]:
        engine.flag(ctx, "source_conflict")


def first_rule(rules, facts):
    return next(r for r in rules if all(facts[k] in allowed for k, allowed in r["when"].items()))


@step("priority")
def apply_priority_rules(engine, ctx):
    rules, assessment = engine.specs.rules, ctx["assessment"]
    if assessment["confidence"] == "low":
        engine.flag(ctx, "low_confidence")
    adjustments, exploitation = [], assessment["exploitation"]
    kev = any(o["claim_type"] == "kev" and o["value"] is True for o in ctx["observations"])
    if kev and exploitation != "confirmed":
        adjustments.append(f"Exploitation raised from {exploitation} to confirmed: the CVE is on the known exploited list.")
        exploitation = "confirmed"

    judged = {a["asset_id"]: a for a in (ctx.get("exposure") or {"assets": []})["assets"]}
    results = []
    for asset in ctx["assets"]:
        item = judged[asset["asset_id"]]
        reach = item["reachability"]
        if asset["internet_facing"] and reach != "internet":
            adjustments.append(f"{asset['asset_id']}: reachability raised from {reach} to internet, as the inventory records.")
            reach = "internet"
        facts = {"exploitation": exploitation, "reachability": reach,
                 "criticality": asset["criticality"], "controls": item["controls"]}
        rule = first_rule(rules["rules"], facts)
        results.append((rule, {"asset_id": asset["asset_id"], "priority": rule["priority"], "rule_id": rule["id"], "inputs": facts}))

    top = min((r for r, _ in results), key=lambda r: rules["order"].index(r["priority"]), default=rules["no_asset"])
    ctx["priority"] = {"priority": top["priority"], "rule_id": top["id"], "why": top["why"],
                       "means": rules["wording"][top["priority"]]["means"],
                       "respond_within_hours": top["respond_within_hours"],
                       "adjustments": adjustments, "assets": [r for _, r in results]}
    ctx["never_say"] = rules["wording"][top["priority"]]["never_say"]
    engine.validate("priority.schema.json", ctx["priority"])
    engine.save(ctx, "priority")


@step()
def enforce_review(engine, ctx):
    if ctx["review"]["verdict"] == "fail":
        reasons = [c["reason"] for c in ctx["review"]["claim_checks"] if not c["supported"]] + ctx["review"]["issues"]
        raise Blocked("review failed: " + "; ".join(reasons))


@step("brief")
def assemble_brief(engine, ctx):
    """Add the fields the drafting agent is not allowed to choose."""
    case, priority, assessment = ctx["case"], ctx["priority"], ctx["assessment"]
    ctx["brief"] = {
        **ctx["brief_draft"],
        **{k: case[k] for k in ("case_id", "title", "cve", "as_of", "pirs")},
        "product": ctx["raw"]["records"]["cve"]["product"],
        "priority": priority["priority"], "rule_id": priority["rule_id"], "priority_why": priority["why"],
        "respond_within_hours": priority["respond_within_hours"],
        "likelihood": assessment["likelihood"], "confidence": assessment["confidence"],
        "flags": sorted(ctx["flags"]),
        "tlp": tlp.highest(o["tlp"] for o in ctx["observations"]),
    }
    engine.validate("brief.schema.json", ctx["brief"])
    engine.save(ctx, "brief")
    for evidence_id in sorted(set(checks.cited(ctx["brief"]))):
        engine.store.relate(case, ("brief", "brief"), "related-to", ("observation", evidence_id))


# The collector ---------------------------------------------------------------
@step("new_items")
def select_new_items(engine, ctx):
    """Drop items outside the window and items an earlier digest already covers.

    A digest that was rejected or blocked does not count, so its items return.
    Items without a usable date are kept.
    """
    seen = set()
    for record in engine.store.query(kind="digest"):
        state = engine.store.case(record["case_id"])
        if state and state["status"] in ("awaiting_approval", "needs_human", "approved"):
            seen |= {e["key"] for part in ("keep", "review", "discarded") for e in record["body"][part]}
    stamp = "%Y-%m-%dT%H:%M:%SZ"
    oldest = (datetime.strptime(ctx["case"]["as_of"], stamp) - timedelta(days=ctx["options"]["since_days"])).strftime(stamp)
    items = ctx["raw"]["items"]
    current = [i for i in items if i["published"] is None or i["published"] >= oldest]
    ctx["new_items"] = [i for i in current if i["key"] not in seen]
    ctx["counts"] = {"fetched": len(items), "outside_window": len(items) - len(current),
                     "already_seen": len(current) - len(ctx["new_items"])}


def words(text):
    return re.findall(r"[a-z0-9]+", text.lower())


def may_be(listed, asset):
    """Could this catalog entry be this asset? Errs towards yes, because a human reads the result."""
    if words(listed["vendor"]) != words(asset["vendor"]):
        return False
    ours, theirs = set(words(asset["product"])), set(words(listed["product"]))
    return ours <= theirs or theirs <= ours or theirs == {"multiple", "products"}


@step("matches")
def match_items(engine, ctx):
    """Compare catalog items with the inventory by name. The result never goes to the model."""
    ctx["matches"] = {}
    for item in ctx["new_items"]:
        if item["kev"]:
            found = [a["asset_id"] for a in engine.inventory["assets"] if may_be(item["kev"], a)]
            if found:
                ctx["matches"][item["key"]] = found


@step("items")
def cap_items(engine, ctx):
    """Limit the run. Inventory matches go first, then the oldest, which would otherwise expire."""
    ranked = sorted(ctx["new_items"], key=lambda i: (i["key"] not in ctx["matches"], i["published"] or "", i["key"]))
    chosen = ranked[:ctx["options"]["limit"]]
    chosen.sort(key=lambda i: (i["published"] or "", i["key"]))  # so the order does not reveal the matches
    ctx["items"] = [{"item_id": f"I{n}", **i} for n, i in enumerate(chosen, 1)]
    ctx["counts"] |= {"deferred": len(ranked) - len(chosen), "triaged": len(chosen)}
    for item in ctx["items"]:
        engine.store.put(ctx["case"], "item", item["item_id"], item, item["tlp"])


@step("digest")
def assemble_digest(engine, ctx):
    """Sort the agent's verdicts into a digest. The agent cannot drop an inventory match."""
    case, parts, overrides = ctx["case"], {"relevant": [], "unsure": [], "not_relevant": []}, []
    judged = {j["item_id"]: j for j in (ctx["triaged"] or {"items": []})["items"]}
    match_pir = engine.specs.workflow["inventory_match_pir"]
    for item in ctx["items"]:
        verdict = judged[item["item_id"]]
        placed, reason, pirs = verdict["verdict"], verdict["reason"], set(verdict["pirs"])
        assets = ctx["matches"].get(item["key"], [])
        if verdict["embedded_instructions"]:
            engine.flag(ctx, "embedded_instructions")
            if placed == "not_relevant":
                placed = "unsure"
        if assets:
            pirs.add(match_pir)
            if verdict["verdict"] == "not_relevant":
                overrides.append(f"{item['item_id']}: the agent chose not_relevant ({reason}). Kept because it may affect {', '.join(assets)}.")
            placed = "relevant"
        parts[placed].append({
            **{k: item[k] for k in ("item_id", "key", "title", "url", "source_id", "reliability", "published")},
            "cve": item["kev"] and item["kev"]["cve"], "pirs": sorted(pirs), "reason": reason,
            "excerpt": verdict["excerpt"], "assets": assets, "embedded_instructions": verdict["embedded_instructions"]})
    ctx["digest"] = {
        "agent": engine.specs.profile["name"],
        **{k: case[k] for k in ("case_id", "title", "as_of")}, "pirs": [p["id"] for p in ctx["pirs"]],
        "counts": ctx["counts"], "keep": parts["relevant"], "review": parts["unsure"], "discarded": parts["not_relevant"],
        "overrides": overrides, "source_errors": ctx["raw"]["source_errors"], "flags": sorted(ctx["flags"]),
        # Even "no match" says something about the inventory, so its marking always applies.
        "tlp": tlp.highest([engine.inventory["tlp"], *(i["tlp"] for i in ctx["items"])])}
    engine.validate("digest.schema.json", ctx["digest"])
    engine.store.put(case, "digest", "digest", ctx["digest"], ctx["digest"]["tlp"],
                     [("item", i["item_id"]) for i in ctx["items"]])


# The report extractor --------------------------------------------------------
MAX_INDICATORS = 60  # more than this and a reply may be cut off


@step("candidates", "stated")
def find_indicators(engine, ctx):
    text = ctx["reports"][0]["text"]
    ctx["candidates"], ctx["stated"] = indicators.find(text), indicators.stated(text)
    if len(ctx["candidates"]) > MAX_INDICATORS:
        raise Blocked(f"the report has {len(ctx['candidates'])} indicators; the limit is {MAX_INDICATORS}. Split it into parts.")


@step("behaviors")
def list_behaviors(engine, ctx):
    """The recorded attacker actions, which the next task must each answer for."""
    ctx["behaviors"] = [
        {"behavior_id": f"B{n}", "fact": i, "statement": f["statement"], "excerpt": f["excerpt"]}
        for n, (i, f) in enumerate(((i, f) for i, f in enumerate(ctx["extraction"]["facts"])
                                    if f["claim_type"] == "attacker_behavior" or f["value"] == "exploited"), 1)]


def context(text, word):
    """The words around the first use of a word, exactly as written."""
    at = text.index(word)
    start, end = max(0, at - 100), at + len(word) + 60
    around = text[start:end]
    return " ".join(around[around.find(" ") + 1 if start else 0:around.rfind(" ") if end < len(text) else None].split())


def collect_techniques(ctx, facts):
    """Techniques the agent mapped, plus every one the report cites. A retired ID becomes its replacement."""
    attack, chosen = ctx["attack"], {}
    by_id = {b["behavior_id"]: b for b in ctx["behaviors"]}
    for answer in (ctx["mapping"] or {"behaviors": []})["behaviors"]:
        fact = facts[by_id[answer["behavior_id"]]["fact"]]
        for t in answer["techniques"]:
            entry = chosen.setdefault(t["technique_id"], {"technique_id": t["technique_id"], "reason": t["reason"],
                                                          "excerpt": fact["excerpt"], "evidence": [], "stated_as": []})
            if fact["evidence_id"] not in entry["evidence"]:
                entry["evidence"].append(fact["evidence_id"])
    unknown = []
    for number in ctx["stated"]["techniques"]:
        current = checks.current_technique(attack, number)
        if current is None:
            unknown.append(number)
            continue
        entry = chosen.setdefault(current, {"technique_id": current, "reason": "The report cites it.", "evidence": [], "stated_as": [],
                                            "excerpt": context(ctx["reports"][0]["text"], number)})
        entry["stated_as"].append(number)
    return [{**t, **attack["techniques"][t["technique_id"]]} for t in chosen.values()], unknown


@step("record")
def assemble_record(engine, ctx):
    """Combine both agent steps, and undo any verdict that must never be made."""
    case, raw, found = ctx["case"], ctx["raw"], ctx["extraction"]
    report, overrides = ctx["reports"][0], []
    source = {k: report[k] for k in ("source_id", "reliability", "tlp")}
    if found["embedded_instructions"]:
        engine.flag(ctx, "embedded_instructions")

    facts = [{"evidence_id": observe(engine, ctx, claim_type=f["claim_type"], statement=f["statement"], value=f["value"],
                                     excerpt=f["excerpt"], **source)["evidence_id"], **f} for f in found["facts"]]
    names = [{"evidence_id": observe(engine, ctx, claim_type="other", excerpt=n["excerpt"], **source,
                                     statement=f"The report names {n['name']} ({n['kind']}).")["evidence_id"], **n} for n in found["names"]]

    techniques, unknown = collect_techniques(ctx, facts)

    judged = {v["indicator_id"]: v for v in (ctx["verdicts"] or {"indicators": []})["indicators"]}
    listed = []
    for item in ctx["candidates"]:
        verdict = judged[item["indicator_id"]]
        entry = {**{k: item[k] for k in ("indicator_id", "type", "value", "times_seen")},
                 **{k: verdict[k] for k in ("verdict", "reason", "excerpt")}}
        why = indicators.protected(item["type"], item["value"], engine.specs.protected, raw["synthetic"])
        if why and entry["verdict"] == "malicious":
            engine.flag(ctx, "protected_indicator")
            overrides.append(f"{item['value']}: the agent chose malicious ({verdict['reason']}). Changed to unsure because it is {why}.")
            entry["verdict"] = "unsure"
        listed.append(entry)

    ctx["record"] = {
        **case, "agent": engine.specs.profile["name"], "origin": raw["origin"], "pirs": raw["pirs"],
        "source": {**{k: v for k, v in report.items() if k != "text"}, "text_sha256": hashlib.sha256(report["text"].encode()).hexdigest()},
        "facts": facts, "names": names, "techniques": techniques, "indicators": listed, "overrides": overrides,
        "unknown_techniques": unknown, "embedded_instructions": found["embedded_instructions"],
        "flags": sorted(ctx["flags"]), "tlp": report["tlp"]}
    engine.validate("report-record.schema.json", ctx["record"])
    engine.store.put(case, "record", "record", ctx["record"], report["tlp"], [("observation", f["evidence_id"]) for f in facts + names])
