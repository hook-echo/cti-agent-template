"""The only way an agent can reach anything. Every call passes through here."""

from . import tlp


class Denied(Exception):
    pass


def search_prior_cases(engine, ctx, args):
    cve, product = args.get("cve"), str(args.get("product") or "").lower()
    found = []
    for record in engine.store.query(kind="brief"):
        brief = record["body"]
        state = engine.store.case(record["case_id"])
        if record["case_id"] == ctx["case"]["case_id"] or not state or state["status"] != "approved":
            continue
        if brief["cve"] == cve or (product and brief["product"].lower() == product):
            found.append({k: brief[k] for k in ("case_id", "cve", "as_of", "priority", "bottom_line", "tlp")})
    return found, tlp.highest(f["tlp"] for f in found)


def lookup_asset(engine, ctx, args):
    for asset in ctx.get("assets") or []:
        if asset["asset_id"] == args.get("asset_id"):
            return asset, engine.inventory["tlp"]
    raise Denied("not an asset matched to this case")


REGISTRY = {"search_prior_cases": search_prior_cases, "lookup_asset": lookup_asset}


def call(engine, ctx, role, name, args, ceiling):
    if name not in engine.specs.permissions["roles"][role] or name not in REGISTRY:
        raise Denied(f"{role} may not use {name}")
    result, label = REGISTRY[name](engine, ctx, args)
    if not tlp.allowed(label, ceiling):
        raise Denied(f"result is TLP:{label}, above this model's limit of TLP:{ceiling}")
    return result
