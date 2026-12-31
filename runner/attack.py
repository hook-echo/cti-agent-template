"""The list of MITRE ATT&CK techniques that a record may use."""

import json
import re

URL = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json"
MAX_BYTES = 100_000_000
LICENSE = (
    "The MITRE Corporation (MITRE) hereby grants you a non-exclusive, royalty-free license to use ATT&CK\u00ae for research, "
    "development, and commercial purposes. Any copy you make for such purposes is authorized provided that you reproduce "
    "MITRE's copyright designation and this license in any such copy.")
DISCLAIMER = "Provided by MITRE \"as is\" without warranty. Full terms: https://attack.mitre.org/resources/legal-and-branding/terms-of-use/"


def build(data):
    """Reduce MITRE's file to IDs, names and tactics, and what replaced each retired ID."""
    objects = json.loads(data)["objects"]
    release = next(o for o in objects if o["type"] == "x-mitre-collection")
    patterns = {o["id"]: o for o in objects if o["type"] == "attack-pattern"}

    def number(o):
        return next(r["external_id"] for r in o["external_references"] if r["source_name"] == "mitre-attack")

    def current(o):
        return not o.get("revoked") and not o.get("x_mitre_deprecated")

    replaced = {o["source_ref"]: o["target_ref"] for o in objects if o["type"] == "relationship" and o["relationship_type"] == "revoked-by"}

    def successor(sid):
        seen = set()
        while sid in replaced and sid not in seen:
            seen.add(sid)
            sid = replaced[sid]
        return number(patterns[sid]) if sid in patterns and current(patterns[sid]) else None

    names = {number(o): o["name"] for o in patterns.values() if current(o)}
    techniques = {}
    for o in sorted((o for o in patterns.values() if current(o)), key=number):
        key = number(o)
        parent = names.get(key.split(".")[0]) if "." in key else None
        techniques[key] = {"name": f"{parent}: {o['name']}" if parent else o["name"],
                           "tactics": [p["phase_name"] for p in o.get("kill_chain_phases", [])]}
    retired = {number(o): successor(o["id"]) for o in patterns.values() if not current(o)}
    return {"source": URL, "version": release["x_mitre_version"], "modified": release["modified"],
            "copyright": f"\u00a9 {release['modified'][:4]} The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation.",
            "license": LICENSE, "disclaimer": DISCLAIMER, "techniques": techniques,
            # An ID can be retired and reused, so a current one always wins.
            "retired": {k: v for k, v in sorted(retired.items()) if k not in techniques}}


def simple(name):
    return re.sub(r"[^a-z0-9]+", " ", name.lower()).strip()


def problem(attack, number, name):
    """Why this ID and name cannot be used, or None. A wrong name often means a wrong ID."""
    entry = attack["techniques"].get(number)
    if entry is None:
        if new := attack["retired"].get(number):
            return f"{number} is retired. Its replacement is {new} ({attack['techniques'][new]['name']})"
        return f"{number} is not in ATT&CK {attack['version']}"
    accepted = {simple(entry["name"]), simple(entry["name"].split(": ")[-1])}
    if simple(name) in accepted:
        return None
    meant = [k for k, v in attack["techniques"].items() if simple(name) in (simple(v["name"]), simple(v["name"].split(": ")[-1]))]
    hint = f" The name you gave belongs to {', '.join(meant[:3])}." if meant else ""
    return f"{number} is called \"{entry['name']}\", not \"{name}\".{hint} Use the ID and name that fit the excerpt"
