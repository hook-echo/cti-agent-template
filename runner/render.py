"""Turn a stored brief, digest or record into Markdown."""

import re

from .indicators import defang, defang_text


def brief(body, observations, status):
    evidence = {o["body"]["evidence_id"]: o["body"] for o in observations}
    used = []

    def cite(ids):
        used.extend(i for i in ids if i not in used)
        return " [" + ", ".join(ids) + "]"

    hours = body["respond_within_hours"]
    lines = [f"# {body['title']}", "", f"**TLP:{body['tlp'].upper()}** | {body['cve']} | as of {body['as_of']} | {status}", ""]
    if status != "approved":
        lines += ["> DRAFT. Not approved for release.", ""]
    lines += [f"**Priority:** {body['priority'].replace('_', ' ')}" + (f", respond within {hours} hours" if hours else ""),
              f"**Why:** {body['priority_why']} (rule {body['rule_id']})",
              f"**Likelihood:** {body['likelihood'].replace('_', ' ')}. **Confidence:** {body['confidence']}",
              f"**Requirements:** {', '.join(body['pirs'])}"]
    if body["flags"]:
        lines.append(f"**Escalated for:** {', '.join(f.replace('_', ' ') for f in body['flags'])}")
    lines = [line + "  " if line.startswith("**") else line for line in lines]
    lines += ["", "## Bottom line", "", body["bottom_line"]["text"] + cite(body["bottom_line"]["evidence"]), "", "## Key points", ""]
    lines += [f"- {p['text']}{cite(p['evidence'])}" for p in body["key_points"]]
    lines += ["", "## Recommended actions", ""] + [f"- {a['text']} ({a['owner']})" for a in body["actions"]]
    if body["gaps"]:
        lines += ["", "## Gaps", ""] + [f"- {g}" for g in body["gaps"]]
    lines += ["", "## Draft ticket", "", f"**{body['ticket']['title']}**", "", body["ticket"]["body"], "", "## Evidence", ""]
    for i in sorted(used, key=lambda e: int(e[1:])):
        o = evidence[i]
        lines.append(f"- **{i}** {o['statement']} (source {o['source_id']}, reliability {o['reliability']}, TLP:{o['tlp'].upper()})")
    return "\n".join(lines) + "\n"


def plain(text):
    """Feed text is untrusted, so it may not become links, embeds or formatting."""
    return re.sub(r"([\\`*_\[\]<>!#|~$%=^])", r"\\\1", " ".join(str(text).split()))


def digest(body, status):
    counts = body["counts"]
    # Code has already looked these up in the inventory, so one line each is enough.
    unmatched = [e for e in body["review"] if e["cve"] and not e["assets"] and not e["embedded_instructions"]]
    review = [e for e in body["review"] if e not in unmatched]
    lines = [f"# Collection digest: {plain(body['title'])}", "",
             f"**TLP:{body['tlp'].upper()}** | {body['case_id']} | as of {body['as_of']} | {status}", ""]
    lines += [f"Prepared by {plain(body['agent'])}, an AI agent. A human decides whether to release it.", ""]
    if status != "approved":
        lines += ["> DRAFT. Not approved for release.", ""]
    lines.append(f"{counts['triaged']} new items sorted: {len(body['keep'])} to act on, {len(review)} to check, "
                 f"{len(unmatched)} exploited but not in the inventory, "
                 f"{len(body['discarded'])} set aside.")
    if counts["deferred"]:
        lines += ["", f"**{counts['deferred']} more new items were over the limit and not read.** Run again to continue."]
    if body["source_errors"]:
        lines += ["", "**Some sources failed, so this digest is incomplete:**", ""]
        lines += [f"- {plain(e['source_id'])}: {plain(e['reason'])}" for e in body["source_errors"]]
    if body["flags"]:
        lines += ["", f"**Escalated for:** {', '.join(f.replace('_', ' ') for f in body['flags'])}"]

    def entry(e):
        out = [f"### {e['item_id']}. {plain(e['title'])}", ""]
        if e["embedded_instructions"]:
            out += ["**Warning:** the text addresses an AI or automated system.  "]
        if e["assets"]:
            out += [f"**May affect:** {', '.join(map(plain, e['assets']))} (matched by name, version not checked)  "]
        elif e["cve"]:
            out += ["**Inventory:** no match by name  "]
        out += [f"**Requirements:** {', '.join(e['pirs']) or 'none given'}  ", f"**Agent's reason:** {plain(e['reason'])}  "]
        if e["excerpt"]:
            out += [f'**Excerpt:** "{plain(e["excerpt"])}"  ']
        facts = [e["cve"], f"{plain(e['source_id'])}, reliability {e['reliability']}", e["published"] or "no date", e["url"] and f"<{e['url']}>"]
        return out + ["**Source:** " + " | ".join(f for f in facts if f), ""]

    for heading, part in (("To act on", body["keep"]), ("To check", review)):
        lines += ["", f"## {heading}", ""]
        lines += [line for e in part for line in entry(e)] or ["Nothing."]
    if unmatched:
        lines += ["", "## Exploited, no inventory match", "", "Matched by name only. Check any you know you run.", ""]
        lines += [f"- {plain(e['title'])}" + (f" <{e['url']}>" if e["url"] else "") for e in unmatched]
    if body["overrides"]:
        lines += ["", "## Agent verdicts changed by rule", ""] + [f"- {plain(o)}" for o in body["overrides"]]
    lines += ["", "## Set aside", ""]
    lines += [f"- {plain(e['title'])} ({plain(e['source_id'])}): {plain(e['reason'])}" for e in body["discarded"]] or ["Nothing."]
    lines += ["", f"Fetched {counts['fetched']}; {counts['outside_window']} outside the date window, {counts['already_seen']} already covered."]
    return "\n".join(lines) + "\n"


def record(body, status):
    def safe(text):
        return plain(defang_text(str(text)))

    def quote(entry):
        return f'"{safe(entry["excerpt"])}"'

    source, by_verdict = body["source"], {}
    for item in body["indicators"]:
        by_verdict.setdefault(item["verdict"], []).append(item)
    lines = [f"# Report record: {safe(body['title'])}", "", f"**TLP:{body['tlp'].upper()}** | {body['case_id']} | as of {body['as_of']} | {status}", "",
             f"Prepared by {plain(body['agent'])}, an AI agent. A human decides whether to keep it.", ""]
    if status != "approved":
        lines += ["> DRAFT. Not approved for use.", ""]
    lines += [" | ".join(x for x in (f"**Source:** {plain(source['source_id'])}, reliability {source['reliability']}", source["published"] or "no date",
                                     source["url"] and f"<{source['url']}>") if x)]
    if body["origin"]:
        lines += ["", f"**From digest item:** {body['origin']} ({', '.join(body['pirs'])})"]
    if body["flags"]:
        lines += ["", f"**Escalated for:** {', '.join(f.replace('_', ' ') for f in body['flags'])}"]
    if body["embedded_instructions"]:
        lines += ["", "**Warning:** the report contains text aimed at automated tools:", ""] + [f'- "{safe(e)}"' for e in body["embedded_instructions"]]
    if body["overrides"]:
        lines += ["", "## Agent verdicts changed by rule", ""] + [f"- {safe(o)}" for o in body["overrides"]]
    lines += ["", "## What the report says", ""]
    for f in body["facts"]:
        cves = f" ({', '.join(f['cves'])})" if f["cves"] else ""
        lines.append(f"- **{f['evidence_id']}** {safe(f['statement'])}{cves}  \n  {quote(f)}")
    lines += [] if body["facts"] else ["Nothing recorded."]
    if body["names"]:
        lines += ["", "## Names the report uses", "", "These are the report's claims, not our attribution.", ""]
        lines += [f"- **{n['evidence_id']}** {safe(n['name'])} ({n['kind']})  \n  {quote(n)}" for n in body["names"]]
    lines += ["", "## ATT&CK techniques", ""]
    if any(not t["stated_as"] for t in body["techniques"]):
        lines += ["The agent's suggestions are often close but wrong. Check each one against its excerpt.", ""]
    for t in body["techniques"]:
        cited = f"cited in the report as {', '.join(t['stated_as'])}" if t["stated_as"] else "suggested by the agent"
        lines.append(f"- **{t['technique_id']}** {plain(t['name'])} ({cited}): {safe(t['reason'])}  \n  {quote(t)}")
    lines += [] if body["techniques"] else ["None."]
    if body["unknown_techniques"]:
        lines += ["", f"The report also cites {', '.join(body['unknown_techniques'])}, which ATT&CK no longer has."]
    lines += ["", "## Indicators", ""]
    for verdict in ("malicious", "unsure", "victim", "legitimate"):
        if found := by_verdict.get(verdict):
            lines += [f"### {verdict.capitalize()}", ""]
            for i in found:  # legitimate ones are mostly reference links, so one line each is enough
                line = f"- `{defang(i['value'])}` ({i['type']}): {safe(i['reason'])}"
                lines.append(line if verdict == "legitimate" else f"{line}  \n  {quote(i)}")
            lines.append("")
    lines += [] if body["indicators"] else ["None found.", ""]
    lines.append("Only indicators marked malicious are exported, and only after approval.")
    return "\n".join(lines) + "\n"
