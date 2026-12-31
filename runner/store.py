"""The external brain. Everything outside this file is unaware of the format.

Records are kept as STIX 2.1 objects in SQLite. A brief becomes a STIX report;
every other record becomes a note, with the full body in an extension.
To use OpenCTI or MISP instead, provide a class with the same methods.
"""

import json
import sqlite3
import uuid
from pathlib import Path

import stix2

NAMESPACE = uuid.UUID("5b0a3f0e-6f0c-4b8e-9a44-3f6d2b8f7c11")
EXTENSION = "extension-definition--2f3c9a5e-8d41-4c7b-b0a6-91e5d7c4a823"
# STIX 2.1 predefines TLP 1.0 markings only. The exact TLP 2.0 label is kept in
# the extension; amber+strict maps to red here so sharing errs on the safe side.
MARKINGS = {
    "clear": stix2.TLP_WHITE.id,
    "green": stix2.TLP_GREEN.id,
    "amber": stix2.TLP_AMBER.id,
    "amber+strict": stix2.TLP_RED.id,
    "red": stix2.TLP_RED.id,
}
PATTERNS = {
    "ipv4": "ipv4-addr:value", "ipv6": "ipv6-addr:value", "domain": "domain-name:value", "url": "url:value", "email": "email-addr:value",
    "md5": "file:hashes.MD5", "sha1": "file:hashes.'SHA-1'", "sha256": "file:hashes.'SHA-256'",
}
EPOCH = "2026-01-01T00:00:00.000Z"


def stix_id(kind, *parts):
    return f"{kind}--{uuid.uuid5(NAMESPACE, '|'.join((kind, *parts)))}"


IDENTITY = {
    "type": "identity", "spec_version": "2.1", "id": stix_id("identity", "template"),
    "created": EPOCH, "modified": EPOCH, "name": "CTI agent template", "identity_class": "system",
}
EXTENSION_DEFINITION = {
    "type": "extension-definition", "spec_version": "2.1", "id": EXTENSION,
    "created_by_ref": IDENTITY["id"], "created": EPOCH, "modified": EPOCH,
    "name": "CTI agent template record", "version": "1.0.0",
    "schema": "See the schemas directory of the CTI agent template.",
    "extension_types": ["property-extension"],
}


class Store:
    def __init__(self, path):
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(path)
        self.db.executescript(
            """
            CREATE TABLE IF NOT EXISTS cases (case_id TEXT PRIMARY KEY, cve TEXT, status TEXT, state TEXT);
            CREATE TABLE IF NOT EXISTS objects (
              stix_id TEXT PRIMARY KEY, case_id TEXT, kind TEXT, record_id TEXT, tlp TEXT, stix TEXT,
              UNIQUE (case_id, kind, record_id));
            """
        )

    def close(self):
        self.db.close()

    # Cases -----------------------------------------------------------------
    def save_case(self, case_id, cve, status, state):
        with self.db:
            self.db.execute("REPLACE INTO cases VALUES (?,?,?,?)", (case_id, cve, status, json.dumps(state)))

    def case(self, case_id):
        row = self.db.execute("SELECT status, state, cve FROM cases WHERE case_id=?", (case_id,)).fetchone()
        return {"case_id": case_id, "status": row[0], "cve": row[2], **json.loads(row[1])} if row else None

    def cases(self):
        ids = self.db.execute("SELECT case_id FROM cases ORDER BY case_id").fetchall()
        return [self.case(i) for (i,) in ids]

    def clear_case(self, case_id):
        with self.db:
            self.db.execute("DELETE FROM objects WHERE case_id=?", (case_id,))
            self.db.execute("DELETE FROM cases WHERE case_id=?", (case_id,))

    # Records ---------------------------------------------------------------
    def put(self, case, kind, record_id, body, tlp, refs=()):
        """Save one record. refs are (kind, record_id) pairs in the same case."""
        when = case["as_of"].replace("Z", ".000Z")
        subject = self._vulnerability(case) if case.get("cve") else IDENTITY["id"]  # a note must refer to something
        targets = [subject] + [self._id(case["case_id"], *ref) for ref in refs]
        common = {
            "spec_version": "2.1", "created_by_ref": IDENTITY["id"], "created": when, "modified": when,
            "object_refs": list(dict.fromkeys(targets)), "object_marking_refs": [MARKINGS[tlp]],
            "extensions": {EXTENSION: {
                "extension_type": "property-extension", "kind": kind, "case_id": case["case_id"],
                "record_id": record_id, "tlp": tlp, "body": body}},
        }
        sid = self._id(case["case_id"], kind, record_id)
        if kind == "brief":
            obj = {"type": "report", "id": sid, "name": body["title"], "published": when,
                   "report_types": ["vulnerability"], "description": body["bottom_line"]["text"], **common}
        else:
            obj = {"type": "note", "id": sid, "abstract": f"{kind} {record_id}",
                   "content": body.get("statement") or json.dumps(body, sort_keys=True), **common}
        self._save(obj, case["case_id"], kind, record_id, tlp)
        return sid

    def get(self, case_id, kind, record_id):
        found = self.query(case_id=case_id, kind=kind, record_id=record_id)
        return found[0] if found else None

    def query(self, **where):
        if not set(where) <= {"case_id", "kind", "record_id"}:
            raise ValueError("unknown filter")
        clause = " AND ".join(f"{k}=?" for k in where) or "1"
        rows = self.db.execute(
            f"SELECT stix FROM objects WHERE {clause} AND kind NOT IN ('vulnerability','relationship','indicator','attack-pattern','publication') ORDER BY rowid",
            tuple(where.values()))
        records = []
        for (text,) in rows:
            ext = json.loads(text)["extensions"][EXTENSION]
            records.append({k: ext[k] for k in ("case_id", "kind", "record_id", "tlp", "body")})
        return records

    def approved_items(self):
        """The handoff from Scout: items from approved digests, never the ones set aside.

        The text in them is still untrusted. Approval means worth reading, not safe.
        """
        found = []
        for record in self.query(kind="digest"):
            if self.case(record["case_id"])["status"] != "approved":
                continue
            for part in ("keep", "review"):
                for entry in record["body"][part]:
                    item = self.get(record["case_id"], "item", entry["item_id"])["body"]
                    found.append({"ref": f"{record['case_id']}/{entry['item_id']}", "part": part, "pirs": entry["pirs"], "item": item})
        return found

    def extracted(self):
        """Refs of items that already have a record, unless it was rejected."""
        return {r["body"]["origin"] for r in self.query(kind="record")
                if self.case(r["case_id"])["status"] in ("awaiting_approval", "needs_human", "approved")}

    def relate(self, case, source, relationship, target):
        """Link two records, each given as a (kind, record_id) pair."""
        ends = [self._id(case["case_id"], *end) for end in (source, target)]
        when = case["as_of"].replace("Z", ".000Z")
        obj = {"type": "relationship", "spec_version": "2.1", "id": stix_id("relationship", *ends, relationship),
               "created_by_ref": IDENTITY["id"], "created": when, "modified": when,
               "relationship_type": relationship, "source_ref": ends[0], "target_ref": ends[1]}
        self._save(obj, case["case_id"], "relationship", obj["id"], "clear")

    def export(self, case_id):
        if self.get(case_id, "record", "record") and self.case(case_id)["status"] != "approved":
            raise ValueError(f"{case_id} is not approved, so its indicators may not leave the store")
        rows = self.db.execute(
            "SELECT stix FROM objects WHERE case_id=? OR (kind='vulnerability' AND record_id IN "
            "(SELECT cve FROM cases WHERE case_id=?)) ORDER BY rowid", (case_id, case_id))
        objects = [IDENTITY, EXTENSION_DEFINITION] + [json.loads(t) for (t,) in rows]
        have = {o["id"] for o in objects}
        for ref in sorted({r for o in objects for r in o.get("object_refs", [])} - have):  # shared objects
            if row := self.db.execute("SELECT stix FROM objects WHERE stix_id=?", (ref,)).fetchone():
                objects.append(json.loads(row[0]))
        return {"type": "bundle", "id": stix_id("bundle", case_id), "objects": objects}

    def publish(self, record, tlp):
        """Turn an approved record into STIX objects other tools understand."""
        case_id, when = record["case_id"], record["as_of"].replace("Z", ".000Z")
        common = {"spec_version": "2.1", "created_by_ref": IDENTITY["id"], "created": when, "modified": when}
        marked = {**common, "object_marking_refs": [MARKINGS[tlp]]}
        source = {"source_name": record["source"]["source_id"], "description": record["source"]["title"]}
        if record["source"]["url"]:
            source["url"] = record["source"]["url"]
        refs = [self._id(case_id, "record", "record")]
        for item in record["indicators"]:
            if item["verdict"] != "malicious":
                continue
            quoted = item["value"].replace("\\", "\\\\").replace("'", "\\'")
            sid = stix_id("indicator", case_id, item["type"], item["value"])
            self._save({"type": "indicator", "id": sid, "name": item["value"], "description": item["reason"],
                        "indicator_types": ["malicious-activity"], "pattern_type": "stix",
                        "pattern": f"[{PATTERNS[item['type']]} = '{quoted}']",
                        "valid_from": (record["source"]["published"] or record["as_of"]).replace("Z", ".000Z"),
                        "external_references": [source], **marked}, case_id, "indicator", item["indicator_id"], tlp)
            refs.append(sid)
        for t in record["techniques"]:
            sid = stix_id("attack-pattern", t["technique_id"])
            if not self.db.execute("SELECT 1 FROM objects WHERE stix_id=?", (sid,)).fetchone():
                self._save({"type": "attack-pattern", "id": sid, "name": t["name"], "external_references": [{
                    "source_name": "mitre-attack", "external_id": t["technique_id"],
                    "url": "https://attack.mitre.org/techniques/" + t["technique_id"].replace(".", "/")}], **common},
                    None, "attack-pattern", t["technique_id"], "clear")
            refs.append(sid)
        for cve in sorted({c for f in record["facts"] for c in f["cves"]}):
            refs.append(self._vulnerability({"cve": cve, "as_of": record["as_of"]}))
        sid = stix_id("report", case_id, "publication")
        self._save({"type": "report", "id": sid, "name": record["title"], "published": when, "report_types": ["threat-report"],
                    "object_refs": refs, "external_references": [source], **marked}, case_id, "publication", "publication", tlp)

    # Internals -------------------------------------------------------------
    @staticmethod
    def _id(case_id, kind, record_id):
        return stix_id("report" if kind == "brief" else "note", case_id, kind, record_id)

    def _vulnerability(self, case):
        sid = stix_id("vulnerability", case["cve"])
        if not self.db.execute("SELECT 1 FROM objects WHERE stix_id=?", (sid,)).fetchone():
            when = case["as_of"].replace("Z", ".000Z")
            self._save({"type": "vulnerability", "spec_version": "2.1", "id": sid, "created": when, "modified": when,
                        "created_by_ref": IDENTITY["id"], "name": case["cve"],
                        "external_references": [{"source_name": "cve", "external_id": case["cve"]}]},
                       None, "vulnerability", case["cve"], "clear")
        return sid

    def _save(self, obj, case_id, kind, record_id, tlp):
        stix2.parse(obj, version="2.1")  # raises if this is not valid STIX
        with self.db:
            self.db.execute("REPLACE INTO objects VALUES (?,?,?,?,?,?)",
                            (obj["id"], case_id, kind, record_id, tlp, json.dumps(obj)))
