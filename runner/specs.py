"""Load the spec files and refuse to run if they contradict each other."""

import hashlib
import json
from pathlib import Path

import yaml
from jsonschema import Draft202012Validator

from . import SpecError, rmf

ROOT = Path(__file__).resolve().parent.parent
FACTS = {"exploitation", "reachability", "criticality", "controls"}


def read_markdown(path):
    _, front, body = path.read_text().split("---\n", 2)
    return {**yaml.safe_load(front), "body": body.strip()}


class Specs:
    def __init__(self, root=ROOT, workflow="exploited-vuln-triage"):
        self.root = Path(root)
        self.roles = self._load_dir("roles")
        self.tasks = self._load_dir("tasks")
        self.workflow = self._yaml(f"workflows/{workflow}.yaml")
        self.pirs = {p["id"]: p for p in self._yaml("policy/pirs.yaml")}
        self.rules = self._yaml("policy/priority-rules.yaml")
        self.permissions = self._yaml("policy/tool-permissions.yaml")
        self.attack = json.loads((self.root / "policy" / "attack-techniques.json").read_text())
        self.protected = self._yaml("policy/never-malicious.yaml")
        self.schemas = {
            p.name: json.loads(p.read_text()) for p in sorted((self.root / "schemas").glob("*.json"))
        }
        self.rmf = self._yaml("policy/ai-rmf.yaml")
        profile = self.root / "profiles" / f"{workflow}.yaml"
        self.profile = yaml.safe_load(profile.read_text()) if profile.exists() else None
        self.version = self._fingerprint()
        self.check()

    def _yaml(self, name):
        return yaml.safe_load((self.root / name).read_text())

    def _load_dir(self, name):
        specs = {}
        for path in sorted((self.root / name).glob("*.md")):
            if not path.name.startswith("_"):
                spec = read_markdown(path)
                specs[spec["id"]] = spec
        return specs

    def _fingerprint(self):
        digest = hashlib.sha256()
        for folder in ("roles", "tasks", "workflows", "schemas", "policy", "profiles"):
            for path in sorted((self.root / folder).iterdir()):
                digest.update(path.name.encode() + b"\0" + path.read_bytes() + b"\0")
        return digest.hexdigest()[:12]

    def check(self):
        from .steps import CODE_STEPS, CONDITIONS, INITIAL_INPUTS

        def need(ok, message):
            if not ok:
                raise SpecError(message)

        for name, schema in self.schemas.items():
            Draft202012Validator.check_schema(schema)
        rmf.check(self)
        tools = self.permissions["tools"]
        for name, tool in tools.items():
            need(tool["effect"] == "read", f"tool {name}: only read tools are allowed in version 1")
        for role_id, role in self.roles.items():
            need(role_id in self.permissions["roles"], f"role {role_id} has no entry in tool-permissions.yaml")
            granted = self.permissions["roles"][role_id]
            need(set(granted) <= set(tools), f"role {role_id} is granted an undefined tool")
            need(not (role["reads_raw_sources"] and granted), f"role {role_id} reads raw sources, so it may not have tools")
        for task_id, task in self.tasks.items():
            need(task["role"] in self.roles, f"task {task_id}: unknown role {task['role']}")
            need(task["output_schema"] in self.schemas, f"task {task_id}: missing schema")
            if {"reports", "items", "behaviors"} & set(task["inputs"]):
                need(self.roles[task["role"]]["reads_raw_sources"], f"task {task_id}: role may not read raw reports")

        unit = self.workflow.get("unit", "case")
        need(unit in INITIAL_INPUTS, f"unknown unit {unit}")
        if unit == "batch":
            need(self.workflow.get("inventory_match_pir") in self.pirs, "inventory_match_pir must name a requirement in pirs.yaml")
        for name in ("ours", "shared"):
            for domain in self.protected[name]:
                need(domain == domain.lower().strip(".") and "." in domain and "/" not in domain, f"never-malicious.yaml: {domain} is not a plain domain")
        available = set(INITIAL_INPUTS[unit])
        steps = self.workflow["steps"]
        for step in steps:
            if "when" in step:
                need(step["when"] in CONDITIONS, f"step {step['id']}: unknown condition")
            if step["type"] == "agent":
                need(step["task"] in self.tasks, f"step {step['id']}: unknown task")
                task = self.tasks[step["task"]]
                missing = set(task["inputs"]) - available
                need(not missing, f"step {step['id']}: inputs not produced yet: {sorted(missing)}")
                available.add(task["output"])
            elif step["type"] == "code":
                need(step["function"] in CODE_STEPS, f"step {step['id']}: unknown function")
                available |= set(CODE_STEPS[step["function"]].produces)
            else:
                need(step["type"] == "gate", f"step {step['id']}: unknown type")
        need(steps[-1]["type"] == "gate", "the workflow must end at a human gate")

        rules = self.rules["rules"]
        need(rules[-1]["when"] == {}, "the last priority rule must match everything")
        need(set(self.rules["wording"]) == set(self.rules["order"]), "every priority needs wording")
        for rule in rules + [self.rules["no_asset"]]:
            need(rule["priority"] in self.rules["order"], f"rule {rule['id']}: unknown priority")
            need(set(rule.get("when", {})) <= FACTS, f"rule {rule['id']}: unknown condition")

    def errors(self, schema_name, value):
        found = Draft202012Validator(self.schemas[schema_name]).iter_errors(value)
        return [f"{'/'.join(map(str, e.absolute_path)) or 'top level'}: {e.message}" for e in found]
