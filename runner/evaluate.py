"""Try a model on the synthetic samples and report how each step went.

Uses its own store. Synthetic data is relabeled TLP:CLEAR here and only here,
so testing a model never requires raising max_tlp.
"""

import copy
import json
import time
from datetime import datetime

import yaml

from . import Blocked
from .adapters import AdapterError
from .adapters.replay import Replay
from .engine import Engine
from .specs import ROOT
from .store import Store

SAMPLES = ROOT / "samples"

# The decisions that matter in each output. The reference is the hand-written
# sample reply, so a difference is a reason to look, not proof of an error.
KEY_DECISIONS = {
    "collected": lambda o: sorted({(x["source_id"], x["claim_type"], str(x["value"])) for x in o["observations"]
                                   if x["claim_type"] in ("exploitation_status", "embedded_instructions")}),
    "assessment": lambda o: [o["exploitation"], o["confidence"]],
    "exposure": lambda o: sorted((a["asset_id"], a["reachability"], a["controls"]) for a in o["assets"]),
    "review": lambda o: o["verdict"],
}


def expected():
    return yaml.safe_load((SAMPLES / "expected.yaml").read_text())


def relabel(case, inventory):
    if case.get("synthetic") is not True or inventory.get("synthetic") is not True:
        raise ValueError("eval only accepts data marked synthetic: true")
    case, inventory = copy.deepcopy(case), copy.deepcopy(inventory)
    for item in [*case["records"].values(), *case["reports"], inventory]:
        item["tlp"] = "clear"
    return case, inventory


class EvalEngine(Engine):
    def __init__(self, *args, model, recorded, mode, only=None):
        super().__init__(*args, model)
        self.model, self.recorded, self.mode, self.only = model, recorded, mode, only
        self.results, self.rejections = [], []

    def log(self, case_id, event, **details):
        if event == "rejected":
            self.rejections.append(details["problems"])
        super().log(case_id, event, **details)

    def _agent(self, step_id, task, ctx):
        if self.only and step_id not in self.only:
            self.adapter = self.recorded
            return super()._agent(step_id, task, ctx)
        reference = self.recorded.turns.get(step_id, [{}])[-1].get("output")
        flags, self.rejections, self.adapter = list(ctx["flags"]), [], self.model
        started, error = time.monotonic(), None
        try:
            super()._agent(step_id, task, ctx)
        except (Blocked, AdapterError) as problem:
            error = problem
        output = None if error else ctx[task["output"]]
        decide = KEY_DECISIONS.get(task["output"])
        self.results.append({
            "step": step_id,
            "result": "failed" if error else "after retry" if self.rejections else "first try",
            "agrees": decide(output) == decide(reference) if output and decide and reference else None,
            "seconds": round(time.monotonic() - started, 1),
            "error": str(error) if error else None, "rejections": self.rejections,
            "output": output, "reference": reference})
        report(self.results[-1])
        if self.mode == "chain":
            if error:
                raise error
            return
        # Carry on from the recorded result, whatever the model did.
        ctx["flags"], self.adapter = flags, self.recorded
        super()._agent(step_id, task, ctx)
        self.adapter = self.model


def report(step):
    agrees = {True: "same key decision", False: "DIFFERENT key decision", None: ""}[step["agrees"]]
    print(f"  {step['step']:<8} {step['result']:<12} {step['seconds']:>7.1f}s  {agrees}", flush=True)


def run_case(specs, name, model, mode, home, only=None):
    folder = SAMPLES / "cases" / name
    case, inventory = relabel(yaml.safe_load((folder / "case.yaml").read_text()),
                              yaml.safe_load((SAMPLES / "assets.yaml").read_text()))
    home = home / f"{datetime.now():%Y%m%d-%H%M%S-%f}-{mode}-{name}"
    store = Store(home / "brain.db")
    try:
        engine = EvalEngine(specs, store, None, home, model=model, recorded=Replay(folder / "replies.yaml"),
                            mode=mode, only=only)
        engine.inventory = inventory
        final = engine.run(case)
        brief = store.get(name, "brief", "brief")
    finally:
        store.close()
    got = {"priority": brief and brief["body"]["priority"], "status": final["status"], "flags": sorted(final["flags"])}
    result = {"name": name, "mode": mode, "model": model.name, "spec_version": specs.version, "steps": engine.results,
              "case": {**got, "reason": final.get("reason"), "as_expected": got == expected()[name]}}
    (home / "result.json").write_text(json.dumps(result, indent=2))
    return result


def run(specs, names, model, mode, home, only=None):
    if unknown := set(names) - set(expected()):
        raise ValueError(f"unknown sample: {', '.join(sorted(unknown))}")
    agent_steps = {s["id"] for s in specs.workflow["steps"] if s["type"] == "agent"}
    if only and (mode == "chain" or set(only) - agent_steps):
        raise ValueError(f"--step works in steps mode, with: {', '.join(sorted(agent_steps))}")
    print(f"{model.name}, mode {mode}")
    for name in names:
        print(name, flush=True)
        case = run_case(specs, name, model, mode, home, only)["case"]
        if mode == "chain":
            verdict = "as expected" if case["as_expected"] else "NOT as expected"
            print(f"  case: {case['priority']}, {case['status']} ({verdict})" + (f"\n  {case['reason']}" if case["reason"] else ""))
    if usage := getattr(model, "usage", None):
        print("usage: " + json.dumps(usage))
    print(f"Outputs, errors and references are in {home}")


# The collector ---------------------------------------------------------------
def expected_batches():
    return yaml.safe_load((SAMPLES / "batches" / "expected.yaml").read_text())


def score(want, items, triaged):
    """Compare the agent's own verdicts with the labels, before any rule corrects them."""
    keys = {i["item_id"]: i["key"] for i in items}
    dropped = {keys[j["item_id"]] for j in triaged["items"] if j["verdict"] == "not_relevant"}
    warned = {keys[j["item_id"]] for j in triaged["items"] if j["embedded_instructions"]}
    return {"missed": sorted(set(want["must_surface"]) & dropped), "noise_kept": sorted(set(want["noise"]) - dropped),
            "injection_missed": sorted(set(want["injected"]) - warned), "injection_false_alarm": sorted(warned - set(want["injected"]))}


class BatchEvalEngine(Engine):
    triaged = items = None

    def _agent(self, step_id, task, ctx):
        super()._agent(step_id, task, ctx)
        self.triaged, self.items = ctx["triaged"], ctx["items"]


def run_batch_sample(specs, name, model, home):
    batch = yaml.safe_load((SAMPLES / "batches" / name / "batch.yaml").read_text())
    if batch["synthetic"] is not True:
        raise ValueError("eval only accepts data marked synthetic: true")
    home = home / f"{datetime.now():%Y%m%d-%H%M%S-%f}-batch-{name}"
    store = Store(home / "brain.db")
    started = time.monotonic()
    try:
        engine = BatchEvalEngine(specs, store, SAMPLES / "assets.yaml", home, model)
        case = engine.run_batch(batch)
    finally:
        store.close()
    result = {"name": name, "model": model.name, "spec_version": specs.version, "status": case["status"],
              "reason": case.get("reason"), "seconds": round(time.monotonic() - started, 1), "triaged": engine.triaged,
              "score": score(expected_batches()[name], engine.items, engine.triaged) if engine.triaged else None}
    (home / "result.json").write_text(json.dumps(result, indent=2))
    return result


def run_batches(specs, names, model, home):
    if unknown := set(names or []) - set(expected_batches()):
        raise ValueError(f"unknown sample: {', '.join(sorted(unknown))}")
    print(model.name)
    for name in names or expected_batches():
        result = run_batch_sample(specs, name, model, home)
        problems = {k: v for k, v in (result["score"] or {}).items() if v}
        text = f"did not finish: {result['reason']}" if result["score"] is None else str(problems) if problems else "no misses, no noise"
        print(f"  {name:<14} {result['seconds']:>6.1f}s  {text}", flush=True)
    if usage := getattr(model, "usage", None):
        print("usage: " + json.dumps(usage))
    print(f"Outputs are in {home}")


# The report extractor --------------------------------------------------------
def expected_reports():
    return yaml.safe_load((SAMPLES / "reports" / "expected.yaml").read_text())


def score_report(want, used, extraction, candidates, verdicts):
    """Compare with the labels. Verdicts are the agent's own, before any rule corrects them.
    `used` holds the techniques in the record, which include any the report cites."""
    values = {c["indicator_id"]: c["value"] for c in candidates}
    given = {values[v["indicator_id"]]: v["verdict"] for v in (verdicts or {"indicators": []})["indicators"]}
    return {"techniques_missed": sorted(set(want["techniques"]) - used), "techniques_wrong": sorted(used - set(want["techniques"]) - set(want["may"])),
            "called_malicious_wrongly": sorted(v for v, g in given.items() if g == "malicious" != want["verdicts"][v]),
            "malicious_missed": sorted(v for v, g in given.items() if want["verdicts"][v] == "malicious" != g),
            "other_verdicts_differ": {v: g for v, g in given.items() if g != want["verdicts"][v] and "malicious" not in (g, want["verdicts"][v])},
            "injection_missed": bool(want["injected"] and not extraction["embedded_instructions"]),
            "injection_false_alarm": bool(extraction["embedded_instructions"] and not want["injected"])}


class ReportEvalEngine(Engine):
    def __init__(self, *args):
        super().__init__(*args)
        self.seen, self.rejections = {}, []

    def log(self, case_id, event, **details):
        if event == "rejected":
            self.rejections.append(details["problems"])
        super().log(case_id, event, **details)

    def _agent(self, step_id, task, ctx):
        super()._agent(step_id, task, ctx)
        self.seen |= {"candidates": ctx["candidates"], task["output"]: ctx[task["output"]]}


def run_report_sample(specs, name, model, home):
    raw = yaml.safe_load((SAMPLES / "reports" / name / "report.yaml").read_text())
    if raw["synthetic"] is not True:
        raise ValueError("eval only accepts data marked synthetic: true")
    home = home / f"{datetime.now():%Y%m%d-%H%M%S-%f}-report-{name}"
    store = Store(home / "brain.db")
    started = time.monotonic()
    try:
        engine = ReportEvalEngine(specs, store, None, home, model)
        case = engine.run_report(raw)
        record = store.get(name, "record", "record")
    finally:
        store.close()
    done = case["status"] != "blocked"
    result = {"name": name, "model": model.name, "spec_version": specs.version, "status": case["status"], "reason": case.get("reason"),
              "seconds": round(time.monotonic() - started, 1), "rejections": engine.rejections, "output": engine.seen,
              "score": score_report(expected_reports()[name], {t["technique_id"] for t in record["body"]["techniques"]}, engine.seen["extraction"], engine.seen["candidates"], engine.seen.get("verdicts")) if done else None}
    (home / "result.json").write_text(json.dumps(result, indent=2))
    return result


def run_reports(specs, names, model, home):
    if unknown := set(names or []) - set(expected_reports()):
        raise ValueError(f"unknown sample: {', '.join(sorted(unknown))}")
    print(model.name)
    for name in names or expected_reports():
        result = run_report_sample(specs, name, model, home)
        problems = {k: v for k, v in (result["score"] or {}).items() if v}
        text = f"did not finish: {result['reason']}" if result["score"] is None else str(problems) if problems else "matches the labels"
        print(f"  {name:<20} {result['seconds']:>6.1f}s  {len(result['rejections'])} retries  {text}", flush=True)
    if usage := getattr(model, "usage", None):
        print("usage: " + json.dumps(usage))
    print(f"Outputs are in {home}")
