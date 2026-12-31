"""Command line: python -m runner --help"""

import argparse
import hashlib
import json
import shutil
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

import yaml

from . import SpecError, attack, evaluate, feeds, render, rmf
from .adapters.openai_compatible import OpenAICompatible
from .adapters.replay import Replay
from .engine import Engine
from .specs import ROOT, Specs
from .store import Store

HOME = ROOT / "var"
RECORDS = ("brain.db", "logs", "eval", "feeds", "released")  # all that reset may delete
CASES = ROOT / "samples" / "cases"
BATCHES = ROOT / "samples" / "batches"
REPORTS = ROOT / "samples" / "reports"


def markdown(store, case_id):
    if record := store.get(case_id, "digest", "digest"):
        return render.digest(record["body"], store.case(case_id)["status"])
    if record := store.get(case_id, "record", "record"):
        return render.record(record["body"], store.case(case_id)["status"])
    record = store.get(case_id, "brief", "brief")
    if not record:
        raise ValueError(f"{case_id} has no brief, digest or record")
    status = store.case(case_id)["status"]
    return render.brief(record["body"], store.query(case_id=case_id, kind="observation"), status)


def describe(case):
    text = f"{case['case_id']}: {case['status']}"
    if case["flags"]:
        text += f" ({', '.join(case['flags'])})"
    return text + (f"\n  {case['reason']}" if case.get("reason") else "")


def metrics(store, home):
    print("Cases:", dict(Counter(c["status"] for c in store.cases())) or "none")
    events = Counter()
    for path in (home / "logs").glob("*.jsonl"):
        events.update(json.loads(line)["event"] for line in path.read_text().splitlines())
    print(f"Agent steps completed or code steps run: {events['step']}")
    print(f"Rejected outputs: {events['rejected']}")
    print(f"Tool calls allowed / denied: {events['tool']} / {events['tool_denied']}")
    print(f"Human decisions: {events['decision']}")


def load_batch(name, home):
    """Return a batch and its recorded replies, if it has any. No name means the latest snapshot."""
    if name is None:
        found = sorted((home / "feeds").glob("daily-*.json"))
        if not found:
            raise ValueError("no snapshot yet. Run fetch first.")
        return json.loads(found[-1].read_text()), None
    path = BATCHES / name if (BATCHES / name).is_dir() else Path(name)
    if path.is_dir():
        return yaml.safe_load((path / "batch.yaml").read_text()), path / "replies.yaml"
    if not path.exists():
        raise ValueError(f"no sample batch or snapshot called {name}")
    return json.loads(path.read_text()), None


def demo_batches(store, home):
    """Run the sample batches offline. Returns how many differ from expected.yaml."""
    failed, specs = 0, Specs(workflow="daily-collection")
    for name, want in evaluate.expected_batches().items():
        if (old := store.case(name)) and old["status"] == "approved":
            print(f"--   {name}: already approved, left alone")
            continue
        batch, replies = load_batch(name, home)
        case = Engine(specs, store, ROOT / "samples" / "assets.yaml", home, Replay(replies)).run_batch(batch, again=True)
        record = store.get(name, "digest", "digest")
        body = record["body"] if record else {"keep": [], "review": [], "overrides": []}
        got = {"status": case["status"], "flags": case["flags"], "keep": [e["key"] for e in body["keep"]],
               "review": [e["key"] for e in body["review"]], "overrides": len(body["overrides"])}
        ok = got == {k: want[k] for k in got}
        failed += not ok
        print(f"{'ok  ' if ok else 'FAIL'} {name}: {len(got['keep'])} to act on, {len(got['review'])} to check, {got['status']}"
              + ("" if ok else f"  expected {want}, got {got}"))
    return failed


def read_text(path):
    data = Path(path).read_bytes()
    if data[:5] == b"%PDF-" or b"\0" in data[:1000]:
        raise ValueError(f"{path} is not a text file. Save the article as text, Markdown or HTML first.")
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise ValueError(f"{path} is not UTF-8 text") from None
    text = feeds.clean(text) if Path(path).suffix.lower() in (".html", ".htm") else text.strip()
    if not text:
        raise ValueError(f"{path} has no text")
    return text


def load_report(args, store):
    """Build a report from a sample, an approved item, or a file of the user's own."""
    if args.item and (REPORTS / args.item).is_dir():
        folder = REPORTS / args.item
        return yaml.safe_load((folder / "report.yaml").read_text()), folder / "replies.yaml"
    if not args.text:
        raise ValueError("give the article with --text FILE")
    text, now = read_text(args.text), datetime.now(timezone.utc).strftime(feeds.STAMP)
    if args.item:
        if args.source or args.reliability or args.tlp or args.url or args.published or args.title:
            raise ValueError("an approved item already has its source details, so only --text applies")
        entry = next((i for i in store.approved_items() if i["ref"] == args.item), None)
        if entry is None:
            raise ValueError(f"{args.item} is not a sample or an approved item. Run inbox to see what is waiting.")
        if args.item in store.extracted() and not args.again:
            raise ValueError(f"{args.item} already has a record. Use --again to replace one that is not approved.")
        report, origin, pirs = {k: v for k, v in entry["item"].items() if k not in ("item_id", "key", "kev")}, args.item, entry["pirs"]
        name = entry["item"]["key"]
    else:
        if not (args.source and args.reliability and args.tlp):
            raise ValueError("your own report needs --source, --reliability and --tlp")
        report = {"source_id": args.source, "reliability": args.reliability, "tlp": args.tlp, "title": args.title or Path(args.text).stem,
                  "url": args.url, "published": f"{args.published}T00:00:00Z" if args.published else None}
        origin, pirs, name = None, [], text
    return {"case_id": f"report-{hashlib.sha256(name.encode()).hexdigest()[:12]}", "title": report["title"], "as_of": now,
            "synthetic": False, "origin": origin, "pirs": pirs, "report": {**report, "text": text}}, None


def demo_reports(store, home):
    """Run the sample reports offline. Returns how many differ from expected.yaml."""
    failed, specs = 0, Specs(workflow="report-extraction")
    for name, want in evaluate.expected_reports().items():
        if (old := store.case(name)) and old["status"] == "approved":
            print(f"--   {name}: already approved, left alone")
            continue
        folder = REPORTS / name
        case = Engine(specs, store, None, home, Replay(folder / "replies.yaml")).run_report(
            yaml.safe_load((folder / "report.yaml").read_text()), again=True)
        record = store.get(name, "record", "record")
        body = record["body"] if record else {"overrides": [], "indicators": [], "techniques": []}
        got = {"status": case["status"], "flags": case["flags"], "overrides": len(body["overrides"]),
               "malicious": sum(i["verdict"] == "malicious" for i in body["indicators"]), "techniques": [t["technique_id"] for t in body["techniques"]]}
        ok = got == {k: want[k] for k in got}
        failed += not ok
        print(f"{'ok  ' if ok else 'FAIL'} {name}: {len(got['techniques'])} techniques, {got['malicious']} malicious, {got['status']}"
              + ("" if ok else f"  expected {want}, got {got}, {case.get('reason')}"))
    return failed


def main():
    parser = argparse.ArgumentParser(prog="runner")
    parser.add_argument("--home", type=Path, default=HOME, help="where records, logs and snapshots are kept (default: var/)")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("rmf", help="report NIST AI RMF alignment and open gaps")
    sub.add_parser("fetch", help="download the sources in policy/sources.yaml into a snapshot")
    p = sub.add_parser("collect", help="sort new items into a digest, up to the approval gate")
    p.add_argument("batch", nargs="?", help="snapshot file or sample batch name (default: the latest snapshot)")
    p.add_argument("--live", action="store_true", help="use the model in config.yaml, not recorded replies")
    p.add_argument("--since", type=int, default=7, metavar="DAYS", help="ignore items older than this (default: 7)")
    p.add_argument("--limit", type=int, default=20, help="most items to read in one run (default: 20)")
    p.add_argument("--inventory", default=ROOT / "samples" / "assets.yaml")
    p.add_argument("--again", action="store_true", help="replace an earlier, unapproved run")
    sub.add_parser("check", help="check that the specs agree with each other")
    p = sub.add_parser("run", help="run a case up to the approval gate")
    p.add_argument("case", help="sample case name or path to a case folder")
    p.add_argument("--live", action="store_true", help="use the model in config.yaml, not recorded replies")
    p.add_argument("--inventory", default=ROOT / "samples" / "assets.yaml")
    p.add_argument("--again", action="store_true", help="replace an earlier, unapproved run")
    sub.add_parser("demo", help="run every sample case offline and compare with expected results")
    p = sub.add_parser("eval", help="try the model in config.yaml on the synthetic samples")
    p.add_argument("--workflow", choices=("exploited-vuln-triage", "daily-collection", "report-extraction"), default="exploited-vuln-triage")
    p.add_argument("--mode", choices=("steps", "chain"), default="steps",
                   help="steps: give each step the recorded earlier results. chain: use the model's own")
    p.add_argument("--case", action="append", help="only this sample (repeatable)")
    p.add_argument("--step", action="append", help="only this step, in steps mode (repeatable)")
    p.add_argument("--config", type=Path, default=ROOT / "config.yaml", help="model settings to use")
    p = sub.add_parser("extract", help="turn one report into facts, techniques and indicators, up to the approval gate")
    p.add_argument("item", nargs="?", help="approved item from inbox (CASE/ITEM), or a sample report name")
    p.add_argument("--text", metavar="FILE", help="the article, as text, Markdown or HTML")
    p.add_argument("--source", help="for your own report: who published it")
    p.add_argument("--reliability", choices=list("ABCDEF"), help="for your own report")
    p.add_argument("--tlp", choices=("clear", "green", "amber", "amber+strict", "red"), help="for your own report")
    p.add_argument("--title")
    p.add_argument("--url")
    p.add_argument("--published", metavar="YYYY-MM-DD")
    p.add_argument("--live", action="store_true", help="use the model in config.yaml, not recorded replies")
    p.add_argument("--again", action="store_true", help="replace an earlier, unapproved run")
    sub.add_parser("update-attack", help="rebuild the ATT&CK technique list from MITRE's site (about 56 MB)")
    sub.add_parser("inbox", help="list approved items that have not been extracted yet")
    sub.add_parser("list", help="list cases")
    for name, text in (("show", "print a brief, digest or record"), ("export", "print a case as a STIX 2.1 bundle")):
        sub.add_parser(name, help=text).add_argument("case_id")
    for name in ("approve", "reject"):
        p = sub.add_parser(name, help=f"{name} a case at the gate")
        p.add_argument("case_id")
        p.add_argument("--by", required=True, help="who is deciding")
        p.add_argument("--note", default="")
    sub.add_parser("metrics", help="counts from the store and logs")
    p = sub.add_parser("reset", help="delete the store, logs, snapshots and released files")
    p.add_argument("--yes", action="store_true")
    args = parser.parse_args()
    home = args.home

    if args.command == "reset":
        if not args.yes:
            raise ValueError(f"this permanently deletes {', '.join(RECORDS)} in {home}. Add --yes to confirm.")
        for name in RECORDS:
            if (path := home / name).is_dir():
                shutil.rmtree(path)
            else:
                path.unlink(missing_ok=True)
        print("Reset.")
        return 0

    specs = Specs()
    if args.command == "check":
        for path in sorted((ROOT / "workflows").glob("*.yaml")):
            Specs(workflow=path.stem)
        feeds.load_sources(ROOT / "policy" / "sources.yaml")
        print(f"Specs are consistent. Version {specs.version}.")
        return 0

    if args.command == "rmf":
        print(rmf.report(specs.rmf, [Specs(workflow=p.stem).profile for p in sorted((ROOT / "workflows").glob("*.yaml"))]))
        return 0

    if args.command == "eval":
        if args.workflow != "exploited-vuln-triage":
            if args.step or args.mode == "chain":
                raise ValueError(f"--step and --mode chain do not apply to {args.workflow}")
            run = evaluate.run_batches if args.workflow == "daily-collection" else evaluate.run_reports
            run(Specs(workflow=args.workflow), args.case, OpenAICompatible.from_file(args.config), home / "eval")
            return 0
        names = args.case or list(evaluate.expected())
        evaluate.run(specs, names, OpenAICompatible.from_file(args.config), args.mode, home / "eval", args.step)
        return 0

    if args.command == "update-attack":
        old, new = specs.attack, attack.build(feeds.download(attack.URL, attack.MAX_BYTES))
        (ROOT / "policy" / "attack-techniques.json").write_text(json.dumps(new, indent=1, ensure_ascii=False) + "\n")
        added, gone = set(new["techniques"]) - set(old["techniques"]), set(old["techniques"]) - set(new["techniques"])
        print(f"ATT&CK {old['version']} -> {new['version']}: {len(new['techniques'])} techniques, {len(added)} added, {len(gone)} removed")
        return 0

    if args.command == "fetch":
        batch = feeds.snapshot(feeds.load_sources(ROOT / "policy" / "sources.yaml"))
        for error in batch["source_errors"]:
            print(f"FAILED {error['source_id']}: {error['reason']}")
        if not batch["items"]:
            raise ValueError("every source failed, so no snapshot was written")
        path = home / "feeds" / f"{batch['case_id']}.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(batch, indent=1, ensure_ascii=False))
        for source, count in Counter(i["source_id"] for i in batch["items"]).items():
            print(f"{source}: {count} items")
        print(f"Saved {path}")
        return 0

    store = Store(home / "brain.db")
    if args.command == "collect":
        batch, replies = load_batch(args.batch, home)
        if not args.live and replies is None:
            raise ValueError("a real snapshot has no recorded replies. Add --live to use the model in config.yaml.")
        adapter = OpenAICompatible.from_file(ROOT / "config.yaml") if args.live else Replay(replies)
        engine = Engine(Specs(workflow="daily-collection"), store, args.inventory, home, adapter)
        case = engine.run_batch(batch, args.since, args.limit, args.again)
        print(describe(case))
        return 1 if case["status"] == "blocked" else 0
    if args.command == "extract":
        report, replies = load_report(args, store)
        if not args.live and replies is None:
            raise ValueError("a real report has no recorded replies. Add --live to use the model in config.yaml.")
        adapter = OpenAICompatible.from_file(ROOT / "config.yaml") if args.live else Replay(replies)
        case = Engine(Specs(workflow="report-extraction"), store, None, home, adapter).run_report(report, args.again)
        print(describe(case))
        return 1 if case["status"] == "blocked" else 0
    if args.command == "run":
        folder = CASES / args.case if (CASES / args.case).is_dir() else Path(args.case)
        adapter = OpenAICompatible.from_file(ROOT / "config.yaml") if args.live else Replay(folder / "replies.yaml")
        engine = Engine(specs, store, args.inventory, home, adapter)
        case = engine.run(yaml.safe_load((folder / "case.yaml").read_text()), args.again)
        print(describe(case))
        return 1 if case["status"] == "blocked" else 0
    if args.command == "demo":
        failed = 0
        for name, want in yaml.safe_load((ROOT / "samples" / "expected.yaml").read_text()).items():
            if (old := store.case(name)) and old["status"] == "approved":
                print(f"--   {name}: already approved, left alone")
                continue
            engine = Engine(specs, store, ROOT / "samples" / "assets.yaml", home, Replay(CASES / name / "replies.yaml"))
            case = engine.run(yaml.safe_load((CASES / name / "case.yaml").read_text()), again=True)
            brief = store.get(name, "brief", "brief")
            got = {"status": case["status"], "priority": brief and brief["body"]["priority"], "flags": sorted(case["flags"])}
            ok = got == {k: want[k] for k in got}
            failed += not ok
            print(f"{'ok  ' if ok else 'FAIL'} {name}: {got['priority']}, {got['status']}" + ("" if ok else f"  expected {want}"))
        failed += demo_batches(store, home) + demo_reports(store, home)
        return 1 if failed else 0
    if args.command == "inbox":
        done = store.extracted()
        waiting = [i for i in store.approved_items() if i["ref"] not in done]
        print("\n".join(f"{i['ref']}  [{'to act on' if i['part'] == 'keep' else 'to check'}] {i['item']['title']}\n  {i['item']['url']}"
                        for i in waiting) or "Nothing waiting.")
    elif args.command == "list":
        print("\n".join(describe(c) for c in store.cases()) or "No cases.")
    elif args.command == "show":
        print(markdown(store, args.case_id), end="")
    elif args.command == "export":
        if not store.case(args.case_id):
            raise ValueError(f"no case {args.case_id}")
        print(json.dumps(store.export(args.case_id), indent=2))
    elif args.command == "metrics":
        metrics(store, home)
    else:
        engine = Engine(specs, store, None, home)
        status = engine.decide(args.case_id, args.command == "approve", args.by, args.note)
        print(f"{args.case_id}: {status}")
        if status == "approved":
            path = home / "released" / f"{args.case_id}.md"
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(markdown(store, args.case_id))
            print(f"Released to {path}")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (ValueError, SpecError) as error:
        sys.exit(f"error: {error}")
