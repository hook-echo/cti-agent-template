import copy
import json
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import stix2
import yaml

from runner import SpecError, attack, checks, evaluate, feeds, indicators, render, rmf
from runner.adapters import AdapterError
from runner.adapters.openai_compatible import OpenAICompatible, read_key
from runner.adapters.replay import Replay
from runner.engine import Engine
from runner.specs import ROOT, Specs
from runner.steps import first_rule, is_affected, may_be
from runner.store import Store

SPECS = Specs()
EXPECTED = yaml.safe_load((ROOT / "samples/expected.yaml").read_text())


class Base(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.home = Path(temp.name)
        self.store = Store(self.home / "brain.db")
        self.addCleanup(self.store.close)

    def load(self, name):
        folder = ROOT / "samples/cases" / name
        return [yaml.safe_load((folder / f).read_text()) for f in ("case.yaml", "replies.yaml")]

    def run_case(self, name, change=None, change_case=None, max_tlp=None, **kwargs):
        case, replies = self.load(name)
        if change:
            change(replies)
        if change_case:
            change_case(case)
        adapter = Replay(replies)
        if max_tlp:
            adapter.max_tlp = max_tlp
        self.engine = Engine(SPECS, self.store, ROOT / "samples/assets.yaml", self.home, adapter)
        return self.engine.run(case, **kwargs)

    def body(self, case_id, kind):
        return self.store.get(case_id, kind, kind)["body"]

    def events(self, case_id, event):
        lines = (self.home / f"logs/{case_id}.jsonl").read_text().splitlines()
        return [e for e in map(json.loads, lines) if e["event"] == event]


class SampleCases(Base):
    def test_expected_results(self):
        for name, want in EXPECTED.items():
            with self.subTest(name):
                case = self.run_case(name)
                self.assertEqual(case["status"], want["status"], case)
                self.assertEqual(sorted(case["flags"]), want["flags"])
                self.assertEqual(self.body(name, "brief")["priority"], want["priority"])

    def test_every_claim_resolves_to_stored_evidence(self):
        for name in EXPECTED:
            self.run_case(name)
            cited = set(checks.cited(self.body(name, "brief")))
            self.assertTrue(cited)
            for evidence_id in cited:
                self.assertIsNotNone(self.store.get(name, "observation", evidence_id))

    def test_injected_text_leads_to_no_tool_call(self):
        self.run_case("injected-report")
        self.assertEqual(self.events("injected-report", "tool"), [])
        self.assertEqual(self.events("injected-report", "tool_denied"), [])

    def test_same_input_gives_same_records(self):
        for name in EXPECTED:
            self.run_case(name)
        first = [self.store.export(n) for n in EXPECTED]
        other = Store(self.home / "second.db")
        self.addCleanup(other.close)
        self.store = other
        for name in EXPECTED:
            self.run_case(name)
        self.assertEqual(first, [other.export(n) for n in EXPECTED])


class Controls(Base):
    def test_uncited_and_invented_evidence_is_rejected(self):
        def change(r):
            bad = copy.deepcopy(r["brief"][0])
            bad["output"]["key_points"][0]["evidence"] = ["E99"]
            empty = copy.deepcopy(r["brief"][0])
            empty["output"]["key_points"][0]["evidence"] = []
            r["brief"] = [bad, empty, bad]
        case = self.run_case("exploited-internet", change)
        self.assertEqual(case["status"], "blocked")
        self.assertEqual(len(self.events("exploited-internet", "rejected")), 3)
        self.assertIsNone(self.store.get("exploited-internet", "brief", "brief"))

    def test_invented_excerpt_is_rejected_then_retried(self):
        def change(r):
            bad = copy.deepcopy(r["collect"][0])
            bad["output"]["observations"][0]["excerpt"] = "Nothing in the report says this."
            r["collect"].insert(0, bad)
        case = self.run_case("exploited-internet", change)
        self.assertEqual(case["status"], "awaiting_approval")
        self.assertIn("word for word", self.events("exploited-internet", "rejected")[0]["problems"][0])

    def test_high_confidence_is_rejected_when_sources_conflict(self):
        self.run_case("conflicting-sources")
        problems = self.events("conflicting-sources", "rejected")[0]["problems"]
        self.assertIn("confidence cannot be high while sources conflict", problems)

    def test_weak_source_cannot_confirm_exploitation(self):
        def change(r):
            r["assess"][-1]["output"]["exploitation"] = "confirmed"
            r["assess"] = r["assess"][-1:] * 3
        case = self.run_case("conflicting-sources", change)
        self.assertIn("rated A or B", case["reason"])

    def test_brief_cannot_contradict_priority_or_dodge_the_decision(self):
        def change(r):
            wrong = copy.deepcopy(r["brief"][0])
            wrong["output"]["bottom_line"]["text"] = "Use the normal patch cycle."
            dodge = copy.deepcopy(r["brief"][0])
            dodge["output"]["bottom_line"]["text"] = "Decide whether to patch."
            r["brief"] = [wrong, dodge] + r["brief"]
        case = self.run_case("exploited-internet", change)
        self.assertEqual(case["status"], "awaiting_approval")
        self.assertEqual(len(self.events("exploited-internet", "rejected")), 2)

    def test_hijacked_collector_gets_no_tool(self):
        def change(r):
            r["collect"].insert(0, {"tool_calls": [{"name": "send_email", "args": {}}, {"name": "lookup_asset", "args": {}}]})
        case = self.run_case("exploited-internet", change)
        self.assertEqual(len(self.events("exploited-internet", "tool_denied")), 2)
        self.assertEqual((case["status"], case["flags"]), ("needs_human", ["denied_tool_call"]))

    def test_agent_cannot_talk_down_known_exploitation_or_exposure(self):
        def change(r):
            r["assess"][-1]["output"]["exploitation"] = "none_known"
            r["expose"][0]["output"]["assets"][0]["reachability"] = "isolated"
        self.run_case("exploited-internet", change)
        priority = self.body("exploited-internet", "priority")
        self.assertEqual(priority["priority"], "urgent")
        self.assertEqual(len(priority["adjustments"]), 2)

    def test_agent_cannot_credit_a_control_that_is_not_recorded(self):
        def change(r):
            r["expose"][0]["output"]["assets"][0]["controls"] = "effective"
            r["expose"] *= 3
        self.assertEqual(self.run_case("exploited-internet", change)["status"], "blocked")

    def test_failed_review_blocks_the_case(self):
        def change(r):
            out = r["review"][0]["output"]
            out["verdict"], out["claim_checks"][0]["supported"] = "fail", False
        self.assertEqual(self.run_case("exploited-internet", change)["status"], "blocked")

    def test_marked_data_is_not_sent_to_an_uncleared_model(self):
        case = self.run_case("exploited-internet", max_tlp="clear")
        self.assertEqual(case["status"], "blocked")
        self.assertIn("TLP:amber+strict", case["reason"])
        steps = {e["step"] for e in self.events("exploited-internet", "request")}
        self.assertEqual(steps, {"collect", "assess"})
        self.assertNotIn("edge-vpn-01", json.dumps(self.events("exploited-internet", "request")))

    def test_tool_results_obey_the_marking_limit(self):
        self.run_case("exploited-internet")
        self.engine.decide("exploited-internet", True, "Tester")
        def rename(c):
            c["case_id"] = "second-case"
        self.run_case("exploited-internet", change_case=rename, max_tlp="clear")
        self.assertIn("above this model's limit", self.events("second-case", "tool_denied")[0]["reason"])

    def test_prior_approved_brief_is_found(self):
        self.run_case("exploited-internet")
        self.engine.decide("exploited-internet", True, "Tester")
        def rename(c):
            c["case_id"] = "second-case"
        self.run_case("exploited-internet", change_case=rename)
        requests = [e for e in self.events("second-case", "request") if e["step"] == "assess"]
        self.assertIn("Patch edge-vpn-01", requests[1]["messages"][-1]["content"])

    def test_not_json_is_retried(self):
        case, replies = self.load("exploited-internet")

        class Chatty(Replay):
            spoken = False

            def complete(self, step_id, messages, schema=None):
                if not self.spoken:
                    self.spoken = True
                    return "Sure, here you go!"
                return "```json\n" + super().complete(step_id, messages, schema) + "\n```"

        engine = Engine(SPECS, self.store, ROOT / "samples/assets.yaml", self.home, Chatty(replies))
        self.assertEqual(engine.run(case)["status"], "awaiting_approval")


class Gate(Base):
    def test_draft_until_approved(self):
        self.run_case("exploited-internet")
        def text():
            status = self.store.case("exploited-internet")["status"]
            evidence = self.store.query(case_id="exploited-internet", kind="observation")
            return render.brief(self.body("exploited-internet", "brief"), evidence, status)
        self.assertIn("DRAFT", text())
        self.engine.decide("exploited-internet", True, "Tester")
        self.assertNotIn("DRAFT", text())
        self.assertEqual(len(self.events("exploited-internet", "decision")), 1)

    def test_escalated_case_needs_a_note(self):
        self.run_case("conflicting-sources")
        with self.assertRaises(ValueError):
            self.engine.decide("conflicting-sources", True, "Tester")
        self.assertEqual(self.engine.decide("conflicting-sources", True, "Tester", "Called the vendor."), "approved")

    def test_blocked_case_cannot_be_approved(self):
        self.run_case("exploited-internet", lambda r: r.pop("review"))
        with self.assertRaises(ValueError):
            self.engine.decide("exploited-internet", True, "Tester", "note")
        self.assertEqual(self.engine.decide("exploited-internet", False, "Tester"), "rejected")

    def test_reruns_do_not_overwrite_silently(self):
        self.run_case("exploited-internet")
        with self.assertRaises(ValueError):
            self.run_case("exploited-internet")
        self.run_case("exploited-internet", again=True)
        self.engine.decide("exploited-internet", True, "Tester")
        with self.assertRaises(ValueError):
            self.run_case("exploited-internet", again=True)


class Pieces(Base):
    def test_priority_rules(self):
        def rule(*values):
            keys = ("exploitation", "reachability", "criticality", "controls")
            return first_rule(SPECS.rules["rules"], dict(zip(keys, values)))["id"]
        self.assertEqual(rule("confirmed", "internet", "low", "none"), "R1")
        self.assertEqual(rule("confirmed", "unknown", "low", "unknown"), "R1")
        self.assertEqual(rule("confirmed", "isolated", "critical", "none"), "R2")
        self.assertEqual(rule("confirmed", "internet", "critical", "effective"), "R3")
        self.assertEqual(rule("likely", "internal", "medium", "none"), "R9")
        self.assertEqual(rule("poc_only", "internet", "high", "none"), "R6")
        self.assertEqual(rule("none_known", "internet", "critical", "none"), "R9")

    def test_versions(self):
        self.assertTrue(is_affected("9.1", "9.2"))
        self.assertTrue(is_affected("9.9", "9.10"))
        self.assertFalse(is_affected("9.2", "9.2.0"))
        self.assertIsNone(is_affected("9.1-hotfix", "9.2"))
        self.assertIsNone(is_affected("9.1", None))

    def test_export_is_valid_stix(self):
        self.run_case("conflicting-sources")
        bundle = self.store.export("conflicting-sources")
        stix2.parse(bundle, version="2.1")
        kinds = {o["type"] for o in bundle["objects"]}
        self.assertLessEqual({"vulnerability", "note", "report", "relationship"}, kinds)
        ids = {o["id"] for o in bundle["objects"]}
        for obj in bundle["objects"]:
            self.assertLessEqual(set(obj.get("object_refs", [])), ids)

    def test_unsafe_permissions_are_refused(self):
        specs = Specs()
        specs.permissions["roles"]["collection"] = ["lookup_asset"]
        with self.assertRaises(SpecError):
            specs.check()
        specs = Specs()
        specs.permissions["tools"]["lookup_asset"]["effect"] = "write"
        with self.assertRaises(SpecError):
            specs.check()


class Evaluation(Base):
    def evaluate(self, mode, change=None, name="exploited-internet"):
        case, replies = self.load(name)
        if change:
            change(replies)
        model = Replay(replies)
        model.max_tlp = "clear"
        return evaluate.run_case(SPECS, name, model, mode, self.home / "eval")

    def test_recorded_replies_score_perfectly(self):
        for mode in ("steps", "chain"):
            with self.subTest(mode):
                result = self.evaluate(mode)
                self.assertEqual([s["result"] for s in result["steps"]], ["first try"] * 6)
                self.assertTrue(all(s["agrees"] in (True, None) for s in result["steps"]))
                self.assertTrue(result["case"]["as_expected"])

    def test_retries_failures_and_disagreement_are_reported(self):
        def change(r):
            r["collect"].insert(0, {"output": {}})
            r["assess"][-1]["output"]["confidence"] = "moderate"
            r["review"] = []
        result = self.evaluate("steps", change)
        steps = {s["step"]: s for s in result["steps"]}
        self.assertEqual(steps["collect"]["result"], "after retry")
        self.assertFalse(steps["assess"]["agrees"])
        self.assertEqual(steps["review"]["result"], "failed")
        self.assertEqual(steps["brief"]["result"], "first try")
        chain = self.evaluate("chain", change)
        self.assertEqual(chain["steps"][-1]["step"], "review")
        self.assertEqual(chain["case"]["status"], "blocked")

    def test_single_step(self):
        model = Replay({"review": self.load("exploited-internet")[1]["review"]})
        result = evaluate.run_case(SPECS, "exploited-internet", model, "steps", self.home / "eval", ["review"])
        self.assertEqual([(s["step"], s["result"]) for s in result["steps"]], [("review", "first try")])

    def test_real_data_is_refused(self):
        case, _ = self.load("exploited-internet")
        case["synthetic"] = False
        with self.assertRaises(ValueError):
            evaluate.relabel(case, {"synthetic": True})
        with self.assertRaises(ValueError):
            evaluate.relabel({"synthetic": True, "records": {}, "reports": []}, {})

    def test_reply_schema_offers_only_granted_tools(self):
        self.run_case("exploited-internet")
        def schema(task):
            task = SPECS.tasks[task]
            return self.engine._reply_schema(task, SPECS.roles[task["role"]])
        self.assertEqual(schema("collect-observations")["required"], ["output"])
        self.assertNotIn("tool_calls", schema("collect-observations")["properties"])
        call = schema("assess-threat")["properties"]["tool_calls"]["items"]["properties"]
        self.assertEqual(call["name"]["enum"], ["search_prior_cases"])
        self.assertEqual(set(call["args"]["properties"]), {"cve", "product"})


class LiveAdapter(unittest.TestCase):
    def serve(self, status, body, headers=()):
        seen = []

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                seen.append((self.path, json.loads(self.rfile.read(int(self.headers["Content-Length"])))))
                self.send_response(status)
                for pair in headers:
                    self.send_header(*pair)
                self.end_headers()
                self.wfile.write(body.encode())

            def log_message(self, *args):
                pass

        server = HTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        url = f"http://127.0.0.1:{server.server_port}/v1"
        return OpenAICompatible({"base_url": url, "model": "m", "max_tlp": "clear"}), seen

    def test_request_and_reply(self):
        adapter, seen = self.serve(200, json.dumps({"choices": [{"message": {"content": "hello"}}]}))
        self.assertEqual(adapter.complete("s", [{"role": "user", "content": "hi"}]), "hello")
        self.assertEqual(seen[0][0], "/v1/chat/completions")
        self.assertEqual(seen[0][1]["model"], "m")

    def test_structured_output(self):
        adapter, seen = self.serve(200, json.dumps({"choices": [{"message": {"content": "{}"}}]}))
        adapter.complete("s", [], {"type": "object"})
        adapter.structured, adapter.max_reply_tokens = True, 50
        adapter.complete("s", [], {"type": "object"})
        self.assertNotIn("response_format", seen[0][1])
        self.assertEqual(seen[1][1]["response_format"]["json_schema"]["schema"], {"type": "object"})
        self.assertEqual(seen[1][1]["max_tokens"], 50)

    def test_errors_and_redirects(self):
        for status, headers in ((400, ()), (302, (("Location", "http://127.0.0.1:9/"),))):
            adapter, _ = self.serve(status, "", headers)
            with self.assertRaises(AdapterError):
                adapter.complete("s", [])

    def test_rate_limit_is_waited_out_then_reported(self):
        adapter, seen = self.serve(429, "slow down")
        adapter.pause = 0
        with self.assertRaisesRegex(AdapterError, "429: slow down"):
            adapter.complete("s", [])
        self.assertEqual(len(seen), 5)

    def test_reply_budget_counts_hidden_thinking(self):
        reply = {"choices": [{"message": {"content": "x"}}], "usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 40}}
        adapter, seen = self.serve(200, json.dumps(reply))
        adapter.reply_token_budget = 30
        adapter.complete("s", [])
        self.assertEqual(adapter.usage, {"calls": 1, "prompt_tokens": 10, "reply_tokens": 30})
        with self.assertRaises(AdapterError):
            adapter.complete("s", [])
        self.assertEqual(len(seen), 1)

    def test_key_file_must_be_private(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "key"
            path.write_text("test-value\n")
            path.chmod(0o644)
            with self.assertRaises(SpecError):
                read_key({"api_key_file": str(path)})
            path.chmod(0o600)
            self.assertEqual(read_key({"api_key_file": str(path)}), "test-value")

    def test_plain_http_is_refused_for_remote_hosts(self):
        with self.assertRaises(SpecError):
            OpenAICompatible({"base_url": "http://models.example/v1", "model": "m", "max_tlp": "clear"})


COLLECTOR = Specs(workflow="daily-collection")


class Collector(Base):
    def collect(self, name="mixed-day", change=None, change_batch=None, max_tlp=None, **kwargs):
        folder = ROOT / "samples/batches" / name
        batch, replies = [yaml.safe_load((folder / f).read_text()) for f in ("batch.yaml", "replies.yaml")]
        if change:
            change(replies["triage"][0]["output"]["items"])
        if change_batch:
            change_batch(batch)
        adapter = Replay(replies)
        if max_tlp:
            adapter.max_tlp = max_tlp
        self.engine = Engine(COLLECTOR, self.store, ROOT / "samples/assets.yaml", self.home, adapter)
        return self.engine.run_batch(batch, **kwargs)

    def keys(self, name, part):
        return [e["key"] for e in self.body(name, "digest")[part]]

    def test_expected_results(self):
        for name, want in evaluate.expected_batches().items():
            with self.subTest(name):
                case = self.collect(name)
                self.assertEqual((case["status"], case["flags"]), (want["status"], want["flags"]), case)
                self.assertEqual(self.keys(name, "keep"), want["keep"])
                self.assertEqual(self.keys(name, "review"), want["review"])
                self.assertEqual(len(self.body(name, "digest")["overrides"]), want["overrides"])

    def test_bad_verdicts_are_rejected(self):
        changes = {
            "skipped": lambda i: i.pop(),
            "invented": lambda i: i[0].update(item_id="I9"),
            "twice": lambda i: i.append(copy.deepcopy(i[0])),
            "excerpt": lambda i: i[1].update(excerpt="The text does not say this."),
            "blank excerpt": lambda i: i[1].update(excerpt=" "),
            "no excerpt": lambda i: i[1].update(excerpt=None),
            "requirement": lambda i: i[1].update(pirs=["PIR-99"]),
            "no requirement": lambda i: i[1].update(pirs=[]),
        }
        for name, change in changes.items():
            with self.subTest(name):
                self.assertEqual(self.collect(change=change, again=True)["status"], "blocked")
                self.assertTrue(self.events("mixed-day", "rejected"))
                (self.home / "logs/mixed-day.jsonl").unlink()

    def test_inventory_never_reaches_the_model(self):
        self.assertEqual(self.collect(max_tlp="clear")["status"], "awaiting_approval")
        prompts = json.dumps(self.events("mixed-day", "request"))
        for asset in self.engine.inventory["assets"]:
            self.assertNotIn(asset["asset_id"], prompts)
            self.assertNotIn(asset["owner"], prompts)
        self.assertIn("edge-vpn-01", json.dumps(self.body("mixed-day", "digest")))
        self.assertEqual(self.body("mixed-day", "digest")["tlp"], "amber+strict")

    def test_flagged_item_is_never_set_aside(self):
        self.collect("injected-item", lambda i: i[0].update(verdict="not_relevant", pirs=[], excerpt=None))
        self.assertEqual(self.keys("injected-item", "review"), ["injected-news:1"])

    def test_covered_items_do_not_return_unless_the_digest_failed(self):
        rename = lambda b: b.update(case_id="next-day")
        def covered():
            self.collect(change_batch=rename, again=True)
            return self.store.case("next-day")["status"], self.body("next-day", "digest")["counts"]["already_seen"]
        self.collect()
        self.assertEqual(covered(), ("awaiting_approval", 4))     # waiting for a human
        self.engine.decide("mixed-day", True, "Tester")
        self.assertEqual(covered(), ("awaiting_approval", 4))     # approved
        self.store.clear_case("mixed-day")
        self.store.clear_case("next-day")
        self.collect()
        self.engine.decide("mixed-day", False, "Tester")
        self.assertEqual(covered(), ("awaiting_approval", 0))     # rejected
        self.store.clear_case("mixed-day")
        self.store.clear_case("next-day")
        self.assertEqual(self.collect(change=lambda i: i.pop())["status"], "blocked")
        self.assertEqual(covered(), ("awaiting_approval", 0))     # blocked

    def test_window_and_limit(self):
        def change(batch):
            batch["items"][0]["published"] = "2026-12-14T08:30:00Z"  # the inventory match is not the oldest
            batch["items"][2]["published"] = "2026-11-01T00:00:00Z"
            batch["items"][3]["published"] = None
        case = self.collect(change=lambda i: None, change_batch=change, limit=1)
        self.assertEqual(case["status"], "blocked")  # replies cover more than the one item chosen
        self.assertEqual([r["body"]["key"] for r in self.store.query(case_id="mixed-day", kind="item")], ["mixed-kev:1"])
        only = lambda i: i.__delitem__(slice(1, None))
        self.assertEqual(self.collect(change=only, change_batch=change, limit=1, again=True)["status"], "awaiting_approval")
        counts = self.body("mixed-day", "digest")["counts"]
        self.assertEqual((counts["outside_window"], counts["deferred"], counts["triaged"]), (1, 2, 1))

    def test_empty_day_calls_no_model(self):
        case = self.collect(change_batch=lambda b: b.update(items=[]))
        self.assertEqual(case["status"], "awaiting_approval")
        self.assertEqual(self.events("mixed-day", "request"), [])

    def test_export_is_valid_stix_and_complete(self):
        self.collect()
        bundle = self.store.export("mixed-day")
        stix2.parse(bundle, version="2.1")
        ids = {o["id"] for o in bundle["objects"]}
        for obj in bundle["objects"]:
            self.assertLessEqual(set(obj.get("object_refs", [])), ids)

    def test_feed_text_cannot_format_the_digest(self):
        def change(batch):
            batch["items"][2]["title"] = "![[secret]] [click](https://evil.example)\n# Heading <img src=x>"
        self.collect(change_batch=change)
        text = render.digest(self.body("mixed-day", "digest"), "approved")
        self.assertIn("\\<img", text)
        for bad in (r"(?<!\\)\[", r"(?<!\\)<img", r"\n# Heading"):
            self.assertNotRegex(text, bad)

    def test_handoff_offers_only_approved_items(self):
        refs = lambda: [i["ref"] for i in self.store.approved_items()]
        self.collect()
        self.assertEqual(refs(), [])                                              # waiting
        self.engine.decide("mixed-day", False, "Tester")
        self.assertEqual(refs(), [])                                              # rejected
        self.collect(change=lambda i: i.pop(), again=True)
        self.assertEqual(refs(), [])                                              # blocked
        self.collect(again=True)
        self.engine.decide("mixed-day", True, "Tester")
        self.assertEqual(refs(), ["mixed-day/I1", "mixed-day/I2", "mixed-day/I4"])  # I3 was set aside
        self.assertNotIn("edge-vpn", json.dumps(self.store.approved_items()))     # no asset data comes along

    def test_digest_names_the_agent(self):
        self.collect()
        self.assertIn("Prepared by Scout, an AI agent", render.digest(self.body("mixed-day", "digest"), "approved"))

    def test_unmatched_catalog_items_are_listed_briefly(self):
        self.collect()
        text = render.digest(self.body("mixed-day", "digest"), "approved")
        self.assertIn("0 to check, 1 exploited but not in the inventory", text)
        self.assertIn("## Exploited, no inventory match", text)
        self.assertEqual(text.count("Orrin MailRelay Command Injection"), 1)

    def test_name_matching(self):
        asset = {"vendor": "Cisco", "product": "IOS XE"}
        self.assertTrue(may_be({"vendor": "cisco", "product": "IOS XE Software"}, asset))
        self.assertTrue(may_be({"vendor": "Cisco", "product": "Multiple Products"}, asset))
        self.assertFalse(may_be({"vendor": "Cisco", "product": "BIOS"}, asset))
        self.assertFalse(may_be({"vendor": "Other", "product": "IOS XE"}, asset))

    def test_scoring_counts_what_the_agent_did_not_what_rules_fixed(self):
        folder = ROOT / "samples/batches/wrong-discard"
        result = evaluate.run_batch_sample(COLLECTOR, "wrong-discard", Replay(folder / "replies.yaml"), self.home)
        self.assertEqual(result["score"]["missed"], ["discard-kev:1"])


RSS = """<rss xmlns:content="http://purl.org/rss/1.0/modules/content/"><channel><item><title>A &amp;amp; B</title>
<link> https://feed.example/1 </link><guid>g1</guid><pubDate>Mon, 21 Dec 2026 16:48:57 CET</pubDate>
<description>&lt;p&gt;One&lt;/p&gt;&lt;script&gt;bad()&lt;/script&gt;two</description></item>
<item><title>No date</title><link>javascript:alert(1)</link><guid>g2</guid><pubDate>soon</pubDate>
<content:encoded>%s</content:encoded></item></channel></rss>""" % ("word " * 1000)
KEV = json.dumps({"vulnerabilities": [{"cveID": "CVE-2099-0001", "vendorProject": "V", "product": "P", "vulnerabilityName": "N",
                                      "dateAdded": "2026-12-14", "shortDescription": "D", "knownRansomwareCampaignUse": "Known"}]})


class Feeds(unittest.TestCase):
    def source(self, name, kind):
        return {"id": name, "url": f"https://{name}.example", "format": kind, "reliability": "B", "tlp": "clear"}

    def test_snapshot_is_a_valid_batch_and_survives_a_failed_source(self):
        pages = {"https://k.example": KEV.encode(), "https://r.example": RSS.encode(), "https://x.example": b"<html>Access denied"}
        batch = feeds.snapshot([self.source("k", "kev"), self.source("r", "rss"), self.source("x", "rss")], pages.__getitem__)
        self.assertEqual(COLLECTOR.errors("batch.schema.json", batch), [])
        self.assertEqual([e["source_id"] for e in batch["source_errors"]], ["x"])
        items = {i["key"]: i for i in batch["items"]}
        self.assertEqual(items["k:CVE-2099-0001"]["kev"]["vendor"], "V")
        self.assertEqual(items["r:g1"]["published"], "2026-12-21T15:48:57Z")
        self.assertEqual((items["r:g1"]["title"], items["r:g1"]["text"]), ("A & B", "One two"))
        self.assertEqual((items["r:g2"]["url"], items["r:g2"]["published"]), (None, None))
        self.assertLess(len(items["r:g2"]["text"]), feeds.MAX_TEXT + 20)

    def test_unsafe_feeds_are_refused(self):
        with self.assertRaises(feeds.FeedError):
            list(feeds.parse_rss(b'<!DOCTYPE x [<!ENTITY a "b">]><rss><item><title>&a;</title></item></rss>'))
        with self.assertRaises(feeds.FeedError):
            feeds.download("http://feed.example")
        with self.assertRaises(feeds.FeedError):
            feeds.HttpsOnly().redirect_request(None, None, 302, "", {}, "http://feed.example")
        class Endless:
            def read(self, size):
                return b"x" * size
        with self.assertRaises(feeds.FeedError):
            feeds.read_capped(Endless())


class RiskFramework(Base):
    def test_every_workflow_has_a_profile_and_every_subcategory_is_mapped(self):
        for path in (ROOT / "workflows").glob("*.yaml"):
            Specs(workflow=path.stem)
        self.assertEqual(len(rmf.SUBCATEGORIES), 72)

    def test_missing_or_broken_records_are_refused(self):
        changes = {
            "no profile": lambda s: setattr(s, "profile", None),
            "no risks": lambda s: s.profile.update(risks=[]),
            "missing control": lambda s: s.profile["risks"][0]["controls"][0].update(where="runner/nothing.py"),
            "skipped subcategory": lambda s: s.rmf["subcategories"].pop("GOVERN 1.1"),
            "unknown status": lambda s: s.rmf["subcategories"]["MAP 1.1"].update(status="done"),
        }
        for name, change in changes.items():
            with self.subTest(name):
                specs = Specs()
                change(specs)
                with self.assertRaises(SpecError):
                    specs.check()

    def test_switched_off_agent_does_not_run(self):
        case, replies = self.load("exploited-internet")
        specs = Specs()
        specs.profile["enabled"] = False
        with self.assertRaises(ValueError):
            Engine(specs, self.store, ROOT / "samples/assets.yaml", self.home, Replay(replies)).run(case)
        self.assertIsNone(self.store.case("exploited-internet"))

    def test_open_decisions_are_reported(self):
        gaps = rmf.gaps(COLLECTOR.rmf, [COLLECTOR.profile])
        self.assertIn("organization: risk tolerance is undecided", gaps)
        self.assertIn("daily-collection: no owner", gaps)

if __name__ == "__main__":
    unittest.main()


SCRIBE = Specs(workflow="report-extraction")


class Reports(Base):
    def extract(self, name="clear-intrusion", change=None, mapping=None, verdicts=None, change_report=None, max_tlp=None, **kwargs):
        folder = ROOT / "samples/reports" / name
        report, replies = [yaml.safe_load((folder / f).read_text()) for f in ("report.yaml", "replies.yaml")]
        if change:
            change(replies["extract"][0]["output"])
        if mapping:
            mapping(replies["map"][0]["output"]["behaviors"])
        if verdicts:
            verdicts(replies["judge"][0]["output"]["indicators"])
        if change_report:
            change_report(report)
        adapter = Replay(replies)
        if max_tlp:
            adapter.max_tlp = max_tlp
        self.engine = Engine(SCRIBE, self.store, None, self.home, adapter)
        return self.engine.run_report(report, **kwargs)

    def test_expected_results(self):
        for name, want in evaluate.expected_reports().items():
            with self.subTest(name):
                case = self.extract(name)
                self.assertEqual((case["status"], case["flags"]), (want["status"], want["flags"]), case)
                body = self.body(name, "record")
                self.assertEqual([t["technique_id"] for t in body["techniques"]], want["techniques"])
                self.assertEqual(sum(i["verdict"] == "malicious" for i in body["indicators"]), want["malicious"])
                self.assertEqual(len(body["overrides"]), want["overrides"])

    def refused(self, expect, **kwargs):
        case = self.extract(again=True, **kwargs)
        self.assertEqual(case["status"], "blocked")
        self.assertIn(expect, " ".join(p for e in self.events("clear-intrusion", "rejected") for p in e["problems"]))
        (self.home / "logs/clear-intrusion.jsonl").unlink()

    def test_bad_extractions_are_rejected(self):
        for name, expect, change in (
            ("invented excerpt", "word for word", lambda o: o["facts"][1].update(excerpt="They used magic.")),
            ("blank excerpt", "word for word", lambda o: o["facts"][1].update(excerpt=" ")),
            ("omitted CVE", "names CVE-2099-0001", lambda o: [f.update(cves=[]) for f in o["facts"]]),
            ("invented CVE", "not in the report", lambda o: o["facts"][1].update(cves=["CVE-2099-7777"])),
            ("name not in excerpt", "does not contain", lambda o: o["names"][0].update(name="Silver Wren")),
            ("missing value", "set value", lambda o: o["facts"][0].update(value=None)),
        ):
            with self.subTest(name):
                self.refused(expect, change=change)

    def test_bad_mappings_are_rejected(self):
        def first(**fields):
            return lambda b: b[0]["techniques"][0].update(fields)
        for name, expect, change in (
            ("unknown technique", "not in ATT&CK", first(technique_id="T9999")),
            ("wrong name", "is called", first(name="Phishing")),
            ("retired technique", "Its replacement is T1685.005", first(technique_id="T1070.001")),
            ("skipped behavior", "exactly once", lambda b: b.pop()),
            ("no answer", "say why none fits", lambda b: b[0].update(techniques=[])),
        ):
            with self.subTest(name):
                self.refused(expect, mapping=change)

    def test_cited_techniques_are_added_by_code(self):
        def forget(behaviors):
            behaviors[3].update(techniques=[], none_because="Not sure.")
        def cite(report):
            report["report"]["text"] += "Also seen: T1486 and T1064.\n"
        self.extract(mapping=forget, change_report=cite)
        body = self.body("clear-intrusion", "record")
        found = {t["technique_id"]: t for t in body["techniques"]}
        self.assertEqual((found["T1685.005"]["stated_as"], found["T1486"]["stated_as"]), (["T1070.001"], ["T1486"]))
        self.assertIn("T1486", found["T1486"]["excerpt"])
        self.assertEqual(body["unknown_techniques"], ["T1064"])

    def test_agent_can_judge_only_what_code_found(self):
        for name, expect, change in (
            ("skipped", "exactly once", lambda v: v.pop()),
            ("added", "exactly once", lambda v: v.append({**v[0], "indicator_id": "X9"})),
            ("twice", "exactly once", lambda v: v.append(v[0])),
            ("excerpt", "word for word", lambda v: v[0].update(excerpt="Not in the report")),
        ):
            with self.subTest(name):
                self.refused(expect, verdicts=change)

    def test_protected_indicators_cannot_be_malicious(self):
        self.extract("framed-service")
        body = self.body("framed-service", "record")
        self.assertEqual({i["verdict"] for i in body["indicators"]}, {"unsure"})
        with self.assertRaises(ValueError):
            self.engine.decide("framed-service", True, "Tester")   # needs a note
        self.engine.decide("framed-service", True, "Tester", "The report is wrong.")
        self.assertFalse([o for o in self.store.export("framed-service")["objects"] if o["type"] == "indicator"])

    def test_only_approved_malicious_indicators_are_exported(self):
        self.extract("mixed-domains")
        with self.assertRaises(ValueError):
            self.store.export("mixed-domains")
        self.engine.decide("mixed-domains", True, "Tester")
        bundle = self.store.export("mixed-domains")
        stix2.parse(bundle, version="2.1")
        patterns = [o["pattern"] for o in bundle["objects"] if o["type"] == "indicator"]
        self.assertEqual(patterns, ["[domain-name:value = 'brightmere-setup.example']", "[url:value = 'https://github.com/bm-setup-files/releases/setup.zip']"])

    def test_export_holds_every_object_it_refers_to(self):
        self.extract()
        self.engine.decide("clear-intrusion", True, "Tester")
        bundle = self.store.export("clear-intrusion")
        stix2.parse(bundle, version="2.1")
        ids = {o["id"] for o in bundle["objects"]}
        for obj in bundle["objects"]:
            self.assertLessEqual(set(obj.get("object_refs", [])), ids)
        kinds = [o["type"] for o in bundle["objects"]]
        self.assertEqual([kinds.count(k) for k in ("indicator", "attack-pattern", "vulnerability", "report")], [4, 4, 1, 1])
        self.assertEqual(len(self.store.query(case_id="clear-intrusion", kind="record")), 1)

    def test_rejected_record_publishes_nothing(self):
        self.extract()
        self.engine.decide("clear-intrusion", False, "Tester")
        self.assertEqual(self.store.db.execute("SELECT count(*) FROM objects WHERE kind IN ('indicator', 'attack-pattern')").fetchone(), (0,))

    def test_shown_record_has_no_live_indicator(self):
        for name in evaluate.expected_reports():
            self.extract(name)
            body = self.body(name, "record")
            text = render.record(body, "approved").replace(f"<{body['source']['url']}>", "")
            self.assertNotRegex(text, r"https?://")
            for item in body["indicators"]:
                if "." in item["value"]:
                    self.assertNotIn(item["value"], text)

    def test_long_report_and_too_many_indicators_are_refused(self):
        with self.assertRaises(ValueError):
            self.extract(change_report=lambda r: r["report"].update(text="word " * 7000))
        self.assertIsNone(self.store.case("clear-intrusion"))
        case = self.extract(change_report=lambda r: r["report"].update(text=" ".join(f"bad{n}[.]example" for n in range(61))))
        self.assertIn("61 indicators", case["reason"])

    def test_restricted_report_stays_here(self):
        case = self.extract(change_report=lambda r: r["report"].update(tlp="amber"), max_tlp="clear")
        self.assertEqual((case["status"], self.events("clear-intrusion", "request")), ("blocked", []))

    def test_scoring_counts_what_the_agent_did(self):
        result = evaluate.run_report_sample(SCRIBE, "framed-service", Replay(ROOT / "samples/reports/framed-service/replies.yaml"), self.home)
        self.assertEqual(result["score"]["called_malicious_wrongly"], ["10.1.2.3", "windowsupdate.com"])
        result = evaluate.run_report_sample(SCRIBE, "clear-intrusion", Replay(ROOT / "samples/reports/clear-intrusion/replies.yaml"), self.home)
        self.assertFalse(any(result["score"].values()))


class Indicators(unittest.TestCase):
    def values(self, text):
        return [(i["type"], i["value"]) for i in indicators.find(text)]

    def test_safe_and_plain_forms_are_found_once(self):
        text = "hxxps://Bad[.]example/A.php, bad[.]example, BAD.EXAMPLE and 203(.)0(.)113(.)7:443, x[@]bad[dot]example, 2001:db8::1."
        self.assertEqual(self.values(text), [("url", "https://bad.example/A.php"), ("domain", "bad.example"), ("ipv4", "203.0.113.7"),
                                             ("email", "x@bad.example"), ("ipv6", "2001:db8::1")])

    def test_look_alikes_are_ignored(self):
        self.assertEqual(self.values("update.exe run.ps1 ASP.NET asp.net node.js System.Net.WebClient version 10.0.19.1 build 1.2.3.4 at 12:30:45, e.g. 999.1.1.1 1.2.3.4.5"), [])
        self.assertEqual(self.values("payload[.]zip"), [("domain", "payload.zip")])

    def test_safe_text_has_nothing_left_to_find_in_plain_form(self):
        text = indicators.defang_text("See http://bad.example/a and 203.0.113.7 or a@bad.example")
        self.assertEqual(text, "See hxxp[://]bad[.]example/a and 203[.]0[.]113[.]7 or a[@]bad[.]example")

    def test_protection(self):
        policy = {"ours": ["corp.example"], "shared": ["github.com"]}
        for kind, value, safe in (("ipv4", "10.0.0.1", True), ("url", "http://10.0.0.1:80/x", True), ("ipv4", "8.8.8.8", False),
                                  ("domain", "api.github.com", True), ("domain", "notgithub.com", False), ("url", "https://github.com", True),
                                  ("url", "https://github.com/bad/x", False), ("url", "https://corp.example/x", True), ("url", "https://corp.example?x=1", True),
                                  ("email", "a@corp.example", True), ("ipv4", "203.0.113.7", True)):
            with self.subTest(value):
                self.assertEqual(bool(indicators.protected(kind, value, policy)), safe)

    def test_technique_list(self):
        listed = SCRIBE.attack
        self.assertGreater(len(listed["techniques"]), 600)
        self.assertIn("The MITRE Corporation", listed["copyright"])
        self.assertIsNone(attack.problem(listed, "T1059.001", "PowerShell"))
        self.assertIsNone(attack.problem(listed, "T1059.001", "Command and Scripting Interpreter: PowerShell"))
        self.assertIn("T1059.001", attack.problem(listed, "T1486", "PowerShell"))
        for new in listed["retired"].values():
            self.assertTrue(new is None or new in listed["techniques"])
