#!/usr/bin/env python3
"""Test load.py and logtest.py against a small fake of the content API on 127.0.0.1.

The fake follows the 5.0.0 documentation; it is not Wazuh. Run: python3 tests/test_tools.py
"""
import contextlib
import http.server
import io
import json
import os
import re
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest
import uuid

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.dirname(HERE), HERE]
sys.dont_write_bytecode = True

import load  # noqa: E402
import logtest  # noqa: E402
import unifi5  # noqa: E402
from simulator import Simulator, get  # noqa: E402

KINDS = ("integrations", "decoders", "rules", "kvdbs", "filters")


class Fake:
    """Content of the three spaces and the behaviour of the endpoints the scripts use."""

    def __init__(self):
        self.spaces = {space: {kind: {} for kind in KINDS} for space in ("draft", "test", "custom")}
        self.policies = {space: {"id": str(uuid.uuid4()), "metadata": {"title": "Custom space", "author": "someone",
                                                                            "description": "Custom space"},
                                 "root_decoder": None, "integrations": [], "enabled": True, "index_unclassified_events": True,
                                 "index_discarded_events": False} for space in self.spaces}
        self.writes, self.busy, self.stale = [], 0, False
        self.space_of = {}
        self.detectors = {"std": {"name": "unifi-custom", "source": "standard"}}

    def handle(self, method, path, body):
        if path.endswith("/_refresh"):
            return 200, {}
        match = re.fullmatch(r"/wazuh-threatintel-(\w+)/_search", path)
        if match:
            return 200, self.search(match[1], body)
        if path == load.DETECTORS + "/_search":
            return 200, {"hits": {"hits": [{"_id": i, "_source": d} for i, d in self.detectors.items()]}}
        if path.startswith(load.DETECTORS):
            self.writes.append(f"{method} {path}")
            new = path.removeprefix(load.DETECTORS + "/") if method == "PUT" else str(uuid.uuid4())
            self.detectors[new] = {**body, "source": "custom"}
            return 201, {"_id": new}
        path = path.removeprefix(unifi5.API)
        if method != "GET" and path != "/logtest":
            if self.busy:
                self.busy -= 1
                return 429, {"message": "busy"}
            self.writes.append(f"{method} {path}")
        if path == "/logtest":
            return self.logtest(body)
        if path.startswith("/promote"):
            return self.promote(method, path, body)
        if path == "/policy/draft":
            for key in ("author", "description", "documentation", "references"):
                if key not in body["resource"]["metadata"]:
                    return 400, {"message": f"missing {key}"}
            if body["resource"]["root_decoder"] not in self.spaces["draft"]["decoders"]:
                return 400, {"message": "unknown root decoder"}
            self.policies["draft"].update(body["resource"])
            return 200, {"message": self.policies["draft"]["id"], "status": 200}
        _, kind, *rest = path.split("/")
        store, resource = self.spaces["draft"][kind], body["resource"]
        if method == "PUT":
            if rest[0] not in store:
                return 404, {"message": "not found"}
            store[rest[0]] = {**store[rest[0]], **resource}
            return 200, {"message": rest[0], "status": 200}
        if "id" in resource:
            return 400, {"message": "id not allowed"}
        titles = [d["metadata"]["title"] for d in store.values()]
        if kind != "decoders" and resource["metadata"]["title"] in titles:
            return 409, {"message": "duplicate title"}
        new = str(uuid.uuid4())
        store[new] = {**resource, "id": new, "date": "2026-01-01"}
        if kind == "integrations":
            self.policies["draft"]["integrations"] = [*self.policies["draft"]["integrations"], new]
        if kind != "integrations":
            self.spaces["draft"]["integrations"][body["integration"]].setdefault(kind, []).append(new)
        return 201, {"message": new, "status": 201}

    def search(self, kind, body):
        filters = [next(iter(f.values())) for f in body["query"]["bool"]["filter"]]
        space = filters[0]["space.name"]
        documents = [self.policies[space]] if kind == "policies" else list(self.spaces[space][kind].values())
        for condition in filters[1:]:
            (field, values), = condition.items()
            documents = [d for d in documents if get({"document": d}, field) in values]
        return {"hits": {"hits": [{"_id": "x", "_source": {"document": d, "space": {"name": space}}}
                                  for d in documents]}}

    def changes(self, source, target):
        result = {"policy": []}
        content = lambda policy: {k: v for k, v in policy.items() if k not in ("id", "metadata")}
        if content(self.policies[source]) != content(self.policies[target]):
            result["policy"].append({"operation": "update", "id": self.policies[source]["id"]})
        for kind in KINDS:
            old, new = self.spaces[target][kind], self.spaces[source][kind]
            result[kind] = [{"operation": "update" if i in old else "add", "id": i}
                            for i in new if new[i] != old.get(i)]
            result[kind] += [{"operation": "remove", "id": i} for i in old if i not in new]
        return result

    def promote(self, method, path, body):
        source = path.split("space=")[1] if method == "GET" else body["space"]
        target = {"draft": "test", "test": "custom"}[source]
        changes = self.changes(source, target)
        if method == "GET":
            return 200, {"changes": changes}
        if self.stale:
            self.stale = False
            return 400, {"message": "Refresh the promotion preview (GET /promote) and try again.", "status": 400}
        if body["changes"] != changes:
            return 400, {"message": "wrong changes"}
        if not self.policies[source]["root_decoder"]:
            return 400, {"message": "Missing root decoder"}
        self.spaces[target] = json.loads(json.dumps(self.spaces[source]))
        self.policies[target] = {**self.policies[source], "id": self.policies[target]["id"]}
        return 200, {"message": "Promotion completed successfully", "status": 200}

    def logtest(self, body):
        space = self.spaces[body["space"]]
        if body["integration"] not in space["integrations"]:
            return 400, {"message": "unknown integration"}
        simulator = Simulator(space["integrations"][body["integration"]], list(space["decoders"].values()),
                              space["rules"])
        event = simulator.decode(body["event"], body["location"])
        matches = [{"rule": {"id": "other-id", "title": simulator.title(space["rules"][i], event)}}
                   for i in (simulator.detect(event) if event else [])]
        return 200, {"status": 200, "message": {
            "normalization": {"output": event or {"event": {"original": body["event"]}}, "asset_traces": [],
                              "validation": {"valid": True, "errors": []}},
            "detection": {"status": "success", "rules_evaluated": len(space["rules"]),
                          "rules_matched": len(matches), "matches": matches}}}


class ToolTest(unittest.TestCase):
    def setUp(self):
        self.fake = fake = Fake()
        self.logins = logins = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def answer(self):
                raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                logins.append(self.headers.get("Authorization"))
                status, body = fake.handle(self.command, self.path, json.loads(raw) if raw else None)
                raw = json.dumps(body).encode()
                self.send_response(status)
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            do_GET = do_POST = do_PUT = answer

            def log_message(self, *args):
                pass

        class Server(http.server.ThreadingHTTPServer):
            def handle_error(self, *args):
                pass  # Refused TLS handshakes are expected.

        self.server = Server(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        os.environ[unifi5.PASSWORD_VARIABLE] = "not-a-real-password"

    def run_tool(self, tool, *args):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            status = tool.main(["--url", self.url, *args])
        return status, out.getvalue()

    def count(self, space):
        return [len(self.fake.spaces[space][kind]) for kind in ("integrations", "decoders", "rules")]

    def test_load_twice_then_custom(self):
        _, decoders, rules = unifi5.read_content()
        wanted = [1, len(decoders), len(rules)]
        status, out = self.run_tool(load)
        self.assertEqual(status, 0, out)
        self.assertEqual((self.count("draft"), self.count("test"), self.count("custom")), (wanted, wanted, [0, 0, 0]))
        policy = self.fake.policies["test"]
        self.assertEqual(self.fake.spaces["test"]["decoders"][policy["root_decoder"]]["name"], "decoder/unifi/0")
        self.assertTrue(policy["index_unclassified_events"], "a setting of the user was changed")

        writes = len(self.fake.writes)
        status, out = self.run_tool(load)
        self.assertEqual((status, self.fake.writes[writes:]), (0, []), out)
        self.assertEqual(self.count("draft"), wanted)

        status, out = self.run_tool(load, "--promote-custom")
        self.assertEqual((status, self.count("custom")), (0, wanted), out)

        status, out = self.run_tool(logtest)
        self.assertEqual(status, 0, out)
        self.assertRegex(out, r"^(\d+) of \1 samples passed")

    def test_update_and_logtest_failure(self):
        self.run_tool(load)
        rule = next(r for r in self.fake.spaces["draft"]["rules"].values() if "went offline" in r["metadata"]["title"])
        rule["level"] = self.fake.spaces["test"]["rules"][rule["id"]]["level"] = "low"
        writes = len(self.fake.writes)
        status, out = self.run_tool(load)
        self.assertEqual(status, 0, out)
        self.assertEqual(self.fake.writes[writes:], [f"PUT /rules/{rule['id']}", "POST /promote"])
        del self.fake.spaces["test"]["rules"][rule["id"]]
        status, out = self.run_tool(logtest)
        self.assertEqual(status, 1, out)
        self.assertIn("rules are [], expected ['device-offline']", out)

    def test_dry_run_changes_nothing(self):
        status, out = self.run_tool(load, "--dry-run")
        self.assertEqual((status, self.fake.writes), (0, []), out)

    def test_draft_only(self):
        self.assertEqual(self.run_tool(load, "--draft-only")[0], 0)
        self.assertEqual(self.count("test"), [0, 0, 0])

    def test_foreign_changes_are_not_promoted(self):
        self.fake.spaces["draft"]["rules"]["foreign"] = {"id": "foreign", "metadata": {"title": "someone else's"}}
        status, out = self.run_tool(load)
        self.assertEqual((status, self.count("test")), (1, [0, 0, 0]), out)
        self.assertIn("add rules foreign", out)
        self.assertEqual(self.run_tool(load, "--include-other-changes")[0], 0)

    def test_foreign_policy_edit_is_not_promoted(self):
        for when in ("before our first run", "after it"):
            with self.subTest(when):
                self.fake.policies["draft"]["index_discarded_events"] ^= True
                before = self.count("test")
                status, out = self.run_tool(load)
                self.assertEqual((status, self.count("test")), (1, before), out)
                self.assertIn("update policy: index_discarded_events", out)
                self.assertEqual(self.run_tool(load, "--include-other-changes")[0], 0)

    def test_policy_is_checked_on_the_way_to_custom(self):
        self.assertEqual(self.run_tool(load)[0], 0)
        self.fake.policies["test"]["enrichments"] = ["geo"]
        status, out = self.run_tool(load, "--promote-custom")
        self.assertEqual((status, self.count("custom")), (1, [0, 0, 0]), out)
        # The draft differs from test first; nothing may pass either way.
        self.assertIn("update policy: enrichments", out)

    def test_foreign_integration_in_the_policy(self):
        self.fake.policies["draft"]["integrations"] = ["foreign"]
        status, out = self.run_tool(load)
        self.assertEqual(status, 1, out)
        self.assertIn("update policy: integrations", out)

    def test_foreign_root_of_the_target_is_not_replaced(self):
        self.fake.policies["test"]["root_decoder"] = "theirs"
        status, out = self.run_tool(load)
        self.assertEqual(status, 1, out)
        self.assertIn("update policy: root_decoder", out)

    def test_extra_content_in_our_integration_is_not_promoted(self):
        self.assertEqual(self.run_tool(load)[0], 0)
        draft = self.fake.spaces["draft"]
        draft["rules"]["extra"] = {"id": "extra", "metadata": {"title": "extra"}}
        next(iter(draft["integrations"].values()))["rules"] += ["extra"]
        status, out = self.run_tool(load)
        self.assertEqual(status, 1, out)
        self.assertIn("add rules extra", out)
        self.assertNotIn("extra", self.fake.spaces["test"]["rules"])

    def test_other_root_decoder(self):
        self.fake.spaces["draft"]["decoders"]["r"] = {"id": "r", "name": "decoder/site/0", "metadata": {"title": "r"}}
        self.fake.policies["draft"]["root_decoder"] = "r"
        status, out = self.run_tool(load, "--draft-only")
        self.assertEqual((status, self.fake.writes), (1, []), out)
        status, out = self.run_tool(load, "--draft-only", "--parent-decoder", "decoder/site/0")
        self.assertEqual((status, self.fake.policies["draft"]["root_decoder"]), (0, "r"), out)
        root = next(d for d in self.fake.spaces["draft"]["decoders"].values() if d["name"] == "decoder/unifi/0")
        self.assertEqual(root["parents"], ["decoder/site/0"])
        self.assertLess(list(root).index("parents"), list(root).index("check"))

    def test_back_to_root_drops_the_parent(self):
        self.fake.spaces["draft"]["decoders"]["r"] = {"id": "r", "name": "decoder/site/0", "metadata": {"title": "r"}}
        self.fake.policies["draft"]["root_decoder"] = "r"
        self.assertEqual(self.run_tool(load, "--draft-only", "--parent-decoder", "decoder/site/0")[0], 0)
        self.fake.policies["draft"]["root_decoder"] = None
        status, out = self.run_tool(load, "--draft-only")
        self.assertEqual(status, 0, out)
        self.assertIn("update decoder/unifi/0", out)

    def test_detector(self):
        with self.assertRaises(SystemExit):
            self.run_tool(load, "--create-detector")
        status, out = self.run_tool(load, "--promote-custom", "--create-detector", "--interval", "2")
        self.assertEqual((status, len(self.fake.detectors)), (0, 2), out)
        detector = next(d for d in self.fake.detectors.values() if d["source"] == "custom")
        source = detector["inputs"][0]["detector_input"]
        self.assertEqual({r["id"] for r in source["custom_rules"]}, set(self.fake.spaces["custom"]["rules"]))
        self.assertEqual((source["indices"], detector["schedule"]["period"]["interval"]),
                         (["wazuh-events-v5-network-activity"], 2))
        source["custom_rules"].pop()
        detector["enabled"] = False
        for expected in ("update detector", "unchanged detector"):
            status, out = self.run_tool(load, "--promote-custom", "--create-detector")
            self.assertEqual((status, len(self.fake.detectors)), (0, 2), out)
            self.assertIn(expected, out)
        detector = next(d for d in self.fake.detectors.values() if d["source"] == "custom")
        self.assertFalse(detector["enabled"], "a setting of the user was changed")

    def test_name_taken(self):
        self.fake.spaces["draft"]["decoders"]["d"] = {"id": "d", "name": "decoder/unifi-dns/0",
                                                      "metadata": {"title": "d"}}
        status, out = self.run_tool(load)
        self.assertEqual((status, self.fake.writes), (1, []), out)

    def test_interrupted_run_is_continued(self):
        original, self.calls = self.fake.handle, 0

        def failing(method, path, body):
            if path.endswith("/rules"):
                self.calls += 1
                if self.calls == 5:
                    return 500, {"message": "broken"}
            return original(method, path, body)

        self.fake.handle = failing
        self.assertEqual(self.run_tool(load)[0], 1)
        self.assertEqual(self.run_tool(load)[0], 0)
        self.assertEqual(self.count("draft"), self.count("test"))

    def test_busy_and_stale_preview(self):
        self.fake.busy = 1
        self.fake.stale = True
        status, out = self.run_tool(load)
        self.assertEqual(status, 0, out)

    def test_password(self):
        del os.environ[unifi5.PASSWORD_VARIABLE]
        status, out = self.run_tool(load)
        self.assertEqual((status, self.logins), (1, []))
        self.assertIn(unifi5.PASSWORD_VARIABLE, out)
        os.environ[unifi5.PASSWORD_VARIABLE] = "x"
        self.url = "http://indexer.example.com:9200"
        self.assertIn("plain http", self.run_tool(load)[1])

    @unittest.skipUnless(shutil.which("openssl"), "needs openssl to make a certificate")
    def test_tls_is_verified(self):
        with tempfile.TemporaryDirectory() as folder:
            cert, key = os.path.join(folder, "cert.pem"), os.path.join(folder, "key.pem")
            subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj",
                            "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1", "-keyout", key, "-out", cert],
                           check=True, capture_output=True)
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(cert, key)
            self.server.socket = context.wrap_socket(self.server.socket, server_side=True)
            self.url = self.url.replace("http:", "https:")
            status, out = self.run_tool(load, "--dry-run")
            self.assertEqual((status, self.logins), (1, []), out)
            self.assertIn("CERTIFICATE_VERIFY_FAILED", out)
            self.assertEqual(self.run_tool(load, "--dry-run", "--ca", cert)[0], 0)
            self.assertEqual(self.run_tool(load, "--dry-run", "--insecure")[0], 0)


class YamlTest(unittest.TestCase):
    def test_values(self):
        text = "a: 'it''s: # fine'\nb: [x, 2, true] # note\nc:\n- d: \"q\\\"\"\n  e: x#y\n- f\nd:\n  - 1\n"
        self.assertEqual(unifi5.parse_yaml(text), {"a": "it's: # fine", "b": ["x", 2, True],
                                                   "c": [{"d": 'q"', "e": "x#y"}, "f"], "d": [1]})

    def test_refuses_what_it_does_not_know(self):
        for text in ("a: |\n  text", "- a\nb: 1", "a: 1\n- b", "a: {b: c}", "a: &x 1", "a: b: c", "a: 1\na: 2", "a: 1\n   b: 2", "a: 'x", ""):
            with self.subTest(text), self.assertRaises(unifi5.Error):
                unifi5.parse_yaml(text)


if __name__ == "__main__":
    unittest.main()
