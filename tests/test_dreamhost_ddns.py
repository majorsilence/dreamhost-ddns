"""Tests for dreamhost-ddns.py against mock DreamHost, IP-lookup and DNS servers.

Run: python3 -m unittest discover -s tests
"""
import contextlib
import http.server
import importlib.util
import io
import json
import os
import socket
import struct
import tempfile
import threading
import unittest
import urllib.parse
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("ddns", os.path.join(HERE, "..", "dreamhost-ddns.py"))
ddns = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ddns)

KEY = "SECRETKEY-do-not-log"
IP1, IP2 = "93.184.216.34", "93.184.216.35"
ZONE = "example.com"
NAME = "home.example.com"
OTHER = "office.example.com"


class MockDreamHost(http.server.BaseHTTPRequestHandler):
    """The v1 API for the zone example.com. `fail` maps an operation to a mode."""

    def log_message(self, *args):
        pass

    def do_GET(self):
        self._handle("GET")

    def do_POST(self):
        self._handle("POST")

    def do_DELETE(self):
        self._handle("DELETE")

    def _handle(self, method):
        srv = self.server
        length = int(self.headers.get("Content-Length") or 0)
        body = json.loads(self.rfile.read(length)) if length else None
        if self.headers.get("Authorization") != f"Bearer {KEY}":
            return self._reply(401, {"code": "unauthorized", "message": "bad key"})
        parts = urllib.parse.urlparse(self.path).path.strip("/").split("/")
        if parts[:2] == ["v1", "tasks"]:
            return self._reply(200, {"taskId": parts[2], "status": srv.task_status})
        zone = parts[2]
        op, item = "list", None
        if method == "POST":
            op, item = "add", body["records"][0]
            item["value"] = item["fields"].get("ip", item["fields"].get("content"))
        elif method == "DELETE":
            op, item = "remove", body["record"]
        fqdn = None
        if item:
            fqdn = ZONE if item["name"] == "@" else f"{item['name']}.{zone}"
        srv.calls.append((op, fqdn, item and item["type"], item and item["value"]))
        mode = srv.fail.get(op)
        if mode == "http500":
            return self._reply(500, "<!DOCTYPE html>\n<html>\n<p>long page</p>\n</html>")
        if mode == "ratelimit":
            return self._reply(429, {"code": "rate_limit_exceeded", "message": "slow"}, {"Retry-After": "3600"})
        if mode == "html":
            return self._reply(200, "<!DOCTYPE html>\n<html>\n<title>The DreamHost API!</title>\n</html>")
        if mode == "task":
            return self._reply(202, {"taskId": "9", "status": "failure"})
        if mode:
            return self._reply(400, {"code": mode, "message": mode})
        if zone != ZONE:
            return self._reply(404, {"code": "domain_not_found", "message": "no such domain"})
        if op == "list":
            data = []
            for r in srv.records:
                name = "@" if r["record"] == zone else r["record"][: -len(zone) - 1]
                data.append({"name": name, "domain": r["record"], "type": r["type"], "value": r["value"],
                             "isProtected": r["editable"] == "0", "managedBy": None})
            return self._reply(200, {"data": data})
        if op == "add":
            if item["type"] == "A" and any(r["record"] == fqdn and r["type"] == "CNAME" for r in srv.records):
                return self._reply(400, {"code": "record_conflicts_with_cname", "message": "cname"})
            srv.records.append({"record": fqdn, "type": item["type"], "value": item["value"], "editable": "1"})
        else:
            match = [r for r in srv.records if (r["record"], r["type"], r["value"]) == (fqdn, item["type"], item["value"])]
            if not match:
                return self._reply(404, {"code": "dns_record_not_found", "message": "no such record"})
            srv.records.remove(match[0])
        return self._reply(202, {"taskId": "1", "status": "scheduled"})

    def _reply(self, status, obj, headers=None):
        body = (obj if isinstance(obj, str) else json.dumps(obj)).encode()
        self.send_response(status)
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class MockIpService(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        answer = self.server.answer
        if answer is None:
            self.send_response(503)
            self.end_headers()
            return
        body = (answer + "\n").encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def serve(handler):
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


class MockDns(threading.Thread):
    """UDP DNS server: answers A queries from self.table {name: (ip, ttl)}."""

    def __init__(self):
        super().__init__(daemon=True)
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.table = {}

    def run(self):
        while True:
            try:
                data, addr = self.sock.recvfrom(512)
            except OSError:
                return
            qid = data[:2]
            labels, off = [], 12
            while data[off]:
                labels.append(data[off + 1: off + 1 + data[off]].decode())
                off += 1 + data[off]
            question = data[12: off + 5]
            hit = self.table.get(".".join(labels))
            if hit:
                ip, ttl = hit
                answer = b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, ttl, 4) + bytes(int(o) for o in ip.split("."))
                reply = qid + struct.pack(">HHHHH", 0x8400, 1, 1, 0, 0) + question + answer
            else:
                reply = qid + struct.pack(">HHHHH", 0x8403, 1, 0, 0, 0) + question
            self.sock.sendto(reply, addr)


class DdnsTest(unittest.TestCase):
    def setUp(self):
        self.dh = serve(MockDreamHost)
        self.dh.records, self.dh.calls, self.dh.fail = [], [], {}
        self.dh.task_status = "success"
        self.ips = [serve(MockIpService) for _ in range(3)]
        self.set_ip(IP1)
        self.dns = MockDns()
        self.dns.start()
        self.state_dir = tempfile.mkdtemp()
        self.clock = 1_000_000.0
        patch = mock.patch.object(ddns, "_now", lambda: self.clock)
        patch.start()
        self.addCleanup(patch.stop)
        env = mock.patch.dict(os.environ, {"DREAMHOST_API_KEY": KEY})
        env.start()
        self.addCleanup(env.stop)
        no_wait = mock.patch.object(ddns.time, "sleep", lambda seconds: None)  # task polling
        no_wait.start()
        self.addCleanup(no_wait.stop)
        ddns._secrets.clear()
        self.addCleanup(lambda: [(s.shutdown(), s.server_close()) for s in [self.dh, *self.ips]])
        self.addCleanup(self.dns.sock.close)

    def set_ip(self, value, index=None):
        for i, server in enumerate(self.ips):
            if index is None or i == index:
                server.answer = value

    def record(self, name, rtype, value, editable="1"):
        self.dh.records.append({"record": name, "type": rtype, "value": value, "editable": editable})

    def values(self, name, rtype="A"):
        return sorted(r["value"] for r in self.dh.records if r["record"] == name and r["type"] == rtype)

    def run_ddns(self, *extra, names=(NAME,)):
        argv = ["--state-dir", self.state_dir, "--api-url", f"http://127.0.0.1:{self.dh.server_port}"]
        for server in self.ips:
            argv += ["--ip-service", f"http://127.0.0.1:{server.server_port}/"]
        for name in names:
            argv += ["--record", name]
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = ddns.main(argv + list(extra))
        text = out.getvalue()
        self.assertNotIn(KEY, text, "the API key must never appear in output")
        return code, text

    def mutating_calls(self):
        return [c for c in self.dh.calls if c[0] != "list"]

    # ---------------------------------------------------------------- basics
    def test_first_run_adds_the_a_record(self):
        code, _ = self.run_ddns()
        self.assertEqual(code, 0)
        self.assertEqual(self.values(NAME), [IP1])

    def test_steady_state_makes_no_dreamhost_calls(self):
        self.run_ddns()
        calls_after_first = len(self.dh.calls)
        self.clock += 60
        for _ in range(5):
            self.assertEqual(self.run_ddns()[0], 0)
            self.clock += 60
        self.assertEqual(len(self.dh.calls), calls_after_first)

    def test_ip_change_adds_new_before_removing_old(self):
        self.record(NAME, "A", IP1)
        self.run_ddns()
        self.dh.calls.clear()
        self.set_ip(IP2)
        self.clock += 60
        self.assertEqual(self.run_ddns()[0], 0)
        self.assertEqual(self.values(NAME), [IP2])
        order = [c[0] for c in self.mutating_calls()]
        self.assertEqual(order, ["add", "remove"], "add must come before remove")

    def test_add_failure_leaves_the_old_record_in_place(self):
        self.record(NAME, "A", IP1)
        self.run_ddns()
        self.set_ip(IP2)
        self.dh.fail["add"] = "boom"
        self.clock += 60
        code, _ = self.run_ddns()
        self.assertEqual(code, 1)
        self.assertEqual(self.values(NAME), [IP1], "a failed add must not cost us the existing record")
        self.assertNotIn("remove", [c[0] for c in self.dh.calls])

    def test_failed_run_is_retried_after_backoff_not_before(self):
        self.record(NAME, "A", IP1)
        self.run_ddns()
        self.set_ip(IP2)
        self.dh.fail["add"] = "boom"
        self.clock += 60
        self.run_ddns()
        del self.dh.fail["add"]
        self.dh.calls.clear()
        self.clock += 30
        self.run_ddns()
        self.assertEqual(self.dh.calls, [], "must back off, not hammer the API")
        self.clock += 4000
        self.assertEqual(self.run_ddns()[0], 0)
        self.assertEqual(self.values(NAME), [IP2])

    def test_rate_limit_backs_off_for_an_hour(self):
        self.dh.fail["list"] = "ratelimit"
        code, _ = self.run_ddns()
        self.assertEqual(code, 1)
        self.dh.fail.clear()
        self.dh.calls.clear()
        self.clock += 1800
        self.run_ddns()
        self.assertEqual(self.dh.calls, [])
        self.clock += 2000
        self.assertEqual(self.run_ddns()[0], 0)
        self.assertEqual(self.values(NAME), [IP1])

    def test_reconcile_repairs_drift_without_an_ip_change(self):
        self.run_ddns()
        self.dh.records.clear()
        self.clock += 3600
        self.run_ddns()
        self.assertEqual(self.values(NAME), [], "before the reconcile interval nothing is checked")
        self.clock += 6 * 3600
        self.run_ddns()
        self.assertEqual(self.values(NAME), [IP1])

    def test_only_managed_names_and_types_are_touched(self):
        self.record(NAME, "A", IP2)
        self.record(NAME, "TXT", "keep-me")
        self.record(OTHER, "A", IP2)
        self.record("example.com", "A", IP2)
        self.run_ddns()
        self.assertEqual(self.values(NAME), [IP1])
        self.assertEqual(self.values(NAME, "TXT"), ["keep-me"])
        self.assertEqual(self.values(OTHER), [IP2])
        self.assertEqual(self.values("example.com"), [IP2])

    def test_non_editable_records_are_not_removed(self):
        self.record(NAME, "A", IP2, editable="0")
        code, text = self.run_ddns()
        self.assertEqual(code, 0)
        self.assertEqual(self.values(NAME), [IP1, IP2])
        self.assertIn("not editable", text)

    def test_multiple_names_are_managed_independently(self):
        self.record(OTHER, "A", IP2)
        self.run_ddns(names=(NAME, OTHER))
        self.assertEqual(self.values(NAME), [IP1])
        self.assertEqual(self.values(OTHER), [IP1])

    # ---------------------------------------------------------------- cname
    def test_cname_is_left_alone_by_default(self):
        self.record(NAME, "CNAME", "target.example.net.")
        code, text = self.run_ddns()
        self.assertEqual(code, 1)
        self.assertEqual(self.mutating_calls(), [])
        self.assertIn("CNAME", text)

    def test_cname_is_replaced_when_allowed(self):
        self.record(NAME, "CNAME", "target.example.net.")
        code, _ = self.run_ddns("--replace-cname")
        self.assertEqual(code, 0)
        self.assertEqual(self.values(NAME, "CNAME"), [])
        self.assertEqual(self.values(NAME), [IP1])

    def test_cname_is_restored_if_adding_the_a_record_fails(self):
        self.record(NAME, "CNAME", "target.example.net.")
        self.dh.fail["add"] = "boom"
        original = MockDreamHost._handle

        # fail only the A add; let the CNAME restore through
        def selective(handler, method):
            if method == "POST" and sum(c[0] == "add" for c in self.dh.calls) == 1:
                self.dh.fail.pop("add", None)
            return original(handler, method)

        with mock.patch.object(MockDreamHost, "_handle", selective):
            code, text = self.run_ddns("--replace-cname")
        self.assertEqual(code, 1)
        self.assertEqual(self.values(NAME, "CNAME"), ["target.example.net."], "the name must not be left empty")
        self.assertIn("restored CNAME", text)

    # ---------------------------------------------------------------- safety
    def test_dry_run_changes_nothing_but_says_what_it_would_do(self):
        self.record(NAME, "CNAME", "target.example.net.")
        self.record(OTHER, "A", IP2)
        code, text = self.run_ddns("--dry-run", "--replace-cname", names=(NAME, OTHER))
        self.assertEqual(code, 0)
        self.assertEqual(self.mutating_calls(), [])
        self.assertIn("[dry-run] would remove CNAME", text)
        self.assertIn(f"[dry-run] would add A {NAME} -> {IP1}", text)
        self.assertIn(f"[dry-run] would remove stale A {OTHER} -> {IP2}", text)

    def test_switching_from_dry_run_to_live_applies_immediately(self):
        self.run_ddns("--dry-run")
        self.assertEqual(self.values(NAME), [])
        self.clock += 60
        self.run_ddns()
        self.assertEqual(self.values(NAME), [IP1])

    def test_disagreeing_ip_services_change_nothing(self):
        self.set_ip(IP2, index=0)
        self.set_ip("93.184.216.99", index=1)
        code, text = self.run_ddns()
        self.assertEqual(code, 1)
        self.assertEqual(self.dh.calls, [])
        self.assertIn("no two ip services agree", text)

    def test_one_reachable_service_is_not_enough(self):
        self.set_ip(None, index=1)
        self.set_ip(None, index=2)
        self.assertEqual(self.run_ddns()[0], 1)
        self.assertEqual(self.dh.calls, [])

    def test_two_of_three_agreeing_is_enough(self):
        self.set_ip(None, index=2)
        self.assertEqual(self.run_ddns()[0], 0)
        self.assertEqual(self.values(NAME), [IP1])

    def test_private_or_bogus_addresses_are_never_published(self):
        for bad in ("192.168.1.10", "10.1.2.3", "100.64.1.1", "127.0.0.1", "not-an-ip"):
            self.set_ip(bad)
            self.assertEqual(self.run_ddns()[0], 1, bad)
            self.assertEqual(self.dh.calls, [], bad)

    def test_http_error_from_dreamhost_is_reported_without_leaking_the_key(self):
        self.dh.fail["list"] = "http500"
        code, text = self.run_ddns()
        self.assertEqual(code, 1)
        self.assertIn("HTTP 500", text)

    def test_missing_key_or_records_is_a_usage_error(self):
        with mock.patch.dict(os.environ, {"DREAMHOST_API_KEY": ""}):
            self.assertEqual(self.run_ddns()[0], 2)

    # ---------------------------------------------------------------- verify
    def test_change_is_verified_against_the_nameservers_and_timed(self):
        self.dns.table[NAME] = (IP1, 60)
        code, text = self.run_ddns("--verify-ns", "127.0.0.1", "--dns-port", str(self.dns.port))
        self.assertEqual(code, 0)
        self.assertIn(f"VERIFIED {NAME} -> {IP1} on all 1 nameservers", text)
        self.assertIn("TTL 60s", text)

    def test_unpropagated_change_keeps_being_checked_until_it_appears(self):
        argv = ("--verify-ns", "127.0.0.1", "--dns-port", str(self.dns.port))
        _, text = self.run_ddns(*argv)
        self.assertIn("waiting:", text)
        self.assertEqual(self.dh.calls.count(("list", None, None, None)), 1)
        self.clock += 120
        self.dns.table[NAME] = (IP1, 60)
        _, text = self.run_ddns(*argv)
        self.assertIn(f"VERIFIED {NAME} -> {IP1}", text)
        self.assertIn("120s after the change", text)
        self.assertEqual(self.dh.calls.count(("list", None, None, None)), 1, "verifying needs no API calls")

    # ---------------------------------------------------------------- environment
    def env_argv(self, *extra):
        argv = ["--state-dir", self.state_dir, "--api-url", f"http://127.0.0.1:{self.dh.server_port}"]
        for server in self.ips:
            argv += ["--ip-service", f"http://127.0.0.1:{server.server_port}/"]
        return argv + list(extra)

    def run_env(self, environ, *extra):
        out = io.StringIO()
        with mock.patch.dict(os.environ, environ), contextlib.redirect_stdout(out):
            code = ddns.main(self.env_argv(*extra))
        self.assertNotIn(KEY, out.getvalue())
        return code, out.getvalue()

    def test_records_can_come_from_the_environment(self):
        code, _ = self.run_env({"DREAMHOST_DDNS_RECORDS": f"{NAME}, {OTHER}"})
        self.assertEqual(code, 0)
        self.assertEqual(self.values(NAME), [IP1])
        self.assertEqual(self.values(OTHER), [IP1])

    def test_dry_run_and_cname_flags_can_come_from_the_environment(self):
        self.record(NAME, "CNAME", "target.example.net.")
        code, text = self.run_env({"DREAMHOST_DDNS_RECORDS": NAME, "DREAMHOST_DDNS_DRY_RUN": "1",
                                   "DREAMHOST_DDNS_REPLACE_CNAME": "yes"})
        self.assertEqual(code, 0)
        self.assertEqual(self.mutating_calls(), [])
        self.assertIn("[dry-run] would remove CNAME", text)

    def test_falsey_environment_flags_stay_off(self):
        self.record(NAME, "CNAME", "target.example.net.")
        code, _ = self.run_env({"DREAMHOST_DDNS_RECORDS": NAME, "DREAMHOST_DDNS_DRY_RUN": "0",
                                "DREAMHOST_DDNS_REPLACE_CNAME": "no"})
        self.assertEqual(code, 1, "a CNAME must be left alone unless replacing it is switched on")
        self.assertEqual(self.mutating_calls(), [])

    def test_command_line_records_win_over_the_environment(self):
        self.run_env({"DREAMHOST_DDNS_RECORDS": OTHER}, "--record", NAME)
        self.assertEqual(self.values(NAME), [IP1])
        self.assertEqual(self.values(OTHER), [])

    def test_environment_supplies_verify_servers_and_reconcile_hours(self):
        args = ddns.apply_env(ddns.argparse.Namespace(
            record=[], verify_ns=[], ip_service=None, dry_run=False, replace_cname=False, reconcile_hours=None),
            {"DREAMHOST_DDNS_VERIFY_NS": "ns1.example.net\nns2.example.net", "DREAMHOST_DDNS_RECONCILE_HOURS": "2",
             "DREAMHOST_DDNS_IP_SERVICES": "https://a.example https://b.example"})
        self.assertEqual(args.verify_ns, ["ns1.example.net", "ns2.example.net"])
        self.assertEqual(args.reconcile_hours, 2.0)
        self.assertEqual(args.ip_service, ["https://a.example", "https://b.example"])

    def test_version_flag(self):
        out = io.StringIO()
        with self.assertRaises(SystemExit) as ctx, contextlib.redirect_stdout(out):
            ddns.main(["--version"])
        self.assertEqual(ctx.exception.code, 0)
        self.assertIn(ddns.__version__, out.getvalue())

    # ---------------------------------------------------------------- api
    def test_html_answer_is_reported_in_one_line(self):
        for mode in ("html", "http500"):
            self.dh.fail["list"] = mode
            code, text = self.run_ddns()
            self.assertEqual(code, 1)
            self.assertNotIn("DOCTYPE", text)
            self.assertEqual(text.count("ERROR"), 1)
            self.clock += 4000

    def test_failed_write_task_is_a_failure_and_keeps_the_old_record(self):
        self.record(NAME, "A", IP2)
        self.dh.fail["add"] = "task"
        code, text = self.run_ddns()
        self.assertEqual(code, 1)
        self.assertIn("ended as failure", text)
        self.assertNotIn("remove", [c[0] for c in self.dh.calls])

    def slow_tasks(self):
        """Writes are accepted but their tasks never finish within the wait."""
        self.dh.task_status = "scheduled"
        clock = iter(range(0, 10**9, 60))
        patch = mock.patch.object(ddns.time, "monotonic", lambda: next(clock))
        patch.start()
        self.addCleanup(patch.stop)

    def test_unfinished_add_is_not_a_failure_and_removes_nothing_yet(self):
        self.record(NAME, "A", IP2)
        self.slow_tasks()
        code, text = self.run_ddns("--verify-ns", "127.0.0.1", "--dns-port", str(self.dns.port))
        self.assertEqual(code, 0)
        self.assertNotIn("ERROR", text)
        self.assertIn("still scheduled", text)
        self.assertIn(f"waiting: {NAME}", text)
        self.assertNotIn("remove", [c[0] for c in self.dh.calls])
        self.dh.calls.clear()
        self.clock += 300
        self.run_ddns()
        self.assertEqual(self.dh.calls, [], "must not resubmit while DreamHost is still working")
        self.clock += 600
        self.dh.task_status = "success"
        self.assertEqual(self.run_ddns()[0], 0)
        self.assertEqual(self.values(NAME), [IP1])

    def test_unfinished_cname_removal_is_not_restored_over(self):
        self.record(NAME, "CNAME", "target.example.net.")
        self.slow_tasks()
        code, text = self.run_ddns("--replace-cname")
        self.assertEqual(code, 0)
        self.assertEqual([c[0] for c in self.mutating_calls()], ["remove"])
        self.assertNotIn("restored", text)

    def test_apex_and_unknown_zone(self):
        self.assertEqual(self.run_ddns(names=(ZONE,))[0], 0)
        self.assertEqual(self.values(ZONE), [IP1])
        self.clock += 60
        code, text = self.run_ddns(names=("home.elsewhere.net",))
        self.assertEqual(code, 1)
        self.assertIn("no DNS zone", text)

    def test_rejected_key_is_reported(self):
        with mock.patch.dict(os.environ, {"DREAMHOST_API_KEY": "an-old-key"}):
            code, text = self.run_ddns()
        self.assertEqual(code, 1)
        self.assertIn("HTTP 401", text)


if __name__ == "__main__":
    unittest.main()
