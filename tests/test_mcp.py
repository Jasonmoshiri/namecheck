import io
import json
import tempfile
import unittest
from pathlib import Path

from fakes import FakeNet
from test_check import world

from namecheck import cli, mcp
from namecheck.check import Checker
from namecheck.net import Store


def rpc(mid, method, params=None):
    m = {"jsonrpc": "2.0", "id": mid, "method": method}
    if params is not None:
        m["params"] = params
    return m


class Protocol(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        net = world()
        self.server = mcp.Server(Checker(net=net, store=Store(net, Path(self.tmp.name)), retry_wait=0), out=io.StringIO())

    def tearDown(self):
        self.tmp.cleanup()

    def init(self, version="2025-06-18"):
        return self.server.handle(rpc(1, "initialize", {"protocolVersion": version, "capabilities": {}, "clientInfo": {"name": "t", "version": "0"}}))

    def call(self, name, args):
        return self.server.handle(rpc(9, "tools/call", {"name": name, "arguments": args}))

    def test_version_negotiation(self):
        self.assertEqual(self.init("2025-06-18")["result"]["protocolVersion"], "2025-06-18")
        self.assertEqual(self.init("2024-11-05")["result"]["protocolVersion"], "2024-11-05")
        self.assertEqual(self.init("1999-01-01")["result"]["protocolVersion"], mcp.VERSIONS[0])
        r = self.init()["result"]
        self.assertEqual(r["serverInfo"]["name"], "namecheck")
        self.assertIn("tools", r["capabilities"])
        self.assertIn("unknown", r["instructions"])

    def test_tools_list_follows_the_version(self):
        self.init("2025-06-18")
        tools = self.server.handle(rpc(2, "tools/list"))["result"]["tools"]
        self.assertEqual([t["name"] for t in tools], ["check_domains", "check_name", "tld_info"])
        self.assertIn("outputSchema", tools[0])
        self.assertTrue(all(t["annotations"]["readOnlyHint"] for t in tools))
        self.init("2024-11-05")
        old = self.server.handle(rpc(3, "tools/list"))["result"]["tools"]
        self.assertNotIn("outputSchema", old[0])

    def test_check_domains(self):
        self.init()
        r = self.call("check_domains", {"domains": ["taken.com", "nobody.com", "www.taken.com", "x.crypto"]})["result"]
        self.assertNotIn("isError", r)
        results = r["structuredContent"]["results"]
        self.assertEqual([x["status"] for x in results], ["registered", "unregistered", "registered", "invalid"])
        self.assertEqual(results[2]["domain"], "taken.com")
        text = r["content"][0]["text"]
        self.assertIn("taken.com: REGISTERED", text)
        self.assertIn("1 unregistered, 2 registered", text)

    def test_old_clients_get_json_text_instead_of_structured_content(self):
        self.init("2025-03-26")
        r = self.call("check_domains", {"domains": ["taken.com"]})["result"]
        self.assertNotIn("structuredContent", r)
        self.assertEqual(json.loads(r["content"][1]["text"])["results"][0]["status"], "registered")

    def test_check_name_and_forgiving_arguments(self):
        self.init()
        r = self.call("check_name", {"name": "taken", "tlds": "com, io"})["result"]
        self.assertEqual([x["domain"] for x in r["structuredContent"]["results"]], ["taken.com", "taken.io"])
        r = self.call("check_domains", {"domains": "taken.com nobody.com"})["result"]
        self.assertEqual(len(r["structuredContent"]["results"]), 2)

    def test_tld_info(self):
        self.init()
        r = self.call("tld_info", {"tld": "io"})["result"]
        self.assertEqual(r["structuredContent"]["whois_server"], "whois.io.example")

    def test_bad_arguments_are_tool_errors_the_model_can_read(self):
        self.init()
        for name, args in [("check_domains", {}), ("check_domains", {"domains": []}), ("check_domains", {"domains": ["a.com"] * 51}),
                           ("check_name", {"name": " "}), ("tld_info", {"tld": 3})]:
            with self.subTest(name, args=args):
                r = self.call(name, args)["result"]
                self.assertTrue(r["isError"])
                self.assertTrue(r["content"][0]["text"])

    def test_protocol_errors(self):
        self.assertEqual(self.call("nope", {})["error"]["code"], -32602)
        self.assertEqual(self.server.handle(rpc(4, "bogus"))["error"]["code"], -32601)
        self.assertEqual(self.server.handle({"id": 5, "method": "ping"})["error"]["code"], -32600)
        self.assertIsNone(self.server.handle({"jsonrpc": "2.0", "method": "notifications/initialized"}))
        self.assertEqual(self.server.handle(rpc(6, "ping"))["result"], {})

    def test_no_registry_data(self):
        net = FakeNet(down={"https://data.iana.org/rdap/dns.json"})
        server = mcp.Server(Checker(net=net, store=Store(net, Path(self.tmp.name) / "empty"), retry_wait=0), out=io.StringIO())
        server.handle(rpc(1, "initialize", {"protocolVersion": "2025-06-18"}))
        r = server.handle(rpc(2, "tools/call", {"name": "check_domains", "arguments": {"domains": ["a.com"]}}))["result"]
        self.assertTrue(r["isError"])


class Stdio(unittest.TestCase):
    def test_a_whole_session_over_stdio(self):
        with tempfile.TemporaryDirectory() as tmp:
            net = world()
            lines = [
                rpc(1, "initialize", {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "0"}}),
                {"jsonrpc": "2.0", "method": "notifications/initialized"},
                rpc(2, "tools/call", {"name": "check_domains", "arguments": {"domains": ["taken.com"]}}),
                rpc(3, "ping"),
                [rpc(4, "ping"), rpc(5, "tools/list")],
            ]
            inp = io.StringIO("\n".join(json.dumps(m) for m in lines) + "\nnot json\n")
            out = io.StringIO()
            mcp.Server(Checker(net=net, store=Store(net, Path(tmp)), retry_wait=0), out=out, inp=inp).serve()
        replies = [json.loads(l) for l in out.getvalue().splitlines()]
        singles = {r["id"]: r for r in replies if isinstance(r, dict)}
        self.assertEqual(set(singles), {1, 2, 3, None})
        self.assertEqual(singles[None]["error"]["code"], -32700)
        self.assertEqual(singles[2]["result"]["structuredContent"]["results"][0]["status"], "registered")
        batch = next(r for r in replies if isinstance(r, list))
        self.assertEqual([r["id"] for r in batch], [4, 5])
        # stdout carries protocol messages only
        self.assertTrue(all(l.startswith(("{", "[")) for l in out.getvalue().splitlines()))


class Cli(unittest.TestCase):
    def test_table_and_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            net = world()
            original = cli.Checker
            cli.Checker = lambda: Checker(net=net, store=Store(net, Path(tmp)), retry_wait=0)
            try:
                for argv, want in [(["taken.com", "nobody.com"], "unregistered"), (["name", "taken", "--tlds", "com,io"], "taken.io"),
                                   (["check", "--json", "x.crypto"], '"invalid"'), (["tld", "io"], "whois.io.example")]:
                    with self.subTest(argv):
                        buf = io.StringIO()
                        with _stdout(buf):
                            self.assertEqual(cli.main(argv), 0)
                        self.assertIn(want, buf.getvalue())
            finally:
                cli.Checker = original

    def test_config_snippets(self):
        buf = io.StringIO()
        with _stdout(buf):
            cli.main(["config", "claude"])
        self.assertEqual(buf.getvalue().strip(), "claude mcp add namecheck -- namecheck serve")


class _stdout:
    def __init__(self, buf):
        self.buf = buf

    def __enter__(self):
        import sys

        self.old, sys.stdout = sys.stdout, self.buf

    def __exit__(self, *a):
        import sys

        sys.stdout = self.old


if __name__ == "__main__":
    unittest.main()
