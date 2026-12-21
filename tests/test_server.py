"""Full stdio sessions: feed JSON-RPC lines in, look at what comes out."""

import io
import json
import unittest
from unittest import mock

from mcp_cti_tools.server import PROTOCOL_VERSION, Server, serve


def session(*messages):
    """Run the server over the given messages and return the decoded responses."""
    lines = [m if isinstance(m, str) else json.dumps(m) for m in messages]
    stdin = io.StringIO("\n".join(lines) + "\n")
    stdout = io.StringIO()
    serve(stdin, stdout, Server())
    return [json.loads(l) for l in stdout.getvalue().splitlines()]


INIT = {
    "jsonrpc": "2.0", "id": 1, "method": "initialize",
    "params": {"protocolVersion": "2025-06-18", "capabilities": {},
               "clientInfo": {"name": "test-client", "version": "0.0.1"}},
}
INITIALIZED = {"jsonrpc": "2.0", "method": "notifications/initialized"}


def call(id_, name, arguments):
    return {"jsonrpc": "2.0", "id": id_, "method": "tools/call",
            "params": {"name": name, "arguments": arguments}}


def init_with(version):
    msg = json.loads(json.dumps(INIT))
    msg["params"]["protocolVersion"] = version
    return msg


class TestLifecycle(unittest.TestCase):
    def test_initialize_requires_client_fields(self):
        for field in ("protocolVersion", "capabilities", "clientInfo"):
            message = init_with(PROTOCOL_VERSION)
            message["params"].pop(field)
            self.assertEqual(session(message)[0]["error"]["code"], -32602)

    def test_initialize_and_notification(self):
        responses = session(INIT, INITIALIZED, {"jsonrpc": "2.0", "id": 2, "method": "ping"})
        # The notification gets no response.
        self.assertEqual([r["id"] for r in responses], [1, 2])
        result = responses[0]["result"]
        self.assertEqual(result["protocolVersion"], PROTOCOL_VERSION)
        self.assertEqual(result["serverInfo"]["name"], "mcp-cti-tools")
        self.assertIn("tools", result["capabilities"])
        self.assertEqual(responses[1]["result"], {})

    def test_older_version_is_kept(self):
        self.assertEqual(session(init_with("2025-03-26"))[0]["result"]["protocolVersion"], "2025-03-26")

    def test_unknown_version_gets_ours(self):
        self.assertEqual(session(init_with("1999-01-01"))[0]["result"]["protocolVersion"], PROTOCOL_VERSION)

    def test_blank_lines_ignored(self):
        self.assertEqual(len(session("", INIT, "   ")), 1)


class TestTools(unittest.TestCase):
    def test_list(self):
        r = session(INIT, INITIALIZED, {"jsonrpc": "2.0", "id": 2, "method": "tools/list"})[1]
        tools = {t["name"]: t for t in r["result"]["tools"]}
        self.assertEqual(set(tools), {"extract_iocs", "snowflake_to_date", "phia_probability", "check_checkhost"})
        for t in tools.values():
            self.assertEqual(t["inputSchema"]["type"], "object")
            self.assertTrue(t["description"])

    def test_call_extract_iocs(self):
        r = session(INIT, INITIALIZED, call(2, "extract_iocs", {"text": "C2 at 45.9.148[.]108 and CVE-2024-3400"}))[1]
        result = r["result"]
        self.assertFalse(result["isError"])
        self.assertEqual(result["structuredContent"]["ipv4"], ["45.9.148.108"])
        self.assertEqual(json.loads(result["content"][0]["text"])["cves"], ["CVE-2024-3400"])

    def test_call_snowflake(self):
        r = session(INIT, call(2, "snowflake_to_date", {"id": "175928847299117063", "platform": "discord"}))[1]
        self.assertEqual(r["result"]["structuredContent"]["utc"], "2016-04-30T11:18:25.796Z")

    def test_call_phia_spanish(self):
        r = session(INIT, call(2, "phia_probability", {"percent": 85, "lang": "es"}))[1]
        self.assertEqual(r["result"]["structuredContent"]["term"], "muy probable")

    def test_call_checkhost_with_mocked_http(self):
        data = {"es1.node.check-host.net": [[1, 0.1, "OK", "200", "203.0.113.5"]]}
        with mock.patch("mcp_cti_tools.tools.checkhost.get_json", side_effect=[data, {"nodes": {}}]):
            r = session(INIT, call(2, "check_checkhost", {"id": "abcd1234"}))[1]
        self.assertEqual(r["result"]["structuredContent"]["totals"]["ok"], 1)

    def test_tool_failure_is_iserror(self):
        r = session(INIT, call(2, "phia_probability", {"term": "maybe"}))[1]
        self.assertTrue(r["result"]["isError"])
        self.assertIn("unknown term", r["result"]["content"][0]["text"])

    def test_unknown_tool(self):
        self.assertEqual(session(INIT, call(2, "rm_rf", {}))[1]["error"]["code"], -32602)

    def test_invalid_arguments(self):
        r = session(INIT, call(2, "extract_iocs", {"text": 5, "other": 1}))[1]
        self.assertEqual(r["error"]["code"], -32602)
        self.assertEqual(len(r["error"]["data"]["errors"]), 2)

    def test_percent_out_of_range(self):
        r = session(INIT, call(2, "phia_probability", {"percent": 150}))[1]
        self.assertEqual(r["error"]["code"], -32602)


class TestJsonRpcErrors(unittest.TestCase):
    def test_broken_json(self):
        r = session("{this is not json")[0]
        self.assertEqual(r["error"]["code"], -32700)
        self.assertIsNone(r["id"])

    def test_unknown_method(self):
        r = session({"jsonrpc": "2.0", "id": "a", "method": "resources/list"})[0]
        self.assertEqual((r["error"]["code"], r["id"]), (-32601, "a"))

    def test_missing_jsonrpc(self):
        r = session({"id": 3, "method": "ping"})[0]
        self.assertEqual((r["error"]["code"], r["id"]), (-32600, 3))

    def test_batch_rejected(self):
        r = session([{"jsonrpc": "2.0", "id": 1, "method": "ping"}])[0]
        self.assertEqual(r["error"]["code"], -32600)

    def test_params_not_object(self):
        r = session({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": [1]})[0]
        self.assertEqual(r["error"]["code"], -32602)

    def test_falsey_params_are_not_silently_accepted(self):
        for params in ([], False, 0, "", None):
            with self.subTest(params=params):
                r = session({"jsonrpc": "2.0", "id": 1, "method": "ping", "params": params})[0]
                self.assertEqual(r["error"]["code"], -32602)

    def test_invalid_tool_names_and_arguments(self):
        for name in ([], {}, 1, None):
            with self.subTest(name=name):
                self.assertEqual(session(call(1, name, {}))[0]["error"]["code"], -32602)
        for args in ([], False, 0, "", None):
            with self.subTest(args=args):
                self.assertEqual(session(call(1, "phia_probability", args))[0]["error"]["code"], -32602)

    def test_invalid_ids(self):
        for id_ in (None, True, [], {}, 1.5):
            with self.subTest(id=id_):
                r = session({"jsonrpc": "2.0", "id": id_, "method": "ping"})[0]
                self.assertEqual((r["error"]["code"], r["id"]), (-32600, None))

    def test_missing_method_is_invalid(self):
        self.assertEqual(session({"jsonrpc": "2.0", "id": 1})[0]["error"]["code"], -32600)
        self.assertEqual(session({"jsonrpc": "2.0", "id": 1, "result": {}}), [])

    def test_non_json_numbers(self):
        for value in ("NaN", "Infinity", "-Infinity"):
            r = session('{"jsonrpc":"2.0","id":1,"method":"ping","params":{"x":%s}}' % value)[0]
            self.assertEqual(r["error"]["code"], -32700)

    def test_notifications_never_get_a_response(self):
        self.assertEqual(session({"jsonrpc": "2.0", "method": "unknown"},
                                 {"jsonrpc": "2.0", "method": "ping", "params": None}), [])

    def test_tool_text_stays_on_one_wire_line(self):
        stdout = io.StringIO()
        serve(io.StringIO(json.dumps(call(7, "extract_iocs", {"text": "C2 8.8.8.8\nnext line"})) + "\n"), stdout)
        self.assertEqual(len(stdout.getvalue().splitlines()), 1)
        response = json.loads(stdout.getvalue())
        self.assertIn("\n", response["result"]["content"][0]["text"])

    def test_session_survives_errors(self):
        responses = session("garbage", {"jsonrpc": "2.0", "id": 9, "method": "ping"})
        self.assertEqual(responses[1]["result"], {})


if __name__ == "__main__":
    unittest.main()
