import io
import json
import unittest
import urllib.error
from unittest import mock

from mcp_cti_tools.tools import checkhost

PING_RESULT = {
    "es1.node.check-host.net": [[["OK", 0.044, "203.0.113.10"], ["OK", 0.041], ["OK", 0.043], ["OK", 0.042]]],
    "de4.node.check-host.net": [[["TIMEOUT", 3.0], ["TIMEOUT", 3.0], ["TIMEOUT", 3.0], ["TIMEOUT", 3.0]]],
    "de1.node.check-host.net": [[["OK", 0.03, "203.0.113.10"], ["TIMEOUT", 3.0], ["OK", 0.03], ["OK", 0.03]]],
    "us2.node.check-host.net": None,
    "ru1.node.check-host.net": [None],
}

NODES = {
    "nodes": {
        "es1.node.check-host.net": {"location": ["es", "Spain", "Barcelona"]},
        "de1.node.check-host.net": {"location": ["de", "Germany", "Nuremberg"]},
        "de4.node.check-host.net": {"location": ["de", "Germany", "Frankfurt"]},
        "us2.node.check-host.net": {"location": ["us", "USA", "Dallas"]},
    }
}


class FakeResponse(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.close()


def fake_urlopen(answers, calls):
    def _urlopen(req, timeout=None, context=None):
        url = req.full_url
        calls.append(url)
        for suffix, value in answers.items():
            if url.endswith(suffix):
                if isinstance(value, Exception):
                    raise value
                return FakeResponse(json.dumps(value).encode())
        raise AssertionError("unexpected URL: " + url)
    return _urlopen


class TestClassify(unittest.TestCase):
    def test_http(self):
        self.assertEqual(checkhost.classify([[1, 0.13, "OK", "200", "203.0.113.1"]]), ("ok", "HTTP 200"))
        self.assertEqual(checkhost.classify([[0, 1.2, "Connection timed out", None, None]]),
                         ("fail", "Connection timed out"))

    def test_tcp(self):
        self.assertEqual(checkhost.classify([{"time": 0.031, "address": "203.0.113.1"}])[0], "ok")
        self.assertEqual(checkhost.classify([{"error": "Connection refused"}]), ("fail", "Connection refused"))

    def test_dns(self):
        self.assertEqual(checkhost.classify([{"A": ["203.0.113.1"], "AAAA": [], "TTL": 60}])[0], "ok")
        self.assertEqual(checkhost.classify([{"A": [], "AAAA": [], "TTL": None}])[0], "fail")

    def test_partial_ping_counts_as_ok(self):
        self.assertEqual(checkhost.classify(PING_RESULT["de1.node.check-host.net"]), ("ok", "3/4 pings OK"))

    def test_pending_and_unresolved(self):
        self.assertEqual(checkhost.classify(None)[0], "pending")
        self.assertEqual(checkhost.classify([None])[0], "fail")

    def test_empty_http_answer(self):
        self.assertEqual(checkhost.classify([[]]), ("fail", "empty answer"))


class TestNormalizeId(unittest.TestCase):
    def test_link(self):
        self.assertEqual(checkhost.normalize_id("https://check-host.net/check-report/1a2b3c4dk9"), "1a2b3c4dk9")

    def test_rejects_paths_and_other_hosts(self):
        for bad in ("../nodes", "abc/def", "https://other-site.com/x", "",
                    "https://evil-check-host.net/check-report/abcd1234",
                    "https://other.test/check-host.net/check-report/abcd1234",
                    "https://check-host.net/check-report/abcd1234/extra"):
            with self.assertRaises(ValueError):
                checkhost.normalize_id(bad)


class TestRun(unittest.TestCase):
    def test_per_country_summary(self):
        calls = []
        fake = fake_urlopen({"/check-result/1a2b3c4dk9": PING_RESULT, "/nodes/hosts": NODES}, calls)
        with mock.patch("urllib.request.urlopen", fake):
            out = checkhost.run({"id": "1a2b3c4dk9"})
        self.assertEqual(out["totals"], {"ok": 2, "fail": 2, "pending": 1})
        self.assertEqual((out["countries"]["DE"]["ok"], out["countries"]["DE"]["fail"]), (1, 1))
        self.assertEqual(out["countries"]["ES"]["nodes"][0]["city"], "Barcelona")
        # ru1 is not in the node list: country taken from the hostname prefix
        self.assertEqual(out["countries"]["RU"]["fail"], 1)
        self.assertTrue(all(u.startswith("https://check-host.net/") for u in calls))

    def test_without_node_list(self):
        calls = []
        fake = fake_urlopen({"/check-result/abcd1234": {"fr2.node.check-host.net": [[1, 0.2, "OK", "301", "x"]]}}, calls)
        with mock.patch("urllib.request.urlopen", fake):
            out = checkhost.run({"id": "abcd1234", "use_node_list": False})
        self.assertEqual(list(out["countries"]), ["FR"])
        self.assertEqual(len(calls), 1)

    def test_node_list_down_does_not_break(self):
        fake = fake_urlopen({
            "/check-result/abcd1234": {"es1.node.check-host.net": [[1, 0.2, "OK", "200", "x"]]},
            "/nodes/hosts": urllib.error.URLError("timeout"),
        }, [])
        with mock.patch("urllib.request.urlopen", fake):
            self.assertEqual(checkhost.run({"id": "abcd1234"})["totals"]["ok"], 1)

    def test_malformed_node_list_uses_hostname(self):
        for nodes in ([], {"nodes": []}, {"nodes": None}):
            fake = fake_urlopen({"/check-result/abcd1234": PING_RESULT, "/nodes/hosts": nodes}, [])
            with mock.patch("urllib.request.urlopen", fake):
                self.assertEqual(checkhost.run({"id": "abcd1234"})["totals"]["pending"], 1)

    def test_expired_id(self):
        with mock.patch("urllib.request.urlopen", fake_urlopen({"/check-result/abcd1234": {}}, [])):
            with self.assertRaises(RuntimeError):
                checkhost.run({"id": "abcd1234"})

    def test_http_error(self):
        err = urllib.error.HTTPError("u", 404, "Not Found", {}, None)
        with mock.patch("urllib.request.urlopen", fake_urlopen({"/check-result/abcd1234": err}, [])):
            with self.assertRaisesRegex(RuntimeError, "404"):
                checkhost.run({"id": "abcd1234"})


if __name__ == "__main__":
    unittest.main()
