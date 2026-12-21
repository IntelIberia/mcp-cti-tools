import unittest

from mcp_cti_tools.tools import snowflake


class TestSnowflake(unittest.TestCase):
    def test_discord_docs_example(self):
        out = snowflake.convert("175928847299117063", "discord")
        self.assertEqual(out["utc"], "2016-04-30T11:18:25.796Z")
        self.assertEqual(out["epoch_ms"], 1462015105796)
        self.assertEqual((out["worker"], out["process"], out["increment"]), (1, 0, 7))

    def test_twitter(self):
        id_ = (1000 << 22) | (3 << 17) | (5 << 12) | 42
        out = snowflake.convert(id_, "x")
        self.assertEqual(out["platform"], "twitter")
        self.assertEqual(out["utc"], "2010-11-04T01:42:55.657Z")
        self.assertEqual((out["datacenter"], out["worker"], out["sequence"]), (3, 5, 42))

    def test_pre_snowflake_id_warns(self):
        self.assertIn("warnings", snowflake.convert("20", "twitter"))

    def test_future_date_warns(self):
        out = snowflake.convert("175928847299117063", "discord", now_ms=0)
        self.assertTrue(any("future" in w for w in out["warnings"]))

    def test_errors(self):
        with self.assertRaises(ValueError):
            snowflake.convert("12abc")
        with self.assertRaises(ValueError):
            snowflake.convert("1", "telegram")
        with self.assertRaises(ValueError):
            snowflake.convert(str(2 ** 64))


if __name__ == "__main__":
    unittest.main()
