import unittest

from mcp_cti_tools.tools import phia


class TestPercent(unittest.TestCase):
    def test_bands(self):
        cases = {0: "remote chance", 15: "highly unlikely", 30: "unlikely",
                 45: "realistic possibility", 70: "likely", 85: "highly likely", 100: "almost certain"}
        for p, term in cases.items():
            self.assertEqual(phia.percent_to_term(p)["term"], term, p)

    def test_spanish_labels(self):
        self.assertEqual(phia.percent_to_term(85, lang="es")["term"], "muy probable")

    def test_edges_included(self):
        self.assertEqual(phia.percent_to_term(55)["term"], "likely")
        self.assertEqual(phia.percent_to_term(75)["term"], "likely")

    def test_gap_picks_closest(self):
        out = phia.percent_to_term(78)
        self.assertTrue(out["in_gap"])
        self.assertEqual(out["term"], "highly likely")
        self.assertEqual(out["candidates"], ["likely", "highly likely"])

    def test_tie_leans_to_fifty(self):
        self.assertEqual(phia.percent_to_term(52.5)["term"], "realistic possibility")
        self.assertEqual(phia.percent_to_term(7.5)["term"], "highly unlikely")

    def test_out_of_range(self):
        with self.assertRaises(ValueError):
            phia.percent_to_term(101)


class TestTerm(unittest.TestCase):
    def test_case_insensitive(self):
        self.assertEqual(phia.term_to_range("Highly Likely")["range"], "80-90 %")

    def test_spanish_input_without_accents(self):
        self.assertEqual(phia.term_to_range("posibilidad realista")["term"], "realistic possibility")
        self.assertEqual(phia.term_to_range("CASI SEGURO", lang="es")["term"], "casi seguro")

    def test_synonym(self):
        self.assertEqual(phia.term_to_range("very likely")["term"], "highly likely")

    def test_unknown(self):
        with self.assertRaises(ValueError):
            phia.term_to_range("maybe")


class TestRun(unittest.TestCase):
    def test_exactly_one(self):
        with self.assertRaises(ValueError):
            phia.run({})
        with self.assertRaises(ValueError):
            phia.run({"percent": 50, "term": "likely"})

    def test_term_returns_scale(self):
        self.assertEqual(len(phia.run({"term": "almost certain"})["scale"]), 7)


if __name__ == "__main__":
    unittest.main()
