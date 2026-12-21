import unittest

from mcp_cti_tools.tools import iocs

TEXT = """The actor used hxxps://update-check[.]evil-cdn[.]com/a/b.php?id=3 and
talked to 185.220.101[.]45 (10.0.0.300 also shows up, which is not an IP).
MD5 44d88612fea8a8f36de82e1278abb02f
SHA256 E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855
Exploits CVE-2024-3400 and cve-2023-4966. Ransom to 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa
or bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4. Attachments: invoice.pdf, loader.exe.
"""


class TestRefang(unittest.TestCase):
    def test_common_forms(self):
        self.assertEqual(iocs.refang("hxxp://a[.]b[.]com"), "http://a.b.com")
        self.assertEqual(iocs.refang("HXXPS[://]x(.)io"), "https://x.io")
        self.assertEqual(iocs.refang("example [dot] org"), "example.org")
        self.assertEqual(iocs.refang("1.2.3{.}4"), "1.2.3.4")

    def test_defang_keeps_path(self):
        self.assertEqual(
            iocs.defang("https://evil.com/download/app.exe"),
            "hxxps[://]evil[.]com/download/app.exe",
        )
        self.assertEqual(iocs.defang("8.8.8.8"), "8[.]8[.]8[.]8")

    def test_round_trip(self):
        url = "http://sub.domain.net/x"
        self.assertEqual(iocs.refang(iocs.defang(url)), url)


class TestExtract(unittest.TestCase):
    def setUp(self):
        self.out = iocs.extract(TEXT)

    def test_urls(self):
        self.assertEqual(self.out["urls"], ["https://update-check.evil-cdn.com/a/b.php?id=3"])

    def test_ipv4_checks_octets(self):
        self.assertEqual(self.out["ipv4"], ["185.220.101.45"])

    def test_ip_at_end_of_sentence(self):
        self.assertEqual(iocs.extract("C2 was 91.92.240.17.")["ipv4"], ["91.92.240.17"])
        self.assertEqual(iocs.extract("build 1.2.3.4.5")["ipv4"], [])

    def test_domains_skip_file_names(self):
        self.assertEqual(self.out["domains"], ["update-check.evil-cdn.com"])

    def test_hashes_lowercased(self):
        self.assertEqual(self.out["md5"], ["44d88612fea8a8f36de82e1278abb02f"])
        self.assertEqual(len(self.out["sha256"]), 1)
        self.assertTrue(self.out["sha256"][0].islower())
        self.assertEqual(self.out["sha1"], [])

    def test_long_hash_not_split(self):
        # A SHA256 must not also come out as MD5 or SHA1 pieces.
        out = iocs.extract("a" * 64)
        self.assertEqual((out["md5"], out["sha1"], out["sha256"]), ([], [], ["a" * 64]))

    def test_cves_uppercased(self):
        self.assertEqual(self.out["cves"], ["CVE-2024-3400", "CVE-2023-4966"])

    def test_btc_with_checksum(self):
        self.assertEqual(
            self.out["btc"],
            ["1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"],
        )
        # Same shape, broken checksum: dropped.
        self.assertEqual(iocs.extract("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb")["btc"], [])
        self.assertEqual(iocs.extract("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5")["btc"], [])

    def test_taproot_address(self):
        addr = "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0"
        self.assertEqual(iocs.extract(addr)["btc"], [addr])

    def test_filter_types(self):
        self.assertEqual(list(iocs.extract(TEXT, types=["cves"])), ["cves"])

    def test_empty_type_filter(self):
        self.assertEqual(iocs.run({"text": TEXT, "types": []}), {"total": 0})

    def test_no_refang(self):
        self.assertEqual(iocs.extract("hxxp://evil[.]com", do_refang=False)["urls"], [])


class TestRun(unittest.TestCase):
    def test_defanged_output_and_total(self):
        out = iocs.run({"text": TEXT, "defang_output": True})
        self.assertEqual(out["ipv4"], ["185[.]220[.]101[.]45"])
        self.assertTrue(out["urls"][0].startswith("hxxps[://]"))
        self.assertEqual(out["total"], 9)


if __name__ == "__main__":
    unittest.main()
