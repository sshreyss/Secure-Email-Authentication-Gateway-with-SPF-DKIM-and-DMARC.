"""Run with: python -m unittest -v"""
import base64
import tempfile
import unittest

import check_auth
import dkim_sign
import dns_records

MSG = (b"From: A <a@example.com>\nTo: b@example.net\nSubject: Hi\nDate: Wed, 09 Dec 2026 10:00:00 +0000\n"
       b"Message-ID: <1@example.com>\n\nBody  text \n\n")


class SpfDmarcTests(unittest.TestCase):
    def test_spf(self):
        self.assertEqual(dns_records.build_spf(["1.2.3.4"], include=["_spf.x.com"], policy="fail"),
                         "v=spf1 ip4:1.2.3.4 include:_spf.x.com -all")

    def test_spf_lookup_limit(self):
        with self.assertRaises(ValueError):
            dns_records.build_spf(include=[f"d{i}.com" for i in range(11)])

    def test_dmarc(self):
        r = dns_records.build_dmarc("quarantine", ["r@example.com"], pct=25)
        self.assertIn("p=quarantine", r)
        self.assertIn("pct=25", r)


class DkimTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.mkdtemp()
        priv, pub = dns_records.generate_dkim_keypair(cls.dir, "t", 2048)
        with open(priv, "rb") as f:
            cls.priv = f.read()
        cls.pub = base64.b64decode(pub)

    def signed(self):
        return dkim_sign.sign(MSG, "example.com", "t", self.priv)

    def test_roundtrip(self):
        self.assertEqual(dkim_sign.verify(self.signed(), self.pub)[0], "pass")

    def test_body_tamper(self):
        self.assertEqual(dkim_sign.verify(self.signed().replace(b"Body", b"Evil"), self.pub)[0], "fail")

    def test_header_tamper(self):
        self.assertEqual(dkim_sign.verify(self.signed().replace(b"Subject: Hi", b"Subject: Yo"), self.pub)[0], "fail")

    def test_wrong_key(self):
        _, other = dns_records.generate_dkim_keypair(tempfile.mkdtemp(), "x", 2048)
        self.assertEqual(dkim_sign.verify(self.signed(), base64.b64decode(other))[0], "fail")


class AnalyzerTests(unittest.TestCase):
    def test_aligned_pass(self):
        with open("samples/pass.eml", "rb") as f:
            r = check_auth.analyse(f.read())
        self.assertEqual(r["dmarc"]["computed"], "pass")
        self.assertEqual(r["findings"], [])

    def test_spf_pass_but_unaligned_fails_dmarc(self):
        with open("samples/spoof.eml", "rb") as f:
            r = check_auth.analyse(f.read())
        self.assertEqual(r["spf"]["result"], "pass")
        self.assertFalse(r["spf"]["aligned"])
        self.assertEqual(r["dmarc"]["computed"], "fail")

    def test_org_domain(self):
        self.assertTrue(check_auth.aligned("mail.example.co.uk", "example.co.uk"))
        self.assertFalse(check_auth.aligned("example.com", "example.net"))


if __name__ == "__main__":
    unittest.main()
