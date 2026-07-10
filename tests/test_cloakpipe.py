import json
import subprocess
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from cloakpipe import cloak, uncloak, scan  # noqa: E402


class TestScan(unittest.TestCase):
    def kinds(self, text):
        return [f["kind"] for f in scan(text)]

    def test_aws_key(self):
        self.assertIn("AWS_KEY", self.kinds("id AKIAIOSFODNN7EXAMPLE done"))

    def test_github_token(self):
        self.assertIn("GITHUB_TOKEN",
                      self.kinds("ghp_" + "a1B2" * 10))

    def test_openai_key(self):
        self.assertIn("OPENAI_KEY", self.kinds("sk-proj-Ab3dEf6hIj9kLm2nOp5q"))

    def test_slack_token(self):
        self.assertIn("SLACK_TOKEN", self.kinds("xoxb-1234567890-abcdefghij"))

    def test_email(self):
        self.assertIn("EMAIL", self.kinds("mail me at duc@example.io please"))

    def test_jwt(self):
        jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NSJ9.abcDEF123abcDEF123"
        self.assertIn("JWT", self.kinds("token " + jwt))

    def test_private_key_block(self):
        pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIB\n-----END RSA PRIVATE KEY-----"
        found = scan(pem)
        self.assertEqual([f["kind"] for f in found], ["PRIVATE_KEY"])

    def test_password_assignment_captures_value_only(self):
        found = scan("password = 'hunter22x'")
        self.assertEqual(found[0]["kind"], "PASSWORD_ASSIGNMENT")
        self.assertEqual(found[0]["value"], "hunter22x")

    def test_url_credentials(self):
        found = scan("postgres://admin:s3cretpw@db.host:5432/app")
        self.assertTrue(any(f["kind"] == "URL_CREDENTIALS" and
                            f["value"] == "admin:s3cretpw" for f in found))

    def test_credit_card_luhn(self):
        self.assertIn("CREDIT_CARD", self.kinds("card 4111 1111 1111 1111"))
        self.assertNotIn("CREDIT_CARD", self.kinds("card 4111 1111 1111 1112"))

    def test_ipv4_skips_loopback(self):
        self.assertIn("IPV4", self.kinds("server at 10.42.7.19"))
        self.assertNotIn("IPV4", self.kinds("bind to 127.0.0.1"))

    def test_plain_prose_is_clean(self):
        self.assertEqual(scan("Refactor the parser and add unit tests."), [])

    def test_bare_sha1_not_flagged(self):
        self.assertEqual(
            scan("commit da39a3ee5e6b4b0d3255bfef95601890afd80709"), [])


class TestCloakUncloak(unittest.TestCase):
    def test_round_trip(self):
        text = ("Deploy with AKIAIOSFODNN7EXAMPLE, notify ops@corp.io, "
                "db at 10.0.3.7.")
        redacted, mapping = cloak(text)
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", redacted)
        self.assertNotIn("ops@corp.io", redacted)
        self.assertNotIn("10.0.3.7", redacted)
        self.assertEqual(uncloak(redacted, mapping), text)

    def test_repeated_value_gets_one_placeholder(self):
        redacted, mapping = cloak("a@b.io wrote to a@b.io")
        self.assertEqual(len(mapping), 1)
        placeholder = next(iter(mapping))
        self.assertEqual(redacted.count(placeholder), 2)

    def test_extra_patterns(self):
        redacted, mapping = cloak("ticket JIRA-4521 is open",
                                  extra_patterns={"TICKET": r"JIRA-\d+"})
        self.assertNotIn("JIRA-4521", redacted)
        self.assertIn("⟦TICKET_1⟧", redacted)
        self.assertEqual(uncloak(redacted, mapping), "ticket JIRA-4521 is open")

    def test_uncloak_ignores_unknown_placeholder(self):
        self.assertEqual(uncloak("keep ⟦NOPE_9⟧ as-is", {}),
                         "keep ⟦NOPE_9⟧ as-is")

    def test_llm_reply_referencing_placeholder_restores(self):
        redacted, mapping = cloak("rotate key AKIAIOSFODNN7EXAMPLE now")
        reply = f"Done — {list(mapping)[0]} has been rotated."
        self.assertIn("AKIAIOSFODNN7EXAMPLE", uncloak(reply, mapping))


class TestCLI(unittest.TestCase):
    def test_redact_then_restore(self):
        import tempfile
        src = Path(__file__).resolve().parent.parent / "cloakpipe.py"
        with tempfile.TemporaryDirectory() as tmp:
            mapping = str(Path(tmp) / "map.json")
            text = "key sk-proj-Ab3dEf6hIj9kLm2nOp5q end"
            red = subprocess.run(
                [sys.executable, str(src), "redact", "-m", mapping],
                input=text, capture_output=True, text=True, check=True).stdout
            self.assertNotIn("sk-proj-", red)
            self.assertTrue(json.loads(Path(mapping).read_text()))
            back = subprocess.run(
                [sys.executable, str(src), "restore", "-m", mapping],
                input=red, capture_output=True, text=True, check=True).stdout
            self.assertEqual(back, text)


if __name__ == "__main__":
    unittest.main()
