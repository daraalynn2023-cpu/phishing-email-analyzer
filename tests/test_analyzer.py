import json
import subprocess
import sys
import tempfile
import unittest
from email.message import EmailMessage
from pathlib import Path
from unittest.mock import patch

from analyzer import MAX_BYTES, analyze_bytes, analyze_file, format_result


def email(body, **headers):
    msg = EmailMessage()
    msg["From"] = headers.pop("From", "person@example.org")
    msg["Subject"] = headers.pop("Subject", "Message")
    for name, value in headers.items():
        msg[name] = value
    msg.set_content(body)
    return msg.as_bytes()


class AnalyzerTests(unittest.TestCase):
    def test_benign(self):
        self.assertFalse(analyze_bytes(email("See you at the meeting."))["flagged"])

    def test_credentials_and_urgency(self):
        result = analyze_bytes(email("Urgent: enter your password immediately."))
        self.assertEqual(result["score"], 5)
        self.assertTrue(result["flagged"])

    def test_repeated_words_count_once(self):
        self.assertEqual(analyze_bytes(email("urgent urgent immediately"))["score"], 2)

    def test_threshold_boundary(self):
        self.assertFalse(analyze_bytes(email("Urgent meeting."))["flagged"])
        self.assertTrue(analyze_bytes(email("Enter your password."))["flagged"])

    def test_reply_domain_comparison(self):
        self.assertEqual(analyze_bytes(email("Hello", **{"Reply-To": "p@other.example"}))["score"], 2)
        self.assertEqual(analyze_bytes(email("Hello", **{"Reply-To": "p@EXAMPLE.ORG"}))["score"], 0)

    def test_ip_and_http(self):
        self.assertEqual(analyze_bytes(email("Visit http://192.0.2.10/login"))["score"], 3)

    def test_ipv6(self):
        self.assertEqual(analyze_bytes(email("Visit http://[2001:db8::1]/"))["score"], 3)

    def test_shortener(self):
        self.assertEqual(analyze_bytes(email("See https://BIT.LY/demo"))["score"], 2)

    def test_html_link_mismatch(self):
        msg = EmailMessage()
        msg.set_content('<a href="https://other.example/login">https://bank.example/login</a>', subtype="html")
        result = analyze_bytes(msg.as_bytes())
        self.assertIn("link_mismatch", [x["rule"] for x in result["findings"]])

    def test_attachment_is_not_executed(self):
        msg = EmailMessage()
        msg.set_content("Please see the attachment.")
        msg.add_attachment(b"inert example", maintype="application", subtype="octet-stream", filename="invoice.pdf.exe")
        self.assertEqual(analyze_bytes(msg.as_bytes())["score"], 3)

    def test_attachment_body_not_scanned(self):
        msg = EmailMessage()
        msg.set_content("Hello")
        msg.add_attachment(b"urgent enter your password", maintype="text", subtype="plain", filename="notes.txt")
        self.assertEqual(analyze_bytes(msg.as_bytes())["score"], 0)

    def test_nested_email_attachment_not_scanned(self):
        nested = EmailMessage()
        nested.set_content("Urgent: enter your password immediately.")
        outer = EmailMessage()
        outer.set_content("Here is the requested file.")
        outer.add_attachment(nested, filename="forwarded.eml")
        self.assertEqual(analyze_bytes(outer.as_bytes())["score"], 0)

    def test_no_network_access(self):
        with patch("socket.socket", side_effect=AssertionError("Unexpected network access")):
            analyze_bytes(email("http://192.0.2.10/ enter your password"))

    def test_empty_and_size_limit(self):
        for data in (b"", b"   ", b"a" * (MAX_BYTES + 1)):
            with self.subTest(size=len(data)), self.assertRaises(ValueError):
                analyze_bytes(data)

    def test_headerless_text_and_malformed_url(self):
        self.assertEqual(analyze_bytes(b"Hello there")["score"], 0)
        self.assertEqual(analyze_bytes(email("http://[broken"))["score"], 1)

    def test_unknown_charset(self):
        data = b'Content-Type: text/plain; charset="unknown-charset"\n\nUrgent: enter your password.'
        self.assertTrue(analyze_bytes(data)["flagged"])

    def test_encoded_subject(self):
        self.assertTrue(analyze_bytes(email("Hello", Subject="Urgent: verify your account"))["flagged"])

    def test_quoted_advice_false_positive_documented(self):
        # Known limitation: phrase matching does not understand negation.
        self.assertTrue(analyze_bytes(email("Urgent reminder: never enter your password from email."))["flagged"])

    def test_french_phishing_missed_documented(self):
        # Known limitation: the current text rules are English-only.
        self.assertFalse(analyze_bytes(email("Saisissez votre mot de passe sur https://compte.example/login"))["flagged"])

    def test_terminal_controls_escaped(self):
        rendered = format_result(analyze_bytes(b"Subject: \x1b[31mHello\n\nHi"))
        self.assertNotIn("\x1b", rendered)

    def test_cli_json_and_missing_file(self):
        script = Path(__file__).resolve().parents[1] / "analyzer.py"
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "message.eml"
            path.write_bytes(email("Hello"))
            result = subprocess.run([sys.executable, str(script), str(path), "--json"], capture_output=True, text=True)
            self.assertEqual(result.returncode, 0)
            self.assertEqual(json.loads(result.stdout)["risk"], "LOW")
            missing = subprocess.run([sys.executable, str(script), str(path) + ".missing"], capture_output=True, text=True)
            self.assertEqual(missing.returncode, 2)
            self.assertIn("Cannot analyze", missing.stderr)


if __name__ == "__main__":
    unittest.main()
