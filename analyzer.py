"""Offline educational phishing indicator checker. Python 3.10+, stdlib only."""

import argparse
import ipaddress
import json
import re
import sys
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urlsplit

MAX_BYTES = 2 * 1024 * 1024
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "is.gd", "ow.ly"}
RISKY_SUFFIXES = {".exe", ".scr", ".bat", ".cmd", ".js", ".vbs", ".ps1", ".docm", ".xlsm"}
TEXT_RULES = [
    ("urgency", 2, r"\b(urgent|immediately|act now|within 24 hours)\b", "Urgent wording asks the reader to act quickly."),
    ("credentials", 3, r"\b(enter your password|confirm your password|verify your account|social security number|credit card number)\b", "The message contains a request-like phrase about accounts or sensitive information."),
    ("threat", 2, r"\b(account (?:will be )?(?:suspended|closed|locked)|lose access|legal action)\b", "The message threatens loss of access or another consequence."),
    ("reward", 2, r"\b(you have won|claim your prize|free gift card|lottery winner)\b", "The message uses reward or prize language."),
]


class HTMLText(HTMLParser):
    """Read text and hrefs without rendering HTML or executing scripts."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.text = []
        self.links = []
        self.anchor = None

    def handle_starttag(self, tag, attrs):
        if tag.lower() == "a":
            self.anchor = [dict(attrs).get("href", ""), []]

    def handle_data(self, data):
        self.text.append(data)
        if self.anchor is not None:
            self.anchor[1].append(data)

    def handle_endtag(self, tag):
        if tag.lower() == "a" and self.anchor is not None:
            self.links.append((self.anchor[0], "".join(self.anchor[1])))
            self.anchor = None


def hostname(url):
    """Return a normalized hostname; malformed URLs produce an empty string."""
    try:
        return (urlsplit(url).hostname or "").lower().rstrip(".")
    except ValueError:
        return ""


def address_domain(header):
    address = parseaddr(str(header or ""))[1]
    return address.rsplit("@", 1)[1].lower() if "@" in address else ""


def analyze_bytes(data):
    """Return an explainable score. The score is a heuristic, not a probability."""
    if not data.strip():
        raise ValueError("The email file is empty.")
    if len(data) > MAX_BYTES:
        raise ValueError("The email exceeds the 2 MiB size limit.")
    message = BytesParser(policy=policy.default).parsebytes(data)
    body_parts, links, attachments = [], [], []
    parts = [message]
    while parts:
        part = parts.pop()
        filename = part.get_filename()
        if filename:
            attachments.append(filename)
        # Never analyze attachment bodies, write them to disk, or run them.
        if filename or part.get_content_disposition() == "attachment":
            continue
        if part.is_multipart():
            parts.extend(reversed(list(part.iter_parts())))
            continue
        if part.get_content_type() not in {"text/plain", "text/html"}:
            continue
        try:
            content = part.get_content()
        except (LookupError, UnicodeError, ValueError):
            content = (part.get_payload(decode=True) or b"").decode("utf-8", errors="replace")
        if not isinstance(content, str):
            continue
        if part.get_content_type() == "text/html":
            parser = HTMLText()
            parser.feed(content)
            body_parts.append(" ".join(parser.text))
            links.extend(parser.links)
        else:
            body_parts.append(content)

    text = str(message.get("Subject", "")) + "\n" + "\n".join(body_parts)
    urls = set(re.findall(r"https?://[^\s<>\"']+", text, re.I))
    urls.update(href for href, _ in links if href.lower().startswith(("http://", "https://")))
    findings = {}

    def flag(rule, points, explanation):
        # A repeated indicator contributes points only once per category.
        findings.setdefault(rule, {"rule": rule, "points": points, "explanation": explanation})

    for rule, points, pattern, explanation in TEXT_RULES:
        if re.search(pattern, text, re.I):
            flag(rule, points, explanation)
    sender = address_domain(message.get("From"))
    reply = address_domain(message.get("Reply-To"))
    if sender and reply and sender != reply:
        flag("reply_mismatch", 2, "From and Reply-To use different domains; legitimate services can also do this.")
    for url in urls:
        host = hostname(url)
        if url.lower().startswith("http://"):
            flag("http_link", 1, "An HTTP link lacks HTTPS transport encryption; HTTPS alone does not establish trust.")
        if host in SHORTENERS:
            flag("short_link", 2, "A recognized URL shortener hides the final destination.")
        try:
            ipaddress.ip_address(host)
        except ValueError:
            pass
        else:
            flag("ip_link", 2, "A link uses an IP address instead of a named host.")
    for href, label in links:
        displayed = label.strip()
        shown_host = hostname(displayed) if displayed.lower().startswith(("http://", "https://")) else ""
        target_host = hostname(href)
        if shown_host and target_host and shown_host != target_host:
            flag("link_mismatch", 3, "A displayed URL points to a different hostname in the HTML link.")
    if any(Path(name).suffix.lower() in RISKY_SUFFIXES for name in attachments):
        flag("risky_attachment", 3, "An attachment filename has an executable, script, or macro-enabled suffix.")
    score = sum(item["points"] for item in findings.values())
    risk = "HIGH" if score >= 6 else "ELEVATED" if score >= 3 else "LOW"
    return {
        "subject": str(message.get("Subject", "(no subject)")),
        "score": score, "risk": risk, "flagged": score >= 3,
        "findings": list(findings.values()), "url_count": len(urls),
        "attachment_names": attachments,
        "notice": "Warning signs only. LOW does not mean safe. No links were opened; no attachments were executed.",
    }


def analyze_file(path):
    # Limit the read itself instead of reading an arbitrarily large file first.
    with Path(path).open("rb") as stream:
        return analyze_bytes(stream.read(MAX_BYTES + 1))


def format_result(result):
    lines = ["PHISHING EMAIL ANALYZER", f"Subject: {result['subject']}",
             f"Risk: {result['risk']} | Score: {result['score']}",
             f"Flagged for review: {'YES' if result['flagged'] else 'NO'}", "Findings:"]
    lines.extend(f"  +{item['points']} [{item['rule']}] {item['explanation']}" for item in result["findings"])
    if not result["findings"]:
        lines.append("  No configured indicators matched.")
    lines.append(result["notice"])
    # Escape terminal controls supplied by an untrusted email.
    return "\n".join(lines).encode("unicode_escape").decode("ascii").replace("\\n", "\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("email", type=Path, help="Local .eml or .txt file containing an email")
    parser.add_argument("--json", action="store_true", help="Print structured JSON")
    args = parser.parse_args()
    try:
        result = analyze_file(args.email)
    except (OSError, ValueError, RecursionError) as exc:
        print(f"Cannot analyze email: {ascii(str(exc))}", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2, ensure_ascii=True) if args.json else format_result(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
