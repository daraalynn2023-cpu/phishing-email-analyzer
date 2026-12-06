# Phishing Email Analyzer

A small, offline Python project that checks a saved email for common phishing warning signs. It explains each matched rule and adds its points to a risk score. It is an educational prototype: a LOW result does **not** mean an email is safe, and a flagged result is not proof of phishing.

## Requirements

- Python 3.10 or newer. No third-party packages, API keys, internet connection, or database are needed to run it.
- A terminal opened in this project folder. All commands below assume this folder is the current directory.
- The sample emails are fictional classroom examples. Attachment bytes are inert text. Do not open the example links; the analyzer does not open them either.

## Quick start on Windows

1. Extract the ZIP, then open the `phishing-email-analyzer` folder.
2. Click the File Explorer address bar, type `powershell`, and press Enter.
3. Check Python, then analyze a sample:

```powershell
py --version
py analyzer.py samples/01_account_warning.eml
py analyzer.py samples/07_meeting.eml
```

If `py` is unavailable but `python --version` works, replace `py` with `python`. If neither command works, install Python 3 from https://www.python.org/downloads/ and reopen PowerShell. Choose an installation option that makes Python available from the terminal if offered.

Run the tests and evaluation:

```powershell
py -m unittest discover -s tests -v
py evaluate.py
```

Show structured output or analyze your own saved file:

```powershell
py analyzer.py samples/03_disguised_link.eml --json
py analyzer.py "C:/path/to/message.eml"
```

Do not upload private emails to the public repository. A plain `.txt` file is accepted; include `From:`, `Subject:`, an optional `Reply-To:`, a blank line, then the body to exercise header rules.

## macOS and Linux

Use the same commands with `python3` in place of `py`:

```sh
python3 analyzer.py samples/01_account_warning.eml
python3 -m unittest discover -s tests -v
python3 evaluate.py
```

## Rules and scoring

Each category adds points once per email, even if it appears repeatedly. The subject and readable body are checked for English phrases. MIME attachment names are checked separately; attachment bodies are skipped.

| Indicator | Points |
| --- | ---: |
| Urgent wording, such as “urgent” or “act now” | 2 |
| Credential/account request phrase, such as “enter your password” | 3 |
| Account threat or legal-action phrase | 2 |
| Prize/reward phrase | 2 |
| From and Reply-To have different domains | 2 |
| HTTP link | 1 |
| Recognized URL shortener | 2 |
| IP address used as a URL hostname | 2 |
| HTML URL label and destination have different hostnames | 3 |
| Executable, script, or macro-enabled attachment suffix | 3 |

Scores 0–2 are LOW, 3–5 are ELEVATED, and 6 or more are HIGH. ELEVATED and HIGH are flagged for human review. Weights and thresholds are project design choices, not calibrated probabilities or an industry standard. Domain comparisons use exact hostnames, not registrable-domain logic.

## How it works

`analyzer.py` reads at most 2 MiB plus one byte to enforce a size limit. Python's `email` parser separates the headers and MIME parts. `HTMLParser` collects text and links without displaying the HTML. Regular expressions match wording, `urllib.parse` extracts hostnames, and `ipaddress` recognizes IP hosts. A dictionary prevents duplicate category scores. The CLI prints the score and explanations or JSON.

The program uses no network client, never resolves destinations, and does not download or execute attachments. It reads attachment filenames only. Its console output escapes terminal control characters. It does not authenticate the sender, check SPF/DKIM/DMARC, inspect linked sites, or determine whether a domain is malicious.

## Project files

| File or folder | Purpose |
| --- | --- |
| `analyzer.py` | Email parsing, rules, scoring, command-line interface |
| `evaluate.py` | Labeled-sample evaluation; regenerates CSV and summary JSON |
| `tests/test_analyzer.py` | Automated behavior and edge-case checks |
| `samples/` | 12 synthetic emails and a label/scenario manifest |
| `results/evaluation.csv` | Per-sample scores, matched rules, and outcomes |
| `results/summary.json` | Confusion matrix, metrics, runtime, execution timestamp |
| `results/test_run.txt` | Recorded automated test output |
| `results/demo_output.txt` | Captured output from actual sample runs |
| `requirements.txt` | Documents that no third-party dependencies are required |

## Evaluation limits

The sample set contains six synthetic phishing scenarios and six legitimate scenarios. Labels are scenario intentions, not labels from an external research dataset. The examples were created alongside the rules and are not an independent test set. The French credential request and the negated security advice intentionally demonstrate a missed detection and a false alarm. Scores on this small set do not estimate real-world protection.

The separate unit tests check program behavior; their pass count is not a detection-accuracy measure. Review `results/summary.json` for measured sample metrics and `results/evaluation.csv` for individual outcomes.

## References

- CISA, “Avoid Phishing Scams with Three Simple Tips”: https://www.cisa.gov/sites/default/files/2024-09/Secure-Our-World-Phishing-Tip-Sheet.pdf
- Python documentation, “email.parser”: https://docs.python.org/3/library/email.parser.html
- FBI, “Spoofing and Phishing”: https://www.fbi.gov/how-we-can-help-you/common-frauds-and-scams/spoofing-and-phishing
