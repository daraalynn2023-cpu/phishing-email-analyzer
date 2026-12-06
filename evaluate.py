"""Evaluate the illustrative synthetic samples; save CSV and JSON results."""

import csv
import json
import platform
from datetime import datetime, timezone
from pathlib import Path
from analyzer import analyze_file


def main():
    root = Path(__file__).resolve().parent
    cases = json.loads((root / "samples" / "labels.json").read_text(encoding="utf-8"))
    rows = []
    counts = {"TP": 0, "TN": 0, "FP": 0, "FN": 0}
    for case in cases:
        result = analyze_file(root / "samples" / case["file"])
        actual = case["label"] == "phishing"
        predicted = result["flagged"]
        outcome = ("TP" if actual else "FP") if predicted else ("FN" if actual else "TN")
        counts[outcome] += 1
        rows.append({"file": case["file"], "label": case["label"], "score": result["score"],
                     "risk": result["risk"], "outcome": outcome,
                     "rules": ", ".join(item["rule"] for item in result["findings"])})
    tp, tn, fp, fn = (counts[key] for key in ("TP", "TN", "FP", "FN"))
    summary = {
        "evaluated_at_utc": datetime.now(timezone.utc).isoformat(),
        "python": platform.python_version(), "platform": platform.system(),
        "sample_count": len(rows), "threshold": 3, "confusion_matrix": counts,
        "accuracy": (tp + tn) / len(rows),
        "precision": tp / (tp + fp) if tp + fp else 0,
        "recall": tp / (tp + fn) if tp + fn else 0,
        "limitation": "12 hand-authored synthetic examples, designed alongside the rules; not an independent benchmark.",
    }
    output = root / "results"
    output.mkdir(exist_ok=True)
    with (output / "evaluation.csv").open("w", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    (output / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
