"""Measure how accurately the analyser separates phishing from legitimate email.

Put emails (.eml or .txt) in:
    dataset/phishing/      emails you KNOW are phishing/spoofed
    dataset/legitimate/    emails you KNOW are genuine

Then run:
    python evaluate.py                 offline (fast, repeatable; header + body checks only)
    python evaluate.py --online        also uses IP lookups and live DNS
    python evaluate.py --threshold 40  change the score that counts as "phishing"

Writes results/results.csv (one row per email) and results/results.md (tables for your report).
"""

import argparse
import csv
import sys
import time
from datetime import datetime
from pathlib import Path

from analyser import analyse

LABELS = ("phishing", "legitimate")
EXTENSIONS = {".eml", ".txt"}


def load_dataset(root):
    items = []
    for label in LABELS:
        folder = root / label
        if not folder.is_dir():
            continue
        for path in sorted(folder.rglob("*")):
            if path.is_file() and path.suffix.lower() in EXTENSIONS:
                items.append((path, label))
    return items


def metrics(rows, threshold):
    tp = sum(1 for r in rows if r["label"] == "phishing" and r["score"] >= threshold)
    fn = sum(1 for r in rows if r["label"] == "phishing" and r["score"] < threshold)
    fp = sum(1 for r in rows if r["label"] == "legitimate" and r["score"] >= threshold)
    tn = sum(1 for r in rows if r["label"] == "legitimate" and r["score"] < threshold)
    total = tp + tn + fp + fn

    def ratio(a, b):
        return a / b if b else 0.0

    precision, recall = ratio(tp, tp + fp), ratio(tp, tp + fn)
    return {
        "threshold": threshold, "tp": tp, "fn": fn, "fp": fp, "tn": tn, "total": total,
        "accuracy": ratio(tp + tn, total), "precision": precision, "recall": recall,
        "f1": ratio(2 * precision * recall, precision + recall),
        "false_positive_rate": ratio(fp, fp + tn),
    }


def pct(x):
    return f"{x * 100:.1f}%"


def write_markdown(path, rows, main, extra, online, elapsed):
    phish = [r["score"] for r in rows if r["label"] == "phishing"]
    legit = [r["score"] for r in rows if r["label"] == "legitimate"]
    avg = lambda xs: sum(xs) / len(xs) if xs else 0  # noqa: E731

    lines = [
        "# Evaluation results",
        "",
        f"- Date: {datetime.now():%Y-%m-%d %H:%M}",
        f"- Emails tested: **{len(rows)}** ({len(phish)} phishing, {len(legit)} legitimate)",
        f"- Mode: {'online (IP lookup + live DNS)' if online else 'offline (headers + body only)'}",
        f"- Decision rule: score >= **{main['threshold']}** is classed as phishing",
        f"- Average analysis time: {elapsed / max(len(rows), 1) * 1000:.0f} ms per email",
        "",
        "## Confusion matrix",
        "",
        "| | Predicted phishing | Predicted legitimate |",
        "|---|---|---|",
        f"| **Actually phishing** | {main['tp']} (TP) | {main['fn']} (FN) |",
        f"| **Actually legitimate** | {main['fp']} (FP) | {main['tn']} (TN) |",
        "",
        "## Metrics",
        "",
        "| Metric | Value | Meaning |",
        "|---|---|---|",
        f"| Accuracy | {pct(main['accuracy'])} | Share of all emails classified correctly |",
        f"| Precision | {pct(main['precision'])} | Of emails flagged as phishing, how many really were |",
        f"| Recall (detection rate) | {pct(main['recall'])} | Of real phishing emails, how many were caught |",
        f"| F1 score | {pct(main['f1'])} | Balance of precision and recall |",
        f"| False positive rate | {pct(main['false_positive_rate'])} | Genuine emails wrongly flagged |",
        "",
        "## Effect of the threshold",
        "",
        "| Threshold | Accuracy | Precision | Recall | F1 | False positive rate |",
        "|---|---|---|---|---|---|",
    ]
    for m in extra:
        lines.append(f"| {m['threshold']} | {pct(m['accuracy'])} | {pct(m['precision'])} | "
                     f"{pct(m['recall'])} | {pct(m['f1'])} | {pct(m['false_positive_rate'])} |")
    lines += [
        "",
        "## Score distribution",
        "",
        "| Group | Average score | Lowest | Highest |",
        "|---|---|---|---|",
        f"| Phishing | {avg(phish):.1f} | {min(phish, default=0)} | {max(phish, default=0)} |",
        f"| Legitimate | {avg(legit):.1f} | {min(legit, default=0)} | {max(legit, default=0)} |",
        "",
        "## Misclassified emails",
        "",
    ]
    wrong = [r for r in rows if (r["score"] >= main["threshold"]) != (r["label"] == "phishing")]
    if not wrong:
        lines.append("None. Every email was classified correctly.")
    else:
        lines += ["| File | Actual | Score | Main findings |", "|---|---|---|---|"]
        for r in wrong:
            lines.append(f"| {r['file']} | {r['label']} | {r['score']} | {r['findings'] or '-'} |")

    counts = {}
    for r in rows:
        if r["label"] == "phishing":
            for title in filter(None, r["findings"].split("; ")):
                counts[title] = counts.get(title, 0) + 1
    if counts:
        lines += ["", "## Most common red flags in phishing emails", "", "| Finding | Emails |", "|---|---|"]
        for title, n in sorted(counts.items(), key=lambda kv: -kv[1])[:12]:
            lines.append(f"| {title} | {n} of {len(phish)} |")

    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("dataset", nargs="?", default="dataset", help="folder with phishing/ and legitimate/")
    ap.add_argument("--threshold", type=int, default=50, help="score at or above which = phishing (default 50)")
    ap.add_argument("--online", action="store_true", help="enable IP lookups and live DNS checks")
    ap.add_argument("--out", default="results", help="output folder (default results/)")
    args = ap.parse_args(argv)

    items = load_dataset(Path(args.dataset))
    if not items:
        print(f"No emails found. Put .eml/.txt files in {args.dataset}/phishing and {args.dataset}/legitimate.")
        return 1

    rows, start = [], time.perf_counter()
    for i, (path, label) in enumerate(items, 1):
        try:
            result = analyse(path.read_bytes(), do_ip_lookup=args.online, do_dns=args.online)
            risk = result["risk"]
            rows.append({
                "file": str(path.relative_to(args.dataset)), "label": label, "score": risk["score"],
                "verdict": risk["verdict"],
                "findings": "; ".join(f["title"] for f in risk["findings"] if f["severity"] != "low"),
                "subject": result["parsed"]["subject"] or "",
            })
        except Exception as exc:  # one broken file shouldn't stop the evaluation
            print(f"  ! could not analyse {path}: {exc}", file=sys.stderr)
        print(f"\r  analysed {i}/{len(items)}", end="", flush=True)
    elapsed = time.perf_counter() - start
    print()

    out = Path(args.out)
    out.mkdir(exist_ok=True)
    with open(out / "results.csv", "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=["file", "label", "score", "verdict", "findings", "subject"])
        writer.writeheader()
        writer.writerows(rows)

    main_m = metrics(rows, args.threshold)
    sweep = [metrics(rows, t) for t in sorted({20, 30, 40, 50, 60, 70, args.threshold})]
    write_markdown(out / "results.md", rows, main_m, sweep, args.online, elapsed)

    print(f"Emails: {main_m['total']}   threshold: {args.threshold}")
    print(f"Accuracy {pct(main_m['accuracy'])} | Precision {pct(main_m['precision'])} | "
          f"Recall {pct(main_m['recall'])} | F1 {pct(main_m['f1'])} | "
          f"False positives {pct(main_m['false_positive_rate'])}")
    print(f"TP {main_m['tp']}  FN {main_m['fn']}  FP {main_m['fp']}  TN {main_m['tn']}")
    print(f"Saved {out / 'results.csv'} and {out / 'results.md'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
