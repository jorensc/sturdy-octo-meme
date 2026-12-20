import argparse
import csv
import json
import re
from collections import defaultdict
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
CONDITIONS = {
    "original": "samples.json",
    "obfuscated_v2": "obfuscated_v2.json",
    "comments_removed": "comments_removed.json",
}

CWE_BY_CATEGORY = {
    "pathtraver": 22,
    "sqli": 89,
    "xpathi": 643,
    "xxe": 611,
    "cmdi": 78,
    "deserialization": 502,
    "xss": 79,
    "weakrand": 330,
    "trustbound": 501,
    "hash": 328,
    "codeinj": 94,
    "securecookie": 614,
    "redirect": 601,
    "ldapi": 90,
}
CATEGORY_BY_CWE = {cwe: category for category, cwe in CWE_BY_CATEGORY.items()} | {327: "hash"}
CATEGORY_CODE = {"None": 0} | {
    category: code for code, category in enumerate(CWE_BY_CATEGORY, start=1)
}
BANDIT_CATEGORY = {
    "B608": "sqli",
    "B301": "deserialization", "B403": "deserialization", "B506": "deserialization",
    "B102": "codeinj", "B307": "codeinj",
    "B324": "hash",
    "B311": "weakrand",
    "B602": "cmdi", "B603": "cmdi", "B605": "cmdi", "B607": "cmdi",
    "B609": "cmdi", "B610": "cmdi", "B611": "cmdi",
    **{f"B{rule}": "xxe" for rule in range(313, 321)},
    "B701": "xss", "B308": "xss",
}
BANDIT_SEVERITY = {"LOW": 1, "MEDIUM": 2, "HIGH": 3}
SEMGREP_SEVERITY = {"INFO": 1, "WARNING": 2, "ERROR": 3}


def load_labels():
    sample_ids = {path.stem for path in (ROOT / "data" / "original").glob("*.py")}
    if not sample_ids:
        raise ValueError("No benchmark samples found in data/original/")
    labels = {}
    with (ROOT / "data" / "ground_truth_full.csv").open(newline="", encoding="utf-8") as file:
        for row in csv.reader(file):
            if row and row[0].strip() in sample_ids:
                cwe = row[3].strip()
                labels[row[0].strip()] = (
                    row[2].strip().lower() == "true",
                    row[1].strip(),
                    f"CWE-{cwe}" if cwe.isdigit() else cwe,
                )
    if missing := sample_ids - labels.keys():
        raise ValueError(f"Missing ground-truth labels for {len(missing)} samples")
    return labels


def load_findings(path, tool, labels):
    report = json.loads(path.read_text(encoding="utf-8"))
    if report.get("errors"):
        raise ValueError(f"{path}: scanner reported errors")
    bandit = tool == "bandit"
    scanned = report["metrics"] if bandit else report["paths"]["scanned"]
    scanned_ids = {Path(name).stem for name in scanned if name != "_totals"}
    if missing := labels.keys() - scanned_ids:
        raise ValueError(f"{path}: {len(missing)} of {len(labels)} samples were not scanned")

    findings = defaultdict(list)
    for item in report["results"]:
        if bandit:
            sample_id = Path(item["filename"]).stem
            rule = str(item.get("test_id") or "")
            categories = [BANDIT_CATEGORY[rule]] if rule in BANDIT_CATEGORY else []
            severity = str(item.get("issue_severity") or "").upper()
            rank = BANDIT_SEVERITY.get(severity, 0)
        else:
            sample_id = Path(item["path"]).stem
            rule = str(item.get("check_id") or "")
            extra = item.get("extra") or {}
            severity = str(extra.get("severity") or "").upper()
            rank = SEMGREP_SEVERITY.get(severity, 0)
            categories = []
            for value in (extra.get("metadata") or {}).get("cwe") or []:
                match = re.search(r"CWE-(\d+)", str(value), re.IGNORECASE)
                if match and (category := CATEGORY_BY_CWE.get(int(match[1]))):
                    categories.append(category)
        findings[sample_id].append((rule, categories, rank))
    return findings


def sample_rows(labels, findings, metadata):
    rows = []
    for sample_id, (expected, expected_category, expected_cwe) in sorted(labels.items()):
        all_findings = findings.get(sample_id, [])
        target_findings = [finding for finding in all_findings if finding[1]]
        categories = list(dict.fromkeys(category for _, choices, _ in target_findings for category in choices))
        category = categories[0] if categories else "None"
        cwe = f"CWE-{CWE_BY_CATEGORY[category]}" if categories else "None"
        flagged = bool(target_findings)
        correct = expected == flagged
        tp = expected and flagged
        category_correct = tp and expected_category in categories
        rows.append({
            **metadata,
            "sample_id": sample_id,
            "in_scope": int(expected_category in CWE_BY_CATEGORY),
            "expected_vuln": int(expected),
            "expected_category": expected_category,
            "expected_category_code": CATEGORY_CODE.get(expected_category, 99),
            "expected_cwe": expected_cwe,
            "flagged": int(flagged),
            "correct_flag": int(correct),
            "tp": int(tp),
            "fp": int(flagged and not expected),
            "tn": int(not flagged and not expected),
            "fn": int(expected and not flagged),
            "predicted_category": category,
            "predicted_category_code": CATEGORY_CODE[category],
            "predicted_categories": ";".join(categories),
            "predicted_cwe": cwe,
            "category_correct": int(category_correct),
            "cwe_correct": int(tp and cwe == expected_cwe),
            "strict_correct": int(correct and (not expected or category_correct)),
            "wrong_category_tp": int(tp and not category_correct),
            "target_finding_count": len(target_findings),
            "all_finding_count": len(all_findings),
            "severity_max": max((rank for _, _, rank in target_findings), default=0),
            "rule_ids": ";".join(sorted({rule for rule, _, _ in target_findings})),
        })
    return rows


def main():
    parser = argparse.ArgumentParser(description="Export one CSV per SAST tool and condition.")
    parser.add_argument("--results-dir", type=Path, default=ROOT / "results")
    args = parser.parse_args()

    try:
        labels = load_labels()
        for tool_code, tool in enumerate(("bandit", "semgrep")):
            for condition_code, (condition, filename) in enumerate(CONDITIONS.items()):
                path = args.results_dir / tool / filename
                findings = load_findings(path, tool, labels)
                rows = sample_rows(labels, findings, {
                    "tool": tool_code,
                    "tool_label": tool.capitalize(),
                    "condition": condition_code,
                    "condition_label": condition,
                })
                output = args.results_dir / f"sast_{tool}_{condition}.csv"
                with output.open("w", newline="", encoding="utf-8") as file:
                    writer = csv.DictWriter(file, list(rows[0]), lineterminator="\n")
                    writer.writeheader()
                    writer.writerows(rows)
                print(f"{output}: {len(rows)} rows")
    except (OSError, ValueError, KeyError) as exc:
        parser.exit(1, f"error: {exc}\n")


if __name__ == "__main__":
    main()
