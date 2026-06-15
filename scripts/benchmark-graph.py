#!/usr/bin/env python3
"""benchmark-graph.py -- produce benchmark visualizations from analysis output.

Generates:
  1. ASCII bar charts (terminal-friendly, no external dependencies)
  2. CSV data files for external plotting (gnuplot, matplotlib, etc.)

Usage:
  ./scripts/benchmark-graph.py
  ./scripts/benchmark-graph.py --csv-out /tmp/benchmark.csv
"""

import argparse
import csv
import json
import os
import subprocess
import sys


def run_semgrep_scan(rules_dir, kernel_dir, timeout=120):
    """Run semgrep rules and return finding counts per family."""
    families = ["logical-engines", "predictive-oracles", "concurrent-proxies"]
    family_target = {
        "logical-engines": "net/netfilter",
        "predictive-oracles": "kernel/bpf",
        "concurrent-proxies": "io_uring",
    }
    counts = {}
    for fam in families:
        rule_path = os.path.join(rules_dir, "semgrep", fam)
        target = os.path.join(kernel_dir, family_target.get(fam, ""))
        if not os.path.isdir(rule_path) or not os.path.isdir(target):
            continue
        try:
            result = subprocess.run(
                ["semgrep", "scan", "--json", "--config", rule_path, target],
                capture_output=True, text=True, timeout=timeout,
            )
            if result.returncode in (0, 1):  # 1 = findings found
                data = json.loads(result.stdout)
                counts[fam] = len(data.get("results", []))
            else:
                counts[fam] = -1  # error
        except (subprocess.TimeoutExpired, json.JSONDecodeError):
            counts[fam] = -2  # timeout / parse error
    return counts


def _parse_weggli_patterns(fpath):
    """Extract weggli patterns from a .wg doc file.

    Returns a list of (label, pattern) tuples. Patterns are found by:
    1. Lines containing 'weggli 'PATTERN'' usage commands
    2. Bare C function-call patterns on non-comment lines
    """
    label = os.path.basename(fpath).replace(".wg", "")
    patterns = []
    with open(fpath) as f:
        lines = f.readlines()

    for line in lines:
        stripped = line.strip()
        pat = None

        # Match: #   weggli 'PATTERN' path/... or weggli 'PATTERN' path/
        if "weggli " in stripped and ("'" in stripped):
            idx = stripped.index("weggli ") + len("weggli ")
            rest = stripped[idx:]
            if rest.startswith("'"):
                end = rest.find("'", 1)
                if end > 0:
                    pat = rest[1:end]
            elif rest.startswith('"'):
                end = rest.find('"', 1)
                if end > 0:
                    pat = rest[1:end]

        # Fallback: bare C expression on non-comment line
        if pat is None and stripped and not stripped.startswith("#"):
            # Skip README.md lines, blank/comment-only files
            if "Usage" in stripped or "Find" in stripped:
                continue
            # It could be a bare pattern like 'scalar32_min_max_and(_, _)'
            if stripped.startswith("weggli "):
                continue  # already tried above
            # Try extracting single-token function-like patterns
            if "_" in stripped or "(" in stripped:
                pat = stripped

        if pat is not None:
            patterns.append((label, pat))

    return patterns if patterns else [(label, None)]


TARGET_MAP = {
    "logical-engines": "net/netfilter/",
    "predictive-oracles": "kernel/bpf/",
    "concurrent-proxies": "io_uring/",
}


def run_weggli_scan(rules_dir, kernel_dir, timeout=120):
    """Run weggli patterns and return finding counts."""
    rule_path = os.path.join(rules_dir, "weggli")
    if not os.path.isdir(rule_path):
        return {}
    counts = {}
    try:
        for root, dirs, files in os.walk(rule_path):
            for fname in sorted(files):
                if not fname.endswith(".wg") or fname == "README.md":
                    continue
                fpath = os.path.join(root, fname)
                family = os.path.basename(os.path.dirname(fpath))
                search_subdir = TARGET_MAP.get(family)
                if search_subdir:
                    search_path = os.path.join(kernel_dir, search_subdir)
                    if not os.path.isdir(search_path):
                        search_path = kernel_dir
                else:
                    search_path = kernel_dir
                variants = _parse_weggli_patterns(fpath)
                for label, pattern in variants:
                    if pattern is None:
                        continue
                    try:
                        result = subprocess.run(
                            ["weggli", pattern, search_path],
                            capture_output=True, text=True, timeout=timeout,
                        )
                        match_lines = [l for l in result.stdout.splitlines()
                                       if l.startswith("/")]
                        cnt = len(match_lines)
                        where = search_subdir.strip("/") if search_subdir else kernel_dir
                        pat_short = pattern[:40].replace("\n", " ")
                        key = f"{label}: {pat_short} ({where})"
                        counts[key] = cnt
                    except subprocess.TimeoutExpired:
                        where = search_subdir.strip("/") if search_subdir else kernel_dir
                        pat_short = pattern[:40].replace("\n", " ")
                        counts[f"{label}: {pat_short} ({where})"] = -2
    except FileNotFoundError:
        pass
    return counts


def run_classifier_validation(dataset_path, timeout=300):
    """Run the classifier on the dataset (source-file mode) and return accuracy."""
    try:
        script = os.path.join(os.path.dirname(__file__), "..",
                              "validation", "run_validation.py")
        # Use --csv-text for speed (avoids repeated source file reads)
        result = subprocess.run(
            [sys.executable, script, "--dataset", dataset_path, "--csv-text"],
            capture_output=True, text=True, timeout=timeout,
        )
        for line in result.stdout.splitlines():
            if line.startswith("Accuracy:"):
                parts = line.split()
                correct, total = parts[1].split("/")
                total = total.split()[0]
                return int(correct), int(total)
    except (subprocess.TimeoutExpired, FileNotFoundError, ValueError):
        pass
    return 0, 0


def ascii_bar(label, value, max_val, width=40):
    """Render a single ASCII bar."""
    bar_len = int((value / max_val) * width) if max_val > 0 else 0
    bar = "█" * bar_len + "░" * (width - bar_len)
    return f"{label:30s} |{bar}| {value:>4d}"


def main():
    parser = argparse.ArgumentParser(description="Generate benchmark graphs")
    parser.add_argument("--csv-out", help="Output CSV file path")
    parser.add_argument("--skip-semgrep", action="store_true",
                        help="Skip semgrep scan (use cached data)")
    parser.add_argument("--skip-weggli", action="store_true",
                        help="Skip weggli scan")
    parser.add_argument("--skip-validation", action="store_true",
                        help="Skip classifier validation")
    parser.add_argument("--timeout", type=int, default=120,
                        help="Timeout per scan in seconds")
    args = parser.parse_args()

    repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
    rules_dir = os.path.join(repo_root, "rules")
    kernel_dir = os.path.join(repo_root, "cross-kernel", "linux-kernel")
    dataset_path = os.path.join(repo_root, "validation", "dataset.csv")

    results = {}
    timeout = args.timeout

    print("=" * 60)
    print("  Vulnerability Research Framework -- Benchmark")
    print("=" * 60)

    # 1. Semgrep findings
    print("\n--- Semgrep Findings by Family ---")
    semgrep_counts = {}
    if not args.skip_semgrep:
        semgrep_counts = run_semgrep_scan(rules_dir, kernel_dir, timeout)
    else:
        print("  Skipped (--skip-semgrep)")
    max_sg = max((v for v in semgrep_counts.values() if v > 0), default=0)
    for fam, cnt in sorted(semgrep_counts.items()):
        label = fam.replace("-", " ").title()
        status = cnt
        if cnt == -1:
            status_str = "ERROR"
        elif cnt == -2:
            status_str = "TIMEOUT"
        else:
            status_str = str(cnt)
        print(f"  {label:30s} {status_str:>8s}")
    results["semgrep"] = semgrep_counts

    # 2. Weggli findings
    print("\n--- Weggli Findings by Pattern ---")
    weggli_counts = {}
    if not args.skip_weggli:
        weggli_counts = run_weggli_scan(rules_dir, kernel_dir, timeout)
    else:
        print("  Skipped (--skip-weggli)")
    max_wg = max((v for v in weggli_counts.values() if v > 0), default=0)
    for key, cnt in sorted(weggli_counts.items()):
        status = cnt
        if cnt == -2:
            status_str = "TIMEOUT"
        else:
            status_str = str(cnt)
        print(f"  {key:60s} {status_str:>8s}")
    results["weggli"] = weggli_counts

    # 3. Classifier validation
    print("\n--- Classifier Validation ---")
    correct, total = 0, 0
    if not args.skip_validation:
        correct, total = run_classifier_validation(dataset_path)
    else:
        print("  Skipped (--skip-validation)")
    acc = 100.0 * correct / total if total > 0 else 0.0
    print(f"  Source-file accuracy: {correct}/{total} = {acc:.1f}%")
    results["validation"] = {"correct": correct, "total": total, "accuracy": acc}

    # 4. ASCII bar charts
    print("\n--- Bar Chart: Semgrep Findings ---")
    if max_sg > 0:
        for fam, cnt in sorted(semgrep_counts.items()):
            if cnt > 0:
                print(f"  {ascii_bar(fam.replace('-', ' ').title(), cnt, max_sg)}")
    print("\n--- Bar Chart: Weggli Findings ---")
    if max_wg > 0:
        for key, cnt in sorted(weggli_counts.items()):
            if cnt > 0:
                print(f"  {ascii_bar(key[:30], cnt, max_wg)}")

    # 5. CSV output
    if args.csv_out:
        with open(args.csv_out, "w", newline="") as f:
            w = csv.writer(f)
            w.writerow(["Category", "Item", "Count"])
            for fam, cnt in semgrep_counts.items():
                w.writerow(["semgrep", fam, cnt])
            for pat, cnt in weggli_counts.items():
                w.writerow(["weggli", key, cnt])
            w.writerow(["validation", "correct", correct])
            w.writerow(["validation", "total", total])
            w.writerow(["validation", "accuracy_pct", round(acc, 1)])
        print(f"\n  CSV written to: {args.csv_out}")

    print("\n" + "=" * 60)


if __name__ == "__main__":
    main()
