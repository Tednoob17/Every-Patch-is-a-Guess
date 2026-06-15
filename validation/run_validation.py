#!/usr/bin/env python3
"""
Run validation: applies cross-family classifier to dataset.csv,
computes precision/recall, and generates report.

Usage:
  ./run_validation.py [--dataset ../validation/dataset.csv]
"""

import argparse
import csv
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from classifier.classify import classify_string, decide, load_indicators


def main():
    parser = argparse.ArgumentParser(
        description="Run validation against CVE dataset"
    )
    parser.add_argument(
        "--dataset",
        default=os.path.join(os.path.dirname(__file__), "dataset.csv"),
        help="Path to dataset.csv",
    )
    parser.add_argument(
        "--indicators",
        default=os.path.join(os.path.dirname(__file__), "..", "classifier",
                             "features", "indicators.yaml"),
        help="Path to indicators.yaml",
    )
    parser.add_argument(
        "--kernel-dir",
        default=os.path.join(os.path.dirname(__file__), "..",
                             "cross-kernel", "linux-kernel"),
        help="Path to kernel source tree",
    )
    parser.add_argument(
        "--kernel-file",
        action="append",
        dest="kernel_files",
        help="Map subsystem=path (repeatable). Overrides defaults. "
             "Example: --kernel-file 'netfilter=net/netfilter/nf_tables_api.c'",
    )
    parser.add_argument(
        "--csv-text",
        action="store_true",
        help="Classify from CSV notes text instead of source files. "
             "Tests classifier on CVE descriptions only.",
    )
    args = parser.parse_args()

    indicators = load_indicators(args.indicators)
    kernel_dir = args.kernel_dir

    target_files = {
        "netfilter": "net/netfilter/nf_tables_api.c",
        "bpf": "kernel/bpf/verifier.c",
        "io_uring": "io_uring/io_uring.c",
    }
    if args.kernel_files:
        target_files = {}
        for kv in args.kernel_files:
            k, _, v = kv.partition("=")
            target_files[k.strip()] = v.strip()

    correct, total = 0, 0
    score_cache = {}
    print(f"{'CVE':20s} {'Subsystem':15s} {'Family':20s} {'Confidence':10s}")
    print("-" * 70)

    with open(args.dataset) as f:
        for row in csv.DictReader(f):
            sub = row["subsystem"]
            ground = row["family"]

            if args.csv_text:
                cache_key = ("_csv_", sub, row.get("notes", ""))
                if cache_key not in score_cache:
                    score_cache[cache_key] = classify_string(
                        f"{sub} {row['notes']}", indicators)
                scores = score_cache[cache_key]
                predicted, conf = decide(scores)
            elif sub in target_files:
                src = os.path.join(kernel_dir, target_files[sub])
                if src not in score_cache:
                    if os.path.exists(src):
                        with open(src, errors="ignore") as sf:
                            score_cache[src] = classify_string(
                                sf.read(), indicators)
                    else:
                        score_cache[src] = None
                cached = score_cache[src]
                if cached is not None:
                    predicted, conf = decide(cached)
                else:
                    predicted, conf = "no_source", 0.0
            else:
                cache_key = ("_csv_", sub, row.get("notes", ""))
                if cache_key not in score_cache:
                    score_cache[cache_key] = classify_string(
                        f"{sub} {row['notes']}", indicators)
                scores = score_cache[cache_key]
                predicted, conf = decide(scores)

            ok = "OK" if predicted == ground else "KO"
            print(f"{row['CVE']:20s} {sub:15s} {predicted:20s} {conf:.2f}    {ok}")
            total += 1
            if predicted == ground:
                correct += 1

    print("-" * 70)
    print(f"Accuracy: {correct}/{total} = {100*correct/total:.1f}%")


if __name__ == "__main__":
    main()
