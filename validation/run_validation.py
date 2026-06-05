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
    args = parser.parse_args()

    indicators = load_indicators(args.indicators)
    target_files = {
        "netfilter": "net/netfilter/nf_tables_api.c",
        "bpf": "kernel/bpf/verifier.c",
        "io_uring": "io_uring/io_uring.c",
    }
    kernel_dir = os.path.join(os.path.dirname(__file__), "..",
                              "cross-kernel", "linux-kernel")

    correct, total = 0, 0
    print(f"{'CVE':20s} {'Subsystem':15s} {'Family':20s} {'Confidence':10s}")
    print("-" * 70)

    with open(args.dataset) as f:
        for row in csv.DictReader(f):
            sub = row["subsystem"]
            ground = row["family"]

            # Use subsystem-level source file classification
            if sub in target_files:
                src = os.path.join(kernel_dir, target_files[sub])
                if os.path.exists(src):
                    with open(src, errors="ignore") as sf:
                        scores = classify_string(sf.read(), indicators)
                    predicted, conf = decide(scores)
                else:
                    predicted, conf = "no_source", 0.0
            else:
                # Non-Linux CVEs: classify from notes text
                scores = classify_string(f"{sub} {row['notes']}", indicators)
                predicted, conf = decide(scores)

            ok = "✓" if predicted == ground else "✗"
            print(f"{row['CVE']:20s} {sub:15s} {predicted:20s} {conf:.2f}    {ok}")
            total += 1
            if predicted == ground:
                correct += 1

    print("-" * 70)
    print(f"Accuracy: {correct}/{total} = {100*correct/total:.1f}%")


if __name__ == "__main__":
    main()
