#!/usr/bin/env python3
"""
Cross-Family Classifier.

Classifies a kernel source file or subsystem into
Logical Engine / Predictive Oracle / Concurrent Proxy.

Usage:
  ./classify.py path/to/kernel/source.c
  ./classify.py kernel/bpf/verifier.c
  ./classify.py --dataset ../validation/dataset.csv
"""

import argparse
import csv
import os
import re
import sys
import yaml


def load_indicators(path: str) -> dict:
    with open(path) as f:
        return yaml.safe_load(f)


def classify_string(content: str, indicators: dict) -> dict:
    scores = {}
    for family, config in indicators.items():
        score = 0.0
        for kw in config.get("keywords", []):
            count = len(re.findall(re.escape(kw), content, re.IGNORECASE))
            score += count * config.get("weight", 1.0)
        scores[family] = score
    return scores


def decide(scores: dict, threshold: float = 0.6) -> tuple[str, float]:
    """Return (family, confidence). If no family > threshold, return hybrid."""
    total = sum(scores.values())
    if total == 0:
        return ("unclassified", 0.0)

    best_family = max(scores, key=scores.get)
    best_score = scores[best_family]
    confidence = best_score / total if total > 0 else 0.0

    if confidence >= threshold:
        return (best_family, confidence)

    # Hybrid: return the top two as a compound label
    sorted_families = sorted(scores, key=scores.get, reverse=True)
    top_two = [f for f in sorted_families if scores[f] > 0]
    if len(top_two) >= 2:
        return (f"{top_two[0]}+{top_two[1]}", confidence)
    elif len(top_two) == 1:
        return (top_two[0], confidence)
    return ("unclassified", 0.0)


def main():
    parser = argparse.ArgumentParser(
        description="Classify kernel source into vulnerability family"
    )
    parser.add_argument("path", nargs="?", help="Source file or directory to classify")
    parser.add_argument(
        "--indicators",
        default=os.path.join(os.path.dirname(__file__), "features", "indicators.yaml"),
        help="Path to indicators.yaml",
    )
    parser.add_argument(
        "--dataset",
        help="Classify CVEs from dataset.csv instead of source file",
    )
    parser.add_argument(
        "--threshold", type=float, default=0.6, help="Confidence threshold"
    )
    args = parser.parse_args()

    indicators = load_indicators(args.indicators)

    if args.dataset:
        with open(args.dataset) as f:
            reader = csv.DictReader(f)
            print(f"{'CVE':20s} {'Family':25s} {'Confidence':10s}")
            print("-" * 60)
            correct = 0
            total = 0
            for row in reader:
                text = f"{row['subsystem']} {row['notes']}"
                scores = classify_string(text, indicators)
                predicted, conf = decide(scores, args.threshold)
                ground = row["family"]
                ok = "✓" if predicted == ground else "✗"
                print(
                    f"{row['CVE']:20s} {predicted:25s} {conf:.2f}     {ok}"
                )
                total += 1
                if predicted == ground:
                    correct += 1
            print("-" * 60)
            print(f"Accuracy: {correct}/{total} = {100*correct/total:.1f}%")
        return

    if not args.path:
        parser.print_help()
        sys.exit(1)

    if os.path.isfile(args.path):
        with open(args.path, errors="ignore") as f:
            content = f.read()
        scores = classify_string(content, indicators)
        family, conf = decide(scores, args.threshold)
        print(f"File: {args.path}")
        print(f"Family: {family} (confidence {conf:.2f})")
        for f, s in sorted(scores.items(), key=lambda x: x[1], reverse=True):
            print(f"  {f}: {s}")
    elif os.path.isdir(args.path):
        # Walk directory and classify each .c file
        results = {}
        for root, dirs, files in os.walk(args.path):
            for fname in files:
                if fname.endswith(".c"):
                    fpath = os.path.join(root, fname)
                    with open(fpath, errors="ignore") as f:
                        scores = classify_string(f.read(), indicators)
                    family, conf = decide(scores, args.threshold)
                    results[fpath] = (family, conf, scores)
        # Show summary
        family_counts = {}
        for fpath, (family, conf, scores) in results.items():
            family_counts[family] = family_counts.get(family, 0) + 1
        print(f"Files classified: {len(results)}")
        print(f"Families: {family_counts}")
        for family in sorted(family_counts, key=family_counts.get, reverse=True):
            print(f"  {family}: {family_counts[family]}")
    else:
        print(f"Error: {args.path} not found", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
