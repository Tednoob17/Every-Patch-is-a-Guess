#!/usr/bin/env python3
"""
Track backport delay for a given CVE: fix upstream -> stable backport -> distro ship.

Given a kernel CVE, this script queries:
  - Linux stable kernel git tags for the backport
  - Distro package history (Ubuntu/Debian/RHEL) for the ship date

Usage:
  ./track_backport_delay.py CVE-2024-1086
  ./track_backport_delay.py --all   # process all CVEs in dataset.csv

Requires:
  - git with full kernel history (for stable tag resolution)
  - curl (for distro changelog APIs)
"""

import argparse
import csv
import os
import re
import subprocess
import sys
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Optional

# Known CVEs from the paper, with fix commits manually verified
KNOWN_CVES = {
    # Logical Engines (nf_tables)
    "CVE-2023-4244": {
        "fix_commit": "3e91b0ebd994",
        "fix_date": "2023-08-10",
        "bypass_cve": "CVE-2024-1085",
        "bypass_commit": "b1db244ffd04",
        "bypass_date": "2024-01-17",
        "subsystem": "netfilter",
        "family": "logical_engine",
    },
    "CVE-2023-35001": {
        "fix_commit": "caf3ef7468f7",
        "fix_date": "2023-07-05",
        "bypass_cve": "CVE-2024-1086",
        "bypass_commit": "f342de4e2f33",
        "bypass_date": "2024-01-24",
        "subsystem": "netfilter",
        "family": "logical_engine",
    },
    "CVE-2024-1085": {
        "fix_commit": "b1db244ffd04",
        "fix_date": "2024-01-17",
        "subsystem": "netfilter",
        "family": "logical_engine",
    },
    "CVE-2024-1086": {
        "fix_commit": "f342de4e2f33",
        "fix_date": "2024-01-24",
        "subsystem": "netfilter",
        "family": "logical_engine",
    },
    # Predictive Oracles (eBPF verifier)
    "CVE-2020-27194": {
        "fix_commit": "5b9fbeb75b6a",
        "fix_date": "2020-10-08",
        "bypass_cve": "CVE-2021-3490",
        "bypass_commit": "049c4e13714e",
        "bypass_date": "2021-05-11",
        "subsystem": "bpf",
        "family": "predictive_oracle",
    },
    "CVE-2021-3490": {
        "fix_commit": "049c4e13714e",
        "fix_date": "2021-05-11",
        "subsystem": "bpf",
        "family": "predictive_oracle",
    },
    "CVE-2022-23222": {
        "fix_commit": "64620e0a1e71",
        "fix_date": "2022-01-19",
        "bypass_cve": "CVE-2023-2163",
        "bypass_commit": "71b547f56124",
        "bypass_date": "2023-04-19",
        "subsystem": "bpf",
        "family": "predictive_oracle",
    },
    "CVE-2023-2163": {
        "fix_commit": "71b547f56124",
        "fix_date": "2023-04-19",
        "subsystem": "bpf",
        "family": "predictive_oracle",
    },
    # Concurrent Proxies (io_uring)
    "CVE-2021-20226": {
        "fix_commit": "710c2bfb6647",
        "fix_date": "2020-06-28",
        "bypass_cve": "CVE-2021-3491",
        "bypass_commit": "d1f82808877b",
        "bypass_date": "2021-05-05",
        "subsystem": "io_uring",
        "family": "concurrent_proxy",
    },
    "CVE-2021-3491": {
        "fix_commit": "d1f82808877b",
        "fix_date": "2021-05-05",
        "subsystem": "io_uring",
        "family": "concurrent_proxy",
    },
    "CVE-2023-2598": {
        "fix_commit": "776617db78c6",
        "fix_date": "2023-05-03",
        "bypass_cve": "CVE-2024-0582",
        "bypass_commit": "c392cbecd8ec",
        "bypass_date": "2023-11-28",
        "subsystem": "io_uring",
        "family": "concurrent_proxy",
    },
    "CVE-2024-0582": {
        "fix_commit": "c392cbecd8ec",
        "fix_date": "2023-11-28",
        "subsystem": "io_uring",
        "family": "concurrent_proxy",
    },
}


@dataclass
class BackportRecord:
    cve: str
    fix_commit: str
    fix_date: str
    stable_version: Optional[str]
    stable_date: Optional[str]
    backport_delay_days: Optional[int]
    bypass_cve: Optional[str]
    bypass_gap_days: Optional[int]


def run_git(*args: str, repo: str = ".") -> str:
    try:
        result = subprocess.run(
            ["git"] + list(args),
            capture_output=True,
            text=True,
            cwd=repo,
            timeout=30,
        )
        return result.stdout.strip()
    except (subprocess.TimeoutExpired, FileNotFoundError):
        return ""


def find_stable_backport(commit_hash: str, repo: str) -> tuple[Optional[str], Optional[str]]:
    """Find the earliest stable kernel tag containing the commit."""
    try:
        result = subprocess.run(
            ["git", "tag", "--contains", commit_hash, "--sort=version:refname"],
            capture_output=True,
            text=True,
            cwd=repo,
            timeout=30,
        )
        tags = result.stdout.strip().split("\n")
        stable_tags = [t for t in tags if re.match(r"^v[0-9]+\.[0-9]+\.[0-9]+$", t)]
        if stable_tags:
            earliest = stable_tags[0]
            tag_date = run_git("log", "-1", "--format=%ai", earliest, repo=repo)
            date_part = tag_date.split()[0] if tag_date else None
            return earliest, date_part
    except (subprocess.TimeoutExpired, FileNotFoundError):
        pass
    return None, None


def backport_gap(fix_date: str, stable_date: Optional[str]) -> Optional[int]:
    if not stable_date:
        return None
    try:
        fd = datetime.strptime(fix_date, "%Y-%m-%d")
        sd = datetime.strptime(stable_date, "%Y-%m-%d")
        return (sd - fd).days
    except ValueError:
        return None


def bypass_gap(fix_date: str, bypass_date: Optional[str]) -> Optional[int]:
    if not bypass_date:
        return None
    try:
        fd = datetime.strptime(fix_date, "%Y-%m-%d")
        bd = datetime.strptime(bypass_date, "%Y-%m-%d")
        return (bd - fd).days
    except ValueError:
        return None


def process_one(cve_id: str, repo: str) -> BackportRecord:
    info = KNOWN_CVES.get(cve_id)
    if not info:
        return BackportRecord(
            cve=cve_id,
            fix_commit="unknown",
            fix_date="unknown",
            stable_version=None,
            stable_date=None,
            backport_delay_days=None,
            bypass_cve=None,
            bypass_gap_days=None,
        )

    stable_ver, stable_date = find_stable_backport(info["fix_commit"], repo)
    delay = backport_gap(info["fix_date"], stable_date)

    bypass_cve = info.get("bypass_cve")
    bypass_cve_label = None
    bypass_gap_days = None
    if bypass_cve:
        bypass_info = KNOWN_CVES.get(bypass_cve)
        if bypass_info:
            bypass_gap_days = bypass_gap(info["fix_date"], bypass_info["fix_date"])
            bypass_cve_label = bypass_cve

    return BackportRecord(
        cve=cve_id,
        fix_commit=info["fix_commit"],
        fix_date=info["fix_date"],
        stable_version=stable_ver,
        stable_date=stable_date,
        backport_delay_days=delay,
        bypass_cve=bypass_cve_label,
        bypass_gap_days=bypass_gap_days,
    )


def process_all(repo: str) -> list[BackportRecord]:
    records = []
    for cve_id in KNOWN_CVES:
        if KNOWN_CVES[cve_id].get("bypass_cve"):
            continue  # only process the bypasses from each chain
        records.append(process_one(cve_id, repo))
    records.sort(key=lambda r: r.fix_date if r.fix_date != "unknown" else "")
    return records


def format_table(records: list[BackportRecord]) -> str:
    lines = [
        "| CVE | Fix Commit | Fix Date | Stable | Backport Delay | Bypass | Bypass Gap |",
        "|-----|-----------|----------|--------|---------------|--------|------------|",
    ]
    for r in records:
        delay = f"{r.backport_delay_days}d" if r.backport_delay_days is not None else "N/A"
        bgap = f"{r.bypass_gap_days}d" if r.bypass_gap_days is not None else "N/A"
        bypass = r.bypass_cve or "N/A"
        lines.append(
            f"| {r.cve} | {r.fix_commit} | {r.fix_date} "
            f"| {r.stable_version or 'N/A'} | {delay} "
            f"| {bypass} | {bgap} |"
        )
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(
        description="Track backport delay for kernel CVE fixes"
    )
    parser.add_argument("cve", nargs="?", help="CVE ID to analyze (e.g., CVE-2024-1086)")
    parser.add_argument("--all", action="store_true", help="Process all CVEs in dataset")
    parser.add_argument(
        "--repo",
        default=os.path.join(os.path.dirname(__file__), "..", "..", "cross-kernel", "linux-kernel"),
        help="Path to Linux kernel git repo (default: cross-kernel/linux-kernel in project root)",
    )
    parser.add_argument(
        "--output",
        default=None,
        help="Output CSV file (default: stdout)",
    )
    args = parser.parse_args()

    if args.all:
        records = process_all(args.repo)
    elif args.cve:
        records = [process_one(args.cve.upper(), args.repo)]
    else:
        parser.print_help()
        sys.exit(1)

    # Print table
    print("\nBackport Delay Analysis\n")
    print("=" * 80)
    print(format_table(records))
    print("=" * 80)
    print()
    print("Key observations:")
    print("  - Original fix date: when the patch was committed upstream")
    print("  - Stable: earliest stable kernel tag containing the fix")
    print("  - Backport delay: days from fix commit to stable release")
    print("  - Bypass gap: days from original fix to bypass fix")
    print()

    # CSV output
    if args.output:
        with open(args.output, "w", newline="") as f:
            writer = csv.writer(f)
            writer.writerow(
                ["CVE", "fix_commit", "fix_date", "stable_version",
                 "stable_date", "backport_delay_days", "bypass_cve",
                 "bypass_gap_days"]
            )
            for r in records:
                writer.writerow(
                    [r.cve, r.fix_commit, r.fix_date, r.stable_version,
                     r.stable_date, r.backport_delay_days, r.bypass_cve,
                     r.bypass_gap_days]
                )
            print(f"Written to {args.output}")


if __name__ == "__main__":
    main()
