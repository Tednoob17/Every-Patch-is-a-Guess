# The Art of Bypassing CVE Fixes

Companion repository for the Phrack paper by Ted "Tedsig42" Kouhouenou.

**Thesis:** Kernel CVE fixes typically address one specific trigger without
checking for structural twins in the same component. This repository contains
the tools, rules, and data to systematically find those twins.

## Repository Structure

```
classifier/              Cross-family classifier (keyword-based)
  classify.py            Classify any kernel source file or CVE description
  features/indicators.yaml  74 indicator keywords with weights

cross-kernel/            FreeBSD and XNU source trees (for cross-domain work)

paper/                   Paper text (Phrack format, 76 cols)

patch-gap/               Temporal analysis of CVE fix → bypass gaps
  scripts/track_backport_delay.py  Compute patch gap for each CVE pair

rules/
  semgrep/               16 rules (3 families × 4-6 rules each)
  weggli/                11 pattern files for weggli 0.2.4

validation/
  dataset.csv            60 CVEs classified by family
  findings.md            Tool output summary against Linux 7.1.0-rc1
  precision_recall.md    Classifier accuracy: 10/10 on source files
  run_validation.py      Automated validation runner
  scripts/               Shell scripts + kmalloc collision tests
    test_kmalloc_collision.c  Userspace sim of RANDOM_KMALLOC_CACHES
    test_kmalloc_cache.c      Kernel module for on-system verification
  kernel-7.1.0-rc1/      Detailed per-family findings
  results/               Per-case-study validation reports
    07-kmalloc-collision.md  Verified: flood defeats random kmalloc caches
```

## Prerequisites

- Linux kernel source tree (any recent version, >=6.5)
- `semgrep >= 1.60` (for YAML rules)
- `weggli >= 0.2.4` (for .wg pattern files)
- `ctags >= 5.9` (Universal Ctags, for function enumeration)
- `python3 + pyyaml` (for classifier)

## Quickstart

```bash
# Classify a kernel component
python3 classifier/classify.py linux-source/net/netfilter/nf_tables_api.c

# Run semgrep rules against a kernel tree
semgrep --config rules/semgrep/logical-engines/ \
  --config rules/semgrep/predictive-oracles/ \
  --config rules/semgrep/concurrent-proxies/ \
  path/to/linux-source/net/netfilter/ path/to/linux-source/kernel/bpf/ \
  path/to/linux-source/io_uring/

# Find structural twin functions
ctags -R path/to/linux-source/net/netfilter/ && grep 'nft_setelem_' tags

# Compute patch gaps
python3 patch-gap/scripts/track_backport_delay.py --all

# Test the io_uring flood claim (Section 5.5)
gcc -O2 -o validation/scripts/test_kmalloc_collision \
  validation/scripts/test_kmalloc_collision.c -lm
./validation/scripts/test_kmalloc_collision
```

## Paper

`paper/the-art-of-bypassing-cve-fixes-v11.txt` — 6,665 words / 1,238 lines.
Formatted per Phrack CFP (76 columns, Monospace).

## License

GNU General Public License v2.0 — see LICENSE.
