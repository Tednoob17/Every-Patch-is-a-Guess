# The Art of Bypassing CVE Fixes

Companion repository for the Phrack 73 paper by Ted "Tedsig42" Kouhouenou.

Every kernel security patch encodes an assumption about where the next
attack will come from. That assumption is almost always wrong. Across
60 CVEs and three vulnerability families, the pattern is consistent:
the patch closes the observed trigger but leaves structurally equivalent
code paths unmodified. A fix for a use-after-free in nft_byteorder_eval()
does not check nft_verdict_init(). A fix for scalar32_min_max_or() does
not touch scalar32_min_max_and() or scalar32_min_max_xor(). A fix for
io_uring's fixed buffer registration (rsrc.c) leaves pbuf rings (kbuf.c)
fully exposed.

This repository provides the tooling to find those gaps before an
attacker does: 16 semgrep rules, 11 weggli patterns, ctags-based
structural twin enumeration, a cross-family classifier, and patch-gap
temporal analysis.

## The Three Families

Every bypass in our 60-CVE dataset maps to one of three architectural
failure modes. Each family determines which seams to audit after a
security patch:

**Logical Engine** — Components that enforce state invariants across
transactional boundaries (nf_tables, XFS, SELinux). Bug pattern: parallel
state functions (activate/deactivate, create/destroy, abort/commit) that
share object state but not enforcement logic. Abort and rollback handlers
are the least-tested paths in any transactional system. Semgrep rules in
`rules/semgrep/logical-engines/` detect goto-based cleanup invariants,
refcount asymmetry, generation bitmask confusion (current vs next), and
union pointer stride mismatches.

**Predictive Oracle** — Components that model program state to predict
safe execution (eBPF verifier, seccomp-BPF, KVM emulator, WASM validator).
Bug pattern: the oracle tracks one dimension of state but not all. After
a fix for an ALU32 bounds leak, the structurally equivalent sibling
functions (AND, XOR) remain unbounded. Semgrep rules in
`rules/semgrep/predictive-oracles/` detect 64-bit bounds used in 32-bit
helpers, OR_NULL pointer arithmetic before null check, and imprecise
register pruning that skips bounds comparison.

**Concurrent Proxy** — Components that delegate work across trust
boundaries via shared memory (io_uring, vhost-net, GPU submission, RDMA).
Bug pattern: performance optimizations (async issue, zero-copy, lock
avoidance) create parallel resource paths that share state but not
enforcement. Semgrep rules in `rules/semgrep/concurrent-proxies/` detect
multiple READ_ONCE(sqe->...) calls (TOCTOU windows), fdget/fget without
matching fput/fdput on completion, and parallel resource registration
paths.

The classifier in `classifier/` maps any kernel source file to its
dominant family (accuracy: 10/10 on source files) using 74 keyword
patterns from `classifier/features/indicators.yaml`. The decision
procedure (Section 6.1 of the paper) resolves multi-family components
via Q1-Q3: shared memory takes priority over state enforcement.

## Repository Structure

```
classifier/              Cross-family classifier
  classify.py            Maps kernel source to Logical Engine /
                         Predictive Oracle / Concurrent Proxy
  features/indicators.yaml  74 weighted keyword patterns

cross-kernel/            Vendored FreeBSD and XNU source trees
                         (for cross-domain validation)

paper/                   Paper text (Phrack 76-col format)

patch-gap/               Temporal analysis
  scripts/track_backport_delay.py  Compute bypass gap per CVE pair

rules/
  semgrep/               16 rules across 3 families
  weggli/                11 pattern files for weggli 0.2.4

validation/
  dataset.csv            60 CVEs classified by family with patch commits
  findings.md            Tool output summary against Linux 7.1.0-rc1
  precision_recall.md    Classifier validation (10/10 source, 12/12 CVEs)
  run_validation.py      Automated precision/recall runner
  scripts/               Shell, C test, and kernel module sources
    test_kmalloc_collision.c  Userspace simulation: io_uring flood vs
                              CONFIG_RANDOM_KMALLOC_CACHES collision test
    test_kmalloc_cache.c      Kernel module for on-system verification
  kernel-7.1.0-rc1/      Detailed per-family findings on 7.1.0-rc1
  results/               Per-case-study validation reports (cases 1-7)
    07-kmalloc-collision.md  Verified: io_uring flood delivers
                              P(collision) = 1.0 against 16-slot caches
```

## Prerequisites

- Linux kernel source tree (>=6.5)
- `semgrep >= 1.60` (for YAML rules)
- `weggli >= 0.2.4` (for .wg pattern files)
- `ctags >= 5.9` (Universal Ctags, for function enumeration)
- `python3 + pyyaml` (for classifier)

## Quickstart

```bash
# Classify a kernel component
python3 classifier/classify.py path/to/linux/net/netfilter/nf_tables_api.c

# Run all semgrep rules against target subsystems
semgrep --config rules/semgrep/logical-engines/ \
  --config rules/semgrep/predictive-oracles/ \
  --config rules/semgrep/concurrent-proxies/ \
  path/to/linux/net/netfilter/ path/to/linux/kernel/bpf/ \
  path/to/linux/io_uring/

# Find structural twin functions via ctags
ctags -R path/to/linux/net/netfilter/ && grep 'nft_setelem_' tags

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
