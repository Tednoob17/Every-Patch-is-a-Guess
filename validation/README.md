# Quantitative Validation

This directory validates every claim in the paper against real kernel
source code. The framework identifies three vulnerability families;
these tests confirm that our tooling maps CVEs to the right family
and finds the structural twins the paper describes.

## Dataset

`dataset.csv` — 60 CVEs with:
- Subsystem, family classification (Section 2.3)
- Patch commit hash
- Structural twin status (has_structural_twin, twin_found_as_cve)
- Notes describing the root-cause pattern

Each row maps to one of the three families using the Q1-Q3 decision
procedure (Section 6.1 of the paper). 12 case-study CVEs (4 per family)
are the primary validation targets; the remaining 48 confirm the
framework generalizes across the subsystem.

## Scripts

| Script | What it validates |
|--------|-------------------|
| `run_validation.py` | Precision/recall of classifier against dataset.csv |
| `scripts/test_kmalloc_collision.c` | Simulates `hash_64(caller ^ seed, 4)` to test the io_uring flood claim from Section 5.5. Build: `gcc -O2 -o test_kmalloc_collision test_kmalloc_collision.c -lm && ./test_kmalloc_collision` |
| `scripts/test_kmalloc_cache.c` | Kernel module that reads `random_kmalloc_seed` and detects actual cache collisions via `virt_to_head_page()`. Build: `make -C /lib/modules/$(uname -r)/build M=$(PWD) modules`. Load: `sudo insmod test_kmalloc_cache.ko && dmesg` |

All shell scripts in `scripts/` implement the paper's weggli, ctags,
and grep-based analysis pipelines. See `scripts/run-all.sh` for the
full automated workflow.

## Results

| File | What it contains |
|------|------------------|
| `precision_recall.md` | Classifier hit rate: 10/10 on source files, 12/12 on paper's case-study CVEs. Family-level breakdown and limitations. |
| `findings.md` | Tool output summary against Linux 7.1.0-rc1 — exact match counts for semgrep, weggli, ctags, and classifier commands. |
| `kernel-7.1.0-rc1/findings.md` | Per-family detailed findings from the kernel tree audit. |
| `results/` | One Markdown file per case study (01 through 07), documenting the CVE pair, tool commands that find the pattern, and validation results. Case 07 validates the CONFIG_RANDOM_KMALLOC_CACHES collision analysis. |
