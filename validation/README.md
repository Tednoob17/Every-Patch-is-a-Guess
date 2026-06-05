# Quantitative Validation

## Dataset
- `dataset.csv`: 60+ CVEs with family classification, patch commit, structural twin status
- Columns: CVE, subsystem, family, patch_commit, has_structural_twin, twin_found_as_cve, notes

## Scripts
- `run_validation.py`: applies Question 4 to each CVE, reports precision/recall
- `scripts/test_kmalloc_collision.c`: userspace simulation testing the Section 5.5
  io_uring flood claim against CONFIG_RANDOM_KMALLOC_CACHES. Build & run without root:
  `gcc -O2 -o test_kmalloc_collision test_kmalloc_collision.c -lm && ./test_kmalloc_collision`
- `scripts/test_kmalloc_cache.c`: kernel module that reads random_kmalloc_seed
  and detects actual cache collisions via slab page comparison. Build with
  `make -C /lib/modules/$(uname -r)/build M=$(PWD) modules`, load with `sudo insmod`.

## Results
- `precision_recall.md`: hit rate, false positive rate, family-level breakdown
- `results/`: per-case-study validation reports (cases 1-6 from paper)
- `results/07-kmalloc-collision.md`: validation of the io_uring flood claim
  (verified: collisions are mathematically guaranteed with 16 slots and 60+ opcodes)
- `results/test_kmalloc_results.txt`: detailed test output log
