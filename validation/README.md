# Quantitative Validation

## Dataset
- `dataset.csv`: 50+ CVEs with family classification, patch commit, structural twin status
- Columns: CVE, subsystem, family, patch_commit, has_structural_twin, twin_found_as_cve, notes

## Scripts
- `run_validation.py`: applies Question 4 to each CVE, reports precision/recall

## Results
- `precision_recall.md`: hit rate, false positive rate, family-level breakdown
