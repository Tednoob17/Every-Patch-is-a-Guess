# Case 2: eBPF ALU32 Bounds -- CVE-2020-27194 -> CVE-2021-3490

## Family: Predictive Oracle

## Original Trigger: CVE-2020-27194
- **Date**: October 2020
- **Type**: Verifier Logic Error → OOB
- **Fixed in**: kernel 5.8.15

## Patch Assumption
"Fixing OR bounds tracking made the full ALU32 domain correct."

## Blind Spot
Three functions were introduced together by commit 3f50f132d840:
- scalar32_min_max_or() -- patched
- scalar32_min_max_and() -- NOT patched
- scalar32_min_max_xor() -- NOT patched

## Bypass: CVE-2021-3490
- **Date**: May 2021
- **Type**: Verifier Logic Error → OOB
- **Fixed in**: kernel 5.12.4

## Framework Pattern: Architectural Scatter

The fix hardened one of three structurally identical functions, leaving
the others exploitable.

## Detection Commands

```bash
# semgrep: Find 64-bit bound usage in scalar32 helpers
semgrep --config semgrep-rules/predictive-oracles/scalar32-bounds.yml

# weggli: Spot 64-bit reads in 32-bit helpers
weggli 'scalar32_$F($A, $B) { ... $A->umin_value ...' \
    kernel/bpf/verifier.c

# ctags: List all ALU32 functions
ctags -R kernel/bpf/ && grep 'scalar32_' tags

# ctags: Find which use 64-bit fields
grep 'scalar32_min_max' tags | awk '{print $2}' | \
    xargs -I{} grep -n 'smin_value\|umin_value' {}
```
