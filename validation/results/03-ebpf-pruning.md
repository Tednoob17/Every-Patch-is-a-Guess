# Case 3: eBPF Verifier Pruning -- CVE-2022-23222 -> CVE-2023-2163

## Family: Predictive Oracle

## Original Trigger: CVE-2022-23222
- **Date**: January 2022
- **Type**: Pointer Type Confusion → OOB R/W
- **Fixed in**: kernel 5.17

## Patch Assumption
"Fixing pointer arithmetic on OR_NULL types sufficiently hardened the
verifier against offset bypasses."

## Blind Spot
Type tracking and state pruning are independent analysis domains.
The fix addressed pointer types but not the state comparison logic.

## Bypass: CVE-2023-2163
- **Date**: April 2023
- **Type**: Verifier state pruning bypass -> OOB R/W
- **Fixed in**: kernel 6.2.15 / 6.3.2

## Framework Pattern: Adjacent Verifier Domain

The eBPF verifier is composed of multiple analysis passes. A fix in one
pass leaves other passes vulnerable.

## Detection Commands

```bash
# semgrep: Find imprecise register returning true (pruning gap)
semgrep --config semgrep-rules/predictive-oracles/imprecise-offset.yml

# weggli: Find regsafe() paths with !precise check
weggli '{ if (!$reg->precise) { return true; } }' kernel/bpf/verifier.c

# ctags: Find precision tracking functions
ctags -R kernel/bpf/ && grep 'mark_chain_precision\|regsafe\|precise' tags

# git: Find related verifier fixes
git log --all --grep="verifier\|pruning\|precise" -- kernel/bpf/verifier.c
```
