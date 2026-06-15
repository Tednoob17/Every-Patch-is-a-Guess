# Case 1: nf_tables GC Race -- CVE-2023-4244 -> CVE-2024-1085

## Family: Logical Engine

## Original Trigger: CVE-2023-4244
- **Date**: September 2023
- **Type**: Use-After-Free (Race Condition)
- **Fixed in**: kernel 6.5.3
- **Root cause**: GC and netlink paths race on set elements. elem->use underflows.

## Patch Assumption
"Holding commit_mutex during GC prevents all concurrent reference-count
modifications."

## Blind Spot
nft_setelem_catchall_deactivate() runs outside commit_mutex and uses
nft_is_active() (current gen) instead of nft_is_active_next() (next gen).

## Bypass: CVE-2024-1085
- **Date**: January 2024
- **Type**: Double-Free
- **Fixed in**: kernel 6.7.2

## Framework Pattern: Structural Symmetry Bypass

The patched functions + the missed function operate on the same object type
(nft_set_elem) with the same logical operation (deactivate). The fix missed
a structural twin.

## Detection Commands

```bash
# semgrep: Find all deactivation functions
semgrep --pattern 'nft_setelem_$VERB($NET, $SET, $ELEM)' \
    net/netfilter/nf_tables_api.c

# weggli: Find nft_is_active calls (without _next)
weggli 'nft_is_active({e}, {e})' net/netfilter/

# ctags: Enumerate all nft_setelem_* functions
ctags -R net/netfilter/ && grep 'nft_setelem_' tags

# git: Find follow-up patches
git log --all --grep="nft_setelem_catchall" -- net/netfilter/
```
