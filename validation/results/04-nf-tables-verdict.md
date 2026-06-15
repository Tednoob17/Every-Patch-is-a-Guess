# Case 4: nf_tables Verdict Domain -- CVE-2023-35001 -> CVE-2024-1086

## Family: Logical Engine

## Original Trigger: CVE-2023-35001
- **Date**: July 2023
- **Type**: Out-of-Bounds Read/Write
- **Fixed in**: kernel 6.5

## Patch Assumption
"priv->len bytes from the base register are sufficient for the entire
byteorder operation."

## Blind Spot
The union { u32; u16; } * stride is 4 bytes (sizeof(union)), not 2 bytes
(sizeof(u16)). Pointer arithmetic uses the wrong stride.

## Bypass: CVE-2024-1086
- **Date**: January 2024
- **Type**: Double-Free (Verdict Domain Confusion)
- **Fixed in**: kernel 6.7.3

## Framework Pattern: Isolated Call-Site Validation

Both bugs share no code path -- they share a design pattern where numeric
input from userspace is validated under an incomplete predicate at a single
call site.

## Detection Commands

```bash
# semgrep: Find union pointer stride issues
# Manual audit needed for union type pointer arithmetic

# ctags: Find all functions accepting userspace numeric fields
ctags -R net/netfilter/ && grep 'nft_byteorder\|nft_verdict\|nft_cmp' tags

# git: Find all nf_tables validation functions
git log --all --grep="validate\|EINVAL\|userspace" -- net/netfilter/

# semgrep: Find nested switch with fallthrough
semgrep --pattern 'switch ($X) { ... default: switch ... fallthrough ... }'
```
