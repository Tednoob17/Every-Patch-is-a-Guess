# Semgrep patterns -- Logical Engines

Targets: nf_tables, XFS, SELinux, device mapper, keyring, cgroup.

## Patterns

| Rule | CVE Reference | What it detects |
|------|---------------|-----------------|
| `goto-cleanup-invariant` | General | goto-based cleanup may miss state invariants from all entry points |
| `refcount-asymmetry` | General | atomic_dec/kref_put without matching atomic_inc in same scope |
| `deactivation-without-free` | CVE-2024-1085 | nft_setelem_catchall_deactivate() call (structural twin) |
| `is-active-without-next` | CVE-2024-1085 | nft_is_active() without nft_is_active_next() -- current gen vs next gen |
| `union-pointer-stride` | CVE-2023-35001 | Union pointer with different-sized members -- stride mismatch |
| `switch-fallthrough-validation` | CVE-2024-1086 | Mask-based validation with fallthrough overapproximates valid domain |

## Seams to audit

1. Abort/rollback handlers (least-tested paths in any transactional system)
2. Deactivation functions that differ from free functions
3. Generation bitmask checks: nft_is_active() vs nft_is_active_next()
4. Asymmetric refcount operations in cleanup paths
5. Union/struct pointer array access where element type != stride
6. Nested switch with fallthrough in validation logic

## Workflow after any patch

```
# Find structural twins of the patched function
ctags -R net/netfilter/ && grep 'nft_setelem_deactivate\|nft_abort\|_rollback' tags

# Check all functions using same object type for the fix
weggli 'nft_is_active_next(_, _)' net/netfilter/nf_tables_api.c
weggli 'nft_is_active(_, _)' net/netfilter/nf_tables_api.c

# Find all user-controlled numeric fields in nf_tables
semgrep --pattern 'data->verdict.code' net/netfilter/
```
