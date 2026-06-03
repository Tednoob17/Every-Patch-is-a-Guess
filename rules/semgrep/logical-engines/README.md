# Semgrep patterns — Logical Engines

Targets: nf_tables, XFS, SELinux, device mapper, keyring.

## Patterns

- `_deactivate()` not followed by `_free()`
- `nft_is_active()` used without `nft_is_active_next()`
- Asymmetric refcount in cleanup paths
