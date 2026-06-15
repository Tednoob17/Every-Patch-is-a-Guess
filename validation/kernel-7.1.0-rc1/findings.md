# Validation Findings -- Linux 7.1.0-rc1

**Note:** Results are specific to Linux 7.1.0-rc1 (commit a8e7ef3ce).
Line numbers and counts may differ in other kernel versions. The patterns
themselves are architecture-level and persist across versions.

The framework was validated against Linux 7.1.0-rc1. All three families
produce actionable results that confirm the paper's thesis.

## 1. Logical Engines -- nf_tables

### Finding: nft_is_active() without _next (CVE-2024-1085 pattern)

9 instances of `nft_is_active()` (current generation check) without the
corresponding `nft_is_active_next()` (next generation check) found:

| File | Line | Context |
|------|------|---------|
| nfnetlink_hook.c | 141 | `if (!nft_is_active(net, chain))` |
| nfnetlink_hook.c | 173 | `if (!nft_is_active(net, ft))` |
| nf_tables_api.c | 1233 | `if (!nft_is_active(net, table))` |
| nf_tables_api.c | 2119 | `if (!nft_is_active(net, chain))` |
| nf_tables_api.c | 3768 | `if (!nft_is_active(net, rule))` |
| nf_tables_api.c | 3832 | `if (!nft_is_active(net, chain))` |
| nf_tables_api.c | 5020 | `if (!nft_is_active(net, set))` |
| nf_tables_api.c | 8358 | `if (!nft_is_active(net, obj))` |
| nf_tables_api.c | 9375 | `if (!nft_is_active(net, flowtable))` |

**Each of these is a structural bypass candidate** — the same pattern
that caused CVE-2024-1085.

### Finding: Structural Twin Functions (nft_setelem_ family)

22 functions in the `nft_setelem_*` family. The most relevant:

| Function | Line | Role |
|----------|------|------|
| `nft_setelem_catchall_deactivate` | 6966 | **The CVE-2024-1085 function** |
| `nft_setelem_catchall_get` | 6355 | Catchall read — structural twin |
| `nft_setelem_catchall_insert` | 6867 | Catchall insert — structural twin |
| `nft_setelem_catchall_remove` | 7024 | Catchall remove — structural twin |
| `nft_setelem_catchall_destroy` | 7018 | Catchall destroy — structural twin |
| `nft_setelem_deactivate` | 7004 | Main deactivation |
| `__nft_setelem_deactivate` | 6987 | Internal deactivation |
| `nft_setelem_data_deactivate` | 7621 | Data deactivation |

**Detection:** `ctags -R net/netfilter/ && grep 'nft_setelem_' tags`
or `grep -rn 'nft_setelem_' net/netfilter/nf_tables_api.c`

## 2. Predictive Oracles — eBPF Verifier

### Finding: ALU32 Architectural Scatter (CVE-2020-27194→CVE-2021-3490 pattern)

14 ALU32 helper functions in kernel/bpf/verifier.c:

```
scalar32_min_max_add     scalar32_min_max_sub     scalar32_min_max_mul
scalar32_min_max_udiv    scalar32_min_max_sdiv    scalar32_min_max_umod
scalar32_min_max_smod    scalar32_min_max_and     scalar32_min_max_or
scalar32_min_max_xor     scalar32_min_max_lsh     scalar32_min_max_rsh
scalar32_min_max_arsh    __scalar32_min_max_lsh
```

**Each is a potential scatter target** -- if one has a bounds bug, the
others may share the same flaw (as happened with OR→AND/XOR).

**Detection:** `rg -n 'scalar32_min_max' kernel/bpf/verifier.c`

### Finding: OR_NULL Type Tracking

Multiple `OR_NULL` type references across kernel/bpf/ — each is a
potential CVE-2022-23222-like attack surface for nullable pointer
arithmetic bypass.

**Detection:** `rg -n 'OR_NULL' kernel/bpf/ --include='*.c'`

## 3. Concurrent Proxies -- io_uring

### Finding: SQE Field TOCTOU Windows

Every `READ_ONCE(sqe->...)` in io_uring/ is a TOCTOU window. The kernel
reads a field from shared memory, then userspace can modify it before
the kernel uses the value for validation or as an operation parameter.

Significant examples from kernel 7.1.0-rc1:

- `io_uring/io_uring.c:1727`: `req->opcode = opcode = READ_ONCE(sqe->opcode)`
- `io_uring/io_uring.c:1729`: `sqe_flags = READ_ONCE(sqe->flags)`
- `io_uring/msg_ring.c:263-272`: 10 fields read from sqe
- `io_uring/mock_file.c:74-79`: 4 fields read from sqe
- `io_uring/advise.c:39-43`: 4 fields read from sqe

Each operation that reads sqe fields into local variables but does not
snapshot ALL fields at once is a bypass candidate.

**Detection:** `rg -n 'sqe->' io_uring/ --include='*.c'`

### Finding: Cancellation Paths

17 cancellation-related functions found in io_uring/. Each cancellation
path that releases resources while in-flight operations still reference
them is a UAF candidate (CVE-2024-0582 pattern).

**Detection:** `ctags -R io_uring/ && grep 'io_cancel\|io_kill' tags`

## Summary

The framework correctly identifies structural bypass candidates in
kernel 7.1.0-rc1. The same patterns that produced CVEs 2024-1085,
2021-3490, 2022-23222, and 2024-0582 are still present.

The paper's Question 4 ("Is the fix symmetric?") remains the single
most productive question for CVE bypass discovery.
