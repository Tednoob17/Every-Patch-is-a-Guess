# Semgrep patterns -- Concurrent Proxies

Targets: io_uring, vhost-net, GPU submission, V4L2, RDMA, AF_XDP, vhost-user.

## Patterns

| Rule | CVE Reference | What it detects |
|------|---------------|-----------------|
| `multiple-sqe-reads` | TOCTOU general | Two+ READ_ONCE(sqe->...) calls in one function |
| `cancel-cleanup` | CVE-2024-0582 | io_kill_timeout/io_cancel_req/io_req_complete_defer calls |
| `register-unregister-symmetry` | CVE-2024-0582 | io_unpin_pages/io_free_page_table cleanup without completion tracking |
| `parallel-resource-path` | CVE-2023-2598, CVE-2024-0582 | Parallel buffer mechanisms (fixed buf vs PBUF ring) |
| `fdget-refcount` | CVE-2021-20226, CVE-2021-3491 | fget()/fdget() without matching fput()/fdput() in async paths |
| `multiple-user-copy` | TOCTOU general | Two+ copies from same userspace buffer in one function |

## Seams to audit

1. Fast paths added recently (git log --grep="fast path\|optimize\|avoid lock")
2. Functions reading sqe->$FIELD more than once (TOCTOU)
3. Cancellation/cleanup without completion tracking
4. fget()/fdget() in async issue functions without matching fput()/fdput() in completion
5. Parallel resource registration paths (different source files, same pattern)
6. copy_from_user() on same buffer twice in one function

## Workflow after any patch

```
# Find all fdget() calls in async paths
weggli 'fdget(_)' io_uring/

# Find all cancellation patterns
weggli 'io_kill_timeout|io_cancel_req|io_req_complete_defer' io_uring/

# Find all parallel register ops
weggli 'IORING_REGISTER_$(op)' io_uring/

# Find fast paths added recently
git log --all --since="2024-01-01" --grep="fast path\|optimize\|avoid lock" -- io_uring/
