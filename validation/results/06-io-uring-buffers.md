# Case 6: io_uring Buffer Registration -- CVE-2023-2598 -> CVE-2024-0582

## Family: Concurrent Proxy (+ Logical Engine)

## Original Trigger: CVE-2023-2598
- **Date**: May 2023
- **Type**: Heap OOB (compound page fast path)
- **Fixed in**: kernel 6.4-rc1

## Patch Assumption
"Hardening fixed buffer registration prevents OOB on all buffer mechanisms."

## Blind Spot
PBUF rings (IORING_REGISTER_PBUF_RING) use a separate code path (kbuf.c)
with an independent registration/unregistration lifecycle.

## Bypass: CVE-2024-0582
- **Date**: December 2023 (patched), January 2024 (disclosed)
- **Type**: Use-After-Free
- **Fixed in**: kernel 6.6.5

## Framework Pattern: Parallel Resource Mechanisms

io_uring has multiple buffer registration systems. Each has independent
lifecycle management. A patch in one leaves the other exploitable.

## Detection Commands

```bash
# semgrep: Find io_unpin_pages without completion tracking
semgrep --config semgrep-rules/concurrent-proxies/register-unregister-symmetry.yml

# weggli: Find page unpinning in io_uring
weggli '{ io_unpin_pages(...); }' io_uring/

# ctags: Find all buffer-related functions
ctags -R io_uring/ && grep 'register.*buf\|buf.*register\|io_pbuf' tags

# git: Find parallel buffer mechanisms
git log --all --grep="PBUF\|registered_buffer\|PROVIDE_BUFFERS" -- io_uring/

# Audit: Compare rsrc.c (fixed buffers) vs kbuf.c (pbuf rings)
diff <(grep -n 'unpin\|free_page' io_uring/rsrc.c) \
     <(grep -n 'unpin\|free_page' io_uring/kbuf.c)
```
