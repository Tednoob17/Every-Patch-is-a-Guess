# Case 5: io_uring File Refcount -- CVE-2021-20226 -> CVE-2021-3491

## Family: Concurrent Proxy

## Original Trigger: CVE-2021-20226
- **Date**: February 2021
- **Type**: Use-After-Free
- **Fixed in**: kernel 5.10

## Patch Assumption
"Reference counting fixes for file objects were sufficient; PROVIDE_BUFFERS
was independent and safe."

## Blind Spot
The fix addressed IORING_OP_CLOSE. IORING_OP_PROVIDE_BUFFERS stores
userspace-controlled lengths without applying the MAX_RW_COUNT cap.

## Bypass: CVE-2021-3491
- **Date**: May 2021
- **Type**: Heap Overflow
- **Fixed in**: kernel 5.12.4

## Framework Pattern: Independent Code Paths

Each io_uring operation is an independent code path. Hardening one leaves
others untouched.

## Detection Commands

```bash
# semgrep: Find signed length fields from userspace
semgrep --pattern '__s32 $LEN; // userspace-controlled'

# weggli: Find SQE field read without length cap
weggli '{ $buf->len = $sqe->$field; }' io_uring/

# ctags: List all io_uring operations
ctags -R io_uring/ && grep 'IORING_OP_' tags

# git: Find operations without MAX_RW_COUNT
git log --all --grep="PROVIDE_BUFFERS\|buf->len\|MAX_RW_COUNT" -- io_uring/
```
