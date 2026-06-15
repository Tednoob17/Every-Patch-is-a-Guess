#!/bin/bash
# Concurrent Proxy: ctags analysis commands
# Run from the kernel source root

echo "=== Concurrent Proxy: ctags Analysis ==="

# 1. Generate tags for io_uring
echo "[1] Generating ctags for io_uring/..."
ctags -R --languages=C io_uring/ 2>/dev/null

# 2. Find cancellation/timeout functions
echo ""
echo "[2] Cancellation/cleanup functions -- UAF candidates:"
grep -E 'io_cancel|io_kill|io_req_complete|io_timeout' tags 2>/dev/null

# 3. Find fdget/fget usage (refcount patterns)
echo ""
echo "[3] File descriptor refcount -- CVE-2021-20226:"
grep -E 'fdget|fget|io_grab_files|get_files_struct' tags 2>/dev/null

# 4. Find buffer registration functions
echo ""
echo "[4] Buffer registration -- CVE-2024-0582 / CVE-2023-2598:"
grep -E 'io_sqe_buffer_register|io_pbuf|register_buf|PROVIDE_BUFFERS' tags 2>/dev/null

# 5. Find multiple-read patterns (TOCTOU candidates)
echo ""
echo "[5] Functions with multiple reads (potential TOCTOU):"
grep -E 'sqe->|io_submit|io_issue' tags 2>/dev/null | head -20

echo ""
echo "=== Done ==="
