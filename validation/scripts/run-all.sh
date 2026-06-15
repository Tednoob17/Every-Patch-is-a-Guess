#!/bin/bash
# Full vulnerability research script
# Runs all tools against the kernel source
# Usage: ./run-all.sh <kernel-source-dir>

KERNEL_DIR="${1:-$HOME/phrack/linux-kernel}"
BASE_DIR="$(cd "$(dirname "$0")/../.." && pwd)"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"

if [ ! -d "$KERNEL_DIR" ]; then
    echo "Error: Kernel source directory not found: $KERNEL_DIR"
    echo "Usage: $0 <kernel-source-dir>"
    exit 1
fi

echo "============================================"
echo "  The Art of Bypassing CVE Fixes           "
echo "  Vulnerability Research Framework          "
echo "============================================"

echo ""
echo "===== LOGICAL ENGINES (nf_tables) ====="

echo ""
echo "--- weggli: nft_is_active (all sites) ---"
weggli 'nft_is_active(_, _)' "$KERNEL_DIR/net/netfilter/" 2>/dev/null | grep -o '^[^:]*:[0-9]*'

echo ""
echo "--- weggli: nft_setelem_catchall_deactivate ---"
weggli 'nft_setelem_catchall_deactivate(_, _, _)' "$KERNEL_DIR/net/netfilter/" 2>/dev/null | grep -o '^[^:]*:[0-9]*'

echo ""
echo "--- ctags: nft_setelem_* functions ---"
ctags --exclude='.git' -R --languages=C "$KERNEL_DIR/net/netfilter/" 2>/dev/null
grep 'nft_setelem_' tags 2>/dev/null | awk '{print $1}' | sort -u
rm -f tags 2>/dev/null

echo ""
echo "===== PREDICTIVE ORACLES (eBPF) ====="

echo ""
echo "--- weggli: ALU32 helpers ---"
weggli 'scalar32_min_max_and(_, _)' "$KERNEL_DIR/kernel/bpf/verifier.c" 2>/dev/null | grep -o '^[^:]*:[0-9]*'
weggli 'scalar32_min_max_or(_, _)' "$KERNEL_DIR/kernel/bpf/verifier.c" 2>/dev/null | grep -o '^[^:]*:[0-9]*'
weggli 'scalar32_min_max_xor(_, _)' "$KERNEL_DIR/kernel/bpf/verifier.c" 2>/dev/null | grep -o '^[^:]*:[0-9]*'

echo ""
echo "--- ctags: ALL scalar32_min_max functions ---"
ctags --exclude='.git' -R --languages=C "$KERNEL_DIR/kernel/bpf/" 2>/dev/null
grep 'scalar32_min_max_' tags 2>/dev/null | awk '{print $1}' | sort -u
rm -f tags 2>/dev/null

echo ""
echo "===== CONCURRENT PROXIES (io_uring) ====="

echo ""
echo "--- weggli: SQE TOCTOU reads ---"
echo "All READ_ONCE(sqe->) calls:"
weggli 'READ_ONCE($sqe->_)' "$KERNEL_DIR/io_uring/" 2>/dev/null | grep -o '^[^:]*:[0-9]*' | sort -u | head -20
echo ""
echo "Functions with multiple SQE reads (TOCTOU risk):"
weggli '{ READ_ONCE($sqe->_); READ_ONCE($sqe->_); }' "$KERNEL_DIR/io_uring/" 2>/dev/null | grep -o '^[^:]*:[0-9]*' | sort -u | head -10

echo ""
echo "--- ctags: cancellation paths ---"
ctags --exclude='.git' -R --languages=C "$KERNEL_DIR/io_uring/" 2>/dev/null
echo "io_cancel/io_kill functions:"
grep 'io_cancel\|io_kill' tags 2>/dev/null | awk '{print $1}' | sort -u
rm -f tags 2>/dev/null

echo ""
echo "============================================"
echo "  Analysis complete                         "
echo "============================================"
