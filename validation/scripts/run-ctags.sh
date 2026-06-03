#!/bin/bash
# Run ctags-based analysis against a kernel source tree
# Usage: ./run-ctags.sh <kernel-path>

KERNEL="${1:-$HOME/phrack/linux-kernel}"

if [ ! -d "$KERNEL" ]; then
    echo "Usage: $0 <kernel-source-dir>"
    exit 1
fi
if ! command -v ctags &>/dev/null; then
    echo "ctags not installed. Install: apt install universal-ctags"
    exit 1
fi

cd "$KERNEL" || exit 1

echo "ctags analysis on: $KERNEL"
echo "=========================================="

echo "==== LOGICAL ENGINES: nft_setelem_ family ===="
ctags -R --languages=C net/netfilter/ 2>/dev/null
grep 'nft_setelem_' tags 2>/dev/null | awk '{print $1}' | sort -u
echo "Total: $(grep 'nft_setelem_' tags 2>/dev/null | awk '{print $1}' | sort -u | wc -l)"

echo ""; echo "==== PREDICTIVE ORACLES: scalar32_* ALU32 helpers ===="
ctags -R --languages=C kernel/bpf/ 2>/dev/null
grep 'scalar32_' tags 2>/dev/null | awk '{print $1}' | sort -u
echo "Total: $(grep 'scalar32_' tags 2>/dev/null | awk '{print $1}' | sort -u | wc -l)"

echo ""; echo "==== CONCURRENT PROXIES: io_uring operations ===="
ctags -R --languages=C io_uring/ 2>/dev/null
echo "--- buffer functions ---"
grep -E 'io_sqe_buffer|io_register_pbuf|io_unregister_pbuf|kbuf' tags 2>/dev/null | awk '{print $1}' | sort -u
echo "--- cancel functions ---"
grep -E '^io_cancel|^io_kill' tags 2>/dev/null | awk '{print $1}' | sort -u

rm -f tags 2>/dev/null
echo ""; echo "Done."
