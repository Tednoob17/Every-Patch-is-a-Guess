#!/bin/bash
# Run all weggli patterns against a kernel source tree
# Usage: ./run-weggli.sh <kernel-path>

KERNEL="${1:-$HOME/phrack/linux-kernel}"
RULES="$(cd "$(dirname "$0")/../.." && pwd)/rules/weggli"

if [ ! -d "$KERNEL" ]; then
    echo "Usage: $0 <kernel-source-dir>"
    exit 1
fi
if ! command -v weggli &>/dev/null; then
    echo "weggli not installed. Install: cargo install weggli"
    exit 1
fi

echo "weggli analysis on: $KERNEL"
echo "=========================================="

# Logical Engines
echo ""; echo "==== LOGICAL ENGINES ===="
echo "--- nft_is_active all ---"
weggli 'nft_is_active(_, _)' "$KERNEL/net/netfilter/" 2>/dev/null | grep 'nft_is_active'
echo "--- nft_setelem_catchall_* ---"
weggli 'nft_setelem_catchall_deactivate(_, _, _)' "$KERNEL/net/netfilter/" 2>/dev/null | grep -o '^[^:]*:[0-9]*'
weggli 'nft_setelem_catchall_destroy(_)' "$KERNEL/net/netfilter/" 2>/dev/null | grep -o '^[^:]*:[0-9]*'
weggli 'nft_setelem_catchall_insert(_, _, _, _)' "$KERNEL/net/netfilter/" 2>/dev/null | grep -o '^[^:]*:[0-9]*'

# Predictive Oracles
echo ""; echo "==== PREDICTIVE ORACLES ===="
echo "--- scalar32_min_max_and/or/xor ---"
weggli 'scalar32_min_max_and(_, _)' "$KERNEL/kernel/bpf/verifier.c" 2>/dev/null | grep -o '^[^:]*:[0-9]*'
weggli 'scalar32_min_max_or(_, _)' "$KERNEL/kernel/bpf/verifier.c" 2>/dev/null | grep -o '^[^:]*:[0-9]*'
weggli 'scalar32_min_max_xor(_, _)' "$KERNEL/kernel/bpf/verifier.c" 2>/dev/null | grep -o '^[^:]*:[0-9]*'

# Concurrent Proxies
echo ""; echo "==== CONCURRENT PROXIES ===="
echo "--- READ_ONCE(sqe->) ---"
weggli 'READ_ONCE($sqe->$field)' "$KERNEL/io_uring/" 2>/dev/null | grep -o '^[^:]*:[0-9]*:.*$' | head -15

echo ""; echo "Done."
