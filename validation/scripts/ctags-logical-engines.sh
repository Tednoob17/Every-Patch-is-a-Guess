#!/bin/bash
# Logical Engine: ctags analysis commands
# Run from the kernel source root

echo "=== Logical Engine: ctags Analysis ==="

# 1. Generate tags for netfilter, XFS, SELinux
echo "[1] Generating ctags for Logical Engine subsystems..."
ctags -R --languages=C net/netfilter/ fs/xfs/ security/selinux/ 2>/dev/null

# 2. Find all nft_abort / _rollback / _undo functions
echo ""
echo "[2] Abort/rollback functions:"
grep -E 'nft_abort|_rollback|_undo' tags 2>/dev/null | head -20

# 3. Find nft_is_active vs nft_is_active_next
echo ""
echo "[3] nft_is_active (without _next) -- CVE-2024-1085 pattern:"
grep -E 'nft_is_active[^_]' tags 2>/dev/null

# 4. Find set element deactivation functions
echo ""
echo "[4] nft_setelem_* functions -- structural symmetry candidates:"
grep -E 'nft_setelem_' tags 2>/dev/null

# 5. Find refcount operations
echo ""
echo "[5] Refcount operations (atomic_inc/dec, kref_get/put):"
grep -E 'nft_set_put|nft_chain_put|get_files_struct' tags 2>/dev/null

# 6. Find genmask/generation counter usage
echo ""
echo "[6] Generation counter usage:"
grep -E 'genmask|nft_gen' tags 2>/dev/null

echo ""
echo "=== Done ==="
