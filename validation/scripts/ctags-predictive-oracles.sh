#!/bin/bash
# Predictive Oracle: ctags analysis commands
# Run from the kernel source root

echo "=== Predictive Oracle: ctags Analysis ==="

# 1. Generate tags for BPF verifier
echo "[1] Generating ctags for kernel/bpf/..."
ctags -R --languages=C kernel/bpf/ 2>/dev/null

# 2. Find all scalar32_* functions (ALU32 helpers)
echo ""
echo "[2] ALU32 helper functions -- CVE-2020-27194 / CVE-2021-3490:"
grep -E 'scalar32_min_max|scalar32_' tags 2>/dev/null

# 3. Find OR_NULL type tracking
echo ""
echo "[3] OR_NULL type references -- CVE-2022-23222:"
grep -E 'OR_NULL|may_be_null' tags 2>/dev/null

# 4. Find verifier pruning / state comparison
echo ""
echo "[4] Verifier state pruning -- CVE-2023-2163:"
grep -E 'regsafe|reg_is_init|precise|mark_chain_precision' tags 2>/dev/null

# 5. Find JIT backends
echo ""
echo "[5] JIT compiler backends:"
ls arch/*/net/ 2>/dev/null
grep -E 'bpf_jit|do_jit' tags 2>/dev/null | head -20

echo ""
echo "=== Done ==="
