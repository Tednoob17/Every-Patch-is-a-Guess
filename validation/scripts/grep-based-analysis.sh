#!/bin/bash
# Grep-based analysis (fallback when semgrep is unavailable)
# Implements the paper's framework using grep/rg
# Usage: ./grep-based-analysis.sh <kernel-source-dir>

KERNEL_DIR="${1:-$HOME/phrack/linux-kernel}"
RESULTS_DIR="/tmp/vuln-research-results"
if [ -z "$RESULTS_DIR" ] || [ "$RESULTS_DIR" = "/" ] || [ "$RESULTS_DIR" = "/tmp" ]; then
    echo "Error: RESULTS_DIR is unsafe ($RESULTS_DIR). Aborting." >&2
    exit 1
fi
rm -rf "$RESULTS_DIR" && mkdir -p "$RESULTS_DIR"

if [ ! -d "$KERNEL_DIR" ]; then
    echo "Error: Kernel source directory not found: $KERNEL_DIR"
    exit 1
fi

HAS_RG=0
command -v rg &>/dev/null && HAS_RG=1
SEARCH="grep -rn"
[ "$HAS_RG" -eq 1 ] && SEARCH="rg -n"

cd "$KERNEL_DIR" || exit 1

echo "============================================"
echo "  Vulnerability Research Framework          "
echo "  Grep-based Analysis                       "
echo "============================================"
echo "Kernel: $(head -3 Makefile | grep -E 'VERSION|PATCHLEVEL' | tr '\n' ' ')"
echo ""

# =======================================================
# LOGICAL ENGINES
# =======================================================
echo "===== 1. LOGICAL ENGINES (nf_tables / fs / security) ====="

echo ""
echo "[1.1] nft_is_active() calls (should be nft_is_active_next):"
echo "      CVE-2024-1085 pattern: using current gen instead of next"
echo "------------------------------------------------------------"
if [ "$HAS_RG" -eq 1 ]; then
    rg -n 'nft_is_active' net/netfilter/ 2>/dev/null
else
    grep -rn 'nft_is_active' net/netfilter/ --include='*.c' 2>/dev/null
fi

echo ""
echo "[1.2] nft_is_active (without _next suffix):"
echo "      Filtering to show only 'nft_is_active' not 'nft_is_active_next'"
echo "------------------------------------------------------------"
if [ "$HAS_RG" -eq 1 ]; then
    rg -n 'nft_is_active\b' net/netfilter/ 2>/dev/null | rg -v 'nft_is_active_next'
else
    grep -rn 'nft_is_active\b' net/netfilter/ --include='*.c' 2>/dev/null | grep -v 'nft_is_active_next'
fi

echo ""
echo "[1.3] nft_setelem_* functions (structural twin candidates):"
echo "      CVE-2024-1085: catchall_deactivate was missed by the patch"
echo "------------------------------------------------------------"
if [ "$HAS_RG" -eq 1 ]; then
    rg -n 'nft_setelem_' net/netfilter/nf_tables_api.c 2>/dev/null
else
    grep -rn 'nft_setelem_' net/netfilter/nf_tables_api.c 2>/dev/null
fi

echo ""
echo "[1.4] Abort/rollback paths (least-tested paths):"
echo "------------------------------------------------------------"
if [ "$HAS_RG" -eq 1 ]; then
    rg -n 'nft_abort|_rollback|_undo' net/netfilter/ 2>/dev/null | head -20
else
    grep -rn 'nft_abort\|_rollback\|_undo' net/netfilter/ --include='*.c' 2>/dev/null | head -20
fi

# =======================================================
# PREDICTIVE ORACLES
# =======================================================
echo ""
echo "===== 2. PREDICTIVE ORACLES (eBPF verifier / JIT) ====="

echo ""
echo "[2.1] scalar32_* functions (ALU32 helpers):"
echo "      CVE-2020-27194 / CVE-2021-3490 family"
echo "------------------------------------------------------------"
if [ "$HAS_RG" -eq 1 ]; then
    rg -n 'scalar32_min_max' kernel/bpf/verifier.c 2>/dev/null
else
    grep -rn 'scalar32_min_max' kernel/bpf/verifier.c 2>/dev/null
fi

echo ""
echo "[2.2] ALU32 helpers using 64-bit fields (bounds confusion):"
echo "------------------------------------------------------------"
if [ "$HAS_RG" -eq 1 ]; then
    rg -n 'scalar32_min_max' kernel/bpf/verifier.c 2>/dev/null | \
        while read -r line; do
            func=$(echo "$line" | rg -o 'scalar32_[a-z_]+')
            echo "Function: $func"
        done
else
    grep -rn 'scalar32_min_max' kernel/bpf/verifier.c 2>/dev/null
fi

echo ""
echo "[2.3] OR_NULL type tracking:"
echo "      CVE-2022-23222 pattern: nullable pointer arithmetic"
echo "------------------------------------------------------------"
if [ "$HAS_RG" -eq 1 ]; then
    rg -n 'OR_NULL|may_be_null' kernel/bpf/ 2>/dev/null | head -20
else
    grep -rn 'OR_NULL\|may_be_null' kernel/bpf/ --include='*.c' 2>/dev/null | head -20
fi

echo ""
echo "[2.4] Verifier precision tracking (state pruning):"
echo "      CVE-2023-2163 pattern: !precise register used as offset"
echo "------------------------------------------------------------"
if [ "$HAS_RG" -eq 1 ]; then
    rg -n 'precise\|mark_chain_precision\|regsafe' kernel/bpf/verifier.c 2>/dev/null | head -30
else
    grep -rn 'precise\|mark_chain_precision\|regsafe' kernel/bpf/verifier.c 2>/dev/null | head -30
fi

# =======================================================
# CONCURRENT PROXIES
# =======================================================
echo ""
echo "===== 3. CONCURRENT PROXIES (io_uring) ====="

echo ""
echo "[3.1] Multiple SQE field reads (TOCTOU window):"
echo "      Pattern: same sqe->$FIELD read more than once"
echo "------------------------------------------------------------"
if [ "$HAS_RG" -eq 1 ]; then
    rg -n 'sqe->' io_uring/ 2>/dev/null | head -30
else
    grep -rn 'sqe->' io_uring/ --include='*.c' 2>/dev/null | head -30
fi

echo ""
echo "[3.2] io_uring cancellation/cleanup (UAF candidates):"
echo "------------------------------------------------------------"
if [ "$HAS_RG" -eq 1 ]; then
    rg -n 'io_cancel|io_kill_timeout|io_req_complete' io_uring/ 2>/dev/null | head -20
else
    grep -rn 'io_cancel\|io_kill_timeout\|io_req_complete' io_uring/ --include='*.c' 2>/dev/null | head -20
fi

echo ""
echo "[3.3] Buffer registration functions (parallel mechanisms):"
echo "      CVE-2023-2598 / CVE-2024-0582: fixed buf vs PBUF ring"
echo "------------------------------------------------------------"
if [ "$HAS_RG" -eq 1 ]; then
    rg -n 'io_sqe_buffer_register\|io_pbuf\|IORING_REGISTER_BUFFERS' io_uring/ 2>/dev/null | head -20
else
    grep -rn 'io_sqe_buffer_register\|io_pbuf\|IORING_REGISTER_BUFFERS' io_uring/ --include='*.c' 2>/dev/null | head -20
fi

echo ""
echo "[3.4] IORING_OP handlers (each is an independent code path):"
echo "------------------------------------------------------------"
if [ "$HAS_RG" -eq 1 ]; then
    rg -n 'IORING_OP_' io_uring/io_uring.c 2>/dev/null | head -20
else
    grep -rn 'IORING_OP_' io_uring/io_uring.c 2>/dev/null | head -20
fi

# =======================================================
# SUMMARY
# =======================================================
echo ""
echo "============================================"
echo "  ANALYSIS COMPLETE"
echo "  Results saved to: $RESULTS_DIR"
echo "============================================"
