#!/bin/bash
# Full vulnerability research script
# Runs all tools against the kernel source
# Usage: ./run-all.sh <kernel-source-dir>

KERNEL_DIR="${1:-$HOME/phrack/linux-kernel}"
SCRIPT_DIR="$(cd "$(dirname "$0")/.." && pwd)"

if [ ! -d "$KERNEL_DIR" ]; then
    echo "Error: Kernel source directory not found: $KERNEL_DIR"
    echo "Usage: $0 <kernel-source-dir>"
    exit 1
fi

cd "$KERNEL_DIR" || exit 1

echo "============================================"
echo "  The Art of Bypassing CVE Fixes           "
echo "  Vulnerability Research Framework          "
echo "============================================"

run_semgrep() {
    echo ""
    echo "--- semgrep: $1 ---"
    if command -v semgrep &>/dev/null; then
        semgrep --quiet --config "$SCRIPT_DIR/semgrep-rules/$1" \
            "$KERNEL_DIR" 2>/dev/null || true
    else
        echo "semgrep not installed. Install: pip3 install semgrep"
    fi
}

run_weggli() {
    echo ""
    echo "--- weggli: $1 ---"
    if command -v weggli &>/dev/null; then
        local TARGET="$2"
        shift 2
        for pattern in "$SCRIPT_DIR/weggli-patterns/$1/"*.wg; do
            [ -f "$pattern" ] && weggli --rules "$pattern" "$KERNEL_DIR/$TARGET" 2>/dev/null
        done
    else
        echo "weggli not installed. Install: cargo install weggli"
    fi
}

run_ctags() {
    echo ""
    echo "--- ctags: $1 ---"
    if command -v ctags &>/dev/null; then
        bash "$SCRIPT_DIR/ctags-commands/$1/run.sh"
    else
        echo "ctags not installed. Install: apt install universal-ctags"
    fi
}

# ===========================
# Run all three families
# ===========================

echo ""
echo "===== LOGICAL ENGINES ====="
run_semgrep logical-engines/
run_ctags logical-engines/
run_weggli logical-engines/ net/netfilter/

echo ""
echo "===== PREDICTIVE ORACLES ====="
run_semgrep predictive-oracles/
run_ctags predictive-oracles/
run_weggli predictive-oracles/ kernel/bpf/

echo ""
echo "===== CONCURRENT PROXIES ====="
run_semgrep concurrent-proxies/
run_ctags concurrent-proxies/
run_weggli concurrent-proxies/ io_uring/

echo ""
echo "============================================"
echo "  Analysis complete                        "
echo "============================================"
