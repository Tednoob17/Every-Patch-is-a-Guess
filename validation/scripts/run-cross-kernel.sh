#!/bin/bash
# Cross-kernel analysis: apply the framework to FreeBSD and XNU
# Usage: ./run-cross-kernel.sh [freebsd|xnU|all]

BASE="$(cd "$(dirname "$0")/../.." && pwd)"
FREEBSD="$BASE/cross-kernel/freebsd/src"
XNU="$BASE/cross-kernel/xnu/src"

run_freebsd() {
    echo "=============================================="
    echo "  FREEBSD ANALYSIS"
    echo "=============================================="

    # --- LOGICAL ENGINE: dhclient lease writing (CVE-2026-42511) ---
    echo ""
    echo "--- [LE] dhclient: fprintf with user data ---"
    echo "Pattern: user-controlled DHCP fields written to lease file"
    echo "CVE-2026-42511: lease->filename/lease->server_name -> lease file -> eval"
    echo ""
    echo "fprintf to lease file:"
    rg -n 'fprintf.*lease' "$FREEBSD/sbin/dhclient/" 2>/dev/null | head -20
    echo ""
    echo "system()/popen() calls in dhclient:"
    rg -n 'system\(|popen\(' "$FREEBSD/sbin/dhclient/" 2>/dev/null
    echo ""
    echo "eval in dhclient-script:"
    find "$FREEBSD/sbin/dhclient/" -name '*.sh' -o -name '*.in' 2>/dev/null | \
        xargs rg -n 'eval' 2>/dev/null | head -10

    # --- PREDICTIVE ORACLE: NFS RPCSEC_GSS (CVE-2026-4747) ---
    echo ""
    echo "--- [PO] NFS/RPC: buffer operations ---"
    echo "CVE-2026-4747: RPCSEC_GSS stack buffer overflow"
    echo ""
    echo "strcpy/sprintf in NFS kernel code:"
    rg -n 'strcpy\|sprintf\|strcat' "$FREEBSD/sys/fs/nfs/" 2>/dev/null | head -20
    echo ""
    echo "Stack buffers in RPCSEC_GSS:"
    rg -n 'char\s+\w+\[' "$FREEBSD/sys/rpc/" 2>/dev/null | head -20
    echo ""
    echo "memcpy with size from packet:"
    weggli 'memcpy(_, _, $size)' "$FREEBSD/sys/rpc/" 2>/dev/null | head -10

    # --- CONCURRENT PROXY: network packet parsing ---
    echo ""
    echo "--- [CP] Network packet parsing TOCTOU ---"
    echo "Multiple reads of packet data without locking:"
    rg -n 'mtod\(.*mbuf\)' "$FREEBSD/sys/netinet/" 2>/dev/null | head -10

    echo ""
    echo "--- ctags: dhclient functions ---"
    ctags -R --languages=C "$FREEBSD/sbin/dhclient/" 2>/dev/null
    echo "Functions:"
    grep '^dhclient\|^dhc_\|^parse_' tags 2>/dev/null | awk '{print $1}' | sort -u
    rm -f tags 2>/dev/null

    echo ""
    echo "--- ctags: NFS/RPC functions ---"
    ctags -R --languages=C "$FREEBSD/sys/rpc/" "$FREEBSD/sys/fs/nfs/" 2>/dev/null
    grep -E 'rpc_gss|svc_auth|nfsrvd' tags 2>/dev/null | awk '{print $1}' | sort -u
    rm -f tags 2>/dev/null
}

run_xnu() {
    echo "=============================================="
    echo "  XNU (macOS/iOS) ANALYSIS"
    echo "=============================================="

    # --- IOKit: Concurrent Proxy pattern ---
    echo ""
    echo "--- IOKit: IOUserClient interfaces ---"
    echo "Userland-kernel communication via IOKit"
    echo "Each IOUserClient subclass is an attack surface"
    echo ""
    echo "IOUserClient subclasses:"
    rg -rn 'IOUserClient' "$XNU/iokit/" 2>/dev/null | grep 'class.*:' | head -20
    echo ""
    echo "ExternalMethod dispatch tables:"
    weggli 'IOReturn $name(_, _, _, _, _)' "$XNU/iokit/" 2>/dev/null | head -10

    # --- BSD: stack network (Predictive Oracle) ---
    echo ""
    echo "--- [PO] BSD network stack: mbuf handling ---"
    echo "mbuf data manipulation without size tracking:"
    rg -n 'mtod\(.*mbuf\)' "$XNU/bsd/netinet/" 2>/dev/null | head -10
    echo ""
    echo "Copy operations in networking:"
    weggli 'memcpy(_, _, $size)' "$XNU/bsd/net/" 2>/dev/null | head -10

    # --- Mach: IPC (Concurrent Proxy) ---
    echo ""
    echo "--- [CP] Mach IPC: message handling ---"
    echo "mach_msg: shared memory between userland and kernel"
    echo "Port naming/dereference races:"
    rg -n 'ipc_port\|mach_msg\|mach_port_' "$XNU/osfmk/ipc/" 2>/dev/null | head -15

    # --- ctags: IOKit classes ---
    echo ""
    echo "--- ctags: IOKit classes ---"
    ctags -R --languages=C,c++ "$XNU/iokit/" 2>/dev/null
    echo "IOUserClient subclasses:"
    grep 'IOUserClient' tags 2>/dev/null | awk '{print $1}' | sort -u
    rm -f tags 2>/dev/null
}

case "${1:-all}" in
    freebsd) run_freebsd ;;
    xnu) run_xnu ;;
    all) run_freebsd; run_xnu ;;
    *) echo "Usage: $0 [freebsd|xnu|all]" ;;
esac
