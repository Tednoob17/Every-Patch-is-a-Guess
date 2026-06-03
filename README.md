# The Art of Bypassing CVE Fixes

Companion repository for the Phrack paper "Security is failure: The Art of Bypassing CVE Fixes".

## Structure

```
paper/                          # Paper source (txt + future PDF)
rules/                          # Semgrep & weggli patterns by family
  semgrep/                      #  logical-engines, predictive-oracles, concurrent-proxies
  weggli/                       #  same structure
classifier/                     # Cross-family classifier (Q1/Q2/Q3 → score)
  features/
validation/                     # Quantitative validation dataset + scripts
  scripts/                      #  run-weggli.sh, run-ctags.sh, grep-based-analysis.sh
  results/                      #  CVE mappings (01-06 case studies)
  kernel-7.1.0-rc1/            #  Findings on Linux 7.1.0-rc1
  methodology.md               #  Full methodology guide
cross-kernel/                   # Framework applied to FreeBSD, XNU, ...
  freebsd/                      #  bhyve, capsicum, etc.
  xnu/                          #  IOKit, sandbox, mach_msg
patch-gap/                      # Temporal patch-gap analysis
  scripts/                      #  track_backport_delay.py
```

## Requirements

- `weggli` >= 0.2.4 (`cargo install weggli`)
- `universal-ctags` >= 5.0 (`apt install universal-ctags`)
- `semgrep` >= 1.0.0 (`pip3 install semgrep`)
- Linux kernel source tree (tested on v7.1.0-rc1)

## Quick Start

```bash
# Point to your kernel source
export KERNEL=$HOME/linux

# Run weggli analysis across all three families
./validation/scripts/run-weggli.sh $KERNEL

# Run ctags structural analysis
./validation/scripts/run-ctags.sh $KERNEL

# Run grep-based analysis (fallback if semgrep unavailable)
./validation/scripts/grep-based-analysis.sh $KERNEL
```

## Validated on Linux 7.1.0-rc1

| Family | Pattern | Finding |
|--------|---------|---------|
| Logical Engine | `nft_is_active()` without `_next` | 9 sites (CVE-2024-1085 pattern) |
| Logical Engine | `nft_setelem_*` structural twins | 22 functions including catchall |
| Predictive Oracle | `scalar32_min_max_*` scatter | 14 ALU32 helpers |
| Predictive Oracle | `OR_NULL` type tracking | Multiple in kernel/bpf/ |
| Concurrent Proxy | `sqe->` TOCTOU reads | Multiple READ_ONCE sites |
| Concurrent Proxy | Buffer registration parallelism | rsrc.c + kbuf.c paths |
