# CVE Mappings -- Validated Against the Framework

This directory documents how the three-family framework maps to real-world
CVEs. Each case study from the paper is documented with:

- The **original CVE** and its fix
- The **bypass CVE** that exploited the fix's structural gap
- The **framework analysis**: family classification, assumption, blind spot
- The **tool commands** that identify the pattern

## Case Studies from the Paper

| # | Original CVE | Bypass CVE | Family | Root Pattern |
|---|-------------|-----------|--------|-------------|
| 1 | CVE-2023-4244 | CVE-2024-1085 | Logical Engine | Structural Symmetry Bypass |
| 2 | CVE-2020-27194 | CVE-2021-3490 | Predictive Oracle | Architectural Scatter |
| 3 | CVE-2022-23222 | CVE-2023-2163 | Predictive Oracle | Adjacent Verifier Domain |
| 4 | CVE-2023-35001 | CVE-2024-1086 | Logical Engine | Isolated Call-Site Validation |
| 5 | CVE-2021-20226 | CVE-2021-3491 | Concurrent Proxy | Independent Code Paths |
| 6 | CVE-2023-2598 | CVE-2024-0582 | Concurrent Proxy | Parallel Resource Mechanisms |

## Cross-Domain Mappings

| Original CVE | Bypass CVE | Family | Ecosystem |
|-------------|-----------|--------|-----------|
| CVE-2025-33073 | CVE-2025-58726 -> CVE-2026-26119 | Concurrent Proxy + Logical Engine | Windows Kerberos |
| CVE-2025-23084 | CVE-2025-27210 + UNC bypass | Predictive Oracle | Node.js |
| CVE-2024-52046 | CVE-2026-41409 -> CVE-2026-42778 | Logical Engine | Apache MINA |

## Additional CVEs Found via Framework

*(See individual files for details)*
