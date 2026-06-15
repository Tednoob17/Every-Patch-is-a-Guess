# Triage Guidance: False Positive Management

Static analysis (semgrep, weggli, ctags) produces candidates, not
confirmed vulnerabilities. Use this heuristic to prioritize triage.

## Step 1 -- Priority Score

Score each candidate 0-10:

| Factor | +1 if | +2 if |
|--------|-------|-------|
| **CVE history** | Subsystem had kernel CVE in last 2 years | Subsystem had CVE matching same family |
| **Code churn** | > 20 commits/month in subsystem | >50 commits/month |
| **Patch age** | Fix is in last 3 releases | Fix is in last release |
| **Twin distance** | Similar function in same file | Twin is in *different* file (harder to notice) |
| **Tool severity** | semgrep severity=WARNING | semgrep severity=ERROR |
| **Stack trace** | Bug referenced crash in this path | Bug had working PoC |
| **Merge status** | Patch in -next but not -stable | Patch in -stable backport queue |

Threshold: score >= 6 means investigate; score >= 8 means prioritize.

## Step 2 -- Candidate Validation Checklist

Before investing in PoC development:

- [ ] Can you trace a path from userspace to the candidate function?
- [ ] Is the candidate function reachable with unprivileged permissions?
- [ ] Does the structurally equivalent path exist in the same kernel build?
- [ ] Can you construct a sequence that hits the unpatched path but not
      the patched path?
- [ ] Is there a CONFIG option that disables the vulnerable path?

## Step 3 -- Scope Bounds

- **Logical Engines**: Focus on abort/rollback/cleanup paths first.
  These are least tested and most likely to miss invariants.
- **Predictive Oracles**: Focus on recently added instruction classes
  (BPF_ATOMIC, bpf_loop, new LSM hooks). New code has fewer
  accumulated correctness proofs.
- **Concurrent Proxies**: Focus on recently added fast paths and
  parallel resource mechanisms (registration ops added in last 2
  releases).

## Step 4 -- When to Abandon a Candidate

Abandon if:
- Candidate function is `static` and called from only one site (low
  structural twin probability)
- Patch explicitly mentions the candidate function was considered
  and dismissed ("// This path is safe because...")
- The candidate path is disabled by default (CONFIG_...=n)
- The candidate is in __init code (only runs at boot)
