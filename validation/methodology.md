# Full Methodology: Differential Trust Analysis

## Step 1 -- Target Profiling

Classify the component by answering three diagnostic questions:

| Question | Logical Engine | Predictive Oracle | Concurrent Proxy |
|----------|---------------|-------------------|------------------|
| Manages objects with explicit lifecycles? | Yes | No | Sometimes |
| Analyzes input before execution? | No | Yes | No |
| Shares memory with minimal sync? | No | No | Yes |

When multiple families apply, select the one whose characteristic failure best explains why the patch failed.

### Family-Specific Indicators

**Logical Engine Indicators:**
- Functions: `_create()`, `_destroy()`, `_abort()`, `_rollback()`, `_deactivate()`
- Fields: `genmask`, `refcount`, generation counters
- Patterns: Transactional commit/rollback, state machines, object pools

**Predictive Oracle Indicators:**
- Functions: `check_*()`, `verify_*()`, `validate_*()`, `is_safe_*()`
- Components: Verifiers, JIT compilers, type checkers, static analyzers
- Patterns: Abstract interpretation, bounds tracking, type tracking

**Concurrent Proxy Indicators:**
- Functions: `submit_*()`, `async_*()`, `completion_*()`
- Components: io_uring, vhost, GPU command submission, AF_XDP
- Patterns: Shared memory rings, zero-copy, fast-path optimizations

## Step 2 -- Assumption Extraction

Read the patch diff and extract the developer's implicit invariant:

```bash
# Extract the patch
git show <fix_commit> > fix.patch

# Show all added lines
grep "^+" fix.patch | grep -v "^+++" | head -40

# Find structure changes
grep "^+" fix.patch | grep "struct\|->use\|->refcount\|genmask"

# Find the logical invariant
grep "^+" fix.patch | grep "if\|lock\|atomic\|spin_lock\|mutex"
```

### Common Assumption Patterns by Family

**Logical Engine Assumptions:**
- "Holding X lock during Y prevents all concurrent Z"
- "Generation checking in function X is correct for all paths"
- "Cleanup is symmetric: for every _create there is a _destroy"

**Predictive Oracle Assumptions:**
- "Fixing bounds tracking for sub-operation X makes the full domain correct"
- "Type checking in one analysis pass covers all code paths"
- "The JIT backend does not introduce new semantics"

**Concurrent Proxy Assumptions:**
- "Validation at submission time guarantees safety at completion time"
- "Hardening one resource mechanism protects all parallel mechanisms"
- "A single read of shared memory is sufficient"

## Step 3 -- Assumption Violation Search

### For Logical Engines

```bash
# Find all deactivation functions -- were they all patched?
semgrep --pattern 'nft_setelem_$VERB($NET, $SET, $ELEM)' \
    net/netfilter/nf_tables_api.c

# Compare nft_is_active vs nft_is_active_next usage
ctags -R net/netfilter/ && grep "nft_is_active\b" tags | grep -v "_next"

# Find abort/rollback paths
weggli '{ $abort(...); free($obj); }' net/netfilter/

# Find asymmetric refcount operations
semgrep --config semgrep-rules/logical-engines/refcount-asymmetry.yml
```

### For Predictive Oracles

```bash
# Flag 64-bit field usage in 32-bit helper functions
semgrep --config semgrep-rules/predictive-oracles/scalar32-bounds.yml

# Find imprecise registers used as memory offsets
semgrep --config semgrep-rules/predictive-oracles/imprecise-offset.yml

# List all ALU32 helper functions
ctags -R kernel/bpf/ && grep 'scalar32_' tags

# Compare verifier passes -- type tracking vs. state pruning
git log --all --grep="verifier\|bpf" -- kernel/bpf/verifier.c
```

### For Concurrent Proxies

```bash
# Find multiple reads of the same SQE field
weggli '{ $a=$sqe->$f; ... $b=$sqe->$f; }' io_uring/

# Find recently added fast-path optimizations
git log --all --since="2024-01-01" \
    --grep="fast path\|optimize\|avoid lock\|zero-copy" \
    -- io_uring/ drivers/ | head -30

# Find cancellation/cleanup paths
ctags -R io_uring/ && grep 'io_cancel\|io_kill\|io_req_complete' tags

# Check for independent resource mechanisms
semgrep --config semgrep-rules/concurrent-proxies/multiple-reads.yml
```

## Step 4 -- Primitive Reconstruction

Transform the assumption violation into a usable exploitation primitive:

| Violation Pattern | Potential Primitive |
|------------------|-------------------|
| State desync in cleanup path | Use-After-Free |
| Missing generation check | Double-Free |
| Wrong bounds in ALU tracking | Out-of-Bounds R/W |
| Verifier pruning with imprecise state | Out-of-Bounds R/W |
| TOCTOU in SQE processing | Type confusion / OOB |
| Pages unpinned but still accessible | UAF / Info Leak |

## The Hunting Checklist

1. **What family is this?** -- Classify before hunting
2. **What are the nominal and exceptional paths?** -- Focus on abort/cancel/cleanup
3. **What does each function assume about its input?** -- Read the first 10 lines
4. **Is the fix symmetric?** -- Find all structural twins
5. **What changed recently for performance?** -- New optimizations removed barriers
