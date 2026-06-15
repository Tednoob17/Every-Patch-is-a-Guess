# Semgrep patterns -- Predictive Oracles

Targets: eBPF verifier, seccomp-BPF, KVM emulator, WASM validator, JIT backends.

## Patterns

| Rule | CVE Reference | What it detects |
|------|---------------|-----------------|
| `scalar32-bounds` | CVE-2020-27194, CVE-2021-3490 | 64-bit bound fields (smin_value/umin_value) inside scalar32_* functions |
| `reg-type-may-be-null` | CVE-2022-23222 | Pointer arithmetic on nullable (OR_NULL) types before null check |
| `imprecise-offset` | CVE-2023-2163 | !reg->precise used as memory offset -- verifier pruning bypass |
| `adjacent-verifier-domain` | General | Precision and bounds tracking diverging across verifier passes |
| `is-branch-taken-pruning` | General | Pruning decisions that may skip bounds checking |
| `jit-verifier-divergence` | General | JIT backend behavior may diverge from verifier's semantic model |

## Seams to audit

1. ALU32 helpers (scalar32_*) that use 64-bit bounds instead of 32-bit
2. is_branch_taken() pruning decisions where not all state dimensions are checked
3. JIT backends for flag/truncation/overflow behavior vs verifier model
4. OR_NULL type arithmetic without null check in adjust_ptr_min_max_vals
5. regsafe() return paths that skip bounds checking for !precise registers

## Workflow after any patch

```
# Find all scalar32 helpers using potentially wrong bounds
ctags -R kernel/bpf/ && grep 'scalar32_min_max' tags

# Check weggli for all OR_NULL patterns
weggli 'reg_type_may_be_null(_)' kernel/bpf/verifier.c

# Find pruning shortcuts
weggli 'if (!reg->precise) { return true; }' kernel/bpf/verifier.c

# Check all JIT backends for this instruction
semgrep --pattern 'case BPF_ALU | BPF_$OP' arch/*/net/
```
