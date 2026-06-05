# Weggli patterns -- Predictive Oracles

## Queries

```
'if (!$reg->precise) { return true; }'
'{ $a->umin_value ... $a->smin_value }'  # using 64-bit in 32-bit helper
'reg_type_may_be_null(_)'                # nullable ptr arithmetic
```

## Usage

```bash
# Imprecise pruning (CVE-2023-2163)
weggli 'if (!$reg->precise) { return true; }' kernel/bpf/verifier.c

# OR_NULL type references (CVE-2022-23222)
weggli 'reg_type_may_be_null(_)' kernel/bpf/verifier.c

# All scalar32 helpers for audit
weggli 'scalar32_min_max_and(_, _)' kernel/bpf/verifier.c
weggli 'scalar32_min_max_or(_, _)' kernel/bpf/verifier.c
weggli 'scalar32_min_max_xor(_, _)' kernel/bpf/verifier.c

# Check JIT backends for vliw instructions
weggli 'case BPF_ALU | BPF_$(op)' arch/x86/net/
```
