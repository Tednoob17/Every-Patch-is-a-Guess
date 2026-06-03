# Semgrep patterns — Predictive Oracles

Targets: eBPF verifier, seccomp-BPF, KVM emulator, WASM validator.

## Patterns

- `scalar32_*` helpers reading 64-bit fields (smin_value/umin_value)
- `!reg->precise` used as memory offset
- Incomplete tnum subreg checks
