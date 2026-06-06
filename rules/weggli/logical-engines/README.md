# Weggli patterns -- Logical Engines

## Queries

```
'{_deactivate($OBJ); ... free($OBJ);}'
'nft_is_active({e}, {e})'     # candidates if NOT nft_is_active_next
'$ptr[$idx].$member'          # union pointer array access (stride check)
'{ _switch(_) { ... _switch(_) { ... } fallthrough; } }'  # nested fallthrough
```

## Usage

```bash
# Deactivation-followed-by-free check (general)
weggli '{_deactivate($obj); ... _free($obj);}' net/netfilter/

# Generation check twins
# weggli cannot exclude function calls natively (not: broken for fn-call patterns)
# Use semgrep or coccinelle instead:
#   semgrep --config rules/semgrep/logical-engines/is-active-without-next.yml
#   spatch --sp-file rules/coccinelle/find-unpaired-active.cocci
# For a quick (line-level) weggli-only check:
weggli 'nft_is_active(_, _)' net/netfilter/ | grep -v nft_is_active_next

# Union pointer stride check
weggli '{ union { _; _; } *$ptr; $ptr[$idx]; }' net/netfilter/

# Switch fallthrough
weggli '{ switch(_) { default: switch(_) { ... } fallthrough; ... } }' net/netfilter/
```
