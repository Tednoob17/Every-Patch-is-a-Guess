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
weggli '{ not: nft_is_active_next(_, _); nft_is_active(_, _); }' net/netfilter/

# Union pointer stride check
weggli '{ union { _; _; } *$ptr; $ptr[$idx]; }' net/netfilter/

# Switch fallthrough
weggli '{ switch(_) { default: switch(_) { ... } fallthrough; ... } }' net/netfilter/
```
