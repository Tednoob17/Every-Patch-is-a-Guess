# Weggli patterns — Concurrent Proxies

## Queries

```
'{ $a=$sqe->$f; ...(2)... $b=$sqe->$f; }'  # multiple reads of same field
```
