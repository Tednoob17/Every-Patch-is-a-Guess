# Weggli patterns -- Concurrent Proxies

## Queries

```
'{ $a=$sqe->$f; ...(2)... $b=$sqe->$f; }'  # multiple reads of same field
'fdget(_)'                                   # file ref in async path
'io_unpin_pages|io_free_page_table|kfree(req->bufs)'  # cleanup without tracking
'IORING_UNREGISTER_$(op)'                    # unregister paths
```

## Usage

```bash
# TOCTOU: multiple SQE reads
weggli '{ READ_ONCE($sqe->_); READ_ONCE($sqe->_); }' io_uring/

# fdget candidates (check for matching fput/fdput manually)
weggli 'fdget(_)' io_uring/

# Cleanup without completion tracking
weggli 'io_unpin_pages(_, _)' io_uring/
weggli 'io_free_page_table(_, _)' io_uring/

# All unregister ops (parallel path enumeration)
weggli 'IORING_UNREGISTER_$(op)' io_uring/
```
