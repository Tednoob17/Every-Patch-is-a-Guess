# Semgrep patterns — Concurrent Proxies

Targets: io_uring, vhost-net, GPU submission, V4L2, RDMA.

## Patterns

- Two reads of same `sqe->$FIELD` in one function
- `fdget()` without matching `fget()` / refcount
- Cancel/cleanup paths missing resource release
