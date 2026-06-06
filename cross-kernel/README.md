# Cross-Kernel Validation

The framework is validated against FreeBSD and XNU (macOS/iOS) in addition
to Linux. This directory documents the mappings. The source trees themselves
are external dependencies (not vendored) — populate them from the links below.

## FreeBSD

| Family | Component | Bug Pattern | Example CVE |
|--------|-----------|-------------|-------------|
| Logical Engine | dhclient lease writing | Unsanitized DHCP fields persisted → eval in shell | CVE-2026-42511 |
| Predictive Oracle | kernel NFS RPCSEC_GSS | Stack buffer overflow in GSS API validation | CVE-2026-4747 |
| Concurrent Proxy | network packet parsing | mbuf data read without locking across cores | — |

### CVE-2026-42511: dhclient Logic Flaw (Logical Engine)

**Pattern:** User-controlled DHCP fields (`lease->filename`, `lease->server_name`)
are written verbatim to `/var/db/dhclient.leases.<if>` via `fprintf`. The
lease file is then sourced by `dhclient-script` via `eval`, achieving RCE
as root.

**Framework classification:** Logical Engine — the lease lifecycle has a gap:
DHCP parsing → lease file writing → shell eval. The "abort path" (what if
the DHCP field contains shell metacharacters?) is missing.

**Detection:**
```bash
# Find fprintf to lease/db files with user data
weggli 'fprintf($file, "  $format $user_field;"' sbin/dhclient/

# Find eval in shell scripts
rg -n 'eval' sbin/dhclient/*.sh

# Find system/popen in dhclient
weggli 'system(_)' sbin/dhclient/
```

### CVE-2026-4747: RPCSEC_GSS Stack Overflow (Predictive Oracle)

**Pattern:** Stack buffer overflow in kernel NFS GSS authentication handling.
The verifier (GSS API) doesn't track buffer sizes correctly — a classic
semantic gap between what the API checks and what the implementation does.

**Framework classification:** Predictive Oracle — the GSS security layer
predicts that incoming RPC messages are safe to process, but the buffer
size tracking is incomplete.

**Detection:**
```bash
# Find stack buffers in NFS/RPC code
rg -n 'char\s+\w+\[' sys/fs/nfs/ sys/rpc/

# Find memcpy with sizes from packet data
weggli 'memcpy(_, _, $size)' sys/rpc/

# Find strcpy/sprintf in kernel NFS
rg -n 'strcpy\|strcat\|sprintf' sys/fs/nfs/
```

## XNU (macOS/iOS)

| Family | Component | Bug Pattern | Example |
|--------|-----------|-------------|---------|
| Concurrent Proxy | IOKit IOUserClient | Userland-kernel shared memory → TOCTOU | — |
| Concurrent Proxy | Mach IPC | mach_msg: port naming vs dereference race | — |
| Predictive Oracle | BSD network mbuf | mtod() conversions without size tracking | — |

### IOKit: IOUserClient (Concurrent Proxy)

IOUserClient subclasses create shared memory channels between userland and
kernel. The pattern matches the paper's Concurrent Proxy:
- Validation at `open()` time may differ from `IOConnectCallMethod()` time
- Shared memory buffers can be modified by userland after validation

**Detection:**
```bash
# Find IOUserClient subclasses
rg -n 'class.*:.*public.*IOUserClient' iokit/

# Find ExternalMethod implementations
weggli 'IOReturn $name(OSObject *, void *, IOExternalMethodArguments *, void *, void *)' iokit/

# Find copyin/copyout from userland
weggli 'copyin(_, _, _)' iokit/
```

### Mach IPC (Concurrent Proxy)

Mach messages are passed through shared memory. Port naming, dereferencing,
and message processing happen in separate steps — a classic TOCTOU window.

**Detection:**
```bash
# Find port lifecycle functions
rg -n 'ipc_port_release\|ipc_port_dealloc\|ipc_port_make_send' osfmk/ipc/

# Find mach_msg processing
rg -n 'mach_msg_overwrite_t\|mach_msg_receive' osfmk/ipc/
```

## Tips for Cross-Kernel Research

1. **FreeBSD** focuses on: dhclient, NFS/RPC, pf/ipfw, jail, capsicum
2. **XNU** focuses on: IOKit drivers, Mach IPC, BSD networking, MAC Framework
3. The framework works identically — classify first, then find structural gaps
4. Use `weggli` + `ctags` + `rg` as primary tools (same as Linux)
