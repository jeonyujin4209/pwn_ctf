# Decoding Inline seccomp-BPF Filters from Disassembly

When a binary installs a seccomp filter, the BPF program is often built inline on the stack as a sequence of `movq $imm64, offset(%rbp)` instructions, then handed to `prctl(SECCOMP_MODE_FILTER, &fprog)`. Decoding it from disasm:

## struct sock_filter layout

```c
struct sock_filter {
    __u16 code;   // opcode
    __u8  jt;     // jump-if-true PC offset
    __u8  jf;     // jump-if-false PC offset
    __u32 k;      // immediate
};   // 8 bytes
```

On x86_64 the immediates are little-endian, so a `movabs $0x101000015, %rbx` writing `0x0000000101000015` as 8 LE bytes `15 00 00 01 01 00 00 00` decodes to `code=0x15, jt=0, jf=1, k=1`.

## Decoder snippet

```python
import struct
def decode(v):
    code, jt, jf, k = struct.unpack('<HBBI', struct.pack('<Q', v))
    return code, jt, jf, k
```

## Common opcodes

| code | meaning |
|------|---------|
| `0x20` | `BPF_LD\|BPF_W\|BPF_ABS` — load 32-bit word at offset `k` of seccomp_data |
| `0x15` | `BPF_JMP\|BPF_JEQ\|BPF_K` — if `A == k` jump `jt` else jump `jf` |
| `0x35` | `BPF_JMP\|BPF_JGE\|BPF_K` |
| `0x06` | `BPF_RET\|BPF_K` — return `k` |

`seccomp_data` layout (`__u32 nr; __u32 arch; __u64 ip; __u64 args[6];`):

| Offset `k` | Field |
|-----|-------|
| 0 | syscall nr |
| 4 | audit arch |
| 8 | instruction pointer |
| 16 | args[0] |
| 24 | args[1] |
| ... | |

## SECCOMP_RET_* action constants

| k value | action | effect |
|---------|--------|--------|
| `0x7fff0000` | `ALLOW` | run the syscall |
| `0x7ffc0000` | `LOG` | run + audit log |
| `0x7ff00000` | `TRACE` | notify tracer |
| `0x7fc00000` | `USER_NOTIF` | user-space supervisor |
| `0x00050000` \| errno | `ERRNO` | return `-errno` |
| `0x00030000` | `TRAP` | deliver SIGSYS to thread |
| `0x80000000` | `KILL_PROCESS` | terminate process |
| `0x00000000` | `KILL_THREAD` (legacy `KILL`) | terminate thread |

Mask `0xffff0000` selects the action; lower 16 bits carry the errno for `ERRNO`.

## Typical allow-list filter shape

```
[0] LD_W_ABS  k=0                        ; A = syscall_nr
[1] JEQ k=N1  jt=0 jf=1   →  [3]         ; nr == N1?
[2] RET k=ALLOW
[3] JEQ k=N2  jt=0 jf=1   →  [5]
[4] RET k=ALLOW
...
[2n+1] RET k=TRAP                         ; default
```

If you see this template, just list the `k`s on the odd JEQ lines — those are the allowed syscall numbers. The action on the even RETs is the allow path; the final RET is the deny action.

## Identifying the arch the filter targets

Real-world filters usually validate `arch` (offset 4) against `AUDIT_ARCH_X86_64=0xc000003e`, `AUDIT_ARCH_AARCH64=0xc00000b7`, etc., before checking `nr`. If absent, the filter assumes single-arch — and the syscall numbers are for the **host running the process** (which, under qemu-user, is the host arch, not the guest's).

## Cross-referencing syscall numbers

```bash
# Linux source: arch/<arch>/include/uapi/asm/unistd.h or syscall.tbl
# Quick lookup from headers on the host:
ausyscall x86_64 0    # → read
ausyscall x86_64 257  # → openat
```

`ausyscall` is from `audit-libs-tools`. For non-host architectures, look at the kernel's `arch/<arch>/kernel/syscalls/syscall.tbl`.
