# seccomp write_stdout Profile and Safe Syscall Patterns

CTF challenges (especially qemu-based sandboxes) sometimes install a restrictive seccomp profile that only allows `write(fd=1)` plus a handful of signal-related calls. Understanding what's blocked and how to work around it is essential for shellcode design.

## Typical write_stdout allowed syscalls

| syscall | nr (x86_64) | nr (AArch64) | Notes |
|---------|-------------|--------------|-------|
| `write` | 1 | 64 | fd must be 1 (stdout) |
| `exit` / `exit_group` | 60 / 231 | 93 / 94 | clean exit |
| `rt_sigprocmask` | 14 | 135 | signal mask |
| `rt_sigaction` | 13 | 134 | signal handlers |

Default action for everything else: `SECCOMP_RET_TRAP` → SIGSYS.

## What breaks under this profile

**futex** — blocked. This means:
- `__libc_write` in glibc calls `__pthread_enable_asynccancel` which calls `futex` internally → SIGSYS
- qemu-user's internal BQL (Big QEMU Lock) uses `futex(FUTEX_WAKE)` between its threads → SIGSYS on timer thread wakeup

**Solution for write**: use `__write_nocancel` (or the equivalent no-cancel write wrapper in glibc). It calls `svc` directly:
```
# glibc __write_nocancel — safe under write_stdout seccomp
stp x29, x30, [sp, #-16]!
sxtw x0, w0          ; sign-extend fd
mov  x8, #64         ; SYS_write (AArch64)
mov  x29, sp
svc  #0
...
ret
```

## Finding __write_nocancel in binaries

```bash
# Look for write syscall wrappers without pthread calls:
objdump -d binary | awk '/418[0-9a-f]{3}:/{p=1} p && /svc/{print; p=0}'
# Or grep for the "mov x8, #0x40" pattern near svc:
aarch64-linux-gnu-objdump -d binary | grep -B3 "svc" | grep -A3 "x8.*0x40"
```

## Checking the seccomp BPF filter installed by a binary

```bash
# Run under strace to observe prctl(SECCOMP_MODE_FILTER):
strace -e prctl ./binary 2>&1 | grep seccomp

# Or decode from disassembly: find the movq instructions building sock_filter on stack
# Each 64-bit immediate = struct sock_filter { u16 code; u8 jt; u8 jf; u32 k }
python3 -c "
import struct
def decode(v):
    code, jt, jf, k = struct.unpack('<HBBI', struct.pack('<Q', v))
    return code, jt, jf, k
# Example: 0x0000000101000015 → (0x15, 0, 1, 1) = JEQ k=1 jt=0 jf=1
"
```

## qemu-user specific: timer thread futex issue

qemu-user spawns two threads: the main emulation thread and a clock/timer thread. They synchronize via `futex`. After the sandboxed guest installs seccomp on the host (via `prctl`), the host-side futex calls from qemu's timer thread hit the seccomp filter and generate SIGSYS.

**CTF-patched qemu binaries** often disable this timer thread or use a different synchronization mechanism. If your shellcode causes a SIGSYS locally but works on the remote server, this is likely why — the remote qemu is patched.

**Workaround for local testing**: run the challenge binary directly without the qemu timer thread, or accept that local testing will crash on the futex call while remote succeeds.

## Verifying your shellcode doesn't trigger blocked syscalls

```bash
# Run locally with strace to see what syscalls your shellcode makes:
strace -f qemu-aarch64 ./binary 2>&1 | grep -E "futex|write|exit|SIG"

# If you see:
#   futex(...) = -1 ENOSYS  → blocked by seccomp → SIGSYS
#   write(1, ...) = N       → allowed ✓
```
