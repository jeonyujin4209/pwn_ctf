# Custom qemu-user Sandboxes in CTF

Pattern: a CTF binary runs under a patched `qemu-*` user-mode emulator that intercepts a magic `prctl` and installs a seccomp filter on the **host** to limit which host syscalls the guest's translated syscalls can reach. The trick is to RE the qemu and figure out (a) what's allowed and (b) what side-effect host syscalls qemu makes that you must not trigger.

## Recognizing the pattern

1. CTF ships a `qemu-<arch>` binary alongside the target ELF.
2. The target ELF calls `prctl(0xMAGIC, ...)` (commonly `0x1337`/`0x1338`) before running user-controlled code.
3. `prctl` returns 0 even though the option isn't a real `PR_*` constant → it's a qemu hook.

## Reversing the qemu hook

The shipped qemu is usually built from upstream qemu with a small patch in `linux-user/syscall.c::do_prctl`. It tends to keep debug info (`file` says "with debug_info"). Pull function names via DWARF even when stripped:

```bash
readelf --debug-dump=info qemu-* | grep -B1 -A8 "sandbox\|do_prctl"
```

Find the `cmp $0xMAGIC, %rbx` (or equivalent — first guest arg lands in some host reg) in `.text` and look at the conditional jumps. Each branch typically calls an inlined `init_sandbox_<profile>` helper that:

1. Builds a BPF program on the host stack.
2. Calls `prctl(PR_SET_NO_NEW_PRIVS=38, 1)`.
3. Calls `prctl(PR_SET_SECCOMP=22, SECCOMP_MODE_FILTER=2, &fprog)`.

## Decoding the inline BPF filter

The compiler often emits the `sock_filter` array as a sequence of `movq $imm, off(%rbp)` instructions. Each `sock_filter` is 8 bytes packed as:

```
struct sock_filter { __u16 code; __u8 jt; __u8 jf; __u32 k; };  /* little-endian on x86_64 */
```

Quick decoder:

```python
import struct
def decode(v):
    code, jt, jf, k = struct.unpack('<HBBI', struct.pack('<Q', v))
    return code, jt, jf, k
```

Common opcodes / actions:

| Hex | Meaning |
|-----|---------|
| `0x20` | `BPF_LD\|BPF_W\|BPF_ABS` (load syscall_nr at k=0) |
| `0x15` | `BPF_JMP\|BPF_JEQ\|BPF_K` (jt/jf are PC offsets) |
| `0x06` | `BPF_RET\|BPF_K` |
| k=`0x7fff0000` | `SECCOMP_RET_ALLOW` |
| k=`0x00030000` | `SECCOMP_RET_TRAP` (kernel sends SIGSYS → process dies) |
| k=`0x00050000` | `SECCOMP_RET_ERRNO` |
| k=`0x80000000` | `SECCOMP_RET_KILL_PROCESS` |

Typical allow-listed host syscall numbers (x86_64): 0=read, 1=write, 2=open, 3=close, 9=mmap, 60=exit, 231=exit_group, 257=openat.

## Guest-vs-host syscall numbers

The seccomp filter applies to **host** syscalls (e.g. x86_64), not the **guest** syscalls (e.g. PPC64/ARM/MIPS) you issue in shellcode. qemu translates each guest syscall into one or more host syscalls. So if the filter allows `openat(257)`, you may issue guest `open` (PPC64=5) and qemu will translate that to `openat` for you.

## The `/usr/gnemul/<arch>/` path-translation trap

qemu-user's `path()` function (in `util/path.c`) prepends an emulation prefix and calls **`access(prefix_path, F_OK)`** to decide whether to use the prefixed version. This happens on every **absolute** path you pass to file syscalls.

`access` is host syscall 21 — almost never in a CTF allow-list. So any absolute-path `open("/flag")` is killed by SIGSYS before the open even happens.

**Workaround: use a relative path.** `path()` short-circuits when `name[0] != '/'` and returns the string unchanged. So `open("flag", ...)` reaches `safe_openat(AT_FDCWD, "flag", ...)` cleanly.

Trace what's actually happening on the host:

```bash
strace -f -o trace.out ./qemu-* ./target < payload
# Look for the SIGSYS line: it names si_syscall=__NR_<name>
```

## Workflow

1. Run binary, identify the magic prctl(option, arg).
2. RE qemu to find the option's branch and which `init_sandbox_*` profile it installs.
3. Decode the BPF list of allowed syscall numbers (host arch).
4. Cross-reference against the guest syscalls you plan to use and what auxiliary syscalls qemu makes during translation.
5. For file paths: prefer relative paths to dodge the `access()` trap. If you must use absolute, find a syscall path that doesn't go through `path()` (e.g. via an already-open dirfd).
6. Remember the mmap region holding your shellcode may be R+X (not RWX) by the time you run — use the guest stack for writable scratch.
