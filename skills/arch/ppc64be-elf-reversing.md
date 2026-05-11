# Reversing PowerPC64 BE (ELF V1) Binaries

Notes for RE'ing big-endian PPC64 ELF V1 binaries (statically linked or otherwise) under `objdump`/`readelf`.

## Identifying

```bash
file ./bin
# elf64-powerpc, "MSB", "Power ELF V1 ABI" → BE, ABI v1
# elf64-powerpc, "LSB", "OpenPOWER ELF V2 ABI" → LE, ABI v2 (no .opd)
```

## The `.opd` section: function descriptors (ABI V1 only)

In ELF V1, a global function symbol's address points into `.opd`, **not** the actual code. Each entry is 24 bytes (3 quadwords, big-endian):

| Offset | Field |
|--------|-------|
| 0 | text entry address |
| 8 | TOC base (`r2`) |
| 16 | environment pointer (`r11`) |

So `main` in `objdump -t`:

```
00000000100da970 g  F .opd  00000000000001b4 main
```

points to `.opd`, not text. Read the first quadword to get the real entry:

```bash
python3 -c "
import struct
data = open('bin','rb').read()
# Find file offset of .opd VA -> use program headers
# (LOAD segment containing .opd: VA=base_va offset=base_off; file_off = va - base_va + base_off)
va = 0x100da970; base_va = 0x100d67b8; base_off = 0x0d67b8
o = va - base_va + base_off
entry, toc = struct.unpack('>QQ', data[o:o+16])
print(hex(entry), hex(toc))
"
```

Then disassemble at the entry:

```bash
objdump -d --start-address=0x10000f54 --stop-address=0x10001110 bin
```

`objdump` labels the section's disassembly with `.funcname` (note the leading dot) — that prefix is the convention for "the text body, not the .opd descriptor".

## Calling convention

- Args: `r3..r10`.
- Return: `r3` (and `r4` for 128-bit returns).
- Callee-saved: `r1` (sp), `r2` (TOC), `r14..r31`, `f14..f31`.
- LR is saved at `r1 + 16` of the caller's frame on entry (each function does `mflr r0; std r0, 16(r1); stdu r1, -frame(r1)`).
- Canary lives in TLS: `ld r9, -28688(r13)` (r13 is the thread pointer) is the canonical load.

## Reading a typical prologue

```
mflr   r0
std    r0, 16(r1)           ; save LR
std    r31, -8(r1)          ; save r31
stdu   r1, -N(r1)           ; allocate N-byte frame, atomically link sp
mr     r31, r1              ; r31 = frame pointer
std    r2, 40(r1)           ; (sometimes) save TOC for indirect calls
```

`r31` is the conventional frame pointer in unoptimized PPC64 code. Local-variable accesses are `ld/std rX, off(r31)`.

## Indirect calls through OPD-like descriptors

```
ld     r10, 0(r9)           ; r10 = code addr
mtctr  r10
ld     r11, 16(r9)          ; r11 = env
ld     r2, 8(r9)            ; r2 = TOC
bctrl
```

This is the standard ELF V1 indirect-call pattern. Useful for recognizing shellcode-launchers, vtable calls, and function pointers.

## Pulling info from stripped binaries via DWARF

If symbol table is stripped but DWARF info remains (`file` says "with debug_info"):

```bash
readelf --debug-dump=info bin | grep -B1 -A5 "DW_AT_name.*funcname"
# Look for DW_AT_low_pc / DW_AT_high_pc on DW_TAG_subprogram.
# Inlined functions appear as DW_TAG_inlined_subroutine with DW_AT_abstract_origin
# pointing to the DIE; DW_AT_entry_pc gives the inlined site's address.
```

## Useful one-liners

```bash
# All function symbols, sorted by address (uses .opd entries):
objdump -t bin | awk '$4=="F"{print}' | sort

# Strings near code (useful for prompts/paths/flags):
strings -a bin | grep -E "^/|flag|file|path"

# Check protections without checksec:
readelf -lW bin | grep -E "GNU_STACK|GNU_RELRO"
# No GNU_STACK header → kernel default applies; under qemu-user that's often RWX.
```
