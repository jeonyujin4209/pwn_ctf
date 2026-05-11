# Brute-Forcing glibc Scatter-Flag Challenges

A recurring CTF pattern: binary reads a flag, uses `srandom(seed)` with a 4-byte `/dev/urandom` seed, then scatters flag bytes into a large mmap using `rand() & MASK` with collision-avoidance. You observe the mmap contents (via shellcode) and must recover the 32-bit seed to reconstruct character order.

## The scatter algorithm (glibc rand / srandom)

```c
srandom(seed);                  // seed from /dev/urandom — 32-bit unknown
uint8_t *mmap = mmap(NULL, SIZE, PROT_READ|PROT_WRITE, ...);
for (int i = 0; i < flag_len; i++) {
    uint32_t pos = rand() & MASK;
    while (mmap[pos]) pos = rand() & MASK;   // skip collisions
    mmap[pos] = flag[i];
}
```

After shellcode scans the mmap you get `N` `(offset, byte)` pairs in **scatter order** (not flag order).

## Brute force strategy

1. **Collect observations** — scan the mmap with shellcode, emit `(u32 offset, u8 value)` pairs for every non-zero byte.
2. **Pre-filter** — for each candidate seed, check that the first `rand() & MASK` lands on one of the observed offsets. Reduces deep checks by `N/SIZE`.
3. **Full verify** — simulate the scatter with the candidate seed; confirm all observed offsets appear among the generated positions.
4. **Reconstruct** — re-run the simulation; map positions back to bytes in generation order → flag string.

## glibc TYPE-3 srand/rand (31-word state, SEP=3)

```c
#define DEG 31
#define SEP 3

static inline void my_srand(int32_t st[31], unsigned seed) {
    int64_t w = seed ? (int64_t)seed : 1;
    st[0] = (int32_t)w;
    for (int i = 1; i < 31; i++) {
        w = (16807LL * w) % 2147483647LL;
        st[i] = (int32_t)w;
    }
    // 310 warm-up iterations (10 × 31-step cycles) — unroll for speed:
    for (int c = 0; c < 10; c++)
        for (int i = 0; i < 31; i++) st[(i+3)%31] += st[i];
}

// Advance one step; fi starts at SEP=3, ri starts at 0
#define RAND_ONE(st, fi, ri, out) do {   \
    (st)[fi] += (st)[ri];                \
    (out) = (uint32_t)(st)[fi] >> 1;     \
    if (++(fi) == 31) (fi) = 0;          \
    if (++(ri) == 31) (ri) = 0;          \
} while(0)
```

**Unrolled 31-step macro** (paste 10× into `my_srand` for maximum speed):
```c
#define STEP31(s) \
    (s)[3]+=(s)[0];(s)[4]+=(s)[1];(s)[5]+=(s)[2];(s)[6]+=(s)[3]; \
    (s)[7]+=(s)[4];(s)[8]+=(s)[5];(s)[9]+=(s)[6];(s)[10]+=(s)[7]; \
    (s)[11]+=(s)[8];(s)[12]+=(s)[9];(s)[13]+=(s)[10];(s)[14]+=(s)[11]; \
    (s)[15]+=(s)[12];(s)[16]+=(s)[13];(s)[17]+=(s)[14];(s)[18]+=(s)[15]; \
    (s)[19]+=(s)[16];(s)[20]+=(s)[17];(s)[21]+=(s)[18];(s)[22]+=(s)[19]; \
    (s)[23]+=(s)[20];(s)[24]+=(s)[21];(s)[25]+=(s)[22];(s)[26]+=(s)[23]; \
    (s)[27]+=(s)[24];(s)[28]+=(s)[25];(s)[29]+=(s)[26];(s)[30]+=(s)[27]; \
    (s)[0]+=(s)[28];(s)[1]+=(s)[29];(s)[2]+=(s)[30];
```

## Complete brute-force worker (pthreads, heap-allocated state)

```c
// Compile: gcc -O3 -o brute brute.c -lpthread
#define DEG 31
#define SEP 3
#define MMAP_SIZE (8u << 20)
#define MMASK (MMAP_SIZE - 1u)

struct tstate {
    uint8_t  mark[MMAP_SIZE];
    uint8_t  used[MMAP_SIZE];
    uint8_t  val_at[MMAP_SIZE];
    uint32_t touched[512];
    uint32_t used_list[512];
};

static void *worker(void *a_) {
    struct targ *a = a_;
    struct tstate *ts = calloc(1, sizeof(*ts));          // ~24MB heap — avoid stack overflow
    for (int i = 0; i < g_n; i++) ts->val_at[g_offsets[i]] = g_values[i];

    int32_t st[DEG];
    char flag[257];

    for (uint64_t sc = 0; sc < a->count; sc++) {
        if (g_found) break;
        uint32_t seed = a->start + (uint32_t)sc;
        my_srand(st, seed);

        int fi = SEP, ri = 0; uint32_t r;
        RAND_ONE(st, fi, ri, r);
        if (!offset_present[r & MMASK]) continue;        // pre-filter

        // Full simulate + verify
        int nt = 0;
        uint32_t pos = r & MMASK;
        while (ts->mark[pos]) { RAND_ONE(st, fi, ri, r); pos = r & MMASK; }
        ts->mark[pos] = 1; ts->touched[nt++] = pos;
        for (int i = 1; i < g_n; i++) {
            RAND_ONE(st, fi, ri, r); pos = r & MMASK;
            while (ts->mark[pos]) { RAND_ONE(st, fi, ri, r); pos = r & MMASK; }
            ts->mark[pos] = 1; ts->touched[nt++] = pos;
        }
        int ok = 1;
        for (int i = 0; i < g_n; i++) if (!ts->mark[g_offsets[i]]) { ok = 0; break; }
        for (int i = 0; i < nt; i++) ts->mark[ts->touched[i]] = 0;
        if (!ok) continue;

        // Reconstruct flag in scatter order
        my_srand(st, seed);
        int fi2 = SEP, ri2 = 0, nu = 0;
        for (int i = 0; i < g_n; i++) {
            RAND_ONE(st, fi2, ri2, r); pos = r & MMASK;
            while (ts->used[pos]) { RAND_ONE(st, fi2, ri2, r); pos = r & MMASK; }
            ts->used[pos] = 1; ts->used_list[nu++] = pos;
            flag[i] = (char)ts->val_at[pos];
        }
        flag[g_n] = '\0';
        for (int i = 0; i < nu; i++) ts->used[ts->used_list[i]] = 0;

        // Report
        pthread_mutex_lock(&g_lock);
        if (!g_found) { g_found = 1; g_seed_found = seed; memcpy(g_flag, flag, g_n+1); }
        pthread_mutex_unlock(&g_lock);
        break;
    }
    free(ts);
    return NULL;
}
```

## Performance

With 2 threads on a modern CPU: ~5.6M seeds/sec. Full 2^32 sweep: ~770 seconds (~13 min). With `N=43` observed pairs in an 8MB mmap, the pre-filter passes roughly `43/8M ≈ 0.0005%` of seeds, so deep checks are rare.

## Shellcode to collect observations (AArch64)

```asm
// x0 = mmap_base on entry
mov x20, x0
sub sp, sp, #1024
mov x22, sp              // output buffer
movz x19, #0
movk x19, #0x0080, lsl #16  // x19 = 0x800000 (8MB)
mov x21, #0              // index
mov x23, #0              // output length (bytes)

scan_loop:
    cmp x21, x19
    b.ge write_output
    ldrb w0, [x20, x21]
    cbz w0, scan_next
    add x11, x22, x23
    str w21, [x11]        // u32 offset (LE)
    strb w0, [x11, #4]    // u8 value
    add x23, x23, #5
scan_next:
    add x21, x21, #1
    b scan_loop
```

Then write `x23` bytes from `x22` to stdout (via `__write_nocancel` or equivalent).

## Parsing the binary output (Python)

```python
import struct
entries = []
i = 0
while i + 5 <= len(raw):
    off, val = struct.unpack_from('<IB', raw, i)
    entries.append((off, val))
    i += 5
```
