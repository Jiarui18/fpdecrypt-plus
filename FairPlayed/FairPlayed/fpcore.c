// FairPlayed — FairPlay decryption research tool.
#include "fpcore.h"

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#include <libkern/OSByteOrder.h>
#include <mach/mach.h>
#include <mach-o/fat.h>
#include <mach-o/loader.h>

#pragma mark - mremap_encrypted

typedef int (*mremap_encrypted_fn)(void *, size_t, uint32_t, uint32_t, uint32_t);

static int raw_mremap_encrypted(void *addr, size_t len, uint32_t cryptid, uint32_t cputype, uint32_t cpusubtype) {
#if defined(__arm64__)
    register uint64_t x0 __asm__("x0") = (uint64_t)addr;
    register uint64_t x1 __asm__("x1") = (uint64_t)len;
    register uint64_t x2 __asm__("x2") = cryptid;
    register uint64_t x3 __asm__("x3") = cputype;
    register uint64_t x4 __asm__("x4") = cpusubtype;
    register uint64_t x16 __asm__("x16") = 489; // SYS_mremap_encrypted
    uint64_t failed;
    __asm__ volatile("svc #0x80\n\tcset %[f], cs\n"
                     : "+r"(x0), "+r"(x1), [f] "=r"(failed)
                     : "r"(x2), "r"(x3), "r"(x4), "r"(x16)
                     : "memory", "cc");
    if (failed) { errno = (int)x0; return -1; }
    return (int)x0;
#else
    errno = ENOTSUP;
    return -1;
#endif
}

static int do_mremap_encrypted(void *addr, size_t len, uint32_t cryptid, uint32_t cputype, uint32_t cpusubtype) {
    static mremap_encrypted_fn fn;
    static int resolved;
    if (!resolved) { fn = (mremap_encrypted_fn)dlsym(RTLD_DEFAULT, "mremap_encrypted"); resolved = 1; }
    if (fn) return fn(addr, len, cryptid, cputype, cpusubtype);
    return raw_mremap_encrypted(addr, len, cryptid, cputype, cpusubtype);
}

#pragma mark - helpers

static void logf_(fp_log_t log, void *ctx, const char *fmt, ...) __attribute__((format(printf, 3, 4)));
static void logf_(fp_log_t log, void *ctx, const char *fmt, ...) {
    char buf[2048];
    va_list ap; va_start(ap, fmt); vsnprintf(buf, sizeof buf, fmt, ap); va_end(ap);
    if (log) log(ctx, buf); else fprintf(stderr, "%s\n", buf);
}

static double now_ms(void) {
    struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000.0 + ts.tv_nsec / 1e6;
}

static double entropy(const uint8_t *p, size_t n) {
    if (!n) return 0;
    uint64_t h[256] = {0};
    for (size_t i = 0; i < n; i++) h[p[i]]++;
    double e = 0;
    for (int i = 0; i < 256; i++) if (h[i]) { double q = (double)h[i] / n; e -= q * log2(q); }
    return e;
}

static uint32_t code_words(const uint8_t *p, size_t n) {
    uint32_t c = 0;
    for (size_t i = 0; i + 4 <= n; i += 4) {
        uint32_t w; memcpy(&w, p + i, 4);
        if (w == 0xd65f03c0 /* ret */ || w == 0xd503237f /* pacibsp */ || w == 0xd65f0fff /* retab */) c++;
    }
    return c;
}

static bool pread_full(int fd, void *buf, size_t n, off_t off) {
    uint8_t *p = buf;
    while (n) {
        ssize_t r = pread(fd, p, n, off);
        if (r <= 0) { if (r < 0 && errno == EINTR) continue; return false; }
        p += r; n -= r; off += r;
    }
    return true;
}

static bool pwrite_full(int fd, const void *buf, size_t n, off_t off) {
    const uint8_t *p = buf;
    while (n) {
        ssize_t r = pwrite(fd, p, n, off);
        if (r <= 0) { if (r < 0 && errno == EINTR) continue; return false; }
        p += r; n -= r; off += r;
    }
    return true;
}

const char *fp_mode_name(int mode) {
    switch (mode) {
        case FP_MODE_R_CID2:  return "R/cryptid2";
        case FP_MODE_RX_CID1: return "RX/cryptid1";
        case FP_MODE_R_CID1:  return "R/cryptid1";
    }
    return "?";
}

bool fp_is_macho(const char *path) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return false;
    uint32_t m = 0;
    bool ok = pread(fd, &m, 4, 0) == 4;
    close(fd);
    if (!ok) return false;
    return m == MH_MAGIC_64 || m == MH_MAGIC || m == FAT_CIGAM || m == FAT_CIGAM_64;
}

#pragma mark - parsing

static int parse_thin(int fd, uint64_t off, uint64_t size, fp_slice_t *s, char *err, size_t errlen) {
    struct mach_header_64 mh;
    if (!pread_full(fd, &mh, sizeof mh, off)) { snprintf(err, errlen, "short read (header)"); return -1; }
    if (mh.magic != MH_MAGIC_64) { snprintf(err, errlen, "unsupported magic 0x%x", mh.magic); return -1; }
    memset(s, 0, sizeof *s);
    s->slice_off = off; s->slice_size = size;
    s->cputype = mh.cputype; s->cpusubtype = mh.cpusubtype; s->filetype = mh.filetype;
    if (mh.sizeofcmds > 16 * 1024 * 1024) { snprintf(err, errlen, "sizeofcmds too large"); return -1; }
    uint8_t *cmds = malloc(mh.sizeofcmds);
    if (!cmds || !pread_full(fd, cmds, mh.sizeofcmds, off + sizeof mh)) { free(cmds); snprintf(err, errlen, "short read (cmds)"); return -1; }
    uint32_t pos = 0;
    for (uint32_t i = 0; i < mh.ncmds && pos + 8 <= mh.sizeofcmds; i++) {
        struct load_command *lc = (struct load_command *)(cmds + pos);
        if (lc->cmdsize < 8 || pos + lc->cmdsize > mh.sizeofcmds) break;
        if (lc->cmd == LC_ENCRYPTION_INFO_64 || lc->cmd == LC_ENCRYPTION_INFO) {
            struct encryption_info_command *e = (void *)lc;
            s->has_enc = true;
            s->enc_lc_off = off + sizeof mh + pos;
            s->cryptoff = e->cryptoff; s->cryptsize = e->cryptsize; s->cryptid = e->cryptid;
        } else if (lc->cmd == LC_CODE_SIGNATURE) {
            struct linkedit_data_command *l = (void *)lc;
            s->cs_off = l->dataoff; s->cs_size = l->datasize;
        }
        pos += lc->cmdsize;
    }
    free(cmds);
    return 0;
}

int fp_parse(const char *path, fp_slice_t *slices, int max, int *count, char *err, size_t errlen) {
    *count = 0;
    int fd = open(path, O_RDONLY);
    if (fd < 0) { snprintf(err, errlen, "open: %s", strerror(errno)); return -1; }
    struct stat st; fstat(fd, &st);
    uint32_t magic = 0;
    if (!pread_full(fd, &magic, 4, 0)) { close(fd); snprintf(err, errlen, "short read"); return -1; }
    int rc = 0;
    if (magic == FAT_CIGAM || magic == FAT_CIGAM_64) {
        bool is64 = magic == FAT_CIGAM_64;
        struct fat_header fh; pread_full(fd, &fh, sizeof fh, 0);
        uint32_t n = OSSwapBigToHostInt32(fh.nfat_arch);
        uint64_t p = sizeof fh;
        for (uint32_t i = 0; i < n && *count < max; i++) {
            uint64_t o, sz; uint32_t ct;
            if (is64) {
                struct fat_arch_64 fa; if (!pread_full(fd, &fa, sizeof fa, p)) break; p += sizeof fa;
                o = OSSwapBigToHostInt64(fa.offset); sz = OSSwapBigToHostInt64(fa.size); ct = OSSwapBigToHostInt32(fa.cputype);
            } else {
                struct fat_arch fa; if (!pread_full(fd, &fa, sizeof fa, p)) break; p += sizeof fa;
                o = OSSwapBigToHostInt32(fa.offset); sz = OSSwapBigToHostInt32(fa.size); ct = OSSwapBigToHostInt32(fa.cputype);
            }
            if (!(ct & CPU_ARCH_ABI64)) continue; // 32-bit slices are irrelevant on arm64-only devices
            char e2[128];
            if (parse_thin(fd, o, sz, &slices[*count], e2, sizeof e2) == 0) (*count)++;
        }
    } else if (magic == MH_MAGIC_64) {
        rc = parse_thin(fd, 0, (uint64_t)st.st_size, &slices[0], err, errlen);
        if (rc == 0) *count = 1;
    } else {
        snprintf(err, errlen, "not a 64-bit Mach-O (magic 0x%08x)", magic);
        rc = -1;
    }
    close(fd);
    return rc;
}

#pragma mark - attempt

int fp_attempt(const char *path, const fp_slice_t *s, int mode, bool addsigs, uint8_t *out, fp_attempt_t *res) {
    memset(res, 0, sizeof *res);
    res->mode = mode; res->addsigs = addsigs; res->mremap_ret = -1; res->stage = "validate";
    double t0 = now_ms();
    const uint64_t pg = (uint64_t)getpagesize();
    if (!s->has_enc || s->cryptsize == 0) return -1;
    if (s->slice_off % pg) { res->io_errno = EINVAL; return -1; }
    if (s->cryptoff % pg) { res->mremap_errno = EINVAL; return -1; }

    res->stage = "open";
    int fd = open(path, O_RDONLY);
    if (fd < 0) { res->io_errno = errno; return -1; }

    if (addsigs && s->cs_size) {
        fsignatures_t fs = { .fs_file_start = (off_t)s->slice_off, .fs_blob_start = (void *)(uintptr_t)s->cs_off, .fs_blob_size = s->cs_size };
        if (fcntl(fd, F_ADDFILESIGS_RETURN, &fs) == -1) res->sig_errno = errno;
    }

    uint64_t map_len = ((uint64_t)s->cryptoff + s->cryptsize + pg - 1) & ~(pg - 1);
    int prot = PROT_READ | (mode == FP_MODE_RX_CID1 ? PROT_EXEC : 0);
    res->stage = "mmap";
    uint8_t *base = mmap(NULL, map_len, prot, MAP_PRIVATE, fd, (off_t)s->slice_off);
    if (base == MAP_FAILED) { res->io_errno = errno; close(fd); res->ms = now_ms() - t0; return -1; }

    res->stage = "allocate";
    uint8_t *orig = malloc(s->cryptsize);
    uint8_t *dec = out ? out : malloc(s->cryptsize);
    if (!orig || !dec) {
        free(orig); if (!out) free(dec); munmap(base, map_len); close(fd); res->io_errno = ENOMEM; return -1;
    }
    res->stage = "pread";
    errno = 0;
    if (!pread_full(fd, orig, s->cryptsize, (off_t)(s->slice_off + s->cryptoff))) {
        int e = errno;
        free(orig); if (!out) free(dec); munmap(base, map_len); close(fd); res->io_errno = e ? e : EIO; return -1;
    }
    res->stage = "mremap";

    uint32_t cid = (mode == FP_MODE_R_CID2) ? 2 : 1;
    errno = 0;
    res->mremap_ret = do_mremap_encrypted(base + s->cryptoff, s->cryptsize, cid, s->cputype, s->cpusubtype);
    res->mremap_errno = res->mremap_ret == 0 ? 0 : errno;

    if (res->mremap_ret == 0) {
        // Read through the remapped range with vm_read_overwrite so that a failing
        // page-in (decrypt error) is reported as a kern_return_t instead of SIGBUS.
        uint64_t total = (s->cryptsize + pg - 1) / pg;
        res->pages_total = total;
        for (uint64_t i = 0; i < total; i++) {
            uint64_t off = i * pg;
            uint64_t n = (off + pg <= s->cryptsize) ? pg : (s->cryptsize - off);
            vm_size_t got = 0;
            kern_return_t kr = vm_read_overwrite(mach_task_self(), (vm_address_t)(base + s->cryptoff + off), (vm_size_t)n,
                                                 (vm_address_t)(dec + off), &got);
            if (kr == KERN_SUCCESS && got == n) {
                res->pages_ok++;
            } else {
                if (!res->first_fail_kr) { res->first_fail_kr = kr ? kr : -1; res->first_fail_off = s->cryptoff + off; }
                memset(dec + off, 0, n);
            }
        }
        res->changed = memcmp(orig, dec, s->cryptsize) != 0;
        res->ret_after = code_words(dec, s->cryptsize);
        res->ent_after = entropy(dec, s->cryptsize);
    }
    res->ret_before = code_words(orig, s->cryptsize);
    res->ent_before = entropy(orig, s->cryptsize);

    free(orig);
    if (!out) free(dec);
    munmap(base, map_len);
    close(fd);
    res->ms = now_ms() - t0;
    return (res->mremap_ret == 0 && res->pages_ok == res->pages_total && res->changed) ? 0 : -1;
}

void fp_attempt_describe(const fp_attempt_t *a, char *buf, size_t len) {
    snprintf(buf, len,
             "%s%s: sig=%s stage=%s io=%s mremap=%d(errno %d %s) pages=%llu/%llu firstfail=kr%d@0x%llx changed=%d "
             "code-words %u->%u entropy %.3f->%.3f (%.0f ms)",
             fp_mode_name(a->mode), a->addsigs ? "+sigs" : "",
             a->addsigs ? (a->sig_errno ? strerror(a->sig_errno) : "ok") : "-",
             a->stage, a->io_errno ? strerror(a->io_errno) : "ok",
             a->mremap_ret, a->mremap_errno, a->mremap_errno ? strerror(a->mremap_errno) : "ok",
             (unsigned long long)a->pages_ok, (unsigned long long)a->pages_total,
             a->first_fail_kr, (unsigned long long)a->first_fail_off, a->changed,
             a->ret_before, a->ret_after, a->ent_before, a->ent_after, a->ms);
}

static bool attempt_looks_decrypted(const fp_attempt_t *a) {
    // Encrypted text has ~8.0 bits/byte regardless of size; decrypted arm64 code stays below 7.5.
    // Require only one new RET/PACIBSP word so tiny (1-page) binaries are not rejected.
    return a->mremap_ret == 0 && a->pages_ok == a->pages_total && a->changed &&
           a->ent_before > 7.9 && a->ent_after < 7.5 && a->ret_after > a->ret_before;
}

int fp_probe_file(const char *path, const int *modes, int nmodes, fp_log_t log, void *ctx) {
    fp_slice_t sl[FP_MAX_SLICES]; int n = 0; char err[256] = {0};
    if (fp_parse(path, sl, FP_MAX_SLICES, &n, err, sizeof err) != 0) { logf_(log, ctx, "  parse failed: %s", err); return -1; }
    int successes = 0;
    for (int i = 0; i < n; i++) {
        const fp_slice_t *s = &sl[i];
        logf_(log, ctx, "  slice[%d] cpu=0x%x/0x%x type=%u off=0x%llx enc=%d cryptoff=0x%x cryptsize=0x%x cryptid=%u cs=0x%x+0x%x",
              i, s->cputype, s->cpusubtype, s->filetype, (unsigned long long)s->slice_off, s->has_enc,
              s->cryptoff, s->cryptsize, s->cryptid, s->cs_off, s->cs_size);
        if (!s->has_enc || s->cryptid == 0) continue;
        for (int m = 0; m < nmodes; m++) {
            for (int sig = 0; sig < 2; sig++) {
                fp_attempt_t a; char d[512];
                fp_attempt(path, s, modes[m], sig, NULL, &a);
                fp_attempt_describe(&a, d, sizeof d);
                bool ok = attempt_looks_decrypted(&a);
                if (ok) successes++;
                logf_(log, ctx, "    %s %s", ok ? "[DECRYPTED]" : "[--]", d);
            }
        }
    }
    return successes;
}


#pragma mark - chunked (streaming) decryption for very large binaries

// A binary whose encrypted range is hundreds of MB (TikTok's MusicallyCore: ~730 MB) cannot be mapped,
// copied twice and decrypted in one go on a 2 GB phone. Above FP_STREAM_THRESHOLD the crypt range is
// processed in independent chunks: map one chunk, mremap_encrypted it, read the plaintext, write it into
// the output file, unmap. FairPlay keys each page on its absolute file offset, which a self-test on the
// first pages confirms (split ranges must equal one whole range).
#define FP_STREAM_THRESHOLD (64ull << 20)
#define FP_CHUNK_START      (32ull << 20)
#define FP_CHUNK_MIN        (1ull << 20)

static const int stream_modes[][2] = { {FP_MODE_R_CID2, 0}, {FP_MODE_R_CID2, 1}, {FP_MODE_RX_CID1, 0}, {FP_MODE_RX_CID1, 1} };

static void hist_add(uint64_t *h, const uint8_t *p, size_t n) { for (size_t i = 0; i < n; i++) h[p[i]]++; }

static double entropy_hist(const uint64_t *h, uint64_t n) {
    if (!n) return 0;
    double e = 0;
    for (int i = 0; i < 256; i++) if (h[i]) { double q = (double)h[i] / (double)n; e -= q * log2(q); }
    return e;
}

// One mapping over [range_off, range_off + len) of the slice's crypt range.
// orig <- on-disk bytes, dec <- bytes read back through the FairPlay mapping. Both need len bytes.
static int range_attempt(const char *path, const fp_slice_t *s, int mode, bool addsigs, uint64_t range_off, uint64_t len,
                         uint8_t *orig, uint8_t *dec, fp_attempt_t *res) {
    memset(res, 0, sizeof *res);
    res->mode = mode; res->addsigs = addsigs; res->mremap_ret = -1; res->stage = "validate";
    double t0 = now_ms();
    const uint64_t pg = (uint64_t)getpagesize();
    uint64_t file_off = s->slice_off + s->cryptoff + range_off;
    if (!len || (file_off % pg)) { res->io_errno = EINVAL; return -1; }

    res->stage = "open";
    int fd = open(path, O_RDONLY);
    if (fd < 0) { res->io_errno = errno; return -1; }
    if (addsigs && s->cs_size) {
        fsignatures_t fs = { .fs_file_start = (off_t)s->slice_off, .fs_blob_start = (void *)(uintptr_t)s->cs_off, .fs_blob_size = s->cs_size };
        if (fcntl(fd, F_ADDFILESIGS_RETURN, &fs) == -1) res->sig_errno = errno;
    }

    uint64_t map_len = (len + pg - 1) & ~(pg - 1);
    int prot = PROT_READ | (mode == FP_MODE_RX_CID1 ? PROT_EXEC : 0);
    res->stage = "mmap";
    uint8_t *base = mmap(NULL, map_len, prot, MAP_PRIVATE, fd, (off_t)file_off);
    if (base == MAP_FAILED) { res->io_errno = errno; close(fd); res->ms = now_ms() - t0; return -1; }

    res->stage = "pread";
    errno = 0;
    if (!pread_full(fd, orig, len, (off_t)file_off)) {
        res->io_errno = errno ? errno : EIO; munmap(base, map_len); close(fd); res->ms = now_ms() - t0; return -1;
    }

    res->stage = "mremap";
    uint32_t cid = (mode == FP_MODE_R_CID2) ? 2 : 1;
    errno = 0;
    res->mremap_ret = do_mremap_encrypted(base, len, cid, s->cputype, s->cpusubtype);
    res->mremap_errno = res->mremap_ret == 0 ? 0 : errno;
    if (res->mremap_ret == 0) {
        uint64_t total = (len + pg - 1) / pg;
        res->pages_total = total;
        for (uint64_t i = 0; i < total; i++) {
            uint64_t off = i * pg;
            uint64_t n = (off + pg <= len) ? pg : (len - off);
            vm_size_t got = 0;
            kern_return_t kr = vm_read_overwrite(mach_task_self(), (vm_address_t)(base + off), (vm_size_t)n,
                                                 (vm_address_t)(dec + off), &got);
            if (kr == KERN_SUCCESS && got == n) {
                res->pages_ok++;
            } else {
                if (!res->first_fail_kr) { res->first_fail_kr = kr ? kr : -1; res->first_fail_off = s->cryptoff + range_off + off; }
                memset(dec + off, 0, n);
            }
        }
        res->changed = memcmp(orig, dec, len) != 0;
    }
    munmap(base, map_len);
    close(fd);
    res->ms = now_ms() - t0;
    return (res->mremap_ret == 0 && res->pages_ok == res->pages_total && res->changed) ? 0 : -1;
}

// Diagnostic only: which read-only mapping sizes/geometries does the kernel accept for this file?
static void map_ladder(const char *path, const fp_slice_t *s, fp_log_t log, void *ctx) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) { logf_(log, ctx, "  map-ladder: open: %s", strerror(errno)); return; }
    const uint64_t pg = (uint64_t)getpagesize();
    const uint64_t mib[] = { 1, 4, 16, 64, 128, 256, 512, 0 }; // 0 = the whole crypt range
    for (int geo = 0; geo < 2; geo++) {
        char line[900]; size_t used = 0;
        used += (size_t)snprintf(line + used, sizeof line - used, "  map-ladder %s:", geo == 0 ? "@cryptoff" : "@file-start");
        for (int i = 0; i < 8 && used < sizeof line - 64; i++) {
            uint64_t len = mib[i] ? (mib[i] << 20) : s->cryptsize;
            if (len > s->cryptsize) continue;
            uint64_t file_off = s->slice_off + (geo == 0 ? s->cryptoff : 0);
            uint64_t map_len = ((geo == 0 ? 0 : s->cryptoff) + len + pg - 1) & ~(pg - 1);
            void *b = mmap(NULL, map_len, PROT_READ, MAP_PRIVATE, fd, (off_t)file_off);
            int e = b == MAP_FAILED ? errno : 0;
            if (b != MAP_FAILED) munmap(b, map_len);
            used += (size_t)snprintf(line + used, sizeof line - used, " %lluM=%s", (unsigned long long)(len >> 20), e ? strerror(e) : "ok");
        }
        logf_(log, ctx, "%s", line);
    }
    close(fd);
}

static int stream_decrypt_slice(const char *in_path, const fp_slice_t *s, int out_fd, int idx, fp_log_t log, void *ctx) {
    const uint64_t pg = (uint64_t)getpagesize();
    char d[512];
    if (s->cryptoff % pg || s->slice_off % pg) { logf_(log, ctx, "  slice[%d] stream: crypt range not page aligned", idx); return -1; }
    logf_(log, ctx, "  slice[%d] stream: cryptsize=%llu (%.0f MiB) page=%llu", idx, (unsigned long long)s->cryptsize,
          s->cryptsize / 1048576.0, (unsigned long long)pg);
    map_ladder(in_path, s, log, ctx);

    // 1. Pick a mode on a small range and check the chunking assumptions.
    uint64_t probe = 4 * pg < s->cryptsize ? 4 * pg : s->cryptsize;
    uint8_t *pa = malloc(probe), *pb = malloc(probe), *pc = malloc(probe), *pd = malloc(probe);
    int rc = -1, picked = -1;
    uint8_t *orig = NULL, *dec = NULL;
    if (!pa || !pb || !pc || !pd) { logf_(log, ctx, "  slice[%d] stream: probe allocation failed", idx); goto done; }
    for (size_t k = 0; k < sizeof stream_modes / sizeof stream_modes[0]; k++) {
        fp_attempt_t a;
        int r = range_attempt(in_path, s, stream_modes[k][0], stream_modes[k][1], 0, probe, pa, pb, &a);
        fp_attempt_describe(&a, d, sizeof d);
        logf_(log, ctx, "  slice[%d] probe[0,%llu) %s %s", idx, (unsigned long long)probe, r == 0 ? "[ok]" : "[--]", d);
        if (r == 0) { picked = (int)k; break; }
    }
    if (picked < 0) goto done;
    const int mode = stream_modes[picked][0]; const bool sigs = stream_modes[picked][1];
    if (probe >= 2 * pg) {
        // Split ranges must equal the whole range (decryption keyed on absolute offset, not on mapping start).
        fp_attempt_t a1, a2;
        uint64_t half = probe / 2;
        half -= half % pg;
        int r1 = range_attempt(in_path, s, mode, sigs, 0, half, pc, pd, &a1);
        uint8_t *qc = malloc(probe - half), *qd = malloc(probe - half);
        int r2 = qc && qd ? range_attempt(in_path, s, mode, sigs, half, probe - half, qc, qd, &a2) : -1;
        bool same = r1 == 0 && r2 == 0 && memcmp(pd, pb, half) == 0 && memcmp(qd, pb + half, probe - half) == 0;
        logf_(log, ctx, "  slice[%d] chunk-equivalence: split ranges %s whole range (r1=%d r2=%d)", idx, same ? "EQUAL" : "DIFFER from", r1, r2);
        free(qc); free(qd);
        if (!same) goto done;
    }
    {   // Original geometry (map from file start, mremap at +cryptoff) on the same few pages, for comparison.
        fp_slice_t small = *s; small.cryptsize = (uint32_t)probe;
        fp_attempt_t a;
        int r = fp_attempt(in_path, &small, mode, sigs, pc, &a);
        fp_attempt_describe(&a, d, sizeof d);
        logf_(log, ctx, "  slice[%d] original-geometry %s: %s%s", idx, r == 0 ? "[ok]" : "[--]", d,
              r == 0 ? (memcmp(pc, pb, probe) == 0 ? " matches chunk geometry" : " DIFFERS from chunk geometry") : "");
    }

    // 2. Stream.
    uint64_t chunk = FP_CHUNK_START;
    while (chunk >= FP_CHUNK_MIN && !(orig = malloc(chunk))) chunk /= 2;
    while (chunk >= FP_CHUNK_MIN && orig && !(dec = malloc(chunk))) chunk /= 2;
    if (!orig || !dec || chunk < FP_CHUNK_MIN) { logf_(log, ctx, "  slice[%d] stream: chunk buffers unavailable", idx); goto done; }
    uint64_t hist_o[256] = {0}, hist_d[256] = {0}, ret_o = 0, ret_d = 0, pages_ok = 0, pages_total = 0, chunks = 0, o = 0;
    double t0 = now_ms();
    int failures = 0;
    while (o < s->cryptsize) {
        uint64_t n = s->cryptsize - o < chunk ? s->cryptsize - o : chunk;
        fp_attempt_t a;
        int r = range_attempt(in_path, s, mode, sigs, o, n, orig, dec, &a);
        if (r != 0) {
            fp_attempt_describe(&a, d, sizeof d);
            logf_(log, ctx, "  slice[%d] chunk @0x%llx len=%llu FAILED: %s", idx, (unsigned long long)(s->cryptoff + o), (unsigned long long)n, d);
            bool sizeRelated = strcmp(a.stage, "mmap") == 0 || strcmp(a.stage, "pread") == 0;
            if (sizeRelated && chunk > FP_CHUNK_MIN && failures++ < 12) { chunk /= 2; logf_(log, ctx, "  slice[%d] retrying with %llu KiB chunks", idx, (unsigned long long)(chunk >> 10)); continue; }
            goto done;
        }
        hist_add(hist_o, orig, n); hist_add(hist_d, dec, n);
        ret_o += code_words(orig, n); ret_d += code_words(dec, n);
        pages_ok += a.pages_ok; pages_total += a.pages_total; chunks++;
        if (!pwrite_full(out_fd, dec, n, (off_t)(s->slice_off + s->cryptoff + o))) { logf_(log, ctx, "  slice[%d] write failed: %s", idx, strerror(errno)); goto done; }
        o += n;
    }
    double eo = entropy_hist(hist_o, s->cryptsize), ed = entropy_hist(hist_d, s->cryptsize);
    bool good = pages_ok == pages_total && eo > 7.9 && ed < 7.5 && ret_d > ret_o;
    logf_(log, ctx, "  slice[%d] %s stream %s: chunks=%llu last-chunk=%lluKiB pages=%llu/%llu code-words %llu->%llu entropy %.3f->%.3f (%.0f ms)",
          idx, good ? "[DECRYPTED]" : "[--]", fp_mode_name(mode), (unsigned long long)chunks, (unsigned long long)(chunk >> 10),
          (unsigned long long)pages_ok, (unsigned long long)pages_total, (unsigned long long)ret_o, (unsigned long long)ret_d, eo, ed, now_ms() - t0);
    rc = good ? 0 : -1;
done:
    free(pa); free(pb); free(pc); free(pd); free(orig); free(dec);
    return rc;
}

#pragma mark - decrypt to file

static int copy_file(const char *src, const char *dst) {
    int in = open(src, O_RDONLY);
    if (in < 0) return -1;
    struct stat st; fstat(in, &st);
    int out = open(dst, O_WRONLY | O_CREAT | O_TRUNC, (st.st_mode & 0777) | 0600);
    if (out < 0) { close(in); return -1; }
    uint8_t *buf = malloc(1 << 20);
    ssize_t r; int rc = 0;
    while ((r = read(in, buf, 1 << 20)) > 0) if (write(out, buf, (size_t)r) != r) { rc = -1; break; }
    if (r < 0) rc = -1;
    free(buf); close(in); close(out);
    return rc;
}

int fp_decrypt_file(const char *in_path, const char *out_path, fp_log_t log, void *ctx) {
    fp_slice_t sl[FP_MAX_SLICES]; int n = 0; char err[256] = {0};
    if (fp_parse(in_path, sl, FP_MAX_SLICES, &n, err, sizeof err) != 0) { logf_(log, ctx, "  parse failed: %s", err); return -1; }
    bool any = false;
    for (int i = 0; i < n; i++) if (sl[i].has_enc && sl[i].cryptid) any = true;
    if (strcmp(in_path, out_path) != 0 && copy_file(in_path, out_path) != 0) { logf_(log, ctx, "  copy failed: %s", strerror(errno)); return -1; }
    if (!any) return 1;

    int out = open(out_path, O_RDWR);
    if (out < 0) { logf_(log, ctx, "  open out: %s", strerror(errno)); return -1; }
    const int order[][2] = { {FP_MODE_R_CID2, 0}, {FP_MODE_R_CID2, 1}, {FP_MODE_RX_CID1, 0}, {FP_MODE_RX_CID1, 1} };
    int rc = 0;
    for (int i = 0; i < n && rc == 0; i++) {
        const fp_slice_t *s = &sl[i];
        if (!s->has_enc || s->cryptid == 0) continue;
        if (s->cryptsize > FP_STREAM_THRESHOLD) {
            if (stream_decrypt_slice(in_path, s, out, i, log, ctx) != 0) { rc = -1; break; }
            uint32_t z = 0;
            if (!pwrite_full(out, &z, 4, (off_t)(s->enc_lc_off + offsetof(struct encryption_info_command, cryptid)))) {
                logf_(log, ctx, "  write failed: %s", strerror(errno)); rc = -1;
            }
            continue;
        }
        uint8_t *dec = malloc(s->cryptsize);
        bool done = false;
        for (size_t k = 0; k < sizeof order / sizeof order[0] && !done; k++) {
            fp_attempt_t a; char d[512];
            fp_attempt(in_path, s, order[k][0], order[k][1], dec, &a);
            fp_attempt_describe(&a, d, sizeof d);
            done = attempt_looks_decrypted(&a);
            logf_(log, ctx, "  slice[%d] %s %s", i, done ? "[DECRYPTED]" : "[--]", d);
        }
        if (!done) { rc = -1; free(dec); break; }
        uint32_t zero = 0;
        if (!pwrite_full(out, dec, s->cryptsize, (off_t)(s->slice_off + s->cryptoff)) ||
            !pwrite_full(out, &zero, 4, (off_t)(s->enc_lc_off + offsetof(struct encryption_info_command, cryptid)))) {
            logf_(log, ctx, "  write failed: %s", strerror(errno)); rc = -1;
        }
        free(dec);
    }
    close(out);
    return rc;
}
