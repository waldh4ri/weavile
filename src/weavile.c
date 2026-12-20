/*
 * weavile.c - 1-Shot Live Linux Ext2/3/4 Forensic Triage Tool (Metadata Catalog + JBD2 Journal Events)
 *
 * Host safety:
 *   1. Sets /proc/self/oom_score_adj = 1000, nice 19 and idle I/O priority on startup.
 *   2. Hard memory budget: min(512 MiB, 25% MemAvailable, 50% cgroup limit), or --max-mem-mb. Every scan buffer and table is
 *      charged to it. Over budget, inodes are read back from disk when their names are printed instead of being kept.
 *   3. Opens devices O_RDONLY only and never issues a write itself. syncfs() is opt-in (--sync) and can never block past its
 *      deadline. On a live host, POSIX_FADV_DONTNEED and O_DIRECT reads make the kernel write back block-device pages
 *      that were already dirty in the range (the host's own committed metadata) a little earlier than it would have.
 *   4. Evicts only the page-cache pages the scan itself brought in, and streams the journal via O_DIRECT.
 *
 * Output integrity:
 *   5. A failed read is retried block by block, counted and reported (exit code 5). Output write errors are fatal.
 *   6. On a live filesystem, directories that changed during the scan are read again until they are stable.
 *   7. On an unmounted image or snapshot with a dirty journal, committed transactions are replayed in memory. A device the
 *      kernel holds (mounted in any mount namespace) is never replayed: its page cache is newer than the journal.
 *   8. Journalled directory blocks are attributed to their exact (inode, generation) owner by running the CRC32C of the
 *      block backwards, so names are never credited to whoever owns the block or inode number now.
 *   9. Group descriptors and bitmaps only steer the I/O. A live entry that points where they say no inode is in use is
 *      read and followed anyway, and reported as ACTIVE_ALLOC_MISMATCH.
 *  10. Every target ends with one machine-readable "WEAVILE_RESULT {json}" line on stderr.
 *
 * Build (musl static, recommended for cross-distro portability):
 *   musl-gcc -O3 -static -Wall -Wextra -Werror -pthread src/weavile.c -o out/weavile
 */

#define _GNU_SOURCE
#define _FILE_OFFSET_BITS 64

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifndef BLKSSZGET
#define BLKSSZGET _IO(0x12, 104)
#endif

/* ---------------- Ext2/3/4 & JBD2 Constants ---------------- */
#define EXT4_SUPER_MAGIC               0xEF53U

/* s_feature_compat */
#define EXT4_COMPAT_HAS_JOURNAL        0x0004U
#define EXT4_COMPAT_RESIZE_INODE       0x0010U
#define EXT4_COMPAT_SPARSE_SUPER2      0x0200U
#define EXT4_COMPAT_FAST_COMMIT        0x0400U
#define EXT4_COMPAT_ORPHAN_FILE        0x1000U

/* s_feature_incompat */
#define EXT4_INCOMPAT_FILETYPE         0x0002U
#define EXT4_INCOMPAT_RECOVER          0x0004U
#define EXT4_INCOMPAT_META_BG          0x0010U
#define EXT4_INCOMPAT_EXTENTS          0x0040U
#define EXT4_INCOMPAT_64BIT            0x0080U
#define EXT4_INCOMPAT_MMP              0x0100U
#define EXT4_INCOMPAT_FLEX_BG          0x0200U
#define EXT4_INCOMPAT_EA_INODE         0x0400U
#define EXT4_INCOMPAT_DIRDATA          0x1000U
#define EXT4_INCOMPAT_CSUM_SEED        0x2000U
#define EXT4_INCOMPAT_LARGEDIR         0x4000U
#define EXT4_INCOMPAT_INLINE_DATA      0x8000U
#define EXT4_INCOMPAT_ENCRYPT          0x10000U
#define EXT4_INCOMPAT_CASEFOLD         0x20000U

/* Anything else (compression, external journal device, future formats) changes the layout: refuse instead of guessing */
#define EXT4_SUPPORTED_INCOMPAT ( \
    EXT4_INCOMPAT_FILETYPE | EXT4_INCOMPAT_RECOVER | EXT4_INCOMPAT_META_BG | EXT4_INCOMPAT_EXTENTS | \
    EXT4_INCOMPAT_64BIT | EXT4_INCOMPAT_MMP | EXT4_INCOMPAT_FLEX_BG | EXT4_INCOMPAT_EA_INODE | \
    EXT4_INCOMPAT_DIRDATA | EXT4_INCOMPAT_CSUM_SEED | EXT4_INCOMPAT_LARGEDIR | EXT4_INCOMPAT_INLINE_DATA | \
    EXT4_INCOMPAT_ENCRYPT | EXT4_INCOMPAT_CASEFOLD )

/* s_feature_ro_compat */
#define EXT4_RO_COMPAT_SPARSE_SUPER    0x0001U
#define EXT4_RO_COMPAT_HUGE_FILE       0x0008U
#define EXT4_RO_COMPAT_GDT_CSUM        0x0010U
#define EXT4_RO_COMPAT_QUOTA           0x0100U
#define EXT4_RO_COMPAT_BIGALLOC        0x0200U
#define EXT4_RO_COMPAT_METADATA_CSUM   0x0400U
#define EXT4_RO_COMPAT_PROJECT         0x2000U

/* Group descriptor & inode flags */
#define EXT4_BG_INODE_UNINIT           0x0001U
#define EXT4_IMMUTABLE_FL              0x00000010U
#define EXT4_APPEND_FL                 0x00000020U
#define EXT4_ENCRYPT_FL                0x00000800U
#define EXT4_HUGE_FILE_FL              0x00040000U
#define EXT4_EXTENTS_FL                0x00080000U
#define EXT4_EA_INODE_FL               0x00200000U
#define EXT4_INLINE_DATA_FL            0x10000000U
#define EXT4_EXT_MAGIC                 0xF30AU
#define EXT4_XATTR_MAGIC               0xEA020000U
#define EXT4_FT_DIR                    2U
#define EXT4_FT_DIR_CSUM               0xDEU
#define EXT4_FT_MASK                   0x0FU
#define EXT4_ROOT_INO                  2U
#define EXT4_FIRST_USER_INO            11U
#define EXT4_FAST_SYMLINK_MAX          59U   /* i_block holds 60 bytes including the NUL */

#define MODE_TYPE(m)                   ((m) & 0xF000U)
#define MODE_DIR                       0x4000U
#define MODE_REG                       0x8000U
#define MODE_LNK                       0xA000U

/* Structured exit codes for parent forensic collector integration */
#define WEAVILE_EXIT_OK                0
#define WEAVILE_EXIT_ERR               1
#define WEAVILE_EXIT_MEM               2
#define WEAVILE_EXIT_PERM              3
#define WEAVILE_EXIT_INTR              4
#define WEAVILE_EXIT_PARTIAL           5

/* JBD2 & Fast Commit */
#define JBD2_MAGIC_NUMBER              0xC03B3998U
#define JBD2_DESCRIPTOR_BLOCK          1U
#define JBD2_COMMIT_BLOCK              2U
#define JBD2_SUPERBLOCK_V1             3U
#define JBD2_SUPERBLOCK_V2             4U
#define JBD2_REVOKE_BLOCK              5U
#define JBD2_INCOMPAT_64BIT            0x02U
#define JBD2_INCOMPAT_CSUM_V2          0x08U
#define JBD2_INCOMPAT_CSUM_V3          0x10U
#define JBD2_INCOMPAT_FAST_COMMIT      0x20U
#define JBD2_FLAG_ESCAPE               1U
#define JBD2_FLAG_SAME_UUID            2U
#define JBD2_FLAG_DELETED              4U
#define JBD2_FLAG_LAST_TAG             8U
#define JBD2_DEFAULT_FAST_COMMIT_BLKS  256U

#define EXT4_FC_TAG_CREAT              0x0003U
#define EXT4_FC_TAG_LINK               0x0004U
#define EXT4_FC_TAG_UNLINK             0x0005U
#define EXT4_FC_TAG_INODE              0x0006U
#define EXT4_FC_TAG_TAIL               0x0008U
#define EXT4_FC_TAG_HEAD               0x0009U

#define IOPRIO_WHO_PROCESS             1
#define IOPRIO_CLASS_IDLE              3
#define IOPRIO_CLASS_SHIFT             13

/* ---------------- Tunables ---------------- */
#define MIB                            (1024ULL * 1024ULL)
#define MAX_THREADS                    16
#define MAX_RUN_BYTES                  (4U * 1024U * 1024U)   /* largest single read */
#define COALESCE_GAP_BYTES             (64U * 1024U)          /* read through gaps up to this size */
#define MAP_KEEP_BYTES                 (64U * 1024U * 1024U)  /* --extents-out: tree blocks kept between two passes */
#define SWEEP_DEPTH                    64U                    /* read runs kept in flight by read-ahead */
#define DEFERRED_EVICT_BYTES           (256ULL * MIB)         /* inode tables kept cached for the live re-check */
#define MAX_PATH_DEPTH                 4096U
#define DIR_TREE_NODE_LIMIT            4096U                  /* extent/indirect index blocks per directory */
#define LIVE_MAX_ROUNDS                5
#define GIVE_UP_AFTER_BAD_BLOCKS       64U                    /* consecutive failures before skipping the rest of a read */

static volatile sig_atomic_t g_stop = 0;
static void on_signal(int sig) { (void)sig; g_stop = 1; }

/* ---------------- Endian, Hash, CRC32C & Time Helpers ---------------- */
static inline uint16_t rd_le16(const uint8_t *p) { return (uint16_t)(p[0] | (p[1] << 8)); }
static inline uint32_t rd_le32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static inline uint16_t rd_be16(const uint8_t *p) { return (uint16_t)((p[0] << 8) | p[1]); }
static inline uint32_t rd_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}
static inline uint64_t rd_be64(const uint8_t *p) { return ((uint64_t)rd_be32(p) << 32) | rd_be32(p + 4); }
static inline uint64_t rd_le64(const uint8_t *p) { return rd_le32(p) | ((uint64_t)rd_le32(p + 4) << 32); }
static inline void wr_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}
static inline void wr_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16); p[2] = (uint8_t)(v >> 8); p[3] = (uint8_t)v;
}

static inline uint64_t mix64(uint64_t x) {
    x ^= x >> 33; x *= 0xff51afd7ed558ccdULL;
    x ^= x >> 33; x *= 0xc4ceb9fe1a85ec53ULL;
    return x ^ (x >> 33);
}

static uint32_t g_crc_tab[8][256];
static uint8_t  g_crc_inv[256];   /* top byte of a table entry -> its index */

static void init_crc32c_tables(void) {
    for (uint32_t i = 0; i < 256; i++) {
        uint32_t c = i;
        for (int k = 0; k < 8; k++) c = (c >> 1) ^ ((c & 1U) ? 0x82F63B78U : 0U);
        g_crc_tab[0][i] = c;
        g_crc_inv[c >> 24] = (uint8_t)i;
    }
    for (int t = 1; t < 8; t++) {
        for (uint32_t i = 0; i < 256; i++) {
            uint32_t c = g_crc_tab[t - 1][i];
            g_crc_tab[t][i] = (c >> 8) ^ g_crc_tab[0][c & 0xFFU];
        }
    }
}

/* Raw CRC32C state update (no pre/post inversion), slicing-by-8 */
static uint32_t crc32c(uint32_t crc, const uint8_t *p, size_t n) {
    while (n >= 8) {
        uint32_t a = rd_le32(p) ^ crc, b = rd_le32(p + 4);
        crc = g_crc_tab[7][a & 0xFFU] ^ g_crc_tab[6][(a >> 8) & 0xFFU] ^ g_crc_tab[5][(a >> 16) & 0xFFU] ^ g_crc_tab[4][a >> 24] ^
              g_crc_tab[3][b & 0xFFU] ^ g_crc_tab[2][(b >> 8) & 0xFFU] ^ g_crc_tab[1][(b >> 16) & 0xFFU] ^ g_crc_tab[0][b >> 24];
        p += 8; n -= 8;
    }
    while (n--) crc = g_crc_tab[0][(crc ^ *p++) & 0xFFU] ^ (crc >> 8);
    return crc;
}

/* ext4 seeds inode and directory checksums with crc(crc(fs_seed, le32 inode), le32 i_generation) */
static uint32_t inode_seed(uint32_t fs_seed, uint32_t ino, uint32_t gen) {
    uint8_t b[8];
    wr_le32(b, ino);
    wr_le32(b + 4, gen);
    return crc32c(fs_seed, b, 8);
}

/* Undoes a CRC32C over blocks of one fixed length. crc(seed, data) = advance(seed) ^ crc(0, data), and advance() is linear
 * and invertible, so the seed is recovered with one forward CRC and four table lookups. */
typedef struct { uint32_t t[4][256]; } CrcUnwinder;

static void crc_unwinder_init(CrcUnwinder *u, size_t len) {
    uint32_t basis[32];
    for (int bit = 0; bit < 32; bit++) {
        uint32_t s = 1U << bit;
        for (size_t i = 0; i < len; i++) {
            uint8_t idx = g_crc_inv[s >> 24];
            s = ((s ^ g_crc_tab[0][idx]) << 8) | idx;
        }
        basis[bit] = s;
    }
    for (int k = 0; k < 4; k++) {
        for (uint32_t v = 0; v < 256; v++) {
            uint32_t x = 0;
            for (int bit = 0; bit < 8; bit++) if (v & (1U << bit)) x ^= basis[k * 8 + bit];
            u->t[k][v] = x;
        }
    }
}

static uint32_t crc_unwind(const CrcUnwinder *u, uint32_t crc, const uint8_t *data, size_t len) {
    uint32_t x = crc ^ crc32c(0, data, len);
    return u->t[0][x & 0xFFU] ^ u->t[1][(x >> 8) & 0xFFU] ^ u->t[2][(x >> 16) & 0xFFU] ^ u->t[3][x >> 24];
}

static double now_sec(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}

static void sleep_sec(double s) {
    struct timespec ts = { (time_t)s, (long)((s - (double)(time_t)s) * 1e9) };
    nanosleep(&ts, NULL);
}

static bool   g_debug = false;
static double g_start_sec = 0.0;

static void dbg_log(const char *phase, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
static void dbg_log(const char *phase, const char *fmt, ...) {
    if (!g_debug) return;
    va_list ap;
    fprintf(stderr, "  [DBG +%.4fs] [%s] ", now_sec() - g_start_sec, phase);
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputc('\n', stderr);
    fflush(stderr);
}

/* ---------------- Host-Safety Memory Budget Allocator ---------------- */
static uint64_t g_mem_used = 0;
static uint64_t g_mem_peak = 0;
static uint64_t g_mem_limit = 512ULL * MIB;
static bool     g_mem_exceeded = false;   /* something was dropped because of the cap; reset for every target */

static inline uint64_t mem_used_now(void) { return __atomic_load_n(&g_mem_used, __ATOMIC_RELAXED); }
static inline uint64_t mem_peak_now(void) { return __atomic_load_n(&g_mem_peak, __ATOMIC_RELAXED); }
static inline bool mem_exceeded_now(void) { return __atomic_load_n(&g_mem_exceeded, __ATOMIC_RELAXED); }
static inline void mem_mark_exceeded(void) { __atomic_store_n(&g_mem_exceeded, true, __ATOMIC_RELAXED); }
static inline void mem_reset_target(void) {
    __atomic_store_n(&g_mem_exceeded, false, __ATOMIC_RELAXED);
    __atomic_store_n(&g_mem_peak, mem_used_now(), __ATOMIC_RELAXED);
}

static bool mem_charge(size_t bytes) {
    uint64_t cur = __atomic_add_fetch(&g_mem_used, (uint64_t)bytes, __ATOMIC_RELAXED);
    if (cur > g_mem_limit) {
        __atomic_sub_fetch(&g_mem_used, (uint64_t)bytes, __ATOMIC_RELAXED);
        mem_mark_exceeded();
        return false;
    }
    uint64_t prev = __atomic_load_n(&g_mem_peak, __ATOMIC_RELAXED);
    while (cur > prev && !__atomic_compare_exchange_n(&g_mem_peak, &prev, cur, true, __ATOMIC_RELAXED, __ATOMIC_RELAXED)) {}
    return true;
}

static void mem_uncharge(size_t bytes) { __atomic_sub_fetch(&g_mem_used, (uint64_t)bytes, __ATOMIC_RELAXED); }

static void *safe_alloc(size_t bytes, bool zero) {
    if (bytes == 0) bytes = 1;
    if (!mem_charge(bytes)) return NULL;
    void *p = zero ? calloc(1, bytes) : malloc(bytes);
    if (!p) { mem_uncharge(bytes); mem_mark_exceeded(); }
    return p;
}

static void *safe_aligned_alloc(size_t align, size_t bytes) {
    void *p = NULL;
    if (!mem_charge(bytes)) return NULL;
    if (posix_memalign(&p, align, bytes) != 0) { mem_uncharge(bytes); mem_mark_exceeded(); return NULL; }
    return p;
}

/* `bytes` must be the size given to safe_alloc()/safe_realloc() */
static void safe_free(void *p, size_t bytes) {
    if (!p) return;
    free(p);
    mem_uncharge(bytes ? bytes : 1);
}

static void *safe_realloc(void *old, size_t old_bytes, size_t new_bytes) {
    if (!old) return safe_alloc(new_bytes, false);
    if (new_bytes <= old_bytes) return old;
    if (!mem_charge(new_bytes - old_bytes)) return NULL;
    void *p = realloc(old, new_bytes);
    if (!p) { mem_uncharge(new_bytes - old_bytes); mem_mark_exceeded(); }
    return p;
}

static void read_cgroup_limit_file(const char *path, uint64_t *best) {
    FILE *f = fopen(path, "re");
    if (!f) return;
    uint64_t val = 0;
    int got = fscanf(f, "%" SCNu64, &val);   /* "max" does not parse and means no limit */
    fclose(f);
    if (got == 1 && val > 0 && val < (1ULL << 50) && (*best == 0 || val < *best)) *best = val;
}

static void walk_cgroup_limits(const char *root, const char *rel, const char *file, uint64_t *best) {
    char sub[PATH_MAX], path[PATH_MAX];
    if (!rel || rel[0] != '/' || strstr(rel, "..") || strlen(rel) >= sizeof(sub)) rel = "/";
    strcpy(sub, rel);
    size_t n = strlen(sub);
    while (n > 1 && sub[n - 1] == '/') sub[--n] = '\0';
    for (;;) {
        int r = strcmp(sub, "/") == 0
            ? snprintf(path, sizeof(path), "%s/%s", root, file)
            : snprintf(path, sizeof(path), "%s%s/%s", root, sub, file);
        if (r > 0 && (size_t)r < sizeof(path)) read_cgroup_limit_file(path, best);
        if (strcmp(sub, "/") == 0) break;
        char *slash = strrchr(sub, '/');
        if (!slash || slash == sub) { sub[0] = '/'; sub[1] = '\0'; }
        else *slash = '\0';
    }
}

static bool cgroup_has_controller(const char *ctrls, const char *want) {
    size_t wlen = strlen(want);
    for (const char *p = ctrls; *p;) {
        const char *comma = strchr(p, ',');
        size_t len = comma ? (size_t)(comma - p) : strlen(p);
        if (len == wlen && memcmp(p, want, wlen) == 0) return true;
        p = comma ? comma + 1 : p + len;
    }
    return false;
}

static uint64_t read_cgroup_mem_limit_bytes(void) {
    uint64_t best = 0;
    bool saw_v2 = false, saw_v1 = false;
    FILE *f = fopen("/proc/self/cgroup", "re");
    if (f) {
        char line[PATH_MAX + 64];
        while (fgets(line, sizeof(line), f)) {
            line[strcspn(line, "\r\n")] = '\0';
            char *c1 = strchr(line, ':');
            char *c2 = c1 ? strchr(c1 + 1, ':') : NULL;
            if (!c1 || !c2) continue;
            *c1 = *c2 = '\0';
            const char *ctrls = c1 + 1, *rel = c2 + 1;
            if (strcmp(line, "0") == 0 && ctrls[0] == '\0') {
                walk_cgroup_limits("/sys/fs/cgroup", rel, "memory.max", &best);
                saw_v2 = true;
            } else if (cgroup_has_controller(ctrls, "memory")) {
                walk_cgroup_limits("/sys/fs/cgroup/memory", rel, "memory.limit_in_bytes", &best);
                saw_v1 = true;
            }
        }
        fclose(f);
    }
    if (!saw_v2) read_cgroup_limit_file("/sys/fs/cgroup/memory.max", &best);
    if (!saw_v1) read_cgroup_limit_file("/sys/fs/cgroup/memory/memory.limit_in_bytes", &best);
    return best;
}

static uint64_t detect_safe_mem_limit_bytes(uint64_t requested_mb) {
    if (requested_mb > 0) return requested_mb * MIB;
    uint64_t avail_kb = 0;
    FILE *f = fopen("/proc/meminfo", "re");
    if (f) {
        char line[256];
        while (fgets(line, sizeof(line), f)) {
            if (sscanf(line, "MemAvailable: %" SCNu64, &avail_kb) == 1) break;
            if (avail_kb == 0) (void)sscanf(line, "MemFree: %" SCNu64, &avail_kb);
        }
        fclose(f);
    }
    uint64_t cap = 512ULL * MIB, cg = read_cgroup_mem_limit_bytes();
    if (avail_kb > 0 && avail_kb * 1024ULL / 4 < cap) cap = avail_kb * 1024ULL / 4;
    if (cg > 0 && cg / 2 < cap) cap = cg / 2;
    return cap < 16ULL * MIB ? 16ULL * MIB : cap;
}

static void apply_host_safety_controls(bool be_nice) {
    int ofd = open("/proc/self/oom_score_adj", O_WRONLY | O_CLOEXEC);
    bool oom_ok = false, nice_ok = false, ioprio_ok = false;
    if (ofd >= 0) {
        oom_ok = write(ofd, "1000\n", 5) == 5;
        close(ofd);
    }
    if (be_nice) {
        errno = 0;
        nice_ok = (nice(19) != -1 || errno == 0);
#ifdef SYS_ioprio_set
        ioprio_ok = syscall(SYS_ioprio_set, IOPRIO_WHO_PROCESS, 0, (IOPRIO_CLASS_IDLE << IOPRIO_CLASS_SHIFT)) == 0;
#endif
    }
    dbg_log("INIT", "host-safety: oom_score_adj=1000(%s), nice=19(%s), ioprio=idle(%s), mem_cap=%.1f MiB",
            oom_ok ? "ok" : "skip", be_nice ? (nice_ok ? "ok" : "skip") : "off",
            be_nice ? (ioprio_ok ? "ok" : "skip") : "off", (double)g_mem_limit / MIB);
}

/* Opt-in syncfs() in a child process. A child stuck in uninterruptible I/O ignores SIGKILL, so it is never waited for after
 * the deadline, and it closes every inherited descriptor so that it cannot keep the output pipe open either. */
static double bounded_syncfs(const char *mount_point, int timeout_sec) {
    double t0 = now_sec();
    int mfd = open(mount_point, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (mfd < 0) return 0.0;
    pid_t pid = fork();
    if (pid == 0) {
        bool closed_all = false;
#ifdef SYS_close_range
        if (mfd == 0) {
            closed_all = syscall(SYS_close_range, 1U, ~0U, 0U) == 0;
        } else {
            closed_all = syscall(SYS_close_range, 0U, (unsigned)(mfd - 1), 0U) == 0 &&
                         syscall(SYS_close_range, (unsigned)(mfd + 1), ~0U, 0U) == 0;
        }
#endif
        if (!closed_all) {
            long max_fd = sysconf(_SC_OPEN_MAX);
            int limit = max_fd > 4096 ? 4096 : (max_fd > 256 ? (int)max_fd : 256);
            for (int fd = 0; fd < limit; fd++) if (fd != mfd) close(fd);
        }
        _exit(syncfs(mfd) == 0 ? 0 : 1);
    }
    close(mfd);
    if (pid < 0) return 0.0;
    while (now_sec() - t0 < (double)timeout_sec && !g_stop) {
        pid_t w = waitpid(pid, NULL, WNOHANG);
        if (w == pid || (w < 0 && errno != EINTR)) return now_sec() - t0;
        sleep_sec(0.01);
    }
    kill(pid, SIGKILL);
    (void)waitpid(pid, NULL, WNOHANG);
    fprintf(stderr, "  [WARN] syncfs(%s) exceeded the %d s limit; scanning without it.\n", mount_point, timeout_sec);
    return now_sec() - t0;
}

/* ---------------- Containers Charged to the Budget ---------------- */

/* Paged vector: elements never move, and growing never needs the old and new copy at once */
typedef struct {
    uint8_t **pages;
    size_t    len, num_pages, cap_pages;
    uint32_t  esz;
    uint8_t   shift;     /* log2(elements per page) */
} PVec;

static void pv_init(PVec *v, uint32_t esz, uint8_t shift) { memset(v, 0, sizeof(*v)); v->esz = esz; v->shift = shift; }
static inline void *pv_at(const PVec *v, size_t i) {
    return v->pages[i >> v->shift] + (i & (((size_t)1 << v->shift) - 1)) * v->esz;
}
static void *pv_add(PVec *v) {
    size_t pg = v->len >> v->shift;
    if (pg >= v->num_pages) {
        if (v->num_pages == v->cap_pages) {
            size_t nc = v->cap_pages ? v->cap_pages * 2 : 16;
            uint8_t **np = (uint8_t **)safe_realloc(v->pages, v->cap_pages * sizeof(*np), nc * sizeof(*np));
            if (!np) return NULL;
            v->pages = np;
            v->cap_pages = nc;
        }
        uint8_t *p = (uint8_t *)safe_alloc((size_t)v->esz << v->shift, false);
        if (!p) return NULL;
        v->pages[v->num_pages++] = p;
    }
    return pv_at(v, v->len++);
}
static void pv_free(PVec *v) {
    for (size_t i = 0; i < v->num_pages; i++) safe_free(v->pages[i], (size_t)v->esz << v->shift);
    safe_free(v->pages, v->cap_pages * sizeof(*v->pages));
    pv_init(v, v->esz, v->shift);
}

/* String arena. A reference is (page << 16 | offset); UINT32_MAX means "no string". */
#define ARENA_PAGE 65536U
typedef struct { char **pages; size_t num_pages, cap_pages, off; } StrArena;

static uint32_t arena_push(StrArena *a, const void *s, size_t n) {
    if (n >= ARENA_PAGE) n = ARENA_PAGE - 1;
    if (a->num_pages == 0 || a->off + n + 1 > ARENA_PAGE) {
        if (a->num_pages >= 65535U) { mem_mark_exceeded(); return UINT32_MAX; }
        if (a->num_pages == a->cap_pages) {
            size_t nc = a->cap_pages ? a->cap_pages * 2 : 32;
            char **np = (char **)safe_realloc(a->pages, a->cap_pages * sizeof(*np), nc * sizeof(*np));
            if (!np) return UINT32_MAX;
            a->pages = np;
            a->cap_pages = nc;
        }
        char *pg = (char *)safe_alloc(ARENA_PAGE, false);
        if (!pg) return UINT32_MAX;
        a->pages[a->num_pages++] = pg;
        a->off = 0;
    }
    char *dst = a->pages[a->num_pages - 1] + a->off;
    uint32_t ref = ((uint32_t)(a->num_pages - 1) << 16) | (uint32_t)a->off;
    if (n) memcpy(dst, s, n);
    dst[n] = '\0';
    a->off += n + 1;
    return ref;
}
static inline const char *arena_str(const StrArena *a, uint32_t ref) {
    return ref == UINT32_MAX ? "" : a->pages[ref >> 16] + (ref & 0xFFFFU);
}
/* Only for scratch arenas that never hold more than one page */
static void arena_reset(StrArena *a) { a->off = 0; }
static void arena_free(StrArena *a) {
    for (size_t i = 0; i < a->num_pages; i++) safe_free(a->pages[i], ARENA_PAGE);
    safe_free(a->pages, a->cap_pages * sizeof(*a->pages));
    memset(a, 0, sizeof(*a));
}

/* Open-addressed u64 -> u32 map, used for every lookup table in the program. The seed is random so that a hostile filesystem
 * cannot be prepared to make keys or name hashes collide. */
static uint64_t g_hash_seed = 0;
#define MAP_EMPTY UINT64_MAX
typedef struct { uint64_t *keys; uint32_t *vals; size_t cap, len; } U64Map;

static void map_free(U64Map *m) {
    safe_free(m->keys, m->cap * sizeof(uint64_t));
    safe_free(m->vals, m->cap * sizeof(uint32_t));
    memset(m, 0, sizeof(*m));
}
static uint32_t *map_find(const U64Map *m, uint64_t key) {
    if (m->len == 0) return NULL;
    size_t mask = m->cap - 1;
    for (size_t i = mix64(key ^ g_hash_seed) & mask; m->keys[i] != MAP_EMPTY; i = (i + 1) & mask) {
        if (m->keys[i] == key) return &m->vals[i];
    }
    return NULL;
}
/* Finds or inserts `key` (new values start at 0). NULL only when over budget. */
static uint32_t *map_put(U64Map *m, uint64_t key, bool *fresh) {
    if (fresh) *fresh = false;
    if (key == MAP_EMPTY) return NULL;
    if ((m->len + 1) * 10 > m->cap * 7) {
        U64Map n = {0};
        n.cap = m->cap ? m->cap * 2 : 256;
        n.keys = (uint64_t *)safe_alloc(n.cap * sizeof(uint64_t), false);
        n.vals = (uint32_t *)safe_alloc(n.cap * sizeof(uint32_t), true);
        if (!n.keys || !n.vals) { map_free(&n); return NULL; }
        memset(n.keys, 0xFF, n.cap * sizeof(uint64_t));
        for (size_t i = 0; i < m->cap; i++) {
            if (m->keys[i] == MAP_EMPTY) continue;
            size_t k = mix64(m->keys[i] ^ g_hash_seed) & (n.cap - 1);
            while (n.keys[k] != MAP_EMPTY) k = (k + 1) & (n.cap - 1);
            n.keys[k] = m->keys[i];
            n.vals[k] = m->vals[i];
        }
        n.len = m->len;
        map_free(m);
        *m = n;
    }
    size_t mask = m->cap - 1, i = mix64(key ^ g_hash_seed) & mask;
    while (m->keys[i] != MAP_EMPTY) {
        if (m->keys[i] == key) return &m->vals[i];
        i = (i + 1) & mask;
    }
    m->keys[i] = key;
    m->len++;
    if (fresh) *fresh = true;
    return &m->vals[i];
}

static uint64_t hash_name(uint64_t key, const void *name, size_t n) {
    const uint8_t *p = (const uint8_t *)name;
    uint64_t h = mix64(key ^ g_hash_seed) + n;
    while (n > 0) {
        uint64_t w = 0;
        size_t k = n < 8 ? n : 8;
        memcpy(&w, p, k);
        h = mix64(h ^ w) + 0x9E3779B97F4A7C15ULL;
        p += k; n -= k;
    }
    return h == MAP_EMPTY ? 0 : h;
}

typedef struct { uint32_t *v; size_t n, cap; } U32Vec;

static bool u32_push(U32Vec *a, uint32_t x) {
    if (a->n == a->cap) {
        size_t nc = a->cap ? a->cap * 2 : 256;
        uint32_t *nv = (uint32_t *)safe_realloc(a->v, a->cap * sizeof(*nv), nc * sizeof(*nv));
        if (!nv) return false;
        a->v = nv;
        a->cap = nc;
    }
    a->v[a->n++] = x;
    return true;
}
static void u32_free(U32Vec *a) { safe_free(a->v, a->cap * sizeof(*a->v)); memset(a, 0, sizeof(*a)); }
static int cmp_u32(const void *a, const void *b) {
    uint32_t x = *(const uint32_t *)a, y = *(const uint32_t *)b;
    return (x > y) - (x < y);
}
static void u32_sort_unique(U32Vec *a) {
    if (a->n < 2) return;
    qsort(a->v, a->n, sizeof(*a->v), cmp_u32);
    size_t w = 1;
    for (size_t i = 1; i < a->n; i++) if (a->v[i] != a->v[w - 1]) a->v[w++] = a->v[i];
    a->n = w;
}

/* ---------------- Throttled, Error-Reporting Block I/O ---------------- */
#define REMEMBERED_BAD_BLOCKS 64U
typedef struct {
    uint64_t bytes_read, read_calls;
    uint64_t unreadable_blocks;
    uint64_t bad_blk[REMEMBERED_BAD_BLOCKS];
    uint64_t torn_blocks;         /* directory blocks whose entry chain is broken */
    uint64_t bad_nodes;           /* directory block trees cut short: corrupt, looping or beyond the limits */
    uint64_t max_bytes_per_sec;
    double   next_io_sec;         /* throttle: earliest time the next read may start */
    pthread_mutex_t lock;
} IoStats;

static void note_unreadable(IoStats *st, uint64_t blk, uint64_t count) {
    pthread_mutex_lock(&st->lock);
    size_t known = st->unreadable_blocks < REMEMBERED_BAD_BLOCKS ? (size_t)st->unreadable_blocks : REMEMBERED_BAD_BLOCKS;
    bool dup = false;
    for (size_t i = 0; i < known; i++) if (st->bad_blk[i] == blk) dup = true;
    if (!dup) {
        for (uint64_t i = 0; i < count && st->unreadable_blocks + i < REMEMBERED_BAD_BLOCKS; i++) {
            st->bad_blk[st->unreadable_blocks + i] = blk + i;
        }
        if (st->unreadable_blocks < 8) {
            fprintf(stderr, "  [WARN] Unreadable: %" PRIu64 " block(s) starting at filesystem block %" PRIu64 "\n", count, blk);
        }
        st->unreadable_blocks += count;
    }
    pthread_mutex_unlock(&st->lock);
}

static void throttle(IoStats *st, uint64_t bytes) {
    pthread_mutex_lock(&st->lock);
    double now = now_sec();
    if (st->next_io_sec < now - 0.05) st->next_io_sec = now - 0.05;   /* idle time earns at most 50 ms of burst */
    st->next_io_sec += (double)bytes / (double)st->max_bytes_per_sec;
    double until = st->next_io_sec;
    pthread_mutex_unlock(&st->lock);
    for (double left = until - now_sec(); left > 0.001 && !g_stop; left = until - now_sec()) sleep_sec(left > 0.1 ? 0.1 : left);
}

/* Returns the bytes read before the first error or EOF. errno is 0 on success and EOF. */
static size_t pread_full(int fd, void *buf, size_t count, uint64_t off, IoStats *st) {
    size_t done = 0, step = count;
    if (st->max_bytes_per_sec > 0 && step > st->max_bytes_per_sec / 8) {
        step = (size_t)(st->max_bytes_per_sec / 8) & ~(size_t)4095;
        if (step < 4096) step = 4096;
    }
    errno = 0;
    while (done < count && !g_stop) {
        size_t req = count - done < step ? count - done : step;
        if (off + done > (uint64_t)INT64_MAX - req) { errno = EINVAL; break; }
        ssize_t n = pread(fd, (uint8_t *)buf + done, req, (off_t)(off + done));
        if (n < 0 && errno == EINTR) { errno = 0; continue; }
        if (n <= 0) break;
        done += (size_t)n;
        __atomic_fetch_add(&st->bytes_read, (uint64_t)n, __ATOMIC_RELAXED);
        __atomic_fetch_add(&st->read_calls, 1, __ATOMIC_RELAXED);
        if (st->max_bytes_per_sec > 0) throttle(st, (uint64_t)n);
    }
    return done;
}

/* Remembers which pages of a range were cached before the scan touched it, so only new ones are dropped afterwards */
typedef struct { uint64_t off; size_t pages; uint8_t *was_cached; } CacheGuard;

static size_t page_size(void) {
    static size_t ps = 0;
    size_t v = __atomic_load_n(&ps, __ATOMIC_RELAXED);
    if (v == 0) {
        long s = sysconf(_SC_PAGESIZE);
        v = s > 0 ? (size_t)s : 4096U;
        __atomic_store_n(&ps, v, __ATOMIC_RELAXED);
    }
    return v;
}

static void guard_take(CacheGuard *g, int fd, uint64_t off, uint64_t len) {
    memset(g, 0, sizeof(*g));
    size_t ps = page_size();
    uint64_t a = off & ~(uint64_t)(ps - 1), end = (off + len + ps - 1) & ~(uint64_t)(ps - 1);
    if (len == 0 || end <= a || end > (uint64_t)INT64_MAX || end - a > 128ULL * MIB) return;
    size_t bytes = (size_t)(end - a), pages = bytes / ps;
    void *map = mmap(NULL, bytes, PROT_READ, MAP_SHARED, fd, (off_t)a);   /* never touched, only queried */
    if (map == MAP_FAILED) return;
    uint8_t *vec = (uint8_t *)safe_alloc(pages, false);
    if (vec && mincore(map, bytes, (unsigned char *)vec) == 0) {
        *g = (CacheGuard){ a, pages, vec };
    } else {
        safe_free(vec, pages);
    }
    munmap(map, bytes);
}

static void guard_evict(CacheGuard *g, int fd) {
    size_t ps = page_size();
    for (size_t i = 0; i < g->pages;) {
        if (g->was_cached[i] & 1U) { i++; continue; }
        size_t j = i + 1;
        while (j < g->pages && !(g->was_cached[j] & 1U)) j++;
        posix_fadvise(fd, (off_t)(g->off + (uint64_t)i * ps), (off_t)((j - i) * ps), POSIX_FADV_DONTNEED);
        i = j;
    }
    safe_free(g->was_cached, g->pages);
    memset(g, 0, sizeof(*g));
}

/* Asynchronous read-ahead. The kernel clamps each request to the device's optimal I/O size, so ask in small pieces. */
static void advise_willneed(int fd, uint64_t off, uint64_t len) {
    for (uint64_t o = 0; o < len; o += 256U * 1024U) {
        posix_fadvise(fd, (off_t)(off + o), (off_t)(len - o < 256U * 1024U ? len - o : 256U * 1024U), POSIX_FADV_WILLNEED);
    }
}

/* `newer` maps filesystem blocks to a more recent copy inside an unreplayed journal. An entry of `copies` is the byte offset
 * of that copy on the device; its lowest bit says that the journal replaced the first four bytes (JBD2_FLAG_ESCAPE). */
typedef struct { int fd, direct_fd; uint32_t bs, sector_size; U64Map newer; PVec copies; IoStats st; } BlockIo;

static bool overlay_put(BlockIo *io, uint64_t blk, uint64_t disk_off, bool escaped) {
    bool fresh;
    uint32_t *idx = map_put(&io->newer, blk, &fresh);
    if (!idx) return false;
    if (fresh) {
        *idx = (uint32_t)io->copies.len;
        if (!pv_add(&io->copies)) { map_free(&io->newer); return false; }
    }
    *(uint64_t *)pv_at(&io->copies, *idx) = disk_off | (escaped ? 1U : 0U);
    return true;
}

/* Reads one block, bypassing the page cache via O_DIRECT when available so a kernel
 * large-folio I/O error on one bad sector cannot poison healthy neighbor blocks. */
static bool pread_one_isolated(BlockIo *io, uint64_t off, uint8_t *dst, uint8_t *bounce) {
    uint32_t bs = io->bs;
    if (bounce && io->direct_fd >= 0) {
        if (pread_full(io->direct_fd, bounce, bs, off, &io->st) == bs) {
            memcpy(dst, bounce, bs);
            return true;
        }
        if (errno != EINVAL) return false;
    }
    return pread_full(io->fd, dst, bs, off, &io->st) == bs;
}

static uint8_t *alloc_direct_bounce(const BlockIo *io) {
    if (io->direct_fd < 0 || io->sector_size == 0 || io->bs < io->sector_size || (io->bs % io->sector_size) != 0) return NULL;
    void *raw = NULL;
    size_t ps = page_size();
    size_t align = io->bs > ps ? (size_t)io->bs : ps;
    return posix_memalign(&raw, align, io->bs) == 0 ? (uint8_t *)raw : NULL;
}

/* Reads `count` blocks. On a failed or short read every block is retried alone, so one bad block never costs the whole run.
 * Unreadable blocks are zeroed, flagged in `ok` (optional) and counted. Returns true if every block is good. */
static bool read_blocks(BlockIo *io, uint64_t start, uint32_t count, uint8_t *dst, uint8_t *ok) {
    uint32_t bs = io->bs;
    size_t total = (size_t)count * bs;
    bool all = pread_full(io->fd, dst, total, start * bs, &io->st) == total;
    uint8_t *bounce = NULL;
    if (ok) memset(ok, 1, count);
    if (!all) {
        bounce = alloc_direct_bounce(io);
        all = true;
        uint32_t streak = 0, bad_from = 0, bad_run = 0;
        for (uint32_t b = 0; b < count && !g_stop; b++) {
            uint8_t *p = dst + (size_t)b * bs;
            bool good = map_find(&io->newer, start + b) != NULL, eof = false;
            if (!good && streak < GIVE_UP_AFTER_BAD_BLOCKS) {
                good = pread_one_isolated(io, (start + b) * bs, p, bounce);
                eof = !good && errno == 0;
            }
            if (good) {
                if (bad_run) note_unreadable(&io->st, start + bad_from, bad_run);
                streak = bad_run = 0;
                continue;
            }
            if (g_stop) break;
            streak = eof ? GIVE_UP_AFTER_BAD_BLOCKS : streak + 1;
            if (bad_run++ == 0) bad_from = b;
            memset(p, 0, bs);
            if (ok) ok[b] = 0;
            all = false;
        }
        if (bad_run) note_unreadable(&io->st, start + bad_from, bad_run);
    }
    for (uint32_t b = 0; b < count && io->newer.len > 0 && !g_stop; b++) {
        const uint32_t *idx = map_find(&io->newer, start + b);
        if (!idx) continue;
        uint8_t *p = dst + (size_t)b * bs;
        uint64_t copy = *(const uint64_t *)pv_at(&io->copies, *idx);
        uint64_t off = copy & ~(uint64_t)1;
        bool good = pread_full(io->fd, p, bs, off, &io->st) == bs;
        if (!good && !g_stop) {
            if (!bounce) bounce = alloc_direct_bounce(io);
            if (bounce) good = pread_one_isolated(io, off, p, bounce);
        }
        if (good) {
            if (copy & 1U) wr_be32(p, JBD2_MAGIC_NUMBER);
            continue;
        }
        note_unreadable(&io->st, copy / bs, 1);
        memset(p, 0, bs);
        if (ok) ok[b] = 0;
        all = false;
    }
    free(bounce);
    if (g_stop) { if (ok) memset(ok, 0, count); return false; }
    return all;
}
/* ---------------- Buffered Output with Write-Error Detection ---------------- */
typedef struct {
    FILE    *fp;        /* NULL = output disabled */
    char    *buf;
    size_t   pos, cap;
    uint64_t rows;
    bool     err;
    bool     owns_fp;   /* false for stdout so it is flushed, never fclose()'d */
} FastWriter;

static bool fw_open(FastWriter *fw, FILE *fp, bool owns_fp) {
    memset(fw, 0, sizeof(*fw));
    fw->fp = fp;
    fw->owns_fp = owns_fp;
    fw->cap = 256U * 1024U;
    fw->buf = (char *)safe_alloc(fw->cap, false);
    if (!fw->buf) { fw->fp = NULL; fw->owns_fp = false; fw->cap = 0; return false; }
    setvbuf(fp, NULL, _IONBF, 0);   /* fw already buffers; write errors must surface at once */
    return true;
}
static bool fw_flush(FastWriter *fw) {
    if (!fw->fp || fw->err) return !fw->err;
    if (fw->pos > 0 && fwrite(fw->buf, 1, fw->pos, fw->fp) != fw->pos) {
        fprintf(stderr, "  [ERR] Writing output failed: %s\n", strerror(errno));
        fw->err = true;
    }
    fw->pos = 0;
    return !fw->err;
}
/* Returns room for `need` more bytes, or NULL if output is disabled or broken. Finish with fw_commit(). */
static char *fw_reserve(FastWriter *fw, size_t need) {
    if (!fw->fp || fw->err) return NULL;
    if (fw->pos + need > fw->cap) {
        if (!fw_flush(fw)) return NULL;
        if (need > fw->cap) {
            char *nb = (char *)safe_realloc(fw->buf, fw->cap, need);
            if (!nb) return NULL;
            fw->buf = nb;
            fw->cap = need;
        }
    }
    return fw->buf + fw->pos;
}
static void fw_commit(FastWriter *fw, const char *end) { fw->pos = (size_t)(end - fw->buf); }
static bool fw_close(FastWriter *fw) {
    bool ok = fw_flush(fw);
    if (fw->fp) {
        int r;
        if (fw->owns_fp) r = fclose(fw->fp);
        else r = fflush(fw->fp);
        if (r != 0 && ok) {
            fprintf(stderr, "  [ERR] Closing output failed: %s\n", strerror(errno));
            ok = false;
        }
    }
    safe_free(fw->buf, fw->cap);
    memset(fw, 0, sizeof(*fw));
    return ok;
}

static inline char *put_u64(char *p, uint64_t v) {
    char tmp[20];
    int n = 0;
    do { tmp[n++] = (char)('0' + v % 10U); v /= 10U; } while (v);
    while (n) *p++ = tmp[--n];
    return p;
}
static inline char *put_i64(char *p, int64_t v) {
    if (v < 0) { *p++ = '-'; return put_u64(p, (uint64_t)0 - (uint64_t)v); }
    return put_u64(p, (uint64_t)v);
}
static inline char *put_mem(char *p, const char *s, size_t n) { if (n) memcpy(p, s, n); return p + n; }
static inline char *put_str(char *p, const char *s) { return put_mem(p, s, strlen(s)); }
static inline char *put_time(char *p, int64_t sec, uint32_t ns) {
    p = put_i64(p, sec);
    *p++ = '.';
    for (int i = 8; i >= 0; i--) { p[i] = (char)('0' + ns % 10U); ns /= 10U; }
    return p + 9;
}

/* Reversible escaping so that hostile names cannot break rows or imitate other names. Grows a string at most 4x. */
static char *put_sanitized(char *p, const char *src, size_t n, bool escape_pipe) {
    static const char hex[] = "0123456789abcdef";
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)src[i];
        if (c >= 0x20U && c != 0x7FU && c != '\\' && !(escape_pipe && c == '|')) { *p++ = (char)c; continue; }
        *p++ = '\\';
        if (c == '\\') *p++ = '\\';
        else if (c == '\t') *p++ = 't';
        else if (c == '\n') *p++ = 'n';
        else if (c == '\r') *p++ = 'r';
        else { *p++ = 'x'; *p++ = hex[c >> 4]; *p++ = hex[c & 0xFU]; }
    }
    return p;
}

static void json_string(FILE *f, const char *s) {
    fputc('"', f);
    for (; *s; s++) {
        unsigned char c = (unsigned char)*s;
        if (c == '"' || c == '\\') fprintf(f, "\\%c", c);
        else if (c < 0x20U || c == 0x7FU) fprintf(f, "\\u%04x", c);
        else fputc(c, f);
    }
    fputc('"', f);
}

/* ---------------- Core Structures ---------------- */
typedef enum { FMT_TSV, FMT_BODYFILE, FMT_NONE } OutFormat;

typedef struct {
    bool       forensic;           /* false = --active-only */
    bool       do_jbd2;
    bool       full_tables;        /* also scan inode table areas that the group descriptors declare unused */
    bool       all_xattrs;         /* --xattrs: every extended attribute, not only security.capability */
    int        sync_timeout;       /* seconds; 0 = never call syncfs() */
    int        threads;
    uint64_t   max_bytes_per_sec;
    OutFormat  fmt;
    FastWriter catalog, events, extents;
    bool       catalog_header, events_header, extents_header;
} ScanOpts;

/* What the superblock records about the filesystem's life. Times are seconds since the epoch, 0 when never set. */
typedef struct {
    uint64_t mkfs_time, mount_time, write_time, check_time, kbytes_written;
    uint64_t first_error_time, first_error_block, last_error_time, last_error_block;
    uint32_t mount_count, state, error_count, first_error_ino, first_error_line, last_error_ino, last_error_line;
    uint8_t  uuid[16];
    char     label[17], last_mounted[65], first_error_func[33], last_error_func[33];
} FsHistory;

typedef struct {
    uint64_t blocks_count;
    uint32_t inodes_count, first_data_block, block_size, blocks_per_group, inodes_per_group, num_groups;
    uint32_t inodes_per_blk, itable_blks, first_ino, cluster_bits;
    uint32_t compat, incompat, ro_compat, first_meta_bg, backup_bgs[2];
    uint32_t journal_inum, orphan_file_inum, quota_inum[3];
    uint32_t csum_seed, mkfs_time;
    uint16_t inode_size, desc_size;
    bool     has_csum;             /* metadata_csum */
    FsHistory history;
} Ext4Super;

#define BMP_NONE UINT32_MAX         /* no inode in use: there is no bitmap worth reading */
#define BMP_BAD  (UINT32_MAX - 1U)  /* unreadable: allocation is inferred from the inodes themselves */
#define EXT4_BG_BLOCK_UNINIT 0x0002U
typedef struct {
    uint64_t block_bitmap, inode_bitmap, inode_table;
    uint32_t itable_unused, free_inodes, bmp_idx;
    uint16_t flags, _pad;
} Ext4GroupDesc;

#define XATTR_TEXT_MAX  4096U      /* attributes of one inode or attribute block; longer lists end with <truncated> */

/* InodeSlot.ext_flags */
#define W_FL_IMMUTABLE                 0x01U
#define W_FL_APPEND                    0x02U
#define W_FL_ENCRYPT                   0x04U
#define W_FL_INLINE_DATA               0x10U
#define W_FL_EA_INODE                  0x20U

/* InodeSlot.state */
#define INO_PRESENT                    0x01U
#define INO_ALLOCATED                  0x02U
#define INO_SEEN                       0x04U   /* a live directory entry points here */
#define INO_IO_ERR                     0x08U   /* allocated, but its inode table block is unreadable */
#define INO_HAS_CRTIME                 0x10U
#define INO_NAMED                      0x20U   /* a deleted or journalled name points here */
#define INO_RACED                      0x40U   /* changed during the scan and no name was found for it */
#define INO_ALLOC_MISMATCH             0x80U   /* in use and named, but the group descriptor or bitmap says it is free */

/* Allocation of an inode, as given to decode_inode(). Without ALLOC_KNOWN it was inferred from the inode itself (unreadable
 * bitmap, journal copy, live re-check) rather than read from the bitmap. */
#define ALLOC_USED                     1U
#define ALLOC_KNOWN                    2U

typedef struct {
    uint64_t size;
    uint32_t atime_lo, atime_extra, mtime_lo, mtime_extra, ctime_lo, ctime_extra, crtime_lo, crtime_extra;
    uint32_t uid, gid, dtime, generation;
    uint32_t symlink;              /* StrArena reference */
    uint16_t mode, links;
    uint64_t blocks;               /* allocated space in 512-byte units, like st_blocks */
    uint32_t iflags;               /* raw i_flags */
    uint8_t  ext_flags, state;
    uint8_t  epoch;                /* directories: how often the live re-check has read them again */
    uint8_t  _pad;
} InodeSlot;

/* Inode slots, allocated in runs of 256 so that cost follows the inodes in use and nothing is ever rehashed */
#define INO_CHUNK 256U
typedef struct { InodeSlot **chunks; size_t num_chunks; uint32_t inodes_count; } InodeTable;

static bool itab_init(InodeTable *t, uint32_t inodes_count) {
    t->inodes_count = inodes_count;
    t->num_chunks = ((size_t)inodes_count + INO_CHUNK - 1) / INO_CHUNK;
    t->chunks = (InodeSlot **)safe_alloc(t->num_chunks * sizeof(*t->chunks), true);
    return t->chunks != NULL;
}
static void itab_free(InodeTable *t) {
    if (t->chunks) {
        for (size_t i = 0; i < t->num_chunks; i++) safe_free(t->chunks[i], INO_CHUNK * sizeof(InodeSlot));
        safe_free(t->chunks, t->num_chunks * sizeof(*t->chunks));
    }
    memset(t, 0, sizeof(*t));
}
static inline bool itab_has_chunk(const InodeTable *t, uint32_t ino) { return t->chunks[(ino - 1U) / INO_CHUNK] != NULL; }
static InodeSlot *itab_get(const InodeTable *t, uint32_t ino) {
    if (ino == 0 || ino > t->inodes_count) return NULL;
    InodeSlot *ch = t->chunks[(ino - 1U) / INO_CHUNK];
    if (!ch) return NULL;
    InodeSlot *s = &ch[(ino - 1U) % INO_CHUNK];
    return (s->state & INO_PRESENT) ? s : NULL;
}
static InodeSlot *itab_put(InodeTable *t, uint32_t ino) {
    if (ino == 0 || ino > t->inodes_count) return NULL;
    InodeSlot **ch = &t->chunks[(ino - 1U) / INO_CHUNK];
    if (!*ch && !(*ch = (InodeSlot *)safe_alloc(INO_CHUNK * sizeof(InodeSlot), true))) return NULL;
    InodeSlot *s = &(*ch)[(ino - 1U) % INO_CHUNK];
    if (!(s->state & INO_PRESENT)) { s->state = INO_PRESENT; s->symlink = UINT32_MAX; }
    return s;
}

/* One directory entry. Entries whose epoch differs from their directory's slot were superseded by a later read. */
typedef struct {
    uint32_t parent, child, name;
    uint8_t  name_len, ftype, deleted, epoch;
} DirEdge;
#define EDGE_LIVE 0U
#define EDGE_SLACK 1U    /* carved from the unused space of a directory block */
#define EDGE_VOID 2U     /* covered by a better journal row */

typedef struct { PVec edges; StrArena names; uint64_t carved; } EdgeSet;
#define SET_INLINE 0     /* pass 1: directories stored inside their inode */
#define SET_RECHECK 1    /* directories read again by the live re-check */
#define SET_WORKERS 2    /* pass 2, one per thread */

/* A read job: `cnt` blocks from `blk`. `a` identifies the first block's content (inode, group, ...). */
typedef struct { uint64_t blk; uint32_t cnt, a; } BlkJob;
typedef struct { BlkJob *v; size_t n, cap; } JobVec;

typedef struct { uint8_t *buf, *ok; uint32_t cap, cnt; uint64_t start; } InodeReader;
typedef struct { uint32_t ino, crc; } DirSnap;
typedef struct { const char *name; uint32_t parent; uint16_t len; } ParentRec;
typedef struct { uint64_t blk; uint32_t ref; bool loaded; } EaBlock;   /* ref: formatted attributes, UINT32_MAX = none */
typedef struct { const char *in_inode, *in_block; } XattrView;    /* the two halves of the xattrs column */

typedef struct {
    const char **parts;
    uint16_t    *lens;
    size_t       depth;
    char        *buf;              /* finished path */
    size_t       len, cap;
} PathScratch;

typedef struct {
    ScanOpts   *o;
    const char *dev, *mnt;
    size_t      mnt_len;
    bool        live;              /* mounted read-write: metadata can change while it is being read */
    BlockIo     io;
    Ext4Super   sb;
    Ext4GroupDesc *gd;
    uint8_t    *bmps;
    size_t      bmps_bytes;
    uint32_t    bmp_bytes;
    uint32_t    run_blks;          /* largest read, in blocks */
    uint64_t    ahead_bytes;       /* read-ahead window; 0 disables it */
    uint64_t    soft_mem, hard_mem;

    InodeTable  itab;
    StrArena    syms;
    JobVec      sym_jobs, dir_jobs;
    uint64_t    dir_blocks_left;   /* a block belongs to one directory at most, so this bounds crafted images */
    InodeReader rd;
    EdgeSet     sets[SET_WORKERS + MAX_THREADS];
    int         num_sets;
    PVec        parents;
    U64Map      parent_map;
    PVec        snaps;
    U64Map      snap_map;

    CacheGuard *deferred;
    size_t      num_deferred, cap_deferred;
    uint64_t    deferred_bytes;
    bool        defer_evict;

    struct timespec wall_start, list_end;
    PathScratch path;
    char       *sdir;              /* c->path, sanitized */
    size_t      sdir_len, sdir_cap;
    char       *smnt;              /* mount point, sanitized for TSV */
    size_t      smnt_len;
    bool        escape_pipe;       /* writing a bodyfile */

    uint8_t   **seen;              /* bit per inode, in INO_CHUNK pieces: named inodes that were not kept in memory */
    bool        orphan_pass;       /* reading the inode tables again for inodes that were not kept and have no name */
    StrArena    tmp_syms;

    /* Extended attributes, formatted once: the in-inode part per inode, the external block part per block */
    StrArena    xattrs;
    U64Map      xa_text;           /* hash of formatted text -> xattrs reference */
    U64Map      xa_inode;          /* inode -> xattrs reference (in-inode attributes) */
    U64Map      xa_owner;          /* inode -> index into ea_blocks (inode has an external attribute block) */
    U64Map      xa_block;          /* block -> index into ea_blocks */
    PVec        ea_blocks;         /* EaBlock */
    char        tmp_xattr[XATTR_TEXT_MAX];   /* in-inode attributes of an inode that is not in memory */

    uint64_t    active, deleted, dirs, uninit_groups, lost_groups, not_kept, raced, unsettled, alloc_mismatch;
    uint64_t    edges, carved, orphans, journal_names, replayed_tx, unattributed_blocks;
    uint64_t    map_files, map_rows, map_unresolved;   /* --extents-out */
    U32Vec      reserved_data;     /* reserved inodes that hold data */
    const char *journal;           /* state, for the result line */
    bool        journal_incomplete;
} ScanCtx;

static void emit_orphan(ScanCtx *c, uint32_t ino, const InodeSlot *s, const StrArena *syms, const XattrView *xa);
static bool is_special_inode(const Ext4Super *sb, uint32_t ino, uint8_t ext_flags);

/* ---------------- Sweep: LBA-Ordered, Coalesced Reads with Read-Ahead ---------------- */
static int cmp_job(const void *a, const void *b) {
    const BlkJob *x = (const BlkJob *)a, *y = (const BlkJob *)b;
    if (x->blk != y->blk) return x->blk < y->blk ? -1 : 1;
    return (x->a > y->a) - (x->a < y->a);
}

/* `a_step` is how much `a` advances per block. Jobs longer than `max_cnt` are split, adjacent ones are merged. */
static bool jobs_add(JobVec *jv, uint64_t blk, uint32_t cnt, uint32_t a, uint32_t a_step, uint32_t max_cnt) {
    while (cnt > 0) {
        BlkJob *last = jv->n ? &jv->v[jv->n - 1] : NULL;
        if (last && last->blk + last->cnt == blk &&
            (uint64_t)last->a + (uint64_t)last->cnt * a_step == (uint64_t)a && last->cnt < max_cnt) {
            uint32_t take = cnt < max_cnt - last->cnt ? cnt : max_cnt - last->cnt;
            last->cnt += take;
            blk += take; cnt -= take;
            uint64_t next_a = (uint64_t)a + (uint64_t)take * a_step;
            if (cnt > 0 && next_a > UINT32_MAX) return false;
            a = (uint32_t)next_a;
            continue;
        }
        if (jv->n == jv->cap) {
            size_t nc = jv->cap ? jv->cap * 2 : 256;
            BlkJob *nv = (BlkJob *)safe_realloc(jv->v, jv->cap * sizeof(*nv), nc * sizeof(*nv));
            if (!nv) return false;
            jv->v = nv;
            jv->cap = nc;
        }
        uint32_t take = cnt < max_cnt ? cnt : max_cnt;
        jv->v[jv->n++] = (BlkJob){ blk, take, a };
        blk += take; cnt -= take;
        uint64_t next_a = (uint64_t)a + (uint64_t)take * a_step;
        if (cnt > 0 && next_a > UINT32_MAX) return false;
        a = (uint32_t)next_a;
    }
    return true;
}
static void jobs_free(JobVec *jv) { safe_free(jv->v, jv->cap * sizeof(*jv->v)); memset(jv, 0, sizeof(*jv)); }
static void jobs_sort(JobVec *jv) {
    for (size_t i = 1; i < jv->n; i++) {
        if (cmp_job(&jv->v[i - 1], &jv->v[i]) > 0) { qsort(jv->v, jv->n, sizeof(*jv->v), cmp_job); return; }
    }
}

typedef struct { uint64_t blk; uint32_t cnt; size_t i0, i1; CacheGuard guard; } SweepRun;
typedef struct {
    ScanCtx        *c;
    const JobVec   *jobs;          /* sorted by block */
    size_t          pos;
    SweepRun        ring[SWEEP_DEPTH];
    uint32_t        head, count;
    uint64_t        ahead;
    pthread_mutex_t lock;
} Sweep;

/* Handles one job: `data` and `ok` cover job->cnt blocks. Return false to stop the sweep. */
typedef bool (*SweepFn)(ScanCtx *c, void *arg, const BlkJob *job, uint8_t *data, const uint8_t *ok);

static void sweep_start(Sweep *s, ScanCtx *c, const JobVec *jobs) {
    memset(s, 0, sizeof(*s));
    s->c = c;
    s->jobs = jobs;
    pthread_mutex_init(&s->lock, NULL);
}

static bool sweep_next(Sweep *s, SweepRun *out) {
    ScanCtx *c = s->c;
    uint32_t bs = c->sb.block_size, gap = COALESCE_GAP_BYTES / bs;
    pthread_mutex_lock(&s->lock);
    while (s->pos < s->jobs->n && (s->count == 0 || (s->count < SWEEP_DEPTH && s->ahead < c->ahead_bytes))) {
        const BlkJob *j = s->jobs->v;
        size_t i = s->pos, k = i + 1;
        uint64_t first = j[i].blk, end = first + j[i].cnt;
        for (; k < s->jobs->n && j[k].blk <= end + gap; k++) {
            uint64_t e = j[k].blk + j[k].cnt > end ? j[k].blk + j[k].cnt : end;
            if (e - first > c->run_blks) break;
            end = e;
        }
        SweepRun *r = &s->ring[(s->head + s->count) % SWEEP_DEPTH];
        *r = (SweepRun){ first, (uint32_t)(end - first), i, k, {0} };
        guard_take(&r->guard, c->io.fd, first * bs, (uint64_t)r->cnt * bs);
        if (c->ahead_bytes > 0) advise_willneed(c->io.fd, first * bs, (uint64_t)r->cnt * bs);
        s->ahead += (uint64_t)r->cnt * bs;
        s->count++;
        s->pos = k;
    }
    bool got = s->count > 0 && !g_stop;
    if (got) {
        *out = s->ring[s->head];
        s->head = (s->head + 1) % SWEEP_DEPTH;
        s->count--;
        s->ahead -= (uint64_t)out->cnt * bs;
    }
    pthread_mutex_unlock(&s->lock);
    return got;
}

/* Drops the pages a run brought into the cache, or keeps them for the live re-check while that stays affordable */
static void release_run(ScanCtx *c, SweepRun *r) {
    uint64_t bytes = (uint64_t)r->cnt * c->sb.block_size;
    if (c->defer_evict && c->deferred_bytes + bytes <= DEFERRED_EVICT_BYTES) {
        if (c->num_deferred == c->cap_deferred) {
            size_t nc = c->cap_deferred ? c->cap_deferred * 2 : 64;
            CacheGuard *nd = (CacheGuard *)safe_realloc(c->deferred, c->cap_deferred * sizeof(*nd), nc * sizeof(*nd));
            if (nd) { c->deferred = nd; c->cap_deferred = nc; }
        }
        if (c->num_deferred < c->cap_deferred) {
            c->deferred[c->num_deferred++] = r->guard;
            c->deferred_bytes += bytes;
            return;
        }
    }
    guard_evict(&r->guard, c->io.fd);
}
static void release_deferred(ScanCtx *c) {
    for (size_t i = 0; i < c->num_deferred; i++) guard_evict(&c->deferred[i], c->io.fd);
    safe_free(c->deferred, c->cap_deferred * sizeof(*c->deferred));
    c->deferred = NULL;
    c->num_deferred = c->cap_deferred = 0;
    c->deferred_bytes = 0;
    c->defer_evict = false;
}

static void sweep_consume(Sweep *s, SweepFn fn, void *arg) {
    ScanCtx *c = s->c;
    uint32_t bs = c->sb.block_size;
    uint8_t *buf = (uint8_t *)safe_alloc((size_t)c->run_blks * bs, false);
    uint8_t *ok = (uint8_t *)safe_alloc(c->run_blks, false);
    SweepRun r;
    bool more = buf && ok;
    while (more && sweep_next(s, &r)) {
        read_blocks(&c->io, r.blk, r.cnt, buf, ok);
        for (size_t i = r.i0; i < r.i1 && more && !g_stop; i++) {
            const BlkJob *j = &s->jobs->v[i];
            more = fn(c, arg, j, buf + (j->blk - r.blk) * bs, ok + (j->blk - r.blk));
        }
        release_run(c, &r);
    }
    safe_free(ok, c->run_blks);
    safe_free(buf, (size_t)c->run_blks * bs);
}
static void sweep_end(Sweep *s) {
    for (; s->count > 0; s->count--, s->head = (s->head + 1) % SWEEP_DEPTH) guard_evict(&s->ring[s->head].guard, s->c->io.fd);
    pthread_mutex_destroy(&s->lock);
}
static void sweep_blocks(ScanCtx *c, JobVec *jobs, SweepFn fn, void *arg) {
    if (jobs->n == 0) return;
    jobs_sort(jobs);
    Sweep s;
    sweep_start(&s, c, jobs);
    sweep_consume(&s, fn, arg);
    sweep_end(&s);
}

/* ---------------- Pass 0: Superblock & Group Descriptors ---------------- */
/* A fixed-size string field of the superblock: up to the first NUL */
static void super_string(char *dst, const uint8_t *src, size_t n) {
    size_t len = 0;
    while (len < n && src[len]) len++;
    memcpy(dst, src, len);
    dst[len] = '\0';
}
/* Seconds with the 8 high bits ext4 keeps elsewhere (fs/ext4/super.c: ext4_get_tstamp) */
static uint64_t super_time(const uint8_t *s, uint32_t lo, uint32_t hi) { return rd_le32(s + lo) | (uint64_t)s[hi] << 32; }

/* The superblock's record of the filesystem's life (include/linux/ext4.h: struct ext4_super_block) */
static void parse_history(FsHistory *h, const uint8_t *s) {
    memset(h, 0, sizeof(*h));
    h->mount_time       = super_time(s, 0x2C, 0x275);
    h->write_time       = super_time(s, 0x30, 0x274);
    h->mount_count      = rd_le16(s + 0x34);
    h->state            = rd_le16(s + 0x3A);
    h->check_time       = super_time(s, 0x40, 0x277);
    memcpy(h->uuid, s + 0x68, 16);
    super_string(h->label, s + 0x78, 16);
    super_string(h->last_mounted, s + 0x88, 64);
    h->mkfs_time        = super_time(s, 0x108, 0x276);
    h->kbytes_written   = rd_le64(s + 0x178);
    h->error_count      = rd_le32(s + 0x194);
    h->first_error_time = super_time(s, 0x198, 0x278);
    h->first_error_ino  = rd_le32(s + 0x19C);
    h->first_error_block = rd_le64(s + 0x1A0);
    super_string(h->first_error_func, s + 0x1A8, 32);
    h->first_error_line = rd_le32(s + 0x1C8);
    h->last_error_time  = super_time(s, 0x1CC, 0x279);
    h->last_error_ino   = rd_le32(s + 0x1D0);
    h->last_error_line  = rd_le32(s + 0x1D4);
    h->last_error_block = rd_le64(s + 0x1D8);
    super_string(h->last_error_func, s + 0x1E0, 32);
}

static int parse_super(ScanCtx *c, const uint8_t *s) {
    Ext4Super *sb = &c->sb;
    memset(sb, 0, sizeof(*sb));
    if (rd_le16(s + 0x38) != EXT4_SUPER_MAGIC) {
        fprintf(stderr, "  [ERR] %s is not a valid ext2/3/4 filesystem\n", c->dev);
        return WEAVILE_EXIT_ERR;
    }
    uint32_t log_bs = rd_le32(s + 0x18);
    sb->inodes_count     = rd_le32(s + 0x00);
    sb->blocks_count     = rd_le32(s + 0x04);
    sb->first_data_block = rd_le32(s + 0x14);
    sb->block_size       = log_bs <= 6 ? 1024U << log_bs : 0;
    sb->blocks_per_group = rd_le32(s + 0x20);
    sb->inodes_per_group = rd_le32(s + 0x28);
    sb->inode_size       = rd_le32(s + 0x4C) == 0 ? 128 : rd_le16(s + 0x58);   /* s_rev_level 0 has no s_inode_size */
    sb->compat           = rd_le32(s + 0x5C);
    sb->incompat         = rd_le32(s + 0x60);
    sb->ro_compat        = rd_le32(s + 0x64);
    sb->journal_inum     = rd_le32(s + 0xE0);
    sb->first_meta_bg    = rd_le32(s + 0x104);
    sb->mkfs_time        = rd_le32(s + 0x108);
    sb->backup_bgs[0]    = rd_le32(s + 0x24C);
    sb->backup_bgs[1]    = rd_le32(s + 0x250);
    if (sb->ro_compat & EXT4_RO_COMPAT_QUOTA) { sb->quota_inum[0] = rd_le32(s + 0x240); sb->quota_inum[1] = rd_le32(s + 0x244); }
    if (sb->ro_compat & EXT4_RO_COMPAT_PROJECT) sb->quota_inum[2] = rd_le32(s + 0x26C);
    if (sb->compat & EXT4_COMPAT_ORPHAN_FILE) sb->orphan_file_inum = rd_le32(s + 0x280);
    sb->has_csum         = (sb->ro_compat & EXT4_RO_COMPAT_METADATA_CSUM) != 0;
    sb->csum_seed        = (sb->incompat & EXT4_INCOMPAT_CSUM_SEED) ? rd_le32(s + 0x270) : crc32c(~0U, s + 0x68, 16);
    sb->first_ino        = rd_le32(s + 0x4C) == 0 ? EXT4_FIRST_USER_INO : rd_le32(s + 0x54);
    if (sb->ro_compat & EXT4_RO_COMPAT_BIGALLOC) {
        uint32_t log_cs = rd_le32(s + 0x1C);
        sb->cluster_bits = log_cs > log_bs && log_cs - log_bs < 32 ? log_cs - log_bs : 0;
    }
    parse_history(&sb->history, s);
    sb->desc_size        = 32;
    if (sb->incompat & EXT4_INCOMPAT_64BIT) {
        sb->desc_size = rd_le16(s + 0xFE);
        sb->blocks_count |= (uint64_t)rd_le32(s + 0x150) << 32;
    }

    uint32_t unknown = sb->incompat & ~EXT4_SUPPORTED_INCOMPAT;
    if (unknown) {
        fprintf(stderr, "  [ERR] %s uses unsupported incompatible feature(s) 0x%x; refusing to guess its layout\n", c->dev, unknown);
        return WEAVILE_EXIT_ERR;
    }
    if (sb->block_size == 0 || sb->inodes_count == 0 || sb->blocks_per_group == 0 || sb->inodes_per_group == 0 ||
        sb->blocks_count <= sb->first_data_block || sb->blocks_count > (uint64_t)INT64_MAX / sb->block_size ||
        sb->inode_size < 128 || sb->inode_size > sb->block_size || (sb->inode_size & (sb->inode_size - 1)) ||
        sb->desc_size < ((sb->incompat & EXT4_INCOMPAT_64BIT) ? 64 : 32) || sb->desc_size > 1024 ||
        (sb->desc_size & (sb->desc_size - 1)) || sb->inodes_per_group > sb->block_size * 8) {
        fprintf(stderr, "  [ERR] Corrupt or unsupported ext4 geometry in %s\n", c->dev);
        return WEAVILE_EXIT_ERR;
    }
    uint64_t groups = (sb->blocks_count - sb->first_data_block + sb->blocks_per_group - 1) / sb->blocks_per_group;
    if (groups > (1U << 24)) {
        fprintf(stderr, "  [ERR] Unreasonable group count %" PRIu64 "\n", groups);
        return WEAVILE_EXIT_ERR;
    }
    if (sb->inodes_count > groups * (uint64_t)sb->inodes_per_group) {
        fprintf(stderr, "  [ERR] Corrupt or unsupported ext4 geometry in %s\n", c->dev);
        return WEAVILE_EXIT_ERR;
    }
    sb->num_groups = (uint32_t)groups;
    sb->inodes_per_blk = sb->block_size / sb->inode_size;
    sb->itable_blks = (sb->inodes_per_group + sb->inodes_per_blk - 1) / sb->inodes_per_blk;
    c->io.bs = sb->block_size;
    return WEAVILE_EXIT_OK;
}

static bool is_power_of(uint32_t a, uint32_t b) {
    while (a % b == 0) a /= b;
    return a == 1;
}

/* fs/ext4/balloc.c: ext4_bg_has_super() */
static bool group_has_super(const Ext4Super *sb, uint32_t g) {
    if (g == 0) return true;
    if (sb->compat & EXT4_COMPAT_SPARSE_SUPER2) return g == sb->backup_bgs[0] || g == sb->backup_bgs[1];
    if (g == 1 || !(sb->ro_compat & EXT4_RO_COMPAT_SPARSE_SUPER)) return true;
    return (g & 1U) && (is_power_of(g, 3) || is_power_of(g, 5) || is_power_of(g, 7));
}
static uint64_t group_first_block(const Ext4Super *sb, uint32_t g) {
    return sb->first_data_block + (uint64_t)g * sb->blocks_per_group;
}

/* Location of one block of group descriptors, as in fs/ext4/super.c: descriptor_loc(). With meta_bg, which the kernel also
 * switches to by itself during a large online resize, the table is spread over the disk. 0 = there is no backup copy. */
static uint64_t descriptor_block(const Ext4Super *sb, uint32_t gdb, bool backup) {
    uint32_t per_blk = sb->block_size / sb->desc_size;
    uint32_t super_blk = sb->block_size == 1024 ? 1 : 0;
    if (!(sb->incompat & EXT4_INCOMPAT_META_BG) || gdb < sb->first_meta_bg) {
        if (!backup) return (uint64_t)super_blk + 1 + gdb;
        uint32_t g = (sb->compat & EXT4_COMPAT_SPARSE_SUPER2) ? sb->backup_bgs[0] : 1;
        return (g == 0 || g >= sb->num_groups) ? 0 : group_first_block(sb, g) + 1 + gdb;
    }
    uint32_t g = gdb * per_blk + (backup ? 1 : 0);
    if (g >= sb->num_groups) return 0;
    uint64_t blk = group_first_block(sb, g) + (group_has_super(sb, g) ? 1 : 0);
    if (sb->block_size == 1024 && g == 0 && sb->first_data_block == 0) blk++;
    return blk;
}

/* `stale`: a backup copy. Only its block addresses can be trusted, so the whole group gets scanned. */
static void parse_desc(const Ext4Super *sb, const uint8_t *d, Ext4GroupDesc *g, bool stale) {
    bool wide = sb->desc_size >= 64;
    memset(g, 0, sizeof(*g));
    g->block_bitmap = rd_le32(d + 0x00) | (wide ? (uint64_t)rd_le32(d + 0x20) << 32 : 0);
    g->inode_bitmap = rd_le32(d + 0x04) | (wide ? (uint64_t)rd_le32(d + 0x24) << 32 : 0);
    g->inode_table  = rd_le32(d + 0x08) | (wide ? (uint64_t)rd_le32(d + 0x28) << 32 : 0);
    if (stale) return;
    g->free_inodes = rd_le16(d + 0x0E) | (wide ? (uint32_t)rd_le16(d + 0x2E) << 16 : 0);
    if (sb->ro_compat & (EXT4_RO_COMPAT_GDT_CSUM | EXT4_RO_COMPAT_METADATA_CSUM)) {
        g->flags = rd_le16(d + 0x12);
        g->itable_unused = rd_le16(d + 0x1C) | (wide ? (uint32_t)rd_le16(d + 0x32) << 16 : 0);
    }
}
static void parse_gdt_block(ScanCtx *c, uint32_t gdb, const uint8_t *data, bool stale) {
    const Ext4Super *sb = &c->sb;
    uint32_t per_blk = sb->block_size / sb->desc_size;
    for (uint32_t i = 0; i < per_blk && gdb * per_blk + i < sb->num_groups; i++) {
        parse_desc(sb, data + (size_t)i * sb->desc_size, &c->gd[gdb * per_blk + i], stale);
    }
}
static bool gdt_job(ScanCtx *c, void *arg, const BlkJob *j, uint8_t *data, const uint8_t *ok) {
    for (uint32_t b = 0; b < j->cnt; b++) {
        if (ok[b]) parse_gdt_block(c, j->a + b, data + (size_t)b * c->sb.block_size, false);
        else u32_push((U32Vec *)arg, j->a + b);
    }
    return true;
}

static bool load_gdt(ScanCtx *c) {
    const Ext4Super *sb = &c->sb;
    uint32_t per_blk = sb->block_size / sb->desc_size, blocks = (sb->num_groups + per_blk - 1) / per_blk;
    if (!c->gd) c->gd = (Ext4GroupDesc *)safe_alloc((size_t)sb->num_groups * sizeof(*c->gd), true);
    if (!c->gd) return false;
    JobVec jobs = {0};
    U32Vec bad = {0};
    bool ok = true;
    for (uint32_t i = 0; i < blocks && ok; i++) ok = jobs_add(&jobs, descriptor_block(sb, i, false), 1, i, 1, c->run_blks);
    if (ok) sweep_blocks(c, &jobs, gdt_job, &bad);
    jobs_free(&jobs);

    uint8_t *buf = bad.n ? (uint8_t *)safe_alloc(sb->block_size, false) : NULL;
    for (size_t i = 0; i < bad.n && buf; i++) {
        uint64_t backup = descriptor_block(sb, bad.v[i], true);
        bool restored = backup > 0 && backup < sb->blocks_count && read_blocks(&c->io, backup, 1, buf, NULL);
        if (restored) parse_gdt_block(c, bad.v[i], buf, true);
        fprintf(stderr, "  [WARN] Group descriptor block %u is unreadable; %s\n", bad.v[i],
                restored ? "using its backup copy" : "the groups it describes cannot be scanned");
    }
    safe_free(buf, sb->block_size);
    u32_free(&bad);

    c->uninit_groups = c->lost_groups = 0;
    for (uint32_t g = 0; g < sb->num_groups; g++) {
        Ext4GroupDesc *d = &c->gd[g];
        if (d->flags & EXT4_BG_INODE_UNINIT) c->uninit_groups++;
        if (d->inode_table == 0 || d->inode_table >= sb->blocks_count) { d->inode_table = 0; c->lost_groups++; }
    }
    if (c->lost_groups) {
        fprintf(stderr, "  [WARN] %" PRIu64 " block group(s) have no usable inode table address; their files are missing\n", c->lost_groups);
    }
    return ok && !mem_exceeded_now();
}

/* ---------------- Inode Addressing, Decoding & Integrity ---------------- */
static bool inode_location(const ScanCtx *c, uint32_t ino, uint64_t *blk, uint32_t *off) {
    const Ext4Super *sb = &c->sb;
    if (ino == 0 || ino > sb->inodes_count) return false;
    uint32_t g = (ino - 1) / sb->inodes_per_group, i = (ino - 1) % sb->inodes_per_group;
    if (g >= sb->num_groups || c->gd[g].inode_table == 0) return false;
    *blk = c->gd[g].inode_table + i / sb->inodes_per_blk;
    *off = (i % sb->inodes_per_blk) * sb->inode_size;
    return *blk < sb->blocks_count;
}

/* Random access to raw inodes, through a small buffer that suits callers working in directory order */
static const uint8_t *read_raw_inode(ScanCtx *c, uint32_t ino) {
    InodeReader *r = &c->rd;
    uint64_t blk;
    uint32_t off;
    if (!inode_location(c, ino, &blk, &off)) return NULL;
    if (blk < r->start || blk >= r->start + r->cnt) {
        if (!r->buf) {
            r->cap = 65536U / c->sb.block_size;
            r->buf = (uint8_t *)safe_alloc((size_t)r->cap * c->sb.block_size, false);
            r->ok = (uint8_t *)safe_alloc(r->cap, false);
            if (!r->buf || !r->ok) return NULL;
        }
        uint64_t left = c->gd[(ino - 1) / c->sb.inodes_per_group].inode_table + c->sb.itable_blks - blk;
        if (left > c->sb.blocks_count - blk) left = c->sb.blocks_count - blk;
        r->start = blk;
        r->cnt = left < r->cap ? (uint32_t)left : r->cap;
        CacheGuard g;
        guard_take(&g, c->io.fd, blk * c->sb.block_size, (uint64_t)r->cnt * c->sb.block_size);
        read_blocks(&c->io, blk, r->cnt, r->buf, r->ok);
        guard_evict(&g, c->io.fd);
    }
    return r->ok[blk - r->start] ? r->buf + (blk - r->start) * c->sb.block_size + off : NULL;
}

/* fs/ext4/inode.c: ext4_inode_csum() */
static bool inode_csum_ok(const Ext4Super *sb, uint32_t ino, const uint8_t *raw) {
    static const uint8_t zero[2];
    uint32_t crc = crc32c(inode_seed(sb->csum_seed, ino, rd_le32(raw + 0x64)), raw, 0x7C);
    crc = crc32c(crc32c(crc, zero, 2), raw + 0x7E, 0x80 - 0x7E);
    uint32_t stored = rd_le16(raw + 0x7C), mask = 0xFFFFU;
    if (sb->inode_size > 128) {
        crc = crc32c(crc, raw + 0x80, 2);
        uint32_t off = 0x82;
        if (rd_le16(raw + 0x80) >= 4) {
            crc = crc32c(crc, zero, 2);
            off += 2;
            stored |= (uint32_t)rd_le16(raw + 0x82) << 16;
            mask = ~0U;
        }
        crc = crc32c(crc, raw + off, sb->inode_size - off);
    }
    return (crc & mask) == stored;
}

static inline void decode_time(uint32_t lo, uint32_t extra, int64_t *sec, uint32_t *nsec) {
    *sec = (int64_t)(int32_t)lo + ((int64_t)(extra & 3U) << 32);
    *nsec = (extra >> 2) < 1000000000U ? extra >> 2 : 0;
}

/* i_dtime is the deletion time, except while the inode is on the orphan list (unlinked but still open, or being truncated):
 * then it holds the next orphan's inode number. An inode the bitmap says is in use has not been deleted, so its i_dtime is
 * such a link; one the bitmap says is free keeps its deletion time. Without a bitmap to ask, values up to s_inodes_count are
 * taken for links, unless the filesystem was made at a time below that number, as e2fsck does: with billions of inodes, real
 * deletion times are small numbers too. */
static uint32_t real_dtime(const Ext4Super *sb, uint32_t dtime, unsigned alloc) {
    if (alloc == (ALLOC_KNOWN | ALLOC_USED)) return 0;
    if (alloc == ALLOC_KNOWN) return dtime;
    bool low_dtime_check = !(sb->mkfs_time != 0 && sb->mkfs_time < sb->inodes_count);
    return low_dtime_check && dtime <= sb->inodes_count ? 0 : dtime;
}

/* fs/ext4/inode.c: ext4_isize(). Directories have 64-bit sizes only with largedir (i_size_high was i_dir_acl before). */
static uint64_t inode_isize(const Ext4Super *sb, const uint8_t *raw) {
    bool wide = MODE_TYPE(rd_le16(raw)) == MODE_REG || (sb->incompat & EXT4_INCOMPAT_LARGEDIR);
    return rd_le32(raw + 0x04) | (wide ? (uint64_t)rd_le32(raw + 0x6C) << 32 : 0);
}

/* fs/ext4/inode.c: ext4_inode_blocks(), in 512-byte units like st_blocks */
static uint64_t inode_blocks(const Ext4Super *sb, const uint8_t *raw) {
    uint64_t n = rd_le32(raw + 0x1C);
    if (!(sb->ro_compat & EXT4_RO_COMPAT_HUGE_FILE)) return n;
    n |= (uint64_t)rd_le16(raw + 0x74) << 32;
    return (rd_le32(raw + 0x20) & EXT4_HUGE_FILE_FL) ? n * (sb->block_size / 512U) : n;
}

/* The external extended attribute block, 0 if none */
static uint64_t inode_file_acl(const Ext4Super *sb, const uint8_t *raw) {
    uint64_t blk = rd_le32(raw + 0x68) | ((sb->incompat & EXT4_INCOMPAT_64BIT) ? (uint64_t)rd_le16(raw + 0x76) << 32 : 0);
    return blk > sb->first_data_block && blk < sb->blocks_count ? blk : 0;
}

/* inline_data keeps the part of a file or directory that does not fit into i_block in the "system.data" attribute */
static const uint8_t *inline_xattr_data(const uint8_t *raw, uint32_t isz, uint32_t *len) {
    *len = 0;
    if (isz <= 128) return NULL;
    uint32_t base = 128U + rd_le16(raw + 0x80);
    if (base + 4 > isz || rd_le32(raw + base) != EXT4_XATTR_MAGIC) return NULL;
    for (uint32_t e = base + 4; e + 16 <= isz && rd_le32(raw + e) != 0;) {
        uint32_t nlen = raw[e], voff = rd_le16(raw + e + 2), vsz = rd_le32(raw + e + 8);
        if (raw[e + 1] == 7 && nlen == 4 && e + 20 <= isz && memcmp(raw + e + 16, "data", 4) == 0) {
            uint32_t start = base + 4 + voff;
            if (start > isz || vsz > isz - start) return NULL;
            *len = vsz;
            return raw + start;
        }
        e += (16U + nlen + 3U) & ~3U;
    }
    return NULL;
}

/* Fills a slot from a raw inode, keeping its epoch. `alloc`: ALLOC_* bits. Returns the block holding the target of a long
 * symlink, or 0. */
static uint64_t decode_inode(const Ext4Super *sb, const uint8_t *raw, unsigned alloc, InodeSlot *s, StrArena *syms) {
    uint16_t mode = rd_le16(raw);
    uint32_t fl = rd_le32(raw + 0x20);
    uint32_t extra = sb->inode_size > 128 ? rd_le16(raw + 0x80) : 0;
    if (128 + extra > sb->inode_size) extra = 0;
    uint8_t epoch = s->epoch;
    memset(s, 0, sizeof(*s));
    s->epoch = epoch;
    s->state = (uint8_t)(INO_PRESENT | ((alloc & ALLOC_USED) ? INO_ALLOCATED : 0U) | (extra >= 24 ? INO_HAS_CRTIME : 0U));
    s->mode = mode;
    s->links = rd_le16(raw + 0x1A);
    s->uid = rd_le16(raw + 0x02) | ((uint32_t)rd_le16(raw + 0x78) << 16);
    s->gid = rd_le16(raw + 0x18) | ((uint32_t)rd_le16(raw + 0x7A) << 16);
    s->dtime = real_dtime(sb, rd_le32(raw + 0x14), alloc);
    s->generation = rd_le32(raw + 0x64);
    s->blocks = inode_blocks(sb, raw);
    s->iflags = fl;
    s->ext_flags = (uint8_t)(((fl & EXT4_IMMUTABLE_FL) ? W_FL_IMMUTABLE : 0U) | ((fl & EXT4_APPEND_FL) ? W_FL_APPEND : 0U) |
                             ((fl & EXT4_ENCRYPT_FL) ? W_FL_ENCRYPT : 0U) | ((fl & EXT4_INLINE_DATA_FL) ? W_FL_INLINE_DATA : 0U) |
                             ((fl & EXT4_EA_INODE_FL) ? W_FL_EA_INODE : 0U));
    s->size = inode_isize(sb, raw);
    s->atime_lo = rd_le32(raw + 0x08);
    s->ctime_lo = rd_le32(raw + 0x0C);
    s->mtime_lo = rd_le32(raw + 0x10);
    if (extra >= 16) {
        s->ctime_extra = rd_le32(raw + 0x84);
        s->mtime_extra = rd_le32(raw + 0x88);
        s->atime_extra = rd_le32(raw + 0x8C);
    }
    if (extra >= 24) {
        s->crtime_lo = rd_le32(raw + 0x90);
        s->crtime_extra = rd_le32(raw + 0x94);
    }
    s->symlink = UINT32_MAX;
    if (MODE_TYPE(mode) != MODE_LNK || s->size == 0 || (fl & EXT4_ENCRYPT_FL) || !syms) return 0;

    const uint8_t *i_block = raw + 0x28;
    if (fl & EXT4_INLINE_DATA_FL) {
        char buf[4096];
        uint32_t more, n = s->size < 60 ? (uint32_t)s->size : 60;
        const uint8_t *rest = inline_xattr_data(raw, sb->inode_size, &more);
        memcpy(buf, i_block, n);
        if (s->size > 60 && rest) {
            uint32_t take = s->size - 60 < more ? (uint32_t)(s->size - 60) : more;
            if (take > sizeof(buf) - n) take = (uint32_t)(sizeof(buf) - n);
            memcpy(buf + n, rest, take);
            n += take;
        }
        s->symlink = arena_push(syms, buf, n);
    } else if (s->size <= EXT4_FAST_SYMLINK_MAX) {
        if (!(fl & EXT4_EXTENTS_FL) && !memchr(i_block, 0, (size_t)s->size)) s->symlink = arena_push(syms, i_block, (size_t)s->size);
    } else if ((alloc & ALLOC_USED) && s->size <= sb->block_size) {
        uint64_t blk = rd_le32(i_block);
        if (fl & EXT4_EXTENTS_FL) {
            if (rd_le16(i_block) != EXT4_EXT_MAGIC || rd_le16(i_block + 2) == 0 || rd_le16(i_block + 6) != 0) return 0;
            blk = ((uint64_t)rd_le16(i_block + 18) << 32) | rd_le32(i_block + 20);
        }
        return blk < sb->blocks_count ? blk : 0;
    }
    return 0;
}

/* Inodes ext4 keeps for itself. They have no name, which must not be reported as an anomaly. */
static bool is_special_inode(const Ext4Super *sb, uint32_t ino, uint8_t ext_flags) {
    return ino < EXT4_FIRST_USER_INO || ino == sb->journal_inum || ino == sb->orphan_file_inum || ino == sb->quota_inum[0] ||
           ino == sb->quota_inum[1] || ino == sb->quota_inum[2] ||
           ((sb->incompat & EXT4_INCOMPAT_EA_INODE) && (ext_flags & W_FL_EA_INODE));
}

/* ---------------- Extended Attributes ----------------
 * The xattrs column lists the attributes stored in the inode, then those of its external attribute block, as name=value
 * separated by ';'. By default only security.capability is listed: file capabilities hand out root powers without a setuid
 * bit, a classic way to keep a foothold. --xattrs lists every attribute. Capabilities and POSIX ACLs are decoded, text is
 * printed, short binary values are given in hex and long ones by length. Control characters, '\', ';' and, in names, '='
 * are escaped as \xNN, so the column always splits back into its entries. */
#define XATTR_TEXT_LEN  256U
#define XATTR_HEX_LEN   64U

typedef struct { char *buf; size_t n, cap; bool cut; } XText;

static void xt_raw(XText *t, const void *s, size_t n) {
    if (t->cut) return;
    if (n + 16 > t->cap - t->n) { t->cut = true; return; }    /* keeps room for the <truncated> mark */
    memcpy(t->buf + t->n, s, n);
    t->n += n;
}
static void xt_str(XText *t, const char *s) { xt_raw(t, s, strlen(s)); }
static void xt_u64(XText *t, uint64_t v) { char b[24]; xt_raw(t, b, (size_t)(put_u64(b, v) - b)); }
static void xt_esc(XText *t, const uint8_t *s, size_t n, bool name) {
    static const char hex[] = "0123456789abcdef";
    for (size_t i = 0; i < n && !t->cut; i++) {
        uint8_t ch = s[i];
        if (ch < 0x20U || ch == 0x7FU || ch == '\\' || ch == ';' || (name && ch == '=')) {
            char b[4] = { '\\', 'x', hex[ch >> 4], hex[ch & 15U] };
            xt_raw(t, b, 4);
        } else {
            xt_raw(t, &ch, 1);
        }
    }
}
static void xt_finish(XText *t) {
    if (!t->cut) return;
    static const char mark[] = ";<truncated>";
    memcpy(t->buf + t->n, mark, sizeof(mark) - 1);
    t->n += sizeof(mark) - 1;
}

/* include/uapi/linux/capability.h */
static const char *const k_cap_names[] = {
    "chown", "dac_override", "dac_read_search", "fowner", "fsetid", "kill", "setgid", "setuid", "setpcap", "linux_immutable",
    "net_bind_service", "net_broadcast", "net_admin", "net_raw", "ipc_lock", "ipc_owner", "sys_module", "sys_rawio",
    "sys_chroot", "sys_ptrace", "sys_pacct", "sys_admin", "sys_boot", "sys_nice", "sys_resource", "sys_time",
    "sys_tty_config", "mknod", "lease", "audit_write", "audit_control", "setfcap", "mac_override", "mac_admin", "syslog",
    "wake_alarm", "block_suspend", "audit_read", "perfmon", "bpf", "checkpoint_restore",
};

/* struct vfs_ns_cap_data, as getcap shows it: "cap_net_admin,cap_net_raw=eip cap_sys_time=ep [rootid=1000]" */
static bool format_caps(XText *t, const uint8_t *v, uint32_t len) {
    if (len < 4) return false;
    uint32_t magic = rd_le32(v), rev = magic & 0xFF000000U;
    uint32_t want = rev == 0x01000000U ? 12 : rev == 0x02000000U ? 20 : rev == 0x03000000U ? 24 : 0;
    if (want == 0 || len != want) return false;
    uint64_t perm = rd_le32(v + 4), inh = rd_le32(v + 8);
    if (rev != 0x01000000U) { perm |= (uint64_t)rd_le32(v + 12) << 32; inh |= (uint64_t)rd_le32(v + 16) << 32; }
    bool eff = (magic & 1U) != 0, any = false;
    static const unsigned combos[] = { 3, 1, 2 };            /* inheritable and permitted, permitted, inheritable */
    for (size_t k = 0; k < sizeof(combos) / sizeof(combos[0]); k++) {
        bool first = true;
        for (unsigned bit = 0; bit < 64; bit++) {
            unsigned got = (unsigned)(((inh >> bit) & 1U) << 1 | ((perm >> bit) & 1U));
            if (got != combos[k]) continue;
            xt_str(t, first ? (any ? " cap_" : "cap_") : ",cap_");
            if (bit < sizeof(k_cap_names) / sizeof(k_cap_names[0])) xt_str(t, k_cap_names[bit]);
            else xt_u64(t, bit);
            first = false;
            any = true;
        }
        if (first) continue;
        xt_str(t, "=");
        if (eff) xt_str(t, "e");
        if (combos[k] & 2U) xt_str(t, "i");
        if (combos[k] & 1U) xt_str(t, "p");
    }
    if (!any) xt_str(t, "<empty>");
    if (rev == 0x03000000U) { xt_str(t, " [rootid="); xt_u64(t, rd_le32(v + 20)); xt_str(t, "]"); }
    return true;
}

/* fs/ext4/acl.h: ext4's compact POSIX ACL, as getfacl -c would list it on one line: "u::rwx,u:1000:r-x,g::r-x,m::r-x,o::---" */
static bool format_acl(XText *t, const uint8_t *v, uint32_t len) {
    if (len < 4 || rd_le32(v) != 1) return false;
    for (uint32_t off = 4; off < len;) {                    /* validate first: a broken ACL is shown raw */
        if (len - off < 4) return false;
        uint16_t tag = rd_le16(v + off);
        uint32_t sz = (tag == 0x02 || tag == 0x08) ? 8 : (tag == 0x01 || tag == 0x04 || tag == 0x10 || tag == 0x20) ? 4 : 0;
        if (sz == 0 || len - off < sz) return false;
        off += sz;
    }
    for (uint32_t off = 4; off < len;) {
        uint16_t tag = rd_le16(v + off), perm = rd_le16(v + off + 2);
        if (off > 4) xt_str(t, ",");
        xt_str(t, tag <= 0x02 ? "u:" : tag <= 0x08 ? "g:" : tag == 0x10 ? "m:" : "o:");
        if (tag == 0x02 || tag == 0x08) { xt_u64(t, rd_le32(v + off + 4)); off += 8; } else off += 4;
        char rwx[4] = { ':', (perm & 4U) ? 'r' : '-', (perm & 2U) ? 'w' : '-', (perm & 1U) ? 'x' : '-' };
        xt_raw(t, rwx, 4);
    }
    return true;
}

static void format_xattr_value(XText *t, const uint8_t *v, uint32_t len) {
    static const char hex[] = "0123456789abcdef";
    uint32_t n = len > 0 && v[len - 1] == 0 ? len - 1 : len;  /* labels are C strings */
    bool text = n <= XATTR_TEXT_LEN;
    for (uint32_t k = 0; k < n && text; k++) text = v[k] >= 0x20U && v[k] != 0x7FU;
    if (text) { xt_esc(t, v, n, false); return; }
    if (len > XATTR_HEX_LEN) { xt_str(t, "<len="); xt_u64(t, len); xt_str(t, ">"); return; }
    xt_str(t, "0x");
    for (uint32_t k = 0; k < len; k++) { char b[2] = { hex[v[k] >> 4], hex[v[k] & 15U] }; xt_raw(t, b, 2); }
}

/* fs/ext4/xattr.h: EXT4_XATTR_INDEX_*, named as e2fsprogs does */
static const char *const k_xattr_prefix[] = {
    "", "user.", "system.posix_acl_access", "system.posix_acl_default", "trusted.", "lustre.", "security.", "system.",
    "system.richacl", "encryption.", "gnu.",
};

/* Appends the entries of one attribute area: entries from `e`, values counted from `vbase`, all of it before `end` */
static void xattr_area(XText *t, const uint8_t *e, const uint8_t *end, const uint8_t *vbase, bool all) {
    while (end - e >= 4 && rd_le32(e) != 0) {
        if (end - e < 16 || (size_t)(end - e) < 16U + e[0]) { if (all) xt_str(t, t->n ? ";<corrupt>" : "<corrupt>"); return; }
        uint32_t nlen = e[0], idx = e[1], voff = rd_le16(e + 2), vino = rd_le32(e + 4), vsz = rd_le32(e + 8);
        const uint8_t *name = e + 16;
        e += (16U + nlen + 3U) & ~3U;
        bool cap = idx == 6 && nlen == 10 && memcmp(name, "capability", 10) == 0;
        if ((!all && !cap) || (idx == 7 && nlen == 4 && memcmp(name, "data", 4) == 0)) continue;   /* system.data: inline file data */
        if (t->n) xt_str(t, ";");
        if (idx < sizeof(k_xattr_prefix) / sizeof(k_xattr_prefix[0])) {
            xt_str(t, k_xattr_prefix[idx]);
        } else {
            xt_str(t, "index");
            xt_u64(t, idx);
            xt_str(t, ".");
        }
        xt_esc(t, name, nlen, true);
        xt_str(t, "=");
        if (vino != 0) {
            xt_str(t, "<ea_inode=");
            xt_u64(t, vino);
            xt_str(t, ",len=");
            xt_u64(t, vsz);
            xt_str(t, ">");
        } else if (voff > (size_t)(end - vbase) || vsz > (size_t)(end - vbase) - voff) {
            xt_str(t, "<corrupt>");
        } else if (!(cap && format_caps(t, vbase + voff, vsz)) && !((idx == 2 || idx == 3) && nlen == 0 && format_acl(t, vbase + voff, vsz))) {
            format_xattr_value(t, vbase + voff, vsz);
        }
    }
}

/* The attributes stored in the inode, after i_extra_isize */
static void inode_xattrs(const Ext4Super *sb, const uint8_t *raw, bool all, XText *t) {
    if (sb->inode_size <= 128) return;
    uint32_t base = 128U + rd_le16(raw + 0x80);
    if (base + 4 > sb->inode_size || rd_le32(raw + base) != EXT4_XATTR_MAGIC) return;
    xattr_area(t, raw + base + 4, raw + sb->inode_size, raw + base + 4, all);
}

/* fs/ext4/xattr.c: ext4_xattr_block_csum() */
static bool xattr_block_csum_ok(const Ext4Super *sb, uint64_t blk, const uint8_t *b) {
    static const uint8_t zero[4];
    uint8_t nr[8];
    for (int i = 0; i < 8; i++) nr[i] = (uint8_t)(blk >> (8 * i));
    uint32_t crc = crc32c(crc32c(crc32c(sb->csum_seed, nr, 8), b, 16), zero, 4);
    return crc32c(crc, b + 20, sb->block_size - 20) == rd_le32(b + 16);
}

/* An external attribute block: a 32-byte header, then entries whose values count from the start of the block */
static void block_xattrs(const Ext4Super *sb, uint64_t blk, const uint8_t *b, bool all, XText *t) {
    if (rd_le32(b) != EXT4_XATTR_MAGIC || rd_le32(b + 8) != 1) { if (all) xt_str(t, "<bad_xattr_block>"); return; }
    xattr_area(t, b + 32, b + sb->block_size, b, all);
    if (sb->has_csum && !xattr_block_csum_ok(sb, blk, b) && (all || t->n)) xt_str(t, t->n ? ";<bad_checksum>" : "<bad_checksum>");
}

/* Stores formatted attributes once: SELinux labels and the like repeat on most files */
static uint32_t xattr_intern(ScanCtx *c, XText *t) {
    xt_finish(t);
    if (t->n == 0) return UINT32_MAX;
    uint64_t key = hash_name(0x7861747472ULL, t->buf, t->n);
    for (const uint32_t *v; (v = map_find(&c->xa_text, key)) != NULL; key = mix64(key + 1) >> 1) {
        const char *s = arena_str(&c->xattrs, *v);
        if (strlen(s) == t->n && memcmp(s, t->buf, t->n) == 0) return *v;
    }
    uint32_t ref = arena_push(&c->xattrs, t->buf, t->n), *v = ref != UINT32_MAX ? map_put(&c->xa_text, key, NULL) : NULL;
    if (v) *v = ref;
    return ref;
}

/* Remembers the attributes of an inode as it was just read. The in-inode part only for inodes kept in memory: the others are
 * read again when printed. The external block only for inodes in use, as a free inode's old block may be someone else's. */
static void note_xattrs(ScanCtx *c, uint32_t ino, const uint8_t *raw, bool used, bool kept) {
    if (kept) {
        char buf[XATTR_TEXT_MAX];
        XText t = { buf, 0, sizeof(buf) - 1, false };
        inode_xattrs(&c->sb, raw, c->o->all_xattrs, &t);
        uint32_t ref = xattr_intern(c, &t), *v = ref != UINT32_MAX ? map_put(&c->xa_inode, ino, NULL) : map_find(&c->xa_inode, ino);
        if (v) *v = ref;
    }
    uint64_t blk = used ? inode_file_acl(&c->sb, raw) : 0;
    uint32_t *o = blk ? map_put(&c->xa_owner, ino, NULL) : map_find(&c->xa_owner, ino);
    if (!o) return;
    *o = UINT32_MAX;
    bool fresh;
    uint32_t *bi = blk ? map_put(&c->xa_block, blk, &fresh) : NULL;
    if (!bi) return;
    if (fresh) {
        EaBlock *eb = (EaBlock *)pv_add(&c->ea_blocks);
        *bi = eb ? (uint32_t)(c->ea_blocks.len - 1) : UINT32_MAX;
        if (eb) *eb = (EaBlock){ blk, UINT32_MAX, false };
    }
    *o = *bi;
}

/* The xattrs column of an inode. `in_inode`: already formatted for an inode that is not in memory, else NULL. */
static XattrView xattr_view(const ScanCtx *c, uint32_t ino, const char *in_inode) {
    XattrView v = { in_inode ? in_inode : "", "" };
    const uint32_t *r = in_inode ? NULL : map_find(&c->xa_inode, ino), *o = map_find(&c->xa_owner, ino);
    if (r) v.in_inode = arena_str(&c->xattrs, *r);
    if (o && *o != UINT32_MAX) v.in_block = arena_str(&c->xattrs, ((const EaBlock *)pv_at(&c->ea_blocks, *o))->ref);
    return v;
}

static bool xattr_block_job(ScanCtx *c, void *arg, const BlkJob *j, uint8_t *data, const uint8_t *ok) {
    (void)arg;
    EaBlock *eb = (EaBlock *)pv_at(&c->ea_blocks, j->a);
    eb->loaded = true;
    if (!ok[0]) return true;
    char buf[XATTR_TEXT_MAX];
    XText t = { buf, 0, sizeof(buf) - 1, false };
    block_xattrs(&c->sb, eb->blk, data, c->o->all_xattrs, &t);
    eb->ref = xattr_intern(c, &t);
    return !mem_exceeded_now();
}
static void load_xattr_blocks(ScanCtx *c) {
    JobVec jobs = {0};
    for (size_t i = 0; i < c->ea_blocks.len; i++) {
        const EaBlock *eb = (const EaBlock *)pv_at(&c->ea_blocks, i);
        if (!eb->loaded) jobs_add(&jobs, eb->blk, 1, (uint32_t)i, 0, 1);
    }
    if (jobs.n) dbg_log("PASS2.7", "reading %zu external extended attribute block(s)", jobs.n);
    sweep_blocks(c, &jobs, xattr_block_job, NULL);
    jobs_free(&jobs);
}

/* ---------------- Directory Block Trees ---------------- */
typedef struct {
    ScanCtx  *c;
    JobVec   *out;
    uint64_t *blocks_left;
    uint32_t  a, max_cnt, nodes_left;
    bool      cut;                 /* something was skipped: corrupt, looping or over a limit */
} TreeWalk;

static void walk_add(TreeWalk *w, uint64_t blk, uint32_t cnt) {
    uint64_t total = w->c->sb.blocks_count;
    if (blk == 0 || blk >= total || cnt > total - blk) { w->cut = true; return; }
    if (cnt > *w->blocks_left) { cnt = (uint32_t)*w->blocks_left; w->cut = true; }
    *w->blocks_left -= cnt;
    jobs_add(w->out, blk, cnt, w->a, 0, w->max_cnt);
}
static uint8_t *walk_read(TreeWalk *w, uint64_t blk) {
    uint32_t bs = w->c->sb.block_size;
    if (blk == 0 || blk >= w->c->sb.blocks_count || w->nodes_left == 0) { w->cut = true; return NULL; }
    w->nodes_left--;
    uint8_t *b = (uint8_t *)safe_alloc(bs, false);
    if (b && !read_blocks(&w->c->io, blk, 1, b, NULL)) { safe_free(b, bs); b = NULL; }
    return b;
}

/* Each level must be exactly one less deep than its parent. With the node limit this ends on any crafted tree. */
static void walk_extents(TreeWalk *w, const uint8_t *node, size_t len, int want_depth) {
    uint32_t n = rd_le16(node + 2), depth = rd_le16(node + 6);
    if (rd_le16(node) != EXT4_EXT_MAGIC || depth > 5 || n > (len - 12) / 12 || (want_depth >= 0 && (int)depth != want_depth)) {
        w->cut = true;
        return;
    }
    for (uint32_t i = 0; i < n && !g_stop && !mem_exceeded_now(); i++) {
        const uint8_t *e = node + 12 + (size_t)i * 12;
        if (depth == 0) {
            uint32_t cnt = rd_le16(e + 4);
            walk_add(w, ((uint64_t)rd_le16(e + 6) << 32) | rd_le32(e + 8), cnt > 32768 ? cnt - 32768 : cnt);
        } else {
            uint8_t *child = walk_read(w, ((uint64_t)rd_le16(e + 8) << 32) | rd_le32(e + 4));
            if (child) walk_extents(w, child, w->c->sb.block_size, (int)depth - 1);
            else if (w->nodes_left == 0) return;
            safe_free(child, w->c->sb.block_size);
        }
    }
}
static void walk_indirect(TreeWalk *w, uint32_t blk, int level) {
    if (blk == 0) return;
    if (level == 0) { walk_add(w, blk, 1); return; }
    uint8_t *node = walk_read(w, blk);
    for (uint32_t i = 0; node && i < w->c->sb.block_size / 4 && !g_stop && !mem_exceeded_now(); i++) {
        if (w->nodes_left == 0 && level > 1) { w->cut = true; break; }
        walk_indirect(w, rd_le32(node + (size_t)i * 4), level - 1);
    }
    safe_free(node, w->c->sb.block_size);
}
static bool walk_inode_blocks(TreeWalk *w, const uint8_t *raw) {
    const uint8_t *i_block = raw + 0x28;
    if (rd_le32(raw + 0x20) & EXT4_EXTENTS_FL) {
        walk_extents(w, i_block, 60, -1);
    } else {
        for (int i = 0; i < 12; i++) walk_indirect(w, rd_le32(i_block + i * 4), 0);
        for (int i = 1; i <= 3; i++) walk_indirect(w, rd_le32(i_block + (11 + i) * 4), i);
    }
    return !w->cut;
}

/* ---------------- Directory Entry Parsers ---------------- */
typedef struct { uint32_t ino; const uint8_t *name; uint8_t len, ftype; } Dirent;

static bool is_dot_name(const uint8_t *n, uint32_t len) { return n[0] == '.' && (len == 1 || (len == 2 && n[1] == '.')); }
static inline uint32_t dirent_rec_len(const uint8_t *p, uint32_t bs) {
    uint32_t r = rd_le16(p + 4);
    return (r == 0xFFFFU && bs == 65536) ? 65536 : r;
}

/* Walks the entry chain of a directory block: next used entry, without "." and "..". `*off` ends at `len` if it is intact. */
static bool next_dirent(const uint8_t *b, uint32_t len, uint32_t max_ino, uint32_t *off, Dirent *d) {
    while (*off + 8 <= len) {
        const uint8_t *p = b + *off;
        uint32_t rec = dirent_rec_len(p, len);
        if (rec < 8 || (rec & 3U) || rec > len - *off) return false;
        *off += rec;
        *d = (Dirent){ rd_le32(p), p + 8, p[6], (uint8_t)(p[7] & EXT4_FT_MASK) };
        if (d->ino >= EXT4_ROOT_INO && d->ino <= max_ino && d->len > 0 && 8U + d->len <= rec && !is_dot_name(d->name, d->len)) return true;
    }
    return false;
}
static bool dir_chain_intact(const uint8_t *b, uint32_t bs) {
    uint32_t off = 0;
    while (off + 8 <= bs) {
        uint32_t rec = dirent_rec_len(b + off, bs);
        if (rec < 8 || (rec & 3U) || rec > bs - off) return false;
        off += rec;
    }
    return off == bs;
}

/* fscrypt names are ciphertext on disk: show a stable tag instead of raw bytes */
static size_t fscrypt_tag(const uint8_t *name, uint8_t len, char out[64]) {
    char *p = put_str(out, "<FSCRYPT_ENC:len=");
    p = put_str(put_u64(p, len), ":hex=");
    for (uint8_t i = 0; i < len && i < 12; i++) { *p++ = "0123456789abcdef"[name[i] >> 4]; *p++ = "0123456789abcdef"[name[i] & 15]; }
    *p++ = '>';
    return (size_t)(p - out);
}

/* Where the entries of one directory go */
typedef struct { EdgeSet *set; uint32_t dir; uint8_t epoch; bool encrypted; } DirSink;

static void sink_entry(const DirSink *s, const Dirent *d, uint8_t deleted) {
    char tag[64];
    const void *name = d->name;
    size_t len = d->len;
    if (s->encrypted) { len = fscrypt_tag(d->name, d->len, tag); name = tag; }
    uint32_t ref = arena_push(&s->set->names, name, len);
    DirEdge *e = ref != UINT32_MAX ? (DirEdge *)pv_add(&s->set->edges) : NULL;
    if (e) *e = (DirEdge){ s->dir, d->ino, ref, (uint8_t)len, d->ftype, deleted, s->epoch };
}

static void parse_inline_dir(const DirSink *s, const uint8_t *raw, uint32_t isz, uint32_t max_ino) {
    Dirent d;
    uint32_t more, off = 0;
    const uint8_t *rest = inline_xattr_data(raw, isz, &more);
    while (next_dirent(raw + 0x28 + 4, 60 - 4, max_ino, &off, &d)) sink_entry(s, &d, EDGE_LIVE);   /* i_block[0] is ".." */
    for (off = 0; rest && next_dirent(rest, more, max_ino, &off, &d);) sink_entry(s, &d, EDGE_LIVE);
}

/* Hash index blocks of indexed directories contain no names. fs/ext4/namei.c: struct dx_root, struct dx_node */
static bool is_htree_node(const uint8_t *b, uint32_t bs) {
    uint32_t limit = rd_le16(b + 8), count = rd_le16(b + 10);
    return rd_le32(b) == 0 && dirent_rec_len(b, bs) == bs && b[6] == 0 && b[7] == 0 &&
           count > 0 && count <= limit && limit <= (bs - 8) / 8 && limit >= (bs - 32) / 8;
}
static bool is_htree_root(const uint8_t *b, uint32_t bs) {
    return rd_le16(b + 4) == 12 && b[6] == 1 && b[8] == '.' && rd_le16(b + 16) == bs - 12 && b[18] == 2 &&
           b[20] == '.' && b[21] == '.' && rd_le32(b + 24) == 0 && b[28] <= 6 && b[29] == 8;
}

static bool plausible_deleted_name(const uint8_t *s, uint32_t len) {
    for (uint32_t i = 0; i < len; i++) if (s[i] < 0x20 || s[i] == 0x7F || s[i] == '/') return false;
    return len > 0;
}

static void parse_dir_block(const DirSink *s, const uint8_t *b, uint32_t bs, uint32_t max_ino, bool carve) {
    if (is_htree_node(b, bs)) return;
    carve = carve && !s->encrypted && !is_htree_root(b, bs);
    for (uint32_t off = 0; off + 8 <= bs;) {
        uint32_t rec = dirent_rec_len(b + off, bs), one = off, used = 8;
        if (rec < 8 || (rec & 3U) || rec > bs - off) return;
        Dirent d;
        if (next_dirent(b, off + rec == bs ? bs : off + rec, max_ino, &one, &d)) sink_entry(s, &d, EDGE_LIVE);
        bool tail = rd_le32(b + off) == 0 && b[off + 7] == EXT4_FT_DIR_CSUM;
        if (rd_le32(b + off) != 0) used = (8U + b[off + 6] + 3U) & ~3U;
        for (uint32_t p = off + used; carve && !tail && p + 12 <= off + rec;) {
            uint32_t ino = rd_le32(b + p), r = rd_le16(b + p + 4), nlen = b[p + 6];
            if (ino >= EXT4_ROOT_INO && ino <= max_ino && r >= 12 && (r & 3U) == 0 && r <= off + rec - p && 8 + nlen <= r &&
                b[p + 7] <= 7 && plausible_deleted_name(b + p + 8, nlen) && !is_dot_name(b + p + 8, nlen)) {
                d = (Dirent){ ino, b + p + 8, (uint8_t)nlen, b[p + 7] };
                sink_entry(s, &d, EDGE_SLACK);
                s->set->carved++;
                p += (8U + nlen + 3U) & ~3U;
            } else {
                p += 4;
            }
        }
        off += rec;
    }
}

/* Sweep callback for directory blocks: pass 2 and the live re-check */
static bool dir_job(ScanCtx *c, void *arg, const BlkJob *j, uint8_t *data, const uint8_t *ok) {
    uint32_t bs = c->sb.block_size;
    const InodeSlot *dir = itab_get(&c->itab, j->a);
    DirSink s = { (EdgeSet *)arg, j->a, dir ? dir->epoch : 0, dir && (dir->ext_flags & W_FL_ENCRYPT) };
    for (uint32_t b = 0; b < j->cnt; b++) {
        uint8_t *p = data + (size_t)b * bs;
        if (!ok[b]) continue;
        if (mem_used_now() >= c->hard_mem) { mem_mark_exceeded(); return false; }
        bool intact = dir_chain_intact(p, bs);
        /* A live block can be caught in the middle of an update */
        for (int retry = 0; !intact && c->live && retry < 3; retry++) {
            if (!read_blocks(&c->io, j->blk + b, 1, p, NULL)) break;
            intact = dir_chain_intact(p, bs);
        }
        if (!intact) __atomic_fetch_add(&c->io.st.torn_blocks, 1, __ATOMIC_RELAXED);
        parse_dir_block(&s, p, bs, c->sb.inodes_count, c->o->forensic);
    }
    return true;
}

static void queue_directory(ScanCtx *c, uint32_t ino, const uint8_t *raw, const InodeSlot *s, JobVec *jobs, EdgeSet *inline_set) {
    if (s->ext_flags & W_FL_INLINE_DATA) {
        DirSink sink = { inline_set, ino, s->epoch, (s->ext_flags & W_FL_ENCRYPT) != 0 };
        parse_inline_dir(&sink, raw, c->sb.inode_size, c->sb.inodes_count);
        return;
    }
    TreeWalk w = { c, jobs, &c->dir_blocks_left, ino, c->run_blks, DIR_TREE_NODE_LIMIT, false };
    if (!walk_inode_blocks(&w, raw) && c->io.st.bad_nodes++ < 8) {
        fprintf(stderr, "  [WARN] Directory inode %u has a corrupt or oversized block tree; its listing may be incomplete\n", ino);
    }
}

/* ---------------- Pass 1: Inode Bitmaps & Tables ---------------- */
static bool bitmap_job(ScanCtx *c, void *arg, const BlkJob *j, uint8_t *data, const uint8_t *ok) {
    (void)arg;
    for (uint32_t b = 0; b < j->cnt; b++) {
        Ext4GroupDesc *d = &c->gd[j->a + b];
        if (ok[b]) memcpy(c->bmps + (size_t)d->bmp_idx * c->bmp_bytes, data + (size_t)b * c->sb.block_size, c->bmp_bytes);
        else d->bmp_idx = BMP_BAD;
    }
    return true;
}

static bool load_bitmaps(ScanCtx *c) {
    const Ext4Super *sb = &c->sb;
    JobVec jobs = {0};
    uint32_t n = 0;
    bool ok = true;
    for (uint32_t g = 0; g < sb->num_groups && ok; g++) {
        Ext4GroupDesc *d = &c->gd[g];
        d->bmp_idx = BMP_NONE;
        if ((d->flags & EXT4_BG_INODE_UNINIT) || d->inode_table == 0) continue;
        if (!c->o->forensic && d->free_inodes == sb->inodes_per_group) continue;
        if (d->inode_bitmap == 0 || d->inode_bitmap >= sb->blocks_count) { d->bmp_idx = BMP_BAD; continue; }
        d->bmp_idx = n++;
        ok = jobs_add(&jobs, d->inode_bitmap, 1, g, 1, c->run_blks);
    }
    c->bmp_bytes = (sb->inodes_per_group + 7) / 8;
    c->bmps_bytes = (size_t)n * c->bmp_bytes;
    dbg_log("PASS1", "loading %u/%u group inode bitmaps (%zu sweep jobs, %.2f KiB)",
            n, sb->num_groups, jobs.n, (double)c->bmps_bytes / 1024.0);
    c->bmps = ok ? (uint8_t *)safe_alloc(c->bmps_bytes, true) : NULL;
    if (c->bmps) sweep_blocks(c, &jobs, bitmap_job, NULL);
    jobs_free(&jobs);
    return c->bmps != NULL && !mem_exceeded_now();
}

static inline bool bitmap_bit(const uint8_t *bmp, uint32_t i) { return (bmp[i >> 3] >> (i & 7U)) & 1U; }

/* What pass 1's allocator data says about an inode (ALLOC_* bits). A group without a bitmap to read has no inode in use. */
static unsigned bitmap_alloc(const ScanCtx *c, uint32_t ino) {
    const Ext4GroupDesc *d = &c->gd[(ino - 1) / c->sb.inodes_per_group];
    if (d->bmp_idx == BMP_BAD) return 0;
    if (d->bmp_idx == BMP_NONE) return ALLOC_KNOWN;
    return ALLOC_KNOWN | (bitmap_bit(c->bmps + (size_t)d->bmp_idx * c->bmp_bytes, (ino - 1) % c->sb.inodes_per_group) ? ALLOC_USED : 0U);
}

static uint32_t group_span(const ScanCtx *c, uint32_t g) {
    const Ext4GroupDesc *d = &c->gd[g];
    uint64_t first_off = (uint64_t)g * c->sb.inodes_per_group;
    if (first_off >= c->sb.inodes_count) return 0;
    uint32_t n = c->sb.inodes_per_group;
    if (!c->o->full_tables && d->itable_unused <= n) n -= d->itable_unused;
    uint64_t rem = c->sb.inodes_count - first_off;
    if (n > rem) n = (uint32_t)rem;
    uint64_t room = (c->sb.blocks_count - d->inode_table) * c->sb.inodes_per_blk;
    return n > room ? (uint32_t)room : n;
}

static bool seen_bit(const ScanCtx *c, uint32_t ino) {
    const uint8_t *bits = c->seen ? c->seen[(ino - 1U) / INO_CHUNK] : NULL;
    return bits && (bits[(ino - 1U) % INO_CHUNK / 8] >> ((ino - 1U) % 8) & 1U);
}
static void set_seen_bit(ScanCtx *c, uint32_t ino) {
    uint8_t **bits = &c->seen[(ino - 1U) / INO_CHUNK];
    if (!*bits) *bits = (uint8_t *)safe_alloc(INO_CHUNK / 8, true);
    if (*bits) (*bits)[(ino - 1U) % INO_CHUNK / 8] |= (uint8_t)(1U << ((ino - 1U) % 8));
}

static void keep_inode(ScanCtx *c, uint32_t ino, const uint8_t *raw, unsigned alloc) {
    uint16_t mode = rd_le16(raw);
    bool dir = (alloc & ALLOC_USED) && MODE_TYPE(mode) == MODE_DIR;
    if (c->orphan_pass) {
        InodeSlot tmp = {0};
        if (itab_get(&c->itab, ino) || seen_bit(c, ino)) return;
        arena_reset(&c->tmp_syms);
        decode_inode(&c->sb, raw, alloc, &tmp, &c->tmp_syms);
        if (is_special_inode(&c->sb, ino, tmp.ext_flags)) return;
        XText t = { c->tmp_xattr, 0, sizeof(c->tmp_xattr) - 1, false };
        inode_xattrs(&c->sb, raw, c->o->all_xattrs, &t);
        xt_finish(&t);
        c->tmp_xattr[t.n] = '\0';
        XattrView xa = xattr_view(c, ino, c->tmp_xattr);
        emit_orphan(c, ino, &tmp, &c->tmp_syms, &xa);
        return;
    }
    /* Over the soft limit, files are read again when their name is printed. Directories are needed to build paths. */
    if (!dir && mem_used_now() >= c->soft_mem && !itab_has_chunk(&c->itab, ino)) {
        c->not_kept++;
        note_xattrs(c, ino, raw, alloc & ALLOC_USED, false);
        return;
    }
    InodeSlot *s = itab_put(&c->itab, ino);
    if (!s) return;
    uint64_t sym_blk = decode_inode(&c->sb, raw, alloc, s, &c->syms);
    note_xattrs(c, ino, raw, alloc & ALLOC_USED, true);
    if (sym_blk) jobs_add(&c->sym_jobs, sym_blk, 1, ino, 0, 1);
    if (!dir) return;
    c->dirs++;
    if (c->live) {
        DirSnap *sn = (DirSnap *)pv_add(&c->snaps);
        uint32_t *idx = sn ? map_put(&c->snap_map, ino, NULL) : NULL;
        if (idx) { *idx = (uint32_t)(c->snaps.len - 1); *sn = (DirSnap){ ino, crc32c(~0U, raw, c->sb.inode_size) }; }
    }
    queue_directory(c, ino, raw, s, &c->dir_jobs, &c->sets[SET_INLINE]);
}

static bool itable_job(ScanCtx *c, void *arg, const BlkJob *j, uint8_t *data, const uint8_t *ok) {
    (void)arg;
    const Ext4Super *sb = &c->sb;
    uint64_t total_inos = (uint64_t)j->cnt * sb->inodes_per_blk;
    for (uint64_t n = 0; n < total_inos; n++) {
        uint64_t ino64 = (uint64_t)j->a + n;
        if (ino64 == 0 || ino64 > sb->inodes_count) break;
        uint32_t ino = (uint32_t)ino64, g = (ino - 1) / sb->inodes_per_group, i = (ino - 1) % sb->inodes_per_group;
        if (g >= sb->num_groups) break;
        const Ext4GroupDesc *d = &c->gd[g];
        if (i >= group_span(c, g)) continue;
        const uint8_t *raw = data + (size_t)n * sb->inode_size;
        unsigned alloc = bitmap_alloc(c, ino);
        if (!ok[n / sb->inodes_per_blk]) {
            if (!(alloc & ALLOC_USED)) continue;
            c->active++;
            InodeSlot *s = itab_put(&c->itab, ino);
            if (s) s->state |= INO_ALLOCATED | INO_IO_ERR;
            continue;
        }
        uint16_t mode = rd_le16(raw);
        if (d->bmp_idx == BMP_BAD) alloc = mode != 0 && rd_le16(raw + 0x1A) > 0 ? ALLOC_USED : 0;
        if (alloc & ALLOC_USED) {
            c->active++;
        } else {
            if (!c->o->forensic || (mode == 0 && rd_le32(raw + 0x14) == 0 && rd_le32(raw + 0x0C) == 0)) continue;
            /* Areas declared unused may hold leftovers of an older filesystem: accept only what verifies */
            bool unused = (d->flags & EXT4_BG_INODE_UNINIT) || i + d->itable_unused >= sb->inodes_per_group;
            if (unused && sb->has_csum && !inode_csum_ok(sb, ino, raw)) continue;
            c->deleted++;
        }
        keep_inode(c, ino, raw, alloc);
    }
    return !mem_exceeded_now();
}

static void scan_inode_tables(ScanCtx *c) {
    const Ext4Super *sb = &c->sb;
    uint32_t ipb = sb->inodes_per_blk;
    JobVec jobs = {0};
    for (uint32_t g = 0; g < sb->num_groups && !mem_exceeded_now(); g++) {
        const Ext4GroupDesc *d = &c->gd[g];
        uint64_t first64 = (uint64_t)g * sb->inodes_per_group + 1;
        if (first64 > sb->inodes_count) break;
        if (d->inode_table == 0 || (d->bmp_idx == BMP_NONE && !(c->o->full_tables && c->o->forensic))) continue;
        uint32_t span = group_span(c, g);
        if (span == 0) continue;
        uint32_t blocks = (span + ipb - 1) / ipb, first = (uint32_t)first64;
        if (c->o->forensic || d->bmp_idx >= BMP_BAD) {
            jobs_add(&jobs, d->inode_table, blocks, first, ipb, c->run_blks);
            continue;
        }
        const uint8_t *bmp = c->bmps + (size_t)d->bmp_idx * c->bmp_bytes;
        for (uint32_t b = 0; b < blocks; b++) {
            bool any = false;
            for (uint32_t i = b * ipb; i < (b + 1) * ipb && i < span && !any; i++) any = bitmap_bit(bmp, i);
            uint64_t blk_ino = first64 + (uint64_t)b * ipb;
            if (any && blk_ino <= sb->inodes_count) jobs_add(&jobs, d->inode_table + b, 1, (uint32_t)blk_ino, ipb, c->run_blks);
        }
    }
    dbg_log("PASS1", "sweeping inode tables: %zu coalesced jobs (%s, full_tables=%s)",
            jobs.n, c->orphan_pass ? "orphan-rescan" : c->o->forensic ? "forensic" : "active-only",
            c->o->full_tables ? "true" : "false");
    c->defer_evict = c->live;
    sweep_blocks(c, &jobs, itable_job, NULL);
    c->defer_evict = false;
    jobs_free(&jobs);
}

static bool symlink_job(ScanCtx *c, void *arg, const BlkJob *j, uint8_t *data, const uint8_t *ok) {
    (void)arg;
    InodeSlot *s = itab_get(&c->itab, j->a);
    /* A NUL means the target has not been written yet (or the block was reused): better empty than wrong */
    if (s && ok[0] && MODE_TYPE(s->mode) == MODE_LNK && s->size <= c->sb.block_size && !memchr(data, 0, (size_t)s->size)) {
        s->symlink = arena_push(&c->syms, data, (size_t)s->size);
    }
    return !mem_exceeded_now();
}

/* ---------------- Pass 2: Directory Blocks ---------------- */
typedef struct { Sweep *sweep; EdgeSet *set; } Pass2Worker;
static void *pass2_worker_fn(void *arg) {
    Pass2Worker *w = (Pass2Worker *)arg;
    sweep_consume(w->sweep, dir_job, w->set);
    return NULL;
}
static void scan_directories(ScanCtx *c) {
    Pass2Worker w[MAX_THREADS] = {0};
    pthread_t tid[MAX_THREADS];
    Sweep s;
    jobs_sort(&c->dir_jobs);
    dbg_log("PASS2", "sweeping %zu LBA-sorted directory block jobs across %d thread(s)", c->dir_jobs.n, c->o->threads);
    sweep_start(&s, c, &c->dir_jobs);
    for (int t = 0; t < c->o->threads; t++) w[t] = (Pass2Worker){ &s, &c->sets[SET_WORKERS + t] };
    int started = 0;
    while (started < c->o->threads - 1 && pthread_create(&tid[started], NULL, pass2_worker_fn, &w[started + 1]) == 0) started++;
    pass2_worker_fn(&w[0]);
    for (int t = 0; t < started; t++) pthread_join(tid[t], NULL);
    sweep_end(&s);
}

/* ---------------- Pass 2.5: Live Re-Check ----------------
 * An inode read in pass 1 can belong to another file by the time pass 2 reads its name. ext4 stamps every directory inode
 * (i_version, mtime, checksum) when an entry changes, so directories whose raw inode is still the same are consistent. The
 * others are read again together with the inodes of their entries, until nothing changes or the round limit is reached. */
typedef void (*InodeFn)(ScanCtx *c, void *arg, uint32_t ino, const uint8_t *raw);
typedef struct { const U32Vec *inos; InodeFn fn; void *arg; } InodeSweep;

static bool inode_sweep_job(ScanCtx *c, void *arg, const BlkJob *j, uint8_t *data, const uint8_t *ok) {
    const InodeSweep *is = (const InodeSweep *)arg;
    for (size_t i = j->a; i < is->inos->n; i++) {
        uint64_t blk;
        uint32_t off;
        if (!inode_location(c, is->inos->v[i], &blk, &off) || blk != j->blk) break;
        if (ok[0]) is->fn(c, is->arg, is->inos->v[i], data + off);
    }
    return !mem_exceeded_now();
}
static void sweep_inodes(ScanCtx *c, U32Vec *inos, InodeFn fn, void *arg) {
    JobVec jobs = {0};
    InodeSweep is = { inos, fn, arg };
    uint64_t prev = UINT64_MAX, blk;
    uint32_t off;
    u32_sort_unique(inos);
    for (size_t i = 0; i < inos->n; i++) {
        if (!inode_location(c, inos->v[i], &blk, &off)) continue;
        if (blk != prev) jobs_add(&jobs, blk, 1, (uint32_t)i, 0, 1);
        prev = blk;
    }
    sweep_blocks(c, &jobs, inode_sweep_job, &is);
    jobs_free(&jobs);
}

typedef struct { JobVec blocks; U32Vec next; } Recheck;

/* Is this directory different from when it was last read? Remembers the new state. */
static bool dir_changed(ScanCtx *c, uint32_t ino, const uint8_t *raw) {
    uint32_t crc = crc32c(~0U, raw, c->sb.inode_size), *idx = map_find(&c->snap_map, ino);
    DirSnap *sn = idx ? (DirSnap *)pv_at(&c->snaps, *idx) : NULL;
    if (sn && sn->crc == crc) return false;
    if (!sn && (sn = (DirSnap *)pv_add(&c->snaps)) != NULL && (idx = map_put(&c->snap_map, ino, NULL)) != NULL) {
        *idx = (uint32_t)(c->snaps.len - 1);
    }
    if (sn) *sn = (DirSnap){ ino, crc };
    return true;
}
static InodeSlot *refresh_slot(ScanCtx *c, uint32_t ino, const uint8_t *raw) {
    InodeSlot *s = itab_put(&c->itab, ino);
    if (!s) return NULL;
    bool used = rd_le16(raw) != 0 && rd_le16(raw + 0x1A) > 0;
    uint64_t sym_blk = decode_inode(&c->sb, raw, used ? ALLOC_USED : 0, s, &c->syms);
    note_xattrs(c, ino, raw, used, true);
    if (sym_blk) jobs_add(&c->sym_jobs, sym_blk, 1, ino, 0, 1);
    return s;
}
static void recheck_dir(ScanCtx *c, void *arg, uint32_t ino, const uint8_t *raw) {
    Recheck *r = (Recheck *)arg;
    if (!dir_changed(c, ino, raw)) return;
    InodeSlot *s = refresh_slot(c, ino, raw);
    if (!s) return;
    s->epoch++;                                  /* voids every entry read from it so far */
    if (!(s->state & INO_ALLOCATED) || MODE_TYPE(s->mode) != MODE_DIR) return;
    queue_directory(c, ino, raw, s, &r->blocks, &c->sets[SET_RECHECK]);
    u32_push(&r->next, ino);
}
static void recheck_child(ScanCtx *c, void *arg, uint32_t ino, const uint8_t *raw) {
    Recheck *r = (Recheck *)arg;
    const InodeSlot *old = itab_get(&c->itab, ino);
    bool dir = MODE_TYPE(rd_le16(raw)) == MODE_DIR;
    if (!old || !(old->state & INO_ALLOCATED) || old->generation != rd_le32(raw + 0x64)) c->raced++;
    if (dir && old && MODE_TYPE(old->mode) == MODE_DIR && old->generation == rd_le32(raw + 0x64)) {
        u32_push(&r->next, ino);                 /* known directory: the next round compares it with its snapshot */
        return;
    }
    if (!refresh_slot(c, ino, raw)) return;
    if (dir) u32_push(&r->next, ino);
}

static void settle_live(ScanCtx *c, double scan_seconds) {
    U32Vec check = {0};
    double deadline = now_sec() + (scan_seconds * 2 > 5.0 ? scan_seconds * 2 : 5.0);
    for (size_t i = 0; i < c->snaps.len; i++) u32_push(&check, ((DirSnap *)pv_at(&c->snaps, i))->ino);
    for (int round = 0; round < LIVE_MAX_ROUNDS && check.n > 0 && now_sec() < deadline && !g_stop && !mem_exceeded_now(); round++) {
        Recheck r = {0};
        EdgeSet *set = &c->sets[SET_RECHECK];
        size_t first = set->edges.len, checked = check.n;
        sweep_inodes(c, &check, recheck_dir, &r);
        size_t changed_blks = r.blocks.n;
        sweep_blocks(c, &r.blocks, dir_job, set);
        for (size_t i = 0; i < r.blocks.n; i++) {
            const BlkJob *j = &r.blocks.v[i];
            jobs_add(&c->dir_jobs, j->blk, j->cnt, j->a, 0, c->run_blks);   /* the journal engine looks up block owners */
        }
        jobs_free(&r.blocks);
        U32Vec kids = {0};
        for (size_t i = first; i < set->edges.len; i++) {
            const DirEdge *e = (const DirEdge *)pv_at(&set->edges, i);
            if (e->deleted == EDGE_LIVE) u32_push(&kids, e->child);
        }
        size_t kid_cnt = kids.n;
        sweep_inodes(c, &kids, recheck_child, &r);
        u32_free(&kids);
        u32_free(&check);
        check = r.next;
        dbg_log("PASS2.5", "live re-check round %d: checked=%zu dirs, changed_dir_jobs=%zu, refreshed_children=%zu, next_round=%zu",
                round + 1, checked, changed_blks, kid_cnt, check.n);
    }
    c->unsettled = check.n;
    u32_free(&check);
}

/* ---------------- Pass 2.6: Entries Pointing Where the Allocator Says Nothing Is ----------------
 * Group descriptors and bitmaps only steer the reads. A live entry can point at an inode that pass 1 did not read (in a group
 * flagged INODE_UNINIT, or in the tail bg_itable_unused declares unused) or that the bitmap calls free. Either the entry is
 * stale, or the allocator data is wrong: corruption, or tampering that hides files from every tool that trusts it, the kernel
 * included. The inode is read; if it is in use, it is listed as ACTIVE_ALLOC_MISMATCH and, as a directory, followed. On a live
 * filesystem the group descriptor and bitmap are read again first, so that files created during the scan are not reported. */
static bool alloc_unlisted(const ScanCtx *c, uint32_t ino) {
    const InodeSlot *s = itab_get(&c->itab, ino);
    if (s) return !(s->state & (INO_ALLOCATED | INO_IO_ERR));
    uint32_t g = (ino - 1) / c->sb.inodes_per_group, i = (ino - 1) % c->sb.inodes_per_group;
    if (g >= c->sb.num_groups) return false;
    const Ext4GroupDesc *d = &c->gd[g];
    if (d->inode_table == 0 || d->bmp_idx == BMP_BAD) return false;      /* lost, or judged by the inodes themselves */
    if (d->bmp_idx == BMP_NONE || i >= group_span(c, g)) return true;
    return !bitmap_bit(c->bmps + (size_t)d->bmp_idx * c->bmp_bytes, i);   /* free (an in-use one that is missing did not fit) */
}

static uint16_t ftype_mode(uint8_t ftype) {
    static const uint16_t modes[8] = { 0, 0x8000, 0x4000, 0x2000, 0x6000, 0x1000, 0xC000, 0xA000 };
    return ftype < 8 ? modes[ftype] : 0;
}

/* Does the allocator say this inode is in use now? Reads its group descriptor and bitmap again. */
typedef struct { uint8_t *gdt, *bmp; uint32_t group; Ext4GroupDesc d; bool gd_ok, bmp_ok; } AllocNow;
static bool alloc_now(ScanCtx *c, AllocNow *a, uint32_t ino) {
    const Ext4Super *sb = &c->sb;
    uint32_t g = (ino - 1) / sb->inodes_per_group, i = (ino - 1) % sb->inodes_per_group, per_blk = sb->block_size / sb->desc_size;
    if (g != a->group) {
        uint64_t blk = descriptor_block(sb, g / per_blk, false);
        a->group = g;
        a->gd_ok = blk > 0 && blk < sb->blocks_count && read_blocks(&c->io, blk, 1, a->gdt, NULL);
        if (a->gd_ok) parse_desc(sb, a->gdt + (size_t)(g % per_blk) * sb->desc_size, &a->d, false);
        a->bmp_ok = a->gd_ok && !(a->d.flags & EXT4_BG_INODE_UNINIT) && a->d.inode_bitmap > 0 && a->d.inode_bitmap < sb->blocks_count &&
                    read_blocks(&c->io, a->d.inode_bitmap, 1, a->bmp, NULL);
    }
    if (!a->gd_ok || (a->d.flags & EXT4_BG_INODE_UNINIT) || (a->d.itable_unused <= sb->inodes_per_group && i >= sb->inodes_per_group - a->d.itable_unused)) {
        return false;
    }
    return a->bmp_ok && bitmap_bit(a->bmp, i);
}

static void follow_unlisted(ScanCtx *c) {
    size_t start[SET_WORKERS + MAX_THREADS] = {0};
    U64Map done = {0};                                    /* inode -> file type of the first entry that named it, + 1 */
    AllocNow a = { NULL, NULL, UINT32_MAX, {0}, false, false };
    JobVec syms = {0};
    for (uint32_t round = 0; round < MAX_PATH_DEPTH && !g_stop && !mem_exceeded_now(); round++) {
        U32Vec cand = {0};
        for (int k = 0; k < c->num_sets; k++) {
            EdgeSet *set = &c->sets[k];
            for (size_t i = start[k]; i < set->edges.len; i++) {
                const DirEdge *e = (const DirEdge *)pv_at(&set->edges, i);
                const InodeSlot *p = itab_get(&c->itab, e->parent);
                if (e->deleted != EDGE_LIVE || e->epoch != (p ? p->epoch : 0) || !alloc_unlisted(c, e->child)) continue;
                bool fresh;
                uint32_t *v = map_put(&done, e->child, &fresh);
                if (v && fresh) { *v = (uint32_t)e->ftype + 1U; u32_push(&cand, e->child); }
            }
            start[k] = set->edges.len;
        }
        if (cand.n == 0) { u32_free(&cand); break; }
        if (!a.gdt) {
            a.gdt = (uint8_t *)safe_alloc(c->sb.block_size, false);
            a.bmp = (uint8_t *)safe_alloc(c->sb.block_size, false);
        }
        u32_sort_unique(&cand);
        JobVec blocks = {0};
        for (size_t n = 0; n < cand.n && !g_stop; n++) {
            uint32_t ino = cand.v[n];
            const uint8_t *raw = read_raw_inode(c, ino);
            if (!raw) continue;
            uint16_t mode = rd_le16(raw), want = ftype_mode((uint8_t)(*map_find(&done, ino) - 1U));
            /* Live: maybe created since pass 1. --active-only skips groups whose counter says they are empty: ask the bitmap. */
            bool ask = c->live || c->gd[(ino - 1) / c->sb.inodes_per_group].bmp_idx == BMP_NONE;
            bool now_used = ask && a.gdt && a.bmp && alloc_now(c, &a, ino);
            bool in_use = mode != 0 && rd_le16(raw + 0x1A) > 0 && (want == 0 || MODE_TYPE(mode) == want) &&
                          (!c->sb.has_csum || inode_csum_ok(&c->sb, ino, raw));
            if (!now_used && !in_use) continue;            /* a stale entry: it stays a name without a file */
            InodeSlot *s = itab_put(&c->itab, ino);
            if (!s) break;
            uint64_t sym_blk = decode_inode(&c->sb, raw, now_used ? ALLOC_KNOWN | ALLOC_USED : ALLOC_USED, s, &c->syms);
            note_xattrs(c, ino, raw, true, true);
            if (sym_blk) jobs_add(&syms, sym_blk, 1, ino, 0, 1);
            if (now_used) {
                if (c->live) c->raced++;                   /* created during the scan */
            } else {
                s->state |= INO_ALLOC_MISMATCH;
                c->alloc_mismatch++;
            }
            if (MODE_TYPE(mode) != MODE_DIR) continue;
            c->dirs++;
            queue_directory(c, ino, raw, s, &blocks, &c->sets[SET_RECHECK]);
        }
        u32_free(&cand);
        sweep_blocks(c, &blocks, dir_job, &c->sets[SET_RECHECK]);
        for (size_t i = 0; i < blocks.n; i++) {
            const BlkJob *j = &blocks.v[i];
            jobs_add(&c->dir_jobs, j->blk, j->cnt, j->a, 0, c->run_blks);   /* the journal engine looks up block owners */
        }
        jobs_free(&blocks);
    }
    sweep_blocks(c, &syms, symlink_job, NULL);
    jobs_free(&syms);
    safe_free(a.gdt, c->sb.block_size);
    safe_free(a.bmp, c->sb.block_size);
    map_free(&done);
    if (c->alloc_mismatch > 0) {
        fprintf(stderr, "  [WARN] %" PRIu64 " file(s) in use are in space their group descriptor or inode bitmap calls free: the allocation "
                "data is damaged or was altered to hide them. They are listed as ACTIVE_ALLOC_MISMATCH.\n", c->alloc_mismatch);
    }
}

/* ---------------- Edges, Parents & Orphan Verification ---------------- */
typedef struct { ScanCtx *c; int set; size_t i; uint32_t parent; uint8_t epoch; } EdgeIter;

/* Iterates over all entries that are still valid */
static DirEdge *edge_next(EdgeIter *it, const StrArena **names) {
    for (; it->set < it->c->num_sets; it->set++, it->i = 0) {
        EdgeSet *set = &it->c->sets[it->set];
        while (it->i < set->edges.len) {
            DirEdge *e = (DirEdge *)pv_at(&set->edges, it->i++);
            if (e->parent != it->parent) {
                const InodeSlot *p = itab_get(&it->c->itab, e->parent);
                it->parent = e->parent;
                it->epoch = p ? p->epoch : 0;
            }
            if (e->epoch != it->epoch || e->deleted == EDGE_VOID) continue;
            *names = &set->names;
            return e;
        }
    }
    return NULL;
}

static const ParentRec *parent_of(const ScanCtx *c, uint32_t dir) {
    const uint32_t *v = map_find(&c->parent_map, dir);
    return v ? (const ParentRec *)pv_at(&c->parents, *v) : NULL;
}

static void mark_named_inodes(ScanCtx *c) {
    EdgeIter it = { .c = c };
    const StrArena *names;
    for (DirEdge *e; (e = edge_next(&it, &names)) != NULL;) {
        InodeSlot *s = itab_get(&c->itab, e->child);
        c->edges++;
        if (e->deleted) {
            if (s && !(s->state & INO_ALLOCATED)) s->state |= INO_NAMED;
            else if (!s && c->seen) set_seen_bit(c, e->child);
            continue;
        }
        if (s) s->state |= INO_SEEN;
        else if (c->seen) set_seen_bit(c, e->child);
        bool dir = s && !(s->state & INO_IO_ERR) ? MODE_TYPE(s->mode) == MODE_DIR : e->ftype == EXT4_FT_DIR;
        if (!dir) continue;
        bool fresh;
        uint32_t *v = map_put(&c->parent_map, e->child, &fresh);
        if (!v || !fresh) continue;
        *v = (uint32_t)c->parents.len;
        ParentRec *p = (ParentRec *)pv_add(&c->parents);
        if (!p) { c->parent_map.len--; map_free(&c->parent_map); return; }
        *p = (ParentRec){ arena_str(names, e->name), e->parent, e->name_len };
    }
    InodeSlot *root = itab_get(&c->itab, EXT4_ROOT_INO);
    if (root) root->state |= INO_SEEN;
}

/* An inode without a name is an anomaly on a quiet filesystem, but on a live one it may just have been deleted or created
 * during the scan. Reads it again, with its current bitmap bit. */
typedef struct { uint8_t *bmp; uint32_t group; bool ok; } OrphanCheck;
static void recheck_orphan(ScanCtx *c, void *arg, uint32_t ino, const uint8_t *raw) {
    OrphanCheck *o = (OrphanCheck *)arg;
    uint32_t g = (ino - 1) / c->sb.inodes_per_group, i = (ino - 1) % c->sb.inodes_per_group;
    InodeSlot *s = itab_get(&c->itab, ino);
    if (!s) return;
    if (g != o->group) {
        o->group = g;
        o->ok = c->gd[g].inode_bitmap > 0 && c->gd[g].inode_bitmap < c->sb.blocks_count &&
                read_blocks(&c->io, c->gd[g].inode_bitmap, 1, o->bmp, NULL);
    }
    unsigned alloc = o->ok ? ALLOC_KNOWN | (bitmap_bit(o->bmp, i) ? ALLOC_USED : 0U) : s->links > 0 ? ALLOC_USED : 0U;
    decode_inode(&c->sb, raw, alloc, s, &c->syms);
    note_xattrs(c, ino, raw, alloc & ALLOC_USED, true);
    int64_t ct;
    uint32_t ns;
    decode_time(s->ctime_lo, s->ctime_extra, &ct, &ns);
    if ((s->state & INO_ALLOCATED) && s->links > 0 && ct >= c->wall_start.tv_sec) s->state |= INO_RACED;
}
static void verify_orphans(ScanCtx *c) {
    U32Vec inos = {0};
    for (size_t k = 0; k < c->itab.num_chunks; k++) {
        for (uint32_t i = 0; c->itab.chunks[k] && i < INO_CHUNK; i++) {
            const InodeSlot *s = &c->itab.chunks[k][i];
            uint32_t ino = (uint32_t)(k * INO_CHUNK) + i + 1;
            if ((s->state & (INO_PRESENT | INO_ALLOCATED | INO_SEEN | INO_IO_ERR)) == (INO_PRESENT | INO_ALLOCATED) &&
                !is_special_inode(&c->sb, ino, s->ext_flags)) u32_push(&inos, ino);
        }
    }
    OrphanCheck o = { inos.n ? (uint8_t *)safe_alloc(c->sb.block_size, false) : NULL, UINT32_MAX, false };
    if (o.bmp) sweep_inodes(c, &inos, recheck_orphan, &o);
    safe_free(o.bmp, c->sb.block_size);
    u32_free(&inos);
}

/* ---------------- Path Reconstruction ---------------- */
static bool path_init(PathScratch *p) {
    p->parts = (const char **)safe_alloc(MAX_PATH_DEPTH * sizeof(*p->parts), false);
    p->lens = (uint16_t *)safe_alloc(MAX_PATH_DEPTH * sizeof(*p->lens), false);
    p->cap = 8192;
    p->buf = (char *)safe_alloc(p->cap, false);
    return p->parts && p->lens && p->buf;
}
static void path_free(PathScratch *p) {
    safe_free((void *)p->parts, MAX_PATH_DEPTH * sizeof(*p->parts));
    safe_free(p->lens, MAX_PATH_DEPTH * sizeof(*p->lens));
    safe_free(p->buf, p->cap);
    memset(p, 0, sizeof(*p));
}
static bool path_push(PathScratch *p, const char *name, uint16_t len) {
    if (p->depth == MAX_PATH_DEPTH) return false;
    p->parts[p->depth] = name;
    p->lens[p->depth++] = len;
    return true;
}
/* Joins mount point, optional <TAG> for a path that does not reach the root, and the components (collected leaf first) */
static void path_join(ScanCtx *c, const char *tag) {
    PathScratch *p = &c->path;
    size_t need = c->mnt_len + (tag ? strlen(tag) + 1 : 0) + 1;
    for (size_t i = 0; i < p->depth; i++) need += 1U + p->lens[i];
    if (need > p->cap) {
        char *nb = (char *)safe_realloc(p->buf, p->cap, need);
        if (nb) {
            p->buf = nb;
            p->cap = need;
        } else {
            static const char over[] = "/<PATH_OVER_MEMORY_LIMIT>";
            size_t olen = sizeof(over) - 1;
            p->depth = 0;
            if (p->cap == 0) {
                p->len = 0;
            } else if (c->mnt_len == 1 && c->mnt[0] == '/') {
                size_t k = olen < p->cap ? olen : p->cap;
                put_mem(p->buf, over, k);
                p->len = k;
            } else if (c->mnt_len + olen <= p->cap) {
                char *w = put_mem(p->buf, c->mnt, c->mnt_len);
                w = put_mem(w, over, olen);
                p->len = (size_t)(w - p->buf);
            } else {
                size_t m = olen < p->cap ? p->cap - olen : 0;
                char *w = put_mem(p->buf, c->mnt, m);
                size_t k = olen < p->cap - m ? olen : p->cap - m;
                w = put_mem(w, over, k);
                p->len = (size_t)(w - p->buf);
            }
            goto sanitize_out;
        }
    }
    char *w = p->buf;
    bool slash_mount = c->mnt_len == 1 && c->mnt[0] == '/';
    if (!slash_mount || (!tag && p->depth == 0)) w = put_mem(w, c->mnt, c->mnt_len);
    if (tag) { *w++ = '/'; w = put_str(w, tag); }
    while (p->depth > 0) {
        p->depth--;
        *w++ = '/';
        w = put_mem(w, p->parts[p->depth], p->lens[p->depth]);
    }
    p->len = (size_t)(w - p->buf);

sanitize_out:
    if (p->len * 4 > c->sdir_cap) {
        char *nb = (char *)safe_realloc(c->sdir, c->sdir_cap, p->len * 4);
        if (nb) { c->sdir = nb; c->sdir_cap = p->len * 4; }
        else p->len = c->sdir_cap / 4;
    }
    c->sdir_len = p->len ? (size_t)(put_sanitized(c->sdir, p->buf, p->len, c->escape_pipe) - c->sdir) : 0;
}

/* Detects loops in a parent chain without remembering it (Brent): compare with a marker that moves at powers of two */
typedef struct { uint64_t mark; size_t steps, limit; } LoopCheck;
static bool loop_found(LoopCheck *l, uint64_t id) {
    if (l->limit == 0) { l->limit = 1; l->mark = id; return false; }
    if (id == l->mark) return true;
    if (++l->steps == l->limit) { l->mark = id; l->steps = 0; l->limit *= 2; }
    return false;
}

/* Puts the current path of a live directory into c->path and c->sdir */
static void build_live_path(ScanCtx *c, uint32_t dir) {
    char tag[48];
    const char *t = NULL;
    LoopCheck loop = {0};
    c->path.depth = 0;
    for (uint32_t cur = dir; cur != EXT4_ROOT_INO && !t;) {
        const ParentRec *p = parent_of(c, cur);
        if (loop_found(&loop, cur)) {
            snprintf(tag, sizeof(tag), "<CYCLE_DIR_%u>", dir);
            c->path.depth = 0;
            t = tag;
        } else if (!p) {
            snprintf(tag, sizeof(tag), "<ORPHAN_DIR_%u>", cur);
            t = tag;
        } else if (!path_push(&c->path, p->name, p->len)) {
            snprintf(tag, sizeof(tag), "<TOO_DEEP_DIR_%u>", cur);
            t = tag;
        } else {
            cur = p->parent;
        }
    }
    path_join(c, t);
}

/* ---------------- JBD2 Journal: Access ---------------- */
typedef struct {
    ScanCtx *c;
    JobVec   runs;                 /* physical location; `a` is the journal block number of each run's first block */
    int      fd, direct_fd;
    uint8_t *win, *desc, *esc;
    size_t   win_bytes;
    uint32_t win_cap, win_start, win_cnt, total;
    uint32_t bs, len, first, end;  /* ring = [first, end), fast-commit area = [end, len) */
    uint32_t seq, start, csum_seed;
    bool     v2, v3, wide;
    uint64_t damaged;              /* blocks that could not be read or verified */
} Journal;

typedef struct { uint64_t blk; uint32_t flags, csum; } JTag;

static const BlkJob *job_at(const JobVec *jv, uint64_t blk) {   /* sorted by block */
    size_t lo = 0, hi = jv->n;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (jv->v[mid].blk <= blk) lo = mid + 1;
        else hi = mid;
    }
    return lo > 0 && blk - jv->v[lo - 1].blk < jv->v[lo - 1].cnt ? &jv->v[lo - 1] : NULL;
}

/* Filesystem block holding journal block `jb`. `*run` is how many follow contiguously. */
static uint64_t journal_phys(const Journal *j, uint32_t jb, uint32_t *run) {
    size_t lo = 0, hi = j->runs.n;
    while (hi - lo > 1) {
        size_t mid = lo + (hi - lo) / 2;
        if (j->runs.v[mid].a <= jb) lo = mid;
        else hi = mid;
    }
    const BlkJob *r = &j->runs.v[lo];
    if (run) *run = r->cnt - (jb - r->a);
    return r->blk + (jb - r->a);
}

/* jbd2 writes the journal without going through the block device's page cache, so a buffered read can return old data.
 * Hence O_DIRECT; without it, cached pages are dropped (aligned to 2 MiB for large folios) before reading. */
static uint32_t journal_fill(Journal *j, uint32_t jb, uint32_t cnt) {
    ScanCtx *c = j->c;
    size_t ps = page_size(), dio_align = j->bs > ps ? (size_t)j->bs : ps;
    uint32_t done = 0, run;
    while (done < cnt && !g_stop) {
        uint64_t off = journal_phys(j, jb + done, &run) * j->bs;
        uint32_t take = run < cnt - done ? run : cnt - done;
        size_t bytes = (size_t)take * j->bs;
        CacheGuard g = {0};
        if (j->fd != j->direct_fd) {
            if (c->live) {
                uint64_t f_start = off & ~(uint64_t)(2ULL * MIB - 1);
                uint64_t f_end = (off + bytes + 2ULL * MIB - 1) & ~(uint64_t)(2ULL * MIB - 1);
                if (f_end > f_start && f_end <= (uint64_t)INT64_MAX)
                    posix_fadvise(j->fd, (off_t)f_start, (off_t)(f_end - f_start), POSIX_FADV_DONTNEED);
            }
            guard_take(&g, j->fd, off, bytes);
        }
        size_t got = pread_full(j->fd, j->win + (size_t)done * j->bs, bytes, off, &c->io.st);
        guard_evict(&g, j->fd);
        if (got != bytes && errno == EINVAL && j->fd == j->direct_fd) { j->fd = c->io.fd; continue; }
        if (got != bytes) {
            uint32_t got_blks = (uint32_t)(got / j->bs);
            done += got_blks;
            /* Multi-block O_DIRECT or large-folio buffered reads can fail the whole BIO with EIO
             * before reaching a mid-run bad sector. Isolate block-by-block so healthy blocks survive. */
            if (got_blks == 0 && take > 1 && !g_stop) {
                uint8_t *bounce = alloc_direct_bounce(&c->io);
                for (uint32_t b = 0; b < take && !g_stop; b++) {
                    uint64_t boff = journal_phys(j, jb + done, NULL) * j->bs;
                    if (!pread_one_isolated(&c->io, boff, j->win + (size_t)done * j->bs, bounce)) break;
                    done++;
                }
                free(bounce);
            }
            break;
        }
        done += take;
        /* Keep j->win + done*bs aligned to dio_align across fragmented 1K/2K or 64K-page journals */
        if (j->fd == j->direct_fd && ((size_t)done * j->bs) % dio_align != 0) break;
    }
    return done;
}

static const uint8_t *journal_block(Journal *j, uint32_t jb) {
    if (jb >= j->total) return NULL;
    if (jb < j->win_start || jb - j->win_start >= j->win_cnt) {
        j->win_start = jb;
        j->win_cnt = journal_fill(j, jb, j->total - jb < j->win_cap ? j->total - jb : j->win_cap);
        if (j->win_cnt == 0) {
            if (!g_stop) { note_unreadable(&j->c->io.st, journal_phys(j, jb, NULL), 1); j->damaged++; }
            return NULL;
        }
    }
    return j->win + (size_t)(jb - j->win_start) * j->bs;
}

static uint32_t journal_wrap(const Journal *j, uint64_t jb) {
    return jb < j->end ? (uint32_t)jb : j->first + (uint32_t)((jb - j->first) % (j->end - j->first));
}

/* Checksum of descriptor, revoke (last four bytes) and commit blocks (offset 16) */
static bool journal_csum_ok(const Journal *j, const uint8_t *b, uint32_t at) {
    static const uint8_t zero[4];
    if (!j->v2 && !j->v3) return true;
    return crc32c(crc32c(crc32c(j->csum_seed, b, at), zero, 4), b + at + 4, j->bs - at - 4) == rd_be32(b + at);
}
/* Covers the data as it is stored in the journal, i.e. escaped */
static bool tag_csum_ok(const Journal *j, uint32_t seq, uint32_t csum, const uint8_t *data) {
    uint8_t s[4];
    if (!j->v2 && !j->v3) return true;
    wr_be32(s, seq);
    return ((crc32c(crc32c(j->csum_seed, s, 4), data, j->bs) ^ csum) & (j->v3 ? ~0U : 0xFFFFU)) == 0;
}
static const uint8_t *unescape_block(Journal *j, const uint8_t *data, uint32_t flags) {
    if (!(flags & JBD2_FLAG_ESCAPE)) return data;
    memcpy(j->esc, data, j->bs);
    wr_be32(j->esc, JBD2_MAGIC_NUMBER);
    return j->esc;
}

/* Next tag of the descriptor block in j->desc. fs/jbd2/journal.c: journal_tag_bytes() */
static bool next_tag(const Journal *j, uint32_t *off, JTag *t) {
    const uint8_t *p = j->desc + *off;
    uint32_t limit = j->bs - (j->v2 || j->v3 ? 4U : 0U);
    uint32_t size = j->v3 ? 16U : (j->wide ? 12U : 8U) + (j->v2 ? 2U : 0U);
    if (*off + size > limit) return false;
    t->flags = j->v3 ? rd_be32(p + 4) : rd_be16(p + 6);
    t->csum = j->v3 ? rd_be32(p + 12) : rd_be16(p + 4);
    t->blk = rd_be32(p) | (j->wide ? (uint64_t)rd_be32(p + 8) << 32 : 0);
    *off += size + (t->flags & JBD2_FLAG_SAME_UUID ? 0U : 16U);
    return true;
}

static void journal_close(Journal *j) {
    if (j->direct_fd >= 0) close(j->direct_fd);
    safe_free(j->win, j->win_bytes);
    safe_free(j->desc, j->bs);
    safe_free(j->esc, j->bs);
    jobs_free(&j->runs);
    memset(j, 0, sizeof(*j));
    j->fd = j->direct_fd = -1;
}

/* Returns NULL if the journal can be used, else the reason why not */
static const char *journal_open(ScanCtx *c, Journal *j) {
    uint8_t raw[256] = {0};
    memset(j, 0, sizeof(*j));
    j->c = c;
    j->bs = c->sb.block_size;
    j->fd = c->io.fd;
    j->direct_fd = -1;
    if (!(c->sb.compat & EXT4_COMPAT_HAS_JOURNAL) || c->sb.journal_inum == 0) return "none";
    const uint8_t *ino = read_raw_inode(c, c->sb.journal_inum);
    if (!ino) { c->journal_incomplete = true; return "unreadable"; }
    memcpy(raw, ino, c->sb.inode_size < sizeof(raw) ? c->sb.inode_size : sizeof(raw));

    uint64_t left = c->sb.blocks_count;
    TreeWalk w = { c, &j->runs, &left, 0, UINT32_MAX, 65536, false };
    if (!walk_inode_blocks(&w, raw)) c->journal_incomplete = true;
    uint64_t total64 = 0;
    for (size_t i = 0; i < j->runs.n; i++) {
        if (total64 > UINT32_MAX - j->runs.v[i].cnt || total64 + j->runs.v[i].cnt > c->sb.blocks_count) {
            c->journal_incomplete = true;
            return "invalid";
        }
        j->runs.v[i].a = (uint32_t)total64;
        total64 += j->runs.v[i].cnt;
    }
    j->total = (uint32_t)total64;

    struct stat st, dst;
    int ssz = 0;
    if (fstat(c->io.fd, &st) == 0 && S_ISBLK(st.st_mode) && (j->direct_fd = open(c->dev, O_RDONLY | O_DIRECT | O_CLOEXEC)) >= 0) {
        if (fstat(j->direct_fd, &dst) == 0 && dst.st_rdev == st.st_rdev && ioctl(j->direct_fd, BLKSSZGET, &ssz) == 0 &&
            ssz > 0 && (uint32_t)ssz <= j->bs && (j->bs % (uint32_t)ssz) == 0) j->fd = j->direct_fd;
    }
    j->win_cap = c->run_blks;
    j->win_bytes = (size_t)j->win_cap * j->bs;
    size_t ps = page_size(), win_align = j->bs > ps ? (size_t)j->bs : ps;
    j->win = (uint8_t *)safe_aligned_alloc(win_align, j->win_bytes);
    j->desc = (uint8_t *)safe_alloc(j->bs, false);
    j->esc = (uint8_t *)safe_alloc(j->bs, false);
    if (!j->win || !j->desc || !j->esc) return "over the memory budget";

    const uint8_t *s = j->total ? journal_block(j, 0) : NULL;
    uint32_t type = s ? rd_be32(s + 4) : 0, incompat = type == JBD2_SUPERBLOCK_V2 ? rd_be32(s + 40) : 0;
    if (!s || rd_be32(s) != JBD2_MAGIC_NUMBER || (type != JBD2_SUPERBLOCK_V1 && type != JBD2_SUPERBLOCK_V2) ||
        rd_be32(s + 12) != j->bs) {
        c->journal_incomplete = true;
        return "invalid";
    }
    j->len = rd_be32(s + 16);
    if (j->len > j->total) { j->len = j->total; c->journal_incomplete = true; }
    j->first = rd_be32(s + 20);
    j->seq = rd_be32(s + 24);
    j->start = rd_be32(s + 28);
    j->csum_seed = crc32c(~0U, s + 48, 16);
    j->wide = (incompat & JBD2_INCOMPAT_64BIT) != 0;
    j->v3 = (incompat & JBD2_INCOMPAT_CSUM_V3) != 0;
    j->v2 = !j->v3 && (incompat & JBD2_INCOMPAT_CSUM_V2);
    uint32_t fc = 0;
    if ((incompat & JBD2_INCOMPAT_FAST_COMMIT) || (c->sb.compat & EXT4_COMPAT_FAST_COMMIT)) {
        fc = rd_be32(s + 84);
        if (fc == 0) fc = JBD2_DEFAULT_FAST_COMMIT_BLKS;
    }
    if (j->first == 0 || j->first >= j->len) { c->journal_incomplete = true; return "invalid"; }
    j->end = fc < j->len - j->first ? j->len - fc : j->len;
    return NULL;
}

/* ---------------- JBD2 Journal: In-Memory Replay ----------------
 * Without a mounted kernel driver, the newest metadata of a filesystem that was not cleanly unmounted exists only in its
 * journal. Follows fs/jbd2/recovery.c: do_one_pass(), but remembers where the new blocks are instead of writing them. */
static void journal_replay(ScanCtx *c, Journal *j) {
    if (j->start < j->first || j->start >= j->end) { c->journal_incomplete = true; return; }
    U64Map revoked = {0};
    uint32_t span = j->end - j->first, end_seq = j->seq;
    for (int pass = 0; pass < 3; pass++) {       /* find the last commit, collect revokes, replay */
        uint32_t seq = j->seq, pos = journal_wrap(j, j->start);
        for (uint64_t step = 0, used = 1; step < span && !g_stop && !mem_exceeded_now(); step += used, pos = journal_wrap(j, (uint64_t)pos + used)) {
            const uint8_t *p = pass > 0 && seq == end_seq ? NULL : journal_block(j, pos);
            if (!p || rd_be32(p) != JBD2_MAGIC_NUMBER || rd_be32(p + 8) != seq) break;
            uint32_t type = rd_be32(p + 4);
            used = 1;
            if (type == JBD2_COMMIT_BLOCK) {
                if (!journal_csum_ok(j, p, 16)) break;
                seq++;
                continue;
            }
            if ((type != JBD2_REVOKE_BLOCK && type != JBD2_DESCRIPTOR_BLOCK) || !journal_csum_ok(j, p, j->bs - 4)) break;
            if (type == JBD2_REVOKE_BLOCK) {
                uint32_t n = rd_be32(p + 12), sz = j->wide ? 8 : 4;
                for (uint32_t o = 16; pass == 1 && o + sz <= n && o + sz <= j->bs; o += sz) {
                    bool fresh;
                    uint32_t *v = map_put(&revoked, j->wide ? rd_be64(p + o) : rd_be32(p + o), &fresh);
                    if (v && (fresh || (int32_t)(seq - *v) > 0)) *v = seq;
                }
                continue;
            }
            memcpy(j->desc, p, j->bs);
            JTag t;
            for (uint32_t off = 12; used < span && next_tag(j, &off, &t);) {
                uint32_t jb = journal_wrap(j, (uint64_t)pos + used++);
                const uint32_t *rev = pass == 2 ? map_find(&revoked, t.blk) : NULL;
                if (pass == 2 && !(t.flags & JBD2_FLAG_DELETED) && t.blk < c->sb.blocks_count && !(rev && (int32_t)(seq - *rev) <= 0)) {
                    const uint8_t *d = journal_block(j, jb);
                    if (d && tag_csum_ok(j, seq, t.csum, d)) overlay_put(&c->io, t.blk, journal_phys(j, jb, NULL) * j->bs, t.flags & JBD2_FLAG_ESCAPE);
                    else if (d) j->damaged++;
                }
                if (t.flags & JBD2_FLAG_LAST_TAG) break;
            }
        }
        if (pass == 0) end_seq = seq;
    }
    map_free(&revoked);
    c->replayed_tx = end_seq - j->seq;
}

/* ---------------- JBD2 Journal: History ----------------
 * Every version of every directory and inode table block still in the ring is compared with the version before it. Names are
 * interned once per (directory, inode, name); a "tx" is a transaction number made monotonic by subtracting `base`. */
#define NONE UINT32_MAX

typedef struct { uint32_t ino, gen; bool encrypted, ambiguous, journaled; } DirOwner;
typedef struct { uint32_t dir, child, name, first_tx, last_tx, mark; uint8_t len, ftype, flags; } JName;
#define JN_PRESENT   0x01U     /* in the latest logged version of its directory block */
#define JN_LIVE      0x02U     /* still listed */
#define JN_GONE      0x04U     /* seen being removed */
#define JN_FAST      0x08U     /* known only from the fast-commit area */
#define JN_PENDING   0x10U     /* created by a fast commit that has not been replayed */

typedef struct { uint32_t ino, first_tx, end_tx, prev, map; InodeSlot s; } HistInode;   /* an inode that no longer exists */
/* Block map of a deleted regular file, from the last logged copy of its inode that still had one */
typedef struct { uint64_t size; uint32_t tx, iflags; uint8_t iblock[60]; } HistMap;
/* One run of blocks of a deleted file. `in_use`: how many of them the block bitmaps give to something else now (-1: unknown) */
typedef struct { uint64_t phys; int64_t in_use; uint32_t hist, logical, len; uint8_t source, unwritten; } MapRow;
enum { SRC_INODE, SRC_EXTENT_BLOCK, SRC_EXTENT_BLOCK_NOCSUM, SRC_INDIRECT_BLOCK, SRC_EXTENT_BLOCK_DISK, SRC_UNRESOLVED };
static const char *const MAP_SOURCES[] = { "inode", "extent_block", "extent_block_nocsum", "indirect_block", "extent_block_disk", "unresolved" };
/* A tree node still to be found in the journal: an extent block (`level` = its depth) or an indirect block (`level` 1-3) */
typedef struct { uint64_t blk; uint32_t hist, logical, level, best; uint8_t indirect; } MapNode;
typedef struct { uint64_t key; uint32_t idx; } TimeRef;        /* key: inode number << 32 | first tx */
typedef struct { TimeRef *v; size_t n; } TimeIndex;
typedef struct { int64_t sec; uint32_t nsec; } TxTime;
typedef struct { uint32_t owner; U32Vec names; } DirVersion;
typedef struct { const char *name; uint32_t parent; uint8_t len; } LiveName;
typedef struct { uint64_t size; uint32_t tx, ino, name, dtime; uint16_t mode; uint8_t kind; } JEvent;
static const char *const EVENT_NAMES[] = { "DIR_ENTRY_LOGGED", "DIR_ENTRY_UNLINKED", "INODE_MODIFIED", "INODE_DELETED" };
enum { EV_LOGGED, EV_UNLINKED, EV_MODIFIED, EV_DELETED };

enum { LOG_INODES, LOG_DIR_SEED, LOG_DIR_INO, LOG_OTHER };     /* key: first inode / checksum seed / directory inode / - */
typedef struct { uint64_t blk; uint32_t tx, jb, csum, key; uint8_t kind, flags; } JLog;

typedef struct {
    ScanCtx  *c;
    Journal  *j;
    bool      emit_events;
    uint32_t  base, newest, front_seq, tx, stamp;
    int64_t   tx_from, tx_to;      /* time span of the current transaction */
    JobVec    itables;
    CrcUnwinder unwind;
    JLog     *log;
    size_t    num_log, cap_log;
    bool      want_maps;           /* --extents-out */
    JLog     *other;               /* logged blocks that are neither inode tables nor directories: extent and indirect blocks */
    size_t    num_other, cap_other;
    PVec      maps, rows;          /* HistMap, MapRow */
    PVec      times, owners, names, hist, events, dirs, itab_crcs, live_names;
    U64Map    time_map, owner_map, owner_ino_map, name_map, hist_map, dir_map, itab_map, live_map;
    TimeIndex names_by_ino, hist_by_ino;   /* built once the journal has been read */
    StrArena  arena;
    U32Vec    cur, removed;
    DirVersion *dir;               /* previous version of the directory block being read; NULL without --events-out */
    uint32_t  cur_owner;
    bool      dir_known, events_unsorted;
    uint64_t  commits, dir_blocks, inode_blocks, event_rows;
} JScan;

static JName *name_at(const JScan *x, uint32_t i) { return (JName *)pv_at(&x->names, i); }
static DirOwner *owner_at(const JScan *x, uint32_t i) { return (DirOwner *)pv_at(&x->owners, i); }

static uint64_t owner_id(uint32_t ino, uint32_t gen) { return ((uint64_t)gen << 32) | ino; }
static uint32_t owner_find(const JScan *x, uint32_t ino, uint32_t gen) {
    const uint32_t *v = map_find(&x->owner_map, owner_id(ino, gen));
    return v ? *v : NONE;
}
/* Registers a directory under its identity and its checksum seed (inode number 0 is never valid, so the keys are disjoint) */
static uint32_t owner_add(JScan *x, uint32_t ino, uint32_t gen, bool encrypted) {
    uint32_t idx = owner_find(x, ino, gen);
    if (idx != NONE) return idx;
    idx = (uint32_t)x->owners.len;
    DirOwner *o = (DirOwner *)pv_add(&x->owners);
    if (!o) return NONE;
    *o = (DirOwner){ ino, gen, encrypted, false, false };
    bool fresh;
    uint32_t *v = map_put(&x->owner_map, owner_id(ino, gen), NULL);
    if (!v) return NONE;
    *v = idx;
    v = map_put(&x->owner_map, (uint64_t)inode_seed(x->c->sb.csum_seed, ino, gen) << 32, &fresh);
    if (v && fresh) *v = idx;
    else if (v) owner_at(x, *v)->ambiguous = true;
    if (!x->c->sb.has_csum && (v = map_put(&x->owner_ino_map, ino, NULL)) != NULL) *v = idx;
    return idx;
}

static bool tx_time(const JScan *x, uint32_t tx, TxTime *t) {
    const uint32_t *v = map_find(&x->time_map, tx + x->base);
    *t = v ? *(const TxTime *)pv_at(&x->times, *v) : (TxTime){0};
    return v && t->sec > 0;
}
static void enter_tx(JScan *x, uint32_t tx) {
    TxTime t, before;
    x->tx = tx;
    x->tx_from = x->tx_to = 0;
    if (!tx_time(x, tx, &t)) return;
    x->tx_to = t.sec + 1;
    x->tx_from = (tx_time(x, tx - 1, &before) ? before.sec : t.sec - 5) - 1;   /* 5 s is the default commit interval */
}
static bool in_tx(const JScan *x, uint32_t lo, uint32_t extra) {
    int64_t sec;
    uint32_t ns;
    decode_time(lo, extra, &sec, &ns);
    return x->tx_to > 0 && sec >= x->tx_from && sec <= x->tx_to;
}

static void push_event(JScan *x, uint8_t kind, uint32_t ino, uint32_t name, uint64_t size, uint16_t mode, uint32_t dtime) {
    JEvent *e = x->emit_events ? (JEvent *)pv_add(&x->events) : NULL;
    if (e) *e = (JEvent){ size, x->tx, ino, name, dtime, mode, kind };
}

static int cmp_time_ref(const void *a, const void *b) {
    const TimeRef *x = (const TimeRef *)a, *y = (const TimeRef *)b;
    if (x->key != y->key) return x->key < y->key ? -1 : 1;
    return (x->idx > y->idx) - (x->idx < y->idx);
}
/* Number of entries with a key <= (ino, tx) */
static size_t time_index_after(const TimeIndex *t, uint32_t ino, uint32_t tx) {
    uint64_t key = ((uint64_t)ino << 32) | tx;
    size_t lo = 0, hi = t->n;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (t->v[mid].key <= key) lo = mid + 1;
        else hi = mid;
    }
    return lo;
}

/* The former owner of an inode number at `tx`, or NULL if it already was the one that has it today */
static HistInode *occupant(const JScan *x, uint32_t ino, uint32_t tx) {
    const TimeIndex *t = &x->hist_by_ino;
    if (t->v) {
        size_t i = time_index_after(t, ino, tx);
        HistInode *h = i > 0 && t->v[i - 1].key >> 32 == ino ? (HistInode *)pv_at(&x->hist, t->v[i - 1].idx) : NULL;
        if (h && tx < h->end_tx) return h;
        return i < t->n && t->v[i].key >> 32 == ino ? (HistInode *)pv_at(&x->hist, t->v[i].idx) : NULL;
    }
    const uint32_t *v = map_find(&x->hist_map, ino);
    HistInode *found = NULL;
    for (uint32_t i = v ? *v : NONE; i != NONE;) {
        HistInode *h = (HistInode *)pv_at(&x->hist, i);
        if (tx >= h->end_tx) break;
        found = h;
        i = h->prev;
    }
    return found;
}

static bool allocated_now(const ScanCtx *c, uint32_t ino, const InodeSlot *s) {
    if (s) return (s->state & INO_ALLOCATED) != 0;
    const Ext4GroupDesc *d = &c->gd[(ino - 1) / c->sb.inodes_per_group];
    return d->bmp_idx < BMP_BAD && bitmap_bit(c->bmps + (size_t)d->bmp_idx * c->bmp_bytes, (ino - 1) % c->sb.inodes_per_group);
}

/* Does this copy of an inode still say where its data is? Deleting a file first sets its size to 0 (fs/ext4/inode.c:
 * ext4_evict_inode), then frees its blocks and zeroes their addresses, possibly over several transactions: copies taken in
 * between are not kept. */
static bool block_map_used(const Ext4Super *sb, const uint8_t *raw) {
    const uint8_t *ib = raw + 0x28;
    uint32_t fl = rd_le32(raw + 0x20);
    if ((fl & EXT4_INLINE_DATA_FL) || inode_isize(sb, raw) == 0) return false;
    if (!(fl & EXT4_EXTENTS_FL)) {
        for (int i = 0; i < 15; i++) if (rd_le32(ib + i * 4) != 0) return true;
        return false;
    }
    uint32_t n = rd_le16(ib + 2), depth = rd_le16(ib + 6);
    if (rd_le16(ib) != EXT4_EXT_MAGIC || n > 4 || depth > 5) return false;
    for (uint32_t i = 0; i < n; i++) {
        const uint8_t *e = ib + 12 + i * 12;
        if (depth > 0 ? (rd_le32(e + 4) | rd_le16(e + 8)) != 0 : (rd_le32(e + 8) | rd_le16(e + 6)) != 0 && rd_le16(e + 4) != 0) return true;
    }
    return false;
}
static void keep_map(JScan *x, HistInode *h, const uint8_t *raw) {
    if (!block_map_used(&x->c->sb, raw)) return;
    HistMap *m;
    if (h->map != NONE) {
        m = (HistMap *)pv_at(&x->maps, h->map);
    } else {
        if (mem_used_now() >= x->c->hard_mem) { mem_mark_exceeded(); return; }
        if (!(m = (HistMap *)pv_add(&x->maps))) return;
        h->map = (uint32_t)x->maps.len - 1;
    }
    m->size = inode_isize(&x->c->sb, raw);
    m->tx = x->tx;
    m->iflags = rd_le32(raw + 0x20);
    memcpy(m->iblock, raw + 0x28, 60);
}

/* One logged version of one inode */
static void inode_version(JScan *x, uint32_t ino, const uint8_t *raw, bool changed) {
    ScanCtx *c = x->c;
    uint16_t mode = rd_le16(raw);
    uint32_t gen = rd_le32(raw + 0x64), dtime = real_dtime(&c->sb, rd_le32(raw + 0x14), 0), *v;
    if (mode == 0 && dtime == 0) return;
    const InodeSlot *cur = itab_get(&c->itab, ino);
    v = map_find(&x->hist_map, ino);
    HistInode *h = v ? (HistInode *)pv_at(&x->hist, *v) : NULL;
    bool same = h && h->s.generation == gen;
    if (h && !same && h->end_tx == NONE) h->end_tx = x->tx;
    if (dtime != 0 || !allocated_now(c, ino, cur) || (cur && cur->generation != gen)) {
        if (!same) {
            uint32_t prev = v ? *v : NONE, idx = (uint32_t)x->hist.len;
            h = (HistInode *)pv_add(&x->hist);
            if (!h || !(v = map_put(&x->hist_map, ino, NULL))) return;
            *v = idx;
            memset(h, 0, sizeof(*h));
            h->ino = ino; h->first_tx = x->tx; h->end_tx = NONE; h->prev = prev; h->map = NONE;
            decode_inode(&c->sb, raw, 0, &h->s, &x->arena);
        } else if (dtime == 0) {
            uint32_t sym = h->s.symlink;
            decode_inode(&c->sb, raw, 0, &h->s, NULL);
            h->s.symlink = sym;
        }
        if (dtime != 0) h->s.dtime = dtime;        /* keeps the size and times from before the deletion */
        if (x->want_maps && MODE_TYPE(mode) == MODE_REG) keep_map(x, h, raw);
    }
    if (!changed || is_special_inode(&c->sb, ino, (rd_le32(raw + 0x20) & EXT4_EA_INODE_FL) ? W_FL_EA_INODE : 0)) return;
    uint64_t size = inode_isize(&c->sb, raw);
    push_event(x, dtime ? EV_DELETED : EV_MODIFIED, ino, NONE, dtime && size == 0 && h ? h->s.size : size, mode, dtime);
}

/* `find_only`: do not create it */
static uint32_t intern_name(JScan *x, uint32_t dir, uint32_t child, const void *name, uint8_t len, bool find_only) {
    uint64_t key = hash_name(((uint64_t)dir << 32) | child, name, len);
    const uint32_t *v;
    for (; (v = map_find(&x->name_map, key)) != NULL; key = mix64(key + 1) >> 1) {
        const JName *n = name_at(x, *v);
        if (n->dir == dir && n->child == child && n->len == len && memcmp(arena_str(&x->arena, n->name), name, len) == 0) return *v;
    }
    if (find_only) return NONE;
    if (mem_used_now() >= x->c->hard_mem) { mem_mark_exceeded(); return NONE; }
    uint32_t ref = arena_push(&x->arena, name, len), idx = (uint32_t)x->names.len, *nv;
    JName *n = ref != NONE ? (JName *)pv_add(&x->names) : NULL;
    if (!n) return NONE;
    *n = (JName){ .dir = dir, .child = child, .name = ref, .first_tx = x->tx, .last_tx = x->tx, .len = len };
    if (!(nv = map_put(&x->name_map, key, NULL))) return NONE;
    *nv = idx;
    owner_at(x, dir)->journaled = true;
    return idx;
}

/* Was this inode created, or its metadata changed, in the current transaction? Decides about entries whose block has no
 * earlier version to compare with. */
static bool recent_inode(const JScan *x, uint32_t ino) {
    const HistInode *h = occupant(x, ino, x->tx);
    const InodeSlot *s = h ? &h->s : itab_get(&x->c->itab, ino);
    if (!s || (!h && !(s->state & INO_ALLOCATED))) return false;
    if (!(s->state & INO_HAS_CRTIME)) return true;
    return in_tx(x, s->crtime_lo, s->crtime_extra) || in_tx(x, s->ctime_lo, s->ctime_extra);
}

static uint16_t mode_of(const JScan *x, uint32_t ino, uint8_t ftype) {
    static const uint16_t by_type[8] = { 0, 0x8000, 0x4000, 0x2000, 0x6000, 0x1000, 0xC000, 0xA000 };
    const HistInode *h = occupant(x, ino, x->tx);
    const InodeSlot *s = h ? &h->s : itab_get(&x->c->itab, ino);
    return s && s->mode ? s->mode : by_type[ftype & 7U];
}

/* One logged version of one directory block (or inline directory): begin, one call per entry, end */
static void dir_version_begin(JScan *x, uint32_t owner, uint64_t key) {
    x->stamp++;
    x->cur_owner = owner;
    x->cur.n = 0;
    x->dir = NULL;
    x->dir_known = false;
    if (!x->emit_events) return;
    bool fresh;
    uint32_t *v = map_put(&x->dir_map, key, &fresh);
    if (!v) return;
    if (fresh) {
        *v = (uint32_t)x->dirs.len;
        DirVersion *d = (DirVersion *)pv_add(&x->dirs);
        if (!d) { map_free(&x->dir_map); return; }
        *d = (DirVersion){ .owner = NONE };
    }
    x->dir = (DirVersion *)pv_at(&x->dirs, *v);
    x->dir_known = x->dir->owner == owner;
}
static void dir_version_entry(JScan *x, const Dirent *d) {
    char tag[64];
    const void *name = d->name;
    size_t len = d->len;
    if (owner_at(x, x->cur_owner)->encrypted) { len = fscrypt_tag(d->name, d->len, tag); name = tag; }
    uint32_t idx = intern_name(x, x->cur_owner, d->ino, name, (uint8_t)len, false);
    if (idx == NONE) return;
    JName *n = name_at(x, idx);
    bool was_present = n->flags & JN_PRESENT;
    n->last_tx = x->tx;
    n->mark = x->stamp;
    n->ftype = d->ftype;
    n->flags = (uint8_t)((n->flags | JN_PRESENT) & ~JN_GONE);
    if (!x->dir) return;
    u32_push(&x->cur, idx);
    if (!was_present && (x->dir_known || recent_inode(x, d->ino))) push_event(x, EV_LOGGED, d->ino, idx, 0, mode_of(x, d->ino, d->ftype), 0);
}
static void dir_version_end(JScan *x) {
    if (!x->dir) return;
    for (size_t i = 0; x->dir_known && i < x->dir->names.n; i++) {
        if (name_at(x, x->dir->names.v[i])->mark != x->stamp) u32_push(&x->removed, x->dir->names.v[i]);
    }
    U32Vec old = x->dir->names;
    x->dir->names = x->cur;
    x->dir->owner = x->cur_owner;
    x->cur = old;
}
/* A name that left one block but is in another one of the same transaction was only moved by a directory split */
static void flush_removed(JScan *x) {
    for (size_t i = 0; i < x->removed.n; i++) {
        JName *n = name_at(x, x->removed.v[i]);
        if (n->last_tx == x->tx || !(n->flags & JN_PRESENT)) continue;
        n->flags = (uint8_t)((n->flags & ~JN_PRESENT) | JN_GONE);
        push_event(x, EV_UNLINKED, n->child, x->removed.v[i], 0, mode_of(x, n->child, n->ftype), 0);
    }
    x->removed.n = 0;
}

static bool has_dir_tail(const uint8_t *b, uint32_t bs) {
    static const uint8_t tail[8] = { 0, 0, 0, 0, 12, 0, 0, EXT4_FT_DIR_CSUM };
    return memcmp(b + bs - 12, tail, 8) == 0;
}

static bool push_log(JLog **v, size_t *n, size_t *cap, const JLog *e) {
    if (*n == *cap) {
        size_t nc = *cap ? *cap * 2 : 1024;
        JLog *nv = (JLog *)safe_realloc(*v, *cap * sizeof(*nv), nc * sizeof(*nv));
        if (!nv) return false;
        *v = nv;
        *cap = nc;
    }
    (*v)[(*n)++] = *e;
    return true;
}
/* With --extents-out, another logged block may be an extent or indirect block of a file deleted since. Kept only if it
 * could pass map_node_ok() at some level. */
static bool could_be_tree_block(const Ext4Super *sb, const uint8_t *d) {
    uint32_t bs = sb->block_size;
    if (rd_le16(d) == EXT4_EXT_MAGIC) {
        uint32_t n = rd_le16(d + 2), max = rd_le16(d + 4);
        if (max == (bs - 12) / 12 && rd_le16(d + 6) <= 4 && n > 0 && n <= max) return true;
    }
    bool any = false;
    for (uint32_t i = 0; i < bs / 4; i++) {
        uint32_t p = rd_le32(d + (size_t)i * 4);
        if (p >= sb->blocks_count) return false;
        any = any || p != 0;
    }
    return any;
}
static void keep_other(JScan *x, JLog *e, const uint8_t *d) {
    if (!x->want_maps || !could_be_tree_block(&x->c->sb, d)) return;
    e->kind = LOG_OTHER;
    e->key = 0;
    push_log(&x->other, &x->num_other, &x->cap_other, e);
}

/* First sweep over the ring, in disk order: remember the blocks worth comparing and every directory that ever existed */
static void log_block(JScan *x, uint32_t seq, const JTag *t, uint32_t jb, const uint8_t *data) {
    ScanCtx *c = x->c;
    const Ext4Super *sb = &c->sb;
    JLog e = { t->blk, seq, jb, t->csum, 0, 0, (uint8_t)(t->flags & JBD2_FLAG_ESCAPE) };
    const uint8_t *d = unescape_block(x->j, data, t->flags);
    const BlkJob *job = job_at(&x->itables, t->blk);
    if (job) {
        uint64_t base_ino = (uint64_t)job->a + (t->blk - job->blk) * (uint64_t)sb->inodes_per_blk;
        if (base_ino == 0 || base_ino > sb->inodes_count) return;
        e.kind = LOG_INODES;
        e.key = (uint32_t)base_ino;
        for (uint32_t k = 0; k < sb->inodes_per_blk && (uint64_t)e.key + k <= sb->inodes_count; k++) {
            const uint8_t *raw = d + (size_t)k * sb->inode_size;
            if (MODE_TYPE(rd_le16(raw)) == MODE_DIR) owner_add(x, e.key + k, rd_le32(raw + 0x64), rd_le32(raw + 0x20) & EXT4_ENCRYPT_FL);
        }
    } else if (sb->has_csum) {
        if (!has_dir_tail(d, sb->block_size)) { keep_other(x, &e, d); return; }
        e.kind = LOG_DIR_SEED;
        e.key = crc_unwind(&x->unwind, rd_le32(d + sb->block_size - 4), d, sb->block_size - 12);
    } else {
        if (is_htree_node(d, sb->block_size) || is_htree_root(d, sb->block_size) || !dir_chain_intact(d, sb->block_size)) {
            keep_other(x, &e, d);
            return;
        }
        bool dot = rd_le16(d + 4) == 12 && d[6] == 1 && d[8] == '.' && d[18] == 2 && d[20] == '.' && d[21] == '.';
        job = dot ? NULL : job_at(&c->dir_jobs, t->blk);
        e.kind = LOG_DIR_INO;
        e.key = dot ? rd_le32(d) : job ? job->a : 0;
        e.flags |= dot ? 0x80U : 0;
        if (e.key < EXT4_ROOT_INO || e.key > sb->inodes_count) { keep_other(x, &e, d); return; }
    }
    push_log(&x->log, &x->num_log, &x->cap_log, &e);
}
static void collect_log(JScan *x) {
    Journal *j = x->j;
    bool any = false;
    for (uint64_t blk = j->first, used; blk < j->end && !g_stop && !mem_exceeded_now(); blk += used) {
        const uint8_t *p = journal_block(j, (uint32_t)blk);
        used = 1;
        if (!p || rd_be32(p) != JBD2_MAGIC_NUMBER) continue;
        uint32_t type = rd_be32(p + 4), seq = rd_be32(p + 8);
        if ((type != JBD2_COMMIT_BLOCK && type != JBD2_DESCRIPTOR_BLOCK) || !journal_csum_ok(j, p, type == JBD2_COMMIT_BLOCK ? 16 : j->bs - 4)) continue;
        if (!any) x->front_seq = x->newest = seq;
        any = true;
        if ((int32_t)(seq - x->newest) > 0) x->newest = seq;
        if (type == JBD2_COMMIT_BLOCK) {
            uint32_t *v = map_put(&x->time_map, seq, NULL), idx = (uint32_t)x->times.len;
            TxTime *t = v ? (TxTime *)pv_add(&x->times) : NULL;
            if (!t) return;
            *v = idx;
            *t = (TxTime){ (int64_t)rd_be64(p + 48), rd_be32(p + 56) < 1000000000U ? rd_be32(p + 56) : 0 };
            x->commits++;
            continue;
        }
        memcpy(j->desc, p, j->bs);
        JTag t;
        for (uint32_t off = 12; used <= j->end - j->first && next_tag(j, &off, &t);) {
            uint32_t jb = journal_wrap(j, (uint64_t)blk + used++);
            const uint8_t *d = (t.flags & JBD2_FLAG_DELETED) ? NULL : journal_block(j, jb);
            /* Without checksums, data that wrapped around is only intact if its transaction still ends at the front */
            bool intact = d && ((j->v2 || j->v3) ? tag_csum_ok(j, seq, t.csum, d) : jb > blk || seq == x->front_seq);
            if (intact && t.blk < x->c->sb.blocks_count) log_block(x, seq, &t, jb, d);
            if (t.flags & JBD2_FLAG_LAST_TAG) break;
        }
    }
    x->base = x->newest - 0x7FFFFFFFU;
    for (size_t i = 0; i < x->num_log; i++) x->log[i].tx -= x->base;
    for (size_t i = 0; i < x->num_other; i++) x->other[i].tx -= x->base;
}

static int cmp_log(const void *a, const void *b) {
    const JLog *x = (const JLog *)a, *y = (const JLog *)b;
    if (x->tx != y->tx) return x->tx < y->tx ? -1 : 1;
    if ((x->kind == LOG_INODES) != (y->kind == LOG_INODES)) return x->kind == LOG_INODES ? -1 : 1;
    return (x->jb > y->jb) - (x->jb < y->jb);
}

/* Directory identity for filesystems without metadata checksums. A block that only belongs to the directory today (`dot` is
 * false) counts if that directory provably existed at the time. */
static uint32_t owner_by_inode(JScan *x, uint32_t ino, bool dot) {
    const HistInode *h = occupant(x, ino, x->tx);
    const InodeSlot *s = h ? &h->s : itab_get(&x->c->itab, ino);
    if (s && MODE_TYPE(s->mode) == MODE_DIR && (h || (s->state & INO_ALLOCATED))) {
        int64_t born;
        uint32_t ns;
        decode_time(s->crtime_lo, s->crtime_extra, &born, &ns);
        if (h || ((s->state & INO_HAS_CRTIME) && x->tx_to > 0 && born <= x->tx_to)) return owner_add(x, ino, s->generation, s->ext_flags & W_FL_ENCRYPT);
    }
    const uint32_t *v = dot ? map_find(&x->owner_ino_map, ino) : NULL;
    return v ? *v : NONE;
}

static void read_inode_block(JScan *x, const JLog *e, const uint8_t *d) {
    const Ext4Super *sb = &x->c->sb;
    uint32_t *crcs = NULL;
    bool fresh = false;
    x->inode_blocks++;
    if (x->emit_events) {
        uint32_t *v = map_put(&x->itab_map, e->blk, &fresh);
        if (v && fresh) { *v = (uint32_t)x->itab_crcs.len; if (!pv_add(&x->itab_crcs)) return; }
        if (!v) return;
        crcs = (uint32_t *)pv_at(&x->itab_crcs, *v);
    }
    for (uint32_t k = 0; k < sb->inodes_per_blk && (uint64_t)e->key + k <= sb->inodes_count && !mem_exceeded_now(); k++) {
        const uint8_t *raw = d + (size_t)k * sb->inode_size;
        bool changed = false;
        if (crcs) {
            uint32_t crc = crc32c(~0U, raw, sb->inode_size), dtime = real_dtime(sb, rd_le32(raw + 0x14), 0);
            uint32_t ct_extra = sb->inode_size > 128 && rd_le16(raw + 0x80) >= 16 ? rd_le32(raw + 0x84) : 0;
            changed = !fresh ? crc != crcs[k] : dtime ? in_tx(x, dtime, 0) : in_tx(x, rd_le32(raw + 0x0C), ct_extra);
            crcs[k] = crc;
        }
        inode_version(x, e->key + k, raw, changed);
        if (MODE_TYPE(rd_le16(raw)) == MODE_DIR && (rd_le32(raw + 0x20) & EXT4_INLINE_DATA_FL)) {
            uint32_t owner = owner_find(x, e->key + k, rd_le32(raw + 0x64)), more, off = 0;
            const uint8_t *rest = inline_xattr_data(raw, sb->inode_size, &more);
            Dirent de;
            if (owner == NONE) continue;
            dir_version_begin(x, owner, (1ULL << 63) | (e->key + k));
            while (next_dirent(raw + 0x2C, 56, sb->inodes_count, &off, &de)) dir_version_entry(x, &de);
            for (off = 0; rest && next_dirent(rest, more, sb->inodes_count, &off, &de);) dir_version_entry(x, &de);
            dir_version_end(x);
        }
    }
}

/* Second sweep, in transaction order */
static void compare_versions(JScan *x) {
    Journal *j = x->j;
    if (x->num_log) qsort(x->log, x->num_log, sizeof(*x->log), cmp_log);
    for (size_t i = 0; i < x->num_log && !g_stop && !mem_exceeded_now(); i++) {
        const JLog *e = &x->log[i];
        if (i == 0 || e->tx != x->tx) { flush_removed(x); enter_tx(x, e->tx); }
        const uint8_t *d = journal_block(j, e->jb);
        if (!d || !tag_csum_ok(j, e->tx + x->base, e->csum, d)) continue;   /* overwritten in the meantime */
        d = unescape_block(j, d, e->flags);
        if (e->kind == LOG_INODES) { read_inode_block(x, e, d); continue; }

        uint32_t owner = NONE, off = 0;
        if (e->kind == LOG_DIR_SEED) {
            const uint32_t *v = map_find(&x->owner_map, (uint64_t)e->key << 32);
            if (v && !owner_at(x, *v)->ambiguous) owner = *v;
        } else {
            owner = owner_by_inode(x, e->key, e->flags & 0x80U);
        }
        if (owner == NONE) { x->c->unattributed_blocks++; continue; }
        x->dir_blocks++;
        Dirent de;
        dir_version_begin(x, owner, e->blk);
        while (next_dirent(d, j->bs, x->c->sb.inodes_count, &off, &de)) dir_version_entry(x, &de);
        dir_version_end(x);
    }
    flush_removed(x);
}

/* ext4 fast commits (fs/ext4/fast_commit.c) log single operations between two full commits. A tail names the transaction that
 * the operations before it belong to. */
static bool next_fc_tag(const uint8_t *b, uint32_t bs, uint32_t *off, uint32_t *tag, uint32_t *len, const uint8_t **val) {
    if (*off + 4 > bs) return false;
    *tag = rd_le16(b + *off);
    *len = rd_le16(b + *off + 2);
    *val = b + *off + 4;
    if (*tag == 0 || *tag > EXT4_FC_TAG_HEAD || *len > bs - *off - 4) return false;
    *off += 4 + *len;
    return true;
}
static void read_fast_commits(JScan *x) {
    Journal *j = x->j;
    const Ext4Super *sb = &x->c->sb;
    U32Vec tails = {0};                              /* triples: block, offset, transaction */
    uint8_t *raw = (uint8_t *)safe_alloc(sb->inode_size, true);
    uint32_t tag, len, next_tail = 0;
    const uint8_t *v;
    for (uint64_t blk = j->end; raw && blk < j->len && !g_stop; blk++) {
        const uint8_t *b = journal_block(j, (uint32_t)blk);
        for (uint32_t off = 0; b && next_fc_tag(b, j->bs, &off, &tag, &len, &v);) {
            if (tag == EXT4_FC_TAG_TAIL && len >= 8) {
                u32_push(&tails, (uint32_t)blk);
                u32_push(&tails, off);
                u32_push(&tails, rd_le32(v));
            }
        }
    }
    for (uint64_t blk = j->end; raw && blk < j->len && tails.n >= 3 && !g_stop && !mem_exceeded_now(); blk++) {
        const uint8_t *b = journal_block(j, (uint32_t)blk);
        for (uint32_t off = 0; b && next_fc_tag(b, j->bs, &off, &tag, &len, &v);) {
            while (next_tail + 2 < tails.n &&
                   (tails.v[next_tail] < (uint32_t)blk || (tails.v[next_tail] == (uint32_t)blk && tails.v[next_tail + 1] < off))) {
                next_tail += 3;
            }
            if (next_tail + 2 >= tails.n) break;     /* never completed */
            uint32_t seq = tails.v[next_tail + 2];
            bool newer = (int32_t)(seq - x->newest) > 0;
            if (seq - x->base != x->tx) enter_tx(x, seq - x->base);
            if (tag == EXT4_FC_TAG_INODE && len >= 4 + 128 && newer) {
                uint32_t ino = rd_le32(v), n = len - 4 < sb->inode_size ? len - 4 : sb->inode_size;
                if (ino < EXT4_ROOT_INO || ino > sb->inodes_count) continue;
                memset(raw, 0, sb->inode_size);
                memcpy(raw, v + 4, n);
                if (MODE_TYPE(rd_le16(raw)) == MODE_DIR) owner_add(x, ino, rd_le32(raw + 0x64), rd_le32(raw + 0x20) & EXT4_ENCRYPT_FL);
                inode_version(x, ino, raw, true);
            } else if ((tag == EXT4_FC_TAG_CREAT || tag == EXT4_FC_TAG_LINK || tag == EXT4_FC_TAG_UNLINK) && len > 8 && len <= 8 + 255) {
                uint32_t child = rd_le32(v + 4), owner = owner_by_inode(x, rd_le32(v), true);
                const InodeSlot *ps = itab_get(&x->c->itab, rd_le32(v));
                if (owner == NONE && ps && MODE_TYPE(ps->mode) == MODE_DIR) owner = owner_find(x, rd_le32(v), ps->generation);
                if (owner == NONE || child < EXT4_ROOT_INO || child > sb->inodes_count || owner_at(x, owner)->encrypted ||
                    !plausible_deleted_name(v + 8, len - 8)) continue;
                size_t known = x->names.len;
                uint32_t idx = intern_name(x, owner, child, v + 8, (uint8_t)(len - 8), false);
                if (idx == NONE) break;
                JName *n = name_at(x, idx);
                if (x->names.len > known) n->flags |= JN_FAST;
                if (newer || (n->flags & JN_FAST)) {
                    bool unlink = tag == EXT4_FC_TAG_UNLINK;
                    n->last_tx = x->tx;
                    n->flags = (uint8_t)(unlink ? (n->flags & ~(JN_PRESENT | JN_PENDING)) | JN_GONE : (n->flags & ~JN_GONE) | JN_PRESENT | (newer ? JN_PENDING : 0U));
                    push_event(x, unlink ? EV_UNLINKED : EV_LOGGED, child, idx, 0, mode_of(x, child, 0), 0);
                    x->events_unsorted = true;
                }
            }
        }
    }
    safe_free(raw, sb->inode_size);
    u32_free(&tails);
}

/* Best name for what inode number `ino` was at `tx`: the latest one given to it up to then, else the first one after */
static uint32_t name_of_inode(const JScan *x, uint32_t ino, uint32_t tx) {
    const TimeIndex *t = &x->names_by_ino;
    const HistInode *who = occupant(x, ino, tx);
    size_t after = time_index_after(t, ino, tx);
    for (size_t i = after; i > 0 && t->v[i - 1].key >> 32 == ino && after - i < 64; i--) {
        if (occupant(x, ino, name_at(x, t->v[i - 1].idx)->last_tx) == who) return t->v[i - 1].idx;
    }
    for (size_t i = after; i < t->n && t->v[i].key >> 32 == ino && i - after < 64; i++) {
        if (occupant(x, ino, name_at(x, t->v[i].idx)->last_tx) == who) return t->v[i].idx;
    }
    return NONE;
}
/* Last known name of a directory that no longer exists */
static uint32_t name_of_dir(const JScan *x, uint32_t ino, uint32_t gen) {
    const TimeIndex *t = &x->names_by_ino;
    for (size_t i = time_index_after(t, ino, NONE), n = 0; i > 0 && t->v[i - 1].key >> 32 == ino && n < 4096; i--, n++) {
        const HistInode *h = occupant(x, ino, name_at(x, t->v[i - 1].idx)->last_tx);
        const InodeSlot *s = h ? &h->s : itab_get(&x->c->itab, ino);
        if (!s || s->generation == gen) return t->v[i - 1].idx;
    }
    return NONE;
}
/* Path of a directory that may no longer exist. Directories that still exist are shown under their current path. */
static void build_history_path(JScan *x, uint32_t owner) {
    ScanCtx *c = x->c;
    char tag[64];
    const char *t = NULL;
    LoopCheck loop = {0};
    c->path.depth = 0;
    for (;;) {
        const DirOwner *o = owner_at(x, owner);
        if (o->ino == EXT4_ROOT_INO) break;
        const InodeSlot *s = itab_get(&c->itab, o->ino);
        const ParentRec *p = s && (s->state & INO_ALLOCATED) && s->generation == o->gen ? parent_of(c, o->ino) : NULL;
        uint32_t link = p ? NONE : name_of_dir(x, o->ino, o->gen), up = NONE;
        if (p) {
            const InodeSlot *ps = itab_get(&c->itab, p->parent);
            up = ps ? owner_find(x, p->parent, ps->generation) : NONE;
        } else if (link != NONE) {
            up = name_at(x, link)->dir;
        }
        bool cycle = loop_found(&loop, owner);
        if (cycle) c->path.depth = 0;
        if (cycle || up == NONE || !path_push(&c->path, p ? p->name : arena_str(&x->arena, name_at(x, link)->name),
                                              p ? p->len : name_at(x, link)->len)) {
            snprintf(tag, sizeof(tag), "<%s_DIR_%u_GEN_%08x>", cycle ? "CYCLE" : "DELETED", o->ino, o->gen);
            t = tag;
            break;
        }
        owner = up;
    }
    path_join(c, t);
}

static int cmp_u64(const void *a, const void *b) {
    uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
    return (x > y) - (x < y);
}
static void format_mode(uint16_t mode, char out[11]);

static void write_events(JScan *x) {
    ScanCtx *c = x->c;
    FastWriter *fw = &c->o->events;
    size_t n = x->events.len;
    uint32_t dir = NONE;
    bool dir_live = false;
    uint64_t *order = x->events_unsorted ? (uint64_t *)safe_alloc(n * sizeof(*order), false) : NULL;
    for (size_t i = 0; order && i < n; i++) order[i] = ((uint64_t)((const JEvent *)pv_at(&x->events, i))->tx << 32) | i;
    if (order) qsort(order, n, sizeof(*order), cmp_u64);
    for (size_t i = 0; i < n && !fw->err && !g_stop; i++) {
        const JEvent *e = (const JEvent *)pv_at(&x->events, order ? (uint32_t)order[i] : i);
        uint32_t name = e->name != NONE ? e->name : name_of_inode(x, e->ino, e->tx);
        const uint32_t *v = name == NONE && !occupant(x, e->ino, e->tx) ? map_find(&x->live_map, e->ino) : NULL;
        const LiveName *live = v && *v ? (const LiveName *)pv_at(&x->live_names, *v - 1) : NULL;
        const char *s = NULL;
        size_t len = 0;
        if (name != NONE) {
            const JName *jn = name_at(x, name);
            if (dir != jn->dir || dir_live) build_history_path(x, jn->dir);
            dir = jn->dir; dir_live = false;
            s = arena_str(&x->arena, jn->name);
            len = jn->len;
        } else if (live) {
            if (dir != live->parent || !dir_live) build_live_path(c, live->parent);
            dir = live->parent; dir_live = true;
            s = live->name;
            len = live->len;
        } else if (e->ino == EXT4_ROOT_INO) {
            build_live_path(c, EXT4_ROOT_INO);
            dir = EXT4_ROOT_INO; dir_live = true;
        }
        TxTime t;
        char mode[11];
        char *p = fw_reserve(fw, c->smnt_len + c->sdir_len + 4 * len + 256);
        if (!p) break;
        tx_time(x, e->tx, &t);
        format_mode(e->mode, mode);
        p = put_mem(p, c->smnt, c->smnt_len); *p++ = '\t';
        p = put_u64(p, e->tx + x->base); *p++ = '\t';
        p = put_time(p, t.sec, t.nsec); *p++ = '\t';
        p = put_str(p, EVENT_NAMES[e->kind]); *p++ = '\t';
        p = put_u64(p, e->ino); *p++ = '\t';
        p = put_mem(p, mode, 10); *p++ = '\t';
        p = put_u64(p, e->size); *p++ = '\t';
        p = put_u64(p, e->dtime); *p++ = '\t';
        if (s || e->ino == EXT4_ROOT_INO) {
            p = put_mem(p, c->sdir, c->sdir_len);
            if (s && p[-1] != '/') *p++ = '/';
            p = put_sanitized(p, s ? s : "", len, false);
        } else {
            p = put_str(p, "<inode_"); p = put_u64(p, e->ino); *p++ = '>';
        }
        *p++ = '\n';
        fw_commit(fw, p);
        x->event_rows++;
    }
    safe_free(order, n * sizeof(*order));
    fw_flush(fw);
}

/* Rows in output order: by inode, then by file (an inode number can have held several), then by position in the file */
static const JScan *g_sort_scan;
static int cmp_map_row(const void *a, const void *b) {
    const MapRow *x = (const MapRow *)a, *y = (const MapRow *)b;
    const HistInode *hx = (const HistInode *)pv_at(&g_sort_scan->hist, x->hist), *hy = (const HistInode *)pv_at(&g_sort_scan->hist, y->hist);
    if (hx->ino != hy->ino) return hx->ino < hy->ino ? -1 : 1;
    if (hx->first_tx != hy->first_tx) return hx->first_tx < hy->first_tx ? -1 : 1;
    if (x->logical != y->logical) return x->logical < y->logical ? -1 : 1;
    if (x->source != y->source) return x->source < y->source ? -1 : 1;
    if (x->phys != y->phys) return x->phys < y->phys ? -1 : 1;
    return (x->len > y->len) - (x->len < y->len);
}

/* One group's part of a run: clusters [first, last] of group `group` */
typedef struct { uint32_t group, first, last, row; } BitmapQuery;
typedef struct { MapRow *rows; BitmapQuery *q; size_t nq; } BitmapCount;
static int cmp_bitmap_query(const void *a, const void *b) {
    const BitmapQuery *x = (const BitmapQuery *)a, *y = (const BitmapQuery *)b;
    if (x->group != y->group) return x->group < y->group ? -1 : 1;
    return (x->row > y->row) - (x->row < y->row);
}
static size_t first_query(const BitmapCount *bc, uint32_t group) {
    size_t lo = 0, hi = bc->nq;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (bc->q[mid].group < group) lo = mid + 1;
        else hi = mid;
    }
    return lo;
}
static bool bitmap_count_job(ScanCtx *c, void *arg, const BlkJob *j, uint8_t *data, const uint8_t *ok) {
    BitmapCount *bc = (BitmapCount *)arg;
    uint32_t ratio = 1U << c->sb.cluster_bits;
    for (uint32_t b = 0; b < j->cnt; b++) {
        uint32_t g = j->a + b;
        const uint8_t *bmp = data + (size_t)b * c->sb.block_size;
        for (size_t i = first_query(bc, g); i < bc->nq && bc->q[i].group == g; i++) {
            const BitmapQuery *q = &bc->q[i];
            MapRow *r = &bc->rows[q->row];
            if (r->in_use < 0) continue;
            if (!ok[b]) { r->in_use = -1; continue; }
            uint64_t gfirst = group_first_block(&c->sb, g), lo = r->phys, hi = r->phys + r->len;   /* [lo, hi) */
            for (uint32_t k = q->first; k <= q->last; k++) {
                if (!bitmap_bit(bmp, k)) continue;
                uint64_t cs = gfirst + ((uint64_t)k << c->sb.cluster_bits), ce = cs + ratio;
                r->in_use += (int64_t)((ce < hi ? ce : hi) - (cs > lo ? cs : lo));
            }
        }
    }
    return true;
}

/* How many blocks of each run the block bitmaps now give to something else */
static void count_blocks_in_use(ScanCtx *c, MapRow *rows, size_t n) {
    const Ext4Super *sb = &c->sb;
    BitmapCount bc = { rows, NULL, 0 };
    size_t cap = 0;
    uint32_t bits = sb->blocks_per_group >> sb->cluster_bits;
    if (bits > sb->block_size * 8U) bits = sb->block_size * 8U;   /* a crafted superblock: never read past the bitmap block */
    if (bits == 0) return;
    for (size_t i = 0; i < n; i++) {
        MapRow *r = &rows[i];
        if (r->source == SRC_UNRESOLVED || r->len == 0) continue;
        r->in_use = 0;
        uint64_t first = r->phys - sb->first_data_block, last = first + r->len - 1;
        for (uint64_t g = first / sb->blocks_per_group; g <= last / sb->blocks_per_group; g++) {
            if (g >= sb->num_groups) { r->in_use = -1; break; }
            const Ext4GroupDesc *d = &c->gd[g];
            if (d->flags & EXT4_BG_BLOCK_UNINIT) continue;   /* nothing allocated there yet */
            if (d->block_bitmap == 0 || d->block_bitmap >= sb->blocks_count) { r->in_use = -1; break; }
            uint64_t base = g * (uint64_t)sb->blocks_per_group;
            uint64_t s = first > base ? first - base : 0, e = last - base < sb->blocks_per_group ? last - base : sb->blocks_per_group - 1;
            if (bc.nq == cap) {
                size_t nc = cap ? cap * 2 : 256;
                BitmapQuery *nv = (BitmapQuery *)safe_realloc(bc.q, cap * sizeof(*nv), nc * sizeof(*nv));
                if (!nv) { safe_free(bc.q, cap * sizeof(*bc.q)); return; }
                bc.q = nv;
                cap = nc;
            }
            uint32_t qs = (uint32_t)(s >> sb->cluster_bits), qe = (uint32_t)(e >> sb->cluster_bits);
            bc.q[bc.nq++] = (BitmapQuery){ (uint32_t)g, qs, qe < bits ? qe : bits - 1, (uint32_t)i };
        }
    }
    if (bc.nq) qsort(bc.q, bc.nq, sizeof(*bc.q), cmp_bitmap_query);
    JobVec jobs = {0};
    for (size_t i = 0; i < bc.nq; i++) {
        if (i > 0 && bc.q[i].group == bc.q[i - 1].group) continue;
        jobs_add(&jobs, c->gd[bc.q[i].group].block_bitmap, 1, bc.q[i].group, 1, c->run_blks);
    }
    sweep_blocks(c, &jobs, bitmap_count_job, &bc);
    jobs_free(&jobs);
    safe_free(bc.q, cap * sizeof(*bc.q));
}

static void write_extents(JScan *x) {
    ScanCtx *c = x->c;
    FastWriter *fw = &c->o->extents;
    size_t n = x->rows.len;
    if (n == 0) return;
    MapRow *rows = (MapRow *)safe_alloc(n * sizeof(*rows), false);
    if (!rows) return;
    for (size_t i = 0; i < n; i++) rows[i] = *(const MapRow *)pv_at(&x->rows, i);
    g_sort_scan = x;
    qsort(rows, n, sizeof(*rows), cmp_map_row);
    size_t m = 0;                                        /* runs that continue each other across two tree nodes */
    for (size_t i = 0; i < n; i++) {
        MapRow *last = m ? &rows[m - 1] : NULL, *r = &rows[i];
        if (last && last->hist == r->hist && last->source == r->source && last->unwritten == r->unwritten && last->len > 0 &&
            r->len > 0 && (uint64_t)last->logical + last->len == r->logical && last->phys + last->len == r->phys &&
            last->len <= UINT32_MAX - r->len) {
            last->len += r->len;
            continue;
        }
        rows[m++] = *r;
    }
    count_blocks_in_use(c, rows, m);
    uint32_t hist = NONE;
    bool skip = false;
    const char *status = "", *name = NULL;
    size_t name_len = 0;
    const HistMap *map = NULL;
    const HistInode *h = NULL;
    TxTime t = {0};
    for (size_t i = 0; i < m && !fw->err && !g_stop; i++) {
        const MapRow *r = &rows[i];
        if (r->hist != hist) {
            hist = r->hist;
            h = (const HistInode *)pv_at(&x->hist, hist);
            map = (const HistMap *)pv_at(&x->maps, h->map);
            const InodeSlot *now = itab_get(&c->itab, h->ino);
            bool used = allocated_now(c, h->ino, now);
            if (used) {                                  /* the same file, not deleted after all? */
                const uint8_t *raw = now ? NULL : read_raw_inode(c, h->ino);
                skip = now ? now->generation == h->s.generation : raw && rd_le32(raw + 0x64) == h->s.generation;
            } else {
                skip = false;
            }
            status = used ? "INODE_REUSED" : "DELETED";
            tx_time(x, map->tx, &t);
            uint32_t jn = name_of_inode(x, h->ino, map->tx);
            name = NULL;
            if (jn != NONE) {
                build_history_path(x, name_at(x, jn)->dir);
                name = arena_str(&x->arena, name_at(x, jn)->name);
                name_len = name_at(x, jn)->len;
            }
            if (!skip) c->map_files++;
        }
        if (skip) continue;
        char *p = fw_reserve(fw, c->smnt_len + c->sdir_len + 4 * name_len + 256);
        if (!p) break;
        p = put_mem(p, c->smnt, c->smnt_len); *p++ = '\t';
        p = put_u64(p, h->ino); *p++ = '\t';
        p = put_u64(p, h->s.generation); *p++ = '\t';
        p = put_str(p, status); *p++ = '\t';
        p = put_u64(p, (uint32_t)(map->tx + x->base)); *p++ = '\t';
        p = put_time(p, t.sec, t.nsec); *p++ = '\t';
        p = put_u64(p, map->size); *p++ = '\t';
        p = put_u64(p, r->logical); *p++ = '\t';
        p = put_u64(p, r->phys); *p++ = '\t';
        p = put_u64(p, r->len); *p++ = '\t';
        *p++ = r->unwritten ? '1' : '0'; *p++ = '\t';
        p = put_str(p, MAP_SOURCES[r->source]); *p++ = '\t';
        if (r->in_use < 0) *p++ = '-';
        else p = put_u64(p, (uint64_t)r->in_use);
        *p++ = '\t';
        if (name) {
            p = put_mem(p, c->sdir, c->sdir_len);
            if (p[-1] != '/') *p++ = '/';
            p = put_sanitized(p, name, name_len, false);
        } else {
            p = put_str(p, "<inode_"); p = put_u64(p, h->ino); *p++ = '>';
        }
        *p++ = '\n';
        fw_commit(fw, p);
        c->map_rows++;
        if (r->source == SRC_UNRESOLVED) c->map_unresolved++;
    }
    safe_free(rows, n * sizeof(*rows));
    fw_flush(fw);
}

/* Matches the journal with what is listed: names that still exist need no row of their own, and a journalled deletion knows
 * more than the same name carved from slack. */
static void match_live_names(JScan *x) {
    ScanCtx *c = x->c;
    for (size_t i = 0; i < x->events.len && !mem_exceeded_now(); i++) {
        const JEvent *e = (const JEvent *)pv_at(&x->events, i);
        if (e->name == NONE && name_of_inode(x, e->ino, e->tx) == NONE) map_put(&x->live_map, e->ino, NULL);
    }
    EdgeIter it = { .c = c };
    const StrArena *names;
    uint32_t parent = 0, owner = NONE;
    for (DirEdge *e; (e = edge_next(&it, &names)) != NULL;) {
        if (e->parent != parent) {
            const InodeSlot *s = itab_get(&c->itab, e->parent);
            parent = e->parent;
            owner = s ? owner_find(x, parent, s->generation) : NONE;
            if (owner != NONE && !owner_at(x, owner)->journaled) owner = NONE;
        }
        uint32_t *v = !e->deleted && x->live_map.len ? map_find(&x->live_map, e->child) : NULL;
        if (v && *v == 0) {
            LiveName *ln = (LiveName *)pv_add(&x->live_names);
            if (ln) { *ln = (LiveName){ arena_str(names, e->name), e->parent, e->name_len }; *v = (uint32_t)x->live_names.len; }
        }
        uint32_t n = owner == NONE ? NONE : intern_name(x, owner, e->child, arena_str(names, e->name), e->name_len, true);
        if (n == NONE) continue;
        if (e->deleted) e->deleted = EDGE_VOID;
        else name_at(x, n)->flags |= JN_LIVE;
    }
}

/* ---------------- JBD2 Journal: Block Maps of Deleted Files ----------------
 * Deleting a file zeroes the block addresses in its inode and in the extent or indirect blocks below it (fs/ext4/extents.c:
 * ext4_ext_rm_leaf, fs/ext4/indirect.c: ext4_free_branches). The journal can still hold copies from before: of the inode,
 * kept by inode_version(), and of the tree blocks, kept by keep_other(). Only copies logged no later than the inode copy are
 * used. An extent block also names its owner through its checksum, seeded like a directory block's by (inode, generation);
 * an indirect block has no checksum, so it is taken on its block number alone. */
typedef struct { MapNode *v; size_t n, cap; } MapNodes;

static void nodes_push(MapNodes *q, MapNode m) {
    if (q->n == q->cap) {
        size_t nc = q->cap ? q->cap * 2 : 256;
        MapNode *nv = (MapNode *)safe_realloc(q->v, q->cap * sizeof(*nv), nc * sizeof(*nv));
        if (!nv) return;
        q->v = nv;
        q->cap = nc;
    }
    q->v[q->n++] = m;
}

/* Appends a run of blocks, extending the previous one when it continues it */
static void add_map_row(JScan *x, uint32_t hist, uint64_t logical, uint64_t phys, uint32_t len, uint8_t source, uint8_t unwritten) {
    if (logical > UINT32_MAX) return;
    MapRow *last = x->rows.len ? (MapRow *)pv_at(&x->rows, x->rows.len - 1) : NULL;
    if (last && len > 0 && last->hist == hist && last->source == source && last->unwritten == unwritten && last->len > 0 &&
        (uint64_t)last->logical + last->len == logical && last->phys + last->len == phys && last->len <= UINT32_MAX - len) {
        last->len += len;
        return;
    }
    if (mem_used_now() >= x->c->hard_mem) { mem_mark_exceeded(); return; }
    MapRow *r = (MapRow *)pv_add(&x->rows);
    if (r) *r = (MapRow){ phys, -1, hist, (uint32_t)logical, len, source, unwritten };
}

/* The entries of one extent node: runs of data at depth 0, nodes to look for in the journal above it */
static void map_extent_node(JScan *x, MapNodes *next, uint32_t hist, const uint8_t *node, uint32_t n, uint32_t depth, uint8_t source) {
    const Ext4Super *sb = &x->c->sb;
    for (uint32_t i = 0; i < n; i++) {
        const uint8_t *e = node + 12 + (size_t)i * 12;
        if (depth == 0) {
            uint32_t len = rd_le16(e + 4);
            uint64_t phys = ((uint64_t)rd_le16(e + 6) << 32) | rd_le32(e + 8);
            uint8_t unwritten = len > 32768U;
            if (unwritten) len -= 32768U;
            if (len == 0 || phys == 0 || phys >= sb->blocks_count) continue;
            if (len > sb->blocks_count - phys) len = (uint32_t)(sb->blocks_count - phys);
            add_map_row(x, hist, rd_le32(e), phys, len, source, unwritten);
        } else {
            uint64_t child = ((uint64_t)rd_le16(e + 8) << 32) | rd_le32(e + 4);
            if (child != 0 && child < sb->blocks_count) nodes_push(next, (MapNode){ child, hist, rd_le32(e), depth - 1, NONE, 0 });
        }
    }
}

/* `count` block pointers; at `level` 0 they point to data, above to indirect blocks of that level */
static void map_pointers(JScan *x, MapNodes *next, uint32_t hist, const uint8_t *p, uint32_t count, uint32_t level, uint64_t logical, uint8_t source) {
    const Ext4Super *sb = &x->c->sb;
    uint64_t span = 1, per = sb->block_size / 4;
    for (uint32_t l = 0; l < level; l++) span *= per;
    for (uint32_t i = 0; i < count; i++, logical += span) {
        uint32_t ptr = rd_le32(p + (size_t)i * 4);
        if (ptr == 0 || ptr >= sb->blocks_count || logical > UINT32_MAX) continue;
        if (level == 0) add_map_row(x, hist, logical, ptr, 1, source, 0);
        else nodes_push(next, (MapNode){ ptr, hist, (uint32_t)logical, level, NONE, 1 });
    }
}

/* Is this logged copy the node that was asked for, and does it still map something? */
static bool map_node_ok(const JScan *x, const MapNode *m, const uint8_t *d) {
    const Ext4Super *sb = &x->c->sb;
    uint32_t bs = sb->block_size;
    if (m->indirect) {
        bool any = false;
        for (uint32_t i = 0; i < bs / 4; i++) {
            uint32_t p = rd_le32(d + (size_t)i * 4);
            if (p >= sb->blocks_count) return false;
            any = any || p != 0;
        }
        return any;
    }
    uint32_t n = rd_le16(d + 2), max = rd_le16(d + 4), depth = rd_le16(d + 6);
    if (rd_le16(d) != EXT4_EXT_MAGIC || depth != m->level || max != (bs - 12) / 12 || n == 0 || n > max) return false;
    if (sb->has_csum) {
        const HistInode *h = (const HistInode *)pv_at(&x->hist, m->hist);
        size_t at = 12 + (size_t)max * 12;
        if (crc32c(inode_seed(sb->csum_seed, h->ino, h->s.generation), d, at) != rd_le32(d + at)) return false;
    }
    for (uint32_t i = 0; i < n; i++) {
        const uint8_t *e = d + 12 + (size_t)i * 12;
        if (depth > 0 ? (rd_le32(e + 4) | rd_le16(e + 8)) != 0 : (rd_le32(e + 8) | rd_le16(e + 6)) != 0 && rd_le16(e + 4) != 0) return true;
    }
    return false;
}

/* The logged copy of a node, unescaped, if it has not been overwritten since it was collected */
static const uint8_t *other_block(JScan *x, const JLog *e) {
    const uint8_t *d = journal_block(x->j, e->jb);
    if (!d || !tag_csum_ok(x->j, e->tx + x->base, e->csum, d)) return NULL;
    return unescape_block(x->j, d, e->flags);
}

typedef struct { uint32_t jb, node, other; } NodeCopy;
static int cmp_node_copy(const void *a, const void *b) {
    const NodeCopy *x = (const NodeCopy *)a, *y = (const NodeCopy *)b;
    if (x->jb != y->jb) return x->jb < y->jb ? -1 : 1;
    return (x->node > y->node) - (x->node < y->node);
}
static int cmp_other(const void *a, const void *b) {
    const JLog *x = (const JLog *)a, *y = (const JLog *)b;
    if (x->blk != y->blk) return x->blk < y->blk ? -1 : 1;
    if (x->tx != y->tx) return x->tx < y->tx ? -1 : 1;
    return (x->jb > y->jb) - (x->jb < y->jb);
}

/* For each node, the newest valid copy logged no later than its file's inode copy. Copies are read in journal order.
 * With `keep`, the chosen copies are kept there (one block per node), so that they need not be read twice. */
static void find_node_copies(JScan *x, MapNodes *q, uint8_t *keep) {
    NodeCopy *cp = NULL;
    size_t n = 0, cap = 0;
    for (size_t k = 0; k < q->n; k++) {
        MapNode *m = &q->v[k];
        const HistInode *h = (const HistInode *)pv_at(&x->hist, m->hist);
        uint32_t limit = ((const HistMap *)pv_at(&x->maps, h->map))->tx;
        size_t lo = 0, hi = x->num_other;
        while (lo < hi) {
            size_t mid = lo + (hi - lo) / 2;
            if (x->other[mid].blk < m->blk) lo = mid + 1;
            else hi = mid;
        }
        for (size_t i = lo; i < x->num_other && x->other[i].blk == m->blk && x->other[i].tx <= limit; i++) {
            if (n == cap) {
                size_t nc = cap ? cap * 2 : 256;
                NodeCopy *nv = (NodeCopy *)safe_realloc(cp, cap * sizeof(*nv), nc * sizeof(*nv));
                if (!nv) { safe_free(cp, cap * sizeof(*cp)); return; }
                cp = nv;
                cap = nc;
            }
            cp[n++] = (NodeCopy){ x->other[i].jb, (uint32_t)k, (uint32_t)i };
        }
    }
    if (n) qsort(cp, n, sizeof(*cp), cmp_node_copy);
    for (size_t i = 0; i < n && !g_stop; i++) {
        MapNode *m = &q->v[cp[i].node];
        const JLog *e = &x->other[cp[i].other], *best = m->best != NONE ? &x->other[m->best] : NULL;
        if (best && (best->tx > e->tx || (best->tx == e->tx && best->jb > e->jb))) continue;
        const uint8_t *d = other_block(x, e);
        if (d && map_node_ok(x, m, d)) {
            m->best = cp[i].other;
            if (keep) memcpy(keep + (size_t)cp[i].node * x->c->sb.block_size, d, x->c->sb.block_size);
        }
    }
    safe_free(cp, cap * sizeof(*cp));
}

/* Extent blocks with no copy in the journal, read where they were. A whole tree block is freed without being written
 * again (fs/ext4/extents.c: ext4_ext_rm_idx frees it with EXT4_FREE_BLOCKS_FORGET), so until the block is reused it
 * still holds the file's extents, and its checksum still names the file. Without metadata_csum nothing says whose block
 * it is, and indirect blocks are zeroed when they are freed (fs/ext4/indirect.c: ext4_free_branches), so neither is read. */
typedef struct { JScan *x; NodeCopy *order; size_t n; MapNodes *cur, *next; } DiskNodes;
static const MapNodes *g_sort_nodes;
static int cmp_disk_node(const void *a, const void *b) {
    const MapNode *x = &g_sort_nodes->v[((const NodeCopy *)a)->node], *y = &g_sort_nodes->v[((const NodeCopy *)b)->node];
    if (x->blk != y->blk) return x->blk < y->blk ? -1 : 1;
    return (((const NodeCopy *)a)->node > ((const NodeCopy *)b)->node) - (((const NodeCopy *)a)->node < ((const NodeCopy *)b)->node);
}
static bool disk_node_job(ScanCtx *c, void *arg, const BlkJob *j, uint8_t *data, const uint8_t *ok) {
    DiskNodes *dn = (DiskNodes *)arg;
    for (uint32_t b = 0; b < j->cnt; b++) {
        const MapNode *m = &dn->cur->v[dn->order[j->a + b].node];
        const uint8_t *d = data + (size_t)b * c->sb.block_size;
        if (ok[b] && map_node_ok(dn->x, m, d)) map_extent_node(dn->x, dn->next, m->hist, d, rd_le16(d + 2), m->level, SRC_EXTENT_BLOCK_DISK);
        else add_map_row(dn->x, m->hist, m->logical, m->blk, 0, SRC_UNRESOLVED, 0);
    }
    return true;
}
static void read_disk_nodes(JScan *x, DiskNodes *dn) {
    g_sort_nodes = dn->cur;
    qsort(dn->order, dn->n, sizeof(*dn->order), cmp_disk_node);
    JobVec jobs = {0};
    for (size_t i = 0; i < dn->n; i++) jobs_add(&jobs, dn->cur->v[dn->order[i].node].blk, 1, (uint32_t)i, 1, x->c->run_blks);
    sweep_blocks(x->c, &jobs, disk_node_job, dn);
    jobs_free(&jobs);
}

static void resolve_maps(JScan *x) {
    const Ext4Super *sb = &x->c->sb;
    MapNodes cur = {0}, next = {0};
    DiskNodes disk = { x, NULL, 0, NULL, NULL };
    for (size_t i = 0; i < x->hist.len && !mem_exceeded_now(); i++) {
        const HistInode *h = (const HistInode *)pv_at(&x->hist, i);
        if (h->map == NONE) continue;
        const HistMap *m = (const HistMap *)pv_at(&x->maps, h->map);
        if (m->iflags & EXT4_EXTENTS_FL) {
            map_extent_node(x, &cur, (uint32_t)i, m->iblock, rd_le16(m->iblock + 2), rd_le16(m->iblock + 6), SRC_INODE);
        } else {
            uint64_t per = sb->block_size / 4;
            map_pointers(x, &cur, (uint32_t)i, m->iblock, 12, 0, 0, SRC_INODE);
            map_pointers(x, &cur, (uint32_t)i, m->iblock + 48, 1, 1, 12, SRC_INODE);
            map_pointers(x, &cur, (uint32_t)i, m->iblock + 52, 1, 2, 12 + per, SRC_INODE);
            map_pointers(x, &cur, (uint32_t)i, m->iblock + 56, 1, 3, 12 + per + per * per, SRC_INODE);
        }
    }
    if (cur.n && x->num_other) qsort(x->other, x->num_other, sizeof(*x->other), cmp_other);
    /* Each round goes one level down: extent trees are at most 5 deep, indirect blocks 3 */
    for (int round = 0; round < 6 && cur.n > 0 && !g_stop && !mem_exceeded_now(); round++) {
        size_t keep_bytes = cur.n * (size_t)sb->block_size;
        uint8_t *keep = keep_bytes <= MAP_KEEP_BYTES && mem_used_now() + keep_bytes < x->c->hard_mem ? (uint8_t *)safe_alloc(keep_bytes, false) : NULL;
        find_node_copies(x, &cur, keep);
        NodeCopy *order = (NodeCopy *)safe_alloc(cur.n * sizeof(*order), false);
        if (!order) { safe_free(keep, keep_bytes); break; }
        for (size_t k = 0; k < cur.n; k++) {
            uint32_t b = cur.v[k].best;
            order[k] = (NodeCopy){ b != NONE ? x->other[b].jb : UINT32_MAX, (uint32_t)k, b };
        }
        qsort(order, cur.n, sizeof(*order), cmp_node_copy);
        for (size_t i = 0; i < cur.n && !g_stop; i++) {
            const MapNode *m = &cur.v[order[i].node];
            const uint8_t *d = order[i].other == NONE ? NULL
                             : keep ? keep + (size_t)order[i].node * sb->block_size : other_block(x, &x->other[order[i].other]);
            if (!d && sb->has_csum && !m->indirect) {
                order[disk.n++] = (NodeCopy){ 0, order[i].node, NONE };   /* look on the disk, below */
            } else if (!d) {
                add_map_row(x, m->hist, m->logical, m->blk, 0, SRC_UNRESOLVED, 0);
            } else if (m->indirect) {
                map_pointers(x, &next, m->hist, d, sb->block_size / 4, m->level - 1, m->logical, SRC_INDIRECT_BLOCK);
            } else {
                map_extent_node(x, &next, m->hist, d, rd_le16(d + 2), m->level, sb->has_csum ? SRC_EXTENT_BLOCK : SRC_EXTENT_BLOCK_NOCSUM);
            }
        }
        if (disk.n > 0 && !g_stop) {
            disk.order = order;
            disk.cur = &cur;
            disk.next = &next;
            read_disk_nodes(x, &disk);
        }
        disk.n = 0;
        safe_free(keep, keep_bytes);
        safe_free(order, cur.n * sizeof(*order));
        MapNodes t = cur;
        cur = next;
        next = t;
        next.n = 0;
    }
    for (size_t k = 0; k < cur.n; k++) add_map_row(x, cur.v[k].hist, cur.v[k].logical, cur.v[k].blk, 0, SRC_UNRESOLVED, 0);
    safe_free(cur.v, cur.cap * sizeof(*cur.v));
    safe_free(next.v, next.cap * sizeof(*next.v));
}

static bool jscan_run(JScan *x, ScanCtx *c, Journal *j) {
    const Ext4Super *sb = &c->sb;
    memset(x, 0, sizeof(*x));
    x->c = c;
    x->j = j;
    x->emit_events = c->o->events.fp != NULL;
    x->want_maps = c->o->extents.fp != NULL;
    pv_init(&x->maps, sizeof(HistMap), 8);
    pv_init(&x->rows, sizeof(MapRow), 10);
    pv_init(&x->times, sizeof(TxTime), 8);
    pv_init(&x->owners, sizeof(DirOwner), 10);
    pv_init(&x->names, sizeof(JName), 10);
    pv_init(&x->hist, sizeof(HistInode), 8);
    pv_init(&x->events, sizeof(JEvent), 10);
    pv_init(&x->dirs, sizeof(DirVersion), 8);
    pv_init(&x->itab_crcs, sb->inodes_per_blk * 4, 4);
    pv_init(&x->live_names, sizeof(LiveName), 8);
    if (sb->has_csum) crc_unwinder_init(&x->unwind, sb->block_size - 12);
    for (uint32_t g = 0; g < sb->num_groups; g++) {
        uint64_t first64 = (uint64_t)g * sb->inodes_per_group + 1;
        if (first64 > sb->inodes_count) break;
        uint64_t rem = sb->inodes_count - first64 + 1;
        uint32_t span = rem < sb->inodes_per_group ? (uint32_t)rem : sb->inodes_per_group;
        uint32_t blks = (span + sb->inodes_per_blk - 1) / sb->inodes_per_blk;
        if (c->gd[g].inode_table && blks > 0) {
            jobs_add(&x->itables, c->gd[g].inode_table, blks, (uint32_t)first64, sb->inodes_per_blk, UINT32_MAX);
        }
    }
    jobs_sort(&x->itables);
    jobs_sort(&c->dir_jobs);
    for (size_t k = 0; k < c->itab.num_chunks; k++) {
        for (uint32_t i = 0; c->itab.chunks[k] && i < INO_CHUNK; i++) {
            const InodeSlot *s = &c->itab.chunks[k][i];
            if ((s->state & INO_PRESENT) && MODE_TYPE(s->mode) == MODE_DIR) {
                owner_add(x, (uint32_t)(k * INO_CHUNK) + i + 1, s->generation, s->ext_flags & W_FL_ENCRYPT);
            }
        }
    }
    collect_log(x);
    dbg_log("JBD2", "pass J1 complete: commits=%" PRIu64 ", logged_blocks=%zu, newest_tx=%u",
            x->commits, x->num_log, x->newest);
    compare_versions(x);
    dbg_log("JBD2", "pass J2 complete: owners=%zu, hist_inodes=%zu, names=%zu, events=%zu, dir_blks=%" PRIu64 ", itab_blks=%" PRIu64 ", unattributed=%" PRIu64,
            x->owners.len, x->hist.len, x->names.len, x->events.len, x->dir_blocks, x->inode_blocks, c->unattributed_blocks);
    if (j->end < j->len) {
        dbg_log("JBD2", "scanning fast-commit region: blocks [%u..%u)", j->end, j->len);
        read_fast_commits(x);
    }
    safe_free(x->log, x->cap_log * sizeof(*x->log));
    x->log = NULL;
    x->num_log = x->cap_log = 0;
    if (x->want_maps && x->maps.len > 0) {
        resolve_maps(x);
        dbg_log("JBD2", "block maps: files=%zu other_blocks=%zu rows=%zu", x->maps.len, x->num_other, x->rows.len);
    }
    safe_free(x->other, x->cap_other * sizeof(*x->other));
    x->other = NULL;
    x->num_other = x->cap_other = 0;
    map_free(&x->dir_map);
    map_free(&x->itab_map);
    pv_free(&x->itab_crcs);
    x->names_by_ino.n = x->names.len;
    x->names_by_ino.v = (TimeRef *)safe_alloc(x->names.len * sizeof(TimeRef), false);
    TimeRef *hist = (TimeRef *)safe_alloc(x->hist.len * sizeof(TimeRef), false);
    if (!x->names_by_ino.v || !hist) { safe_free(hist, x->hist.len * sizeof(TimeRef)); x->names_by_ino.n = 0; return false; }
    for (size_t i = 0; i < x->names.len; i++) {
        const JName *n = name_at(x, (uint32_t)i);
        x->names_by_ino.v[i] = (TimeRef){ ((uint64_t)n->child << 32) | n->first_tx, (uint32_t)i };
    }
    for (size_t i = 0; i < x->hist.len; i++) {
        const HistInode *h = (const HistInode *)pv_at(&x->hist, i);
        hist[i] = (TimeRef){ ((uint64_t)h->ino << 32) | h->first_tx, (uint32_t)i };
    }
    qsort(x->names_by_ino.v, x->names_by_ino.n, sizeof(TimeRef), cmp_time_ref);
    qsort(hist, x->hist.len, sizeof(TimeRef), cmp_time_ref);
    x->hist_by_ino = (TimeIndex){ hist, x->hist.len };
    match_live_names(x);
    return !mem_exceeded_now() && !g_stop;
}

static void jscan_free(JScan *x) {
    safe_free(x->names_by_ino.v, x->names.len * sizeof(TimeRef));
    safe_free(x->hist_by_ino.v, x->hist.len * sizeof(TimeRef));
    for (size_t i = 0; i < x->dirs.len; i++) u32_free(&((DirVersion *)pv_at(&x->dirs, i))->names);
    PVec *vecs[] = { &x->times, &x->owners, &x->names, &x->hist, &x->events, &x->dirs, &x->itab_crcs, &x->live_names, &x->maps, &x->rows };
    U64Map *maps[] = { &x->time_map, &x->owner_map, &x->owner_ino_map, &x->name_map, &x->hist_map, &x->dir_map, &x->itab_map, &x->live_map };
    for (size_t i = 0; i < sizeof(vecs) / sizeof(*vecs); i++) pv_free(vecs[i]);
    for (size_t i = 0; i < sizeof(maps) / sizeof(*maps); i++) map_free(maps[i]);
    safe_free(x->log, x->cap_log * sizeof(*x->log));
    safe_free(x->other, x->cap_other * sizeof(*x->other));
    jobs_free(&x->itables);
    arena_free(&x->arena);
    u32_free(&x->cur);
    u32_free(&x->removed);
}

/* ---------------- Output Rows ---------------- */
static void format_mode(uint16_t mode, char out[11]) {
    switch (MODE_TYPE(mode)) {
        case 0x4000: out[0] = 'd'; break;
        case 0x8000: out[0] = '-'; break;
        case 0xA000: out[0] = 'l'; break;
        case 0x2000: out[0] = 'c'; break;
        case 0x6000: out[0] = 'b'; break;
        case 0x1000: out[0] = 'p'; break;
        case 0xC000: out[0] = 's'; break;
        default:     out[0] = '?'; break;
    }
    for (int i = 0; i < 9; i++) out[1 + i] = (mode & (1U << (8 - i))) ? "rwxrwxrwx"[i] : '-';
    if (mode & 04000) out[3] = (out[3] == 'x') ? 's' : 'S';
    if (mode & 02000) out[6] = (out[6] == 'x') ? 's' : 'S';
    if (mode & 01000) out[9] = (out[9] == 'x') ? 't' : 'T';
    out[10] = '\0';
}

/* lsattr's letters in lsattr's order (e2fsprogs lib/e2p/pf.c), without e (extents) and I (hashed directory): those describe
 * the on-disk layout and are set on nearly every file */
static const struct { uint32_t fl; char ch; } k_iflag_letters[] = {
    { 0x00000001U, 's' }, { 0x00000002U, 'u' }, { 0x00000008U, 'S' }, { 0x00010000U, 'D' }, { 0x00000010U, 'i' },
    { 0x00000020U, 'a' }, { 0x00000040U, 'd' }, { 0x00000080U, 'A' }, { 0x00000004U, 'c' }, { 0x00000800U, 'E' },
    { 0x00004000U, 'j' }, { 0x00008000U, 't' }, { 0x00020000U, 'T' }, { 0x00800000U, 'C' }, { 0x02000000U, 'x' },
    { 0x40000000U, 'F' }, { 0x10000000U, 'N' }, { 0x20000000U, 'P' }, { 0x00100000U, 'V' }, { 0x00000400U, 'm' },
};

/* Writes one row for c->sdir + name. `s` is NULL if nothing is known about the inode at the time it had this name, `xa` is
 * NULL when the attributes read now may not be those it had then. */
static void emit_row(ScanCtx *c, const char *status, const char *suffix, uint32_t ino, const InodeSlot *s, const StrArena *syms,
                     const XattrView *xa, const char *name, size_t len) {
    static const InodeSlot unknown = { .symlink = UINT32_MAX };
    static const XattrView none = { "", "" };
    FastWriter *fw = &c->o->catalog;
    if (!s) s = &unknown;
    if (!xa || s == &unknown) xa = &none;
    const char *sym = arena_str(syms, s->symlink);
    size_t sym_len = strlen(sym), xa_len = strlen(xa->in_inode) + strlen(xa->in_block);
    char *p = fw_reserve(fw, c->smnt_len + c->sdir_len + 4 * (len + sym_len) + xa_len + 600), mode[11];
    if (!p) return;
    int64_t at, mt, ct, crt;
    uint32_t an, mn, cn, crn;
    decode_time(s->atime_lo, s->atime_extra, &at, &an);
    decode_time(s->mtime_lo, s->mtime_extra, &mt, &mn);
    decode_time(s->ctime_lo, s->ctime_extra, &ct, &cn);
    decode_time(s->crtime_lo, s->crtime_extra, &crt, &crn);
    format_mode(s->mode, mode);

    bool body = c->o->fmt == FMT_BODYFILE;
    if (body) {
        *p++ = '0'; *p++ = '|';
    } else {
        p = put_mem(p, c->smnt, c->smnt_len); *p++ = '\t';
        p = put_str(p, status); *p++ = '\t';
        p = put_u64(p, ino); *p++ = '\t';
        p = put_mem(p, mode, 10); *p++ = '\t';
        char *flags = p;
        for (size_t k = 0; k < sizeof(k_iflag_letters) / sizeof(k_iflag_letters[0]); k++) {
            if (s->iflags & k_iflag_letters[k].fl) *p++ = k_iflag_letters[k].ch;
        }
        if (p == flags) *p++ = '-';
        *p++ = '\t';
        p = put_u64(p, s->uid); *p++ = '\t';
        p = put_u64(p, s->gid); *p++ = '\t';
        p = put_u64(p, s->links); *p++ = '\t';
        p = put_u64(p, s->size); *p++ = '\t';
        p = put_time(p, at, an); *p++ = '\t';
        p = put_time(p, mt, mn); *p++ = '\t';
        p = put_time(p, ct, cn); *p++ = '\t';
        p = put_time(p, crt, crn); *p++ = '\t';
        p = put_u64(p, s->dtime); *p++ = '\t';
    }
    p = put_mem(p, c->sdir, c->sdir_len);
    if (name) {
        if (p[-1] != '/') *p++ = '/';
        p = put_sanitized(p, name, len, body);
    }
    if (body) {
        p = put_str(p, suffix); *p++ = '|';
        p = put_u64(p, ino); *p++ = '|';
        p = put_mem(p, mode, 10); *p++ = '|';
        p = put_u64(p, s->uid); *p++ = '|';
        p = put_u64(p, s->gid); *p++ = '|';
        p = put_u64(p, s->size); *p++ = '|';
        p = put_i64(p, at); *p++ = '|';
        p = put_i64(p, mt); *p++ = '|';
        p = put_i64(p, ct); *p++ = '|';
        p = put_i64(p, crt);
    } else {
        *p++ = '\t';
        p = put_sanitized(p, sym, sym_len, false);
        *p++ = '\t';
        p = put_u64(p, s->generation); *p++ = '\t';
        p = put_u64(p, s->blocks); *p++ = '\t';
        p = put_str(p, xa->in_inode);
        if (xa->in_inode[0] && xa->in_block[0]) *p++ = ';';
        p = put_str(p, xa->in_block);
    }
    *p++ = '\n';
    fw_commit(fw, p);
    fw->rows++;
}

static void emit_orphan(ScanCtx *c, uint32_t ino, const InodeSlot *s, const StrArena *syms, const XattrView *xa) {
    char name[32];
    const char *status = !(s->state & INO_ALLOCATED) ? "ORPHAN_DELETED" : (s->state & INO_RACED) ? "CREATED_DURING_SCAN" : "ORPHAN_ACTIVE";
    c->orphans++;
    emit_row(c, status, (s->state & INO_ALLOCATED) ? "" : " (deleted)", ino, s, syms, xa, name,
             (size_t)snprintf(name, sizeof(name), "OrphanFile-%u", ino));
}

/* The inode from memory or, if it did not fit there, from disk */
static const InodeSlot *inode_for_output(ScanCtx *c, uint32_t ino, InodeSlot *tmp, const StrArena **syms, XattrView *xa) {
    const InodeSlot *s = itab_get(&c->itab, ino);
    *syms = &c->syms;
    *xa = xattr_view(c, ino, s ? NULL : "");
    if (s) return s;
    const uint8_t *raw = read_raw_inode(c, ino);
    if (!raw) return NULL;
    memset(tmp, 0, sizeof(*tmp));
    arena_reset(&c->tmp_syms);
    unsigned alloc = bitmap_alloc(c, ino);
    if (c->gd[(ino - 1) / c->sb.inodes_per_group].bmp_idx == BMP_BAD) alloc = rd_le16(raw) != 0 && rd_le16(raw + 0x1A) > 0 ? ALLOC_USED : 0;
    XText t = { c->tmp_xattr, 0, sizeof(c->tmp_xattr) - 1, false };
    inode_xattrs(&c->sb, raw, c->o->all_xattrs, &t);
    xt_finish(&t);
    c->tmp_xattr[t.n] = '\0';
    xa->in_inode = c->tmp_xattr;
    uint64_t blk = decode_inode(&c->sb, raw, alloc, tmp, &c->tmp_syms);
    uint8_t *b = blk ? (uint8_t *)safe_alloc(c->sb.block_size, false) : NULL;
    if (b && read_blocks(&c->io, blk, 1, b, NULL) && !memchr(b, 0, (size_t)tmp->size)) {
        arena_reset(&c->tmp_syms);
        tmp->symlink = arena_push(&c->tmp_syms, b, (size_t)tmp->size);
    }
    safe_free(b, c->sb.block_size);
    *syms = &c->tmp_syms;
    return tmp;
}

static void emit_edges(ScanCtx *c) {
    EdgeIter it = { .c = c };
    const StrArena *names, *syms;
    uint32_t dir = 0;
    for (DirEdge *e; (e = edge_next(&it, &names)) != NULL && !c->o->catalog.err && !g_stop;) {
        InodeSlot tmp;
        XattrView xa;
        const InodeSlot *s = inode_for_output(c, e->child, &tmp, &syms, &xa);
        bool used = s ? (s->state & INO_ALLOCATED) != 0 : allocated_now(c, e->child, NULL);
        const char *status = used ? (s && (s->state & INO_ALLOC_MISMATCH)) ? "ACTIVE_ALLOC_MISMATCH" : "ACTIVE" : "DELETED_INODE", *suffix = "";
        if (e->deleted) {
            /* The inode number now belongs to a file that is still there. Whether it is the same one is unknown, so its
             * owner, size and times are not presented as those of the deleted name. */
            status = used ? "DELETED_SLACK_INODE_IN_USE" : "DELETED_SLACK";
            suffix = " (deleted)";
            if (used) s = NULL;
        }
        if (e->parent != dir) { build_live_path(c, e->parent); dir = e->parent; }
        emit_row(c, status, suffix, e->child, s, syms, &xa, arena_str(names, e->name), e->name_len);
    }
}

/* Names that only the journal still knows */
static void emit_journal_names(JScan *x) {
    ScanCtx *c = x->c;
    const StrArena *syms;
    uint32_t dir = NONE;
    for (uint32_t i = 0; i < x->names.len && !c->o->catalog.err && !g_stop; i++) {
        const JName *n = name_at(x, i);
        if (n->flags & JN_LIVE) continue;
        TxTime t;
        bool dated = tx_time(x, n->first_tx, &t);
        /* Created after the directories were read: not listed above, and not deleted either */
        if (c->live && !(n->flags & JN_GONE) &&
            (!dated || t.sec > c->list_end.tv_sec || (t.sec == c->list_end.tv_sec && (int64_t)t.nsec >= c->list_end.tv_nsec))) continue;

        InodeSlot tmp;
        XattrView xa;
        InodeSlot *slot = itab_get(&c->itab, n->child);
        const HistInode *h = occupant(x, n->child, n->last_tx);
        const InodeSlot *now = inode_for_output(c, n->child, &tmp, &syms, &xa), *s = now;
        bool used = now ? (now->state & INO_ALLOCATED) != 0 : allocated_now(c, n->child, NULL);
        const char *status = "DELETED_JBD2_RECOVERED", *suffix = " (deleted-jbd2)";
        if (h) {
            if (used) status = "DELETED_JBD2_INODE_REUSED";
            else if (slot && slot->generation == h->s.generation) slot->state |= INO_NAMED;
            s = (n->flags & JN_FAST) && !(n->flags & JN_PENDING) ? NULL : &h->s;   /* several files can share one fast-commit span */
            syms = &x->arena;
        } else if (used) {
            int64_t born = 0;
            uint32_t ns;
            if (now && (now->state & INO_HAS_CRTIME)) decode_time(now->crtime_lo, now->crtime_extra, &born, &ns);
            if (tx_time(x, n->last_tx, &t) && born > t.sec + 1) {
                status = "DELETED_JBD2_INODE_REUSED";
                s = NULL;
            } else if (slot ? (slot->state & INO_SEEN) != 0 : seen_bit(c, n->child)) {
                status = "FORMER_NAME_JBD2";
                suffix = " (former-name-jbd2)";
            } else {
                bool linked = now && now->links > 0;
                status = linked ? "ACTIVE_NAME_FROM_JBD2" : "UNLINKED_OPEN_JBD2";
                if (linked) suffix = "";
                if (slot) slot->state |= INO_NAMED;
                else if (c->seen) set_seen_bit(c, n->child);
            }
        } else if (slot) {
            slot->state |= INO_NAMED;
        } else if (c->seen) {
            set_seen_bit(c, n->child);
        }
        if (n->flags & JN_PENDING) { status = "PENDING_FAST_COMMIT"; suffix = ""; }
        if (n->dir != dir) { build_history_path(x, n->dir); dir = n->dir; }
        c->journal_names++;
        emit_row(c, status, suffix, n->child, s, syms, s == now ? &xa : NULL, arena_str(&x->arena, n->name), n->len);
    }
}

static void emit_orphans(ScanCtx *c) {
    c->path.depth = 0;
    path_join(c, "$OrphanFiles");
    for (size_t k = 0; k < c->itab.num_chunks && !c->o->catalog.err && !g_stop; k++) {
        for (uint32_t i = 0; c->itab.chunks[k] && i < INO_CHUNK; i++) {
            const InodeSlot *s = &c->itab.chunks[k][i];
            uint32_t ino = (uint32_t)(k * INO_CHUNK) + i + 1;
            if ((s->state & (INO_PRESENT | INO_SEEN | INO_NAMED)) == INO_PRESENT && !is_special_inode(&c->sb, ino, s->ext_flags)) {
                XattrView xa = xattr_view(c, ino, NULL);
                emit_orphan(c, ino, s, &c->syms, &xa);
            }
        }
    }
    if (c->not_kept > 0 && !mem_exceeded_now()) {
        uint64_t active = c->active, deleted = c->deleted;
        c->orphan_pass = true;
        scan_inode_tables(c);
        c->orphan_pass = false;
        c->active = active;
        c->deleted = deleted;
    }
}

/* Reserved inodes (below s_first_ino) that hold data. The root, the journal, the quota files, the orphan file and, with
 * resize_inode, inode 7 have a use; inode 1 lists bad blocks; the others stay empty. Data in any of them is missed by every
 * tool that lists files by name, which makes them a place to hide it. */
static void check_reserved_inodes(ScanCtx *c) {
    const Ext4Super *sb = &c->sb;
    uint32_t last = sb->first_ino < 256 ? sb->first_ino : 256;   /* a crafted s_first_ino does not make every inode "reserved" */
    for (uint32_t ino = 1; ino < last && ino <= sb->inodes_count && !g_stop; ino++) {
        if (ino == EXT4_ROOT_INO || ino == sb->journal_inum || ino == sb->orphan_file_inum || ino == sb->quota_inum[0] ||
            ino == sb->quota_inum[1] || ino == sb->quota_inum[2] || (ino == 7 && (sb->compat & EXT4_COMPAT_RESIZE_INODE))) continue;
        const uint8_t *raw = read_raw_inode(c, ino);
        if (raw && (inode_blocks(sb, raw) != 0 || inode_isize(sb, raw) != 0)) u32_push(&c->reserved_data, ino);
    }
}
static void emit_reserved(ScanCtx *c) {
    c->path.depth = 0;
    path_join(c, "$ReservedInodes");
    for (size_t i = 0; i < c->reserved_data.n && !c->o->catalog.err && !g_stop; i++) {
        uint32_t ino = c->reserved_data.v[i];
        const uint8_t *raw = read_raw_inode(c, ino);
        if (!raw) continue;
        InodeSlot s;
        char name[32];
        memset(&s, 0, sizeof(s));
        arena_reset(&c->tmp_syms);
        decode_inode(&c->sb, raw, bitmap_alloc(c, ino), &s, &c->tmp_syms);
        emit_row(c, "RESERVED_INODE_DATA", " (reserved)", ino, &s, &c->tmp_syms, NULL, name,
                 (size_t)snprintf(name, sizeof(name), "Inode-%u", ino));
    }
}

/* Directory splits leave copies of entries behind that are still in use, and the same name can be carved more than once */
static void drop_redundant_slack(ScanCtx *c) {
    if (c->carved == 0) return;
    U64Map slack = {0};
    const StrArena *names;
    for (int pass = 0; pass < 3; pass++) {
        EdgeIter it = { .c = c };
        for (DirEdge *e; (e = edge_next(&it, &names)) != NULL;) {
            if ((e->deleted != EDGE_LIVE) == (pass == 1)) continue;
            uint64_t key = hash_name(((uint64_t)e->parent << 32) | e->child, arena_str(names, e->name), e->name_len);
            uint32_t *v = pass == 0 ? map_put(&slack, key, NULL) : map_find(&slack, key);
            if (!v || pass == 0) continue;
            if (pass == 1) *v = 1;                       /* still listed */
            else if (*v != 0) e->deleted = EDGE_VOID;
            else *v = 1;                                 /* keep the first copy */
        }
    }
    map_free(&slack);
}

/* ---------------- Target Scanner ---------------- */
static double ms_since(double *t) {
    double now = now_sec(), d = now - *t;
    *t = now;
    return d;
}

static void scan_free(ScanCtx *c) {
    release_deferred(c);
    for (int i = 0; i < SET_WORKERS + MAX_THREADS; i++) { pv_free(&c->sets[i].edges); arena_free(&c->sets[i].names); }
    if (c->seen) {
        for (size_t i = 0; i < c->itab.num_chunks; i++) safe_free(c->seen[i], INO_CHUNK / 8);
        safe_free(c->seen, c->itab.num_chunks * sizeof(*c->seen));
    }
    itab_free(&c->itab);
    arena_free(&c->syms);
    arena_free(&c->tmp_syms);
    arena_free(&c->xattrs);
    map_free(&c->xa_text);
    map_free(&c->xa_inode);
    map_free(&c->xa_owner);
    map_free(&c->xa_block);
    pv_free(&c->ea_blocks);
    u32_free(&c->reserved_data);
    jobs_free(&c->sym_jobs);
    jobs_free(&c->dir_jobs);
    safe_free(c->rd.buf, (size_t)c->rd.cap * c->sb.block_size);
    safe_free(c->rd.ok, c->rd.cap);
    pv_free(&c->parents);
    map_free(&c->parent_map);
    pv_free(&c->snaps);
    map_free(&c->snap_map);
    map_free(&c->io.newer);
    pv_free(&c->io.copies);
    safe_free(c->bmps, c->bmps_bytes);
    safe_free(c->gd, (size_t)c->sb.num_groups * sizeof(*c->gd));
    path_free(&c->path);
    safe_free(c->sdir, c->sdir_cap);
    safe_free(c->smnt, 4 * c->mnt_len + 1);
    if (c->io.direct_fd >= 0) close(c->io.direct_fd);
    if (c->io.fd >= 0) close(c->io.fd);
    pthread_mutex_destroy(&c->io.st.lock);
    safe_free(c, sizeof(*c));
}

static int open_failed(const char *dev, int err) {
    if (err == EACCES || err == EPERM) {
        fprintf(stderr, "  [ERR][PERM] Access denied opening %s: %s (must run as root; check SELinux, AppArmor, or systemd DevicePolicy)\n",
                dev, strerror(err));
        return WEAVILE_EXIT_PERM;
    }
    fprintf(stderr, "  [ERR] Cannot open %s: %s\n", dev, strerror(err));
    return WEAVILE_EXIT_ERR;
}

static int load_super(ScanCtx *c) {
    uint8_t raw[1024] __attribute__((aligned(8)));
    size_t got = pread_full(c->io.fd, raw, sizeof(raw), 1024, &c->io.st);
    if (got != sizeof(raw)) {
        int err = errno;
        if (err == EACCES || err == EPERM) return open_failed(c->dev, err);
        fprintf(stderr, "  [ERR] %s is not a valid ext2/3/4 filesystem (superblock unreadable: %s)\n", c->dev, err ? strerror(err) : "too short");
        return WEAVILE_EXIT_ERR;
    }
    return parse_super(c, raw);
}

/* The superblock and the group descriptors can themselves have newer copies in the journal */
static int reload_after_replay(ScanCtx *c) {
    uint32_t bs = c->sb.block_size;
    uint8_t *b = (uint8_t *)safe_alloc(bs, false);
    if (!b) return WEAVILE_EXIT_MEM;
    safe_free(c->gd, (size_t)c->sb.num_groups * sizeof(*c->gd));
    c->gd = NULL;
    c->rd.cnt = 0;
    int rc = read_blocks(&c->io, bs == 1024 ? 1 : 0, 1, b, NULL) ? parse_super(c, b + (bs == 1024 ? 0 : 1024)) : WEAVILE_EXIT_ERR;
    safe_free(b, bs);
    if (rc == WEAVILE_EXIT_OK && c->sb.block_size != bs) rc = WEAVILE_EXIT_ERR;
    if (rc == WEAVILE_EXIT_OK && !load_gdt(c)) rc = WEAVILE_EXIT_MEM;
    return rc;
}

/* A string read from the disk: any byte, so bytes from 0x80 up are written as \u00XX to keep the line valid JSON */
static void json_bytes(FILE *f, const char *s) {
    fputc('"', f);
    for (; *s; s++) {
        unsigned char ch = (unsigned char)*s;
        if (ch == '"' || ch == '\\') fprintf(f, "\\%c", ch);
        else if (ch < 0x20U || ch >= 0x7FU) fprintf(f, "\\u%04x", ch);
        else fputc(ch, f);
    }
    fputc('"', f);
}
static void json_error(FILE *f, const char *key, uint64_t time, uint32_t ino, uint64_t blk, const char *func, uint32_t line) {
    fprintf(f, ",\"%s\":{\"time\":%" PRIu64 ",\"inode\":%u,\"block\":%" PRIu64 ",\"function\":", key, time, ino, blk);
    json_bytes(f, func);
    fprintf(f, ",\"line\":%u}", line);
}
static void format_date(char out[32], uint64_t t) {
    struct tm tm;
    time_t tt = (time_t)t;
    if (t == 0 || !gmtime_r(&tt, &tm) || strftime(out, 32, "%Y-%m-%dT%H:%M:%SZ", &tm) == 0) snprintf(out, 32, "never");
}

static void print_summary(ScanCtx *c, int rc, uint64_t journal_events, const char *timing) {
    const IoStats *st = &c->io.st;
    const FsHistory *h = &c->sb.history;
    double fs_mb = (double)c->sb.blocks_count * c->sb.block_size / MIB, rd_mb = (double)st->bytes_read / MIB;
    fprintf(stderr,
            "=== [weavile] %s (%s) ===\n"
            "  FS: %.1f MiB (%u groups, %" PRIu64 " INODE_UNINIT skipped, bs=%u, isize=%u)\n"
            "  Inodes: active=%" PRIu64 ", deleted=%" PRIu64 ", dirs=%" PRIu64 ", alloc_mismatch=%" PRIu64 " | live_race_fixed=%" PRIu64 ", torn_blks=%" PRIu64 "\n"
            "  Entries: edges=%" PRIu64 " (slack_carved=%" PRIu64 "), orphans=%" PRIu64 ", journal_names=%" PRIu64 ", emitted=%" PRIu64 "\n"
            "  I/O: read=%.2f MiB (%.3f%% of FS) in %" PRIu64 " pread() | Peak tracked RAM: %.2f MiB / %.1f MiB cap%s\n"
            "  Timing: %s\n",
            c->mnt, c->dev, fs_mb, c->sb.num_groups, c->o->full_tables ? 0 : c->uninit_groups, c->sb.block_size, c->sb.inode_size,
            c->active, c->deleted, c->dirs, c->alloc_mismatch, c->raced, st->torn_blocks, c->edges, c->carved, c->orphans, c->journal_names, c->o->catalog.rows,
            rd_mb, fs_mb > 0 ? rd_mb / fs_mb * 100.0 : 0.0, st->read_calls, (double)mem_peak_now() / MIB, (double)g_mem_limit / MIB,
            mem_exceeded_now() ? " [BUDGET_CAPPED]" : "", timing);
    if (c->sb.block_size) {
        char made[32], mounted[32], written[32], on[4 * sizeof(h->last_mounted)];
        format_date(made, h->mkfs_time);
        format_date(mounted, h->mount_time);
        format_date(written, h->write_time);
        char *o = on;                                    /* raw bytes from the disk: printable ASCII only on stderr */
        for (const char *q = h->last_mounted; *q; q++) {
            unsigned char ch = (unsigned char)*q;
            if (ch >= 0x20U && ch < 0x7FU && ch != '\\') { *o++ = (char)ch; continue; }
            o += snprintf(o, 5, "\\x%02x", ch);
        }
        *o = '\0';
        fprintf(stderr, "  History: created %s, last mounted %s on '%s', last written %s, %u mounts, %.1f GiB written, %u errors\n",
                made, mounted, on, written, h->mount_count, (double)h->kbytes_written / (1024.0 * 1024.0), h->error_count);
    }
    if (rc == WEAVILE_EXIT_MEM) fprintf(stderr, "  [WARN] The memory cap was reached: this listing is INCOMPLETE. Raise --max-mem-mb.\n");
    if (rc == WEAVILE_EXIT_PARTIAL) fprintf(stderr, "  [WARN] Part of the metadata could not be read or understood: this listing is INCOMPLETE.\n");

    fputs("WEAVILE_RESULT {\"mount\":", stderr);
    json_string(stderr, c->mnt);
    fputs(",\"device\":", stderr);
    json_string(stderr, c->dev);
    fprintf(stderr,
            ",\"exit\":%d,\"complete\":%s,\"live\":%s,\"journal\":\"%s\",\"replayed_tx\":%" PRIu64 ",\"rows\":%" PRIu64 ",\"journal_events\":%" PRIu64
            ",\"unreadable_blocks\":%" PRIu64 ",\"torn_dir_blocks\":%" PRIu64 ",\"bad_dir_trees\":%" PRIu64 ",\"lost_groups\":%" PRIu64
            ",\"unattributed_journal_blocks\":%" PRIu64 ",\"unsettled_dirs\":%" PRIu64 ",\"alloc_mismatch\":%" PRIu64 ",\"memory_capped\":%s"
            ",\"reserved_data\":%zu,\"block_map_files\":%" PRIu64 ",\"block_map_unresolved\":%" PRIu64,
            rc, rc == WEAVILE_EXIT_OK ? "true" : "false", c->live ? "true" : "false", c->journal, c->replayed_tx, c->o->catalog.rows, journal_events,
            st->unreadable_blocks, st->torn_blocks, st->bad_nodes, c->lost_groups, c->unattributed_blocks, c->unsettled, c->alloc_mismatch,
            mem_exceeded_now() ? "true" : "false", c->reserved_data.n, c->map_files, c->map_unresolved);
    if (c->sb.block_size) {
        const uint8_t *u = h->uuid;
        fprintf(stderr, ",\"filesystem\":{\"uuid\":\"%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x\",\"label\":",
                u[0], u[1], u[2], u[3], u[4], u[5], u[6], u[7], u[8], u[9], u[10], u[11], u[12], u[13], u[14], u[15]);
        json_bytes(stderr, h->label);
        fprintf(stderr, ",\"created\":%" PRIu64 ",\"last_mount\":%" PRIu64 ",\"last_write\":%" PRIu64 ",\"last_check\":%" PRIu64
                ",\"mount_count\":%u,\"last_mounted_on\":", h->mkfs_time, h->mount_time, h->write_time, h->check_time, h->mount_count);
        json_bytes(stderr, h->last_mounted);
        fprintf(stderr, ",\"kbytes_written\":%" PRIu64 ",\"cleanly_unmounted\":%s,\"errors_detected\":%s,\"error_count\":%u",
                h->kbytes_written, (h->state & 1U) ? "true" : "false", (h->state & 2U) ? "true" : "false", h->error_count);
        if (h->first_error_time)
            json_error(stderr, "first_error", h->first_error_time, h->first_error_ino, h->first_error_block, h->first_error_func, h->first_error_line);
        if (h->last_error_time)
            json_error(stderr, "last_error", h->last_error_time, h->last_error_ino, h->last_error_block, h->last_error_func, h->last_error_line);
        fputc('}', stderr);
    }
    fputs("}\n", stderr);
}

static void write_headers(ScanOpts *o) {
    static const char catalog[] = "mount\tstatus\tinode\tmode\tflags\tuid\tgid\tlinks\tsize\tatime\tmtime\tctime\tcrtime\tdtime\tpath\tsymlink_target"
                                  "\tgeneration\tblocks\txattrs\n";
    static const char events[] = "mount\ttx_seq\tcommit_ts\tevent\tinode\tmode\tsize\tdtime\tpath\n";
    static const char extents[] = "mount\tinode\tgeneration\tstatus\ttx_seq\tcommit_ts\tsize\tlogical_block\tphysical_block\tblocks\tunwritten"
                                  "\tsource\tblocks_in_use\tpath\n";
    char *p;
    if (o->fmt == FMT_TSV && !o->catalog_header && (p = fw_reserve(&o->catalog, sizeof(catalog)))) { fw_commit(&o->catalog, put_str(p, catalog)); o->catalog_header = true; }
    if (!o->events_header && (p = fw_reserve(&o->events, sizeof(events)))) { fw_commit(&o->events, put_str(p, events)); o->events_header = true; }
    if (!o->extents_header && (p = fw_reserve(&o->extents, sizeof(extents)))) { fw_commit(&o->extents, put_str(p, extents)); o->extents_header = true; }
}

/* Scans one filesystem. `want_dev` is the device number the mount table promises (0 = do not check). */
static int scan_target(const char *dev, const char *mnt, bool live, dev_t want_dev, ScanOpts *o) {
    double t = now_sec(), t_start = t, t_sync = 0, t_p0, t_p1, t_p2, t_fix = 0, t_jbd2;
    mem_reset_target();
    dbg_log("TARGET", "starting scan: mount=%s device=%s live=%s", mnt, dev, live ? "true" : "false");
    if (live && o->sync_timeout > 0) {
        dbg_log("TARGET", "running bounded syncfs(%s, timeout=%ds)", mnt, o->sync_timeout);
        t_sync = bounded_syncfs(mnt, o->sync_timeout);
        dbg_log("TARGET", "syncfs finished in %.4fs", t_sync);
    }
    ms_since(&t);

    ScanCtx *c = (ScanCtx *)safe_alloc(sizeof(*c), true);
    if (!c) return WEAVILE_EXIT_MEM;
    c->o = o;
    c->dev = dev;
    c->mnt = mnt;
    c->mnt_len = strlen(mnt);
    c->live = live;
    c->journal = "not read";
    c->escape_pipe = o->fmt == FMT_BODYFILE;
    c->num_sets = SET_WORKERS + o->threads;
    c->io.fd = c->io.direct_fd = -1;
    c->io.st.max_bytes_per_sec = o->max_bytes_per_sec;
    pthread_mutex_init(&c->io.st.lock, NULL);
    pv_init(&c->io.copies, sizeof(uint64_t), 9);
    pv_init(&c->parents, sizeof(ParentRec), 8);
    pv_init(&c->snaps, sizeof(DirSnap), 9);
    pv_init(&c->ea_blocks, sizeof(EaBlock), 10);
    for (int i = 0; i < SET_WORKERS + MAX_THREADS; i++) pv_init(&c->sets[i].edges, sizeof(DirEdge), 12);
    clock_gettime(CLOCK_REALTIME, &c->wall_start);

    uint64_t rows_before = o->catalog.rows;
    int rc;
    struct stat st;
    Journal j = { .fd = -1, .direct_fd = -1 };
    JScan *x = NULL;
    char timing[256] = "aborted";

    c->io.fd = open(dev, O_RDONLY | O_CLOEXEC);
    if (c->io.fd < 0) { rc = open_failed(dev, errno); goto out; }
    if (fstat(c->io.fd, &st) != 0 || (want_dev != 0 && (!S_ISBLK(st.st_mode) || st.st_rdev != want_dev))) {
        fprintf(stderr, "  [ERR] %s is not the device that is mounted on %s; refusing to list another filesystem\n", dev, mnt);
        rc = WEAVILE_EXIT_ERR;
        goto out;
    }
    if (S_ISBLK(st.st_mode)) {
        int dfd = open(dev, O_RDONLY | O_DIRECT | O_CLOEXEC);
        struct stat dst;
        int ssz = 0;
        if (dfd >= 0) {
            if (fstat(dfd, &dst) == 0 && dst.st_rdev == st.st_rdev && ioctl(dfd, BLKSSZGET, &ssz) == 0 && ssz > 0) {
                c->io.direct_fd = dfd;
                c->io.sector_size = (uint32_t)ssz;
            } else {
                close(dfd);
            }
        }
    }
    if (o->max_bytes_per_sec > 0) posix_fadvise(c->io.fd, 0, 0, POSIX_FADV_RANDOM);   /* no read-ahead behind the throttle's back */
    if ((rc = load_super(c)) != WEAVILE_EXIT_OK) goto out;
    dbg_log("PASS0", "superblock: bs=%u isize=%u dsize=%u blocks=%" PRIu64 " inodes=%u groups=%u ipg=%u journal_ino=%u csum=%s 64bit=%s meta_bg=%s compat=0x%x incompat=0x%x ro_compat=0x%x",
            c->sb.block_size, c->sb.inode_size, c->sb.desc_size, c->sb.blocks_count, c->sb.inodes_count,
            c->sb.num_groups, c->sb.inodes_per_group, c->sb.journal_inum,
            c->sb.has_csum ? "yes" : "no", (c->sb.incompat & EXT4_INCOMPAT_64BIT) ? "yes" : "no",
            (c->sb.incompat & EXT4_INCOMPAT_META_BG) ? "yes" : "no", c->sb.compat, c->sb.incompat, c->sb.ro_compat);

    uint64_t run = g_mem_limit / 32 < MAX_RUN_BYTES ? g_mem_limit / 32 : MAX_RUN_BYTES;
    c->run_blks = run > c->sb.block_size ? (uint32_t)(run / c->sb.block_size) : 1;
    c->ahead_bytes = o->max_bytes_per_sec > 0 ? 0 : g_mem_limit / 4 < 64 * MIB ? g_mem_limit / 4 : 64 * MIB;
    c->soft_mem = g_mem_limit / 100 * 55;
    c->hard_mem = g_mem_limit / 100 * 90;
    c->dir_blocks_left = c->sb.blocks_count;
    rc = WEAVILE_EXIT_MEM;
    c->smnt = (char *)safe_alloc(4 * c->mnt_len + 1, false);
    if (!c->smnt || !path_init(&c->path) || !load_gdt(c)) goto out;
    c->smnt_len = (size_t)(put_sanitized(c->smnt, mnt, c->mnt_len, false) - c->smnt);
    dbg_log("PASS0", "GDT loaded: groups=%u uninit=%" PRIu64 " lost=%" PRIu64 " | run=%u blks ahead=%.1f MiB soft=%.1f MiB hard=%.1f MiB",
            c->sb.num_groups, c->uninit_groups, c->lost_groups, c->run_blks,
            (double)c->ahead_bytes / MIB, (double)c->soft_mem / MIB, (double)c->hard_mem / MIB);

    /* A filesystem that is not mounted read-write is only up to date once its journal has been replayed. On a live one the
     * kernel keeps the newest metadata in the page cache that buffered reads go through. */
    bool dirty = !live && (c->sb.incompat & EXT4_INCOMPAT_RECOVER), have_journal = false;
    if (o->do_jbd2 || dirty) {
        const char *problem = journal_open(c, &j);
        have_journal = problem == NULL;
        c->journal = problem ? problem : "clean";
        if (have_journal) {
            dbg_log("PASS0", "journal opened (%s): total=%u len=%u ring=[%u..%u) fc=%u blks seq=%u start=%u csum=%s wide=%s",
                    j.fd == j.direct_fd ? "O_DIRECT" : "buffered", j.total, j.len, j.first, j.end,
                    j.len - j.end, j.seq, j.start, j.v3 ? "v3" : j.v2 ? "v2" : "none", j.wide ? "yes" : "no");
        } else {
            dbg_log("PASS0", "journal unavailable: %s", c->journal);
        }
        if (dirty && have_journal && j.start != 0) {
            dbg_log("PASS0", "offline dirty journal detected; replaying in memory from block %u (seq %u)", j.start, j.seq);
            journal_replay(c, &j);
            c->journal = "replayed";
            dbg_log("PASS0", "in-memory replay complete: replayed_tx=%" PRIu64 " overlay_blocks=%zu",
                    c->replayed_tx, c->io.newer.len);
            fprintf(stderr, "  [WARN] %s was not cleanly unmounted: replayed %" PRIu64 " journal transaction(s) in memory (the device is not modified)\n",
                    dev, c->replayed_tx);
            if (c->io.newer.len > 0 && (rc = reload_after_replay(c)) != WEAVILE_EXIT_OK) goto out;
            const uint8_t *fc = j.end < j.len ? journal_block(&j, j.end) : NULL;
            if (fc && rd_le16(fc) == EXT4_FC_TAG_HEAD && rd_le32(fc + 8) == j.seq + (uint32_t)c->replayed_tx) {
                fprintf(stderr, "  [WARN] The journal also has fast commits, which are not replayed: their files are listed as PENDING_FAST_COMMIT\n");
                c->journal_incomplete = true;
            }
        } else if (dirty) {
            fprintf(stderr, "  [WARN] %s was not cleanly unmounted and its journal is %s: recent changes are missing\n", dev, c->journal);
            if (!have_journal) c->journal_incomplete = true;
        } else if (live && have_journal) {
            c->journal = "live";
        }
    }
    t_p0 = ms_since(&t);

    if (!itab_init(&c->itab, c->sb.inodes_count) || !load_bitmaps(c)) { rc = WEAVILE_EXIT_MEM; goto out; }
    scan_inode_tables(c);
    if (c->not_kept > 0) {
        c->seen = (uint8_t **)safe_alloc(c->itab.num_chunks * sizeof(*c->seen), true);
        fprintf(stderr, "  [INFO] %" PRIu64 " inodes do not fit into the memory cap and will be read again while writing\n", c->not_kept);
    }
    if (c->sym_jobs.n > 0) dbg_log("PASS1", "sweeping %zu slow-symlink block(s)", c->sym_jobs.n);
    sweep_blocks(c, &c->sym_jobs, symlink_job, NULL);
    check_reserved_inodes(c);
    t_p1 = ms_since(&t);
    dbg_log("PASS1", "done in %.4fs: active=%" PRIu64 " deleted=%" PRIu64 " dirs=%" PRIu64 " spilled=%" PRIu64 " dir_jobs=%zu ram=%.2f MiB",
            t_p1, c->active, c->deleted, c->dirs, c->not_kept, c->dir_jobs.n, (double)mem_used_now() / MIB);

    scan_directories(c);
    t_p2 = ms_since(&t);
    {
        uint64_t raw_edges = 0, raw_carved = 0;
        for (int i = 0; i < c->num_sets; i++) { raw_edges += c->sets[i].edges.len; raw_carved += c->sets[i].carved; }
        dbg_log("PASS2", "done in %.4fs: raw_edges=%" PRIu64 " slack_carved=%" PRIu64 " torn_blks=%" PRIu64 " ram=%.2f MiB",
                t_p2, raw_edges, raw_carved, c->io.st.torn_blocks, (double)mem_used_now() / MIB);
    }
    if (live) {
        settle_live(c, t_p1 + t_p2);
        if (c->sym_jobs.n > 0) sweep_blocks(c, &c->sym_jobs, symlink_job, NULL);
    }
    follow_unlisted(c);
    clock_gettime(CLOCK_REALTIME, &c->list_end);
    mark_named_inodes(c);
    for (int i = 0; i < c->num_sets; i++) c->carved += c->sets[i].carved;
    if (live) {
        verify_orphans(c);
        t_fix = ms_since(&t);
        dbg_log("PASS2.5", "live consistency done in %.4fs: raced=%" PRIu64 " unsettled=%" PRIu64 " parents=%zu",
                t_fix, c->raced, c->unsettled, c->parents.len);
    } else {
        dbg_log("PASS2.5", "named inodes marked: edges=%" PRIu64 " parents=%zu", c->edges, c->parents.len);
    }
    release_deferred(c);
    load_xattr_blocks(c);

    /* With an incomplete listing, names would look deleted that are not */
    if (o->do_jbd2 && have_journal && !g_stop) {
        if (mem_exceeded_now()) {
            c->journal = "skipped: over the memory cap";
            dbg_log("JBD2", "skipped: memory cap already exceeded");
        } else if ((x = (JScan *)safe_alloc(sizeof(*x), false)) != NULL) {
            dbg_log("JBD2", "starting journal analysis (emit_events=%s)", o->events.fp ? "true" : "false");
            if (!jscan_run(x, c, &j)) c->journal_incomplete = true;
            c->escape_pipe = false;
            if (!g_stop && o->events.fp) {
                write_events(x);
                dbg_log("JBD2", "wrote %" PRIu64 " chronological journal event rows", x->event_rows);
            }
            if (!g_stop && o->extents.fp) {
                write_extents(x);
                dbg_log("JBD2", "wrote %" PRIu64 " block map rows for %" PRIu64 " deleted files", c->map_rows, c->map_files);
            }
            c->escape_pipe = o->fmt == FMT_BODYFILE;
        }
    }
    t_jbd2 = ms_since(&t);

    if (o->catalog.fp) {
        dbg_log("PASS3", "reconstructing paths and streaming %s catalog",
                o->fmt == FMT_BODYFILE ? "bodyfile" : "tsv");
        InodeSlot tmp;
        XattrView xa;
        const StrArena *syms;
        drop_redundant_slack(c);
        build_live_path(c, EXT4_ROOT_INO);
        const InodeSlot *root = inode_for_output(c, EXT4_ROOT_INO, &tmp, &syms, &xa);
        emit_row(c, "ACTIVE", "", EXT4_ROOT_INO, root, syms, &xa, NULL, 0);
        emit_edges(c);
        if (x && x->names_by_ino.v) emit_journal_names(x);
        emit_orphans(c);
        emit_reserved(c);
        fw_flush(&o->catalog);
        dbg_log("PASS3", "catalog flushed: emitted=%" PRIu64 " journal_names=%" PRIu64 " orphans=%" PRIu64 " peak_ram=%.2f MiB",
                o->catalog.rows - rows_before, c->journal_names, c->orphans, (double)mem_peak_now() / MIB);
    }
    if (j.damaged) c->journal_incomplete = true;

    const IoStats *io = &c->io.st;
    rc = g_stop ? WEAVILE_EXIT_INTR : mem_exceeded_now() ? WEAVILE_EXIT_MEM :
         io->unreadable_blocks || io->torn_blocks || io->bad_nodes || c->lost_groups || c->journal_incomplete ? WEAVILE_EXIT_PARTIAL : WEAVILE_EXIT_OK;
    snprintf(timing, sizeof(timing), "total=%.4fs (syncfs=%.4fs, p0=%.4fs, p1=%.4fs, p2=%.4fs, live=%.4fs, jbd2=%.4fs, out=%.4fs)",
             now_sec() - t_start, t_sync, t_p0, t_p1, t_p2, t_fix, t_jbd2, ms_since(&t));
    if (x) {
        fprintf(stderr, "  [JBD2] %.1f MiB (%s): %" PRIu64 " commits, %" PRIu64 " directory and %" PRIu64 " inode table block versions, %zu names, "
                "%" PRIu64 " blocks of unknown directories, %" PRIu64 " events\n",
                (double)j.len * j.bs / MIB, j.fd == j.direct_fd ? "O_DIRECT" : "buffered", x->commits, x->dir_blocks, x->inode_blocks, x->names.len,
                c->unattributed_blocks, x->event_rows);
        if (o->extents.fp) {
            fprintf(stderr, "  [MAPS] %" PRIu64 " deleted files with a block map: %" PRIu64 " runs, %" PRIu64 " tree blocks not found in the journal\n",
                    c->map_files, c->map_rows - c->map_unresolved, c->map_unresolved);
        }
    }
    if (c->reserved_data.n) {
        fprintf(stderr, "  [WARN] %zu reserved inode(s) hold data, listed as RESERVED_INODE_DATA under $ReservedInodes (inode %u%s). "
                "Inode 1 lists bad blocks; the others should be empty\n",
                c->reserved_data.n, c->reserved_data.v[0], c->reserved_data.n > 1 ? ", ..." : "");
    }
out:
    if (o->catalog.err || o->events.err || o->extents.err) rc = WEAVILE_EXIT_ERR;
    if (rc == WEAVILE_EXIT_MEM && timing[0] == 'a') fprintf(stderr, "  [ERR][MEM] The memory cap is too small to even start on %s\n", dev);
    o->catalog.rows -= rows_before;
    print_summary(c, rc, x ? x->event_rows : 0, timing);
    o->catalog.rows += rows_before;
    if (x) { jscan_free(x); safe_free(x, sizeof(*x)); }
    journal_close(&j);
    scan_free(c);
    return rc;
}

/* ---------------- Mount Discovery ---------------- */
typedef struct { char *mnt, *dev; dev_t devno; bool rw; } MountEntry;

static void unescape_mount_path(char *s) {
    char *w = s;
    for (; *s; s++) {
        if (s[0] == '\\' && s[1] >= '0' && s[1] <= '3' && s[2] >= '0' && s[2] <= '7' && s[3] >= '0' && s[3] <= '7') {
            *w++ = (char)(((s[1] - '0') << 6) | ((s[2] - '0') << 3) | (s[3] - '0'));
            s += 3;
        } else {
            *w++ = *s;
        }
    }
    *w = '\0';
}

static bool is_block_dev(const char *path, dev_t devno) {
    struct stat st;
    return stat(path, &st) == 0 && S_ISBLK(st.st_mode) && st.st_rdev == devno;
}

/* The mount source can be stale or a symbolic name ("/dev/root"): use a device node only if its number is right */
static char *device_path(const char *source, dev_t devno) {
    char p[300], line[256];
    if (is_block_dev(source, devno)) return strdup(source);
    snprintf(p, sizeof(p), "/dev/block/%u:%u", major(devno), minor(devno));
    if (is_block_dev(p, devno)) return strdup(p);
    snprintf(p, sizeof(p), "/sys/dev/block/%u:%u/uevent", major(devno), minor(devno));
    FILE *f = fopen(p, "re");
    char *found = NULL;
    while (f && !found && fgets(line, sizeof(line), f)) {
        if (strncmp(line, "DEVNAME=", 8) != 0) continue;
        line[strcspn(line, "\n")] = '\0';
        snprintf(p, sizeof(p), "/dev/%s", line + 8);
        if (is_block_dev(p, devno)) found = strdup(p);
    }
    if (f) fclose(f);
    return found ? found : strdup(source);       /* scan_target() checks the number again and refuses */
}

/* Mounted ext2/3/4 filesystems, without bind mounts of subdirectories */
static size_t discover_mounts(MountEntry **out) {
    FILE *f = fopen("/proc/self/mountinfo", "re");
    size_t n = 0, cap = 0, line_cap = 0;
    char *line = NULL;
    *out = NULL;
    while (f && getline(&line, &line_cap, f) > 0) {
        char *sep = strstr(line, " - "), *save = NULL, *fld[6], *right[3];
        if (!sep) continue;
        *sep = '\0';
        int k = 0;
        unsigned maj, min;
        for (char *p = strtok_r(line, " ", &save); p && k < 6; p = strtok_r(NULL, " ", &save)) fld[k++] = p;
        if (k < 6 || strcmp(fld[3], "/") != 0 || sscanf(fld[2], "%u:%u", &maj, &min) != 2) continue;
        k = 0;
        save = NULL;
        for (char *p = strtok_r(sep + 3, " \n", &save); p && k < 3; p = strtok_r(NULL, " \n", &save)) right[k++] = p;
        if (k < 3 || (strcmp(right[0], "ext4") != 0 && strcmp(right[0], "ext3") != 0 && strcmp(right[0], "ext2") != 0)) continue;
        if (n == cap) {
            cap = cap ? cap * 2 : 16;
            MountEntry *nv = (MountEntry *)realloc(*out, cap * sizeof(*nv));
            if (!nv) break;
            *out = nv;
        }
        unescape_mount_path(fld[4]);
        unescape_mount_path(right[1]);
        MountEntry *m = &(*out)[n];
        m->devno = makedev(maj, min);
        m->rw = strncmp(right[2], "rw", 2) == 0 && (right[2][2] == '\0' || right[2][2] == ',');
        m->mnt = strdup(fld[4]);
        m->dev = device_path(right[1], m->devno);
        if (!m->mnt || !m->dev) break;
        n++;
    }
    free(line);
    if (f) fclose(f);
    return n;
}

/* ---------------- Command Line ---------------- */
/* ---------------- Is the Device Mounted Elsewhere? ----------------
 * A filesystem the kernel has mounted, in this mount namespace or another (a container, a service with a private namespace),
 * must be read as a live one: its newest metadata is in the page cache, and its journal must never be replayed over it.
 * /proc/self/mountinfo only shows this namespace, so the kernel is asked: sysfs lists every mounted ext4 filesystem (ext2 and
 * ext3 too, through the ext4 driver) and the holders of every device, and a mounted device refuses exclusive opens. */
static bool kdev_mounted(const char *name, int depth) {
    char path[PATH_MAX];
    struct stat st;
    if (snprintf(path, sizeof(path), "/sys/fs/ext4/%s", name) < (int)sizeof(path) && stat(path, &st) == 0) return true;
    bool held = false, mounted = false;
    DIR *d = snprintf(path, sizeof(path), "/sys/class/block/%s/holders", name) < (int)sizeof(path) ? opendir(path) : NULL;
    for (struct dirent *e; d && !mounted && (e = readdir(d)) != NULL;) {
        if (e->d_name[0] == '.') continue;
        held = true;                                     /* device-mapper, md, ...: mounted if one of them is */
        mounted = depth < 8 && kdev_mounted(e->d_name, depth + 1);
    }
    if (d) closedir(d);
    if (held) return mounted;
    if (snprintf(path, sizeof(path), "/dev/%s", name) >= (int)sizeof(path)) return false;
    int fd = open(path, O_RDONLY | O_EXCL | O_CLOEXEC | O_NONBLOCK);   /* as e2fsprogs' ismounted.c does */
    if (fd >= 0) { close(fd); return false; }
    return errno == EBUSY;
}

/* `st`: the --device target. An image is in use when a loop device backed by it is. */
static bool device_mounted(const struct stat *st) {
    char path[PATH_MAX], target[PATH_MAX];
    if (S_ISBLK(st->st_mode)) {
        snprintf(path, sizeof(path), "/sys/dev/block/%u:%u", major(st->st_rdev), minor(st->st_rdev));
        ssize_t n = readlink(path, target, sizeof(target) - 1);
        if (n <= 0) return false;
        target[n] = '\0';
        const char *base = strrchr(target, '/');
        return kdev_mounted(base ? base + 1 : target, 0);
    }
    if (!S_ISREG(st->st_mode)) return false;
    bool busy = false;
    DIR *d = opendir("/sys/block");
    for (struct dirent *e; d && !busy && (e = readdir(d)) != NULL;) {
        if (strncmp(e->d_name, "loop", 4) != 0 || snprintf(path, sizeof(path), "/sys/block/%s/loop/backing_file", e->d_name) >= (int)sizeof(path)) continue;
        FILE *f = fopen(path, "re");
        struct stat bst;
        bool same = false;
        if (!f) continue;                                /* not attached */
        if (fgets(target, sizeof(target), f)) {
            target[strcspn(target, "\n")] = '\0';
            same = stat(target, &bst) == 0 && bst.st_dev == st->st_dev && bst.st_ino == st->st_ino;
        }
        fclose(f);
        busy = same && kdev_mounted(e->d_name, 0);
    }
    if (d) closedir(d);
    return busy;
}

static void usage(const char *prog) {
    fprintf(stderr,
            "weavile - Host-Safe 1-Shot Live Linux Ext2/3/4 Forensic Triage Tool\n\n"
            "Usage:\n"
            "  %s --all [options]                 Auto-discover & scan ALL mounted ext2/3/4 filesystems\n"
            "  %s --mount <path> [options]        Scan specific live mount point\n"
            "  %s --device <dev/img> [options]    Scan raw block device or image directly\n\n"
            "Host-Safety Options:\n"
            "  --max-mem-mb N                     Hard RAM cap in MiB (default: min(512, 25%% MemAvailable, 50%% cgroup limit))\n"
            "  --max-mbps N                       Throttle disk read bandwidth in MiB/s (default: 0=unlimited)\n"
            "  --sync                             Call syncfs() first. Writes the host's dirty data; waits 3 seconds at most\n"
            "  --sync-timeout N                   Like --sync, waiting N seconds at most (0 = no syncfs, the default)\n"
            "  --no-nice                          Do not lower CPU/IO priority (default: nice 19 + IOPRIO IDLE)\n"
            "Scan Options:\n"
            "  --active-only                      Bitmap-guided live inventory only (skip deleted/JBD2)\n"
            "  --no-jbd2                          Do not mine the journal for deleted names\n"
            "  --full-tables                      Also read inode table areas marked unused (deleted inodes after e2fsck)\n"
            "  --xattrs                           List every extended attribute (default: security.capability only)\n"
            "  --threads N                        Parallel readers for directory blocks, 1-16 (default: 1)\n"
            "  --format tsv|bodyfile|none         Catalog output format (default: tsv)\n"
            "  -o <file|->                        Catalog output file or '-' for stdout (default: stdout)\n"
            "  --events-out <file>                Write the chronological JBD2 journal event log to a file\n"
            "  --extents-out <file>               Write where deleted files' data was, from the journal (block maps)\n"
            "  --debug                            Print live step-by-step triage progress to stderr\n\n"
            "Exit codes: 0 complete, 1 error, 2 memory cap reached, 3 access denied, 4 interrupted, 5 incomplete (unreadable metadata)\n",
            prog, prog, prog);
}

static bool parse_number(const char *s, uint64_t max, uint64_t *out) {
    char *end;
    errno = 0;
    unsigned long long v = strtoull(s, &end, 10);
    if (*s < '0' || *s > '9' || *end != '\0' || errno != 0 || v > max) {
        fprintf(stderr, "[ERR] Invalid number: %s\n", s);
        return false;
    }
    *out = v;
    return true;
}

/* Which of two results matters more to the caller? */
static int worse(int a, int b) {
    static const int rank[] = { 0, 4, 5, 3, 6, 1 };   /* by exit code: OK < PARTIAL < PERM < ERR < MEM < INTR */
    return rank[b] > rank[a] ? b : a;
}

static bool open_output(FastWriter *fw, const char *path) {
    bool is_stdout = strcmp(path, "-") == 0;
    FILE *f = is_stdout ? stdout : fopen(path, "wbe");
    if (!f) { fprintf(stderr, "[ERR] Cannot create %s: %s\n", path, strerror(errno)); return false; }
    if (!fw_open(fw, f, !is_stdout)) {
        if (!is_stdout) fclose(f);
        fprintf(stderr, "[ERR][MEM] No memory for the output buffer\n");
        return false;
    }
    return true;
}

int main(int argc, char **argv) {
    struct sigaction sa = { .sa_handler = on_signal };
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGHUP, &sa, NULL);
    signal(SIGPIPE, SIG_IGN);

    g_start_sec = now_sec();
    g_debug = false;
    bool all = false, be_nice = true;
    uint64_t mem_mb = 0, v = 0;
    const char *mount = NULL, *dev = NULL, *catalog_path = "-", *events_path = NULL, *extents_path = NULL;
    ScanOpts o = { .forensic = true, .do_jbd2 = true, .threads = 1, .fmt = FMT_TSV };

    for (int i = 1; i < argc; i++) {
        const char *a = argv[i], *arg = i + 1 < argc ? argv[i + 1] : NULL;
        bool ok = true, takes_arg = true;
        if (arg && strcmp(a, "--mount") == 0) mount = arg;
        else if (arg && strcmp(a, "--device") == 0) dev = arg;
        else if (arg && strcmp(a, "-o") == 0) catalog_path = arg;
        else if (arg && strcmp(a, "--events-out") == 0) events_path = arg;
        else if (arg && strcmp(a, "--extents-out") == 0) extents_path = arg;
        else if (arg && strcmp(a, "--max-mem-mb") == 0) ok = parse_number(arg, 1U << 24, &mem_mb);
        else if (arg && strcmp(a, "--max-mbps") == 0) { ok = parse_number(arg, 1U << 24, &v); o.max_bytes_per_sec = v * MIB; }
        else if (arg && strcmp(a, "--sync-timeout") == 0) { ok = parse_number(arg, 86400, &v); o.sync_timeout = (int)v; }
        else if (arg && strcmp(a, "--threads") == 0) {
            ok = parse_number(arg, INT_MAX, &v);
            o.threads = v < 1 ? 1 : v > MAX_THREADS ? MAX_THREADS : (int)v;
        } else if (arg && strcmp(a, "--format") == 0) {
            if (strcmp(arg, "tsv") == 0) o.fmt = FMT_TSV;
            else if (strcmp(arg, "bodyfile") == 0) o.fmt = FMT_BODYFILE;
            else if (strcmp(arg, "none") == 0) o.fmt = FMT_NONE;
            else { fprintf(stderr, "[ERR] Unknown format: %s\n", arg); ok = false; }
        } else {
            takes_arg = false;
            if (strcmp(a, "--all") == 0) all = true;
            else if (strcmp(a, "--active-only") == 0) o.forensic = o.do_jbd2 = false;
            else if (strcmp(a, "--no-jbd2") == 0) o.do_jbd2 = false;
            else if (strcmp(a, "--full-tables") == 0) o.full_tables = true;
            else if (strcmp(a, "--xattrs") == 0) o.all_xattrs = true;
            else if (strcmp(a, "--sync") == 0) o.sync_timeout = o.sync_timeout > 0 ? o.sync_timeout : 3;
            else if (strcmp(a, "--no-sync") == 0) o.sync_timeout = 0;
            else if (strcmp(a, "--no-nice") == 0) be_nice = false;
            else if (strcmp(a, "--debug") == 0) g_debug = true;
            else ok = false;
        }
        if (!ok) { usage(argv[0]); return WEAVILE_EXIT_ERR; }
        if (takes_arg) i++;
    }
    if (!all && !mount && !dev) { usage(argv[0]); return WEAVILE_EXIT_ERR; }
    if (!o.forensic && events_path) { fprintf(stderr, "[ERR] --events-out needs the journal, which --active-only skips\n"); return WEAVILE_EXIT_ERR; }
    if (extents_path && (!o.forensic || !o.do_jbd2)) {
        fprintf(stderr, "[ERR] --extents-out needs the journal, which --active-only and --no-jbd2 skip\n");
        return WEAVILE_EXIT_ERR;
    }
    int to_stdout = (o.fmt != FMT_NONE && strcmp(catalog_path, "-") == 0) + (events_path && strcmp(events_path, "-") == 0) +
                    (extents_path && strcmp(extents_path, "-") == 0);
    if (to_stdout > 1) {
        fprintf(stderr, "[ERR] Cannot write more than one of the catalog (-o), --events-out and --extents-out to stdout\n");
        return WEAVILE_EXIT_ERR;
    }

    init_crc32c_tables();
    struct timespec now;
    clock_gettime(CLOCK_REALTIME, &now);
    g_hash_seed = mix64((uint64_t)now.tv_nsec ^ ((uint64_t)now.tv_sec << 30) ^ ((uint64_t)getpid() << 20) ^ (uint64_t)(uintptr_t)&now);
    g_mem_limit = detect_safe_mem_limit_bytes(mem_mb);
    dbg_log("INIT", "weavile starting (pid=%d, mode=%s, forensic=%s, jbd2=%s, full_tables=%s, threads=%d, fmt=%s, events=%s)",
            (int)getpid(), dev ? "device" : mount ? "mount" : "all",
            o.forensic ? "true" : "false", o.do_jbd2 ? "true" : "false",
            o.full_tables ? "true" : "false", o.threads,
            o.fmt == FMT_TSV ? "tsv" : o.fmt == FMT_BODYFILE ? "bodyfile" : "none",
            events_path ? events_path : "off");
    apply_host_safety_controls(be_nice);

    int rc = WEAVILE_EXIT_OK;
    if ((o.fmt != FMT_NONE && !open_output(&o.catalog, catalog_path)) || (events_path && !open_output(&o.events, events_path)) ||
        (extents_path && !open_output(&o.extents, extents_path))) {
        fw_close(&o.catalog);
        fw_close(&o.events);
        fw_close(&o.extents);
        return mem_exceeded_now() ? WEAVILE_EXIT_MEM : WEAVILE_EXIT_ERR;
    }
    write_headers(&o);

    MountEntry *m = NULL;
    size_t n = discover_mounts(&m);
    dbg_log("DISCOVER", "found %zu mounted ext2/3/4 filesystem(s) in /proc/self/mountinfo", n);
    for (size_t i = 0; g_debug && i < n; i++) {
        dbg_log("DISCOVER", "  [%zu] mount=%s dev=%s (%u:%u) %s",
                i, m[i].mnt, m[i].dev, major(m[i].devno), minor(m[i].devno), m[i].rw ? "rw" : "ro");
    }
    if (dev) {
        struct stat st;
        bool live = false;
        if (stat(dev, &st) == 0) {
            for (size_t i = 0; S_ISBLK(st.st_mode) && i < n; i++) if (m[i].devno == st.st_rdev && m[i].rw) live = true;
            if (!live && device_mounted(&st)) {
                fprintf(stderr, "  [WARN] %s is mounted (read-only here, in another mount namespace, or through a loop or device-mapper "
                        "device): it is read as a live filesystem and its journal is not replayed\n", dev);
                live = true;
            }
        }
        if (live) o.sync_timeout = 0;
        rc = scan_target(dev, mount ? mount : "/", live, 0, &o);
    } else if (mount) {
        char *real = realpath(mount, NULL);
        const MountEntry *found = NULL;
        for (size_t i = 0; i < n; i++) if (strcmp(m[i].mnt, real ? real : mount) == 0) found = &m[i];   /* the last one is on top */
        if (found) {
            rc = scan_target(found->dev, found->mnt, found->rw, found->devno, &o);
        } else {
            fprintf(stderr, "[ERR] Mount point '%s' not found among mounted ext2/3/4 filesystems.\n", mount);
            rc = WEAVILE_EXIT_ERR;
        }
        free(real);
    } else if (n == 0) {
        fprintf(stderr, "[ERR] No mounted ext2/3/4 filesystems discovered in /proc/self/mountinfo\n");
        rc = WEAVILE_EXIT_ERR;
    } else {
        for (size_t i = 0; i < n && !g_stop && !o.catalog.err && !o.events.err && !o.extents.err; i++) {
            bool dup = false;
            for (size_t k = 0; k < i; k++) if (m[k].devno == m[i].devno) dup = true;
            if (!dup) rc = worse(rc, scan_target(m[i].dev, m[i].mnt, m[i].rw, m[i].devno, &o));
        }
    }
    for (size_t i = 0; i < n; i++) { free(m[i].mnt); free(m[i].dev); }
    free(m);
    bool ok = fw_close(&o.catalog);
    ok = fw_close(&o.events) && ok;
    ok = fw_close(&o.extents) && ok;
    return ok ? rc : WEAVILE_EXIT_ERR;
}
