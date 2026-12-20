/*
 * weavile_fuzz.c - libFuzzer / AFL++ harness: every input is a filesystem image, scanned offline with every feature on
 * (forensic carving, journal replay and history, --xattrs, bodyfile and TSV).
 *
 *   clang -g -O1 -fsanitize=fuzzer,address,undefined -pthread fuzz/weavile_fuzz.c -o out/weavile-fuzz
 *   out/weavile-fuzz -max_len=1048576 -timeout=20 -close_fd_mask=3 out/fuzz-corpus
 *
 * Without clang, -DWEAVILE_FUZZ_STANDALONE builds a driver that runs the harness on files given as arguments (corpus
 * replay, crash reproduction) with gcc and ASan/UBSan.
 */
#define _GNU_SOURCE
#define main weavile_main
#include "../src/weavile.c"
#undef main

#include <sys/mman.h>

static int run_scan(int fd, const char *fmt, bool xattrs) {
    char path[64], *argv[20];
    int argc = 0;
    snprintf(path, sizeof(path), "/proc/self/fd/%d", fd);
    argv[argc++] = (char *)"weavile";
    argv[argc++] = (char *)"--device";
    argv[argc++] = path;
    argv[argc++] = (char *)"--format";
    argv[argc++] = (char *)fmt;
    argv[argc++] = (char *)"-o";
    argv[argc++] = (char *)"/dev/null";
    argv[argc++] = (char *)"--events-out";
    argv[argc++] = (char *)"/dev/null";
    argv[argc++] = (char *)"--extents-out";
    argv[argc++] = (char *)"/dev/null";
    argv[argc++] = (char *)"--no-nice";
    argv[argc++] = (char *)"--max-mem-mb";
    argv[argc++] = (char *)"64";
    if (xattrs) argv[argc++] = (char *)"--xattrs";
    argv[argc] = NULL;
    return weavile_main(argc, argv);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    int fd = (int)syscall(SYS_memfd_create, "weavile-fuzz", 1U /* MFD_CLOEXEC */);
    if (fd < 0) return 0;
    size_t done = 0;
    while (done < size) {
        ssize_t n = write(fd, data + done, size - done);
        if (n <= 0) break;
        done += (size_t)n;
    }
    if (done == size) {
        bool odd = size > 0 && (data[size - 1] & 1U);     /* a cheap, input-driven choice of output path */
        run_scan(fd, odd ? "bodyfile" : "tsv", !odd);
    }
    close(fd);
    g_stop = 0;
    return 0;
}

#ifdef WEAVILE_FUZZ_STANDALONE
int main(int argc, char **argv) {
    int bad = 0;
    for (int i = 1; i < argc; i++) {
        FILE *f = fopen(argv[i], "rb");
        if (!f) { perror(argv[i]); bad = 1; continue; }
        size_t cap = 1U << 20, len = 0;
        uint8_t *buf = (uint8_t *)malloc(cap);
        for (size_t n; buf && (n = fread(buf + len, 1, cap - len, f)) > 0;) {
            len += n;
            if (len == cap) { uint8_t *nb = (uint8_t *)realloc(buf, cap *= 2); if (!nb) { free(buf); buf = NULL; } else buf = nb; }
        }
        fclose(f);
        if (!buf) { bad = 1; continue; }
        fprintf(stderr, "[fuzz-replay] %s (%zu bytes)\n", argv[i], len);
        LLVMFuzzerTestOneInput(buf, len);
        free(buf);
    }
    return bad;
}
#endif
