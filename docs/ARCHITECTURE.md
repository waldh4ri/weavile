# Weavile Architecture & Research Notes

> For an illustrated deep dive into `ext2`/`ext3`/`ext4` on-disk layouts, inode block addressing, directory `rec_len`/HTree mechanics, and Weavile's 2-pass LBA-sorted algorithm, see [EXT4_INTERNALS.md](EXT4_INTERNALS.md).

## 1. Why Linux `ext4` Metadata Listing Is Hard at Scale

On Linux **`ext4`**, four structural properties cause conventional triage tools to degrade on large server disks:

| Dimension | Linux `ext4` Layout | Impact on Large Disks |
| :--- | :--- | :--- |
| **Metadata Locality** | **Split**: Inodes live in per-Block-Group Inode Tables (`flex_bg` packs 16 groups together); filenames & parent links live in scattered Directory Data Blocks (`ext4_dir_entry_2` / HTree). | Paths cannot be derived from inode tables alone. |
| **Default Tool I/O** | **Tree-walk random I/O**: `find` issues millions of VFS syscalls (`openat`/`getdents64`/`newfstatat`); `fls -r` and `dissect.extfs` jump randomly between directory blocks and distant inode tables. | Severe IOPS bottleneck on HDDs, SANs, EBS, and E01/QCOW2 images. |
| **Sparse Disk Scaling** | `mkfs.ext4` pre-allocates 1 inode per 16 KiB (~1B inodes on 16 TiB). Naive raw scanners and flat `inodes_count`-sized arrays waste tens of GiB of I/O and RAM. | Tools fail or OOM as disk capacity grows. |
| **Change History** | **JBD2 Journal (Inode 8)** is a crash-recovery log that records whole 4 KiB metadata blocks into a fixed 64 MiB–1 GiB ring buffer. | Wraps quickly under heavy metadata churn; loses older deleted filenames. |

---

## 2. Weavile's 2-Pass LBA-Sorted + `O_DIRECT` JBD2 Architecture

Inspired by `e2fsck`'s multi-pass I/O scheduling, [`src/weavile.c`](../src/weavile.c) eliminates tree-walk random I/O, empty-disk waste, and live page-cache hazards:

### 2.1 End-to-End Execution Pipeline

```mermaid
flowchart TD
    START(["CLI Invocation\n--all | --mount | --device"]) --> INIT

    subgraph S0["1. Startup, Host Safety & Target Discovery"]
        INIT["Apply Host-Safety Controls\noom_score_adj=1000, nice 19, IOPRIO_IDLE\nCompute RAM cap (min 512 MiB / 25% avail / 50% cgroup)\nInit CRC32C tables & randomized hash seed"]
        INIT --> DISC["Discover & Validate Target\nParse /proc/self/mountinfo & /sys/dev/block\nVerify st_rdev matches mount\nDevice mounted elsewhere? (sysfs, holders, loop, O_EXCL)\nOpen strictly O_RDONLY | O_CLOEXEC"]
        DISC --> SYNC{"--sync requested\non live mount?"}
        SYNC -- "Yes" --> DO_SYNC["Bounded syncfs() in child\n(default 3 s timeout, never hangs)"]
        SYNC -- "No (default)" --> P0_SB
        DO_SYNC --> P0_SB
    end

    subgraph S1["2. Pass 0 — Geometry & Offline Journal Replay"]
        P0_SB["Read & Validate Superblock + GDT\nCheck magic, incompat flags, geometry bounds\nLoad 32/64-bit GDT (incl. meta_bg & backups)"]
        P0_SB --> DIRTY{"Offline image with\ndirty journal?"}
        DIRTY -- "Yes" --> REPLAY["In-Memory JBD2 Replay\nReplay committed tx into read-only Block Overlay\nReload Superblock & GDT via overlay\n(nothing written to the device)"]
        DIRTY -- "No" --> P1_BMP
        REPLAY --> P1_BMP
    end

    subgraph S2["3. Pass 1 — Pruned, LBA-Sorted Inode Sweep"]
        P1_BMP["Load Inode Bitmaps\nSkip INODE_UNINIT & empty groups\n(unless --full-tables)"]
        P1_BMP --> P1_ITAB["Sequential Inode Table Sweep\nCoalesce flex_bg runs up to 4 MiB pread()\nCacheGuard evicts only newly cached pages\nFill sparse InodeTable (spill over soft RAM cap)\nParse inline dirs, fast symlinks & collect dir/symlink extents"]
        P1_ITAB --> P1_SYM["Sweep Slow-Symlink Data Blocks"]
    end

    subgraph S3["4. Pass 2 — Parallel LBA-Sorted Directory Sweep"]
        P1_SYM --> P2_SORT["Sort Directory Extents by Ascending LBA\nCoalesce nearby blocks (<= 64 KiB gap)"]
        P2_SORT --> P2_READ["1–16 Worker Threads Sweep Dir Blocks\nRetry torn live blocks; parse live ext4_dir_entry_2\nCarve rec_len slack (forensic mode)\nWrite into per-worker EdgeSets"]
    end

    subgraph S4["5. Pass 2.5 & 2.6 — Live Re-Check, Allocation Mismatches"]
        P2_READ --> IS_LIVE{"Live rw mount?"}
        IS_LIVE -- "Yes" --> SETTLE["Re-check Changed Directories (up to 5 rounds)\nCompare dir inode CRC32C vs Pass 1 snapshot\nRe-read modified dirs & their child inodes\nVerify live orphans against current bitmaps"]
        IS_LIVE -- "No" --> FOLLOW
        SETTLE --> FOLLOW["Pass 2.6: Follow Names to Unlisted Inodes\nInode valid (mode, links, type, checksum)\nbut bitmap or INODE_UNINIT says free\n-> ACTIVE_ALLOC_MISMATCH, subtree swept"]
        FOLLOW --> MARK["Mark Named Inodes & Build ParentMap"]
    end

    subgraph S5["6. Pass J — Streaming O_DIRECT JBD2 Engine"]
        MARK --> DO_J{"Forensic mode &\njournal present?"}
        DO_J -- "No (--active-only / --no-jbd2)" --> P3_RESOLVE
        DO_J -- "Yes" --> J_OPEN["Stream Inode 8 via O_DIRECT (4 MiB Window)\nBypasses stale zeroed page cache\nZero host page-cache pollution"]
        J_OPEN --> J1["Pass J1: Scan Journal Ring & Attribute Owners\nLocate inode-table blocks by physical address\nUnwind directory CRC32C backwards to exact\n(dir_inode, generation) owner"]
        J1 --> J2["Pass J2: Sort by Transaction & Diff Versions\nDiff consecutive dir & inode block versions\nParse fast-commit area (if present)\nRecover deleted names, former names & pre-delete sizes"]
        J2 --> EV_OUT{"--events-out\nspecified?"}
        EV_OUT -- "Yes" --> WRITE_EV["Stream Chronological Journal Event Log\nDIR_ENTRY_LOGGED, DIR_ENTRY_UNLINKED\nINODE_MODIFIED, INODE_DELETED"]
        EV_OUT -- "No" --> P3_RESOLVE
        WRITE_EV --> P3_RESOLVE
    end

    subgraph S6["7. Pass 3 — Path Reconstruction & Output"]
        P3_RESOLVE["Pure-RAM Path Reconstruction\nDrop redundant slack entries\nWalk ParentMap & deleted-dir history\nCycle & depth guards + delimiter escaping"]
        P3_RESOLVE --> WRITE_CAT["Stream Metadata Catalog (-o)\nTSV or Sleuth Kit Bodyfile:\nACTIVE, DELETED_SLACK, DELETED_JBD2_*,\nFORMER_NAME_JBD2, UNLINKED_OPEN_JBD2, $OrphanFiles\n(re-read spilled inodes on demand if RAM-capped)"]
        WRITE_CAT --> SUMMARY["Emit Summary + WEAVILE_RESULT JSON (stderr)\nExit: 0 OK | 1 Err | 2 MemCap | 3 Perm | 4 Intr | 5 Partial"]
    end
```

### 2.2 Stage Details

1. **Auto-Discovery & Optional Non-Blocking Flush**:
   - Reads `/proc/self/mountinfo` and resolves devices via `/sys/dev/block/<maj>:<min>/uevent`.
   - `--device` on a device the kernel holds, but that this mount namespace does not show mounted read-write (mounted read-only, in another mount namespace such as a container, or through a loop or device-mapper device), is detected the way e2fsprogs' `ismounted.c` does: `/sys/fs/ext4/<name>`, the `holders` of the device in sysfs, the backing files of loop devices, and an `O_EXCL` open that fails with `EBUSY`. It is then read as a live filesystem: its journal is not replayed, and a warning says so.
   - `syncfs(mount_fd)` is opt-in (`--sync` or `--sync-timeout N`, default off) so the scan does not write the host's dirty data. When requested, it runs inside a bounded-timeout child process (default 3 s) so dirty VFS inodes, delayed allocations and active JBD2 transactions reach the disk without blocking production I/O (unlike `fsfreeze`).
   - Weavile itself never writes. Its `POSIX_FADV_DONTNEED` calls (page-cache eviction after each pass) and `O_DIRECT` journal reads can still make the kernel start writeback of pages that were already dirty a little earlier than it otherwise would.
2. **Pass 0–1 (Pruned, LBA-Sorted Inode Sweep)**:
   - Parses Superblock + Group Descriptor Table (32/64-bit, 1K/2K/4K/64K blocks, 128B/256B+ inodes, `bigalloc`, `inline_data`).
   - Immediately skips `EXT4_BG_INODE_UNINIT` block groups and `bg_itable_unused` tails (and bitmap-empty blocks in `--active-only`).
   - Coalesces adjacent `flex_bg` reads up to 4 MiB chunks into sparse open-addressed hash tables (`O(active_files)` RAM).
   - Extracts nanosecond `atime`/`mtime`/`ctime`/`crtime` + `dtime` (a deletion time only for inodes the bitmap marks free, as in `e2fsck`), all `lsattr` flags, `i_generation`, allocated blocks, extended attributes (file capabilities by default, all with `--xattrs`), inline fast-symlink targets, inline directory entries, and every directory's physical extent blocks (extent trees + direct/single/double/triple indirect blocks).
3. **Sort + Pass 2 (LBA-Sorted, Coalesced Directory Sweep) + Pass 2.5 (Live-Race Fixup)**:
   - Sorts all directory physical extents by ascending LBA, coalesces nearby blocks (≤ 64 KiB gap), and streams them sequentially.
   - Any inode newly allocated between Pass 1 and Pass 2 is refreshed via targeted `pread()` (Pass 2.5).
   - **Pass 2.6** follows every live name to an inode that Pass 1 did not list because its bitmap bit, its group's `INODE_UNINIT` flag or its group's unused-inode count says it is free. If the inode is valid anyway (a mode, links, the file type the entry names, a good checksum), it is listed as `ACTIVE_ALLOC_MISMATCH`, and a directory's subtree is swept too. On a live mount the bitmap is read again first, so a file created meanwhile is not reported. `e2fsck` would repair such a bitmap; a file hidden this way is missed by every tool that trusts the bitmaps.
4. **Streaming `O_DIRECT` JBD2 Engine**:
   - **Critical Linux Kernel Quirk (`fs/jbd2/commit.c`)**: While JBD2 writes superblock/descriptor/commit blocks via `buffer_head` (updating the blockdev page cache), it writes **journal data blocks via raw `bio` bypassing the blockdev page cache**. Reading a live mounted block device via buffered `O_RDONLY` can therefore return stale all-zero pages left by `mkfs.ext4`!
   - Weavile opens a dedicated `O_RDONLY | O_DIRECT` descriptor (4 KiB-aligned 4 MiB sliding window, with automatic fallback to buffered `fd`), reading live committed JBD2 data accurately without filling or evicting the host's page cache.
   - **Pass J1** mines all commit timestamps (`h_commit_sec`) and historical directory entries across the journal; **Pass J2** (only when `--events-out` is requested) streams `DIR_ENTRY_LOGGED`, `DIR_ENTRY_UNLINKED`, `INODE_MODIFIED`, and `INODE_DELETED` events with pre-deletion file sizes and full paths wherever the chain of parent directories is known (otherwise the path starts with a `<DELETED_DIR_N_GEN_G>` tag). A commit time is when the transaction reached the journal: up to the commit interval (5 s by default, `commit=N`) after the change.
5. **Pass 3 (In-Memory Path Reconstruction)**:
   - Reconstructs full paths purely in RAM with cycle guards, correlates JBD2-recovered paths onto deleted orphan inodes (`DELETED_JBD2_RECOVERED`), and sanitizes control characters/delimiters for TSV and Sleuth Kit Bodyfile output.

---

## 3. Empirical Findings & Benchmarks

### 3.1 Read-Call Collapse (Python-vs-Python on 2 GiB image, 31,881 entries)
- Fox-IT `dissect.extfs` (recursive tree walk): **65,815 `read()` calls** (251 B/read avg), **0.933 s**
- [`python/weavile_scan.py`](../python/weavile_scan.py) (2-pass LBA-sorted): **9 `read()` calls** (**7,312x fewer `read()` calls**, 1.80 MiB/read avg), **0.135 s (6.9x faster)**
- These are system calls, not device IOPS: the kernel's readahead merges a tree walk's small reads, so the gain in time is far smaller than the gain in calls, and smallest on fast storage (1.4x over `find` on the live 1 TiB NVMe root below).

### 3.2 Linux Cold-Cache Benchmarks (`sync; echo 3 > /proc/sys/vm/drop_caches`)
- **10 GiB Scattered Disk (159.7k live, 500 deleted)**:
  - `find -printf`: 1.173 s (210,238 VFS syscalls)
  - Sleuth Kit `fls -r -m /`: 0.312 s (8,400 I/O syscalls)
  - `weavile` (active, 4t): **0.095 s** (33 `pread()`, 0.77% of FS) — **12.3x faster than `find`**
  - `weavile` (forensic + 64 MiB JBD2): **0.132 s** (34 `pread()`, 1.39% of FS)
- **100 GiB Sparse Disk (52.3k live, 800 groups)**:
  - `fls -r -m /`: **1.213 s** (32,269 syscalls — degraded 4x as block groups grew)
  - `weavile` (active, 4t): **0.092 s** (150 `pread()`, skipped 751/800 `INODE_UNINIT` groups, 0.023% of FS) — **13.2x faster than `fls`**
- **Live 1 TiB Root Disk (`/`, 322k files, 8,192 groups, 1 GiB JBD2)**:
  - `find / -xdev`: 3.648 s
  - `weavile --active-only`: **1.002 s** (skipped 8,151/8,192 `INODE_UNINIT`, read 0.019% of 1 TiB)
  - `weavile` FULL + 1 GiB JBD2 + Journal Events: **2.666 s** (parsed 1 GiB JBD2 in 0.791 s, 11,283 commits, 227k historical names, 1.59M journal events; compressed full disk output = **7.72 MiB `.tsv.gz`**)
- **16 TiB Live Disk (~1 billion inodes, 131,072 groups)**:
  - `weavile`: **0.597 s**, **Peak tracked RAM = 5.11 MiB** (skipped 131,070/131,072 `INODE_UNINIT` groups)

### 3.3 Modern Linux Deletion & JBD2 Retention Limits
- Since Linux 5.13 (commit `6c0912739699`, "ext4: wipe ext4_dir_entry2 upon file deletion"), `ext4_generic_delete_entry` **zeros the deleted directory entry** when coalescing `rec_len`, making JBD2 mining essential for recovering deleted filenames on recent kernels.
- Because JBD2 is a fixed-size ring buffer of 4 KiB blocks, retention depends on journal size vs. server write rate (300/300 deleted filenames recovered on a 512 MiB journal vs. 0/500 after 150k creations wrapped a 64 MiB journal). For guaranteed multi-week change retention on busy fleets, pair Weavile's 1-shot triage with proactive host logging (`fanotify` `FAN_MARK_FILESYSTEM` + `FAN_REPORT_DFID_NAME`, or eBPF VFS/LSM telemetry).

- The same ring bounds `--extents-out`. On a 512 MiB filesystem with a 16 MiB journal, all 200 deleted files came back intact right after deletion and 171 of 200 after 300 later transactions; after 600 their inode copies were gone. On ext4 the leaf blocks then come from the disk itself (`extent_block_disk`), so only the inode copy has to survive; ext3's zeroed indirect blocks have no such fallback. Every ext4 file with `blocks_in_use` at 0 came back intact.

### 3.4 What a Raw Scan Cannot See Yet
Weavile reads what is on the disk. On a live host, the last seconds of activity may still be in memory only: with delayed allocation a new file's data and size (`i_disksize`) reach the disk at writeback, `lazytime` keeps timestamps in memory for up to 24 hours, and the journal commits every 5 seconds (`commit=N` to change it). Weavile is meant for hosts where the activity of interest is older than that; `--sync` flushes the filesystem first, for the fullest data.

---

## 4. Compatibility & Reliability Matrix

All verified via the automated `pytest` suite (`tests/`):
- **Ext2/3/4 Feature Matrix (11/11 PASS under ASan + UBSan + musl-static)**: `ext2` (1K/4K, 128B/256B), `ext3` legacy indirect, `ext4` 32-bit/64-bit, 1K/2K/4K blocks, `inline_data`, `bigalloc`, `^has_journal`, 5,000-file HTree directories.
- **Adversarial Fuzzing**: 150/150 deterministic mutations across Superblock, GDT, Bitmaps, Inodes, Directories, JBD2, and truncations in the PR gate, plus coverage-guided libFuzzer runs ([`fuzz/`](../fuzz), `make fuzz`) with ASan/UBSan on seed images of every layout — zero crashes, zero hangs, zero ASan/UBSan violations.
- **Real Linux Kernel Matrix (QEMU/KVM)**: `3.10` (CentOS 7), `4.9` (Debian 9), `4.19`, `5.4`, `5.10`, `5.15`, `6.1`, `6.6`, `6.12` LTS, a Debian cloud kernel booted with `lockdown=confidentiality`, and host `6.18` (zero `dmesg` errors).
- **Distribution Userland Matrix (17/17 PASS)**: CentOS 7, Rocky Linux 8/9, Debian 10/11/12/13, Ubuntu 18.04/20.04/22.04/24.04, Alpine 3.10/3.21, Amazon Linux 2/2023, Fedora 41, openSUSE Leap 15.6. Containers share the host kernel, so this covers userlands, not kernels. Where the image ships an interpreter, the Python port runs on it and must match the C binary byte for byte (Python 2.7 on CentOS 7 and Amazon Linux 2, 3.6 on Rocky 8, 3.9 on Rocky 9 and Amazon Linux 2023).
