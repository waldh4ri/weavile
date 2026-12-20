<div align="center">

<pre>
                                                    o8o  oooo           
                                                    `"'  `888           
oooo oooo    ooo  .ooooo.    .ooooo.   oooo    ooo oooo   888   .ooooo. 
 `88. `88.  .8'  d88' `88b  `P   )88b   `88.  .8'  `888   888  d88' `88b
  `88..]88..8'   888ooo888   .ooP"888    `88..8'    888   888  888ooo888
   `888'`888'    888    .o  d8(   888     `888'     888   888  888    .o
    `8'  `8'     `Y8bod8P'  `Y8888""8o     `8'     o888o o888o `Y8bod8P'
</pre>

**Build a complete view of every file across every mounted `ext2`/`ext3`/`ext4` filesystem on a live Linux host.**

</div>

Weavile is a forensic triage tool for Linux. It lists every file of an ext2, ext3 or ext4 filesystem, whether in use, deleted, renamed or hidden from the allocation bitmaps, by reading inodes and directory blocks straight from the block device, and it mines the JBD2 journal for the names and changes the directories no longer show. It works on live, mounted filesystems and on offline images, and reads the disk in ascending block order: a full catalog of a live 1 TiB root, journal included, takes about 2,300 reads.

- **One static binary**, about 215 KiB (musl), no dependencies, tested on Linux 3.10 to 6.18. A pure-Python 2.7/3 port, [`python/weavile_scan.py`](python/weavile_scan.py), writes the same output byte for byte, for hosts where no binary can be dropped.
- **What the directories no longer show**: names carved from directory slack; names, sizes and times of deleted and renamed files recovered from the journal; files deleted while still open; inodes no name points to; files whose inode the bitmaps mark free.
- **Safe on production hosts**: read-only, lowest CPU and I/O priority, first in line for the OOM killer, a RAM cap that follows cgroup limits, and page-cache eviction of what it read. Dirty journals of offline images are replayed in memory, never on the image.

```mermaid
flowchart LR
    D[("Block device<br/>or image")] --> P1["Pass 1: inode tables<br/>by block address"]
    D --> P2["Pass 2: directory blocks<br/>by block address"]
    D --> J["JBD2 journal<br/>(O_DIRECT)"]
    P1 --> R{{"Paths rebuilt<br/>in memory"}}
    P2 --> R
    J --> R
    R --> C(["Catalog<br/>TSV or bodyfile"])
    J --> E(["Journal events"])
```

> **Note (scope and order of volatility):** Weavile is built for incident response on hosts where the activity of interest is not seconds old. It reads the disk, not the page cache: a file written in the last seconds may still have its size, timestamps or name in memory only (delayed allocation, `lazytime`, the 5-second journal commit). `--sync` flushes the filesystem first, through a bounded `syncfs()`, for the fullest data. Weavile never writes, but its reads (`O_DIRECT` on the journal, `POSIX_FADV_DONTNEED` after each pass) can make the kernel write already-dirty pages back a little earlier than it would have. If one host matters most, capture its RAM first (AVML/LiME) and image its disk; Weavile runs on the image too.

## Quick start

Reading a block device needs root (or read access to the device); images need nothing.

```bash
make build                                                    # out/weavile: static musl binary
sudo ./out/weavile --mount / -o catalog.tsv --events-out events.tsv
sudo ./out/weavile --all -o - | zstd -3 > host.tsv.zst        # every mounted ext2/3/4
sudo ./out/weavile --mount / --active-only --threads 4 -o active.tsv   # files in use only, fastest
sudo ./out/weavile --mount / --format bodyfile -o disk.body   # for mactime, Plaso, Timesketch
sudo ./out/weavile --mount / --xattrs -o catalog.tsv          # every extended attribute, not only capabilities
./out/weavile --device disk.raw -o catalog.tsv --events-out events.tsv  # offline image or e2image -r
./out/weavile --device disk.raw -o catalog.tsv --extents-out deleted_blocks.tsv  # where deleted files' data was
python3 python/weavile_scan.py --device disk.raw -o catalog.tsv         # same output, no compiler
```

Remote triage without writing to the target's disks: `ssh root@target '/dev/shm/weavile --all -o -' | zstd -3 > target.tsv.zst` (use an executable path where `/dev/shm` is `noexec`).

**Exit code:** `0` complete, `1` error, `2` memory cap reached, `3` permission denied, `4` interrupted, `5` incomplete (unreadable or corrupt metadata). Each target also ends with one `WEAVILE_RESULT {json}` line on `stderr`, with the counters behind that verdict and the superblock's history: creation, last mount and where, bytes written, and the first and last errors the kernel recorded.

**Statuses:** `ACTIVE`, `ACTIVE_ALLOC_MISMATCH` (named and in use, but the bitmap says free), `DELETED_SLACK`, `DELETED_JBD2_RECOVERED`, `FORMER_NAME_JBD2`, `UNLINKED_OPEN_JBD2`, `ORPHAN_ACTIVE`, `ORPHAN_DELETED`, `RESERVED_INODE_DATA` (data hidden in a reserved inode) and a few more. Every column and status is described in [docs/OUTPUT_FORMAT.md](docs/OUTPUT_FORMAT.md).

## What it reads

| Source | What Weavile takes from it | Rows |
|--------|----------------------------|------|
| Inode tables | type and mode, owner, size, `atime`/`mtime`/`ctime`/`crtime` in nanoseconds, `dtime`, `lsattr` flags, links, generation, allocated blocks, capabilities and other extended attributes | every row |
| Inode bitmaps, group descriptors | which inodes are in use; groups never used are skipped | `ACTIVE_ALLOC_MISMATCH` when a named, valid inode is marked free |
| Directory blocks (linear, HTree, inline) | names and parents | `ACTIVE`, `DELETED_INODE` |
| Directory slack (`rec_len`) | entries removed but not wiped (Linux before 5.13, directory splits) | `DELETED_SLACK` |
| JBD2 journal and fast commits | older copies of directory and inode blocks | `DELETED_JBD2_*`, `FORMER_NAME_JBD2`, `UNLINKED_OPEN_JBD2`, journal events |
| Journaled inodes and extent/indirect blocks, freed extent blocks | the block maps of deleted files, checked by checksum | `--extents-out`: where each deleted file's data was, and how much is overwritten |
| Reserved inodes (1-10) | data where there should be none | `RESERVED_INODE_DATA` (`$ReservedInodes/Inode-N`) |
| Superblock | creation, mounts, last mount point, bytes written, recorded errors | `filesystem` in `WEAVILE_RESULT` |
| Inodes no name points to | the inode alone | `ORPHAN_ACTIVE`, `ORPHAN_DELETED` (`$OrphanFiles/OrphanFile-N`) |

## How it works

Weavile takes its plan from `e2fsck`. Like e2fsck's passes 1 and 2, it reads every inode table first and every directory block second, each pass sorted by block address and coalesced into reads of up to 4 MiB, and then rebuilds every path in memory. A recursive walk (`find`, `fls -r`) instead jumps from each directory block to the inode tables of its children. Groups whose inode table was never used are skipped, so a 16 TiB filesystem holding a few thousand files costs a few hundred reads and 5 MiB of RAM. Where ext4 metadata is ambiguous, Weavile follows e2fsck's rules too: when `i_dtime` is a deletion time and when it links the orphan list, when `i_size_high` counts for a directory, what the inode bitmaps and `INODE_UNINIT` flags are worth, and how to tell that a device is in use (`ismounted.c`).

![Disk I/O pattern: recursive tree walk vs. Weavile's two passes sorted by block address](docs/images/ext4_2pass_lba_sweep.jpg)

**Journal attribution by reversing CRC32C.** The journal keeps whole copies of directory blocks, but a block does not say which directory it belonged to, and its block number may since have gone to another directory. With `metadata_csum`, each directory block ends with a CRC32C seeded by `crc32c(fs_seed, inode, generation)` of its directory. A CRC is affine, `crc(seed, data) = advance(seed) ^ crc(0, data)`, and `advance` is linear and invertible, so Weavile runs the checksum backwards from the stored value to the seed (one forward CRC and four table lookups per block) and matches the seed against every directory it knows, deleted ones included. Each recovered name lands in the directory that really held it.

**Live filesystems.** The kernel writes journal blocks with requests that bypass the block device's page cache, so a buffered read of a live journal can return stale, zeroed pages; Weavile reads the journal with `O_DIRECT`. Directories that change during the scan are re-read, and so are inodes allocated meanwhile. A device mounted elsewhere (read-only, in another mount namespace, behind a loop or device-mapper device) is detected through sysfs and an exclusive open, then read as live and its journal is not replayed.

## Demo

Live triage of a compromised production host over SSH: 18.5 TiB of disks and 2.8 million files across ext2, ext3, ext4, LVM and an xfs volume. The binary is copied to `/dev/shm`, `weavile --all -o -` streams every path of every ext filesystem back through `zstd`, and the catalog shows what the attacker removed: a payload deleted while still running, wiped logs and shell history, a renamed SSH key.

![Weavile, live over SSH](docs/demos/05-live-ssh.gif)

More recordings, against `find`, `fls` and `dissect.extfs`, and how they were measured: [docs/demos](docs/demos/README.md).

## Performance

| Scenario | Tool | Time | Reads | Notes |
|----------|------|-----:|------:|-------|
| Live 50 GiB VPS, Linux 6.12 (241k files, 64 MiB journal) | `find / -xdev` | 12.62 s | VFS walk | |
| | Weavile `--active-only --threads 4` | **0.743 s** | 556 | 42.9 MiB peak RAM |
| | Weavile, full with journal events | **1.346 s** | 587 | 279k rows, 6.2k events |
| 100 GiB sparse (52.3k files, 800 groups, cold cache) | `fls -r -m /` | 1.213 s | 32,269 | |
| | Weavile `--active-only --threads 4` | **0.092 s** | 150 | 751 of 800 groups skipped |
| Live 1 TiB root, Linux 6.18 (322k files, 1 GiB journal) | `find / -xdev` | 3.648 s | VFS walk | cold cache |
| | Weavile, full with 1 GiB journal | **2.666 s** | 2,254 | 1.59M journal events |
| 16 TiB sparse (~1 billion inodes, 131k groups) | Weavile, live, 128 MiB cap | **0.597 s** | 528 | 5.11 MiB peak RAM |

*Reads* are `pread()` calls of up to 4 MiB each, not device IOPS. The gain is largest on sparse disks, slow storage and network or image-backed devices; on a fast NVMe root, the full scan with a 1 GiB journal is 1.4 times faster than `find`, while also reading the journal and listing what `find` cannot see.

## Build and test

```bash
make build               # out/weavile (static musl), out/weavile-asan (ASan/UBSan), out/weavile-glibc
sudo make test-pr        # PR gate: CLI, ext2/3/4 layouts, forensic regressions, host safety, fuzz corpus, C/Python parity
sudo make test-kernels   # QEMU/KVM: Linux 3.10 (CentOS 7), 4.9 (Debian 9), 4.19 to 6.12 LTS, a lockdown cloud kernel
sudo make test-distros   # 17 distribution userlands in containers, the Python port on each image's interpreter
make fuzz                # libFuzzer + ASan/UBSan on generated seed images (clang; FUZZ_SECONDS=120)
make fuzz-replay FILES="out/crash-..."   # replay inputs with gcc + ASan, no clang needed
```

91 tests: 64 in the PR gate, 10 kernel boots, 17 distributions. Containers share the host's kernel, so the distribution matrix covers userlands and interpreters, and the QEMU matrix covers kernels. CI runs the PR gate and two minutes of coverage-guided fuzzing on every pull request, and both matrices on `main` and on pull requests labelled `full-matrix`.

## Documentation

| Document | Contents |
|----------|----------|
| [Output format](docs/OUTPUT_FORMAT.md) | columns, statuses, flags, extended attributes, escaping, journal events, `WEAVILE_RESULT`, exit codes |
| [ext4 internals](docs/EXT4_INTERNALS.md) | on-disk layout, `flex_bg` and sparse pruning, deletion mechanics, the journal and its `O_DIRECT` quirk, reverse-CRC32C attribution |
| [Architecture](docs/ARCHITECTURE.md) | pipeline and passes, benchmarks, journal retention, compatibility |
| [Production deployment](docs/PROD_DEPLOYMENT.md) | lockdown, SELinux and AppArmor, `fscrypt`, LVM and dm-crypt, `systemd` units, exit codes for collectors |

## References

- [e2fsprogs](https://git.kernel.org/pub/scm/fs/ext2/e2fsprogs.git/): `e2fsck` passes 1, 2 and 5 (the two-pass plan and the rules for ambiguous metadata), `lib/ext2fs/ismounted.c`, `lib/e2p/pf.c` (`lsattr` letters)
- Kernel documentation: [ext4 data structures](https://docs.kernel.org/filesystems/ext4/index.html), [the JBD2 journal](https://docs.kernel.org/filesystems/ext4/journal.html)
- [ext4: wipe ext4_dir_entry2 upon file deletion](https://git.kernel.org/torvalds/c/6c0912739699) (Linux 5.13: why slack carving finds less on recent kernels)
- M. Stigge, H. Plötz, W. Müller, J.-P. Redlich, [Reversing CRC: Theory and Practice](https://sar.informatik.hu-berlin.de/research/publications/SAR-PR-2006-05/SAR-PR-2006-05_.pdf), HU Berlin, 2006
- Tools compared against: [The Sleuth Kit](https://www.sleuthkit.org/) (`fls`, bodyfile format), [dissect.extfs](https://github.com/fox-it/dissect.extfs), `find`

## License

Copyright (c) 2026 waldhari. Licensed under the MIT license; see [LICENSE](LICENSE).
