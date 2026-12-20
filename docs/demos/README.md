# Weavile in the terminal

Six recordings of Weavile listing every file path on ext2, ext3 and ext4 filesystems, live over SSH and on disk images, next to the tools used for the same job: `find` (a walk of the mounted filesystem, which is what collectors such as UAC run), `fls -r` from The Sleuth Kit, and Fox-IT's `dissect.extfs`.

1. [Live triage over SSH](#1-live-triage-over-ssh)
2. [Live, against find and fls](#2-live-against-find-and-fls)
3. [A disk image in 30 seconds](#3-a-disk-image-in-30-seconds)
4. [The race: slow storage](#4-the-race-slow-storage)
5. [Cold cache, local disk](#5-cold-cache-local-disk)
6. [System calls](#6-system-calls)

## The live host

`prod-app-01` is a virtual machine (Debian 13, Linux 6.12, systemd) with a production-style layout: about 18.5 TiB of disks and 2.8 million files, spread over every ext variant, LVM, and a filesystem that is not ext.

| Device | Size | FS | Mount | Content |
|--------|-----:|----|-------|---------|
| `vda` | 500 GiB | ext4 | `/` | OS, `/opt`, 12 application releases, swap file |
| `vdb` | 1 GiB | ext2 | `/boot` | kernel, initrd |
| `vdc` → `vg0-var` (LVM) | 2 TiB | ext4 | `/var` | Docker overlay2, 120k PHP sessions in one directory, mail spool, logs |
| `vdc` → `vg0-home` (LVM) | 2 TiB | ext3 | `/home` | 60 users |
| `vdd` | 12 TiB | ext4 | `/data` | PostgreSQL (7 TiB of 1 GiB segment files), backups, 500k uploads |
| `vde` | 2 TiB | xfs | `/scratch` | render frames (not ext: Weavile leaves it alone) |

The host is busy while it is scanned: an application appends to its access log, rewrites a cache, creates sessions and writes WAL. It has also been compromised. A payload was copied to `/var/tmp/.font-unix/kworkerd`, started under the name `[kworker/u8:3-events]`, and deleted while running, along with its config. Four rotated `auth.log` files were wiped, a backdoor key `/root/.ssh/authorized_keys2` was renamed to `.k`, and `/home/deploy/.bash_history` (on ext3) was deleted.

## 1. Live triage over SSH

What is mounted, then the 214 KiB static binary copied to `/dev/shm` (nothing installed, nothing written to the host's disks), and `weavile --all -o -` streamed back through `zstd`. Every ext filesystem, one catalog of 2.9 million paths, one row per name: here a sample of three paths from each filesystem. Then what happened on this host: the payload still running from a deleted file, the deleted logs, config and shell history, the renamed key.

![Live triage of prod-app-01 over SSH](05-live-ssh.gif)

## 2. Live, against find and fls

The same host and the same job, one tool after the other, each starting from a cold cache, measured on the host itself: system calls with `perf`, read requests from `/proc/diskstats`, and the page, dentry and inode cache each tool leaves behind on a production machine. The waits of the slower tools are played at 10×, with a badge on screen; Weavile always plays at real speed.

![find, fls and Weavile live on prod-app-01](06-live-versus.gif)

| Same job | Time | Syscalls | Disk reads | Cache left behind | Extra rows |
|----------|-----:|---------:|-----------:|------------------:|-----------:|
| `weavile --active-only` vs. `find -printf` | 3.6× faster | 40× fewer | 5.1× fewer | 244× less (20 MiB vs. 4.8 GiB) | |
| `weavile` vs. `fls -r -m /` | 9.3× faster | 14× fewer | 23× fewer | 519× less (22 MiB vs. 11.3 GiB) | +21,628 |

`fls` reads 142 GiB from this host: to build `$OrphanFiles` it reads the inode tables of block groups that never held an inode, 97 GiB on the 12 TiB `/data` alone. Weavile skips those groups.

## 3. A disk image in 30 seconds

A 32 GiB image of a compromised server, 213k files. One run lists every path on it, whatever its state, in 1.3 s. The attacker deleted their logs and payload, and `fls` only sees what is left; Weavile recovers the names, sizes and the renamed key from the JBD2 journal, and the journal events show the payload's creation and deletion.

![Weavile on a disk image](01-intro.gif)

## 4. The race: slow storage

Every tool at once, each on its own copy of the 32 GiB disk, behind 1 ms of latency per read request, which is close to a cloud block volume or a network share. When every read costs a round trip, the number of reads decides.

![Race on a slow disk](02-race.gif)

## 5. Cold cache, local disk

A fast local disk, one tool at a time, cache dropped before each. *Disk reads* are the requests that reached the block device. On fast storage, the full scan with the 256 MiB journal takes about as long as `fls`, which does not read the journal, and returns 81k more rows; `--no-jbd2`, which reads the same sources as `fls`, is 9× faster.

![Cold-cache benchmark](03-cold-cache.gif)

## 6. System calls

`strace -f -c` around each tool, every thread and child process. The tree walkers make hundreds of thousands to a million system calls; Weavile makes between 1,200 and 2,800, because it reads metadata in large sorted blocks instead of asking the kernel about each file. Under `strace` the tree walkers take about 100 s, so the waits are played at 10× with a badge.

![System calls](04-syscalls.gif)

## How it was measured

- **Like for like.** `find` and `dissect.extfs` list files in use, and are compared with `weavile --active-only`. `fls` also lists deleted directory entries, and is compared with `weavile --no-jbd2` (the same sources) and with full `weavile` (which also reads the journal). When Weavile is not faster, the tables say so.
- **Disk images** (recordings 3 to 6): every tool reads the same ext4 image through its own loop device, so `/sys/block/loopN/stat` counts the read requests that reach the device, including those `find` makes inside the kernel. The image is aged, so that its inodes no longer follow directory order: three rounds replace a quarter of its files the way package managers do (write a temporary file, rename it over the old one). A freshly populated tree would flatter tree walkers.
- **Slow storage** (recording 4): each lane's copy is served by `nbdkit` with `--filter=delay rdelay=1ms`.
- **The live host** (recordings 1 and 2): KVM inside Docker Desktop on WSL2, 4 vCPUs, 12 GiB of RAM, disks attached with `cache=none` so the host page cache stays out of the way. Before every measured run the host's caches are dropped, and the time is measured end to end on the analyst's side, SSH transfer included.
- **Not shown.** Weavile uses more memory than a tree walk while it runs: about 300 bytes per file (37 MiB against 3 MiB for `find` on 220k files, 256 MiB for the 973k files of `/var`), under a hard cap of `min(512 MiB, 25% of MemAvailable, 50% of the cgroup limit)`. On filesystems of more than about 1.7 million files, raise the cap with `--max-mem-mb`; Weavile exits 2 and says so otherwise.
