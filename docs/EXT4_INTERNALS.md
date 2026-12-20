# How `ext2`/`ext3`/`ext4` Works Under the Hood (and How Weavile Lists It Sequentially)

This guide explains the on-disk and in-kernel architecture of the Linux `ext4` filesystem, with a specific focus on the exact metadata structures, layout optimizations, deletion mechanics, and journaling quirks that **Weavile** relies on to deliver sequential, full-disk forensic file listing on live servers.

---

## 1. The Fundamental Structural Split in Linux `ext4`

In Linux `ext4`, metadata is **horizontally sharded** across the disk into **Block Groups**, and **file metadata is strictly separated from filenames**:
- **Inodes** (stored in per-group *Inode Tables*) contain timestamps, permissions, UID/GID, size, flags, and block pointers—**never the filename or parent directory**.
- **Directory Entries** (stored inside *Directory Data Blocks* scattered across the data region) map `(filename) -> (inode number)`.

```mermaid
flowchart LR
    subgraph EXT4["ext4 Architecture (Distributed & Split)"]
        direction TB
        SB["Superblock (Offset 1024)"]
        GDT["Block Group Descriptor Table"]
        SB --> GDT
        GDT --> BG0["Block Group 0<br/>Inode Table (No Names!)"]
        GDT --> BG1["Block Group 1<br/>Inode Table (No Names!)"]
        GDT --> BGN["Block Group N<br/>Inode Table (No Names!)"]
        BG0 -.->|"Dir Extent Pointers"| DBLK["Scattered Directory Data Blocks<br/>(filename -> inode #)"]
        BG1 -.->|"Dir Extent Pointers"| DBLK
        BGN -.->|"Dir Extent Pointers"| DBLK
    end
```

This split is the entire reason traditional Linux forensic listing is slow: you cannot know a file's path from its inode alone, and you cannot know a file's timestamps or size from its directory entry alone.

---

## 2. On-Disk Physical Layout, `flex_bg`, and Sparse Disk Pruning

An `ext4` volume (typically using 4 KiB blocks) is divided into fixed-size **Block Groups** (default: 32,768 blocks = **128 MiB per group**, with 8,192 inodes per group).

### 2.1 Superblock & Block Group Descriptor Table (GDT)
- **Offset `0..1023`**: Reserved boot/padding space.
- **Offset `1024..2047`**: Primary **Superblock** (`s_magic = 0xEF53`), defining `block_size` (`1024 << s_log_block_size`), `blocks_per_group`, `inodes_per_group`, `inode_size` (typically 256 bytes), `desc_size` (32 bytes legacy, **64 bytes** when `EXT4_INCOMPAT_64BIT` is set), `journal_inum` (Inode 8), and `log_groups_per_flex`.
- **Block `1` (4 KiB blocks) or Block `2` (1 KiB blocks)**: The **Block Group Descriptor Table (GDT)**—an array with one descriptor per block group (contiguous by default, or distributed across meta-group boundaries when `EXT4_INCOMPAT_META_BG` is enabled) pointing to each group's:
  - `bg_block_bitmap` (physical block of free/used data blocks)
  - `bg_inode_bitmap` (physical block of free/used inodes—1 bit per inode)
  - `bg_inode_table` (starting physical block of the group's inode array)
  - `bg_flags` (critical flag: **`EXT4_BG_INODE_UNINIT = 0x0001`**)
  - `bg_itable_unused` (high-water mark of never-used inodes at the tail of the group's inode table)

### 2.2 Why `flex_bg` Makes Sequential Scanning Fly
In legacy `ext2`/`ext3`, every 128 MiB block group placed its own bitmaps and 2 MiB inode table at the start of its own 128 MiB region—forcing a disk seek every 128 MiB.

Since Linux 2.6.27, modern `ext4` enables **`flex_bg`** by default (`flex_bg_size = 16`). Instead of separating metadata every 128 MiB, `ext4` packs the bitmaps and inode tables of **16 consecutive block groups back-to-back** at the beginning of each 2 GiB flex group! Weavile coalesces those adjacent inode tables into large sequential `pread()` calls (up to 4 MiB each) while skipping the entire contiguous data block region.

![Linux ext4 On-Disk Layout: Without flex_bg vs. With flex_bg](images/ext4_flex_bg_layout.jpg)

### 2.3 How Weavile Scales to 16 TiB Sparse Disks Without Reading Empty Space
On a **16 TiB** `ext4` disk (`131,072` block groups), `mkfs.ext4` pre-allocates ~**1 billion inodes** (256 GiB of raw inode table slots!). A naive raw scanner reading all inode tables would read **256 GiB** even if only 2,000 files exist.

Weavile exploits three built-in `ext4` metadata shortcuts to skip unused space completely:
1. **`EXT4_BG_INODE_UNINIT` (`bg_flags & 0x0001`)**: The kernel sets this flag on every block group whose inode table has *never* been initialized. Weavile skips the entire group (**0 bytes read**). On our 16 TiB test volume, **131,070 of 131,072 groups** were skipped immediately!
2. **`bg_itable_unused`**: Even inside an initialized group, `bg_itable_unused` tells us how many trailing inode slots have *never* been touched. Weavile truncates the group's read span to `inodes_per_group - bg_itable_unused`, preserving every deleted inode while skipping zeroed tails.
3. **Inode Allocation Bitmap (`--active-only`)**: Each group's bitmap is only **1 KiB** (8,192 bits) versus **2 MiB** for its inode table (**2,048x smaller**). Reading bitmaps first lets `--active-only` read *only* the specific 4 KiB inode-table blocks that have at least one allocated bit set.

These shortcuts trust metadata that the kernel maintains but nothing protects: `INODE_UNINIT`, `bg_itable_unused` and the bitmaps are only checksummed, and anyone with raw write access to the device can recompute a checksum. So after the directory sweep, Weavile follows every live name to an inode it skipped. If that inode is valid anyway (a mode, links, the file type the directory entry names, a good inode checksum), it is listed as `ACTIVE_ALLOC_MISMATCH`, and a directory's subtree is swept too: the same disagreement `e2fsck` pass 5 reports and repairs, and a way to hide a file from every tool that trusts the bitmaps.

![16 TiB Sparse ext4 Pruning: How Weavile Reads < 0.01% of Disk Metadata](images/ext4_sparse_pruning.jpg)

---

## 3. Inside the 256-Byte `ext4` Inode & Block Addressing

Every inode number `ino` (1-based; Inode `2` is always `/`, Inode `8` is the JBD2 Journal) maps directly to a deterministic physical disk offset:

```text
group       = (ino - 1) / s_inodes_per_group
local_index = (ino - 1) % s_inodes_per_group
byte_offset = (gdt[group].bg_inode_table * block_size) + (local_index * s_inode_size)
```

### 3.1 Key Forensic Fields Decoded by Weavile

| Offset | Field | Size | Forensic Role in Weavile |
| :--- | :--- | :---: | :--- |
| `0x00` | `i_mode` | 2 B | File type (`S_ISREG`, `S_ISDIR`, `S_ISLNK`, etc.) + permissions + SUID/SGID/sticky |
| `0x02` / `0x78` | `i_uid` / `l_i_uid_high` | 2+2 B | Full 32-bit owner UID |
| `0x04` / `0x6C` | `i_size_lo` / `i_size_high` | 4+4 B | Full 64-bit size; for directories, the high half counts only with `large_dir`, as in the kernel's `ext4_isize()` |
| `0x08`, `0x0C`, `0x10` | `i_atime`, `i_ctime`, `i_mtime` | 4 B ea | Lower 32-bit UNIX seconds (signed) |
| `0x14` | `i_dtime` | 4 B | **Deletion timestamp** of a free inode; on an inode in use, the next inode of the orphan list (files deleted while open). Weavile reports it as a time only when the bitmap marks the inode free, as `e2fsck` does |
| `0x18` / `0x7A` | `i_gid` / `l_i_gid_high` | 2+2 B | Full 32-bit group GID |
| `0x1A` | `i_links_count` | 2 B | Hardlink reference count (`0` when fully unlinked) |
| `0x1C` / `0x74` | `i_blocks_lo` / `l_i_blocks_high` | 4+2 B | Allocated space in 512-byte units (48 bits with `huge_file`; in file-system blocks when the inode has `HUGE_FILE_FL`) |
| `0x20` | `i_flags` | 4 B | `EXTENTS` (`0x80000`), `INLINE_DATA` (`0x10000000`), `ENCRYPT` (`0x800`), **`IMMUTABLE` (`0x10`, `chattr +i`)**, **`APPEND` (`0x20`, `chattr +a`)**, and every other `lsattr` flag, written as `lsattr` letters |
| `0x28..0x63` | `i_block[15]` | 60 B | Extent tree root OR legacy direct/indirect pointers OR **inline fast symlink** OR **inline directory** |
| `0x64` | `i_generation` | 4 B | Tells apart two files that held the same inode number one after the other; also seeds the inode and directory checksums |
| `0x68` / `0x76` | `i_file_acl_lo` / `_high` | 4+2 B | Block holding extended attributes that do not fit in the inode |
| `0x80` | `i_extra_isize` | 2 B | Confirms presence of extended nanosecond & birth-time fields |
| `0x84`, `0x88`, `0x8C` | `i_*time_extra` | 4 B ea | Upper 30 bits = nanoseconds (`extra >> 2`), lower 2 bits = epoch extension (dates up to year 2446) |
| `0x90`, `0x94` | `i_crtime`, `i_crtime_extra` | 4+4 B | **Birth / creation timestamp** with nanosecond precision |
| `0x80 + i_extra_isize` | in-inode extended attributes | rest of the inode | Magic `0xEA020000`, then entries: `security.capability`, ACLs, SELinux labels, `user.*` |

Extended attributes matter for triage: a binary with `cap_setuid` or `cap_sys_admin` in `security.capability` grants privileges without being setuid, and `find -perm` does not see it. Weavile lists capabilities by default (in `getcap` form) and every attribute with `--xattrs`; attributes stored inside the inode survive deletion with it. See [OUTPUT_FORMAT.md](OUTPUT_FORMAT.md#extended-attributes).

### 3.2 How `i_block[60]` Resolves Directory Blocks (and Fast Symlinks)
Depending on `i_mode` and `i_flags`, Weavile interprets the 60-byte `i_block` payload in four distinct ways:

```mermaid
flowchart TD
    INO["256-Byte ext4 Inode<br/>i_mode + i_flags + i_block[60]"]

    INO -->|"S_ISLNK and size <= 59"| SYM["Fast Symlink Target<br/>Stored inline in i_block[0..58]<br/>(Zero extra disk I/O!)"]

    INO -->|"S_ISDIR and INLINE_DATA_FL"| INL["Inline Directory<br/>Entries inside i_block[4..59]<br/>+ system.data xattr in extra space"]

    INO -->|"S_ISDIR and EXTENTS_FL (0x80000)"| EXT["Extent Tree Header<br/>Magic: 0xF30A (eh_entries, eh_depth)"]
    EXT -->|"eh_depth == 0 (Common)"| LEAF["Up to 4 Inline ext4_extent Leaves<br/>(ee_block, ee_len, 48-bit phys_block)<br/>-> Queued for Pass 2 LBA Sort"]
    EXT -->|"eh_depth > 0 (Huge Dirs)"| IDX["ext4_extent_idx Index Nodes<br/>Points to child extent blocks<br/>-> Recursively resolves leaves"]
    IDX --> LEAF

    INO -->|"S_ISDIR and !EXTENTS_FL (ext2/ext3)"| LEG["Legacy Block Pointers"]
    LEG --> DIR12["i_block[0..11]: 12 Direct Blocks"]
    LEG --> IND123["i_block[12..14]: Single / Double /<br/>Triple Indirect Pointer Trees"]
    DIR12 --> Q["Queued for Pass 2 LBA Sort"]
    IND123 --> Q
```

Notice why **Pass 1** is so lightweight for file listing: Weavile **only** resolves block extents for **directory inodes** (`S_ISDIR`), **slow symlinks** (`S_ISLNK`, `size > 59`), and the **JBD2 Journal** (Inode 8). Regular files' data extents are never read during metadata listing.

---

## 4. Directory Data Blocks, HTree Indexing, & Deletion Mechanics

### 4.1 Linear Directory Blocks (`ext4_dir_entry_2`)
Every directory data block (4 KiB) is a packed linked list of variable-length `ext4_dir_entry_2` records, 4-byte aligned, where each entry carries a `rec_len` byte offset to the next entry:

```text
+---------------+-----------+----------+-----------+----------------------+------------+
| inode (4 B)   | rec_len   | name_len | file_type | name[name_len]       | padding    |
| (u32 LE)      | (2 B LE)  | (1 B)    | (1 B)     | (UTF-8 / raw bytes)  | (4-B align)|
+---------------+-----------+----------+-----------+----------------------+------------+
```

When `metadata_csum` is enabled (default on modern `ext4`), the final 12 bytes of every directory block hold a synthetic checksum tail record (`inode = 0`, `rec_len = 12`, `file_type = 0xDE` `EXT4_FT_DIR_CSUM`).

### 4.2 HTree Indexed Directories (`dir_index`)
When a directory grows beyond a single block, `ext4` converts it into a constant-depth hash B-tree (**HTree**) for O(1) kernel lookups:
- **Block 0 (`dx_root`)**: Contains `.` (`rec_len = 12`), `..` (`rec_len = block_size - 12`), and a hash-to-block routing table (`dx_root_info`).
- **Internal Index Blocks (`dx_node`)**: Disguised as a fake empty entry (`inode = 0`, `rec_len = block_size`, `name_len = 0`, `file_type = 0`) followed by `(hash, block)` entries.
- **Leaf Blocks**: Standard `ext4_dir_entry_2` linked lists containing the actual filenames.

Because Weavile scans *all* blocks belonging to every directory sequentially in LBA order, it simply identifies and skips `dx_root` routing tables and `dx_node` internal blocks while parsing every leaf block linearly—no hash computation required.

### 4.3 What Happens on `unlink()` (and Why Slack Carving Alone Is No Longer Enough)
When a file is deleted via `unlink()`:
1. The file's inode has `i_links_count` decremented to `0`, `i_size` zeroed to `0`, `i_dtime` set to the deletion timestamp, and its bit cleared in `bg_inode_bitmap`.
2. In the parent directory block, the **previous entry's `rec_len` is expanded** to jump over the unlinked entry.

```mermaid
flowchart LR
    subgraph BEFORE["Directory Block BEFORE unlink('dropper.elf')"]
        direction LR
        B_DOT[".<br/>ino=17<br/>rec_len=12"] -->|"12 B"| B_DDOT["..<br/>ino=2<br/>rec_len=12"]
        B_DDOT -->|"12 B"| B_DROP["dropper.elf<br/>ino=19<br/>rec_len=20"]
        B_DROP -->|"20 B"| B_NEXT["app.log<br/>ino=20<br/>rec_len=4040"]
    end

    subgraph AFTER["Directory Block AFTER unlink('dropper.elf') on Linux 5.13+"]
        direction LR
        A_DOT[".<br/>ino=17<br/>rec_len=12"] -->|"12 B"| A_DDOT["..<br/>ino=2<br/>rec_len=32 (12+20)"]
        A_DDOT -->|"Jumps Over Slack"| A_NEXT["app.log<br/>ino=20<br/>rec_len=4040"]
        A_DDOT -.->|"20 B Slack Gap"| SLACK["Before 5.13: residual dirent<br/>Linux 5.13+: ZEROED (00 00...)!<br/>-> Must recover name from JBD2!"]
    end
```

On older kernels (and occasionally after HTree splits), residual `ext4_dir_entry_2` bytes survive in the slack gap (`actual_len..rec_len`), which Weavile carves (`DELETED_SLACK`). However, since Linux 5.13 (commit `6c0912739699`), `ext4_generic_delete_entry` **zeros the deleted entry**, leaving classic tools like Sleuth Kit `fls` able to report only `/$OrphanFiles/OrphanFile-19`. Weavile solves this via **JBD2 Journal Correlation** (Section 6).

---

## 5. Why Tree-Walk Tools Are Slow vs. Weavile's 2-Pass LBA-Sorted Method

### 5.1 The Random I/O Trap of Recursive Tree Walking
Tools like `fls -r` or `dissect.extfs` start at Inode 2 (`/`), read its directory block, and for **every single entry** immediately seek to that child's inode table to inspect its metadata—and if it's a directory, immediately recurse into its scattered directory blocks. On a 2 GiB image with 31,881 entries, `dissect.extfs` issued **65,815 `read()` calls** (averaging 251 bytes/read). On a 10 GiB image with 159,700 entries, `find` issued **210,238 VFS syscalls**.

### 5.2 Weavile's Decoupled 2-Pass LBA-Sorted Pipeline
Weavile **completely decouples** reading inode tables from reading directory blocks, sorting *both* passes in strictly ascending **physical LBA (Logical Block Address)** order and coalescing nearby blocks (within a 64 KiB gap, up to 4 MiB per `pread()`):

- **Pass 0**: Read Superblock + GDT, prune uninitialized groups, and (on offline dirty images) replay committed JBD2 transactions into a read-only in-memory block overlay.
- **Pass 1**: Stream coalesced inode bitmaps and `flex_bg` inode tables into a sparse `InodeTable`, collecting all directory and slow-symlink physical block extents.
- **Pass 2 & 2.5**: Sort directory extents by ascending LBA, stream them sequentially across 1–16 worker threads (parsing live entries + carving `rec_len` slack), and re-check any directories modified mid-scan on live mounts.
- **Pass J & Pass 3**: Stream the JBD2 journal via `O_DIRECT` for deleted/historical recovery and chronological events (`--events-out`), then assemble all full paths purely in RAM (`ParentMap`) and stream the catalog (`-o`).

> For the full 7-stage execution flowchart (including host-safety controls, memory-cap spilling, live re-checks, and exit codes), see [ARCHITECTURE.md — End-to-End Execution Pipeline](ARCHITECTURE.md#21-end-to-end-execution-pipeline).

### 5.3 Disk I/O Pattern Comparison: Tree-Walk vs. Weavile

![Disk I/O Pattern: Recursive Tree-Walk vs. Weavile 2-Pass LBA-Sorted Sweep](images/ext4_2pass_lba_sweep.jpg)

Because **Pass 3** resolves all directory paths purely in RAM using a sparse `ParentMap` hash table, the disk is **never** touched randomly. And because the inode table is allocated lazily in sparse chunks keyed by `ino` rather than a flat array of size `s_inodes_count`, memory usage scales with *actual present files*—never with disk capacity.

---

## 6. The JBD2 Journal (Inode 8) & Live Kernel Page-Cache Coherency

### 6.1 JBD2 On-Disk Structure (Big-Endian)
Inode 8 contains a circular ring buffer (typically 64 MiB–1 GiB) of **atomic metadata transactions**. Every JBD2 metadata block begins with a 12-byte big-endian `journal_header_t` (`h_magic = 0xC03B3998`, `h_blocktype`, `h_sequence`):

1. **Superblock V2 (`h_blocktype = 4`, block 0)**: Specifies `s_blocksize`, `s_maxlen` (ring buffer length), `s_first` (first log block, usually 1), and `s_feature_incompat` (`64BIT = 0x02`, `CSUM_V3 = 0x10`).
2. **Descriptor Block (`h_blocktype = 1`)**: Lists an array of target filesystem block numbers (`fs_blk`) modified in transaction `h_sequence` (16-byte `journal_block_tag3_t` entries when `CSUM_V3` is set), immediately followed in the journal by the raw 4 KiB **Data Blocks** (copies of the modified inode table blocks, directory blocks, and bitmaps).
3. **Commit Block (`h_blocktype = 2`)**: Marks transaction completion and records its commit time with nanosecond precision (`h_commit_sec` at offset `48`, `h_commit_nsec` at offset `56`). That is when the transaction reached the journal, not when the change was made: the kernel commits every 5 seconds by default, and up to `commit=N` seconds with that mount option.
4. **Revoke Block (`h_blocktype = 5`)**: Lists blocks freed/revoked within the transaction.

### 6.2 The Live Mounted `O_DIRECT` Kernel Quirk (`fs/jbd2/commit.c`)
A critical subtlety when reading a **live, mounted** `ext4` block device is how the Linux kernel caches `ext4` metadata versus JBD2 journal data:

- **`ext4` Inode Tables & Directory Blocks** are updated through `sb_bread()` / `buffer_head`, which live directly inside the **block device's unified page cache**. Opening `/dev/sdX` with buffered `O_RDONLY` immediately sees the live in-memory metadata!
- **JBD2 Journal Data Blocks**, however, are written by `fs/jbd2/commit.c` using **raw `submit_bh()` / `bio` requests directly to storage, bypassing the block device's page cache**. If `mkfs.ext4` previously zeroed those journal blocks through the page cache, a buffered `O_RDONLY` read on `/dev/sdX` returns **stale all-zero pages** instead of the committed journal data!

![Live Mounted ext4 Kernel Quirk: Why Weavile Reads Inode 8 via O_DIRECT](images/ext4_jbd2_odirect_quirk.jpg)

By using **buffered `O_RDONLY`** for Passes 0–2 and a dedicated **`O_RDONLY | O_DIRECT`** 4 MiB aligned streaming window for Inode 8 (with automatic fallback to buffered `fd` on non-`O_DIRECT` filesystems like `tmpfs`), Weavile gets:
1. **Live visibility** into both the metadata the kernel has written or cached and the committed JBD2 transactions, without unmounting or freezing the filesystem. What is still only in memory (delayed allocations, `lazytime` timestamps, the running transaction) is not on the disk yet; `--sync` flushes it first.
2. **No page-cache pollution** when streaming a 1 GiB JBD2 journal on a memory-sensitive production database server: `O_DIRECT` reads neither fill nor evict the host's cache.

### 6.3 How Weavile Attributes Journaled Blocks & Reconstructs Deleted Paths
Weavile scans the JBD2 stream in two sequential passes over the 4 MiB window:
- **Pass J1 (Collect & Attribute)**: Walks the journal ring in disk order, collects `COMMIT` timestamps (`tx_seq -> commit_ts`), identifies inode-table blocks by physical address (recording every historical directory `(ino, generation)`), and attributes every checksummed journaled directory block to its exact historical directory by **unwinding the `ext4_dir_entry_tail` CRC32C backwards** to recover `crc32c(fs_seed, dir_ino, dir_gen)`. A CRC is affine, `crc(seed, data) = advance(seed) ^ crc(0, data)`, where `advance` (feeding a block's worth of bytes) is linear and invertible over GF(2); so one forward CRC of the block and four lookups in a table built once per block size give the seed back (see Stigge et al., *Reversing CRC: Theory and Practice*, HU Berlin, 2006). Even if the directory was deleted and its physical block reused by another directory, every recovered name stays pinned to its true original directory.
- **Pass J2 (Chronological Version Diff & Fast Commits)**: Sorts the logged blocks by transaction sequence, compares each directory and inode-table block against its previous version (plus any fast-commit area), and records historical inode snapshots (preserving pre-deletion `i_size` and timestamps even when the inode number is later reused). When `--events-out` is requested, it emits one chronological row per real change (`DIR_ENTRY_LOGGED`, `DIR_ENTRY_UNLINKED`, `INODE_MODIFIED`, `INODE_DELETED`).
- Meanwhile, **Pass 3** pairs unreferenced deleted inodes (`$OrphanFiles/OrphanFile-<ino>`) and reused-inode historical names with their exact reconstructed paths (`DELETED_JBD2_RECOVERED`, `DELETED_JBD2_INODE_REUSED`, `FORMER_NAME_JBD2`, `UNLINKED_OPEN_JBD2`).

![Reverse-CRC32C Journal Attribution: Defeating Directory Block Reuse](images/ext4_reverse_crc_attribution.jpg)

### 6.4 Block Maps of Deleted Files (`--extents-out`)
Deleting a regular file runs in this order (`fs/ext4/inode.c: ext4_evict_inode`): `i_size` is set to 0 and the inode is logged, then the blocks are freed and their addresses zeroed, possibly over several transactions (`ext4_ext_rm_leaf` clears each extent's start and length; `fs/ext4/indirect.c: ext4_free_branches` clears each pointer of an indirect block). So the journal's copies of the inode taken before the deletion still hold `i_block[]` with a non-zero size, and its copies of the extent or indirect blocks still hold the addresses below.

During pass J2, Weavile keeps, for each file that is deleted or reused now, the newest logged copy of its inode whose size is non-zero and whose `i_block[]` still maps something, and remembers every other logged block that could be an extent node or an indirect block. The tree is then rebuilt one level at a time. For each node it needs, Weavile takes the newest copy logged **no later than** that inode copy, so a block reused by another file afterwards is never mixed in. A copy must pass these checks:
- **Extent node**: magic `0xF30A`, the expected depth, `eh_max == (block_size - 12) / 12`, and, with `metadata_csum`, the tail checksum `crc32c(crc32c(crc32c(fs_seed, ino), gen), node[0 .. 12 + 12*eh_max])` (`fs/ext4/extents.c: ext4_extent_block_csum`), which names the file and generation the block belonged to.
- **Indirect block**: every pointer below `s_blocks_count` and at least one non-zero. Indirect blocks have no checksum, so they are taken on their block number.

Freeing a whole extent tree block does not write it again: `ext4_ext_rm_idx` frees it with `EXT4_FREE_BLOCKS_FORGET`, which drops the modified buffer and revokes it in the journal. The block on the device therefore keeps the file's extents until it is reused. With `metadata_csum`, when no journal copy verifies, Weavile reads that block and uses it if its checksum names the file (`extent_block_disk`). This needs only the inode's copy to still be in the journal. Indirect blocks are zeroed before they are freed, and without checksums nothing says whose block it is, so neither falls back to the device.

Each run of data is then checked against the block bitmaps: `blocks_in_use` counts the blocks given to something else since, with `bigalloc` clusters and `BLOCK_UNINIT` groups taken into account.

### 6.5 Superblock History and Reserved Inodes
The superblock keeps a short record of the filesystem's life (`struct ext4_super_block`): `s_mkfs_time`, `s_mtime` (last mount), `s_wtime`, `s_lastcheck`, `s_mnt_count`, `s_last_mounted` (the directory it was last mounted on), `s_kbytes_written`, `s_state`, and, since Linux 2.6.38, the first and last errors the kernel hit (`s_first_error_*`, `s_last_error_*`: time, inode, block, function and line). Times have 8 more high bits at `0x274`-`0x279`. Weavile reports them in `WEAVILE_RESULT` under `filesystem`.

Inodes 1 to `s_first_ino - 1` (normally 10) are reserved. Only some have a use: 1 the bad-block list, 2 the root, 7 the reserved GDT blocks (`resize_inode`: its blocks are in use from `mkfs` on), 8 the journal, and the inodes named by `s_usr_quota_inum`, `s_grp_quota_inum`, `s_prj_quota_inum` and `s_orphan_file_inum`. The kernel never opens the others by name, and neither does any tool that lists files by walking directories, so a reserved inode holding data (`debugfs sif <9> ...`) is a hiding place. Weavile reads these inodes in every mode and lists the ones with data as `RESERVED_INODE_DATA`.
