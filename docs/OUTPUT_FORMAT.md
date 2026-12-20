# Output Format

Weavile writes up to four things: the **catalog** (`-o`, one row per name, TSV or Sleuth Kit bodyfile), the **journal events** (`--events-out`, one row per change the JBD2 journal still holds), the **block maps of deleted files** (`--extents-out`, where their data was), and, for every target, a summary and one `WEAVILE_RESULT {json}` line on `stderr`. The Python port writes the same bytes.

## Catalog (TSV)

One header line, then one row per name. Columns:

| # | Column | Contents |
|---|--------|----------|
| 1 | `mount` | Mount point of the scanned filesystem (`/` for `--device`) |
| 2 | `status` | Where the name comes from and whether its inode is in use; see [Statuses](#statuses) |
| 3 | `inode` | Inode number |
| 4 | `mode` | `ls -l` style type and permissions, with `s`/`S`/`t`/`T` for setuid, setgid and sticky |
| 5 | `flags` | Inode flags as `lsattr` letters, see [Flags](#flags); `-` when none is set |
| 6–7 | `uid`, `gid` | 32-bit owner and group |
| 8 | `links` | `i_links_count` |
| 9 | `size` | `i_size` (64 bit; for directories, the high half only with `large_dir`, as the kernel reads it) |
| 10–13 | `atime`, `mtime`, `ctime`, `crtime` | `seconds.nanoseconds` since the epoch; `crtime` is `0.000000000` on 128-byte inodes |
| 14 | `dtime` | Deletion time in seconds, `0` when there is none; see [dtime](#dtime) |
| 15 | `path` | Full path, escaped (see [Escaping](#escaping)) |
| 16 | `symlink_target` | Target of a symbolic link, escaped |
| 17 | `generation` | `i_generation`: tells two files apart that used the same inode number one after the other |
| 18 | `blocks` | Allocated space in 512-byte units, like `stat`'s `st_blocks` (converted from file-system blocks for `HUGE_FILE` inodes) |
| 19 | `xattrs` | Extended attributes; see [Extended attributes](#extended-attributes) |

Columns 3 to 14 and 17 to 19 describe the inode **at the time it had this name**. When that is not known (a carved name whose inode number now belongs to another file, a name only a fast commit records) they are zero and the `xattrs` column is empty.

### Statuses

| Status | Meaning |
|--------|---------|
| `ACTIVE` | A name in a directory block, for an inode in use |
| `ACTIVE_ALLOC_MISMATCH` | A name in a directory block, for an inode that is in use by every other measure (mode, links, file type, checksum) while the inode bitmap, or an `INODE_UNINIT` group flag, says it is free. `e2fsck` would repair this; a file hidden this way is also missed by tools that trust the bitmaps. Counted in `alloc_mismatch` and reported with a warning |
| `DELETED_INODE` | A name still in a directory block whose inode is free: a crash, a stale entry, or corruption |
| `DELETED_SLACK` | A name carved from the slack space of a directory entry (`rec_len`), whose inode is free. Linux 5.13 and later zero this space on unlink, so these come mostly from older kernels and directory splits |
| `DELETED_SLACK_INODE_IN_USE` | A carved name whose inode number now belongs to a file in use: possibly another file, so its metadata columns are left empty |
| `DELETED_JBD2_RECOVERED` | A name only the journal still knows, for an inode that is free. Metadata comes from the journal's last copy of the inode, so the size is the size before deletion |
| `DELETED_JBD2_INODE_REUSED` | A name only the journal knows, whose inode number has since been given to another file |
| `FORMER_NAME_JBD2` | An earlier name (before a rename) of a file still listed under its current name |
| `ACTIVE_NAME_FROM_JBD2` | A name from the journal for a linked inode in use that no directory block names |
| `UNLINKED_OPEN_JBD2` | A name from the journal for an inode in use with no links: deleted while a process still holds it open |
| `PENDING_FAST_COMMIT` | A name created by a fast commit that a full commit has not covered yet |
| `ORPHAN_ACTIVE` | An inode in use that no name points to, listed as `$OrphanFiles/OrphanFile-<ino>` |
| `ORPHAN_DELETED` | A deleted inode that no name points to (forensic mode only) |
| `CREATED_DURING_SCAN` | Live scans: an inode allocated after the directories were read |
| `RESERVED_INODE_DATA` | A reserved inode (below `s_first_ino`, normally 11) that holds data while it should be empty, listed as `$ReservedInodes/Inode-<ino>`. The root, journal, quota, orphan-file and resize (7) inodes have a use and are not listed. Inode 1 holds the bad-block list, which `mke2fs -l` or `e2fsck -l` can fill legitimately; any other reserved inode with data is a place to hide it from every tool that lists files by name. Counted in `reserved_data` and reported with a warning |

`--active-only` writes only names from directory blocks and orphans in use; it does not carve slack or read the journal.

When a directory's own path cannot be rebuilt, its place in the path is a tag: `<ORPHAN_DIR_N>` (no name found for directory `N`), `<DELETED_DIR_N_GEN_G>` (a deleted directory the journal attributes by inode and generation), `<CYCLE_DIR_N>` (parent chain loops), `<TOO_DEEP_DIR_N>`. Names in `fscrypt` directories are ciphertext on disk and appear as `<FSCRYPT_ENC:len=N:hex=...>`.

### Flags

`lsattr` letters, in `lsattr`'s order: `s u S D i a d A c E j t T C x F N P V m` (secure deletion, undelete, sync, dirsync, immutable, append only, no dump, no atime, compressed, encrypted, data journaling, no tail merging, top of hierarchy, no copy on write, DAX, casefold, inline data, project inheritance, verity, no compression). The extents (`e`) and indexed directory (`I`) flags describe on-disk layout, are set on nearly every file, and are left out.

### dtime

`i_dtime` has two uses: the deletion time of a free inode, and, for an inode in use, the link to the next inode on the orphan list (files deleted while open, or being truncated). Following `e2fsck`, the column shows the deletion time only for an inode the bitmap marks free, and `0` for one in use. When the bitmap is unknown (an inode copy from the journal, an unreadable bitmap), it applies `e2fsck`'s test: a value below the inode count on a filesystem created after that time is an orphan link, not a date.

### Size and delayed allocation

`size` is the on-disk size (`i_disksize`). A file written in the last seconds before the scan may still have its data and size in the page cache only (delayed allocation), so the catalog can show an older, smaller size. Weavile is a triage tool for hosts where the activity of interest is older than that; for the fullest data on a live host, `--sync` flushes the filesystem first, through a bounded `syncfs()`.

### Extended attributes

By default the column lists only `security.capability`, the attribute that grants file capabilities. `--xattrs` lists every attribute. Entries are separated by `;`, as `name=value`:

- Capabilities in `getcap` form: `security.capability=cap_net_raw,cap_sys_admin=ep`, with ` [rootid=N]` for namespaced (v3) capabilities.
- POSIX ACLs in `getfacl` short form: `system.posix_acl_access=u::rw-,u:1000:r--,g::r--,m::r--,o::---`.
- Printable values as text (up to 256 bytes), other values up to 64 bytes as `0x` hex, longer ones as `<len=N>`. Values stored in a separate inode (`ea_inode`) appear as `<ea_inode=N,len=M>`.
- `<bad_checksum>` marks an external attribute block whose checksum fails. With `--xattrs`, `<corrupt>` and `<bad_xattr_block>` mark damaged areas.
- The column is cut at 4,095 bytes, ending with `;<truncated>`.

Attributes stored inside the inode (256-byte inodes) are kept for deleted files too; those in a separate block are listed only for inodes in use, as the block may have been reused.

### Escaping

Names, paths and link targets are raw bytes. Bytes below `0x20`, `0x7F` and `\` are escaped as `\t`, `\n`, `\r`, `\\` or `\xNN`, so a hostile name cannot break a row or imitate another one. In the bodyfile, `|` is escaped as `\x7c` too. In the `xattrs` column every escape is `\xNN`: bytes below `0x20`, `0x7F`, `\` and the `;` separator, plus `=` inside attribute names (`user.note` set to `a;b=c` is written `user.note=a\x3bb=c`).

## Catalog (bodyfile)

`--format bodyfile` writes Sleuth Kit bodyfile 3 lines (`MD5|name|inode|mode|uid|gid|size|atime|mtime|ctime|crtime`, MD5 always `0`) for `mactime`, Plaso or Timesketch. Times are whole seconds. Deleted names carry a suffix: ` (deleted)`, ` (deleted-jbd2)` or ` (former-name-jbd2)`.

## Journal events

`--events-out` writes one row per change the journal records, in commit order:

| Column | Contents |
|--------|----------|
| `mount` | Mount point |
| `tx_seq` | JBD2 transaction sequence number |
| `commit_ts` | Commit time of that transaction (`seconds.nanoseconds`) |
| `event` | `DIR_ENTRY_LOGGED` (a name present in a logged directory block), `DIR_ENTRY_UNLINKED` (a name gone from the next version of that block), `INODE_MODIFIED`, `INODE_DELETED` |
| `inode`, `mode`, `size`, `dtime` | The inode as logged in that transaction |
| `path` | Full path, escaped |

`commit_ts` is when the transaction reached the journal, not when the change was made: the kernel commits every 5 seconds by default, and up to `commit=N` seconds with that mount option (600 on some database and cloud hosts). The journal is a ring buffer, so how far back it reaches depends on its size and the write rate.

## Block maps of deleted files

Deleting a file zeroes the block addresses in its inode, and in the extent or indirect blocks below it. The journal can still hold copies of both from before the deletion. `--extents-out` rebuilds each deleted file's block map from them and writes one row per run of blocks, which is what is needed to read the data back (`dd`, `icat` on a copy of the inode, or any carving tool given the offsets). It needs the journal, so it cannot be combined with `--active-only` or `--no-jbd2`.

| Column | Contents |
|--------|----------|
| `mount` | Mount point |
| `inode`, `generation` | The deleted file. An inode number is reused by later files; the generation tells them apart |
| `status` | `DELETED` (the inode is free now) or `INODE_REUSED` (another file holds the inode number now) |
| `tx_seq`, `commit_ts` | The transaction of the copy of the inode used, the last one that still mapped the data |
| `size` | The file's size in that copy |
| `logical_block` | Position in the file, in filesystem blocks |
| `physical_block`, `blocks` | Where the run is on the device, and its length in filesystem blocks |
| `unwritten` | `1` for an extent allocated but never written (`fallocate`): it reads as zeros |
| `source` | Where the run comes from, below |
| `blocks_in_use` | How many of these blocks the block bitmaps now give to something else (`-` when unknown). Non-zero means part of the data is overwritten. Zero does not prove the data is intact: a block may have been used and freed again since |
| `path` | The file's last path the journal knows, escaped, or `<inode_N>` |

| Source | Meaning |
|--------|---------|
| `inode` | From the inode's own copy: the first 4 extents, or the first 12 blocks of an ext2/ext3 file |
| `extent_block` | From a journaled extent tree block whose checksum names the file (inode and generation), so it cannot belong to another file. Only copies logged no later than the inode's copy are used |
| `extent_block_nocsum` | Without `metadata_csum`: a journaled extent block taken on its block number and structure alone |
| `indirect_block` | From a journaled ext2/ext3 indirect block, taken on its block number (indirect blocks have no checksum) |
| `extent_block_disk` | From the extent block on the device itself. A freed extent tree block is not written again (`EXT4_FREE_BLOCKS_FORGET`), so until it is reused it still holds the file's extents; it is used only when its checksum names the file. Indirect blocks are zeroed when freed, and without checksums nothing says whose block it is, so neither is read from the device |
| `unresolved` | A tree block that no copy could supply: `physical_block` is that tree block, `blocks` is `0`, and the part of the file it mapped is missing |

Rows are ordered by inode, file and position. Runs that continue each other are merged. Files whose inode is in use by the same file (not deleted after all) are not listed. How long the copies last depends on the journal's size and the write rate: with a 16 MiB journal, a few hundred later transactions are enough to push them out; `mke2fs` gives filesystems of 16 GiB and more a journal of 128 MiB to 1 GiB, which holds proportionally more.

## Summary and `WEAVILE_RESULT`

Each target ends with a short human summary and one machine-readable line on `stderr`:

```text
WEAVILE_RESULT {"mount":"/","device":"/dev/sda1","exit":0,"complete":true,"live":true,"journal":"live","replayed_tx":0,"rows":279114,"journal_events":6211,"unreadable_blocks":0,"torn_dir_blocks":0,"bad_dir_trees":0,"lost_groups":0,"unattributed_journal_blocks":0,"unsettled_dirs":0,"alloc_mismatch":0,"memory_capped":false,"reserved_data":0,"block_map_files":0,"block_map_unresolved":0,"filesystem":{"uuid":"0f2c5e4a-7d0b-4f43-9a51-2a8b9d6c1e77","label":"","created":1704164645,"last_mount":1765432100,"last_write":1765432100,"last_check":1704164645,"mount_count":37,"last_mounted_on":"/","kbytes_written":918273645,"cleanly_unmounted":false,"errors_detected":false,"error_count":0}}
```

| Field | Meaning |
|-------|---------|
| `exit` | This target's exit code (below) |
| `complete` | `true` only when nothing was left out |
| `live` | Read as a mounted, changing filesystem. A device mounted elsewhere (read-only, in another mount namespace, through a loop or device-mapper device) counts as live, and its journal is not replayed |
| `journal` | `live`, `clean`, `replayed` (a dirty journal replayed in memory, offline), `none`, `not read`, or the reason it was skipped |
| `replayed_tx` | Transactions replayed in memory |
| `rows`, `journal_events` | Lines written |
| `unreadable_blocks`, `torn_dir_blocks`, `bad_dir_trees`, `lost_groups` | Metadata that could not be read or parsed |
| `unattributed_journal_blocks` | Journaled directory blocks whose directory could not be identified |
| `unsettled_dirs` | Live scans: directories still changing after the last re-check |
| `alloc_mismatch` | Rows with `ACTIVE_ALLOC_MISMATCH` |
| `memory_capped` | The RAM cap was reached |
| `reserved_data` | Rows with `RESERVED_INODE_DATA` |
| `block_map_files`, `block_map_unresolved` | With `--extents-out`: deleted files with a block map, and tree blocks no copy could supply |
| `filesystem` | The superblock's record of the filesystem's life, below. Absent when the superblock could not be read |

`filesystem` holds `uuid`, `label`, `created` (mkfs), `last_mount`, `last_write`, `last_check` (`e2fsck`), all in Unix seconds (`0` = never); `mount_count` since the last check; `last_mounted_on`, the directory it was last mounted on, which tells where an image or a moved disk came from; `kbytes_written` over the filesystem's life; `cleanly_unmounted` and `errors_detected` (the state flags); and `error_count`. When the kernel has recorded errors, `first_error` and `last_error` give their `time`, `inode`, `block`, kernel `function` and source `line`: a filesystem that reported an error in `ext4_lookup` on a given inode last week is a lead. Labels and paths are raw bytes from the disk; in the JSON every byte from `0x80` up is written as `\u00XX`, so `label.encode("latin-1")` gives them back. The human summary has the same as a `History:` line.

## Exit codes

| Code | Meaning |
|------|---------|
| `0` | Complete |
| `1` | Error: bad arguments, not ext2/3/4, wrong device behind a mount, output write error |
| `2` | Memory cap reached: the listing is incomplete |
| `3` | Permission denied opening the device |
| `4` | Interrupted (`SIGINT`, `SIGTERM`, `SIGHUP`) |
| `5` | Incomplete: unreadable or corrupt metadata, see the counters above |

With `--all`, the exit code is the most severe across targets.
