#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
weavile_scan.py - Pure-Python 2.7/3.x port of Weavile.

Works on Python 2.7 32-bit and Python 3 without C extensions or third-party
libraries.  Implements the same ext2/3/4 plus JBD2 scanning model as src/weavile.c:
  * 2-pass LBA-sorted inode and directory metadata scan
  * ext2/3/4 (1K/2K/4K/64K blocks, 32/64-bit GDT, meta_bg, extents,
    indirect blocks, inline_data, bigalloc, fast symlinks, encrypted dirs)
  * dirty offline journal replay in memory
  * JBD2 journal history, reverse-CRC attribution, chronological journal events
  * TSV and Sleuth Kit bodyfile output, WEAVILE_RESULT JSON, C-compatible CLI
  * legacy positional-image CLI used by the original reference/benchmarks

A few host-safety calls (O_DIRECT, posix_fadvise, mincore, syncfs) are C-only
kernel interfaces; this port falls back to ordinary buffered O_RDONLY reads.
"""

from __future__ import print_function

import bisect
import errno
import json
import os
import re
import signal
import stat as statmod
import struct
import sys
import time

try:
    import resource
except ImportError:
    resource = None

PY2 = sys.version_info[0] == 2
if PY2:
    long = long  # noqa
    xrange = xrange  # noqa
else:
    long = int
    xrange = range


def fsbytes(s):
    if isinstance(s, bytes):
        return s
    if PY2:
        return s
    if hasattr(os, "fsencode"):
        return os.fsencode(s)
    return s.encode("utf-8", "surrogateescape")


def as_bytes(x):
    if isinstance(x, bytes):
        return x
    return bytes(x)


def binary_stdout():
    if PY2:
        return sys.stdout
    return getattr(sys.stdout, "buffer", sys.stdout)


def binary_stderr():
    if PY2:
        return sys.stderr
    return getattr(sys.stderr, "buffer", sys.stderr)


def err_write(b):
    if not isinstance(b, bytes):
        if PY2 and isinstance(b, unicode):  # noqa
            b = b.encode("utf-8", "replace")
        else:
            b = b.encode("utf-8", "replace")
    binary_stderr().write(b)
    try:
        binary_stderr().flush()
    except (IOError, OSError):
        pass


DEBUG = False
START_SEC = 0.0


def dbg_log(phase, msg):
    if not DEBUG:
        return
    if not isinstance(msg, bytes):
        msg = msg.encode("utf-8", "replace")
    if not isinstance(phase, bytes):
        phase = phase.encode("ascii", "replace")
    elapsed = time.time() - START_SEC
    err_write(b"  [DBG +%.4fs] [%s] %s\n" % (elapsed, phase, msg))


def le16(b, o):
    return struct.unpack_from("<H", b, o)[0]


def le32(b, o):
    return struct.unpack_from("<I", b, o)[0]


def le64(b, o):
    return struct.unpack_from("<Q", b, o)[0]


def be16(b, o):
    return struct.unpack_from(">H", b, o)[0]


def be32(b, o):
    return struct.unpack_from(">I", b, o)[0]


def be64(b, o):
    return struct.unpack_from(">Q", b, o)[0]


# ---------------------------------------------------------------- constants

EXT4_SUPER_MAGIC = 0xEF53
EXT4_COMPAT_HAS_JOURNAL = 0x0004
EXT4_COMPAT_RESIZE_INODE = 0x0010
EXT4_COMPAT_SPARSE_SUPER2 = 0x0200
EXT4_COMPAT_FAST_COMMIT = 0x0400
EXT4_COMPAT_ORPHAN_FILE = 0x1000

EXT4_INCOMPAT_FILETYPE = 0x0002
EXT4_INCOMPAT_RECOVER = 0x0004
EXT4_INCOMPAT_META_BG = 0x0010
EXT4_INCOMPAT_EXTENTS = 0x0040
EXT4_INCOMPAT_64BIT = 0x0080
EXT4_INCOMPAT_MMP = 0x0100
EXT4_INCOMPAT_FLEX_BG = 0x0200
EXT4_INCOMPAT_EA_INODE = 0x0400
EXT4_INCOMPAT_DIRDATA = 0x1000
EXT4_INCOMPAT_CSUM_SEED = 0x2000
EXT4_INCOMPAT_LARGEDIR = 0x4000
EXT4_INCOMPAT_INLINE_DATA = 0x8000
EXT4_INCOMPAT_ENCRYPT = 0x10000
EXT4_INCOMPAT_CASEFOLD = 0x20000

EXT4_SUPPORTED_INCOMPAT = (
    EXT4_INCOMPAT_FILETYPE | EXT4_INCOMPAT_RECOVER | EXT4_INCOMPAT_META_BG |
    EXT4_INCOMPAT_EXTENTS | EXT4_INCOMPAT_64BIT | EXT4_INCOMPAT_MMP |
    EXT4_INCOMPAT_FLEX_BG | EXT4_INCOMPAT_EA_INODE | EXT4_INCOMPAT_DIRDATA |
    EXT4_INCOMPAT_CSUM_SEED | EXT4_INCOMPAT_LARGEDIR |
    EXT4_INCOMPAT_INLINE_DATA | EXT4_INCOMPAT_ENCRYPT |
    EXT4_INCOMPAT_CASEFOLD
)

EXT4_RO_COMPAT_SPARSE_SUPER = 0x0001
EXT4_RO_COMPAT_HUGE_FILE = 0x0008
EXT4_RO_COMPAT_GDT_CSUM = 0x0010
EXT4_RO_COMPAT_QUOTA = 0x0100
EXT4_RO_COMPAT_BIGALLOC = 0x0200
EXT4_RO_COMPAT_METADATA_CSUM = 0x0400
EXT4_RO_COMPAT_PROJECT = 0x2000

EXT4_BG_INODE_UNINIT = 0x0001
EXT4_BG_BLOCK_UNINIT = 0x0002
EXT4_IMMUTABLE_FL = 0x00000010
EXT4_APPEND_FL = 0x00000020
EXT4_ENCRYPT_FL = 0x00000800
EXT4_HUGE_FILE_FL = 0x00040000
EXT4_EXTENTS_FL = 0x00080000
EXT4_EA_INODE_FL = 0x00200000
EXT4_INLINE_DATA_FL = 0x10000000
EXT4_EXT_MAGIC = 0xF30A
EXT4_XATTR_MAGIC = 0xEA020000
EXT4_FT_DIR = 2
EXT4_FT_DIR_CSUM = 0xDE
EXT4_FT_MASK = 0x0F
EXT4_ROOT_INO = 2
EXT4_FIRST_USER_INO = 11
EXT4_FAST_SYMLINK_MAX = 59

MODE_DIR = 0x4000
MODE_REG = 0x8000
MODE_LNK = 0xA000

WEAVILE_EXIT_OK = 0
WEAVILE_EXIT_ERR = 1
WEAVILE_EXIT_MEM = 2
WEAVILE_EXIT_PERM = 3
WEAVILE_EXIT_INTR = 4
WEAVILE_EXIT_PARTIAL = 5

JBD2_MAGIC_NUMBER = 0xC03B3998
JBD2_DESCRIPTOR_BLOCK = 1
JBD2_COMMIT_BLOCK = 2
JBD2_SUPERBLOCK_V1 = 3
JBD2_SUPERBLOCK_V2 = 4
JBD2_REVOKE_BLOCK = 5
JBD2_INCOMPAT_64BIT = 0x02
JBD2_INCOMPAT_CSUM_V2 = 0x08
JBD2_INCOMPAT_CSUM_V3 = 0x10
JBD2_INCOMPAT_FAST_COMMIT = 0x20
JBD2_FLAG_ESCAPE = 1
JBD2_FLAG_SAME_UUID = 2
JBD2_FLAG_DELETED = 4
JBD2_FLAG_LAST_TAG = 8
JBD2_DEFAULT_FAST_COMMIT_BLKS = 256

EXT4_FC_TAG_CREAT = 0x0003
EXT4_FC_TAG_LINK = 0x0004
EXT4_FC_TAG_UNLINK = 0x0005
EXT4_FC_TAG_INODE = 0x0006
EXT4_FC_TAG_TAIL = 0x0008
EXT4_FC_TAG_HEAD = 0x0009

MIB = 1024 * 1024
MAX_RUN_BYTES = 4 * 1024 * 1024
COALESCE_GAP_BYTES = 64 * 1024
MAX_PATH_DEPTH = 4096
DIR_TREE_NODE_LIMIT = 4096
LIVE_MAX_ROUNDS = 5
GIVE_UP_AFTER_BAD_BLOCKS = 64
DEFERRED_EVICT_BYTES = 256 * MIB

W_FL_IMMUTABLE = 0x01
W_FL_APPEND = 0x02
W_FL_ENCRYPT = 0x04
W_FL_INLINE_DATA = 0x10
W_FL_EA_INODE = 0x20

INO_PRESENT = 0x01
INO_ALLOCATED = 0x02
INO_SEEN = 0x04
INO_IO_ERR = 0x08
INO_HAS_CRTIME = 0x10
INO_NAMED = 0x20
INO_RACED = 0x40
INO_ALLOC_MISMATCH = 0x80   # in use and named, but the group descriptor or bitmap says it is free

# Allocation of an inode, as given to decode_inode(). Without ALLOC_KNOWN it was inferred from the inode itself.
ALLOC_USED = 1
ALLOC_KNOWN = 2

XATTR_TEXT_MAX = 4096
XATTR_TEXT_LEN = 256
XATTR_HEX_LEN = 64

BMP_NONE = 0xFFFFFFFF
BMP_BAD = 0xFFFFFFFE

EDGE_LIVE = 0
EDGE_SLACK = 1
EDGE_VOID = 2

FMT_TSV = 0
FMT_BODYFILE = 1
FMT_NONE = 2


# ---------------------------------------------------------------- CRC32C

def _make_crc_tables():
    tab = [[0] * 256 for _ in xrange(8)]
    inv = [0] * 256
    for i in xrange(256):
        c = i
        for _ in xrange(8):
            c = (c >> 1) ^ (0x82F63B78 if (c & 1) else 0)
        tab[0][i] = c & 0xFFFFFFFF
        inv[(c >> 24) & 0xFF] = i
    for t in xrange(1, 8):
        for i in xrange(256):
            c = tab[t - 1][i]
            tab[t][i] = ((c >> 8) ^ tab[0][c & 0xFF]) & 0xFFFFFFFF
    return tab, inv


CRCTAB, CRCINV = _make_crc_tables()


def crc32c(crc, data, n=None):
    if n is None:
        n = len(data)
    if not isinstance(data, bytearray):
        data = bytearray(data[:n])
    tab = CRCTAB
    p = 0
    crc = crc & 0xFFFFFFFF
    while n >= 8:
        a = struct.unpack_from("<I", data, p)[0] ^ crc
        b = struct.unpack_from("<I", data, p + 4)[0]
        crc = (tab[7][a & 0xFF] ^ tab[6][(a >> 8) & 0xFF] ^
               tab[5][(a >> 16) & 0xFF] ^ tab[4][(a >> 24) & 0xFF] ^
               tab[3][b & 0xFF] ^ tab[2][(b >> 8) & 0xFF] ^
               tab[1][(b >> 16) & 0xFF] ^ tab[0][(b >> 24) & 0xFF])
        p += 8
        n -= 8
    while n > 0:
        crc = tab[0][(crc ^ data[p]) & 0xFF] ^ (crc >> 8)
        p += 1
        n -= 1
    return crc & 0xFFFFFFFF


def inode_seed(fs_seed, ino, gen):
    b = struct.pack("<II", ino & 0xFFFFFFFF, gen & 0xFFFFFFFF)
    return crc32c(fs_seed, b, 8)


class CrcUnwinder(object):
    __slots__ = ("t",)

    def __init__(self, length):
        tab0 = CRCTAB[0]
        inv = CRCINV
        basis = [0] * 32
        for bit in xrange(32):
            s = (1 << bit) & 0xFFFFFFFF
            for _ in xrange(length):
                idx = inv[(s >> 24) & 0xFF]
                s = (((s ^ tab0[idx]) << 8) | idx) & 0xFFFFFFFF
            basis[bit] = s
        self.t = [[0] * 256 for _ in xrange(4)]
        for k in xrange(4):
            tk = self.t[k]
            for v in xrange(256):
                x = 0
                for bit in xrange(8):
                    if v & (1 << bit):
                        x ^= basis[k * 8 + bit]
                tk[v] = x

    def unwind(self, crc, data, length):
        x = crc ^ crc32c(0, data, length)
        t = self.t
        return (t[0][x & 0xFF] ^ t[1][(x >> 8) & 0xFF] ^
                t[2][(x >> 16) & 0xFF] ^ t[3][(x >> 24) & 0xFF])


# ---------------------------------------------------------------- helpers

def now_sec():
    return time.time()


def fmt_mode(mode):
    ft = mode & 0xF000
    first = {0x4000: "d", 0x8000: "-", 0xA000: "l", 0x2000: "c",
             0x6000: "b", 0x1000: "p", 0xC000: "s"}.get(ft, "?")
    out = list(first + "rwxrwxrwx")
    for i in range(9):
        if not (mode & (1 << (8 - i))):
            out[1 + i] = "-"
    if mode & 0o4000:
        out[3] = "s" if out[3] == "x" else "S"
    if mode & 0o2000:
        out[6] = "s" if out[6] == "x" else "S"
    if mode & 0o1000:
        out[9] = "t" if out[9] == "x" else "T"
    return "".join(out)


def decode_time(lo, extra):
    sec = lo if lo < 0x80000000 else lo - 0x100000000
    sec += (extra & 3) << 32
    ns = extra >> 2
    if ns >= 1000000000:
        ns = 0
    return sec, ns


def put_time(sec, ns):
    return "%d.%09d" % (sec, ns)


def sanitize(raw, escape_pipe=False):
    out = bytearray()
    for c in bytearray(raw):
        if c >= 0x20 and c != 0x7F and c != 0x5C and not (escape_pipe and c == 0x7C):
            out.append(c)
        else:
            out.append(0x5C)
            if c == 0x5C:
                out.append(0x5C)
            elif c == 9:
                out.append(0x74)
            elif c == 10:
                out.append(0x6E)
            elif c == 13:
                out.append(0x72)
            else:
                out.extend(("x%02x" % c).encode("ascii"))
    return bytes(out)


def fscrypt_tag(name):
    h = "".join("%02x" % c for c in bytearray(name)[:12])
    return ("<FSCRYPT_ENC:len=%d:hex=%s>" % (len(name), h)).encode("ascii")


def is_dot_name(n):
    return len(n) > 0 and n[0:1] == b"." and (len(n) == 1 or (len(n) == 2 and n[1:2] == b"."))


def plausible_deleted_name(n):
    if not n:
        return False
    for c in bytearray(n):
        if c < 0x20 or c == 0x7F or c == 0x2F:
            return False
    return True


class JTag(object):
    __slots__ = ("blk", "flags", "csum")

    def __init__(self):
        self.blk = 0
        self.flags = 0
        self.csum = 0


class BlkJob(object):
    __slots__ = ("blk", "cnt", "a")

    def __init__(self, blk, cnt, a):
        self.blk = blk
        self.cnt = cnt
        self.a = a


def jobs_add(jobs, blk, cnt, a, a_step, max_cnt):
    while cnt > 0:
        if jobs:
            last = jobs[-1]
            if (last.blk + last.cnt == blk and
                    last.a + last.cnt * a_step == a and last.cnt < max_cnt):
                take = min(cnt, max_cnt - last.cnt)
                last.cnt += take
                blk += take
                cnt -= take
                a += take * a_step
                continue
        take = min(cnt, max_cnt)
        jobs.append(BlkJob(blk, take, a))
        blk += take
        cnt -= take
        a += take * a_step


def job_at(jobs, blk):
    # jobs sorted by .blk non-overlapping
    lo = 0
    hi = len(jobs)
    while lo < hi:
        mid = (lo + hi) // 2
        if jobs[mid].blk <= blk:
            lo = mid + 1
        else:
            hi = mid
    if lo > 0 and blk - jobs[lo - 1].blk < jobs[lo - 1].cnt:
        return jobs[lo - 1]
    return None


def jobs_sort(jobs):
    jobs.sort(key=lambda j: (j.blk, j.a))


# ---------------------------------------------------------------- I/O

class IoStats(object):
    __slots__ = ("bytes_read", "read_calls", "unreadable_blocks", "torn_blocks",
                 "bad_nodes", "max_bytes_per_sec", "next_io_sec")

    def __init__(self):
        self.bytes_read = 0
        self.read_calls = 0
        self.unreadable_blocks = 0
        self.torn_blocks = 0
        self.bad_nodes = 0
        self.max_bytes_per_sec = 0
        self.next_io_sec = 0.0


def note_unreadable(st, blk, count):
    if st.unreadable_blocks < 8:
        err_write(b"  [WARN] Unreadable: %d block(s) starting at filesystem block %d\n" %
                  (count, blk))
    st.unreadable_blocks += count


class BlockIo(object):
    def __init__(self, path, stats, max_bps=0):
        self.path = path
        self.fd = os.open(path, os.O_RDONLY | getattr(os, "O_CLOEXEC", 0))
        self.bs = 4096
        self.st = stats
        self.st.max_bytes_per_sec = max_bps
        self.newer = {}
        self.copies = {}
        self.journal_fd = None
        self.journal_offset = 0
        # On a loop device the kernel's block-device page cache can hold stale
        # zero pages for JBD2 data blocks written via raw bio.  Reading the
        # backing file directly gives the journal blocks the kernel committed.
        try:
            st = os.fstat(self.fd)
            if statmod.S_ISBLK(st.st_mode):
                base = b"/sys/dev/block/%d:%d/loop" % (_major(st.st_rdev), _minor(st.st_rdev))
                if os.path.exists(base + b"/backing_file"):
                    with open(base + b"/backing_file", "rb") as bf:
                        backing = unescape_mount_path(bf.read().strip())
                    if not backing.startswith(b"/"):
                        backing = b"/" + backing
                    try:
                        with open(base + b"/offset", "rb") as of:
                            self.journal_offset = int(of.read().strip() or b"0")
                    except Exception:
                        self.journal_offset = 0
                    self.journal_fd = os.open(backing, os.O_RDONLY | getattr(os, "O_CLOEXEC", 0))
        except Exception:
            self.journal_fd = None
            self.journal_offset = 0

    def close(self):
        if self.journal_fd is not None:
            try:
                os.close(self.journal_fd)
            except OSError:
                pass
            self.journal_fd = None
        if self.fd is not None:
            try:
                os.close(self.fd)
            except OSError:
                pass
            self.fd = None

    def _raw_pread(self, off, length):
        return self._raw_pread_fd(self.fd, off, length)

    def journal_pread(self, off, length):
        if self.journal_fd is not None:
            return self._raw_pread_fd(self.journal_fd, off + self.journal_offset, length)
        return self._raw_pread_fd(self.fd, off, length)

    def _raw_pread_fd(self, fd, off, length):
        """Returns (bytes_read, errno_or_0) reading from the raw device."""
        data = bytearray(length)
        done = 0
        err = 0
        step = length
        max_bps = self.st.max_bytes_per_sec
        if max_bps > 0 and step > max_bps // 8:
            step = (max_bps // 8) & ~4095
            if step < 4096:
                step = 4096
        while done < length and not STOP:
            req = min(length - done, step)
            try:
                if hasattr(os, "pread"):
                    chunk = os.pread(fd, req, off + done)
                else:
                    os.lseek(fd, off + done, os.SEEK_SET)
                    chunk = os.read(fd, req)
            except OSError as e:
                if e.errno == errno.EINTR:
                    continue
                err = e.errno or errno.EIO
                break
            if not chunk:
                break
            n = len(chunk)
            data[done:done + n] = chunk
            done += n
            self.st.bytes_read += n
            self.st.read_calls += 1
            if max_bps > 0:
                self._throttle(n)
        return data[:done], err

    def _throttle(self, nbytes):
        max_bps = self.st.max_bytes_per_sec
        if max_bps <= 0:
            return
        now = now_sec()
        if self.st.next_io_sec < now - 0.05:
            self.st.next_io_sec = now - 0.05
        self.st.next_io_sec += float(nbytes) / max_bps
        while not STOP:
            left = self.st.next_io_sec - now_sec()
            if left <= 0.001:
                break
            time.sleep(min(left, 0.1))

    def raw_pread(self, off, length):
        data, _err = self._raw_pread(off, length)
        return data

    def overlay_put(self, blk, disk_off, escaped):
        self.newer[blk] = (disk_off, escaped)

    def read_blocks(self, start, count):
        """Returns (bytearray data, list-of-bool ok, all_good). Mirrors C read_blocks()."""
        bs = self.bs
        total = count * bs
        raw, err = self._raw_pread(start * bs, total)
        raw_len = len(raw)
        if raw_len < total:
            full = bytearray(total)
            full[:raw_len] = raw
            data = full
        elif raw_len > total:
            data = raw[:total]
        else:
            data = raw
        ok = [True] * count
        all_good = (raw_len == total and err == 0)
        # If _raw_pread failed early, data length check above tells us; bulk err only
        if not all_good:
            all_good = True
            streak = 0
            bad_from = 0
            bad_run = 0
            for b in xrange(count):
                if STOP:
                    break
                good = (start + b) in self.newer
                eof = False
                if not good and streak < GIVE_UP_AFTER_BAD_BLOCKS:
                    chunk, e2 = self._raw_pread((start + b) * bs, bs)
                    if len(chunk) == bs and e2 == 0:
                        data[b * bs:(b + 1) * bs] = chunk
                        good = True
                    else:
                        eof = (len(chunk) == 0 and e2 == 0)
                if good:
                    if bad_run:
                        note_unreadable(self.st, start + bad_from, bad_run)
                    streak = 0
                    bad_run = 0
                    continue
                if STOP:
                    break
                streak = GIVE_UP_AFTER_BAD_BLOCKS if eof else streak + 1
                if bad_run == 0:
                    bad_from = b
                bad_run += 1
                data[b * bs:(b + 1) * bs] = b"\x00" * bs
                ok[b] = False
                all_good = False
            if bad_run:
                note_unreadable(self.st, start + bad_from, bad_run)
        if self.newer:
            for b in xrange(count):
                key = start + b
                ent = self.newer.get(key)
                if ent is None:
                    continue
                off, escaped = ent
                chunk, e2 = self._raw_pread(off, bs)
                if len(chunk) == bs and e2 == 0:
                    if escaped:
                        struct.pack_into(">I", chunk, 0, JBD2_MAGIC_NUMBER)
                    data[b * bs:(b + 1) * bs] = chunk
                else:
                    note_unreadable(self.st, off // bs, 1)
                    data[b * bs:(b + 1) * bs] = b"\x00" * bs
                    ok[b] = False
                    all_good = False
        if STOP:
            for b in xrange(count):
                ok[b] = False
            return data, ok, False
        return data, ok, all_good


STOP = False


def _on_signal(sig, frame):
    global STOP
    STOP = True


# ---------------------------------------------------------------- superblock / GDT

class Ext4Super(object):
    pass


class Ext4GroupDesc(object):
    __slots__ = ("block_bitmap", "inode_bitmap", "inode_table", "itable_unused", "free_inodes",
                 "flags", "bmp_idx")

    def __init__(self):
        self.block_bitmap = 0
        self.inode_bitmap = 0
        self.inode_table = 0
        self.itable_unused = 0
        self.free_inodes = 0
        self.flags = 0
        self.bmp_idx = BMP_NONE


def super_string(raw, off, n):
    s = bytes(raw[off:off + n])
    end = s.find(b"\x00")
    return s if end < 0 else s[:end]


def super_time(raw, lo, hi):
    # Seconds with the 8 high bits ext4 keeps elsewhere (fs/ext4/super.c: ext4_get_tstamp)
    return le32(raw, lo) | (bytearray(raw[hi:hi + 1])[0] << 32)


class FsHistory(object):
    pass


def parse_history(raw):
    # The superblock's record of the filesystem's life (include/linux/ext4.h: struct ext4_super_block)
    h = FsHistory()
    h.mount_time = super_time(raw, 0x2C, 0x275)
    h.write_time = super_time(raw, 0x30, 0x274)
    h.mount_count = le16(raw, 0x34)
    h.state = le16(raw, 0x3A)
    h.check_time = super_time(raw, 0x40, 0x277)
    h.uuid = bytes(raw[0x68:0x78])
    h.label = super_string(raw, 0x78, 16)
    h.last_mounted = super_string(raw, 0x88, 64)
    h.mkfs_time = super_time(raw, 0x108, 0x276)
    h.kbytes_written = le32(raw, 0x178) | (le32(raw, 0x17C) << 32)
    h.error_count = le32(raw, 0x194)
    h.first_error_time = super_time(raw, 0x198, 0x278)
    h.first_error_ino = le32(raw, 0x19C)
    h.first_error_block = le32(raw, 0x1A0) | (le32(raw, 0x1A4) << 32)
    h.first_error_func = super_string(raw, 0x1A8, 32)
    h.first_error_line = le32(raw, 0x1C8)
    h.last_error_time = super_time(raw, 0x1CC, 0x279)
    h.last_error_ino = le32(raw, 0x1D0)
    h.last_error_line = le32(raw, 0x1D4)
    h.last_error_block = le32(raw, 0x1D8) | (le32(raw, 0x1DC) << 32)
    h.last_error_func = super_string(raw, 0x1E0, 32)
    return h


def parse_super(dev, raw):
    sb = Ext4Super()
    if le16(raw, 0x38) != EXT4_SUPER_MAGIC:
        err_write(b"  [ERR] %s is not a valid ext2/3/4 filesystem\n" % dev)
        return None
    log_bs = le32(raw, 0x18)
    sb.inodes_count = le32(raw, 0x00)
    sb.blocks_count = le32(raw, 0x04)
    sb.first_data_block = le32(raw, 0x14)
    sb.block_size = (1024 << log_bs) if log_bs <= 6 else 0
    sb.blocks_per_group = le32(raw, 0x20)
    sb.inodes_per_group = le32(raw, 0x28)
    if le32(raw, 0x4C) == 0:
        sb.inode_size = 128
    else:
        sb.inode_size = le16(raw, 0x58)
    sb.compat = le32(raw, 0x5C)
    sb.incompat = le32(raw, 0x60)
    sb.ro_compat = le32(raw, 0x64)
    sb.journal_inum = le32(raw, 0xE0)
    sb.first_meta_bg = le32(raw, 0x104)
    sb.mkfs_time = le32(raw, 0x108)
    sb.backup_bgs = [le32(raw, 0x24C), le32(raw, 0x250)]
    sb.quota_inum = [0, 0, 0]
    if sb.ro_compat & EXT4_RO_COMPAT_QUOTA:
        sb.quota_inum[0] = le32(raw, 0x240)
        sb.quota_inum[1] = le32(raw, 0x244)
    if sb.ro_compat & EXT4_RO_COMPAT_PROJECT:
        sb.quota_inum[2] = le32(raw, 0x26C)
    sb.orphan_file_inum = le32(raw, 0x280) if (sb.compat & EXT4_COMPAT_ORPHAN_FILE) else 0
    sb.has_csum = bool(sb.ro_compat & EXT4_RO_COMPAT_METADATA_CSUM)
    if sb.incompat & EXT4_INCOMPAT_CSUM_SEED:
        sb.csum_seed = le32(raw, 0x270)
    else:
        sb.csum_seed = crc32c(0xFFFFFFFF, raw[0x68:0x78], 16)
    sb.first_ino = EXT4_FIRST_USER_INO if le32(raw, 0x4C) == 0 else le32(raw, 0x54)
    sb.cluster_bits = 0
    if sb.ro_compat & EXT4_RO_COMPAT_BIGALLOC:
        log_cs = le32(raw, 0x1C)
        if log_cs > log_bs and log_cs - log_bs < 32:
            sb.cluster_bits = log_cs - log_bs
    sb.history = parse_history(raw)
    sb.desc_size = 32
    if sb.incompat & EXT4_INCOMPAT_64BIT:
        sb.desc_size = le16(raw, 0xFE)
        sb.blocks_count |= le32(raw, 0x150) << 32
    unknown = sb.incompat & ~EXT4_SUPPORTED_INCOMPAT
    if unknown:
        err_write(b"  [ERR] %s uses unsupported incompatible feature(s) 0x%x; refusing to guess its layout\n" %
                  (dev, unknown))
        return None
    if (sb.block_size == 0 or sb.inodes_count == 0 or sb.blocks_per_group == 0 or
            sb.inodes_per_group == 0 or sb.blocks_count <= sb.first_data_block or
            sb.blocks_count > (0x7FFFFFFFFFFFFFFF // sb.block_size) or
            sb.inode_size < 128 or sb.inode_size > sb.block_size or
            (sb.inode_size & (sb.inode_size - 1)) or
            sb.desc_size < (64 if (sb.incompat & EXT4_INCOMPAT_64BIT) else 32) or
            sb.desc_size > 1024 or (sb.desc_size & (sb.desc_size - 1)) or
            sb.inodes_per_group > sb.block_size * 8):
        err_write(b"  [ERR] Corrupt or unsupported ext4 geometry in %s\n" % dev)
        return None
    groups = (sb.blocks_count - sb.first_data_block + sb.blocks_per_group - 1) // sb.blocks_per_group
    if groups > (1 << 24):
        err_write(b"  [ERR] Unreasonable group count %d\n" % groups)
        return None
    if sb.inodes_count > groups * sb.inodes_per_group:
        err_write(b"  [ERR] Corrupt or unsupported ext4 geometry in %s\n" % dev)
        return None
    sb.num_groups = groups
    sb.inodes_per_blk = sb.block_size // sb.inode_size
    sb.itable_blks = (sb.inodes_per_group + sb.inodes_per_blk - 1) // sb.inodes_per_blk
    return sb


def is_power_of(a, b):
    while a % b == 0:
        a //= b
    return a == 1


def group_has_super(sb, g):
    if g == 0:
        return True
    if sb.compat & EXT4_COMPAT_SPARSE_SUPER2:
        return g == sb.backup_bgs[0] or g == sb.backup_bgs[1]
    if g == 1 or not (sb.ro_compat & EXT4_RO_COMPAT_SPARSE_SUPER):
        return True
    return bool(g & 1) and (is_power_of(g, 3) or is_power_of(g, 5) or is_power_of(g, 7))


def group_first_block(sb, g):
    return sb.first_data_block + g * sb.blocks_per_group


def descriptor_block(sb, gdb, backup):
    per_blk = sb.block_size // sb.desc_size
    super_blk = 1 if sb.block_size == 1024 else 0
    if not (sb.incompat & EXT4_INCOMPAT_META_BG) or gdb < sb.first_meta_bg:
        if not backup:
            return super_blk + 1 + gdb
        g = sb.backup_bgs[0] if (sb.compat & EXT4_COMPAT_SPARSE_SUPER2) else 1
        if g == 0 or g >= sb.num_groups:
            return 0
        return group_first_block(sb, g) + 1 + gdb
    g = gdb * per_blk + (1 if backup else 0)
    if g >= sb.num_groups:
        return 0
    blk = group_first_block(sb, g) + (1 if group_has_super(sb, g) else 0)
    if sb.block_size == 1024 and g == 0 and sb.first_data_block == 0:
        blk += 1
    return blk


class Context(object):
    def __init__(self):
        self.sb = None
        self.io = None
        self.gd = []
        self.bitmaps = {}
        self.uninit_groups = 0
        self.lost_groups = 0
        self.st = IoStats()
        self.mnt = b"/"
        self.dev = b""
        self.live = False
        self.opts = None
        self.itab = {}
        self.dir_jobs = []
        self.dir_blocks_left = 0
        self.sym_jobs = []
        self.sets = []
        self.inline_set = None
        self.recheck_set = None
        self.main_set = None
        self.parents = {}
        self.snaps = {}
        self.dir_epoch = {}
        self.active = 0
        self.deleted = 0
        self.dirs = 0
        self.raced = 0
        self.unsettled = 0
        self.alloc_mismatch = 0
        self.xa_inode = {}
        self.xa_owner = {}
        self.xa_block = {}
        self.edges_count = 0
        self.carved = 0
        self.orphans = 0
        self.journal_names = 0
        self.replayed_tx = 0
        self.unattributed_blocks = 0
        self.journal = "not read"
        self.journal_incomplete = False
        self.run_blks = 1024
        self.path_parts = []
        self.sdir = b""
        self.smnt = b"/"
        self.escape_pipe = False
        self.list_end = (0, 0)
        self.start_wall = 0
        self.seen = set()
        self.jscan = None
        self.mem_estimate = 0
        self.mem_peak = 0
        self.mem_limit = 512 * MIB
        self.mem_exceeded = False
        self.map_files = 0
        self.map_rows = 0
        self.map_unresolved = 0
        self.reserved_data = []


# ---------------------------------------------------------------- inode slots

class InodeSlot(object):
    __slots__ = ("mode", "uid", "gid", "size", "atime_lo", "atime_extra",
                 "mtime_lo", "mtime_extra", "ctime_lo", "ctime_extra",
                 "crtime_lo", "crtime_extra", "dtime", "generation", "links",
                 "ext_flags", "state", "epoch", "symlink", "blocks", "iflags")

    def __init__(self):
        self.mode = 0
        self.uid = 0
        self.gid = 0
        self.size = 0
        self.atime_lo = 0
        self.atime_extra = 0
        self.mtime_lo = 0
        self.mtime_extra = 0
        self.ctime_lo = 0
        self.ctime_extra = 0
        self.crtime_lo = 0
        self.crtime_extra = 0
        self.dtime = 0
        self.generation = 0
        self.links = 0
        self.ext_flags = 0
        self.state = 0
        self.epoch = 0
        self.symlink = b""
        self.blocks = 0
        self.iflags = 0


def inode_csum_ok(sb, ino, raw):
    zero = b"\x00\x00"
    crc = crc32c(inode_seed(sb.csum_seed, ino, le32(raw, 0x64)), raw, 0x7C)
    crc = crc32c(crc, zero, 2)
    crc = crc32c(crc, raw[0x7E:0x80], 0x80 - 0x7E)
    stored = le16(raw, 0x7C)
    mask = 0xFFFF
    if sb.inode_size > 128:
        crc = crc32c(crc, raw[0x80:0x82], 2)
        off = 0x82
        if le16(raw, 0x80) >= 4:
            crc = crc32c(crc, zero, 2)
            off += 2
            stored |= le16(raw, 0x82) << 16
            mask = 0xFFFFFFFF
        crc = crc32c(crc, raw[off:sb.inode_size], sb.inode_size - off)
    return (crc & mask) == stored


def real_dtime(sb, dtime, alloc):
    # i_dtime holds the next orphan's inode number while an inode is on the orphan list. An inode the bitmap says is in use
    # was not deleted; one it says is free keeps its deletion time. Otherwise e2fsck's rule.
    if alloc == (ALLOC_KNOWN | ALLOC_USED):
        return 0
    if alloc == ALLOC_KNOWN:
        return dtime
    low_dtime_check = not (sb.mkfs_time != 0 and sb.mkfs_time < sb.inodes_count)
    return 0 if (low_dtime_check and dtime <= sb.inodes_count) else dtime


def inode_isize(sb, raw):
    # fs/ext4/inode.c: ext4_isize()
    size = le32(raw, 0x04)
    if (le16(raw, 0) & 0xF000) == MODE_REG or (sb.incompat & EXT4_INCOMPAT_LARGEDIR):
        size |= le32(raw, 0x6C) << 32
    return size


def inode_blocks(sb, raw):
    # fs/ext4/inode.c: ext4_inode_blocks(), in 512-byte units
    n = le32(raw, 0x1C)
    if not (sb.ro_compat & EXT4_RO_COMPAT_HUGE_FILE):
        return n
    n |= le16(raw, 0x74) << 32
    return n * (sb.block_size // 512) if (le32(raw, 0x20) & EXT4_HUGE_FILE_FL) else n


def inode_file_acl(sb, raw):
    blk = le32(raw, 0x68)
    if sb.incompat & EXT4_INCOMPAT_64BIT:
        blk |= le16(raw, 0x76) << 32
    return blk if sb.first_data_block < blk < sb.blocks_count else 0


def inline_xattr_data(raw, isz):
    if not isinstance(raw, bytearray):
        raw = bytearray(raw)
    if isz <= 128:
        return None, 0
    base = 128 + le16(raw, 0x80)
    if base + 4 > isz or le32(raw, base) != EXT4_XATTR_MAGIC:
        return None, 0
    e = base + 4
    while e + 16 <= isz and le32(raw, e) != 0:
        nlen = raw[e]
        voff = le16(raw, e + 2)
        vsz = le32(raw, e + 8)
        if raw[e + 1] == 7 and nlen == 4 and e + 20 <= isz and bytes(raw[e + 16:e + 20]) == b"data":
            start = base + 4 + voff
            if start > isz or vsz > isz - start:
                return None, 0
            return raw[start:start + vsz], vsz
        e += (16 + nlen + 3) & ~3
    return None, 0


def decode_inode(sb, raw, alloc, slot, decode_symlink=True):
    if not isinstance(raw, bytearray):
        raw = bytearray(raw)
    epoch = slot.epoch
    mode = le16(raw, 0)
    fl = le32(raw, 0x20)
    extra = le16(raw, 0x80) if sb.inode_size > 128 else 0
    if 128 + extra > sb.inode_size:
        extra = 0
    slot.mode = mode
    slot.uid = le16(raw, 0x02) | (le16(raw, 0x78) << 16)
    slot.gid = le16(raw, 0x18) | (le16(raw, 0x7A) << 16)
    slot.dtime = real_dtime(sb, le32(raw, 0x14), alloc)
    slot.generation = le32(raw, 0x64)
    slot.blocks = inode_blocks(sb, raw)
    slot.iflags = fl
    slot.links = le16(raw, 0x1A)
    slot.ext_flags = ((W_FL_IMMUTABLE if (fl & EXT4_IMMUTABLE_FL) else 0) |
                      (W_FL_APPEND if (fl & EXT4_APPEND_FL) else 0) |
                      (W_FL_ENCRYPT if (fl & EXT4_ENCRYPT_FL) else 0) |
                      (W_FL_INLINE_DATA if (fl & EXT4_INLINE_DATA_FL) else 0) |
                      (W_FL_EA_INODE if (fl & EXT4_EA_INODE_FL) else 0))
    slot.size = inode_isize(sb, raw)
    slot.atime_lo = le32(raw, 0x08)
    slot.ctime_lo = le32(raw, 0x0C)
    slot.mtime_lo = le32(raw, 0x10)
    slot.atime_extra = slot.mtime_extra = slot.ctime_extra = 0
    slot.crtime_lo = slot.crtime_extra = 0
    if extra >= 16:
        slot.ctime_extra = le32(raw, 0x84)
        slot.mtime_extra = le32(raw, 0x88)
        slot.atime_extra = le32(raw, 0x8C)
    if extra >= 24:
        slot.crtime_lo = le32(raw, 0x90)
        slot.crtime_extra = le32(raw, 0x94)
    slot.state = INO_PRESENT | (INO_ALLOCATED if (alloc & ALLOC_USED) else 0) | (INO_HAS_CRTIME if extra >= 24 else 0)
    slot.epoch = epoch
    slot.symlink = b""
    if not decode_symlink or (mode & 0xF000) != MODE_LNK or slot.size == 0 or (fl & EXT4_ENCRYPT_FL):
        return 0
    i_block = raw[0x28:0x64]
    if fl & EXT4_INLINE_DATA_FL:
        more, _ = inline_xattr_data(raw, sb.inode_size)
        n = min(slot.size, 60)
        buf = bytearray(i_block[:n])
        if slot.size > 60 and more is not None:
            take = min(slot.size - 60, len(more), 4096 - n)
            buf.extend(more[:take])
        slot.symlink = bytes(buf[:slot.size])
        return 0
    if slot.size <= EXT4_FAST_SYMLINK_MAX:
        if not (fl & EXT4_EXTENTS_FL) and b"\x00" not in i_block[:slot.size]:
            slot.symlink = bytes(i_block[:slot.size])
        return 0
    if (alloc & ALLOC_USED) and slot.size <= sb.block_size:
        if fl & EXT4_EXTENTS_FL:
            if le16(i_block, 0) != EXT4_EXT_MAGIC or le16(i_block, 2) == 0 or le16(i_block, 6) != 0:
                return 0
            blk = (le16(i_block, 18) << 32) | le32(i_block, 20)
        else:
            blk = le32(i_block, 0)
        return blk if 0 < blk < sb.blocks_count else 0
    return 0


# ---------------------------------------------------------------- extended attributes
# The xattrs column: in-inode attributes, then those of the external block, as name=value separated by ';'. By default only
# security.capability; --xattrs lists all. Mirrors the C implementation byte for byte, truncation included.

class XText(object):
    __slots__ = ("buf", "cap", "cut")

    def __init__(self):
        self.buf = bytearray()
        self.cap = XATTR_TEXT_MAX - 1
        self.cut = False

    def raw(self, s):
        if self.cut:
            return
        if len(s) + 16 > self.cap - len(self.buf):
            self.cut = True
            return
        self.buf.extend(s)

    def esc(self, s, name):
        for ch in bytearray(s):
            if self.cut:
                return
            if ch < 0x20 or ch == 0x7F or ch == 0x5C or ch == 0x3B or (name and ch == 0x3D):
                self.raw(("\\x%02x" % ch).encode("ascii"))
            else:
                self.raw(bytes(bytearray([ch])))

    def finish(self):
        if self.cut:
            self.buf.extend(b";<truncated>")
        return bytes(self.buf)


CAP_NAMES = [
    "chown", "dac_override", "dac_read_search", "fowner", "fsetid", "kill", "setgid", "setuid", "setpcap", "linux_immutable",
    "net_bind_service", "net_broadcast", "net_admin", "net_raw", "ipc_lock", "ipc_owner", "sys_module", "sys_rawio",
    "sys_chroot", "sys_ptrace", "sys_pacct", "sys_admin", "sys_boot", "sys_nice", "sys_resource", "sys_time",
    "sys_tty_config", "mknod", "lease", "audit_write", "audit_control", "setfcap", "mac_override", "mac_admin", "syslog",
    "wake_alarm", "block_suspend", "audit_read", "perfmon", "bpf", "checkpoint_restore",
]

XATTR_PREFIX = [b"", b"user.", b"system.posix_acl_access", b"system.posix_acl_default", b"trusted.", b"lustre.",
                b"security.", b"system.", b"system.richacl", b"encryption.", b"gnu."]


def format_caps(t, v):
    n = len(v)
    if n < 4:
        return False
    magic = le32(v, 0)
    rev = magic & 0xFF000000
    want = {0x01000000: 12, 0x02000000: 20, 0x03000000: 24}.get(rev, 0)
    if want == 0 or n != want:
        return False
    perm = le32(v, 4)
    inh = le32(v, 8)
    if rev != 0x01000000:
        perm |= le32(v, 12) << 32
        inh |= le32(v, 16) << 32
    eff = bool(magic & 1)
    anycap = False
    for combo in (3, 1, 2):
        first = True
        for bit in xrange(64):
            got = (((inh >> bit) & 1) << 1) | ((perm >> bit) & 1)
            if got != combo:
                continue
            t.raw((b" cap_" if anycap else b"cap_") if first else b",cap_")
            if bit < len(CAP_NAMES):
                t.raw(CAP_NAMES[bit].encode("ascii"))
            else:
                t.raw(b"%d" % bit)
            first = False
            anycap = True
        if first:
            continue
        t.raw(b"=")
        if eff:
            t.raw(b"e")
        if combo & 2:
            t.raw(b"i")
        if combo & 1:
            t.raw(b"p")
    if not anycap:
        t.raw(b"<empty>")
    if rev == 0x03000000:
        t.raw(b" [rootid=")
        t.raw(b"%d" % le32(v, 20))
        t.raw(b"]")
    return True


def format_acl(t, v):
    n = len(v)
    if n < 4 or le32(v, 0) != 1:
        return False
    off = 4
    while off < n:
        if n - off < 4:
            return False
        tag = le16(v, off)
        sz = 8 if tag in (0x02, 0x08) else (4 if tag in (0x01, 0x04, 0x10, 0x20) else 0)
        if sz == 0 or n - off < sz:
            return False
        off += sz
    off = 4
    while off < n:
        tag = le16(v, off)
        perm = le16(v, off + 2)
        if off > 4:
            t.raw(b",")
        t.raw(b"u:" if tag <= 0x02 else (b"g:" if tag <= 0x08 else (b"m:" if tag == 0x10 else b"o:")))
        if tag in (0x02, 0x08):
            t.raw(b"%d" % le32(v, off + 4))
            off += 8
        else:
            off += 4
        t.raw(b":" + (b"r" if perm & 4 else b"-") + (b"w" if perm & 2 else b"-") + (b"x" if perm & 1 else b"-"))
    return True


def format_xattr_value(t, v):
    v = bytearray(v)
    n = len(v) - 1 if (len(v) > 0 and v[-1] == 0) else len(v)
    text = n <= XATTR_TEXT_LEN
    k = 0
    while text and k < n:
        text = v[k] >= 0x20 and v[k] != 0x7F
        k += 1
    if text:
        t.esc(bytes(v[:n]), False)
        return
    if len(v) > XATTR_HEX_LEN:
        t.raw(b"<len=")
        t.raw(b"%d" % len(v))
        t.raw(b">")
        return
    t.raw(b"0x")
    for ch in v:
        t.raw(("%02x" % ch).encode("ascii"))


def xattr_area(t, buf, e, end, vbase, all_xattrs):
    while end - e >= 4 and le32(buf, e) != 0:
        if end - e < 16 or end - e < 16 + buf[e]:
            if all_xattrs:
                t.raw(b";<corrupt>" if t.buf else b"<corrupt>")
            return
        nlen = buf[e]
        idx = buf[e + 1]
        voff = le16(buf, e + 2)
        vino = le32(buf, e + 4)
        vsz = le32(buf, e + 8)
        name = bytes(buf[e + 16:e + 16 + nlen])
        e += (16 + nlen + 3) & ~3
        cap = idx == 6 and name == b"capability"
        if (not all_xattrs and not cap) or (idx == 7 and name == b"data"):
            continue
        if t.buf:
            t.raw(b";")
        if idx < len(XATTR_PREFIX):
            t.raw(XATTR_PREFIX[idx])
        else:
            t.raw(b"index")
            t.raw(b"%d" % idx)
            t.raw(b".")
        t.esc(name, True)
        t.raw(b"=")
        if vino != 0:
            t.raw(b"<ea_inode=")
            t.raw(b"%d" % vino)
            t.raw(b",len=")
            t.raw(b"%d" % vsz)
            t.raw(b">")
        elif voff > end - vbase or vsz > end - vbase - voff:
            t.raw(b"<corrupt>")
        else:
            val = bytes(buf[vbase + voff:vbase + voff + vsz])
            if not (cap and format_caps(t, val)) and not (idx in (2, 3) and nlen == 0 and format_acl(t, val)):
                format_xattr_value(t, val)


def inode_xattrs(sb, raw, all_xattrs, t):
    if sb.inode_size <= 128:
        return
    raw = bytearray(raw)
    base = 128 + le16(raw, 0x80)
    if base + 4 > sb.inode_size or le32(raw, base) != EXT4_XATTR_MAGIC:
        return
    xattr_area(t, raw, base + 4, sb.inode_size, base + 4, all_xattrs)


def xattr_block_csum_ok(sb, blk, b):
    crc = crc32c(sb.csum_seed, struct.pack("<Q", blk), 8)
    crc = crc32c(crc, bytes(b[:16]), 16)
    crc = crc32c(crc, b"\x00\x00\x00\x00", 4)
    crc = crc32c(crc, bytes(b[20:sb.block_size]), sb.block_size - 20)
    return crc == le32(b, 16)


def block_xattrs(sb, blk, b, all_xattrs, t):
    b = bytearray(b)
    if le32(b, 0) != EXT4_XATTR_MAGIC or le32(b, 8) != 1:
        if all_xattrs:
            t.raw(b"<bad_xattr_block>")
        return
    xattr_area(t, b, 32, sb.block_size, 0, all_xattrs)
    if sb.has_csum and not xattr_block_csum_ok(sb, blk, b) and (all_xattrs or t.buf):
        t.raw(b";<bad_checksum>" if t.buf else b"<bad_checksum>")


def note_xattrs(c, ino, raw, used, kept=True):
    if kept:
        t = XText()
        inode_xattrs(c.sb, raw, c.opts.all_xattrs, t)
        text = t.finish()
        if text:
            c.xa_inode[ino] = text
        else:
            c.xa_inode.pop(ino, None)
    blk = inode_file_acl(c.sb, raw) if used else 0
    if blk:
        c.xa_owner[ino] = blk
        if blk not in c.xa_block:
            c.xa_block[blk] = None
    else:
        c.xa_owner.pop(ino, None)


def xattr_text(c, ino, in_inode=None):
    a = c.xa_inode.get(ino, b"") if in_inode is None else in_inode
    blk = c.xa_owner.get(ino)
    b = (c.xa_block.get(blk) or b"") if blk else b""
    return a + b";" + b if (a and b) else (a or b)


def load_xattr_blocks(c):
    blocks = sorted(blk for blk, text in c.xa_block.items() if text is None)
    if blocks:
        dbg_log("PASS2.7", "reading %d external extended attribute block(s)" % len(blocks))
    for blk in blocks:
        if STOP:
            break
        data, ok, _g = c.io.read_blocks(blk, 1)
        if not ok[0]:
            c.xa_block[blk] = b""
            continue
        t = XText()
        block_xattrs(c.sb, blk, data, c.opts.all_xattrs, t)
        c.xa_block[blk] = t.finish()


def is_special_inode(sb, ino, ext_flags):
    return (ino < EXT4_FIRST_USER_INO or ino == sb.journal_inum or
            ino == sb.orphan_file_inum or ino in sb.quota_inum or
            ((sb.incompat & EXT4_INCOMPAT_EA_INODE) and (ext_flags & W_FL_EA_INODE)))


# ---------------------------------------------------------------- tree walk

class TreeWalk(object):
    def __init__(self, c, out_jobs, blocks_left, a, max_cnt, nodes_left, merge_a_step=0):
        self.c = c
        self.out = out_jobs
        self.blocks_left = blocks_left  # list [int]
        self.a = a
        self.max_cnt = max_cnt
        self.nodes_left = nodes_left
        self.cut = False

    def add(self, blk, cnt):
        total = self.c.sb.blocks_count
        if blk == 0 or blk >= total or cnt > total - blk:
            self.cut = True
            return
        if cnt > self.blocks_left[0]:
            cnt = self.blocks_left[0]
            self.cut = True
        self.blocks_left[0] -= cnt
        jobs_add(self.out, blk, cnt, self.a, 0, self.max_cnt)

    def read(self, blk):
        sb = self.c.sb
        if blk == 0 or blk >= sb.blocks_count or self.nodes_left == 0:
            self.cut = True
            return None
        self.nodes_left -= 1
        data, ok, _good = self.c.io.read_blocks(blk, 1)
        if not ok[0]:
            return None
        return data

    def walk_extents(self, node, want_depth):
        if len(node) < 12:
            self.cut = True
            return
        magic = le16(node, 0)
        n = le16(node, 2)
        depth = le16(node, 6)
        if magic != EXT4_EXT_MAGIC or depth > 5 or n > (len(node) - 12) // 12 or (want_depth >= 0 and depth != want_depth):
            self.cut = True
            return
        for i in xrange(n):
            if STOP:
                break
            e = 12 + i * 12
            if depth == 0:
                cnt = le16(node, e + 4)
                if cnt > 32768:
                    cnt -= 32768
                phys = (le16(node, e + 6) << 32) | le32(node, e + 8)
                self.add(phys, cnt)
            else:
                child_blk = (le16(node, e + 8) << 32) | le32(node, e + 4)
                child = self.read(child_blk)
                if child is not None:
                    self.walk_extents(child, depth - 1)
                elif self.nodes_left == 0:
                    return

    def walk_indirect(self, blk, level):
        if blk == 0:
            return
        if level == 0:
            self.add(blk, 1)
            return
        node = self.read(blk)
        bs = self.c.sb.block_size
        if node is not None:
            for i in xrange(bs // 4):
                if STOP:
                    break
                if self.nodes_left == 0 and level > 1:
                    self.cut = True
                    break
                self.walk_indirect(le32(node, i * 4), level - 1)

    def walk_inode_blocks(self, raw):
        i_block = raw[0x28:0x64]
        if le32(raw, 0x20) & EXT4_EXTENTS_FL:
            self.walk_extents(i_block, -1)
        else:
            for i in xrange(12):
                self.walk_indirect(le32(i_block, i * 4), 0)
            for i in xrange(1, 4):
                self.walk_indirect(le32(i_block, (11 + i) * 4), i)
        return not self.cut


def walk_inode_blocks(c, out_jobs, blocks_left, raw, a, max_cnt, nodes_left):
    w = TreeWalk(c, out_jobs, blocks_left, a, max_cnt, nodes_left)
    return w.walk_inode_blocks(raw)


# ---------------------------------------------------------------- directories

class Dirent(object):
    __slots__ = ("ino", "name", "len", "ftype")

    def __init__(self, ino, name, ftype):
        self.ino = ino
        self.name = name
        self.len = len(name)
        self.ftype = ftype


def dirent_rec_len(p, bs, off=0):
    r = le16(p, off + 4)
    return bs if (r == 0xFFFF and bs == 65536) else r


def next_dirent(b, length, max_ino, off, bs_size=None):
    """Returns (found, new_off, Dirent) mirroring the C next_dirent()."""
    if bs_size is None:
        bs_size = length
    while off + 8 <= length:
        rec = dirent_rec_len(b, bs_size, off)
        if rec < 8 or (rec & 3) or rec > length - off:
            return False, off, None
        ino = le32(b, off)
        nlen = b[off + 6]
        ftype = b[off + 7] & EXT4_FT_MASK
        name = bytes(b[off + 8:off + 8 + nlen]) if nlen > 0 and 8 + nlen <= rec else b""
        off += rec
        if (ino >= EXT4_ROOT_INO and ino <= max_ino and nlen > 0 and
                8 + nlen <= rec and not is_dot_name(name)):
            return True, off, Dirent(ino, name, ftype)
    return False, off, None


def dir_chain_intact(b, bs):
    if not isinstance(b, bytearray):
        b = bytearray(b)
    off = 0
    while off + 8 <= bs:
        rec = dirent_rec_len(b, bs, off)
        if rec < 8 or (rec & 3) or rec > bs - off:
            return False
        off += rec
    return off == bs


def is_htree_node(b, bs):
    limit = le16(b, 8)
    count = le16(b, 10)
    return (le32(b, 0) == 0 and dirent_rec_len(b, bs, 0) == bs and
            b[6] == 0 and b[7] == 0 and count > 0 and count <= limit and
            limit <= (bs - 8) // 8 and limit >= (bs - 32) // 8)


def is_htree_root(b, bs):
    return (le16(b, 4) == 12 and b[6] == 1 and b[8] == 0x2E and
            le16(b, 16) == bs - 12 and b[18] == 2 and b[20] == 0x2E and
            b[21] == 0x2E and le32(b, 24) == 0 and b[28] <= 6 and b[29] == 8)


class Edge(object):
    __slots__ = ("parent", "child", "name", "name_len", "ftype", "deleted", "epoch")

    def __init__(self, parent, child, name, ftype, deleted, epoch):
        self.parent = parent
        self.child = child
        self.name = name
        self.name_len = len(name)
        self.ftype = ftype
        self.deleted = deleted
        self.epoch = epoch


class EdgeSet(object):
    __slots__ = ("edges", "carved")

    def __init__(self):
        self.edges = []
        self.carved = 0


class DirSink(object):
    __slots__ = ("set", "dir", "epoch", "encrypted")

    def __init__(self, eset, dir_ino, epoch, encrypted):
        self.set = eset
        self.dir = dir_ino
        self.epoch = epoch
        self.encrypted = encrypted


def sink_entry(s, d, deleted):
    name = fscrypt_tag(d.name) if s.encrypted else d.name
    s.set.edges.append(Edge(s.dir, d.ino, name, d.ftype, deleted, s.epoch))


def parse_inline_dir(s, raw, isz, max_ino):
    if not isinstance(raw, bytearray):
        raw = bytearray(raw)
    rest, more = inline_xattr_data(raw, isz)
    # i_block[0] is the ".." entry; remaining 56 bytes hold entries
    seg = raw[0x2C:0x28 + 60]
    off = 0
    while True:
        ok, off, d = next_dirent(seg, len(seg), max_ino, off)
        if not ok:
            break
        sink_entry(s, d, EDGE_LIVE)
    if rest is not None:
        off = 0
        while True:
            ok, off, d = next_dirent(rest, more, max_ino, off)
            if not ok:
                break
            sink_entry(s, d, EDGE_LIVE)


def parse_dir_block(s, b, bs, max_ino, carve):
    if not isinstance(b, bytearray):
        b = bytearray(b)
    if is_htree_node(b, bs):
        return
    carve = carve and not s.encrypted and not is_htree_root(b, bs)
    off = 0
    while off + 8 <= bs:
        rec = dirent_rec_len(b, bs, off)
        if rec < 8 or (rec & 3) or rec > bs - off:
            return
        ino = le32(b, off)
        nlen = b[off + 6]
        limit = bs if off + rec == bs else off + rec
        one = off
        ok, one_after, d = next_dirent(b, limit, max_ino, one, bs)
        if ok:
            sink_entry(s, d, EDGE_LIVE)
        tail = (ino == 0 and b[off + 7] == EXT4_FT_DIR_CSUM)
        used = 8
        if ino != 0:
            used = (8 + nlen + 3) & ~3
        if carve and not tail:
            p = off + used
            while p + 12 <= off + rec:
                s_ino = le32(b, p)
                r = le16(b, p + 4)
                nlen2 = b[p + 6]
                ft2 = b[p + 7]
                name2 = bytes(b[p + 8:p + 8 + nlen2]) if (nlen2 > 0 and 8 + nlen2 <= r) else b""
                if (EXT4_ROOT_INO <= s_ino <= max_ino and r >= 12 and (r & 3) == 0 and
                        r <= off + rec - p and 8 + nlen2 <= r and ft2 <= 7 and
                        plausible_deleted_name(name2) and not is_dot_name(name2)):
                    sink_entry(s, Dirent(s_ino, name2, ft2), EDGE_SLACK)
                    s.set.carved += 1
                    p += (8 + nlen2 + 3) & ~3
                else:
                    p += 4
        off += rec


# ---------------------------------------------------------------- jobs / sweeps

def queue_directory(c, ino, raw, slot, jobs=None, inline_set=None):
    if slot.ext_flags & W_FL_INLINE_DATA:
        sink = DirSink(inline_set if inline_set is not None else c.inline_set, ino, slot.epoch, bool(slot.ext_flags & W_FL_ENCRYPT))
        parse_inline_dir(sink, raw, c.sb.inode_size, c.sb.inodes_count)
        return
    w = TreeWalk(c, jobs if jobs is not None else c.dir_jobs, [c.dir_blocks_left], ino, c.run_blks, DIR_TREE_NODE_LIMIT)
    ok = w.walk_inode_blocks(raw)
    c.dir_blocks_left = w.blocks_left[0]
    if not ok:
        c.st.bad_nodes += 1
        if c.st.bad_nodes <= 8:
            err_write(b"  [WARN] Directory inode %d has a corrupt or oversized block tree; its listing may be incomplete\n" % ino)


def sweep_blocks(c, jobs, fn):
    if not jobs:
        return
    jobs_sort(jobs)
    bs = c.sb.block_size
    gap = COALESCE_GAP_BYTES // bs
    n = len(jobs)
    i = 0
    while i < n and not STOP:
        first = jobs[i].blk
        end = first + jobs[i].cnt
        k = i + 1
        while k < n and jobs[k].blk <= end + gap:
            e = max(end, jobs[k].blk + jobs[k].cnt)
            if e - first > c.run_blks:
                break
            end = e
            k += 1
        cnt = end - first
        data, ok, _good = c.io.read_blocks(first, cnt)
        for idx in xrange(i, k):
            if STOP:
                break
            j = jobs[idx]
            off = (j.blk - first) * bs
            chunk = data[off:off + j.cnt * bs]
            ochunk = ok[j.blk - first:j.blk - first + j.cnt]
            if not fn(c, j, chunk, ochunk):
                break
        i = k


def bitmap_bit(bmp, i):
    return bool(bmp[i >> 3] & (1 << (i & 7)))


def group_span(c, g):
    d = c.gd[g]
    first_off = g * c.sb.inodes_per_group
    if first_off >= c.sb.inodes_count:
        return 0
    n = c.sb.inodes_per_group
    if not c.opts.full_tables and d.itable_unused <= n:
        n -= d.itable_unused
    rem = c.sb.inodes_count - first_off
    if n > rem:
        n = rem
    room = (c.sb.blocks_count - d.inode_table) * c.sb.inodes_per_blk
    return min(n, room) if room >= 0 else 0


def bitmap_alloc(c, ino):
    # What pass 1's allocator data says (ALLOC_* bits). A group without a bitmap to read has no inode in use.
    d = c.gd[(ino - 1) // c.sb.inodes_per_group]
    if d.bmp_idx == BMP_BAD:
        return 0
    if d.bmp_idx == BMP_NONE:
        return ALLOC_KNOWN
    bmp = c.bitmaps.get(d.bmp_idx)
    used = bmp is not None and bitmap_bit(bmp, (ino - 1) % c.sb.inodes_per_group)
    return ALLOC_KNOWN | (ALLOC_USED if used else 0)


def allocated_now(c, ino, slot):
    if slot is not None:
        return bool(slot.state & INO_ALLOCATED)
    if ino <= 0 or ino > c.sb.inodes_count:
        return False
    g = (ino - 1) // c.sb.inodes_per_group
    if g >= len(c.gd):
        return False
    d = c.gd[g]
    if d.bmp_idx >= BMP_BAD:
        return False
    bmp = c.bitmaps.get(d.bmp_idx)
    if bmp is None:
        return False
    return bitmap_bit(bmp, (ino - 1) % c.sb.inodes_per_group)


def inode_location(c, ino):
    sb = c.sb
    if ino == 0 or ino > sb.inodes_count:
        return None
    g = (ino - 1) // sb.inodes_per_group
    i = (ino - 1) % sb.inodes_per_group
    if g >= sb.num_groups or c.gd[g].inode_table == 0:
        return None
    blk = c.gd[g].inode_table + i // sb.inodes_per_blk
    off = (i % sb.inodes_per_blk) * sb.inode_size
    if blk >= sb.blocks_count:
        return None
    return blk, off


def read_raw_inode(c, ino):
    loc = inode_location(c, ino)
    if loc is None:
        return None
    blk, off = loc
    data, ok, _good = c.io.read_blocks(blk, 1)
    if not ok[0]:
        return None
    return bytes(data[off:off + c.sb.inode_size])


# ---------------------------------------------------------------- GDT / bitmaps

def parse_desc(sb, d, stale):
    wide = sb.desc_size >= 64
    gd = Ext4GroupDesc()
    gd.block_bitmap = le32(d, 0) | ((le32(d, 0x20) << 32) if wide else 0)
    gd.inode_bitmap = le32(d, 4) | ((le32(d, 0x24) << 32) if wide else 0)
    gd.inode_table = le32(d, 8) | ((le32(d, 0x28) << 32) if wide else 0)
    if not stale:
        gd.free_inodes = le16(d, 0x0E) | ((le16(d, 0x2E) << 16) if wide else 0)
        if sb.ro_compat & (EXT4_RO_COMPAT_GDT_CSUM | EXT4_RO_COMPAT_METADATA_CSUM):
            gd.flags = le16(d, 0x12)
            gd.itable_unused = le16(d, 0x1C) | ((le16(d, 0x32) << 16) if wide else 0)
    return gd


def parse_gdt_block(c, gdb, data, stale):
    sb = c.sb
    per_blk = sb.block_size // sb.desc_size
    for i in xrange(per_blk):
        g = gdb * per_blk + i
        if g >= sb.num_groups:
            break
        c.gd[g] = parse_desc(sb, data[i * sb.desc_size:(i + 1) * sb.desc_size], stale)


def load_gdt(c):
    sb = c.sb
    if sb.num_groups * 64 > c.mem_limit:
        c.mem_exceeded = True
        return False
    per_blk = sb.block_size // sb.desc_size
    blocks = (sb.num_groups + per_blk - 1) // per_blk
    c.gd = [Ext4GroupDesc() for _ in xrange(sb.num_groups)]
    bad = []
    for i in xrange(blocks):
        blk = descriptor_block(sb, i, False)
        data, ok, _good = c.io.read_blocks(blk, 1)
        if ok[0]:
            parse_gdt_block(c, i, data, False)
        else:
            bad.append(i)
    for i in bad:
        backup = descriptor_block(sb, i, True)
        restored = False
        if 0 < backup < sb.blocks_count:
            data, ok, _good = c.io.read_blocks(backup, 1)
            if ok[0]:
                parse_gdt_block(c, i, data, True)
                restored = True
        err_write(b"  [WARN] Group descriptor block %d is unreadable; %s\n" %
                  (i, b"using its backup copy" if restored else b"the groups it describes cannot be scanned"))
    c.uninit_groups = 0
    c.lost_groups = 0
    for g in xrange(sb.num_groups):
        d = c.gd[g]
        if d.flags & EXT4_BG_INODE_UNINIT:
            c.uninit_groups += 1
        if d.inode_table == 0 or d.inode_table >= sb.blocks_count:
            d.inode_table = 0
            c.lost_groups += 1
    if c.lost_groups:
        err_write(b"  [WARN] %d block group(s) have no usable inode table address; their files are missing\n" %
                  c.lost_groups)
    return True


def load_bitmaps(c):
    sb = c.sb
    c.bitmaps = {}
    n = 0
    for g in xrange(sb.num_groups):
        d = c.gd[g]
        d.bmp_idx = BMP_NONE
        if (d.flags & EXT4_BG_INODE_UNINIT) or d.inode_table == 0:
            continue
        if not c.opts.forensic and d.free_inodes == sb.inodes_per_group:
            continue
        if d.inode_bitmap == 0 or d.inode_bitmap >= sb.blocks_count:
            d.bmp_idx = BMP_BAD
            continue
        bmp_bytes = (sb.inodes_per_group + 7) // 8
        data, ok, _good = c.io.read_blocks(d.inode_bitmap, 1)
        if ok[0]:
            d.bmp_idx = n
            c.bitmaps[n] = data[:bmp_bytes]
            n += 1
        else:
            d.bmp_idx = BMP_BAD


# ---------------------------------------------------------------- inode pass

def keep_inode(c, ino, raw, alloc):
    sb = c.sb
    mode = le16(raw, 0)
    is_dir = bool(alloc & ALLOC_USED) and (mode & 0xF000) == MODE_DIR
    slot = c.itab.get(ino)
    if slot is None:
        slot = InodeSlot()
        c.itab[ino] = slot
        c.mem_estimate += 128
        if c.mem_estimate > c.mem_peak:
            c.mem_peak = c.mem_estimate
    sym_blk = decode_inode(sb, raw, alloc, slot, True)
    note_xattrs(c, ino, raw, bool(alloc & ALLOC_USED))
    if sym_blk:
        c.sym_jobs.append(BlkJob(sym_blk, 1, ino))
    if not is_dir:
        return
    c.dirs += 1
    if c.live:
        c.snaps[ino] = crc32c(0xFFFFFFFF, raw, sb.inode_size)
        c.dir_epoch[ino] = slot.epoch
    queue_directory(c, ino, raw, slot)


def scan_inode_tables(c):
    sb = c.sb
    ipb = sb.inodes_per_blk
    ipg = sb.inodes_per_group
    for g in xrange(sb.num_groups):
        if STOP:
            break
        first_ino = g * ipg + 1
        if first_ino > sb.inodes_count:
            break
        d = c.gd[g]
        if d.inode_table == 0:
            continue
        if d.bmp_idx == BMP_NONE and not (c.opts.full_tables and c.opts.forensic):
            continue
        span = group_span(c, g)
        if span <= 0:
            continue
        blocks = (span + ipb - 1) // ipb
        if c.opts.forensic or d.bmp_idx >= BMP_BAD:
            data, ok, _good = c.io.read_blocks(d.inode_table, blocks)
            bs = sb.block_size
            block_offsets = [(d.inode_table + b, data[b * bs:(b + 1) * bs], [ok[b]])
                             for b in xrange(blocks)]
        else:
            bmp = c.bitmaps.get(d.bmp_idx)
            block_offsets = []
            for b in xrange(blocks):
                anybit = False
                for i in xrange(b * ipb, min((b + 1) * ipb, span)):
                    if bmp is not None and bitmap_bit(bmp, i):
                        anybit = True
                        break
                if anybit:
                    bd, bo, _bg = c.io.read_blocks(d.inode_table + b, 1)
                    block_offsets.append((d.inode_table + b, bd, bo))
        # Map per-block data for O(1) lookup
        for blk, bdata, bok in block_offsets:
            b0 = blk - d.inode_table
            ok_block = bok[0]
            for m in xrange(ipb):
                n = b0 * ipb + m
                if n >= span:
                    break
                ino = first_ino + n
                if ino > sb.inodes_count or g >= sb.num_groups:
                    break
                i = (ino - 1) % ipg
                raw = bdata[m * sb.inode_size:(m + 1) * sb.inode_size]
                if len(raw) < sb.inode_size:
                    continue
                alloc = bitmap_alloc(c, ino)
                if not ok_block:
                    if not (alloc & ALLOC_USED):
                        continue
                    c.active += 1
                    slot = c.itab.get(ino)
                    if slot is None:
                        slot = InodeSlot()
                        c.itab[ino] = slot
                        c.mem_estimate += 128
                    slot.state |= INO_ALLOCATED | INO_IO_ERR
                    continue
                mode = le16(raw, 0)
                if d.bmp_idx == BMP_BAD:
                    alloc = ALLOC_USED if (mode != 0 and le16(raw, 0x1A) > 0) else 0
                if alloc & ALLOC_USED:
                    c.active += 1
                else:
                    if not c.opts.forensic:
                        continue
                    if mode == 0 and le32(raw, 0x14) == 0 and le32(raw, 0x0C) == 0:
                        continue
                    unused = bool(d.flags & EXT4_BG_INODE_UNINIT) or (i + d.itable_unused >= ipg)
                    if unused and sb.has_csum and not inode_csum_ok(sb, ino, raw):
                        continue
                    c.deleted += 1
                keep_inode(c, ino, raw, alloc)
    # external symlink target blocks
    if c.sym_jobs:
        jobs = sorted(c.sym_jobs, key=lambda j: j.blk)
        for job in jobs:
            if STOP:
                break
            data, ok, _good = c.io.read_blocks(job.blk, 1)
            slot = c.itab.get(job.a)
            if slot and ok[0] and (slot.mode & 0xF000) == MODE_LNK and slot.size <= sb.block_size:
                if b"\x00" not in data[:slot.size]:
                    slot.symlink = bytes(data[:slot.size])


# ---------------------------------------------------------------- pass 2 / live

def _dir_job(c, job, data, ok, eset=None):
    sb = c.sb
    bs = sb.block_size
    slot = c.itab.get(job.a)
    sip = DirSink(eset if eset is not None else c.main_set, job.a, slot.epoch if slot else 0,
                  bool(slot and (slot.ext_flags & W_FL_ENCRYPT)))
    for b in xrange(job.cnt):
        if STOP:
            return False
        if not ok[b]:
            continue
        off = b * bs
        block = data[off:off + bs]
        intact = dir_chain_intact(block, bs)
        if not intact and c.live:
            for _ in xrange(3):
                d2, o2, _g = c.io.read_blocks(job.blk + b, 1)
                if o2[0]:
                    block = d2[:bs]
                    intact = dir_chain_intact(block, bs)
                    if intact:
                        break
        if not intact:
            c.st.torn_blocks += 1
        parse_dir_block(sip, block, bs, sb.inodes_count, c.opts.forensic)
    return True


def scan_directories(c):
    if c.dir_jobs:
        jobs_sort(c.dir_jobs)
        return sweep_blocks(c, c.dir_jobs, _dir_job)
    return True


def edge_iter(c):
    for eset in c.sets:
        for e in eset.edges:
            parent = e.parent
            slot = c.itab.get(parent)
            epoch = slot.epoch if slot else 0
            if e.epoch != epoch or e.deleted == EDGE_VOID:
                continue
            yield eset, e


def mark_named_inodes(c):
    c.parents = {}
    for _eset, e in edge_iter(c):
        slot = c.itab.get(e.child)
        c.edges_count += 1
        if e.deleted:
            if slot and not (slot.state & INO_ALLOCATED):
                slot.state |= INO_NAMED
            elif slot is None:
                c.seen.add(e.child)
            continue
        if slot:
            slot.state |= INO_SEEN
        else:
            c.seen.add(e.child)
        is_dir = ((slot.mode & 0xF000) == MODE_DIR) if (slot and not (slot.state & INO_IO_ERR)) else (e.ftype == EXT4_FT_DIR)
        if not is_dir:
            continue
        if e.child not in c.parents:
            c.parents[e.child] = (e.parent, e.name, e.name_len)
    root = c.itab.get(EXT4_ROOT_INO)
    if root:
        root.state |= INO_SEEN


def build_live_path(c, dir_ino):
    parts = []
    tag = None
    loop = [0, 0, 0]  # limit, mark, steps (Brent)
    def loop_found(ident):
        if loop[0] == 0:
            loop[0] = 1
            loop[1] = ident
            return False
        if ident == loop[1]:
            return True
        loop[2] += 1
        if loop[2] == loop[0]:
            loop[1] = ident
            loop[2] = 0
            loop[0] *= 2
        return False
    cur = dir_ino
    while cur != EXT4_ROOT_INO and tag is None:
        p = c.parents.get(cur)
        if loop_found(cur):
            tag = "<CYCLE_DIR_%d>" % dir_ino
            parts = []
        elif p is None:
            tag = "<ORPHAN_DIR_%d>" % cur
        elif len(parts) >= MAX_PATH_DEPTH:
            tag = "<TOO_DEEP_DIR_%d>" % cur
        else:
            parts.append((p[1], p[2]))
            cur = p[0]
    path_join(c, parts, tag)


def path_join(c, parts, tag):
    mnt = c.mnt
    if len(mnt) == 1 and mnt == b"/" and (tag is not None or parts):
        buf = bytearray()
    else:
        buf = bytearray(mnt)
    if tag is not None:
        buf.extend(b"/" + tag.encode("ascii") if not isinstance(tag, bytes) else b"/" + tag)
    for name, _nlen in reversed(parts):
        buf.extend(b"/")
        buf.extend(name)
    c.sdir = sanitize(bytes(buf), c.escape_pipe)


def settle_live(c, scan_seconds):
    if not c.live:
        return
    deadline = now_sec() + max(5.0, scan_seconds * 2)
    check = list(c.snaps.keys())
    for _round in xrange(LIVE_MAX_ROUNDS):
        if not check or now_sec() >= deadline or STOP:
            break
        recheck_jobs = []
        next_inos = []
        for ino in sorted(set(check)):
            raw = read_raw_inode(c, ino)
            if raw is None:
                continue
            crc = crc32c(0xFFFFFFFF, raw, c.sb.inode_size)
            if c.snaps.get(ino) == crc:
                continue
            c.snaps[ino] = crc
            slot = c.itab.get(ino)
            if slot is None:
                slot = InodeSlot()
                c.itab[ino] = slot
            used = le16(raw, 0) != 0 and le16(raw, 0x1A) > 0
            decode_inode(c.sb, raw, ALLOC_USED if used else 0, slot, True)
            note_xattrs(c, ino, raw, used)
            slot.epoch += 1
            if not (slot.state & INO_ALLOCATED) or (slot.mode & 0xF000) != MODE_DIR:
                continue
            # queue directory blocks into recheck jobs
            if slot.ext_flags & W_FL_INLINE_DATA:
                sink = DirSink(c.recheck_set, ino, slot.epoch, bool(slot.ext_flags & W_FL_ENCRYPT))
                parse_inline_dir(sink, raw, c.sb.inode_size, c.sb.inodes_count)
            else:
                w = TreeWalk(c, recheck_jobs, [c.dir_blocks_left], ino, c.run_blks, DIR_TREE_NODE_LIMIT)
                w.walk_inode_blocks(raw)
                c.dir_blocks_left = w.blocks_left[0]
            next_inos.append(ino)
        if recheck_jobs:
            start_edge = len(c.recheck_set.edges)
            jobs_sort(recheck_jobs)
            for j in recheck_jobs:
                data, ok, _g = c.io.read_blocks(j.blk, j.cnt)
                slot = c.itab.get(j.a)
                sip = DirSink(c.recheck_set, j.a, slot.epoch if slot else 0,
                              bool(slot and (slot.ext_flags & W_FL_ENCRYPT)))
                bs = c.sb.block_size
                for b in xrange(j.cnt):
                    if ok[b]:
                        parse_dir_block(sip, data[b * bs:(b + 1) * bs], bs, c.sb.inodes_count, c.opts.forensic)
            kids = []
            for e in c.recheck_set.edges[start_edge:]:
                if e.deleted == EDGE_LIVE and e.child not in kids:
                    kids.append(e.child)
            for ino in sorted(set(kids)):
                raw = read_raw_inode(c, ino)
                if raw is None:
                    continue
                old = c.itab.get(ino)
                is_dir = (le16(raw, 0) & 0xF000) == MODE_DIR
                if not old or not (old.state & INO_ALLOCATED) or old.generation != le32(raw, 0x64):
                    c.raced += 1
                if is_dir and old and (old.mode & 0xF000) == MODE_DIR and old.generation == le32(raw, 0x64):
                    next_inos.append(ino)
                    continue
                slot = c.itab.get(ino)
                if slot is None:
                    slot = InodeSlot()
                    c.itab[ino] = slot
                used = le16(raw, 0) != 0 and le16(raw, 0x1A) > 0
                decode_inode(c.sb, raw, ALLOC_USED if used else 0, slot, True)
                note_xattrs(c, ino, raw, used)
                slot.epoch += 1
                if is_dir:
                    next_inos.append(ino)
        check = next_inos
    c.unsettled = len(check)


def verify_orphans(c):
    if not c.live:
        return
    for ino, slot in list(c.itab.items()):
        if ((slot.state & (INO_PRESENT | INO_ALLOCATED | INO_SEEN | INO_IO_ERR)) ==
                (INO_PRESENT | INO_ALLOCATED) and
                not is_special_inode(c.sb, ino, slot.ext_flags)):
            raw = read_raw_inode(c, ino)
            if raw is None:
                continue
            g = (ino - 1) // c.sb.inodes_per_group
            i = (ino - 1) % c.sb.inodes_per_group
            alloc = ALLOC_USED if slot.links > 0 else 0
            if c.gd[g].inode_bitmap > 0 and c.gd[g].inode_bitmap < c.sb.blocks_count:
                d, o, _gg = c.io.read_blocks(c.gd[g].inode_bitmap, 1)
                if o[0]:
                    alloc = ALLOC_KNOWN | (ALLOC_USED if bitmap_bit(d, i) else 0)
            decode_inode(c.sb, raw, alloc, slot, True)
            note_xattrs(c, ino, raw, bool(alloc & ALLOC_USED))
            ct, _ns = decode_time(slot.ctime_lo, slot.ctime_extra)
            if (slot.state & INO_ALLOCATED) and slot.links > 0 and ct >= c.start_wall:
                slot.state |= INO_RACED


# ---------------------------------------------------------------- pass 2.6: entries into space the allocator calls free
# Group descriptors and bitmaps only steer the reads. A live entry can point at an inode pass 1 did not read (INODE_UNINIT
# group, or the tail bg_itable_unused declares unused) or that its bitmap calls free: either a stale entry, or allocator data
# that is damaged or was altered to hide files. In-use inodes are listed as ACTIVE_ALLOC_MISMATCH and directories followed.

def alloc_unlisted(c, ino):
    slot = c.itab.get(ino)
    if slot is not None:
        return not (slot.state & (INO_ALLOCATED | INO_IO_ERR))
    g = (ino - 1) // c.sb.inodes_per_group
    i = (ino - 1) % c.sb.inodes_per_group
    if g >= c.sb.num_groups:
        return False
    d = c.gd[g]
    if d.inode_table == 0 or d.bmp_idx == BMP_BAD:
        return False
    if d.bmp_idx == BMP_NONE or i >= group_span(c, g):
        return True
    bmp = c.bitmaps.get(d.bmp_idx)
    return bmp is None or not bitmap_bit(bmp, i)


FTYPE_MODE = [0, 0x8000, 0x4000, 0x2000, 0x6000, 0x1000, 0xC000, 0xA000]


def alloc_now(c, cache, ino):
    # Does the allocator say the inode is in use now? Reads its group descriptor and bitmap again.
    sb = c.sb
    g = (ino - 1) // sb.inodes_per_group
    i = (ino - 1) % sb.inodes_per_group
    per_blk = sb.block_size // sb.desc_size
    if cache.get("group") != g:
        cache["group"] = g
        cache["gd"] = None
        cache["bmp"] = None
        blk = descriptor_block(sb, g // per_blk, False)
        if 0 < blk < sb.blocks_count:
            data, ok, _g = c.io.read_blocks(blk, 1)
            if ok[0]:
                off = (g % per_blk) * sb.desc_size
                cache["gd"] = parse_desc(sb, data[off:off + sb.desc_size], False)
        d = cache["gd"]
        if d is not None and not (d.flags & EXT4_BG_INODE_UNINIT) and 0 < d.inode_bitmap < sb.blocks_count:
            data, ok, _g = c.io.read_blocks(d.inode_bitmap, 1)
            if ok[0]:
                cache["bmp"] = data
    d = cache["gd"]
    if d is None or (d.flags & EXT4_BG_INODE_UNINIT):
        return False
    if d.itable_unused <= sb.inodes_per_group and i >= sb.inodes_per_group - d.itable_unused:
        return False
    return cache["bmp"] is not None and bitmap_bit(cache["bmp"], i)


def follow_unlisted(c):
    start = [0] * len(c.sets)
    done = {}
    cache = {}
    for _round in xrange(MAX_PATH_DEPTH):
        if STOP or c.mem_exceeded:
            break
        cand = []
        for k, eset in enumerate(c.sets):
            edges = eset.edges
            for idx in xrange(start[k], len(edges)):
                e = edges[idx]
                p = c.itab.get(e.parent)
                if e.deleted != EDGE_LIVE or e.epoch != (p.epoch if p else 0) or not alloc_unlisted(c, e.child):
                    continue
                if e.child not in done:
                    done[e.child] = e.ftype
                    cand.append(e.child)
            start[k] = len(edges)
        if not cand:
            break
        jobs = []
        syms = []
        for ino in sorted(set(cand)):
            if STOP:
                break
            raw = read_raw_inode(c, ino)
            if raw is None:
                continue
            mode = le16(raw, 0)
            ft = done[ino]
            want = FTYPE_MODE[ft] if ft < 8 else 0
            ask = c.live or c.gd[(ino - 1) // c.sb.inodes_per_group].bmp_idx == BMP_NONE
            now_used = bool(ask and alloc_now(c, cache, ino))
            in_use = (mode != 0 and le16(raw, 0x1A) > 0 and (want == 0 or (mode & 0xF000) == want) and
                      (not c.sb.has_csum or inode_csum_ok(c.sb, ino, raw)))
            if not now_used and not in_use:
                continue
            slot = c.itab.get(ino)
            if slot is None:
                slot = InodeSlot()
                c.itab[ino] = slot
                c.mem_estimate += 128
            sym_blk = decode_inode(c.sb, raw, (ALLOC_KNOWN | ALLOC_USED) if now_used else ALLOC_USED, slot, True)
            note_xattrs(c, ino, raw, True)
            if sym_blk:
                syms.append(BlkJob(sym_blk, 1, ino))
            if now_used:
                if c.live:
                    c.raced += 1
            else:
                slot.state |= INO_ALLOC_MISMATCH
                c.alloc_mismatch += 1
            if (mode & 0xF000) != MODE_DIR:
                continue
            c.dirs += 1
            queue_directory(c, ino, raw, slot, jobs, c.recheck_set)
        if jobs:
            sweep_blocks(c, jobs, lambda cc, job, data, ok: _dir_job(cc, job, data, ok, c.recheck_set))
            for j in jobs:
                c.dir_jobs.append(BlkJob(j.blk, j.cnt, j.a))
        for job in sorted(syms, key=lambda j: j.blk):
            data, ok, _good = c.io.read_blocks(job.blk, 1)
            slot = c.itab.get(job.a)
            if slot and ok[0] and (slot.mode & 0xF000) == MODE_LNK and slot.size <= c.sb.block_size:
                if b"\x00" not in data[:slot.size]:
                    slot.symlink = bytes(data[:slot.size])
    if c.alloc_mismatch:
        err_write(b"  [WARN] %d file(s) in use are in space their group descriptor or inode bitmap calls free: the allocation "
                  b"data is damaged or was altered to hide them. They are listed as ACTIVE_ALLOC_MISMATCH.\n" % c.alloc_mismatch)


def drop_redundant_slack(c):
    if c.carved == 0:
        return
    slack = {}
    valid_edges = []
    for _eset, e in edge_iter(c):
        valid_edges.append(e)
    for e in valid_edges:
        if e.deleted != EDGE_LIVE:
            slack[(e.parent, e.child, e.name)] = 0
    for e in valid_edges:
        if e.deleted == EDGE_LIVE:
            key = (e.parent, e.child, e.name)
            if key in slack:
                slack[key] = 1
    for e in valid_edges:
        if e.deleted != EDGE_LIVE:
            key = (e.parent, e.child, e.name)
            if key in slack:
                if slack[key] != 0:
                    e.deleted = EDGE_VOID
                else:
                    slack[key] = 1


def path_parent_of(c, dir_ino):
    return c.parents.get(dir_ino)


# ---------------------------------------------------------------- JBD2 journal

class Journal(object):
    def __init__(self, c):
        self.c = c
        self.bs = c.sb.block_size
        self.runs = []
        self.run_starts = []
        self.total = 0
        self.cache = {}
        self.len = 0
        self.first = 0
        self.end = 0
        self.seq = 0
        self.start = 0
        self.csum_seed = 0
        self.v2 = False
        self.v3 = False
        self.wide = False
        self.damaged = 0

    def phys(self, jb):
        # binary search largest run with a <= jb
        idx = bisect.bisect_right(self.run_starts, jb) - 1
        if idx < 0:
            return None
        r = self.runs[idx]
        if jb >= r.a + r.cnt:
            return None
        return r.blk + (jb - r.a)

    def wrap(self, jb):
        jb &= 0xFFFFFFFFFFFFFFFF
        if jb < self.end:
            return int(jb)
        return self.first + int((jb - self.first) % max(1, self.end - self.first))

    def block(self, jb):
        if jb < 0 or jb >= self.total:
            return None
        b = self.cache.get(jb)
        if b is not None:
            return b
        phys = self.phys(jb)
        if phys is None:
            return None
        data, err = self.c.io.journal_pread(phys * self.bs, self.bs)
        if len(data) != self.bs or err != 0:
            note_unreadable(self.c.st, phys, 1)
            self.damaged += 1
            return None
        self.cache[jb] = data
        return data

    def csum_ok(self, b, at):
        if not self.v2 and not self.v3:
            return True
        zero = b"\x00\x00\x00\x00"
        crc = crc32c(self.csum_seed, b[:at], at)
        crc = crc32c(crc, zero, 4)
        crc = crc32c(crc, b[at + 4:self.bs], self.bs - at - 4)
        return crc == be32(b, at)

    def tag_csum_ok(self, seq, csum, data):
        if not self.v2 and not self.v3:
            return True
        s = struct.pack(">I", seq & 0xFFFFFFFF)
        crc = crc32c(self.csum_seed, s, 4)
        crc = crc32c(crc, data, self.bs)
        mask = 0xFFFFFFFF if self.v3 else 0xFFFF
        return ((crc ^ csum) & mask) == 0

    def unescape(self, data, flags):
        if not (flags & JBD2_FLAG_ESCAPE):
            return data
        out = bytearray(data)
        struct.pack_into(">I", out, 0, JBD2_MAGIC_NUMBER)
        return out

    def next_tag(self, desc, off):
        limit = self.bs - (4 if (self.v2 or self.v3) else 0)
        size = 16 if self.v3 else ((12 if self.wide else 8) + (2 if self.v2 else 0))
        if off + size > limit:
            return off, None
        p = desc
        t = JTag()
        if self.v3:
            t.flags = be32(p, off + 4)
            t.csum = be32(p, off + 12)
        else:
            t.flags = be16(p, off + 6)
            t.csum = be16(p, off + 4)
        t.blk = be32(p, off)
        if self.wide:
            t.blk |= be32(p, off + 8) << 32
        off += size + (0 if (t.flags & JBD2_FLAG_SAME_UUID) else 16)
        return off, t


def journal_open(c):
    j = Journal(c)
    sb = c.sb
    if not (sb.compat & EXT4_COMPAT_HAS_JOURNAL) or sb.journal_inum == 0:
        return j, "none"
    raw = read_raw_inode(c, sb.journal_inum)
    if raw is None:
        c.journal_incomplete = True
        return j, "unreadable"
    jobs = []
    blocks_left = [sb.blocks_count]
    w = TreeWalk(c, jobs, blocks_left, 0, 0xFFFFFFFF, 65536)
    if not w.walk_inode_blocks(raw):
        c.journal_incomplete = True
    total = 0
    for r in jobs:
        if total + r.cnt > 0xFFFFFFFF or total + r.cnt > sb.blocks_count:
            c.journal_incomplete = True
            return j, "invalid"
        r.a = total
        total += r.cnt
    j.runs = jobs
    j.run_starts = [r.a for r in jobs]
    j.total = total
    s = j.block(0) if total else None
    if s is None:
        c.journal_incomplete = True
        return j, "invalid"
    magic = be32(s, 0)
    btype = be32(s, 4)
    incompat = be32(s, 40) if btype == JBD2_SUPERBLOCK_V2 else 0
    if (magic != JBD2_MAGIC_NUMBER or btype not in (JBD2_SUPERBLOCK_V1, JBD2_SUPERBLOCK_V2) or
            be32(s, 12) != j.bs):
        c.journal_incomplete = True
        return j, "invalid"
    j.len = be32(s, 16)
    if j.len > j.total:
        j.len = j.total
        c.journal_incomplete = True
    j.first = be32(s, 20)
    j.seq = be32(s, 24)
    j.start = be32(s, 28)
    j.csum_seed = crc32c(0xFFFFFFFF, s[48:64], 16)
    j.wide = bool(incompat & JBD2_INCOMPAT_64BIT)
    j.v3 = bool(incompat & JBD2_INCOMPAT_CSUM_V3)
    j.v2 = (not j.v3) and bool(incompat & JBD2_INCOMPAT_CSUM_V2)
    fc = 0
    if (incompat & JBD2_INCOMPAT_FAST_COMMIT) or (sb.compat & EXT4_COMPAT_FAST_COMMIT):
        fc = be32(s, 84)
        if fc == 0:
            fc = JBD2_DEFAULT_FAST_COMMIT_BLKS
    if j.first == 0 or j.first >= j.len:
        c.journal_incomplete = True
        return j, "invalid"
    j.end = (j.len - fc) if fc < j.len - j.first else j.len
    return j, None


def _seq_newer(a, b):
    diff = (a - b) & 0xFFFFFFFF
    return 0 < diff < 0x80000000


def _seq_gt(a, b):
    diff = (a - b) & 0xFFFFFFFF
    return 0 < diff < 0x80000000


def journal_replay(c, j):
    if j is None:
        return
    if j.start < j.first or j.start >= j.end:
        c.journal_incomplete = True
        return
    revoked = {}
    span = j.end - j.first
    end_seq = j.seq
    for pass_no in xrange(3):
        seq = j.seq
        pos = j.wrap(j.start)
        step = 0
        while step < span and not STOP:
            used = 1
            p = None if (pass_no > 0 and seq == end_seq) else j.block(pos)
            if p is None or be32(p, 0) != JBD2_MAGIC_NUMBER or be32(p, 8) != seq:
                break
            btype = be32(p, 4)
            if btype == JBD2_COMMIT_BLOCK:
                if not j.csum_ok(p, 16):
                    break
                seq = (seq + 1) & 0xFFFFFFFF
                step += 1
                pos = j.wrap(pos + 1)
                continue
            if btype not in (JBD2_REVOKE_BLOCK, JBD2_DESCRIPTOR_BLOCK) or not j.csum_ok(p, j.bs - 4):
                break
            if btype == JBD2_REVOKE_BLOCK:
                n = be32(p, 12)
                sz = 8 if j.wide else 4
                if pass_no == 1:
                    o = 16
                    while o + sz <= n and o + sz <= j.bs:
                        key = be64(p, o) if j.wide else be32(p, o)
                        old = revoked.get(key)
                        if old is None or _seq_gt(seq, old):
                            revoked[key] = seq
                        o += sz
                step += 1
                pos = j.wrap(pos + 1)
                continue
            desc = p
            off = 12
            while used < span:
                off, t = j.next_tag(desc, off)
                if t is None:
                    break
                jb = j.wrap(pos + used)
                used += 1
                rev = revoked.get(t.blk) if pass_no == 2 else None
                if (pass_no == 2 and not (t.flags & JBD2_FLAG_DELETED) and
                        t.blk < c.sb.blocks_count and
                        (rev is None or _seq_gt(seq, rev))):
                    d = j.block(jb)
                    if d is not None and j.tag_csum_ok(seq, t.csum, d):
                        c.io.overlay_put(t.blk, j.phys(jb) * j.bs, bool(t.flags & JBD2_FLAG_ESCAPE))
                    elif d is not None:
                        j.damaged += 1
                if t.flags & JBD2_FLAG_LAST_TAG:
                    break
            step += used
            pos = j.wrap(pos + used)
        if pass_no == 0:
            end_seq = seq
    c.replayed_tx = (end_seq - j.seq) & 0xFFFFFFFF


# ---------------------------------------------------------------- JScan history

NONE = 0xFFFFFFFF
JN_PRESENT = 0x01
JN_LIVE = 0x02
JN_GONE = 0x04
JN_FAST = 0x08
JN_PENDING = 0x10
EV_LOGGED = 0
EV_UNLINKED = 1
EV_MODIFIED = 2
EV_DELETED = 3
EVENT_NAMES = [b"DIR_ENTRY_LOGGED", b"DIR_ENTRY_UNLINKED",
               b"INODE_MODIFIED", b"INODE_DELETED"]
LOG_INODES = 0
LOG_DIR_SEED = 1
LOG_DIR_INO = 2
LOG_OTHER = 3
SRC_INODE = 0
SRC_EXTENT_BLOCK = 1
SRC_EXTENT_BLOCK_NOCSUM = 2
SRC_INDIRECT_BLOCK = 3
SRC_EXTENT_BLOCK_DISK = 4
SRC_UNRESOLVED = 5
MAP_SOURCES = [b"inode", b"extent_block", b"extent_block_nocsum", b"indirect_block", b"extent_block_disk", b"unresolved"]


class DirOwner(object):
    __slots__ = ("ino", "gen", "encrypted", "ambiguous", "journaled")

    def __init__(self, ino, gen, encrypted):
        self.ino = ino
        self.gen = gen
        self.encrypted = encrypted
        self.ambiguous = False
        self.journaled = False


class JName(object):
    __slots__ = ("dir", "child", "name", "len", "first_tx", "last_tx",
                 "mark", "ftype", "flags")

    def __init__(self, dir_idx, child, name, first_tx):
        self.dir = dir_idx
        self.child = child
        self.name = name
        self.len = len(name)
        self.first_tx = first_tx
        self.last_tx = first_tx
        self.mark = 0
        self.ftype = 0
        self.flags = 0


class HistInode(object):
    __slots__ = ("ino", "first_tx", "end_tx", "prev", "slot", "map")

    def __init__(self, ino, first_tx, end_tx, prev, slot):
        self.ino = ino
        self.first_tx = first_tx
        self.end_tx = end_tx
        self.prev = prev
        self.slot = slot
        self.map = None


class HistMap(object):
    # The newest logged copy of a file's block map: the root of its extent tree, or its 15 block pointers
    __slots__ = ("size", "tx", "iflags", "iblock")


class MapRow(object):
    __slots__ = ("phys", "in_use", "hist", "logical", "len", "source", "unwritten")

    def __init__(self, phys, hist, logical, length, source, unwritten):
        self.phys = phys
        self.in_use = -1
        self.hist = hist
        self.logical = logical
        self.len = length
        self.source = source
        self.unwritten = unwritten


def could_be_tree_block(sb, d):
    bs = sb.block_size
    if le16(d, 0) == EXT4_EXT_MAGIC:
        n = le16(d, 2)
        mx = le16(d, 4)
        if mx == (bs - 12) // 12 and le16(d, 6) <= 4 and 0 < n <= mx:
            return True
    words = struct.unpack_from("<%dI" % (bs // 4), d, 0)
    return max(words) < sb.blocks_count and any(words)


class MapNode(object):
    # A tree block to look for in the journal: an extent node of depth `level`, or an indirect block of that level
    __slots__ = ("blk", "hist", "logical", "level", "best", "indirect")

    def __init__(self, blk, hist, logical, level, indirect):
        self.blk = blk
        self.hist = hist
        self.logical = logical
        self.level = level
        self.best = None
        self.indirect = indirect


def block_map_used(sb, raw):
    # Does this copy of an inode still say where its data is? Deleting a file first sets its size to 0
    # (fs/ext4/inode.c: ext4_evict_inode), then frees its blocks and zeroes their addresses.
    fl = le32(raw, 0x20)
    if (fl & EXT4_INLINE_DATA_FL) or inode_isize(sb, raw) == 0:
        return False
    if not (fl & EXT4_EXTENTS_FL):
        return any(le32(raw, 0x28 + i * 4) != 0 for i in xrange(15))
    n = le16(raw, 0x2A)
    depth = le16(raw, 0x2E)
    if le16(raw, 0x28) != EXT4_EXT_MAGIC or n > 4 or depth > 5:
        return False
    for i in xrange(n):
        e = 0x28 + 12 + i * 12
        if depth > 0:
            if le32(raw, e + 4) | le16(raw, e + 8):
                return True
        elif (le32(raw, e + 8) | le16(raw, e + 6)) and le16(raw, e + 4):
            return True
    return False


class JEvent(object):
    __slots__ = ("size", "tx", "ino", "name", "dtime", "mode", "kind")

    def __init__(self, size, tx, ino, name, dtime, mode, kind):
        self.size = size
        self.tx = tx
        self.ino = ino
        self.name = name
        self.dtime = dtime
        self.mode = mode
        self.kind = kind


class JLog(object):
    __slots__ = ("blk", "tx", "jb", "csum", "key", "kind", "flags")

    def __init__(self, blk, tx, jb, csum, key, kind, flags):
        self.blk = blk
        self.tx = tx
        self.jb = jb
        self.csum = csum
        self.key = key
        self.kind = kind
        self.flags = flags


class DirVersion(object):
    __slots__ = ("owner", "names")

    def __init__(self):
        self.owner = NONE
        self.names = []


class LiveName(object):
    __slots__ = ("name", "parent", "len")

    def __init__(self, name, parent):
        self.name = name
        self.parent = parent
        self.len = len(name)


class JScan(object):
    def __init__(self, c, j, emit_events):
        self.c = c
        self.j = j
        self.emit_events = emit_events
        self.base = 0
        self.newest = 0
        self.front_seq = 0
        self.tx = 0
        self.stamp = 0
        self.tx_from = 0
        self.tx_to = 0
        self.itables = []
        self.unwind = CrcUnwinder(c.sb.block_size - 12) if c.sb.has_csum else None
        self.log = []
        self.times = []
        self.time_map = {}
        self.owners = []
        self.owner_map = {}
        self.owner_ino_map = {}
        self.names = []
        self.name_map = {}
        self.hist = []
        self.hist_map = {}
        self.hist_by_ino = ([], [])
        self.names_by_ino = ([], [])
        self.events = []
        self.events_unsorted = False
        self.dirs = []
        self.dir_map = {}
        self.itab_crcs = {}
        self.live_names = []
        self.live_map = {}
        self.want_maps = False
        self.other = []
        self.maps = []
        self.rows = []
        self.cur = []
        self.removed = []
        self.dir = None
        self.dir_known = False
        self.cur_owner = NONE
        self.commits = 0
        self.dir_blocks = 0
        self.inode_blocks = 0
        self.event_rows = 0

    def owner_at(self, idx):
        return self.owners[idx]

    def owner_id(self, ino, gen):
        return ((gen & 0xFFFFFFFF) << 32) | (ino & 0xFFFFFFFF)

    def owner_find(self, ino, gen):
        return self.owner_map.get(self.owner_id(ino, gen), NONE)

    def owner_add(self, ino, gen, encrypted):
        idx = self.owner_find(ino, gen)
        if idx != NONE:
            return idx
        idx = len(self.owners)
        self.owners.append(DirOwner(ino, gen, bool(encrypted)))
        self.owner_map[self.owner_id(ino, gen)] = idx
        seed = inode_seed(self.c.sb.csum_seed, ino, gen)
        key = (seed & 0xFFFFFFFF) << 32
        if key in self.owner_map:
            self.owners[self.owner_map[key]].ambiguous = True
        else:
            self.owner_map[key] = idx
        if not self.c.sb.has_csum:
            self.owner_ino_map[ino] = idx
        return idx

    def tx_time(self, tx):
        idx = self.time_map.get((tx + self.base) & 0xFFFFFFFF)
        if idx is None:
            return (0, 0)
        return self.times[idx]

    def enter_tx(self, tx):
        self.tx = tx
        self.tx_from = 0
        self.tx_to = 0
        t = self.tx_time(tx)
        if t[0] <= 0:
            return
        self.tx_to = t[0] + 1
        before = self.tx_time((tx - 1) & 0xFFFFFFFF)
        base = before[0] if before[0] > 0 else t[0] - 5
        self.tx_from = base - 1

    def in_tx(self, lo, extra):
        sec, _ns = decode_time(lo, extra)
        return self.tx_to > 0 and self.tx_from <= sec <= self.tx_to

    def push_event(self, kind, ino, name, size, mode, dtime):
        if self.emit_events:
            self.events.append(JEvent(size, self.tx, ino, name, dtime, mode, kind))

    def _time_index(self, refs):
        refs.sort(key=lambda x: (x[0], x[1]))
        keys = [x[0] for x in refs]
        vals = [x[1] for x in refs]
        return keys, vals

    def time_index_after(self, idx, ino, tx):
        keys = idx[0]
        key = ((ino & 0xFFFFFFFF) << 32) | (tx & 0xFFFFFFFF)
        return bisect.bisect_right(keys, key)

    def occupant(self, ino, tx):
        keys, vals = self.hist_by_ino
        if not keys:
            # fallback walk hist_map chain
            i = self.hist_map.get(ino, NONE)
            found = None
            while i != NONE:
                h = self.hist[i]
                if tx >= h.end_tx:
                    break
                found = h
                i = h.prev
            return found
        i = self.time_index_after(self.hist_by_ino, ino, tx)
        if i > 0 and (keys[i - 1] >> 32) == ino:
            h = self.hist[vals[i - 1]]
            if tx < h.end_tx:
                return h
            if i < len(keys) and (keys[i] >> 32) == ino:
                return self.hist[vals[i]]
            return None
        if i < len(keys) and (keys[i] >> 32) == ino:
            return self.hist[vals[i]]
        return None

    def name_index_after(self, ino, tx):
        keys = self.names_by_ino[0]
        key = ((ino & 0xFFFFFFFF) << 32) | (tx & 0xFFFFFFFF)
        return bisect.bisect_right(keys, key)

    def intern_name(self, owner, child, name, length, find_only):
        if length < len(name):
            name = bytes(name[:length])
        key = (owner, child, name)
        idx = self.name_map.get(key)
        if idx is not None:
            return idx
        if find_only:
            return NONE
        idx = len(self.names)
        self.names.append(JName(owner, child, name, self.tx))
        self.name_map[key] = idx
        self.owners[owner].journaled = True
        return idx

    def recent_inode(self, ino):
        h = self.occupant(ino, self.tx)
        s = h.slot if h else self.c.itab.get(ino)
        if s is None or (h is None and not (s.state & INO_ALLOCATED)):
            return False
        if not (s.state & INO_HAS_CRTIME):
            return True
        return self.in_tx(s.crtime_lo, s.crtime_extra) or self.in_tx(s.ctime_lo, s.ctime_extra)

    def mode_of(self, ino, ftype):
        by_type = [0, 0x8000, 0x4000, 0x2000, 0x6000, 0x1000, 0xC000, 0xA000]
        h = self.occupant(ino, self.tx)
        s = h.slot if h else self.c.itab.get(ino)
        if s and s.mode:
            return s.mode
        return by_type[ftype & 7]

    def dir_version_begin(self, owner, key):
        self.stamp += 1
        self.cur_owner = owner
        self.cur = []
        self.dir = None
        self.dir_known = False
        if not self.emit_events:
            return
        idx = self.dir_map.get(key)
        if idx is None:
            idx = len(self.dirs)
            self.dir_map[key] = idx
            self.dirs.append(DirVersion())
        self.dir = self.dirs[idx]
        self.dir_known = (self.dir.owner == owner)

    def dir_version_entry(self, d):
        owner = self.cur_owner
        name = fscrypt_tag(d.name) if self.owners[owner].encrypted else d.name
        idx = self.intern_name(owner, d.ino, name, len(name), False)
        if idx == NONE:
            return
        n = self.names[idx]
        was = bool(n.flags & JN_PRESENT)
        n.last_tx = self.tx
        n.mark = self.stamp
        n.ftype = d.ftype
        n.flags = (n.flags | JN_PRESENT) & ~JN_GONE
        if self.dir is None:
            return
        self.cur.append(idx)
        if not was and (self.dir_known or self.recent_inode(d.ino)):
            self.push_event(EV_LOGGED, d.ino, idx, 0, self.mode_of(d.ino, d.ftype), 0)

    def dir_version_end(self):
        if self.dir is None:
            return
        if self.dir_known:
            for idx in self.dir.names:
                if self.names[idx].mark != self.stamp:
                    self.removed.append(idx)
        old = self.dir.names
        self.dir.names = self.cur
        self.dir.owner = self.cur_owner
        self.cur = old

    def flush_removed(self):
        for idx in self.removed:
            n = self.names[idx]
            if n.last_tx == self.tx or not (n.flags & JN_PRESENT):
                continue
            n.flags = (n.flags & ~JN_PRESENT) | JN_GONE
            self.push_event(EV_UNLINKED, n.child, idx, 0, self.mode_of(n.child, n.ftype), 0)
        self.removed = []

    def owner_by_inode(self, ino, dot):
        h = self.occupant(ino, self.tx)
        s = h.slot if h else self.c.itab.get(ino)
        if s and (s.mode & 0xF000) == MODE_DIR and (h or (s.state & INO_ALLOCATED)):
            born, _ns = decode_time(s.crtime_lo, s.crtime_extra)
            if h or ((s.state & INO_HAS_CRTIME) and self.tx_to > 0 and born <= self.tx_to):
                return self.owner_add(ino, s.generation, bool(s.ext_flags & W_FL_ENCRYPT))
        if dot:
            return self.owner_ino_map.get(ino, NONE)
        return NONE

    def inode_version(self, ino, raw, changed):
        c = self.c
        sb = c.sb
        mode = le16(raw, 0)
        gen = le32(raw, 0x64)
        dtime = real_dtime(sb, le32(raw, 0x14), 0)
        if mode == 0 and dtime == 0:
            return
        cur = c.itab.get(ino)
        vidx = self.hist_map.get(ino)
        h = self.hist[vidx] if vidx is not None else None
        same = h is not None and h.slot.generation == gen
        if h is not None and not same and h.end_tx == NONE:
            h.end_tx = self.tx
        if dtime != 0 or not allocated_now(c, ino, cur) or (cur is not None and cur.generation != gen):
            if not same:
                prev = vidx if vidx is not None else NONE
                slot = InodeSlot()
                decode_inode(sb, raw, 0, slot, True)
                h = HistInode(ino, self.tx, NONE, prev, slot)
                self.hist.append(h)
                self.hist_map[ino] = len(self.hist) - 1
            elif dtime == 0:
                sym = h.slot.symlink
                decode_inode(sb, raw, 0, h.slot, True)
                h.slot.symlink = sym
            if dtime != 0:
                h.slot.dtime = dtime
            if self.want_maps and (mode & 0xF000) == MODE_REG:
                self.keep_map(h, raw)
        if not changed or is_special_inode(sb, ino, W_FL_EA_INODE if (le32(raw, 0x20) & EXT4_EA_INODE_FL) else 0):
            return
        size = inode_isize(sb, raw)
        if dtime and size == 0 and h is not None:
            size = h.slot.size
        self.push_event(EV_DELETED if dtime else EV_MODIFIED, ino, NONE, size, mode, dtime)

    def keep_map(self, h, raw):
        if not block_map_used(self.c.sb, raw):
            return
        if h.map is None:
            h.map = len(self.maps)
            self.maps.append(HistMap())
        m = self.maps[h.map]
        m.size = inode_isize(self.c.sb, raw)
        m.tx = self.tx
        m.iflags = le32(raw, 0x20)
        m.iblock = bytes(raw[0x28:0x28 + 60])

    def keep_other(self, e, d):
        # With --extents-out, another logged block may be an extent or indirect block of a file deleted since.
        # Kept only if it could pass map_node_ok() at some level.
        if self.want_maps and could_be_tree_block(self.c.sb, d):
            e.kind = LOG_OTHER
            e.key = 0
            self.other.append(e)

    def read_inode_block(self, e, d):
        sb = self.c.sb
        self.inode_blocks += 1
        first_time = e.blk not in self.itab_crcs
        crcs = self.itab_crcs.get(e.blk)
        if self.emit_events and crcs is None:
            crcs = [0] * sb.inodes_per_blk
            self.itab_crcs[e.blk] = crcs
        for k in xrange(sb.inodes_per_blk):
            ino = e.key + k
            if ino > sb.inodes_count:
                break
            raw = d[k * sb.inode_size:(k + 1) * sb.inode_size]
            changed = False
            if crcs is not None:
                crc = crc32c(0xFFFFFFFF, raw, sb.inode_size)
                dtime = real_dtime(sb, le32(raw, 0x14), 0)
                ct_extra = le32(raw, 0x84) if (sb.inode_size > 128 and le16(raw, 0x80) >= 16) else 0
                if not first_time:
                    changed = (crc != crcs[k])
                else:
                    if dtime:
                        changed = self.in_tx(dtime, 0)
                    else:
                        changed = self.in_tx(le32(raw, 0x0C), ct_extra)
                crcs[k] = crc
            self.inode_version(ino, raw, changed)
            if (le16(raw, 0) & 0xF000) == MODE_DIR and (le32(raw, 0x20) & EXT4_INLINE_DATA_FL):
                owner = self.owner_find(ino, le32(raw, 0x64))
                if owner == NONE:
                    continue
                rest, more = inline_xattr_data(raw, sb.inode_size)
                self.dir_version_begin(owner, (1 << 63) | ino)
                off = 0
                seg = raw[0x2C:0x28 + 60]
                while True:
                    ok, off, de = next_dirent(seg, len(seg), sb.inodes_count, off)
                    if not ok:
                        break
                    self.dir_version_entry(de)
                if rest is not None:
                    off = 0
                    while True:
                        ok, off, de = next_dirent(rest, more, sb.inodes_count, off)
                        if not ok:
                            break
                        self.dir_version_entry(de)
                self.dir_version_end()

    def log_block(self, seq, t, jb, data):
        c = self.c
        sb = c.sb
        flags = t.flags & JBD2_FLAG_ESCAPE
        d = self.j.unescape(data, t.flags)
        e = JLog(t.blk, seq, jb, t.csum, 0, 0, flags)
        job = job_at(self.itables, t.blk)
        if job is not None:
            e.kind = LOG_INODES
            e.key = job.a + (t.blk - job.blk) * sb.inodes_per_blk
            for k in xrange(sb.inodes_per_blk):
                ino = e.key + k
                if ino > sb.inodes_count:
                    break
                raw = d[k * sb.inode_size:(k + 1) * sb.inode_size]
                if (le16(raw, 0) & 0xF000) == MODE_DIR:
                    self.owner_add(ino, le32(raw, 0x64), bool(le32(raw, 0x20) & EXT4_ENCRYPT_FL))
        elif sb.has_csum:
            tail = b"\x00\x00\x00\x00\x0c\x00\x00\xde"
            if bytes(d[sb.block_size - 12:sb.block_size - 4]) != tail:
                self.keep_other(e, d)
                return
            e.kind = LOG_DIR_SEED
            e.key = self.unwind.unwind(le32(d, sb.block_size - 4), d, sb.block_size - 12)
        else:
            if (is_htree_node(d, sb.block_size) or is_htree_root(d, sb.block_size) or
                    not dir_chain_intact(d, sb.block_size)):
                self.keep_other(e, d)
                return
            dot = (le16(d, 4) == 12 and d[6] == 1 and d[8] == 0x2E and
                   d[18] == 2 and d[20] == 0x2E and d[21] == 0x2E)
            jd = None if dot else job_at(c.dir_jobs, t.blk)
            e.kind = LOG_DIR_INO
            e.key = le32(d, 0) if dot else (jd.a if jd is not None else 0)
            if dot:
                e.flags |= 0x80
            if e.key < EXT4_ROOT_INO or e.key > sb.inodes_count:
                self.keep_other(e, d)
                return
        self.log.append(e)

    def collect_log(self):
        j = self.j
        any_block = False
        blk = j.first
        while blk < j.end and not STOP:
            used = 1
            p = j.block(blk)
            if p is not None and be32(p, 0) == JBD2_MAGIC_NUMBER:
                btype = be32(p, 4)
                seq = be32(p, 8)
                at = 16 if btype == JBD2_COMMIT_BLOCK else j.bs - 4
                if btype in (JBD2_COMMIT_BLOCK, JBD2_DESCRIPTOR_BLOCK) and j.csum_ok(p, at):
                    if not any_block:
                        self.front_seq = self.newest = seq
                    any_block = True
                    if _seq_newer(seq, self.newest):
                        self.newest = seq
                    if btype == JBD2_COMMIT_BLOCK:
                        self.time_map[seq] = len(self.times)
                        self.times.append((be64(p, 48), be32(p, 56) if be32(p, 56) < 1000000000 else 0))
                        self.commits += 1
                    else:
                        desc = p
                        off = 12
                        while used <= j.end - j.first:
                            off, t = j.next_tag(desc, off)
                            if t is None:
                                break
                            jb = j.wrap(blk + used)
                            used += 1
                            d = None if (t.flags & JBD2_FLAG_DELETED) else j.block(jb)
                            if d is not None:
                                if j.v2 or j.v3:
                                    intact = j.tag_csum_ok(seq, t.csum, d)
                                else:
                                    intact = jb > blk or seq == self.front_seq
                            else:
                                intact = False
                            if intact and t.blk < self.c.sb.blocks_count:
                                self.log_block(seq, t, jb, d)
                            if t.flags & JBD2_FLAG_LAST_TAG:
                                break
            blk += used
        self.base = (self.newest - 0x7FFFFFFF) & 0xFFFFFFFF
        for e in self.log:
            e.tx = (e.tx - self.base) & 0xFFFFFFFF
        for e in self.other:
            e.tx = (e.tx - self.base) & 0xFFFFFFFF

    def compare_versions(self):
        j = self.j
        self.log.sort(key=lambda e: (e.tx, 0 if e.kind == LOG_INODES else 1, e.jb))
        for i, e in enumerate(self.log):
            if STOP:
                break
            if i == 0 or e.tx != self.tx:
                self.flush_removed()
                self.enter_tx(e.tx)
            d = j.block(e.jb)
            if d is None or not j.tag_csum_ok((e.tx + self.base) & 0xFFFFFFFF, e.csum, d):
                continue
            d = j.unescape(d, e.flags)
            if e.kind == LOG_INODES:
                self.read_inode_block(e, d)
                continue
            owner = NONE
            if e.kind == LOG_DIR_SEED:
                v = self.owner_map.get((e.key & 0xFFFFFFFF) << 32)
                if v is not None and not self.owners[v].ambiguous:
                    owner = v
            else:
                owner = self.owner_by_inode(e.key, bool(e.flags & 0x80))
            if owner == NONE:
                self.c.unattributed_blocks += 1
                continue
            self.dir_blocks += 1
            self.dir_version_begin(owner, e.blk)
            off = 0
            while True:
                ok, off, de = next_dirent(d, j.bs, self.c.sb.inodes_count, off)
                if not ok:
                    break
                self.dir_version_entry(de)
            self.dir_version_end()
        self.flush_removed()

    def next_fc_tag(self, b, off):
        if off + 4 > self.j.bs:
            return off, 0, 0, None
        tag = le16(b, off)
        length = le16(b, off + 2)
        val = b[off + 4:off + 4 + length]
        if tag == 0 or tag > EXT4_FC_TAG_HEAD or length > self.j.bs - off - 4:
            return off, 0, 0, None
        return off + 4 + length, tag, length, val

    def read_fast_commits(self):
        j = self.j
        sb = self.c.sb
        tails = []
        blk = j.end
        while blk < j.len:
            b = j.block(blk)
            off = 0
            if b is not None:
                while True:
                    noff, tag, length, v = self.next_fc_tag(b, off)
                    if tag == 0:
                        break
                    if tag == EXT4_FC_TAG_TAIL and length >= 8:
                        tails.append((blk - j.end) * j.bs + noff)
                        tails.append(le32(v, 0))
                    off = noff
            blk += 1
        blk = j.end
        next_tail = 0
        while blk < j.len and tails and not STOP:
            b = j.block(blk)
            off = 0
            if b is not None:
                while True:
                    noff, tag, length, v = self.next_fc_tag(b, off)
                    if tag == 0:
                        break
                    pos = (blk - j.end) * j.bs + noff
                    while next_tail < len(tails) and tails[next_tail] < pos:
                        next_tail += 2
                    if next_tail >= len(tails):
                        break
                    seq = tails[next_tail + 1]
                    newer = _seq_newer(seq, self.newest)
                    if ((seq - self.base) & 0xFFFFFFFF) != self.tx:
                        self.enter_tx((seq - self.base) & 0xFFFFFFFF)
                    if tag == EXT4_FC_TAG_INODE and length >= 4 + 128 and newer:
                        ino = le32(v, 0)
                        n = min(length - 4, sb.inode_size)
                        if EXT4_ROOT_INO <= ino <= sb.inodes_count:
                            raw = bytearray(sb.inode_size)
                            raw[:n] = v[4:4 + n]
                            if (le16(raw, 0) & 0xF000) == MODE_DIR:
                                self.owner_add(ino, le32(raw, 0x64), bool(le32(raw, 0x20) & EXT4_ENCRYPT_FL))
                            self.inode_version(ino, raw, True)
                    elif tag in (EXT4_FC_TAG_CREAT, EXT4_FC_TAG_LINK, EXT4_FC_TAG_UNLINK) and 8 < length <= 8 + 255:
                        child = le32(v, 4)
                        parent_ino = le32(v, 0)
                        owner = self.owner_by_inode(parent_ino, True)
                        ps = self.c.itab.get(parent_ino)
                        if owner == NONE and ps and (ps.mode & 0xF000) == MODE_DIR:
                            owner = self.owner_find(parent_ino, ps.generation)
                        name = bytes(v[8:length])
                        if (owner == NONE or child < EXT4_ROOT_INO or child > sb.inodes_count or
                                self.owners[owner].encrypted or not plausible_deleted_name(name)):
                            off = noff
                            continue
                        known = len(self.names)
                        idx = self.intern_name(owner, child, name, len(name), False)
                        if idx == NONE:
                            break
                        n = self.names[idx]
                        if len(self.names) > known:
                            n.flags |= JN_FAST
                        if newer or (n.flags & JN_FAST):
                            unlink = (tag == EXT4_FC_TAG_UNLINK)
                            n.last_tx = self.tx
                            if unlink:
                                n.flags = (n.flags & ~(JN_PRESENT | JN_PENDING)) | JN_GONE
                            else:
                                n.flags = ((n.flags & ~JN_GONE) | JN_PRESENT |
                                           (JN_PENDING if newer else 0))
                            self.push_event(EV_UNLINKED if unlink else EV_LOGGED, child, idx,
                                            0, self.mode_of(child, 0), 0)
                            self.events_unsorted = True
                    off = noff
            blk += 1

    # Block maps of deleted files. Deleting a file zeroes the block addresses in its inode and in the tree blocks below
    # it; the journal can still hold copies from before. Only copies logged no later than the inode copy are used. An
    # extent block names its owner through its checksum, seeded by (inode, generation); an indirect block has none.
    def add_map_row(self, hist, logical, phys, length, source, unwritten):
        if logical > 0xFFFFFFFF:
            return
        last = self.rows[-1] if self.rows else None
        if (last is not None and length > 0 and last.hist == hist and last.source == source and
                last.unwritten == unwritten and last.len > 0 and last.logical + last.len == logical and
                last.phys + last.len == phys and last.len <= 0xFFFFFFFF - length):
            last.len += length
            return
        self.rows.append(MapRow(phys, hist, logical, length, source, unwritten))

    def map_extent_node(self, nxt, hist, node, n, depth, source):
        sb = self.c.sb
        for i in xrange(n):
            e = 12 + i * 12
            if depth == 0:
                length = le16(node, e + 4)
                phys = (le16(node, e + 6) << 32) | le32(node, e + 8)
                unwritten = 1 if length > 32768 else 0
                if unwritten:
                    length -= 32768
                if length == 0 or phys == 0 or phys >= sb.blocks_count:
                    continue
                if length > sb.blocks_count - phys:
                    length = sb.blocks_count - phys
                self.add_map_row(hist, le32(node, e), phys, length, source, unwritten)
            else:
                child = (le16(node, e + 8) << 32) | le32(node, e + 4)
                if child != 0 and child < sb.blocks_count:
                    nxt.append(MapNode(child, hist, le32(node, e), depth - 1, False))

    def map_pointers(self, nxt, hist, data, count, level, logical, source):
        sb = self.c.sb
        span = (sb.block_size // 4) ** level
        for i in xrange(count):
            ptr = le32(data, i * 4)
            if ptr != 0 and ptr < sb.blocks_count and logical <= 0xFFFFFFFF:
                if level == 0:
                    self.add_map_row(hist, logical, ptr, 1, source, 0)
                else:
                    nxt.append(MapNode(ptr, hist, logical, level, True))
            logical += span

    def map_node_ok(self, m, d):
        sb = self.c.sb
        bs = sb.block_size
        if m.indirect:
            found = False
            for i in xrange(bs // 4):
                ptr = le32(d, i * 4)
                if ptr >= sb.blocks_count:
                    return False
                found = found or ptr != 0
            return found
        n = le16(d, 2)
        mx = le16(d, 4)
        depth = le16(d, 6)
        if le16(d, 0) != EXT4_EXT_MAGIC or depth != m.level or mx != (bs - 12) // 12 or n == 0 or n > mx:
            return False
        if sb.has_csum:
            h = self.hist[m.hist]
            at = 12 + mx * 12
            if crc32c(inode_seed(sb.csum_seed, h.ino, h.slot.generation), d, at) != le32(d, at):
                return False
        for i in xrange(n):
            e = 12 + i * 12
            if depth > 0:
                if le32(d, e + 4) | le16(d, e + 8):
                    return True
            elif (le32(d, e + 8) | le16(d, e + 6)) and le16(d, e + 4):
                return True
        return False

    def other_block(self, e):
        d = self.j.block(e.jb)
        if d is None or not self.j.tag_csum_ok((e.tx + self.base) & 0xFFFFFFFF, e.csum, d):
            return None
        return self.j.unescape(d, e.flags)

    def find_node_copies(self, cur):
        # For each node, the newest valid copy logged no later than its file's inode copy, read in journal order
        keys = [e.blk for e in self.other]
        copies = []
        for k, m in enumerate(cur):
            limit = self.maps[self.hist[m.hist].map].tx
            i = bisect.bisect_left(keys, m.blk)
            while i < len(self.other) and self.other[i].blk == m.blk and self.other[i].tx <= limit:
                copies.append((self.other[i].jb, k, i))
                i += 1
        copies.sort()
        for _jb, k, i in copies:
            if STOP:
                break
            m = cur[k]
            e = self.other[i]
            best = self.other[m.best] if m.best is not None else None
            if best is not None and (best.tx > e.tx or (best.tx == e.tx and best.jb > e.jb)):
                continue
            d = self.other_block(e)
            if d is not None and self.map_node_ok(m, d):
                m.best = i

    def read_disk_nodes(self, cur, nxt, disk):
        # Extent blocks with no copy in the journal, read where they were: a freed tree block is not written again
        # (fs/ext4/extents.c: ext4_ext_rm_idx, EXT4_FREE_BLOCKS_FORGET), and its checksum still names the file.
        disk.sort(key=lambda k: (cur[k].blk, k))
        jobs = []
        for i, k in enumerate(disk):
            jobs_add(jobs, cur[k].blk, 1, i, 1, self.c.run_blks)
        bs = self.c.sb.block_size

        def fn(c, j, data, ok):
            for b in xrange(j.cnt):
                m = cur[disk[j.a + b]]
                d = data[b * bs:(b + 1) * bs]
                if ok[b] and self.map_node_ok(m, d):
                    self.map_extent_node(nxt, m.hist, d, le16(d, 2), m.level, SRC_EXTENT_BLOCK_DISK)
                else:
                    self.add_map_row(m.hist, m.logical, m.blk, 0, SRC_UNRESOLVED, 0)
            return True
        sweep_blocks(self.c, jobs, fn)

    def resolve_maps(self):
        sb = self.c.sb
        cur = []
        for i, h in enumerate(self.hist):
            if h.map is None:
                continue
            m = self.maps[h.map]
            if m.iflags & EXT4_EXTENTS_FL:
                self.map_extent_node(cur, i, m.iblock, le16(m.iblock, 2), le16(m.iblock, 6), SRC_INODE)
            else:
                per = sb.block_size // 4
                self.map_pointers(cur, i, m.iblock, 12, 0, 0, SRC_INODE)
                self.map_pointers(cur, i, m.iblock[48:], 1, 1, 12, SRC_INODE)
                self.map_pointers(cur, i, m.iblock[52:], 1, 2, 12 + per, SRC_INODE)
                self.map_pointers(cur, i, m.iblock[56:], 1, 3, 12 + per + per * per, SRC_INODE)
        if cur:
            self.other.sort(key=lambda e: (e.blk, e.tx, e.jb))
        rnd = 0
        while rnd < 6 and cur and not STOP:
            self.find_node_copies(cur)
            order = sorted(((self.other[m.best].jb if m.best is not None else 0xFFFFFFFF, k)
                            for k, m in enumerate(cur)))
            nxt = []
            disk = []
            for _jb, k in order:
                if STOP:
                    break
                m = cur[k]
                d = self.other_block(self.other[m.best]) if m.best is not None else None
                if d is None and sb.has_csum and not m.indirect:
                    disk.append(k)   # look on the disk, below
                elif d is None:
                    self.add_map_row(m.hist, m.logical, m.blk, 0, SRC_UNRESOLVED, 0)
                elif m.indirect:
                    self.map_pointers(nxt, m.hist, d, sb.block_size // 4, m.level - 1, m.logical, SRC_INDIRECT_BLOCK)
                else:
                    self.map_extent_node(nxt, m.hist, d, le16(d, 2), m.level,
                                         SRC_EXTENT_BLOCK if sb.has_csum else SRC_EXTENT_BLOCK_NOCSUM)
            if disk and not STOP:
                self.read_disk_nodes(cur, nxt, disk)
            cur = nxt
            rnd += 1
        for m in cur:
            self.add_map_row(m.hist, m.logical, m.blk, 0, SRC_UNRESOLVED, 0)

    def name_of_inode(self, ino, tx):
        keys, vals = self.names_by_ino
        who = self.occupant(ino, tx)
        after = self.time_index_after(self.names_by_ino, ino, tx)
        i = after
        count = 0
        while i > 0 and (keys[i - 1] >> 32) == ino and after - i < 64:
            idx = vals[i - 1]
            if self.occupant(ino, self.names[idx].last_tx) is who:
                return idx
            i -= 1
            count += 1
        i = after
        while i < len(keys) and (keys[i] >> 32) == ino and i - after < 64:
            idx = vals[i]
            if self.occupant(ino, self.names[idx].last_tx) is who:
                return idx
            i += 1
        return NONE

    def name_of_dir(self, ino, gen):
        keys, vals = self.names_by_ino
        i = self.time_index_after(self.names_by_ino, ino, NONE)
        n = 0
        while i > 0 and (keys[i - 1] >> 32) == ino and n < 4096:
            idx = vals[i - 1]
            h = self.occupant(ino, self.names[idx].last_tx)
            s = h.slot if h else self.c.itab.get(ino)
            if not s or s.generation == gen:
                return idx
            i -= 1
            n += 1
        return NONE

    def match_live_names(self):
        c = self.c
        for e in self.events:
            if e.name == NONE and self.name_of_inode(e.ino, e.tx) == NONE:
                self.live_map[e.ino] = 0
        # Find latest edge per parent to check owner
        for _eset, edge in edge_iter(c):
            parent = edge.parent
            slot = c.itab.get(parent)
            owner = self.owner_find(parent, slot.generation) if slot else NONE
            if owner != NONE and not self.owners[owner].journaled:
                owner = NONE
            v = self.live_map.get(edge.child) if (not edge.deleted and self.live_map) else None
            if v == 0:
                self.live_names.append(LiveName(edge.name, parent))
                self.live_map[edge.child] = len(self.live_names)
            n = self.intern_name(owner, edge.child, edge.name, edge.name_len, True) if owner != NONE else NONE
            if n == NONE:
                continue
            if edge.deleted:
                edge.deleted = EDGE_VOID
            else:
                self.names[n].flags |= JN_LIVE

    def run(self):
        c = self.c
        sb = c.sb
        for g in xrange(sb.num_groups):
            first_ino = g * sb.inodes_per_group + 1
            if first_ino > sb.inodes_count:
                break
            rem = sb.inodes_count - first_ino + 1
            span = rem if rem < sb.inodes_per_group else sb.inodes_per_group
            blks = (span + sb.inodes_per_blk - 1) // sb.inodes_per_blk
            if c.gd[g].inode_table and blks > 0:
                jobs_add(self.itables, c.gd[g].inode_table, blks,
                         first_ino, sb.inodes_per_blk, 0xFFFFFFFF)
        jobs_sort(self.itables)
        jobs_sort(c.dir_jobs)
        for ino, s in c.itab.items():
            if (s.state & INO_PRESENT) and (s.mode & 0xF000) == MODE_DIR:
                self.owner_add(ino, s.generation, bool(s.ext_flags & W_FL_ENCRYPT))
        self.collect_log()
        dbg_log("JBD2", "pass J1 complete: commits=%d, logged_blocks=%d, newest_tx=%d" %
                (self.commits, len(self.log), self.newest))
        self.compare_versions()
        dbg_log("JBD2", "pass J2 complete: owners=%d, hist_inodes=%d, names=%d, events=%d, dir_blks=%d, itab_blks=%d, unattributed=%d" %
                (len(self.owners), len(self.hist), len(self.names), len(self.events),
                 self.dir_blocks, self.inode_blocks, c.unattributed_blocks))
        if self.j.end < self.j.len:
            dbg_log("JBD2", "scanning fast-commit region: blocks [%d..%d)" % (self.j.end, self.j.len))
            self.read_fast_commits()
        self.log = []
        if self.want_maps and self.maps:
            self.resolve_maps()
            dbg_log("JBD2", "block maps: files=%d other_blocks=%d rows=%d" % (len(self.maps), len(self.other), len(self.rows)))
        self.other = []
        self.names_by_ino = self._time_index([(((n.child & 0xFFFFFFFF) << 32) | (n.first_tx & 0xFFFFFFFF), i)
                                              for i, n in enumerate(self.names)])
        self.hist_by_ino = self._time_index([(((h.ino & 0xFFFFFFFF) << 32) | (h.first_tx & 0xFFFFFFFF), i)
                                             for i, h in enumerate(self.hist)])
        self.match_live_names()
        return not STOP


# ---------------------------------------------------------------- output

class OutWriter(object):
    def __init__(self, path):
        self.path = path
        self.rows = 0
        self.err = False
        self.fp = None
        self.owns = False
        self.is_stdout = False
        p = fsbytes(path)
        if p in (b"-", "-"):
            self.fp = binary_stdout()
            self.is_stdout = True
        else:
            self.fp = open(p, "wb", 1024 * 1024)
            self.owns = True

    def write(self, data):
        if self.fp is None or self.err:
            return
        if not isinstance(data, bytes):
            data = bytes(data)
        try:
            self.fp.write(data)
        except (IOError, OSError) as e:
            self.err = True
            err_write(b"  [ERR] Writing output failed: %s\n" % str(e).encode("ascii", "replace"))

    def flush(self):
        if self.fp is not None and not self.err:
            try:
                self.fp.flush()
            except (IOError, OSError) as e:
                self.err = True
                err_write(b"  [ERR] Writing output failed: %s\n" % str(e).encode("ascii", "replace"))

    def close(self):
        if self.fp is None:
            return not self.err
        self.flush()
        if self.owns:
            try:
                self.fp.close()
            except (IOError, OSError) as e:
                if not self.err:
                    self.err = True
                    err_write(b"  [ERR] Closing output failed: %s\n" % str(e).encode("ascii", "replace"))
        self.fp = None
        return not self.err


class Options(object):
    def __init__(self):
        self.forensic = True
        self.do_jbd2 = True
        self.full_tables = False
        self.all_xattrs = False
        self.sync_timeout = 0
        self.threads = 1
        self.max_bytes_per_sec = 0
        self.mem_limit = 512 * MIB
        self.fmt = FMT_TSV
        self.catalog_writer = None
        self.events_writer = None
        self.extents_writer = None
        self.catalog_header = False
        self.events_header = False
        self.extents_header = False
        self.legacy = False


def encode_ascii(s):
    if isinstance(s, bytes):
        return s
    return s.encode("ascii")


# lsattr's letters in lsattr's order, without e (extents) and I (hashed directory)
IFLAG_LETTERS = [(0x00000001, b"s"), (0x00000002, b"u"), (0x00000008, b"S"), (0x00010000, b"D"), (0x00000010, b"i"),
                 (0x00000020, b"a"), (0x00000040, b"d"), (0x00000080, b"A"), (0x00000004, b"c"), (0x00000800, b"E"),
                 (0x00004000, b"j"), (0x00008000, b"t"), (0x00020000, b"T"), (0x00800000, b"C"), (0x02000000, b"x"),
                 (0x40000000, b"F"), (0x10000000, b"N"), (0x20000000, b"P"), (0x00100000, b"V"), (0x00000400, b"m")]


def emit_row(c, status, suffix, ino, slot, name=None, name_len=0, xattrs=None):
    w = c.opts.catalog_writer
    if w is None or w.err or c.opts.fmt == FMT_NONE:
        return
    if slot is None:
        slot = InodeSlot()
        xattrs = None
    if not isinstance(status, bytes):
        status = status.encode("ascii")
    if not isinstance(suffix, bytes):
        suffix = suffix.encode("ascii")
    mode = fmt_mode(slot.mode).encode("ascii")
    at, an = decode_time(slot.atime_lo, slot.atime_extra)
    mt, mn = decode_time(slot.mtime_lo, slot.mtime_extra)
    ct, cn = decode_time(slot.ctime_lo, slot.ctime_extra)
    crt, crn = decode_time(slot.crtime_lo, slot.crtime_extra)
    body = (c.opts.fmt == FMT_BODYFILE)
    path = bytearray(c.sdir)
    if name is not None:
        if not path or path[-1] != 0x2F:
            path.append(0x2F)
        if name_len == 0:
            name = b""
        path.extend(sanitize(bytes(name[:name_len]) if name_len else bytes(name), body))
    if body:
        row = bytearray(b"0|")
        row.extend(path)
        row.extend(suffix)
        row.extend(b"|%d|" % ino)
        row.extend(mode)
        row.extend(b"|%d|%d|%d|" % (slot.uid, slot.gid, slot.size))
        row.extend(b"%d|%d|%d|%d\n" % (at, mt, ct, crt))
    else:
        flags = bytearray()
        for bit, letter in IFLAG_LETTERS:
            if slot.iflags & bit:
                flags.extend(letter)
        if not flags:
            flags.extend(b"-")
        row = bytearray()
        row.extend(c.smnt)
        row.extend(b"\t")
        row.extend(status)
        row.extend(b"\t%d\t" % ino)
        row.extend(mode)
        row.extend(b"\t")
        row.extend(flags)
        row.extend(b"\t%d\t%d\t%d\t%d\t" % (slot.uid, slot.gid, slot.links, slot.size))
        row.extend(put_time(at, an).encode("ascii"))
        row.extend(b"\t")
        row.extend(put_time(mt, mn).encode("ascii"))
        row.extend(b"\t")
        row.extend(put_time(ct, cn).encode("ascii"))
        row.extend(b"\t")
        row.extend(put_time(crt, crn).encode("ascii"))
        row.extend(b"\t%d\t" % slot.dtime)
        row.extend(path)
        row.extend(b"\t")
        row.extend(sanitize(slot.symlink or b"", False))
        row.extend(b"\t%d\t%d\t" % (slot.generation, slot.blocks))
        row.extend(xattrs or b"")
        row.extend(b"\n")
    w.write(bytes(row))
    w.rows += 1


def emit_orphan(c, ino, slot, xattrs=None):
    if not (slot.state & INO_ALLOCATED):
        status = b"ORPHAN_DELETED"
        suffix = b" (deleted)"
    elif slot.state & INO_RACED:
        status = b"CREATED_DURING_SCAN"
        suffix = b""
    else:
        status = b"ORPHAN_ACTIVE"
        suffix = b""
    c.orphans += 1
    name = b"OrphanFile-%d" % ino
    emit_row(c, status, suffix, ino, slot, name, len(name), xattrs)


def inode_for_output(c, ino):
    # Returns (slot, xattrs column)
    slot = c.itab.get(ino)
    if slot is not None:
        return slot, xattr_text(c, ino)
    raw = read_raw_inode(c, ino)
    if raw is None:
        return None, xattr_text(c, ino, b"")
    tmp = InodeSlot()
    alloc = bitmap_alloc(c, ino)
    if c.gd[(ino - 1) // c.sb.inodes_per_group].bmp_idx == BMP_BAD:
        alloc = ALLOC_USED if (le16(raw, 0) != 0 and le16(raw, 0x1A) > 0) else 0
    t = XText()
    inode_xattrs(c.sb, raw, c.opts.all_xattrs, t)
    sym_blk = decode_inode(c.sb, raw, alloc, tmp, True)
    if sym_blk:
        data, ok, _g = c.io.read_blocks(sym_blk, 1)
        if ok[0] and b"\x00" not in data[:tmp.size]:
            tmp.symlink = bytes(data[:tmp.size])
    return tmp, xattr_text(c, ino, t.finish())


def emit_edges(c):
    last_dir = None
    for _eset, e in edge_iter(c):
        slot, xattrs = inode_for_output(c, e.child)
        used = bool(slot.state & INO_ALLOCATED) if slot is not None else allocated_now(c, e.child, None)
        if used:
            status = b"ACTIVE_ALLOC_MISMATCH" if (slot is not None and (slot.state & INO_ALLOC_MISMATCH)) else b"ACTIVE"
        else:
            status = b"DELETED_INODE"
        suffix = b""
        if e.deleted:
            status = b"DELETED_SLACK_INODE_IN_USE" if used else b"DELETED_SLACK"
            suffix = b" (deleted)"
            if used:
                slot = None
        if e.parent != last_dir:
            build_live_path(c, e.parent)
            last_dir = e.parent
        emit_row(c, status, suffix, e.child, slot, e.name, e.name_len, xattrs)


def loop_found_state(loop, ident):
    if loop[0] == 0:
        loop[0] = 1
        loop[1] = ident
        return False
    if ident == loop[1]:
        return True
    loop[2] += 1
    if loop[2] == loop[0]:
        loop[1] = ident
        loop[2] = 0
        loop[0] *= 2
    return False


def build_history_path(x, owner_idx):
    c = x.c
    parts = []
    tag = None
    loop = [0, 0, 0]
    owner = owner_idx
    while True:
        o = x.owners[owner]
        if o.ino == EXT4_ROOT_INO:
            break
        s = c.itab.get(o.ino)
        p = c.parents.get(o.ino) if (s and (s.state & INO_ALLOCATED) and s.generation == o.gen) else None
        link = NONE if p is not None else x.name_of_dir(o.ino, o.gen)
        up = NONE
        if p is not None:
            ps = c.itab.get(p[0])
            up = x.owner_find(p[0], ps.generation) if ps else NONE
        elif link != NONE:
            up = x.names[link].dir
        cycle = loop_found_state(loop, owner)
        if cycle:
            parts = []
        if cycle or up == NONE or len(parts) >= MAX_PATH_DEPTH:
            tag = "<%s_DIR_%d_GEN_%08x>" % ("CYCLE" if cycle else "DELETED", o.ino, o.gen)
            break
        if p is not None:
            parts.append((p[1], p[2]))
        else:
            ln = x.names[link]
            parts.append((ln.name, ln.len))
        owner = up
    path_join(c, parts, tag)


def write_events(x):
    c = x.c
    w = c.opts.events_writer
    if w is None:
        return
    n = len(x.events)
    order = list(range(n))
    if x.events_unsorted:
        order.sort(key=lambda i: ((x.events[i].tx & 0xFFFFFFFF) << 32) | i)
    dir_idx = NONE
    dir_live = False
    for i in order:
        if STOP or w.err:
            break
        e = x.events[i]
        name = e.name if e.name != NONE else x.name_of_inode(e.ino, e.tx)
        v = None
        if name == NONE and x.occupant(e.ino, e.tx) is None:
            v = x.live_map.get(e.ino)
        live = x.live_names[v - 1] if (v is not None and v > 0) else None
        s = None
        slen = 0
        if name != NONE:
            jn = x.names[name]
            if dir_idx != jn.dir or dir_live:
                build_history_path(x, jn.dir)
            dir_idx = jn.dir
            dir_live = False
            s = jn.name
            slen = jn.len
        elif live is not None:
            if dir_idx != live.parent or not dir_live:
                build_live_path(c, live.parent)
            dir_idx = live.parent
            dir_live = True
            s = live.name
            slen = live.len
        elif e.ino == EXT4_ROOT_INO:
            build_live_path(c, EXT4_ROOT_INO)
            dir_idx = EXT4_ROOT_INO
            dir_live = True
        t = x.tx_time(e.tx)
        row = bytearray(c.smnt)
        row.extend(b"\t%d\t" % ((e.tx + x.base) & 0xFFFFFFFF))
        row.extend(put_time(t[0], t[1]).encode("ascii"))
        row.extend(b"\t" + EVENT_NAMES[e.kind] + b"\t")
        row.extend(b"%d\t" % e.ino)
        row.extend(fmt_mode(e.mode).encode("ascii"))
        row.extend(b"\t%d\t%d\t" % (e.size, e.dtime))
        if s is not None or e.ino == EXT4_ROOT_INO:
            row.extend(c.sdir)
            if s is not None and (not row or row[-1] != 0x2F):
                row.append(0x2F)
            if s is not None:
                row.extend(sanitize(s[:slen], False))
        else:
            row.extend(b"<inode_%d>" % e.ino)
        row.extend(b"\n")
        w.write(bytes(row))
        x.event_rows += 1


def bitmap_count_job(bc):
    def fn(c, j, data, ok):
        sb = c.sb
        bs = sb.block_size
        ratio = 1 << sb.cluster_bits
        for b in xrange(j.cnt):
            g = j.a + b
            bmp = data[b * bs:(b + 1) * bs]
            for q in bc.get(g, ()):
                _g, first, last, r = q
                if r.in_use < 0:
                    continue
                if not ok[b]:
                    r.in_use = -1
                    continue
                gfirst = group_first_block(sb, g)
                lo = r.phys
                hi = r.phys + r.len
                for k in xrange(first, last + 1):
                    if not bitmap_bit(bmp, k):
                        continue
                    cs = gfirst + (k << sb.cluster_bits)
                    ce = cs + ratio
                    r.in_use += min(ce, hi) - max(cs, lo)
        return True
    return fn


def count_blocks_in_use(c, rows):
    # How many blocks of each run the block bitmaps now give to something else
    sb = c.sb
    bits = min(sb.blocks_per_group >> sb.cluster_bits, sb.block_size * 8)
    if bits == 0:
        return
    queries = []
    for idx, r in enumerate(rows):
        if r.source == SRC_UNRESOLVED or r.len == 0:
            continue
        r.in_use = 0
        first = r.phys - sb.first_data_block
        last = first + r.len - 1
        for g in xrange(first // sb.blocks_per_group, last // sb.blocks_per_group + 1):
            if g >= sb.num_groups:
                r.in_use = -1
                break
            d = c.gd[g]
            if d.flags & EXT4_BG_BLOCK_UNINIT:
                continue
            if d.block_bitmap == 0 or d.block_bitmap >= sb.blocks_count:
                r.in_use = -1
                break
            base = g * sb.blocks_per_group
            st = first - base if first > base else 0
            en = last - base if last - base < sb.blocks_per_group else sb.blocks_per_group - 1
            qe = en >> sb.cluster_bits
            queries.append((g, idx, st >> sb.cluster_bits, qe if qe < bits else bits - 1, r))
    queries.sort(key=lambda q: (q[0], q[1]))
    by_group = {}
    jobs = []
    for g, _idx, first, last, r in queries:
        if g not in by_group:
            by_group[g] = []
            jobs_add(jobs, c.gd[g].block_bitmap, 1, g, 1, c.run_blks)
        by_group[g].append((g, first, last, r))
    sweep_blocks(c, jobs, bitmap_count_job(by_group))


def write_extents(x):
    c = x.c
    w = c.opts.extents_writer
    if w is None or not x.rows:
        return
    rows = list(x.rows)
    rows.sort(key=lambda r: (x.hist[r.hist].ino, x.hist[r.hist].first_tx, r.logical, r.source, r.phys, r.len))
    merged = []
    for r in rows:
        last = merged[-1] if merged else None
        if (last is not None and last.hist == r.hist and last.source == r.source and last.unwritten == r.unwritten and
                last.len > 0 and r.len > 0 and last.logical + last.len == r.logical and
                last.phys + last.len == r.phys and last.len <= 0xFFFFFFFF - r.len):
            last.len += r.len
            continue
        merged.append(MapRow(r.phys, r.hist, r.logical, r.len, r.source, r.unwritten))
    count_blocks_in_use(c, merged)
    hist = None
    skip = False
    status = b""
    name = None
    for r in merged:
        if STOP or w.err:
            break
        if r.hist != hist:
            hist = r.hist
            h = x.hist[hist]
            m = x.maps[h.map]
            now = c.itab.get(h.ino)
            used = allocated_now(c, h.ino, now)
            skip = False
            if used:   # the same file, not deleted after all?
                if now is not None:
                    skip = now.generation == h.slot.generation
                else:
                    raw = read_raw_inode(c, h.ino)
                    skip = raw is not None and le32(raw, 0x64) == h.slot.generation
            status = b"INODE_REUSED" if used else b"DELETED"
            t = x.tx_time(m.tx)
            jn = x.name_of_inode(h.ino, m.tx)
            name = None
            if jn != NONE:
                build_history_path(x, x.names[jn].dir)
                name = x.names[jn].name[:x.names[jn].len]
            if not skip:
                c.map_files += 1
        if skip:
            continue
        row = bytearray(c.smnt)
        row.extend(b"\t%d\t%d\t" % (h.ino, h.slot.generation))
        row.extend(status)
        row.extend(b"\t%d\t" % ((m.tx + x.base) & 0xFFFFFFFF))
        row.extend(put_time(t[0], t[1]).encode("ascii"))
        row.extend(b"\t%d\t%d\t%d\t%d\t%d\t" % (m.size, r.logical, r.phys, r.len, r.unwritten))
        row.extend(MAP_SOURCES[r.source])
        row.extend(b"\t-\t" if r.in_use < 0 else b"\t%d\t" % r.in_use)
        if name is not None:
            row.extend(c.sdir)
            if row[-1] != 0x2F:
                row.append(0x2F)
            row.extend(sanitize(name, False))
        else:
            row.extend(b"<inode_%d>" % h.ino)
        row.extend(b"\n")
        w.write(bytes(row))
        c.map_rows += 1
        if r.source == SRC_UNRESOLVED:
            c.map_unresolved += 1


def check_reserved_inodes(c):
    # Reserved inodes (below s_first_ino) that hold data. The root, the journal, the quota files, the orphan file and,
    # with resize_inode, inode 7 have a use; inode 1 lists bad blocks; the others stay empty.
    sb = c.sb
    last = min(sb.first_ino, 256)
    skip = set([EXT4_ROOT_INO, sb.journal_inum, sb.orphan_file_inum] + list(sb.quota_inum))
    if sb.compat & EXT4_COMPAT_RESIZE_INODE:
        skip.add(7)
    ino = 1
    while ino < last and ino <= sb.inodes_count and not STOP:
        if ino not in skip:
            raw = read_raw_inode(c, ino)
            if raw is not None and (inode_blocks(sb, raw) != 0 or inode_isize(sb, raw) != 0):
                c.reserved_data.append(ino)
        ino += 1


def emit_reserved(c):
    path_join(c, [], "$ReservedInodes")
    for ino in c.reserved_data:
        w = c.opts.catalog_writer
        if STOP or w is None or w.err:
            break
        raw = read_raw_inode(c, ino)
        if raw is None:
            continue
        slot = InodeSlot()
        decode_inode(c.sb, raw, bitmap_alloc(c, ino), slot, True)
        name = b"Inode-%d" % ino
        emit_row(c, b"RESERVED_INODE_DATA", b" (reserved)", ino, slot, name, len(name), None)


def emit_journal_names(x):
    c = x.c
    last_dir = NONE
    for _i, n in enumerate(x.names):
        if STOP or c.opts.catalog_writer.err:
            break
        if n.flags & JN_LIVE:
            continue
        dated = x.tx_time(n.first_tx)
        if (c.live and not (n.flags & JN_GONE) and
                (dated[0] <= 0 or dated[0] > c.list_end[0] or
                 (dated[0] == c.list_end[0] and dated[1] >= c.list_end[1]))):
            continue
        slot = c.itab.get(n.child)
        h = x.occupant(n.child, n.last_tx)
        now, now_xattrs = inode_for_output(c, n.child)
        s = now
        used = bool(now.state & INO_ALLOCATED) if now is not None else allocated_now(c, n.child, None)
        status = b"DELETED_JBD2_RECOVERED"
        suffix = b" (deleted-jbd2)"
        if h is not None:
            if used:
                status = b"DELETED_JBD2_INODE_REUSED"
            elif slot is not None and slot.generation == h.slot.generation:
                slot.state |= INO_NAMED
            s = None if ((n.flags & JN_FAST) and not (n.flags & JN_PENDING)) else h.slot
        elif used:
            born = 0
            if now is not None and (now.state & INO_HAS_CRTIME):
                born, _ns = decode_time(now.crtime_lo, now.crtime_extra)
            tt = x.tx_time(n.last_tx)
            if tt[0] > 0 and born > tt[0] + 1:
                status = b"DELETED_JBD2_INODE_REUSED"
                s = None
            elif (slot.state & INO_SEEN) if slot is not None else (n.child in c.seen):
                status = b"FORMER_NAME_JBD2"
                suffix = b" (former-name-jbd2)"
            else:
                linked = bool(now is not None and now.links > 0)
                status = b"ACTIVE_NAME_FROM_JBD2" if linked else b"UNLINKED_OPEN_JBD2"
                if linked:
                    suffix = b""
                if slot is not None:
                    slot.state |= INO_NAMED
                else:
                    c.seen.add(n.child)
        elif slot is not None:
            slot.state |= INO_NAMED
        else:
            c.seen.add(n.child)
        if n.flags & JN_PENDING:
            status = b"PENDING_FAST_COMMIT"
            suffix = b""
        if n.dir != last_dir:
            build_history_path(x, n.dir)
            last_dir = n.dir
        c.journal_names += 1
        emit_row(c, status, suffix, n.child, s, n.name, n.len, now_xattrs if (s is now and s is not None) else None)


def emit_orphans(c):
    path_join(c, [], "$OrphanFiles")
    for ino in sorted(c.itab.keys()):
        slot = c.itab[ino]
        if ((slot.state & (INO_PRESENT | INO_SEEN | INO_NAMED)) == INO_PRESENT and
                not is_special_inode(c.sb, ino, slot.ext_flags)):
            emit_orphan(c, ino, slot, xattr_text(c, ino))


# ---------------------------------------------------------------- target scan

def _reload_after_replay(c):
    sb = c.sb
    bs = sb.block_size
    blk = 1 if bs == 1024 else 0
    data, ok, _g = c.io.read_blocks(blk, 1)
    if not ok[0]:
        return WEAVILE_EXIT_ERR
    off = 0 if bs == 1024 else 1024
    if len(data) < off + 1024:
        return WEAVILE_EXIT_ERR
    raw = bytes(data[off:off + 1024])
    nsb = parse_super(c.dev, raw)
    if nsb is None:
        return WEAVILE_EXIT_ERR
    if nsb.block_size != bs:
        return WEAVILE_EXIT_ERR
    c.sb = nsb
    c.io.bs = nsb.block_size
    run = min(c.mem_limit // 32, MAX_RUN_BYTES)
    c.run_blks = max(1, run // nsb.block_size)
    if not load_gdt(c):
        return WEAVILE_EXIT_MEM
    return WEAVILE_EXIT_OK


def _print_result(c, rc, journal_events, timing, rows):
    sb = c.sb
    st = c.st
    if sb is not None:
        fs_mb = float(sb.blocks_count * sb.block_size) / MIB if sb.block_size else 0.0
        rd_mb = float(st.bytes_read) / MIB
        uninit = 0 if c.opts.full_tables else c.uninit_groups
        msg = ("=== [weavile] %s (%s) ===\n"
               "  FS: %.1f MiB (%d groups, %d INODE_UNINIT skipped, bs=%d, isize=%d)\n"
               "  Inodes: active=%d, deleted=%d, dirs=%d, alloc_mismatch=%d | live_race_fixed=%d, torn_blks=%d\n"
               "  Entries: edges=%d (slack_carved=%d), orphans=%d, journal_names=%d, emitted=%d\n"
               "  I/O: read=%.2f MiB (%.3f%% of FS) in %d pread() | Peak tracked RAM: %.2f MiB / %.1f MiB cap%s\n"
               "  Timing: %s\n") % (
            c.mnt.decode("utf-8", "replace") if not PY2 else c.mnt,
            c.dev.decode("utf-8", "replace") if not PY2 else c.dev,
            fs_mb, sb.num_groups, uninit, sb.block_size, sb.inode_size,
            c.active, c.deleted, c.dirs, c.alloc_mismatch, c.raced, st.torn_blocks,
            c.edges_count, c.carved, c.orphans, c.journal_names, rows,
            rd_mb, (rd_mb / fs_mb * 100.0) if fs_mb > 0 else 0.0, st.read_calls,
            float(c.mem_peak) / MIB, float(c.mem_limit) / MIB,
            " [BUDGET_CAPPED]" if c.mem_exceeded else "", timing)
        err_write(msg.encode("utf-8"))
        h = sb.history
        err_write(b"  History: created %s, last mounted %s on '%s', last written %s, %d mounts, %.1f GiB written, %d errors\n" %
                  (format_date(h.mkfs_time), format_date(h.mount_time), ascii_escape(h.last_mounted),
                   format_date(h.write_time), h.mount_count, h.kbytes_written / (1024.0 * 1024.0), h.error_count))
        if c.opts.extents_writer is not None and c.jscan is not None:
            err_write(b"  [MAPS] %d deleted files with a block map: %d runs, %d tree blocks not found in the journal\n" %
                      (c.map_files, c.map_rows - c.map_unresolved, c.map_unresolved))
    if c.reserved_data:
        err_write(b"  [WARN] %d reserved inode(s) hold data, listed as RESERVED_INODE_DATA under $ReservedInodes (inode %d%s). "
                  b"Inode 1 lists bad blocks; the others should be empty\n" %
                  (len(c.reserved_data), c.reserved_data[0], b", ..." if len(c.reserved_data) > 1 else b""))
    if rc == WEAVILE_EXIT_MEM:
        err_write(b"  [WARN] The memory cap was reached: this listing is INCOMPLETE. Raise --max-mem-mb.\n")
    if rc == WEAVILE_EXIT_PARTIAL:
        err_write(b"  [WARN] Part of the metadata could not be read or understood: this listing is INCOMPLETE.\n")
    res = {
        "mount": (c.mnt.decode("utf-8", "replace") if not PY2 else c.mnt),
        "device": (c.dev.decode("utf-8", "replace") if not PY2 else c.dev),
        "exit": rc,
        "complete": rc == WEAVILE_EXIT_OK,
        "live": bool(c.live),
        "journal": c.journal,
        "replayed_tx": c.replayed_tx,
        "rows": rows,
        "journal_events": journal_events,
        "unreadable_blocks": st.unreadable_blocks,
        "torn_dir_blocks": st.torn_blocks,
        "bad_dir_trees": st.bad_nodes,
        "lost_groups": c.lost_groups,
        "unattributed_journal_blocks": c.unattributed_blocks,
        "unsettled_dirs": c.unsettled,
        "alloc_mismatch": c.alloc_mismatch,
        "memory_capped": bool(c.mem_exceeded),
        "reserved_data": len(c.reserved_data),
        "block_map_files": c.map_files,
        "block_map_unresolved": c.map_unresolved,
    }
    if sb is not None:
        h = sb.history
        u = bytearray(h.uuid)
        fs = {
            "uuid": "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x" % tuple(u),
            "label": h.label.decode("latin-1"),
            "created": h.mkfs_time,
            "last_mount": h.mount_time,
            "last_write": h.write_time,
            "last_check": h.check_time,
            "mount_count": h.mount_count,
            "last_mounted_on": h.last_mounted.decode("latin-1"),
            "kbytes_written": h.kbytes_written,
            "cleanly_unmounted": bool(h.state & 1),
            "errors_detected": bool(h.state & 2),
            "error_count": h.error_count,
        }
        if h.first_error_time:
            fs["first_error"] = {"time": h.first_error_time, "inode": h.first_error_ino, "block": h.first_error_block,
                                 "function": h.first_error_func.decode("latin-1"), "line": h.first_error_line}
        if h.last_error_time:
            fs["last_error"] = {"time": h.last_error_time, "inode": h.last_error_ino, "block": h.last_error_block,
                                "function": h.last_error_func.decode("latin-1"), "line": h.last_error_line}
        res["filesystem"] = fs
    line = json.dumps(res, separators=(",", ":"), ensure_ascii=True)
    if PY2 and isinstance(line, unicode):  # noqa
        line = line.encode("utf-8")
    elif not PY2 and isinstance(line, str):
        line = line.encode("utf-8")
    err_write(b"WEAVILE_RESULT " + line + b"\n")


def ascii_escape(raw):
    # Raw bytes from the disk: printable ASCII only on stderr
    out = bytearray()
    for ch in bytearray(raw):
        if 0x20 <= ch < 0x7F and ch != 0x5C:
            out.append(ch)
        else:
            out.extend(b"\\x%02x" % ch)
    return bytes(out)


def format_date(t):
    if t == 0:
        return b"never"
    try:
        return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t)).encode("ascii")
    except (ValueError, OverflowError, OSError):
        return b"never"


def scan_target(c, dev, mnt, live, want_dev, opts):
    global STOP
    c.sb = None
    c.io = None
    c.st = IoStats()
    c.st.max_bytes_per_sec = opts.max_bytes_per_sec
    c.mnt = mnt
    c.dev = dev
    c.live = live
    c.opts = opts
    c.gd = []
    c.bitmaps = {}
    c.uninit_groups = c.lost_groups = 0
    c.itab = {}
    c.dir_jobs = []
    c.dir_blocks_left = 0
    c.sym_jobs = []
    c.inline_set = EdgeSet()
    c.recheck_set = EdgeSet()
    c.main_set = EdgeSet()
    c.sets = [c.inline_set, c.recheck_set, c.main_set]
    c.parents = {}
    c.snaps = {}
    c.dir_epoch = {}
    c.active = c.deleted = c.dirs = c.raced = c.unsettled = c.alloc_mismatch = 0
    c.xa_inode = {}
    c.xa_owner = {}
    c.xa_block = {}
    c.edges_count = c.carved = c.orphans = c.journal_names = 0
    c.replayed_tx = c.unattributed_blocks = 0
    c.journal = "not read"
    c.journal_incomplete = False
    c.sdir = b""
    c.smnt = sanitize(mnt, False)
    c.escape_pipe = (opts.fmt == FMT_BODYFILE)
    c.seen = set()
    c.jscan = None
    c.mem_estimate = 0
    c.mem_peak = 0
    c.mem_limit = opts.mem_limit
    c.mem_exceeded = False
    c.map_files = c.map_rows = c.map_unresolved = 0
    c.reserved_data = []
    c.start_wall = now_sec()
    c.list_end = (int(c.start_wall), 0)
    t_start = now_sec()
    t_sync = 0.0
    t_p0 = t_p1 = t_p2 = t_fix = t_jbd2 = t_start
    timing = "aborted"
    rows_before = opts.catalog_writer.rows if opts.catalog_writer else 0
    journal_events = 0
    rc = WEAVILE_EXIT_ERR
    dbg_log("TARGET", b"starting scan: mount=%s device=%s live=%s" % (mnt, dev, b"true" if live else b"false"))
    try:
        try:
            c.io = BlockIo(dev, c.st, opts.max_bytes_per_sec)
        except OSError as e:
            if e.errno in (errno.EACCES, errno.EPERM):
                err_write(b"  [ERR][PERM] Access denied opening %s: %s (must run as root; check SELinux, AppArmor, or systemd DevicePolicy)\n" %
                          (dev, str(e).encode("ascii", "replace")))
                rc = WEAVILE_EXIT_PERM
            else:
                err_write(b"  [ERR] Cannot open %s: %s\n" % (dev, str(e).encode("ascii", "replace")))
                rc = WEAVILE_EXIT_ERR
            t_p0 = t_p1 = t_p2 = t_fix = t_jbd2 = now_sec()
            return _finish_scan(c, rc, journal_events, timing, rows_before, t_start, t_sync, t_p0, t_p1, t_p2, t_fix, t_jbd2)
        if want_dev:
            stf = os.fstat(c.io.fd)
            if not statmod.S_ISBLK(stf.st_mode) or stf.st_rdev != want_dev:
                err_write(b"  [ERR] %s is not the device that is mounted on %s; refusing to list another filesystem\n" %
                          (dev, mnt))
                rc = WEAVILE_EXIT_ERR
                t_p0 = t_p1 = t_p2 = t_fix = t_jbd2 = now_sec()
                return _finish_scan(c, rc, journal_events, timing, rows_before, t_start, t_sync, t_p0, t_p1, t_p2, t_fix, t_jbd2)
        raw, err = c.io._raw_pread(1024, 1024)
        if len(raw) != 1024 or err:
            if err in (errno.EACCES, errno.EPERM):
                err_write(b"  [ERR][PERM] Access denied opening %s: %s\n" % (dev, os.strerror(err).encode("ascii", "replace")))
                rc = WEAVILE_EXIT_PERM
            else:
                err_write(b"  [ERR] %s is not a valid ext2/3/4 filesystem (superblock unreadable: %s)\n" %
                          (dev, (os.strerror(err) if err else "too short").encode("ascii", "replace")))
                rc = WEAVILE_EXIT_ERR
            t_p0 = t_p1 = t_p2 = t_fix = t_jbd2 = now_sec()
            return _finish_scan(c, rc, journal_events, timing, rows_before, t_start, t_sync, t_p0, t_p1, t_p2, t_fix, t_jbd2)
        sb = parse_super(dev, bytes(raw))
        if sb is None:
            rc = WEAVILE_EXIT_ERR
            t_p0 = t_p1 = t_p2 = t_fix = t_jbd2 = now_sec()
            return _finish_scan(c, rc, journal_events, timing, rows_before, t_start, t_sync, t_p0, t_p1, t_p2, t_fix, t_jbd2)
        c.sb = sb
        c.io.bs = sb.block_size
        dbg_log("PASS0", "superblock: bs=%d isize=%d dsize=%d blocks=%d inodes=%d groups=%d ipg=%d journal_ino=%d csum=%s 64bit=%s meta_bg=%s" %
                (sb.block_size, sb.inode_size, sb.desc_size, sb.blocks_count, sb.inodes_count,
                 sb.num_groups, sb.inodes_per_group, sb.journal_inum,
                 "yes" if sb.has_csum else "no",
                 "yes" if (sb.incompat & EXT4_INCOMPAT_64BIT) else "no",
                 "yes" if (sb.incompat & EXT4_INCOMPAT_META_BG) else "no"))
        run = min(c.mem_limit // 32, MAX_RUN_BYTES)
        c.run_blks = max(1, run // sb.block_size)
        if not load_gdt(c):
            rc = WEAVILE_EXIT_MEM
            if c.io is not None:
                c.io.close()
                c.io = None
            t_p0 = t_p1 = t_p2 = t_fix = t_jbd2 = now_sec()
            timing = ("total=%.4fs (syncfs=0.0000s, p0=0.0000s, p1=0.0000s, p2=0.0000s, live=0.0000s, jbd2=0.0000s, out=0.0000s)" %
                      (now_sec() - t_start))
            res_rc = _finish_scan(c, rc, journal_events, timing, rows_before, t_start, t_sync, t_p0, t_p1, t_p2, t_fix, t_jbd2)
            err_write(b"  [ERR][MEM] The memory cap is too small to even start on %s\n" % dev)
            return res_rc
        dbg_log("PASS0", "GDT loaded: groups=%d uninit=%d lost=%d | run=%d blks" %
                (sb.num_groups, c.uninit_groups, c.lost_groups, c.run_blks))
        c.dir_blocks_left = sb.blocks_count
        # journal open / replay
        dirty = (not live) and bool(sb.incompat & EXT4_INCOMPAT_RECOVER)
        have_journal = False
        j = None
        if opts.do_jbd2 or dirty:
            j, problem = journal_open(c)
            have_journal = (problem is None)
            c.journal = problem if problem else "clean"
            if have_journal:
                dbg_log("PASS0", "journal opened (buffered): total=%d len=%d ring=[%d..%d) fc=%d blks seq=%d start=%d csum=%s wide=%s" %
                        (j.total, j.len, j.first, j.end, j.len - j.end, j.seq, j.start,
                         "v3" if j.v3 else ("v2" if j.v2 else "none"), "yes" if j.wide else "no"))
            else:
                dbg_log("PASS0", "journal unavailable: %s" % c.journal)
            if dirty and have_journal and j.start != 0:
                dbg_log("PASS0", "offline dirty journal detected; replaying in memory from block %d (seq %d)" % (j.start, j.seq))
                journal_replay(c, j)
                c.journal = "replayed"
                dbg_log("PASS0", "in-memory replay complete: replayed_tx=%d overlay_blocks=%d" %
                        (c.replayed_tx, len(c.io.newer)))
                err_write(b"  [WARN] %s was not cleanly unmounted: replayed %d journal transaction(s) in memory (the device is not modified)\n" %
                          (dev, c.replayed_tx))
                if c.io.newer:
                    r2 = _reload_after_replay(c)
                    if r2 != WEAVILE_EXIT_OK:
                        rc = r2
                        t_p0 = t_p1 = t_p2 = t_fix = t_jbd2 = now_sec()
                        return _finish_scan(c, rc, journal_events, timing, rows_before, t_start, t_sync, t_p0, t_p1, t_p2, t_fix, t_jbd2)
                if j.end < j.len:
                    fc = j.block(j.end)
                    if fc is not None and le16(fc, 0) == EXT4_FC_TAG_HEAD and le32(fc, 8) == ((j.seq + c.replayed_tx) & 0xFFFFFFFF):
                        err_write(b"  [WARN] The journal also has fast commits, which are not replayed: their files are listed as PENDING_FAST_COMMIT\n")
                        c.journal_incomplete = True
            elif dirty:
                err_write(b"  [WARN] %s was not cleanly unmounted and its journal is %s: recent changes are missing\n" %
                          (dev, c.journal.encode("ascii", "replace")))
                if not have_journal:
                    c.journal_incomplete = True
            elif live and have_journal:
                c.journal = "live"
        # pass 0 timing
        t_p0 = now_sec()
        dbg_log("PASS1", "loading bitmaps and sweeping inode tables (%s, full_tables=%s)" %
                ("forensic" if opts.forensic else "active-only", "true" if opts.full_tables else "false"))
        load_bitmaps(c)
        scan_inode_tables(c)
        check_reserved_inodes(c)
        t_p1 = now_sec()
        dbg_log("PASS1", "done in %.4fs: active=%d deleted=%d dirs=%d dir_jobs=%d" %
                (t_p1 - t_p0, c.active, c.deleted, c.dirs, len(c.dir_jobs)))
        dbg_log("PASS2", "sweeping %d LBA-sorted directory block jobs" % len(c.dir_jobs))
        scan_directories(c)
        t_p2 = now_sec()
        dbg_log("PASS2", "done in %.4fs: raw_edges=%d slack_carved=%d torn_blks=%d" %
                (t_p2 - t_p1, sum(len(s.edges) for s in c.sets), sum(s.carved for s in c.sets), c.st.torn_blocks))
        if live:
            settle_live(c, t_p2 - t_p1)
        follow_unlisted(c)
        le_time = now_sec()
        c.list_end = (int(le_time), int((le_time - int(le_time)) * 1e9))
        mark_named_inodes(c)
        c.carved = sum(s.carved for s in c.sets)
        if live:
            verify_orphans(c)
            t_fix = now_sec()
            dbg_log("PASS2.5", "live consistency done in %.4fs: raced=%d unsettled=%d parents=%d" %
                    (t_fix - t_p2, c.raced, c.unsettled, len(c.parents)))
        else:
            dbg_log("PASS2.5", "named inodes marked: edges=%d parents=%d" % (c.edges_count, len(c.parents)))
        drop_redundant_slack(c)
        load_xattr_blocks(c)
        # JBD2 history
        if opts.do_jbd2 and have_journal and not STOP:
            if c.mem_exceeded:
                c.journal = "skipped: over the memory cap"
                dbg_log("JBD2", "skipped: memory cap already exceeded")
            elif j is not None:
                dbg_log("JBD2", "starting journal analysis (emit_events=%s)" %
                        ("true" if opts.events_writer else "false"))
                x = JScan(c, j, bool(opts.events_writer))
                x.want_maps = opts.extents_writer is not None
                if not x.run():
                    c.journal_incomplete = True
                c.escape_pipe = False
                if not STOP and opts.events_writer is not None:
                    write_events(x)
                    dbg_log("JBD2", "wrote %d chronological journal event rows" % x.event_rows)
                if not STOP and opts.extents_writer is not None:
                    write_extents(x)
                    dbg_log("JBD2", "wrote %d block map rows for %d deleted files" % (c.map_rows, c.map_files))
                c.escape_pipe = (opts.fmt == FMT_BODYFILE)
                c.jscan = x
        if j is not None and j.damaged:
            c.journal_incomplete = True
        t_jbd2 = now_sec()
        # emit rows
        if opts.catalog_writer is not None and opts.fmt != FMT_NONE:
            dbg_log("PASS3", "reconstructing paths and streaming %s catalog" %
                    ("bodyfile" if opts.fmt == FMT_BODYFILE else "tsv"))
            root_slot, root_xattrs = inode_for_output(c, EXT4_ROOT_INO)
            build_live_path(c, EXT4_ROOT_INO)
            emit_row(c, b"ACTIVE", b"", EXT4_ROOT_INO, root_slot, None, 0, root_xattrs)
            emit_edges(c)
            if c.jscan is not None and c.jscan.names:
                emit_journal_names(c.jscan)
            emit_orphans(c)
            emit_reserved(c)
            opts.catalog_writer.flush()
            dbg_log("PASS3", "catalog flushed: emitted=%d journal_names=%d orphans=%d" %
                    (opts.catalog_writer.rows - rows_before, c.journal_names, c.orphans))
        journal_events = c.jscan.event_rows if c.jscan is not None else 0
        if STOP:
            rc = WEAVILE_EXIT_INTR
        elif c.mem_exceeded:
            rc = WEAVILE_EXIT_MEM
        elif (c.st.unreadable_blocks or c.st.torn_blocks or c.st.bad_nodes or
              c.lost_groups or c.journal_incomplete):
            rc = WEAVILE_EXIT_PARTIAL
        else:
            rc = WEAVILE_EXIT_OK
        if any(w is not None and w.err for w in (opts.catalog_writer, opts.events_writer, opts.extents_writer)):
            rc = WEAVILE_EXIT_ERR
        timing = ("total=%.4fs (syncfs=%.4fs, p0=%.4fs, p1=%.4fs, p2=%.4fs, live=%.4fs, jbd2=%.4fs, out=%.4fs)" %
                  (now_sec() - t_start, t_sync, t_p0 - t_start - t_sync, t_p1 - t_p0, t_p2 - t_p1,
                   t_fix - t_p2 if t_fix else 0.0, t_jbd2 - (t_fix if t_fix else t_p2), now_sec() - t_jbd2))
        return _finish_scan(c, rc, journal_events, timing, rows_before, t_start, t_sync, t_p0, t_p1, t_p2, t_fix, t_jbd2)
    finally:
        if c.io is not None:
            c.io.close()


def _finish_scan(c, rc, journal_events, timing, rows_before, t_start, t_sync, t_p0, t_p1, t_p2, t_fix, t_jbd2):
    rows = (c.opts.catalog_writer.rows - rows_before) if c.opts.catalog_writer else 0
    if c.opts.catalog_writer is not None:
        c.opts.catalog_writer.flush()
    if c.sb is None:
        # still emit a result line for open/superblock errors
        st = c.st
        if st.unreadable_blocks:
            rc = WEAVILE_EXIT_PARTIAL
        res = {
            "mount": (c.mnt.decode("utf-8", "replace") if not PY2 else c.mnt),
            "device": (c.dev.decode("utf-8", "replace") if not PY2 else c.dev),
            "exit": rc, "complete": rc == WEAVILE_EXIT_OK, "live": bool(c.live),
            "journal": c.journal, "replayed_tx": c.replayed_tx, "rows": rows,
            "journal_events": journal_events, "unreadable_blocks": st.unreadable_blocks,
            "torn_dir_blocks": st.torn_blocks, "bad_dir_trees": st.bad_nodes,
            "lost_groups": c.lost_groups, "unattributed_journal_blocks": c.unattributed_blocks,
            "unsettled_dirs": c.unsettled, "alloc_mismatch": c.alloc_mismatch, "memory_capped": bool(c.mem_exceeded),
            "reserved_data": 0, "block_map_files": 0, "block_map_unresolved": 0,
        }
        line = json.dumps(res, separators=(",", ":"), ensure_ascii=True)
        if PY2 and isinstance(line, unicode):  # noqa
            line = line.encode("utf-8")
        elif not PY2 and isinstance(line, str):
            line = line.encode("utf-8")
        err_write(b"WEAVILE_RESULT " + line + b"\n")
        return rc
    _print_result(c, rc, journal_events, timing, rows)
    return rc


# ---------------------------------------------------------------- mount discovery

def _major(dev):
    return os.major(dev) if hasattr(os, "major") else ((dev >> 8) & 0xFFF)


def _minor(dev):
    if hasattr(os, "minor"):
        return os.minor(dev)
    return (dev & 0xFF) | ((dev >> 12) & 0xFFF00)


def _makedev(maj, mi):
    if hasattr(os, "makedev"):
        return os.makedev(maj, mi)
    return ((maj & 0xFFF) << 8) | (mi & 0xFF) | ((mi & ~0xFF) << 12) | ((maj & ~0xFFF) << 32)


def unescape_mount_path(s):
    b = bytearray(s)
    out = bytearray()
    i = 0
    n = len(b)
    while i < n:
        if (b[i] == 0x5C and i + 4 <= n and
                0x30 <= b[i + 1] <= 0x33 and
                0x30 <= b[i + 2] <= 0x37 and
                0x30 <= b[i + 3] <= 0x37):
            v = ((b[i + 1] - 0x30) << 6) | ((b[i + 2] - 0x30) << 3) | (b[i + 3] - 0x30)
            out.append(v)
            i += 4
        else:
            out.append(b[i])
            i += 1
    return bytes(out)


def is_block_dev(path, devno):
    try:
        st = os.stat(path)
    except OSError:
        return False
    return statmod.S_ISBLK(st.st_mode) and st.st_rdev == devno


def device_path(source, devno):
    if is_block_dev(source, devno):
        return source
    maj, mi = _major(devno), _minor(devno)
    p = b"/dev/block/%d:%d" % (maj, mi)
    if is_block_dev(p, devno):
        return p
    p = b"/sys/dev/block/%d:%d/uevent" % (maj, mi)
    try:
        with open(p, "rb") as f:
            for line in f:
                if line.startswith(b"DEVNAME="):
                    nm = line[8:].strip()
                    q = b"/dev/" + nm
                    if is_block_dev(q, devno):
                        return q
    except (IOError, OSError):
        pass
    return source


def discover_mounts():
    mounts = []
    try:
        f = open(b"/proc/self/mountinfo", "rb")
    except (IOError, OSError):
        return mounts
    try:
        for line in f:
            line = line.rstrip(b"\n")
            if b" - " not in line:
                continue
            left, right = line.split(b" - ", 1)
            fld = left.split()
            if len(fld) < 6 or fld[3] != b"/":
                continue
            t = fld[2].split(b":")
            if len(t) != 2:
                continue
            try:
                maj, mi = int(t[0]), int(t[1])
            except ValueError:
                continue
            r = right.split()
            if len(r) < 3 or r[0] not in (b"ext2", b"ext3", b"ext4"):
                continue
            mnt = unescape_mount_path(fld[4])
            src = unescape_mount_path(r[1])
            opts = r[2]
            rw = opts.startswith(b"rw") and (len(opts) == 2 or opts[2:3] == b",")
            devno = _makedev(maj, mi)
            mounts.append((devno, mnt, device_path(src, devno), rw))
    finally:
        f.close()
    return mounts


# ---------------------------------------------------------------- is the device mounted elsewhere?
# A filesystem mounted in this mount namespace or another must be read as a live one, and its journal never replayed over it.
# /proc/self/mountinfo only shows this namespace, so the kernel is asked: /sys/fs/ext4 lists every mounted ext2/3/4 filesystem,
# sysfs the holders of every device, and a mounted device refuses exclusive opens.

def kdev_mounted(name, depth=0):
    if os.path.exists(b"/sys/fs/ext4/" + name):
        return True
    try:
        holders = [h for h in os.listdir(b"/sys/class/block/" + name + b"/holders") if not h.startswith(b".")]
    except OSError:
        holders = []
    if holders:
        return depth < 8 and any(kdev_mounted(h, depth + 1) for h in holders)
    try:
        fd = os.open(b"/dev/" + name, os.O_RDONLY | os.O_EXCL | getattr(os, "O_NONBLOCK", 0))
    except OSError as e:
        return e.errno == errno.EBUSY
    os.close(fd)
    return False


def device_mounted(st):
    if statmod.S_ISBLK(st.st_mode):
        try:
            target = os.readlink(b"/sys/dev/block/%d:%d" % (_major(st.st_rdev), _minor(st.st_rdev)))
        except OSError:
            return False
        return kdev_mounted(target.rsplit(b"/", 1)[-1])
    if not statmod.S_ISREG(st.st_mode):
        return False
    try:
        names = sorted(n for n in os.listdir(b"/sys/block") if n.startswith(b"loop"))
    except OSError:
        return False
    for n in names:
        try:
            with open(b"/sys/block/" + n + b"/loop/backing_file", "rb") as f:
                back = f.readline().rstrip(b"\n")
            bst = os.stat(back)
        except (IOError, OSError):
            continue
        if bst.st_dev == st.st_dev and bst.st_ino == st.st_ino and kdev_mounted(n):
            return True
    return False


# ---------------------------------------------------------------- output headers

def write_headers(opts):
    if opts.fmt == FMT_TSV and not opts.catalog_header and opts.catalog_writer is not None:
        opts.catalog_writer.write(
            b"mount\tstatus\tinode\tmode\tflags\tuid\tgid\tlinks\tsize\tatime\tmtime\tctime\tcrtime\tdtime\tpath\tsymlink_target"
            b"\tgeneration\tblocks\txattrs\n")
        opts.catalog_header = True
    if not opts.events_header and opts.events_writer is not None:
        opts.events_writer.write(
            b"mount\ttx_seq\tcommit_ts\tevent\tinode\tmode\tsize\tdtime\tpath\n")
        opts.events_header = True
    if not opts.extents_header and opts.extents_writer is not None:
        opts.extents_writer.write(
            b"mount\tinode\tgeneration\tstatus\ttx_seq\tcommit_ts\tsize\tlogical_block\tphysical_block\tblocks\tunwritten"
            b"\tsource\tblocks_in_use\tpath\n")
        opts.extents_header = True


# ---------------------------------------------------------------- CLI

def usage(prog):
    msg = (
        "weavile - Host-Safe 1-Shot Live Linux Ext2/3/4 Forensic Triage Tool (Python port)\n\n"
        "Usage:\n"
        "  %s --all [options]                 Auto-discover & scan ALL mounted ext2/3/4 filesystems\n"
        "  %s --mount <path> [options]        Scan specific live mount point\n"
        "  %s --device <dev/img> [options]    Scan raw block device or image directly\n"
        "  %s [options] <image>               Legacy positional image mode\n\n"
        "Host-Safety Options:\n"
        "  --max-mem-mb N                     Hard RAM cap in MiB (default: min(512, 25%% MemAvailable, 50%% cgroup limit))\n"
        "  --max-mbps N                       Throttle disk read bandwidth in MiB/s (default: 0=unlimited)\n"
        "  --sync                             Call sync first. Writes the host's dirty data\n"
        "  --sync-timeout N                   Like --sync, waiting N seconds at most\n"
        "  --no-sync                          Do not call sync (the default)\n"
        "  --no-nice                          Do not lower CPU priority (default: nice 19)\n"
        "Scan Options:\n"
        "  --active-only                      Bitmap-guided live inventory only (skip deleted/JBD2)\n"
        "  --no-jbd2                          Do not mine the journal for deleted names\n"
        "  --full-tables                      Also read inode table areas marked unused\n"
        "  --xattrs                           List every extended attribute (default: security.capability only)\n"
        "  --threads N                        Accepted for CLI compatibility (1-16, default: 1)\n"
        "  --format tsv|bodyfile|none         Catalog output format (default: tsv)\n"
        "  -o <file|->                        Catalog output file or '-' for stdout (default: stdout)\n"
        "  --events-out <file>                Write the chronological JBD2 journal event log to a file\n"
        "  --extents-out <file>               Write where deleted files' data was, from the journal (block maps)\n"
        "  --debug                            Print live step-by-step triage progress to stderr\n\n"
        "Exit codes: 0 complete, 1 error, 2 memory cap reached, 3 access denied, 4 interrupted, 5 incomplete (unreadable metadata)\n"
    ) % (prog, prog, prog, prog)
    err_write(msg.encode("utf-8"))


def parse_num(s, maxv):
    if not isinstance(s, bytes):
        s = s.encode("ascii", "replace")
    if not s or not all(0x30 <= c <= 0x39 for c in bytearray(s)):
        err_write(b"[ERR] Invalid number: %s\n" % s)
        return None
    v = int(s)
    if v < 0 or v > maxv:
        err_write(b"[ERR] Invalid number: %s\n" % s)
        return None
    return v


def apply_host_safety(be_nice):
    try:
        fd = os.open(b"/proc/self/oom_score_adj", os.O_WRONLY)
        try:
            os.write(fd, b"1000\n")
        finally:
            os.close(fd)
    except OSError:
        pass
    if be_nice:
        try:
            os.nice(19)
        except OSError:
            pass


def detect_mem_limit(requested_mb):
    if requested_mb > 0:
        return requested_mb * MIB
    avail_kb = 0
    try:
        f = open(b"/proc/meminfo", "rb")
        try:
            for line in f:
                m = re.match(b"MemAvailable:\\s+(\\d+)", line)
                if m:
                    avail_kb = int(m.group(1))
                    break
                if avail_kb == 0:
                    m2 = re.match(b"MemFree:\\s+(\\d+)", line)
                    if m2:
                        avail_kb = int(m2.group(1))
        finally:
            f.close()
    except (IOError, OSError):
        pass
    cap = 512 * MIB
    cg = 0

    def _read_cg_file(path, cur_best):
        try:
            with open(path, "rb") as f:
                raw = f.read().strip()
            if raw != b"max":
                val = int(raw)
                if 0 < val < (1 << 50) and (cur_best == 0 or val < cur_best):
                    return val
        except (IOError, OSError, ValueError):
            pass
        return cur_best

    def _walk_cg(root, rel, fname, cur_best):
        if not rel or not rel.startswith(b"/") or b".." in rel:
            rel = b"/"
        sub = rel.rstrip(b"/") or b"/"
        while True:
            p = (root + b"/" + fname) if sub == b"/" else (root + sub + b"/" + fname)
            cur_best = _read_cg_file(p, cur_best)
            if sub == b"/":
                break
            idx = sub.rfind(b"/")
            sub = b"/" if idx <= 0 else sub[:idx]
        return cur_best

    saw_v2 = False
    saw_v1 = False
    try:
        with open(b"/proc/self/cgroup", "rb") as f:
            for line in f:
                parts = line.strip().split(b":", 2)
                if len(parts) != 3:
                    continue
                hid, ctrls, rel = parts
                if hid == b"0" and ctrls == b"":
                    cg = _walk_cg(b"/sys/fs/cgroup", rel, b"memory.max", cg)
                    saw_v2 = True
                elif b"memory" in ctrls.split(b","):
                    cg = _walk_cg(b"/sys/fs/cgroup/memory", rel, b"memory.limit_in_bytes", cg)
                    saw_v1 = True
    except (IOError, OSError):
        pass
    if not saw_v2:
        cg = _read_cg_file(b"/sys/fs/cgroup/memory.max", cg)
    if not saw_v1:
        cg = _read_cg_file(b"/sys/fs/cgroup/memory/memory.limit_in_bytes", cg)
    if avail_kb > 0 and avail_kb * 1024 // 4 < cap:
        cap = avail_kb * 1024 // 4
    if cg > 0 and cg // 2 < cap:
        cap = cg // 2
    return max(cap, 16 * MIB)


def safe_open_output(path):
    p = fsbytes(path)
    try:
        return OutWriter(path)
    except (IOError, OSError) as e:
        err_write(b"[ERR] Cannot create %s: %s\n" % (p, str(e).encode("ascii", "replace")))
        return None


def _worse(a, b):
    rank = [0, 4, 5, 3, 6, 1]
    return b if rank[b] > rank[a] else a


def scan_ext4(img_path, forensic=True, coalesce_kb=64, out_path=None, fmt="bodyfile",
              do_jbd2=False, events_out=None, max_mem_mb=512):
    """Backwards-compatible single-image entry point used by the reference scripts."""
    opts = Options()
    opts.legacy = True
    opts.forensic = forensic
    opts.do_jbd2 = do_jbd2
    opts.fmt = {"bodyfile": FMT_BODYFILE, "tsv": FMT_TSV, "none": FMT_NONE}.get(fmt, FMT_BODYFILE)
    opts.mem_limit = max_mem_mb * MIB
    if opts.fmt != FMT_NONE:
        opts.catalog_writer = OutWriter(out_path if out_path is not None else "-")
    if events_out is not None:
        opts.events_writer = OutWriter(events_out)
    write_headers(opts)
    c = Context()
    dev = fsbytes(img_path)
    rc = scan_target(c, dev, b"/", False, 0, opts)
    if opts.catalog_writer is not None:
        opts.catalog_writer.close()
    if opts.events_writer is not None:
        opts.events_writer.close()
    return {
        "returncode": rc,
        "total": 0.0,
        "read_mb": float(c.st.bytes_read) / MIB,
        "reads": c.st.read_calls,
        "emitted": opts.catalog_writer.rows if opts.catalog_writer else 0,
        "active": c.active,
        "deleted": c.deleted,
        "carved": c.carved,
    }


def main(argv=None):
    global STOP, DEBUG, START_SEC
    STOP = False
    DEBUG = False
    START_SEC = time.time()
    if argv is None:
        argv = sys.argv
    prog = argv[0] if argv else "weavile_scan.py"
    sig = signal.signal
    try:
        sig(signal.SIGINT, _on_signal)
        sig(signal.SIGTERM, _on_signal)
        if hasattr(signal, "SIGHUP"):
            sig(signal.SIGHUP, _on_signal)
    except (AttributeError, ValueError, OSError):
        pass
    opts = Options()
    all_mounts = False
    mount_path = None
    dev_path = None
    positional = None
    events_path = None
    extents_path = None
    out_path = b"-"
    mem_mb = 0
    be_nice = True
    sync_timeout = 0
    fmt_set = False
    legacy = True
    # First determine if this is C-style or legacy CLI
    raw_args = [fsbytes(a) for a in argv[1:]]
    for a in raw_args:
        if a in (b"--device", b"--mount", b"--all", b"--format", b"--events-out", b"--extents-out",
                 b"--no-jbd2", b"--full-tables", b"--xattrs", b"--sync", b"--no-sync", b"--debug"):
            legacy = False
            break
    opts.legacy = legacy
    i = 0
    while i < len(raw_args):
        a = raw_args[i]
        arg = raw_args[i + 1] if i + 1 < len(raw_args) else None
        if a == b"--mount":
            if arg is None:
                usage(prog)
                return WEAVILE_EXIT_ERR
            mount_path = arg
            i += 1
        elif a == b"--device":
            if arg is None:
                usage(prog)
                return WEAVILE_EXIT_ERR
            dev_path = arg
            i += 1
        elif a == b"-o" or a == b"--output":
            if arg is None:
                usage(prog)
                return WEAVILE_EXIT_ERR
            out_path = arg
            i += 1
        elif a == b"--events-out":
            if arg is None:
                usage(prog)
                return WEAVILE_EXIT_ERR
            events_path = arg
            i += 1
        elif a == b"--extents-out":
            if arg is None:
                usage(prog)
                return WEAVILE_EXIT_ERR
            extents_path = arg
            i += 1
        elif a == b"--max-mem-mb":
            if arg is None:
                usage(prog)
                return WEAVILE_EXIT_ERR
            v = parse_num(arg, 1 << 24)
            if v is None:
                usage(prog)
                return WEAVILE_EXIT_ERR
            mem_mb = v
            i += 1
        elif a == b"--max-mbps":
            if arg is None:
                usage(prog)
                return WEAVILE_EXIT_ERR
            v = parse_num(arg, 1 << 24)
            if v is None:
                usage(prog)
                return WEAVILE_EXIT_ERR
            opts.max_bytes_per_sec = v * MIB
            i += 1
        elif a == b"--sync-timeout":
            if arg is None:
                usage(prog)
                return WEAVILE_EXIT_ERR
            v = parse_num(arg, 86400)
            if v is None:
                usage(prog)
                return WEAVILE_EXIT_ERR
            sync_timeout = v
            i += 1
        elif a == b"--threads":
            if arg is None:
                usage(prog)
                return WEAVILE_EXIT_ERR
            v = parse_num(arg, (1 << 31) - 1)
            if v is None:
                usage(prog)
                return WEAVILE_EXIT_ERR
            opts.threads = max(1, min(16, v))
            i += 1
        elif a == b"--format":
            if arg is None:
                usage(prog)
                return WEAVILE_EXIT_ERR
            if arg == b"tsv":
                opts.fmt = FMT_TSV
            elif arg == b"bodyfile":
                opts.fmt = FMT_BODYFILE
            elif arg == b"none":
                opts.fmt = FMT_NONE
            else:
                err_write(b"[ERR] Unknown format: %s\n" % arg)
                usage(prog)
                return WEAVILE_EXIT_ERR
            fmt_set = True
            i += 1
        elif a == b"--coalesce-kb":
            if arg is None:
                usage(prog)
                return WEAVILE_EXIT_ERR
            i += 1
        elif a == b"--all":
            all_mounts = True
        elif a == b"--active-only":
            opts.forensic = False
            opts.do_jbd2 = False
        elif a == b"--no-jbd2":
            opts.do_jbd2 = False
        elif a == b"--jbd2":
            opts.do_jbd2 = True
        elif a == b"--full-tables":
            opts.full_tables = True
        elif a == b"--xattrs":
            opts.all_xattrs = True
        elif a == b"--sync":
            if sync_timeout <= 0:
                sync_timeout = 3
        elif a == b"--no-sync":
            sync_timeout = 0
        elif a == b"--no-nice":
            be_nice = False
        elif a == b"--debug":
            DEBUG = True
        elif a.startswith(b"-"):
            usage(prog)
            return WEAVILE_EXIT_ERR
        else:
            if positional is not None:
                usage(prog)
                return WEAVILE_EXIT_ERR
            positional = a
        i += 1
    if legacy:
        if positional is None:
            if not all_mounts and not mount_path and not dev_path:
                usage(prog)
                return WEAVILE_EXIT_ERR
        else:
            if dev_path is None and mount_path is None:
                dev_path = positional
        if not fmt_set:
            opts.fmt = FMT_BODYFILE
        if b"--jbd2" in raw_args:
            opts.do_jbd2 = True
        elif opts.forensic:
            opts.do_jbd2 = False
    else:
        if positional is not None:
            usage(prog)
            return WEAVILE_EXIT_ERR
    if not all_mounts and mount_path is None and dev_path is None:
        usage(prog)
        return WEAVILE_EXIT_ERR
    if not opts.forensic and events_path is not None:
        err_write(b"[ERR] --events-out needs the journal, which --active-only skips\n")
        return WEAVILE_EXIT_ERR
    if extents_path is not None and (not opts.forensic or not opts.do_jbd2):
        err_write(b"[ERR] --extents-out needs the journal, which --active-only and --no-jbd2 skip\n")
        return WEAVILE_EXIT_ERR
    to_stdout = ((opts.fmt != FMT_NONE and out_path == b"-") + (events_path == b"-") + (extents_path == b"-"))
    if to_stdout > 1:
        err_write(b"[ERR] Cannot write more than one of the catalog (-o), --events-out and --extents-out to stdout\n")
        return WEAVILE_EXIT_ERR
    opts.sync_timeout = sync_timeout
    opts.mem_limit = detect_mem_limit(mem_mb)
    dbg_log("INIT", "weavile (python) starting (pid=%d, mode=%s, forensic=%s, jbd2=%s, full_tables=%s, fmt=%s, mem_cap=%.1f MiB)" %
            (os.getpid(), "device" if dev_path else ("mount" if mount_path else "all"),
             "true" if opts.forensic else "false", "true" if opts.do_jbd2 else "false",
             "true" if opts.full_tables else "false",
             "tsv" if opts.fmt == FMT_TSV else ("bodyfile" if opts.fmt == FMT_BODYFILE else "none"),
             float(opts.mem_limit) / MIB))
    apply_host_safety(be_nice)
    if opts.fmt != FMT_NONE:
        w = safe_open_output(out_path)
        if w is None:
            return WEAVILE_EXIT_ERR
        opts.catalog_writer = w
    if events_path is not None:
        w = safe_open_output(events_path)
        if w is None:
            if opts.catalog_writer:
                opts.catalog_writer.close()
            return WEAVILE_EXIT_ERR
        opts.events_writer = w
    if extents_path is not None:
        w = safe_open_output(extents_path)
        if w is None:
            for o in (opts.catalog_writer, opts.events_writer):
                if o is not None:
                    o.close()
            return WEAVILE_EXIT_ERR
        opts.extents_writer = w
    write_headers(opts)
    rc = WEAVILE_EXIT_OK
    mounts = discover_mounts()
    dbg_log("DISCOVER", "found %d mounted ext2/3/4 filesystem(s) in /proc/self/mountinfo" % len(mounts))
    if DEBUG:
        for idx, m in enumerate(mounts):
            dbg_log("DISCOVER", b"  [%d] mount=%s dev=%s (%d:%d) %s" %
                    (idx, m[1], m[2], _major(m[0]), _minor(m[0]), b"rw" if m[3] else b"ro"))
    if dev_path is not None:
        live = False
        try:
            st = os.stat(dev_path)
            if statmod.S_ISBLK(st.st_mode):
                for _devno, _mnt, _dev, rw in mounts:
                    if _devno == st.st_rdev and rw:
                        live = True
            if not live and device_mounted(st):
                err_write(b"  [WARN] %s is mounted (read-only here, in another mount namespace, or through a loop or device-mapper "
                          b"device): it is read as a live filesystem and its journal is not replayed\n" % dev_path)
                live = True
        except OSError:
            pass
        if live:
            opts.sync_timeout = 0
        if opts.sync_timeout > 0:
            _do_sync(mount_path if mount_path else b"/", opts.sync_timeout)
        c = Context()
        rc = scan_target(c, dev_path, mount_path if mount_path else b"/", live, 0, opts)
    elif mount_path is not None:
        real = os.path.realpath(mount_path)
        found = None
        for m in mounts:
            if m[1] == real:
                found = m
        if found is None:
            err_write(b"[ERR] Mount point '%s' not found among mounted ext2/3/4 filesystems.\n" % mount_path)
            rc = WEAVILE_EXIT_ERR
        else:
            if opts.sync_timeout > 0:
                _do_sync(found[1], opts.sync_timeout)
            c = Context()
            rc = scan_target(c, found[2], found[1], found[3], found[0], opts)
    elif all_mounts:
        if not mounts:
            err_write(b"[ERR] No mounted ext2/3/4 filesystems discovered in /proc/self/mountinfo\n")
            rc = WEAVILE_EXIT_ERR
        else:
            seen_devno = set()
            for m in mounts:
                if STOP:
                    break
                if m[0] in seen_devno:
                    continue
                seen_devno.add(m[0])
                if opts.sync_timeout > 0:
                    _do_sync(m[1], opts.sync_timeout)
                c = Context()
                rc = _worse(rc, scan_target(c, m[2], m[1], m[3], m[0], opts))
    ok = True
    if opts.catalog_writer is not None:
        ok = opts.catalog_writer.close() and ok
    if opts.events_writer is not None:
        ok = opts.events_writer.close() and ok
    if opts.extents_writer is not None:
        ok = opts.extents_writer.close() and ok
    return rc if ok else WEAVILE_EXIT_ERR


def _do_sync(mnt, timeout):
    # Portable best effort: Python 2.7 has no syncfs(); do not hang the host.
    try:
        if hasattr(os, "sync"):
            os.sync()
    except OSError:
        pass


if __name__ == "__main__":
    sys.exit(main())



