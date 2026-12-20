#!/usr/bin/env python3
"""
bench_dissect.py - Benchmark Fox-IT's dissect.extfs (recursive tree walk) vs ext4_fastscan.py
on the exact same raw ext4 image, tracking wall-clock time, read() call count, and bytes read.
"""

from __future__ import annotations

import io
import os
import sys
import time
from collections import deque

from dissect.extfs import ExtFS


class CountingFile(io.RawIOBase):
    def __init__(self, path: str) -> None:
        self._f = open(path, "rb")
        self.bytes_read = 0
        self.read_calls = 0

    def readable(self) -> bool:
        return True

    def seekable(self) -> bool:
        return True

    def seek(self, offset: int, whence: int = io.SEEK_SET) -> int:
        return self._f.seek(offset, whence)

    def tell(self) -> int:
        return self._f.tell()

    def read(self, size: int = -1) -> bytes:
        data = self._f.read(size)
        self.bytes_read += len(data)
        self.read_calls += 1
        return data

    def readinto(self, b) -> int:
        n = self._f.readinto(b)
        if n:
            self.bytes_read += n
            self.read_calls += 1
        return n or 0

    def close(self) -> None:
        self._f.close()
        super().close()


def run_dissect_walk(img_path: str, out_path: str | None = None) -> None:
    t0 = time.perf_counter()
    cf = CountingFile(img_path)
    fs = ExtFS(cf)

    count = 0
    lines = []
    fh = open(out_path, "w", encoding="utf-8", buffering=1024 * 1024) if out_path else None
    try:
        queue = deque([(fs.root, "")])
        while queue:
            node, prefix = queue.popleft()
            for child in node.iterdir():
                name = child.filename
                if name in (".", ".."):
                    continue
                full = f"{prefix}/{name}"
                try:
                    raw = child.inode
                    ino = child.inum
                    mode = raw.i_mode
                    size = child.size
                    uid = raw.i_uid | (raw.i_uid_high << 16)
                    gid = raw.i_gid | (raw.i_gid_high << 16)
                    at = child.atime_ns // 1_000_000_000
                    mt = child.mtime_ns // 1_000_000_000
                    ct = child.ctime_ns // 1_000_000_000
                    cr = (child.crtime_ns // 1_000_000_000) if child.crtime_ns else 0
                    count += 1
                    if fh:
                        lines.append(f"0|{full}|{ino}|{mode:o}|{uid}|{gid}|{size}|{at}|{mt}|{ct}|{cr}\n")
                        if len(lines) >= 16384:
                            fh.writelines(lines)
                            lines.clear()
                    if (mode & 0xF000) == 0x4000:
                        queue.append((child, full))
                except Exception:
                    continue
        if fh and lines:
            fh.writelines(lines)
    finally:
        if fh:
            fh.close()
        cf.close()

    dt = time.perf_counter() - t0
    print(
        f"=== dissect.extfs (recursive walk) summary ===\n"
        f"Entries: {count} | I/O: read={cf.bytes_read / (1024*1024):.2f} MiB in {cf.read_calls} reads\n"
        f"Timing: total={dt:.4f}s",
        file=sys.stderr,
    )


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: bench_dissect.py <ext4_image> [out_bodyfile]", file=sys.stderr)
        sys.exit(1)
    run_dissect_walk(sys.argv[1], sys.argv[2] if len(sys.argv) > 2 else None)
