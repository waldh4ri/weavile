"""Parameterized ext2/ext3/ext4 filesystem feature compatibility matrix (ASan/UBSan + musl-static)."""

from __future__ import annotations

import os
from pathlib import Path
import pytest

from conftest import assert_clean_run, mounted_ext_image, parse_tsv, run_cmd

FS_CASES = [
    ("ext2_1k_128b",     ["mkfs.ext2", "-q", "-F", "-b", "1024", "-I", "128"], 64),
    ("ext2_4k_256b",     ["mkfs.ext2", "-q", "-F", "-b", "4096", "-I", "256"], 128),
    ("ext3_legacy_ind",  ["mkfs.ext3", "-q", "-F", "-b", "4096", "-I", "256"], 128),
    ("ext4_no_ext_32b",  ["mkfs.ext4", "-q", "-F", "-b", "4096", "-I", "128", "-O", "^extent,^64bit,^flex_bg,^metadata_csum"], 128),
    ("ext4_1k_bs",       ["mkfs.ext4", "-q", "-F", "-b", "1024"], 64),
    ("ext4_2k_bs",       ["mkfs.ext4", "-q", "-F", "-b", "2048"], 128),
    ("ext4_4k_modern",   ["mkfs.ext4", "-q", "-F", "-b", "4096"], 128),
    ("ext4_inline_data", ["mkfs.ext4", "-q", "-F", "-b", "4096", "-O", "inline_data"], 128),
    ("ext4_bigalloc",    ["mkfs.ext4", "-q", "-F", "-b", "4096", "-O", "bigalloc", "-C", "16384"], 256),
    ("ext4_no_journal",  ["mkfs.ext4", "-q", "-F", "-b", "4096", "-O", "^has_journal"], 128),
    ("ext4_htree_5k",    ["mkfs.ext4", "-q", "-F", "-b", "4096"], 256),
]


@pytest.mark.fast
@pytest.mark.parametrize("name,mkfs_cmd,size_mb", FS_CASES, ids=[c[0] for c in FS_CASES])
def test_ext_feature_variant(built_binaries, tmp_path: Path, name: str, mkfs_cmd: list[str], size_mb: int):
    with mounted_ext_image(name, size_mb=size_mb, mkfs_cmd=mkfs_cmd) as (_img, mnt, _dev):
        (mnt / "dirA" / "sub1").mkdir(parents=True)
        (mnt / "dirB").mkdir()

        nfiles = 5000 if name == "ext4_htree_5k" else 120
        for i in range(nfiles):
            target = (mnt / "dirA" / "sub1" / f"f_{i:04d}.txt") if name == "ext4_htree_5k" else (
                mnt / ("dirA/sub1" if i % 2 == 0 else "dirB") / f"f_{i:04d}.txt"
            )
            target.write_bytes(b"test")
        os.symlink("/bin/sh", mnt / "dirB" / "my_link")
        run_cmd(["sync"])

        for i in range(20):
            target = (mnt / "dirA" / "sub1" / f"f_{i:04d}.txt") if name == "ext4_htree_5k" else (
                mnt / ("dirA/sub1" if i % 2 == 0 else "dirB") / f"f_{i:04d}.txt"
            )
            target.unlink()

        expected_active = 3 + (nfiles - 20) + 1  # 3 dirs + remaining files + symlink

        out_tsv = tmp_path / f"{name}.tsv"
        events_tsv = tmp_path / f"{name}_events.tsv"

        # Verify ASan + UBSan clean execution
        p_asan = run_cmd([
            str(built_binaries["asan"]), "--mount", str(mnt),
            "-o", str(out_tsv), "--events-out", str(events_tsv),
        ])
        assert_clean_run(p_asan)

        _hdr, rows = parse_tsv(out_tsv)
        active = [r for r in rows if r["status"] == "ACTIVE" and f"{mnt}/dir" in r["path"]]
        assert len(active) == expected_active
        assert any(r["path"].endswith("/my_link") and r["symlink_target"] == "/bin/sh" for r in active)

        if events_tsv.exists() and events_tsv.stat().st_size > 0:
            parse_tsv(events_tsv)

        # Verify musl static binary parity
        p_stat = run_cmd([str(built_binaries["static"]), "--mount", str(mnt), "-o", "/dev/null"])
        assert_clean_run(p_stat)
