"""Block maps of deleted files (--extents-out), the superblock's history, and reserved inodes that hold data.

- A deleted file's block map is rebuilt from the copies of its inode and of its extent or indirect blocks that the journal
  still holds; reading the listed blocks gives back the file's content while nothing has overwritten them.
- Extent blocks are taken only when their checksum names the file (inode, generation); a corrupted copy is not used.
- blocks_in_use counts the listed blocks that the block bitmaps now give to something else.
- WEAVILE_RESULT carries the superblock's history: creation, mounts, writes, and the first and last errors.
- Reserved inodes (below s_first_ino) that hold data are listed as RESERVED_INODE_DATA.

Every scenario runs the C binary (ASan) and the Python port, whose outputs must be identical.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import sys
from collections import defaultdict
from pathlib import Path

import pytest

from conftest import REPO_ROOT, assert_clean_run, mounted_ext_image, parse_tsv, run_cmd

PY_SCRIPT = REPO_ROOT / "python" / "weavile_scan.py"
HEADER = ["mount", "inode", "generation", "status", "tx_seq", "commit_ts", "size", "logical_block", "physical_block",
          "blocks", "unwritten", "source", "blocks_in_use", "path"]

pytestmark = pytest.mark.skipif(not shutil.which("debugfs") or not shutil.which("mkfs.ext4"), reason="needs e2fsprogs")


def scan_both(built_binaries, tmp_path: Path, img: Path, *args: str, expect: int = 0):
    """C (ASan) and Python: identical catalog, block maps and WEAVILE_RESULT. Returns (map rows, result, stderr)."""
    outs = []
    for name, cmd in (("c", [str(built_binaries["asan"])]), ("py", [sys.executable, str(PY_SCRIPT)])):
        out = tmp_path / f"{img.name}.{name}.tsv"
        maps = tmp_path / f"{img.name}.{name}.extents.tsv"
        p = run_cmd(cmd + ["--device", str(img), "-o", str(out), "--extents-out", str(maps), *args], check=False, timeout=300)
        assert_clean_run(p, allow_nonzero=True)
        assert p.returncode == expect, f"{name}: exit {p.returncode}\n{p.stderr}"
        result = json.loads(re.search(r"^WEAVILE_RESULT (\{.*\})$", p.stderr, re.M).group(1))
        outs.append((out, maps, result, p.stderr))
    (c_out, c_maps, c_res, c_err), (py_out, py_maps, py_res, _) = outs
    assert sorted(c_out.read_text().splitlines()) == sorted(py_out.read_text().splitlines()), "C and Python catalogs differ"
    assert c_maps.read_text() == py_maps.read_text(), "C and Python block maps differ"
    assert c_res == py_res, "C and Python WEAVILE_RESULT differ"
    hdr, rows = parse_tsv(c_maps)
    assert hdr == HEADER
    return rows, c_res, c_err


def write_files(mnt: Path):
    """Files of several shapes; returns {name: sha256} of their content."""
    truth = {}
    d = mnt / "evidence"
    d.mkdir()
    for name, size in (("small.bin", 5000), ("medium.bin", 300_000), ("big.bin", 3_000_000)):
        data = os.urandom(size)
        (d / name).write_bytes(data)
        truth[name] = hashlib.sha256(data).hexdigest()
    # 40 separate 4 KiB pieces, written one at a time: 40 extents, more than the inode's 4, so a depth-1 tree on ext4
    frag = bytearray(39 * 65536 + 4096)
    with open(d / "fragmented.bin", "wb") as f:
        for i in range(40):
            piece = os.urandom(4096)
            frag[i * 65536:i * 65536 + 4096] = piece
            f.seek(i * 65536)
            f.write(piece)
            f.flush()
            os.fsync(f.fileno())
    truth["fragmented.bin"] = hashlib.sha256(bytes(frag)).hexdigest()
    run_cmd(["sync"])
    return truth


def recover(img: Path, rows, block_size: int):
    """Reads the listed blocks back, as an examiner would: {name: sha256 of the rebuilt content}."""
    files = defaultdict(list)
    for r in rows:
        files[r["path"]].append(r)
    out = {}
    with open(img, "rb") as f:
        for path, rs in files.items():
            size = int(rs[0]["size"])
            data = bytearray(size)
            for r in rs:
                if r["source"] == "unresolved" or r["unwritten"] == "1":
                    continue
                f.seek(int(r["physical_block"]) * block_size)
                chunk = f.read(int(r["blocks"]) * block_size)
                off = int(r["logical_block"]) * block_size
                if off < size:
                    data[off:off + len(chunk)] = chunk[:size - off]
            out[path.rsplit("/", 1)[-1]] = hashlib.sha256(bytes(data[:size])).hexdigest()
    return out


@pytest.mark.fast
@pytest.mark.parametrize("variant,mkfs,tree_source", [
    ("ext4", ["mkfs.ext4", "-q", "-F", "-b", "4096"], "extent_block"),
    ("ext4_nocsum", ["mkfs.ext4", "-q", "-F", "-b", "4096", "-O", "^metadata_csum"], "extent_block_nocsum"),
    ("ext3", ["mkfs.ext3", "-q", "-F", "-b", "4096"], "indirect_block"),
])
def test_deleted_files_are_recovered_from_their_journaled_block_maps(built_binaries, tmp_path: Path, variant, mkfs, tree_source):
    with mounted_ext_image(f"maps_{variant}", size_mb=128, mkfs_cmd=mkfs) as (img, mnt, _dev):
        truth = write_files(mnt)
        for name in truth:
            (mnt / "evidence" / name).unlink()
        run_cmd(["sync"])
        run_cmd(["umount", str(mnt)])
        rows, result, err = scan_both(built_binaries, tmp_path, img)
        assert recover(img, rows, 4096) == truth
    assert result["block_map_files"] == len(truth)
    assert result["block_map_unresolved"] == 0
    assert "[MAPS] 4 deleted files with a block map" in err
    assert {r["status"] for r in rows} == {"DELETED"}
    assert {r["path"] for r in rows} == {f"/evidence/{n}" for n in truth}
    frag = [r for r in rows if r["path"].endswith("fragmented.bin")]
    assert len(frag) == 40 and tree_source in {r["source"] for r in frag}
    assert all(r["blocks_in_use"] == "0" for r in rows)


@pytest.mark.fast
def test_reused_blocks_are_counted_and_live_files_are_not_listed(built_binaries, tmp_path: Path):
    with mounted_ext_image("maps_reuse", size_mb=16) as (img, mnt, _dev):
        (mnt / "keep.bin").write_bytes(os.urandom(200_000))
        (mnt / "gone.bin").write_bytes(os.urandom(2_000_000))
        run_cmd(["sync"])
        (mnt / "gone.bin").unlink()
        run_cmd(["sync"])
        # fill the filesystem so that the freed blocks are given to a new file
        with open(mnt / "filler.bin", "wb") as f:
            try:
                while True:
                    f.write(b"\xAA" * (1 << 20))
            except OSError:
                pass
        run_cmd(["sync"])
        run_cmd(["umount", str(mnt)])
        rows, result, _err = scan_both(built_binaries, tmp_path, img)
    paths = {r["path"] for r in rows}
    assert "/gone.bin" in paths
    assert "/keep.bin" not in paths and "/filler.bin" not in paths
    gone = [r for r in rows if r["path"] == "/gone.bin"]
    assert sum(int(r["blocks_in_use"]) for r in gone) > 0


@pytest.mark.fast
def test_damaged_extent_block_copies_are_not_trusted(built_binaries, tmp_path: Path):
    """The fragmented file's extent leaf is damaged first in every journal copy, then also on the disk. A freed extent
    block keeps its content on the disk, and its checksum names the file: it is used when the journal copies do not
    verify. When neither verifies, the leaf is listed as unresolved instead of being trusted."""
    bs = 4096
    with mounted_ext_image("maps_corrupt", size_mb=64) as (img, mnt, _dev):
        truth = write_files(mnt)
        ex = run_cmd(["debugfs", "-R", "ex /evidence/fragmented.bin", str(img)]).stdout
        m = re.search(r"^\s*0/\s*1\s+\d+/\s*\d+\s+\d+\s*-\s*\d+\s+(\d+)", ex, re.M)
        assert m, ex
        leaf = int(m.group(1))
        for name in truth:
            (mnt / "evidence" / name).unlink()
        run_cmd(["sync"])
        run_cmd(["umount", str(mnt)])
        rows, _result, _err = scan_both(built_binaries, tmp_path, img)
        assert {r["source"] for r in rows if r["path"].endswith("fragmented.bin")} == {"extent_block"}

        def flip(blk):   # one byte of the first extent's physical address
            with open(img, "r+b") as f:
                f.seek(blk * bs + 12 + 8)
                b = f.read(1)
                f.seek(blk * bs + 12 + 8)
                f.write(bytes([b[0] ^ 0xFF]))

        with open(img, "rb") as f:
            f.seek(leaf * bs)
            first = f.read(24)[12:24]
            copies = []
            for jb in (int(b) for b in run_cmd(["debugfs", "-R", "blocks <8>", str(img)]).stdout.split()):
                f.seek(jb * bs)
                blk = f.read(24)
                if blk[:2] == b"\x0a\xf3" and blk[12:24] == first:
                    copies.append(jb)
        assert copies
        for jb in copies:
            flip(jb)
        rows, result, _err = scan_both(built_binaries, tmp_path, img)
        frag = [r for r in rows if r["path"].endswith("fragmented.bin")]
        assert {r["source"] for r in frag} == {"extent_block_disk"} and len(frag) == 40
        assert recover(img, rows, bs) == truth
        assert result["block_map_unresolved"] == 0

        flip(leaf)
        rows, result, _err = scan_both(built_binaries, tmp_path, img)
    frag = [r for r in rows if r["path"].endswith("fragmented.bin")]
    assert [(r["source"], r["physical_block"], r["blocks"], r["blocks_in_use"]) for r in frag] == \
        [("unresolved", str(leaf), "0", "-")]
    assert result["block_map_unresolved"] == 1
    assert result["block_map_files"] == len(truth)


@pytest.mark.fast
def test_extents_out_needs_the_journal(built_binaries, tmp_path: Path):
    img = tmp_path / "small.img"
    run_cmd(["mkfs.ext4", "-q", "-F", str(img), "8M"])
    for cmd in ([str(built_binaries["static"])], [sys.executable, str(PY_SCRIPT)]):
        for bad in (["--active-only"], ["--no-jbd2"], ["-o", "-", "--extents-out", "-"],
                    ["--format", "none", "--events-out", "-", "--extents-out", "-"]):
            args = bad if "--extents-out" in bad else bad + ["--extents-out", str(tmp_path / "x.tsv")]
            p = run_cmd(cmd + ["--device", str(img), *args], check=False)
            assert p.returncode == 1, (cmd, bad, p.stderr)
            assert "--extents-out" in p.stderr
        p = run_cmd(cmd + ["--device", str(img), "--format", "none", "--extents-out", "-"], check=False)
        assert_clean_run(p)
        assert p.stdout == "\t".join(HEADER) + "\n"


@pytest.mark.fast
def test_filesystem_history_is_reported(built_binaries, tmp_path: Path):
    img = tmp_path / "history.img"
    run_cmd(["mkfs.ext4", "-q", "-F", "-L", "evidence\u00e9", str(img), "16M"])
    for cmd in ("ssv mtime 20240102030405", "ssv mnt_count 42", "ssv last_mounted /srv/data",
                "ssv error_count 7", "ssv first_error_time 20230101000000", "ssv first_error_ino 12",
                "ssv first_error_block 1234", "ssv first_error_func ext4_find_entry", "ssv first_error_line 1600",
                "ssv last_error_time 20240601120000", "ssv last_error_ino 13", "ssv last_error_func ext4_lookup",
                "ssv last_error_line 1800", "ssv state 3"):
        p = run_cmd(["debugfs", "-w", "-R", cmd, str(img)])
        assert "Usage" not in p.stderr and "invalid" not in p.stderr.lower(), (cmd, p.stderr)
    uuid = re.search(r"UUID:\s+(\S+)", run_cmd(["dumpe2fs", "-h", str(img)]).stdout).group(1)
    _rows, result, err = scan_both(built_binaries, tmp_path, img)
    fs = result["filesystem"]
    assert fs["uuid"] == uuid
    assert fs["label"].encode("latin-1") == "evidence\u00e9".encode("utf-8")
    assert fs["last_mount"] == 1704164645
    assert fs["mount_count"] == 42 and fs["last_mounted_on"] == "/srv/data"
    assert fs["cleanly_unmounted"] is True and fs["errors_detected"] is True and fs["error_count"] == 7
    assert fs["first_error"] == {"time": 1672531200, "inode": 12, "block": 1234, "function": "ext4_find_entry", "line": 1600}
    assert fs["last_error"]["function"] == "ext4_lookup" and fs["last_error"]["inode"] == 13
    assert fs["created"] > 0 and fs["kbytes_written"] > 0
    assert "History: created" in err and "on '/srv/data'" in err and "42 mounts" in err


@pytest.mark.fast
def test_reserved_inodes_holding_data_are_listed(built_binaries, tmp_path: Path):
    img = tmp_path / "reserved.img"
    run_cmd(["mkfs.ext4", "-q", "-F", str(img), "16M"])
    _rows, result, err = scan_both(built_binaries, tmp_path, img)
    assert result["reserved_data"] == 0 and "RESERVED_INODE_DATA" not in err   # a fresh filesystem: resize inode skipped
    for cmd in ("sif <9> mode 0100600", "sif <9> size 8192", "sif <9> blocks 16", "sif <10> size 1"):
        run_cmd(["debugfs", "-w", "-R", cmd, str(img)])
    _rows, result, err = scan_both(built_binaries, tmp_path, img)
    assert result["reserved_data"] == 2
    assert "2 reserved inode(s) hold data" in err
    _hdr, catalog = parse_tsv(tmp_path / f"{img.name}.c.tsv")
    reserved = {r["path"]: r for r in catalog if r["status"] == "RESERVED_INODE_DATA"}
    assert set(reserved) == {"/$ReservedInodes/Inode-9", "/$ReservedInodes/Inode-10"}
    assert reserved["/$ReservedInodes/Inode-9"]["size"] == "8192"
    assert reserved["/$ReservedInodes/Inode-9"]["mode"] == "-rw-------"


@pytest.mark.fast
def test_bad_blocks_inode_is_reported(built_binaries, tmp_path: Path):
    img = tmp_path / "badblocks.img"
    bb = tmp_path / "bb.txt"
    bb.write_text("5000\n5001\n")
    run_cmd(["mkfs.ext4", "-q", "-F", "-b", "1024", "-l", str(bb), str(img), "16M"])
    _rows, result, _err = scan_both(built_binaries, tmp_path, img)
    _hdr, catalog = parse_tsv(tmp_path / f"{img.name}.c.tsv")
    assert [r["path"] for r in catalog if r["status"] == "RESERVED_INODE_DATA"] == ["/$ReservedInodes/Inode-1"]
    assert result["reserved_data"] == 1


@pytest.mark.fuzz
@pytest.mark.parametrize("variant,mkfs", [("ext4", ["mkfs.ext4", "-q", "-F", "-b", "1024"]),
                                          ("ext3", ["mkfs.ext3", "-q", "-F", "-b", "1024"])])
def test_block_map_resolution_survives_mutations(built_binaries, tmp_path: Path, variant, mkfs):
    """120 deterministic corruptions of the journal, of the freed tree blocks and of the inode table, under ASan+UBSan,
    on an image whose deleted files need extent or indirect blocks to be resolved."""
    import random
    import struct

    with mounted_ext_image(f"maps_fuzz_{variant}", size_mb=16, mkfs_cmd=mkfs) as (img, mnt, _dev):
        for n in range(3):
            with open(mnt / f"frag{n}", "wb") as f:
                for i in range(30):
                    f.seek(i * 8192)
                    f.write(os.urandom(1024))
                    f.flush()
                    os.fsync(f.fileno())
        (mnt / "big").write_bytes(os.urandom(600_000))
        run_cmd(["sync"])
        for name in ("frag0", "frag1", "frag2", "big"):
            (mnt / name).unlink()
        run_cmd(["sync"])
        run_cmd(["umount", str(mnt)])
        seed = img.read_bytes()
        journal = [int(b) for b in run_cmd(["debugfs", "-R", "blocks <8>", str(img)]).stdout.split()]
        itable = int(re.search(r"Inode table at (\d+)", run_cmd(["dumpe2fs", str(img)]).stdout).group(1))
        bs = 1024
        tree = [b for b in range(len(seed) // bs) if seed[b * bs:b * bs + 2] == b"\x0a\xf3"]
        targets = journal + tree + [itable + k for k in range(16)]

        p = run_cmd([str(built_binaries["asan"]), "--device", str(img), "-o", "/dev/null",
                     "--extents-out", str(tmp_path / "seed.tsv")])
        _hdr, rows = parse_tsv(tmp_path / "seed.tsv")
        assert {"extent_block": "ext4", "indirect_block": "ext3"}.keys() & {r["source"] for r in rows}, rows

        rng = random.Random(20261220)
        mutated = tmp_path / "mutated.img"
        for case in range(120):
            buf = bytearray(seed)
            for _ in range(rng.randint(1, 24)):
                blk = rng.choice(targets)
                pos = blk * bs + rng.randrange(0, bs - 4)
                val = rng.choice([0, 0xFFFFFFFF, 0x7FFFFFFF, 0xF30A, rng.getrandbits(32), blk, blk + 1])
                struct.pack_into("<I", buf, pos, val & 0xFFFFFFFF)
            mutated.write_bytes(buf)
            p = run_cmd([str(built_binaries["asan"]), "--device", str(mutated), "--max-mem-mb", "64", "-o", "/dev/null",
                         "--extents-out", str(tmp_path / "maps.tsv")], check=False, timeout=20)
            assert_clean_run(p, allow_nonzero=True)
            assert p.returncode in (0, 1, 2, 5), (case, p.returncode, p.stderr[-2000:])
