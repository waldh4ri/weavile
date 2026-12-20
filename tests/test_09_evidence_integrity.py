"""Evidence integrity regression tests: nothing may be lost, invented or credited to the wrong file without a warning."""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import time
from collections import Counter
from pathlib import Path
from typing import Dict, List, Tuple

import pytest

from conftest import assert_clean_run, mounted_ext_image, parse_tsv, require_root, run_cmd

MKFS = ["mkfs.ext4", "-q", "-F", "-b", "4096"]


def scan(binary: Path, tmp_path: Path, *args, expect: int = 0, events: bool = False):
    """Run Weavile; returns (rows, event rows, parsed WEAVILE_RESULT record)."""
    out, events_out = tmp_path / "scan.tsv", tmp_path / "scan.events.tsv"
    cmd = [str(binary), *map(str, args), "-o", str(out)] + (["--events-out", str(events_out)] if events else [])
    p = run_cmd(cmd, check=False, timeout=120)
    assert_clean_run(p, allow_nonzero=True)
    assert p.returncode == expect, f"rc={p.returncode}, expected {expect}:\n{p.stderr}"
    result = json.loads(re.search(r"^WEAVILE_RESULT (\{.*\})$", p.stderr, re.M).group(1))
    assert result["exit"] == expect and result["complete"] == (expect == 0)
    rows = parse_tsv(out)[1]
    assert result["rows"] == len(rows)
    return rows, parse_tsv(events_out)[1] if events else [], result


def live_paths(rows: List[Dict[str, str]]) -> set:
    return {r["path"] for r in rows if r["status"] == "ACTIVE"}


def find_paths(mnt: Path) -> set:
    return set(run_cmd(["find", str(mnt), "-xdev"]).stdout.splitlines())


def offline(paths: set, mnt: Path) -> set:
    """The same paths as Weavile prints them for an image (mount point '/')."""
    return {p[len(str(mnt)):] or "/" for p in paths}


def sync_fs(mnt: Path) -> None:
    run_cmd(["sync", "-f", str(mnt)])


def debugfs(img: Path, request: str) -> str:
    return run_cmd(["debugfs", "-R", request, str(img)], check=False).stdout


def inode_offset(img: Path, path: str) -> int:
    m = re.search(r"located at block (\d+), offset (0x[0-9a-f]+)", debugfs(img, f"imap {path}"))
    return int(m.group(1)) * 4096 + int(m.group(2), 16)


# ---------------------------------------------------------------- nothing gets lost


@pytest.mark.fast
def test_meta_bg_layout_is_complete(built_binaries, tmp_path: Path):
    """F1: with meta_bg the group descriptors are spread over the disk. Large online resizes enable it by themselves."""
    with mounted_ext_image("meta_bg", size_mb=40 * 1024, mkfs_cmd=MKFS + ["-O", "meta_bg,^resize_inode"]) as (_img, mnt, _dev):
        for i in range(300):
            (mnt / f"d{i}").mkdir()
            for j in range(5):
                (mnt / f"d{i}" / f"f{j}").touch()
        sync_fs(mnt)
        rows, _, _ = scan(built_binaries["asan"], tmp_path, "--mount", mnt)
        assert live_paths(rows) == find_paths(mnt)


@pytest.mark.fast
@pytest.mark.parametrize("extra", [[], ["-O", "^metadata_csum"], ["-O", "^64bit,^metadata_csum", "-J", "size=8"]], ids=["default", "nocsum", "32bit"])
def test_unreplayed_journal_matches_kernel_replay(built_binaries, tmp_path: Path, extra: List[str]):
    """F3: a snapshot of a live filesystem keeps its newest metadata only in the journal."""
    with mounted_ext_image("dirty", size_mb=256, mkfs_cmd=MKFS + extra) as (img, mnt, _dev):
        run_cmd(["mount", "-o", "remount,commit=300", str(mnt)])
        (mnt / "base").mkdir()
        (mnt / "old").mkdir()
        for i in range(50):
            (mnt / "old" / f"gone{i}").touch()
        sync_fs(mnt)
        for i in range(50):
            (mnt / "old" / f"gone{i}").unlink()
        for i in range(300):
            with open(mnt / "base" / f"n{i}", "wb") as f:
                f.write(b"x")
                if i % 50 == 49:
                    f.flush()
                    os.fsync(f.fileno())
        (mnt / "base" / "uncommitted").touch()
        # fsync() commits the journal; the loop device's own cache still has to reach the image file
        snap = tmp_path / "snap.img"
        shutil.copyfile(img, snap)
    before = hashlib.sha256(snap.read_bytes()).digest()
    rows, _, result = scan(built_binaries["asan"], tmp_path, "--device", snap)
    assert result["journal"] == "replayed" and result["replayed_tx"] > 0
    assert hashlib.sha256(snap.read_bytes()).digest() == before, "the evidence was modified"
    replayed = tmp_path / "replayed"
    replayed.mkdir()
    run_cmd(["mount", "-o", "loop", str(snap), str(replayed)])
    try:
        truth = offline(find_paths(replayed), replayed)
    finally:
        run_cmd(["umount", str(replayed)])
    assert len(truth) > 250
    assert live_paths(rows) == truth


@contextlib.contextmanager
def bad_block_device(img: Path, block: int):
    """The image as a block device with one unreadable 4 KiB block."""
    if not shutil.which("dmsetup"):
        pytest.skip("dmsetup not available")
    loop = run_cmd(["losetup", "-f", "--show", str(img)]).stdout.strip()
    name = f"weavile_bad_{os.getpid()}"
    total, s = img.stat().st_size // 512, block * 8
    table = f"0 {s} linear {loop} 0\n{s} 8 error\n{s + 8} {total - s - 8} linear {loop} {s + 8}\n"
    try:
        p = subprocess.run(["dmsetup", "create", name, "--noudevsync"], input=table, text=True, capture_output=True)
        if p.returncode != 0:
            pytest.skip(f"device-mapper error target unavailable: {p.stderr.strip()}")
        run_cmd(["dmsetup", "mknodes", name])
        yield f"/dev/mapper/{name}"
    finally:
        run_cmd(["dmsetup", "remove", "--retry", name], check=False)
        run_cmd(["losetup", "-d", loop], check=False)


@pytest.mark.fast
def test_unreadable_blocks_are_reported_and_contained(built_binaries, tmp_path: Path):
    """F2: one bad block used to drop whole 4 MiB runs, or turn every live file into a deleted one, with exit code 0."""
    with mounted_ext_image("eio", size_mb=512) as (img, mnt, _dev):
        for i in range(20):
            (mnt / f"d{i}").mkdir()
            for j in range(150):
                (mnt / f"d{i}" / f"f{j}").touch()
        sync_fs(mnt)
        truth = offline(find_paths(mnt), mnt)
        run_cmd(["umount", str(mnt)])
        layout = run_cmd(["dumpe2fs", str(img)]).stdout
        itable = int(re.search(r"Inode table at (\d+)", layout).group(1)) + 20
        bitmap = int(re.search(r"Inode bitmap at (\d+)", layout).group(1))
        directory = int(debugfs(img, "blocks /d5").split()[0])
        jblock = int(debugfs(img, "blocks <8>").split()[10])

        for block in (itable, bitmap):
            with bad_block_device(img, block) as dev:
                for mode in ([], ["--active-only"]):
                    rows, _, result = scan(built_binaries["static"], tmp_path, "--device", dev, *mode, expect=5)
                    assert live_paths(rows) == truth, "a name was lost although its directory is readable"
                    assert {r["status"] for r in rows} <= {"ACTIVE"}
                    assert result["unreadable_blocks"] == 1
        with bad_block_device(img, jblock) as dev:
            rows, _, result = scan(built_binaries["static"], tmp_path, "--device", dev, expect=5)
            assert live_paths(rows) == truth
            assert result["journal"] != "invalid", "a mid-window bad journal block must not fail the journal superblock"
            assert result["unreadable_blocks"] == 1
        with bad_block_device(img, directory) as dev:
            rows, _, result = scan(built_binaries["static"], tmp_path, "--device", dev, expect=5)
            lost = truth - live_paths(rows)
            assert lost and all(p.startswith("/d5/") for p in lost)
            # The journal still knows these names, and their inodes are linked: they are not deleted
            assert {r["path"] for r in rows if r["status"] == "ACTIVE_NAME_FROM_JBD2"} == lost
            assert not [r for r in rows if "DELETED" in r["status"]]


@pytest.mark.fast
def test_low_memory_run_is_complete(built_binaries, tmp_path: Path):
    """Inodes that do not fit into the cap are read again from disk; the output must not change."""
    with mounted_ext_image("lowmem", size_mb=512, mkfs_cmd=MKFS + ["-N", "131072"]) as (img, mnt, _dev):
        for i in range(40):
            (mnt / f"d{i}").mkdir()
            for j in range(1000):
                os.mknod(mnt / f"d{i}" / f"f{j}", 0o600 | (i & 0o77))
        os.symlink("s" * 300, mnt / "d39" / "slow")
        sync_fs(mnt)
        for j in range(500):
            (mnt / "d1" / f"f{j}").unlink()
        run_cmd(["umount", str(mnt)])
        full, _, _ = scan(built_binaries["static"], tmp_path, "--device", img, "--max-mem-mb", 512, "--no-jbd2")
        small, _, result = scan(built_binaries["static"], tmp_path, "--device", img, "--max-mem-mb", 9, "--no-jbd2")
        assert not result["memory_capped"]
        assert sorted(tuple(r.values()) for r in full) == sorted(tuple(r.values()) for r in small)
        assert len({r["inode"] for r in small if "DELETED" in r["status"]}) == 500


@pytest.mark.fast
def test_output_errors_are_fatal(built_binaries):
    """F7: a full disk or a dropped ssh connection must not look like a successful collection."""
    with mounted_ext_image("enospc", size_mb=64) as (_img, mnt, _dev):
        for i in range(2000):
            (mnt / f"some_longer_file_name_{i}").touch()
        binary = built_binaries["static"]
        assert run_cmd([str(binary), "--mount", str(mnt), "-o", "/dev/full"], check=False).returncode == 1
        assert run_cmd([str(binary), "--mount", str(mnt), "-o", "/dev/null", "--events-out", "/dev/full"], check=False).returncode == 1
        p = run_cmd(["bash", "-c", f"{binary} --mount {mnt} 2>/dev/null | head -c 100 >/dev/null; exit ${{PIPESTATUS[0]}}"], check=False)
        assert p.returncode == 1


# ---------------------------------------------------------------- nothing gets credited to the wrong file


@pytest.mark.fast
def test_names_stay_in_their_directory_after_block_reuse(built_binaries, tmp_path: Path):
    """F4: journalled directory blocks are attributed by checksum, not by who owns the block today."""
    with mounted_ext_image("reuse", size_mb=128) as (_img, mnt, _dev):
        for k in range(30):
            (mnt / f"secret_{k}").mkdir()
            for i in range(10):
                (mnt / f"secret_{k}" / f"loot_{k}_{i}").touch()
        sync_fs(mnt)
        for k in range(30):
            shutil.rmtree(mnt / f"secret_{k}")
        sync_fs(mnt)
        for k in range(30):
            (mnt / f"innocent_{k}").mkdir()
        sync_fs(mnt)
        rows, events, _ = scan(built_binaries["asan"], tmp_path, "--mount", mnt, events=True)
    truth = {f"{mnt}/secret_{k}/loot_{k}_{i}" for k in range(30) for i in range(10)}
    for table in (rows, events):
        assert {r["path"] for r in table if "loot_" in r["path"]} == truth


@pytest.mark.fast
def test_names_survive_inode_reuse_with_their_own_metadata(built_binaries, tmp_path: Path):
    """F11: the inode number of a deleted file can belong to somebody else by now."""
    with mounted_ext_image("inode_reuse", size_mb=256) as (_img, mnt, _dev):
        for i in range(200):
            (mnt / f"secret_{i}").write_bytes(b"s" * (i + 1))
            os.chown(mnt / f"secret_{i}", 1000 + i, 0)
        sync_fs(mnt)
        for i in range(200):
            (mnt / f"secret_{i}").unlink()
        sync_fs(mnt)
        for i in range(200):
            (mnt / f"benign_{i}").write_bytes(b"b" * 5000)
            os.chown(mnt / f"benign_{i}", 7, 7)
        sync_fs(mnt)
        rows, _, _ = scan(built_binaries["asan"], tmp_path, "--mount", mnt)
        assert live_paths(rows) == find_paths(mnt)
    secrets = {r["path"].rsplit("_", 1)[1]: r for r in rows if "/secret_" in r["path"]}
    assert len(secrets) == 200
    for i, r in secrets.items():
        assert (r["uid"], r["size"]) == (str(1000 + int(i)), str(int(i) + 1)), r
    assert Counter(r["status"] for r in secrets.values())["DELETED_JBD2_INODE_REUSED"] > 100


@pytest.mark.fast
def test_renames_and_open_files(built_binaries, tmp_path: Path):
    with mounted_ext_image("renames", size_mb=64) as (_img, mnt, _dev):
        (mnt / "config.tmp").write_text("x")
        held = open(mnt / "held_open", "w")
        held.write("payload")
        held.flush()
        sync_fs(mnt)
        (mnt / "config.tmp").rename(mnt / "config")
        (mnt / "held_open").unlink()
        sync_fs(mnt)
        rows, ev_rows, _ = scan(built_binaries["asan"], tmp_path, "--mount", mnt, events=True)
        held.close()
    status = {r["path"].rsplit("/", 1)[1]: r["status"] for r in rows}
    assert status["config"] == "ACTIVE"
    assert status["config.tmp"] in ("FORMER_NAME_JBD2", "DELETED_SLACK_INODE_IN_USE")
    assert status["held_open"] == "UNLINKED_OPEN_JBD2"
    events = [(r["event"], r["path"].rsplit("/", 1)[-1]) for r in ev_rows]
    assert ("DIR_ENTRY_UNLINKED", "config.tmp") in events and ("DIR_ENTRY_LOGGED", "config") in events


@pytest.mark.fast
def test_internal_inodes_are_not_orphans(built_binaries, tmp_path: Path):
    """F17: the orphan file, quota files and large extended attributes have no name by design."""
    for opts in (["-O", "orphan_file,quota"], ["-O", "ea_inode"]):
        with mounted_ext_image("internal", size_mb=128, mkfs_cmd=MKFS + opts) as (_img, mnt, _dev):
            (mnt / "a").touch()
            if "ea_inode" in opts:
                os.setxattr(mnt / "a", "user.big", b"Z" * 20000)
            sync_fs(mnt)
            rows, _, _ = scan(built_binaries["asan"], tmp_path, "--mount", mnt)
            assert {r["status"] for r in rows} == {"ACTIVE"}


@pytest.mark.fast
def test_paths_names_and_symlinks_are_exact(built_binaries, tmp_path: Path):
    """F16: no truncated paths, no ambiguous escapes, complete symlink targets."""
    with mounted_ext_image("exact", size_mb=64) as (_img, mnt, _dev):
        fd = os.open(mnt, os.O_RDONLY)
        for i in range(300):
            os.mkdir(f"L{i:03d}", dir_fd=fd)
            child = os.open(f"L{i:03d}", os.O_RDONLY, dir_fd=fd)
            os.close(fd)
            fd = child
        os.close(os.open("payload", os.O_CREAT, dir_fd=fd))
        os.close(fd)
        for n in (1, 59, 60, 61, 4000):
            os.symlink("T" * n, mnt / f"link{n}")
        os.setxattr(mnt / "link59", "trusted.note", b"v" * 3000, follow_symlinks=False)   # external block, still a fast symlink
        (mnt / "a\tb").touch()
        (mnt / "a\\tb").touch()
        sync_fs(mnt)
        rows, _, _ = scan(built_binaries["asan"], tmp_path, "--mount", mnt)
    by_path = {r["path"]: r for r in rows}
    assert len(by_path) == len(rows)
    assert f"{mnt}/" + "/".join(f"L{i:03d}" for i in range(300)) + "/payload" in by_path
    assert {f"{mnt}/a\\tb", f"{mnt}/a\\\\tb"} <= set(by_path)
    for n in (1, 59, 60, 61, 4000):
        assert by_path[f"{mnt}/link{n}"]["symlink_target"] == "T" * n


@pytest.mark.fast
def test_refuses_another_device_behind_the_mount_source(built_binaries, tmp_path: Path):
    """F21: a device node can be re-created for another disk after the mount."""
    require_root()
    node = Path(f"/dev/weavile_node_{os.getpid()}")
    with mounted_ext_image("disk_a", size_mb=64) as (_a, mnt_a, dev_a), mounted_ext_image("disk_b", size_mb=64) as (_b, mnt_b, dev_b):
        (mnt_b / "WRONG_disk").touch()
        sync_fs(mnt_b)
        run_cmd(["umount", str(mnt_a)])
        loop = run_cmd(["losetup", "-f", "--show", str(_a)]).stdout.strip()
        try:
            os.mknod(node, 0o60600, os.stat(loop).st_rdev)
            run_cmd(["mount", str(node), str(mnt_a)])
            (mnt_a / "right_disk").touch()
            sync_fs(mnt_a)
            node.unlink()
            os.mknod(node, 0o60600, os.stat(dev_b).st_rdev)
            rows, _, _ = scan(built_binaries["asan"], tmp_path, "--mount", f"{mnt_a}/")   # trailing slash on purpose
            assert live_paths(rows) == find_paths(mnt_a)
        finally:
            run_cmd(["umount", str(mnt_a)], check=False)
            run_cmd(["losetup", "-d", loop], check=False)
            node.unlink(missing_ok=True)


# ---------------------------------------------------------------- journal timeline


@pytest.mark.fast
def test_journal_events_have_one_row_per_change_in_order(built_binaries, tmp_path: Path):
    """F8: the ring is unwrapped and every block version is compared with the one before it."""
    with mounted_ext_image("events", size_mb=512, mkfs_cmd=MKFS + ["-J", "size=8"]) as (_img, mnt, _dev):
        logs = mnt / "logs"
        logs.mkdir()
        for i in range(150):
            (logs / f"static_{i}").touch()
        sync_fs(mnt)
        for k in range(400):
            (logs / f"job_{k}").write_bytes(b"x" * 100)
            if k >= 5:
                (logs / f"job_{k - 5}").unlink()
            sync_fs(mnt)
        _, events, _ = scan(built_binaries["asan"], tmp_path, "--mount", mnt, events=True)
    seqs = [int(r["tx_seq"]) for r in events]
    assert seqs == sorted(seqs)
    assert len(events) < 8 * len(set(seqs)), "unchanged entries are being reported"
    rows = Counter((r["event"], r["path"].rsplit("/", 1)[-1]) for r in events)
    for k in range(300, 395):
        assert rows[("DIR_ENTRY_LOGGED", f"job_{k}")] == 1
        assert rows[("DIR_ENTRY_UNLINKED", f"job_{k}")] == 1
        assert rows[("INODE_DELETED", f"job_{k}")] == 1
    assert all(r["size"] == "100" for r in events if r["event"] == "INODE_DELETED" and "/job_" in r["path"])


@pytest.mark.fast
def test_directory_splits_are_not_deletions(built_binaries, tmp_path: Path):
    with mounted_ext_image("split", size_mb=256) as (_img, mnt, _dev):
        (mnt / "big").mkdir()
        for i in range(3000):
            (mnt / "big" / f"entry_with_a_long_name_{i:05d}").touch()
            if i % 200 == 0:
                sync_fs(mnt)
        sync_fs(mnt)
        rows, events, _ = scan(built_binaries["asan"], tmp_path, "--mount", mnt, events=True)
        assert live_paths(rows) == find_paths(mnt)
    assert {r["status"] for r in rows} == {"ACTIVE"}
    assert not [r for r in events if r["event"] in ("DIR_ENTRY_UNLINKED", "INODE_DELETED")]
    logged = Counter(r["path"] for r in events if r["event"] == "DIR_ENTRY_LOGGED" and "/entry_" in r["path"])
    assert len(logged) == 3000 and set(logged.values()) == {1}


# ---------------------------------------------------------------- hostile images and the command line


@pytest.mark.fast
def test_extent_tree_loop_terminates(built_binaries, tmp_path: Path):
    """F12: an extent index block that points at itself used to be read forever."""
    with mounted_ext_image("loop", size_mb=64, mkfs_cmd=MKFS + ["-O", "^metadata_csum"]) as (img, mnt, _dev):
        (mnt / "victim").mkdir()
        (mnt / "node").write_bytes(b"\0" * 4096)
        run_cmd(["umount", str(mnt)])
        block = int(debugfs(img, "blocks /node").split()[0])

        def index_node(n: int) -> bytes:
            return struct.pack("<HHHHI", 0xF30A, n, n, 5, 0) + b"".join(struct.pack("<IIHH", i, block, 0, 0) for i in range(n))

        offset = inode_offset(img, "/victim") + 0x28
        with open(img, "r+b") as f:
            f.seek(block * 4096)
            f.write(index_node(340))
            f.seek(offset)
            f.write(index_node(4))
        t0 = time.monotonic()
        rows, _, result = scan(built_binaries["asan"], tmp_path, "--device", img, expect=5)
        assert time.monotonic() - t0 < 20
        assert result["bad_dir_trees"] == 1 and "/node" in live_paths(rows)


@pytest.mark.fast
def test_deleted_inodes_after_fsck_need_full_tables(built_binaries, tmp_path: Path):
    """F18: e2fsck marks the freed end of an inode table as unused, which hides deleted inodes from the normal scan."""
    with mounted_ext_image("fsck", size_mb=256) as (img, mnt, _dev):
        for i in range(1000):
            (mnt / f"x{i}").touch()
        sync_fs(mnt)
        for i in range(1000):
            (mnt / f"x{i}").unlink()
        run_cmd(["umount", str(mnt)])
        run_cmd(["e2fsck", "-fy", str(img)], check=False)
        found = {}
        for opts in ((), ("--full-tables",)):
            rows, _, _ = scan(built_binaries["asan"], tmp_path, "--device", img, "--no-jbd2", *opts)
            found[opts] = sum(r["status"] == "ORPHAN_DELETED" for r in rows)
        assert found[("--full-tables",)] == 1000 > found[()]


@pytest.mark.fast
def test_cli_contract(built_binaries, tmp_path: Path):
    binary = str(built_binaries["asan"])
    zero = tmp_path / "zero"
    zero.write_bytes(b"\0" * 8192)
    assert run_cmd([binary, "--device", str(zero)], check=False).returncode == 1
    for bad in (["--format", "xml"], ["--max-mem-mb", "lots"], ["--threads", "-1"], ["--active-only", "--events-out", "/dev/null"]):
        assert run_cmd([binary, "--device", str(zero), *bad], check=False).returncode == 1
    img = tmp_path / "unknown_feature.img"
    with open(img, "wb") as f:
        f.truncate(16 << 20)
    run_cmd(MKFS + [str(img)])
    with open(img, "r+b") as f:
        f.seek(1024 + 0x60)
        features = struct.unpack("<I", f.read(4))[0]
        f.seek(1024 + 0x60)
        f.write(struct.pack("<I", features | 0x80000000))
    p = run_cmd([binary, "--device", str(img)], check=False)
    assert p.returncode == 1 and "unsupported incompatible feature" in p.stderr


@pytest.mark.fast
def test_static_analysis_regressions(built_binaries, tmp_path: Path):
    """Regressions for SA-01 (stdout aliasing), SA-03 (geometry overflow), SA-04 (oversized --mount under low mem), SA-05 (partial open leak)."""
    binary = str(built_binaries["asan"])
    with mounted_ext_image("sa_reg", size_mb=64) as (img, mnt, _dev):
        (mnt / "hello.txt").write_text("hello")
        (mnt / "gone.txt").write_text("bye")
        sync_fs(mnt)
        (mnt / "gone.txt").unlink()
        sync_fs(mnt)
        run_cmd(["umount", str(mnt)])

        # SA-01: -o - (default) + --events-out - rejected cleanly; --format none --events-out - streams journal events cleanly
        p_alias = run_cmd([binary, "--device", str(img), "--events-out", "-"], check=False)
        assert_clean_run(p_alias, allow_nonzero=True)
        assert p_alias.returncode == 1
        assert "Bad file descriptor" not in p_alias.stderr

        p_events_only = run_cmd([binary, "--device", str(img), "--format", "none", "--events-out", "-"], check=False)
        assert_clean_run(p_events_only)
        assert p_events_only.stdout.startswith("mount\ttx_seq\tcommit_ts\tevent\t")
        assert "Bad file descriptor" not in p_events_only.stderr

        # SA-05: second output open fails -> first writer cleaned up (no ASan/LSan leak)
        catalog_partial = tmp_path / "partial.tsv"
        p_partial = run_cmd(
            [binary, "--device", str(img), "-o", str(catalog_partial), "--events-out", str(tmp_path / "no_such_dir" / "events.tsv")],
            check=False,
        )
        assert_clean_run(p_partial, allow_nonzero=True)
        assert p_partial.returncode == 1

        # SA-04: oversized --mount under tight memory cap must never overflow path_join buffer
        big_mount = "/" + "m" * 16384
        out_big = tmp_path / "big_mount.tsv"
        p_big = run_cmd(
            [binary, "--device", str(img), "--mount", big_mount, "--max-mem-mb", "1", "--no-jbd2", "-o", str(out_big)],
            check=False,
        )
        assert_clean_run(p_big, allow_nonzero=True)
        assert p_big.returncode in (0, 2)

        # SA-03: crafted superblock where s_inodes_count > num_groups * s_inodes_per_group must be rejected
        bad_geom = tmp_path / "bad_geom.img"
        shutil.copyfile(img, bad_geom)
        with open(bad_geom, "r+b") as f:
            f.seek(1024 + 0x00)
            f.write(struct.pack("<I", 0xFFFFFFFF))
        p_geom = run_cmd([binary, "--device", str(bad_geom)], check=False)
        assert_clean_run(p_geom, allow_nonzero=True)
        assert p_geom.returncode == 1
        assert "Corrupt or unsupported ext4 geometry" in p_geom.stderr
