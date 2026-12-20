"""Regression tests for the review fixes.

- Live entries that point where the allocator says no inode is in use (INODE_UNINIT, bg_itable_unused, cleared bitmap bits):
  the files are listed as ACTIVE_ALLOC_MISMATCH and directories are followed.
- generation, blocks and xattrs columns, and the lsattr letters in the flags column.
- i_dtime of allocated vs free inodes, and directory sizes with large_dir.
- --device on a filesystem that is mounted elsewhere is read as live and never replayed.

Images are built with mkfs.ext4 -d and edited with debugfs, so most of these tests need no root. Every scenario is
checked on the C binary (ASan) and on the Python port, whose outputs must be identical.
"""

from __future__ import annotations

import json
import re
import shutil
import struct
import subprocess
import sys
from pathlib import Path

import pytest

from conftest import REPO_ROOT, assert_clean_run, mounted_ext_image, parse_tsv, require_root, run_cmd

PY_SCRIPT = REPO_ROOT / "python" / "weavile_scan.py"

pytestmark = pytest.mark.skipif(not shutil.which("debugfs") or not shutil.which("mkfs.ext4"), reason="needs e2fsprogs")


def debugfs_w(img: Path, *cmds: str) -> None:
    for cmd in cmds:
        p = run_cmd(["debugfs", "-w", "-R", cmd, str(img)])
        assert "Usage" not in p.stderr and "not found" not in p.stderr, f"debugfs {cmd!r}: {p.stderr}"


def debugfs_r(img: Path, cmd: str) -> str:
    return run_cmd(["debugfs", "-R", cmd, str(img)]).stdout


def scan_both(built_binaries, tmp_path: Path, img: Path, *args: str, expect: int = 0):
    """Runs C (ASan) and the Python port; asserts identical catalogs. Returns (rows, WEAVILE_RESULT, stderr)."""
    outs = []
    for name, cmd in (("c", [str(built_binaries["asan"])]), ("py", [sys.executable, str(PY_SCRIPT)])):
        out = tmp_path / f"{img.name}.{name}.tsv"
        p = run_cmd(cmd + ["--device", str(img), "-o", str(out), *args], check=False, timeout=300)
        assert_clean_run(p, allow_nonzero=True)
        assert p.returncode == expect, f"{name}: exit {p.returncode}\n{p.stderr}"
        result = json.loads(re.search(r"^WEAVILE_RESULT (\{.*\})$", p.stderr, re.M).group(1))
        outs.append((out, result, p.stderr))
    (c_out, c_res, c_err), (py_out, py_res, _) = outs
    assert sorted(c_out.read_text().splitlines()) == sorted(py_out.read_text().splitlines()), "C and Python catalogs differ"
    assert c_res["alloc_mismatch"] == py_res["alloc_mismatch"]
    _hdr, rows = parse_tsv(c_out)
    return rows, c_res, c_err


def small_groups_image(tmp_path: Path) -> Path:
    """64 inodes per group: /a fills group 0 and spills into group 1, /z_secret lives in group 1."""
    src = tmp_path / "src"
    (src / "a").mkdir(parents=True)
    (src / "z_secret" / "inner").mkdir(parents=True)
    for i in range(1, 71):
        (src / "a" / f"f{i}").write_text(f"f{i}\n")
    for i in range(1, 6):
        (src / "z_secret" / f"s{i}").write_text(f"s{i}\n")
    (src / "z_secret" / "inner" / "payload").write_text("deep\n")
    img = tmp_path / "groups.img"
    run_cmd(["mkfs.ext4", "-q", "-F", "-b", "1024", "-g", "1024", "-N", "512", "-O", "metadata_csum", "-d", str(src),
             str(img), "8M"])
    return img


def inode_of(img: Path, path: str) -> int:
    return int(re.search(r"Inode:\s+(\d+)", debugfs_r(img, f"stat {path}")).group(1))


# ---------------------------------------------------------------- allocation mismatch

@pytest.mark.fast
def test_uninit_group_with_live_files_is_followed(built_binaries, tmp_path: Path):
    """A group flagged INODE_UNINIT with bg_itable_unused = all, while live entries point into it: the files used to be
    reported as DELETED_INODE without their subtree, with exit code 0."""
    img = small_groups_image(tmp_path)
    secret = inode_of(img, "/z_secret")
    group = (secret - 1) // 64
    assert group >= 1
    debugfs_w(img, f"set_bg {group} flags 5", f"set_bg {group} itable_unused 64", f"set_bg {group} free_inodes_count 64",
              f"set_bg {group} checksum calc")
    for mode in ([], ["--active-only"], ["--full-tables"]):
        rows, result, err = scan_both(built_binaries, tmp_path, img, *mode)
        by_path = {r["path"]: r for r in rows}
        for p in ("/z_secret", "/z_secret/s1", "/z_secret/s5", "/z_secret/inner", "/z_secret/inner/payload"):
            assert by_path[p]["status"] == "ACTIVE_ALLOC_MISMATCH", (mode, p, by_path.get(p))
        assert by_path["/a/f1"]["status"] == "ACTIVE"
        hidden = {r["path"] for r in rows if r["status"] == "ACTIVE_ALLOC_MISMATCH"}
        assert result["alloc_mismatch"] == len(hidden) > 6
        assert not [r for r in rows if "DELETED" in r["status"]]
        assert "ACTIVE_ALLOC_MISMATCH" in err


@pytest.mark.fast
def test_cleared_bitmap_bit_and_lying_counter(built_binaries, tmp_path: Path):
    base = small_groups_image(tmp_path)
    rows, result, _ = scan_both(built_binaries, tmp_path, base)
    assert result["alloc_mismatch"] == 0 and {r["status"] for r in rows} == {"ACTIVE"}
    truth = {r["path"] for r in rows}

    freed = tmp_path / "freed.img"
    shutil.copy(base, freed)
    debugfs_w(freed, "freei /a/f3")
    rows, result, _ = scan_both(built_binaries, tmp_path, freed)
    assert result["alloc_mismatch"] == 1
    assert [r["path"] for r in rows if r["status"] == "ACTIVE_ALLOC_MISMATCH"] == ["/a/f3"]

    # Only the free-inode counter lies: --active-only skips the group, but must still list its files, unflagged
    counter = tmp_path / "counter.img"
    shutil.copy(base, counter)
    group = (inode_of(counter, "/z_secret") - 1) // 64
    debugfs_w(counter, f"set_bg {group} free_inodes_count 64", f"set_bg {group} checksum calc")
    for mode in ([], ["--active-only"]):
        rows, result, _ = scan_both(built_binaries, tmp_path, counter, *mode)
        assert result["alloc_mismatch"] == 0
        assert {r["path"] for r in rows} == truth and {r["status"] for r in rows} == {"ACTIVE"}


@pytest.mark.fast
def test_stale_entry_to_a_free_inode_is_not_flagged(built_binaries, tmp_path: Path):
    """A live entry pointing at an inode that is really free (wiped) stays an entry without a file."""
    img = small_groups_image(tmp_path)
    debugfs_w(img, "clri /a/f5", "freei /a/f5")
    rows, result, _ = scan_both(built_binaries, tmp_path, img)
    assert result["alloc_mismatch"] == 0
    assert {r["path"]: r["status"] for r in rows}["/a/f5"] == "DELETED_INODE"


# ---------------------------------------------------------------- new columns

def caps_v2(permitted: int, inheritable: int = 0, effective: bool = True) -> bytes:
    return struct.pack("<IIIII", 0x02000000 | int(effective), permitted & 0xFFFFFFFF, inheritable & 0xFFFFFFFF,
                       permitted >> 32, inheritable >> 32)


def vfs_acl(*entries) -> bytes:
    return struct.pack("<I", 2) + b"".join(struct.pack("<HHI", *e) for e in entries)


@pytest.mark.fast
@pytest.mark.parametrize("inode_size", [256, 128])
def test_xattrs_generation_blocks_and_flags(built_binaries, tmp_path: Path, inode_size: int):
    """inode_size 128 has no room in the inode: every attribute goes to an external block."""
    src = tmp_path / "src"
    (src / "bin").mkdir(parents=True)
    (src / "acldir").mkdir()
    for name in ("ping", "plain", "labelled", "gone"):
        (src / "bin" / name).write_bytes(b"\x7fELF" + b"x" * 9000)
    img = tmp_path / f"x{inode_size}.img"
    run_cmd(["mkfs.ext4", "-q", "-F", "-b", "4096", "-I", str(inode_size), "-O", "metadata_csum", "-d", str(src),
             str(img), "16M"])
    cap = tmp_path / "cap"
    cap.write_bytes(caps_v2((1 << 13) | (1 << 12)))                       # cap_net_admin,cap_net_raw=ep
    cap3 = tmp_path / "cap3"
    cap3.write_bytes(struct.pack("<IIIIII", 0x03000000, 1 << 7, 1 << 5, 0, 0, 1000))
    acl = tmp_path / "acl"
    acl.write_bytes(vfs_acl((1, 7, 0xFFFFFFFF), (2, 5, 1000), (4, 4, 0xFFFFFFFF), (0x10, 5, 0xFFFFFFFF), (0x20, 0, 0xFFFFFFFF)))
    blob = tmp_path / "blob"
    blob.write_bytes(bytes(range(200)))
    debugfs_w(img,
              f"ea_set -f {cap} /bin/ping security.capability",
              f"ea_set -f {cap3} /bin/gone security.capability",
              f"ea_set -f {acl} /acldir system.posix_acl_access",
              "ea_set /bin/labelled security.selinux system_u:object_r:bin_t:s0",
              f"ea_set -f {blob} /bin/labelled user.blob",
              "ea_set /bin/labelled user.note a;b=c",
              "set_inode_field /bin/plain generation 123456789",
              "set_inode_field /bin/plain flags 0x80090",                 # extents + immutable + noatime
              "rm /bin/gone")

    rows, _, _ = scan_both(built_binaries, tmp_path, img)
    by_path = {r["path"]: r for r in rows}
    ping, plain = by_path["/bin/ping"], by_path["/bin/plain"]
    assert ping["xattrs"] == "security.capability=cap_net_admin,cap_net_raw=ep"
    assert by_path["/bin/labelled"]["xattrs"] == "", "only security.capability is listed by default"
    assert plain["generation"] == "123456789"
    assert plain["flags"] == "iA", "lsattr letters, without e"
    assert ping["flags"] == "-"
    blockcount = int(re.search(r"Blockcount:\s+(\d+)", debugfs_r(img, "stat /bin/ping")).group(1))
    assert int(ping["blocks"]) == blockcount > 0
    gone = [r for r in rows if r["path"] == "/bin/gone"]
    assert gone and "DELETED" in gone[0]["status"]
    if inode_size == 256:
        # A deleted file keeps its in-inode attributes; an external block is not trusted once its inode is free
        assert gone[0]["xattrs"] == "security.capability=cap_setuid=p cap_kill=i [rootid=1000]"

    rows, _, _ = scan_both(built_binaries, tmp_path, img, "--xattrs")
    by_path = {r["path"]: r for r in rows}
    entries = by_path["/bin/labelled"]["xattrs"].split(";")
    assert sorted(entries) == ["security.selinux=system_u:object_r:bin_t:s0", "user.blob=<len=200>",
                               "user.note=a\\x3bb=c"]
    assert by_path["/acldir"]["xattrs"] == "system.posix_acl_access=u::rwx,u:1000:r-x,g::r--,m::r-x,o::---"


# ---------------------------------------------------------------- dtime and size

@pytest.mark.fast
def test_dtime_uses_the_bitmap_and_large_dir_sizes(built_binaries, tmp_path: Path):
    src = tmp_path / "src"
    (src / "d").mkdir(parents=True)
    for i in range(4):
        (src / "d" / f"f{i}").write_text("x")
    img = tmp_path / "dt.img"
    run_cmd(["mkfs.ext4", "-q", "-F", "-b", "4096", "-O", "large_dir,metadata_csum", "-d", str(src), str(img), "16M"])
    f2 = inode_of(img, "/d/f2")
    debugfs_w(img,
              "set_inode_field /d/f1 dtime 12",          # in use: an orphan-list link, not a time
              "set_inode_field /d/f2 dtime 7",           # deleted at a time below s_inodes_count
              "set_inode_field /d/f2 links_count 0",
              "unlink /d/f2",
              f"freei <{f2}>",
              "set_inode_field /d size 0x100001000")     # 64-bit directory size, only valid with large_dir
    rows, _, _ = scan_both(built_binaries, tmp_path, img)
    by_path = {r["path"]: r for r in rows}
    assert by_path["/d/f1"]["dtime"] == "0" and by_path["/d/f1"]["status"] == "ACTIVE"
    assert by_path["/d/f2"]["dtime"] == "7" and "DELETED" in by_path["/d/f2"]["status"]
    assert by_path["/d"]["size"] == str(0x100001000)


# ---------------------------------------------------------------- mounted elsewhere

@pytest.mark.fast
def test_device_mounted_in_another_namespace_is_read_live(built_binaries, tmp_path: Path):
    """--device on a filesystem that this mount namespace does not show must not be replayed over."""
    require_root()
    if not shutil.which("unshare"):
        pytest.skip("unshare not available")
    with mounted_ext_image("ns_live", size_mb=64) as (img, mnt, dev):
        (mnt / "file").write_text("x")
        for binary in (str(built_binaries["static"]), f"{sys.executable} {PY_SCRIPT}"):
            script = f"umount {mnt} && {binary} --device {dev} -o /dev/null"
            p = subprocess.run(["unshare", "--mount", "--propagation", "private", "sh", "-c", script],
                               capture_output=True, text=True, timeout=300)
            assert p.returncode == 0, p.stderr
            result = json.loads(re.search(r"^WEAVILE_RESULT (\{.*\})$", p.stderr, re.M).group(1))
            assert result["live"] is True and result["journal"] != "replayed", p.stderr
            assert "is mounted" in p.stderr

        # The image file behind the loop device: mounted, and its superblock says "needs recovery"
        for cmd in ([str(built_binaries["static"])], [sys.executable, str(PY_SCRIPT)]):
            p = run_cmd(cmd + ["--device", str(img), "-o", "/dev/null"], check=False, timeout=300)
            result = json.loads(re.search(r"^WEAVILE_RESULT (\{.*\})$", p.stderr, re.M).group(1))
            assert result["live"] is True and result["journal"] != "replayed", p.stderr

        # Unmounted, the same image is an offline image again
        run_cmd(["umount", str(mnt)])
        for cmd in ([str(built_binaries["static"])], [sys.executable, str(PY_SCRIPT)]):
            p = run_cmd(cmd + ["--device", str(img), "-o", "/dev/null"], check=False, timeout=300)
            result = json.loads(re.search(r"^WEAVILE_RESULT (\{.*\})$", p.stderr, re.M).group(1))
            assert result["live"] is False and "is mounted" not in p.stderr, p.stderr
