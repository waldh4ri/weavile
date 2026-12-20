"""Tests for the pure-Python Weavile port (python/weavile_scan.py).

The port targets Python 2.7 (including 32-bit) and Python 3.  These tests verify
that it produces the same catalog rows and journal events as the C implementation, handles
dirty journal snapshots, follows the CLI/exit-code contract, and runs under a
32-bit Python 2.7 interpreter when one is available.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from conftest import (
    REPO_ROOT,
    assert_clean_run,
    mounted_ext_image,
    parse_tsv,
    require_root,
    run_cmd,
)

PY_SCRIPT = REPO_ROOT / "python" / "weavile_scan.py"


def python2_bin():
    env = os.environ.get("WEAVILE_PYTHON27")
    candidates = [env] if env else []
    candidates += ["/opt/python27-32/bin/python2.7", "python2.7", "python2"]
    for c in candidates:
        if not c:
            continue
        p = c if os.path.isabs(c) else shutil.which(c)
        if not p or not os.path.exists(p):
            continue
        r = subprocess.run([p, "-c", "import struct, json; print(1)"], capture_output=True, text=True)
        if r.returncode == 0:
            return p
    return None


def run_py(python, args, timeout=120):
    return run_cmd([str(python), str(PY_SCRIPT)] + [str(a) for a in args], timeout=timeout)


def sorted_lines(path: Path):
    return sorted(path.read_text(encoding="utf-8", errors="replace").splitlines())


@pytest.mark.fast
def test_python_port_matches_c_forensic_output_and_events(built_binaries, tmp_path: Path):
    require_root()
    with mounted_ext_image("pyport_parity", size_mb=128) as (img, mnt, _dev):
        app = mnt / "app"
        app.mkdir()
        f = app / "file.bin"
        f.write_bytes(b"A" * 4096)
        os.utime(f, ns=(1700000123_456789000, 1710000987_123456000))
        os.link(f, app / "hardlink")
        os.symlink("/usr/bin/env", app / "fast_link")
        os.symlink("/" + "a" * 80 + "/target", app / "slow_link")
        for name in ("tab\tname", "newline\nname", "pipe|name", "uni_日本語"):
            (app / name).write_text("x")
        (app / "immutable").write_text("x")
        (app / "appendonly").write_text("x")
        run_cmd(["chattr", "+i", str(app / "immutable")])
        run_cmd(["chattr", "+a", str(app / "appendonly")])
        deep = app
        for i in range(40):
            deep = deep / f"lvl_{i:02d}"
        deep.mkdir(parents=True)
        (deep / "leaf.txt").write_text("leaf")
        run_cmd(["sync"])
        for i in range(12):
            (app / f"deleted_{i:02d}.log").write_text("x" * (i + 1))
        run_cmd(["sync"])
        for i in range(12):
            (app / f"deleted_{i:02d}.log").unlink()
        try:
            run_cmd(["sync"])
            run_cmd(["umount", str(mnt)])
            outputs = {}
            for label, cmd in (
                ("c", [str(built_binaries["static"])]),
                ("py3", [sys.executable, str(PY_SCRIPT)]),
            ):
                out = tmp_path / f"{label}.tsv"
                events = tmp_path / f"{label}.events.tsv"
                p = run_cmd(cmd + ["--device", str(img), "-o", str(out), "--events-out", str(events)])
                assert_clean_run(p)
                outputs[label] = (out, events)

            py2 = python2_bin()
            if py2:
                out = tmp_path / "py2.tsv"
                events = tmp_path / "py2.events.tsv"
                p = run_py(py2, ["--device", img, "-o", out, "--events-out", events])
                assert_clean_run(p)
                outputs["py2"] = (out, events)

            base_out, base_events = outputs["c"]
            for label in ("py3", "py2"):
                if label not in outputs:
                    continue
                out, events = outputs[label]
                assert sorted_lines(out) == sorted_lines(base_out), f"Catalog mismatch for {label}"
                assert sorted_lines(events) == sorted_lines(base_events), f"Journal events mismatch for {label}"

            # Bodyfile output parity + journal events (verifies pipe escaping stays off for events when catalog is bodyfile)
            bf_c = tmp_path / "c.body"
            bf_py = tmp_path / "py.body"
            bf_events_c = tmp_path / "c_bf.events.tsv"
            bf_events_py = tmp_path / "py_bf.events.tsv"
            assert_clean_run(run_cmd([str(built_binaries["static"]), "--device", str(img),
                                      "--format", "bodyfile", "-o", str(bf_c), "--events-out", str(bf_events_c)]))
            assert_clean_run(run_cmd([sys.executable, str(PY_SCRIPT), "--device", str(img),
                                      "--format", "bodyfile", "-o", str(bf_py), "--events-out", str(bf_events_py)]))
            assert sorted_lines(bf_py) == sorted_lines(bf_c)
            assert sorted_lines(bf_events_py) == sorted_lines(bf_events_c)
            # Hostile filename pipe|name must be escaped in bodyfile so column count stays 11
            bf_pipe_lines = [l for l in bf_py.read_text(encoding="utf-8", errors="replace").splitlines() if "pipe" in l]
            assert bf_pipe_lines and all(len(l.split("|")) == 11 for l in bf_pipe_lines)
        finally:
            run_cmd(["chattr", "-i", str(app / "immutable")], check=False)
            run_cmd(["chattr", "-a", str(app / "appendonly")], check=False)


@pytest.mark.fast
def test_python_port_replays_dirty_journal_snapshots(built_binaries, tmp_path: Path):
    require_root()
    with mounted_ext_image("pyport_dirty", size_mb=192) as (img, mnt, _dev):
        run_cmd(["mount", "-o", "remount,commit=300", str(mnt)])
        (mnt / "base").mkdir()
        run_cmd(["sync"])
        for i in range(60):
            with open(mnt / "base" / f"n{i}", "wb") as fh:
                fh.write(b"x")
                fh.flush()
                if i % 15 == 14:
                    os.fsync(fh.fileno())
        (mnt / "base" / "uncommitted").touch()
        snap = tmp_path / "snap.img"
        shutil.copyfile(img, snap)
    out = tmp_path / "snap.tsv"
    events = tmp_path / "snap.events.tsv"
    p = run_cmd([sys.executable, str(PY_SCRIPT), "--device", str(snap),
                 "-o", str(out), "--events-out", str(events)])
    assert_clean_run(p)
    res = __import__("json").loads(re.search(r"^WEAVILE_RESULT (\{.*\})$", p.stderr, re.M).group(1))
    assert res["journal"] == "replayed" and res["replayed_tx"] > 0
    # Compare with C on the same dirty snapshot
    c_out = tmp_path / "c_snap.tsv"
    c_events = tmp_path / "c_snap.events.tsv"
    pc = run_cmd([str(built_binaries["static"]), "--device", str(snap),
                  "-o", str(c_out), "--events-out", str(c_events)])
    assert_clean_run(pc)
    assert sorted_lines(out) == sorted_lines(c_out)
    assert sorted_lines(events) == sorted_lines(c_events)

    replayed = tmp_path / "replayed"
    replayed.mkdir()
    run_cmd(["mount", "-o", "loop", str(snap), str(replayed)])
    try:
        truth = {str(p)[len(str(replayed)):] or "/" for p in replayed.rglob("*")}
        truth.add("/")
        # find -xdev includes all entries
        truth = set(run_cmd(["find", str(replayed), "-xdev"]).stdout.splitlines())
        truth = {x[len(str(replayed)):] or "/" for x in truth}
    finally:
        run_cmd(["umount", str(replayed)])
    _h, rows = parse_tsv(out)
    active = {r["path"] for r in rows if r["status"] == "ACTIVE"}
    assert active == truth


@pytest.mark.fast
def test_python_port_cli_contracts_and_output_errors(built_binaries, tmp_path: Path):
    require_root()
    zero = tmp_path / "zero"
    zero.write_bytes(b"\0" * 8192)
    for args, expected in (
        ([], 1),
        (["--totally-unknown-flag"], 1),
        (["--device", str(zero)], 1),
        (["--device", str(zero), "--max-mem-mb", "lots"], 1),
        (["--device", str(zero), "--threads", "-1"], 1),
        (["--device", str(zero), "--format", "xml"], 1),
        (["--device", str(zero), "--active-only", "--events-out", str(tmp_path / "x")], 1),
        (["--device", str(zero), "--events-out", "-"], 1),
    ):
        p = run_cmd([sys.executable, str(PY_SCRIPT)] + args, check=False)
        assert p.returncode == expected, (args, p.stderr)

    img = tmp_path / "bad_feature.img"
    with open(img, "wb") as fh:
        fh.truncate(16 << 20)
    run_cmd(["mkfs.ext4", "-q", "-F", str(img)])

    # Crafted geometry (inodes_count > num_groups * inodes_per_group) rejected cleanly
    bad_geom = tmp_path / "bad_geom.img"
    shutil.copyfile(img, bad_geom)
    with open(bad_geom, "r+b") as fh:
        fh.seek(1024 + 0x00)
        fh.write((0xFFFFFFFF).to_bytes(4, "little"))
    pg = run_cmd([sys.executable, str(PY_SCRIPT), "--device", str(bad_geom)], check=False)
    assert pg.returncode == 1 and "Corrupt or unsupported ext4 geometry" in pg.stderr

    # --format none --events-out - streams journal events cleanly to stdout
    pu = run_cmd([sys.executable, str(PY_SCRIPT), "--device", str(img), "--format", "none", "--events-out", "-"], check=False)
    assert_clean_run(pu)
    assert pu.stdout.startswith("mount\ttx_seq\tcommit_ts\tevent\t")
    assert "[DBG " not in pu.stderr

    # --debug emits full triage trace on stderr without polluting stdout
    pd = run_cmd([sys.executable, str(PY_SCRIPT), "--device", str(img), "--debug", "-o", "-"], check=False)
    assert_clean_run(pd)
    for phase in ("[INIT]", "[DISCOVER]", "[TARGET]", "[PASS0]", "[PASS1]", "[PASS2]", "[PASS2.5]", "[JBD2]", "[PASS3]"):
        assert phase in pd.stderr, f"Missing Python debug phase {phase} in stderr"
    assert "[DBG " not in pd.stdout
    assert pd.stdout.startswith("mount\tstatus\tinode\t")

    with open(img, "r+b") as fh:
        fh.seek(1024 + 0x60)
        features = int.from_bytes(fh.read(4), "little")
        fh.seek(1024 + 0x60)
        fh.write((features | 0x80000000).to_bytes(4, "little"))
    p = run_cmd([sys.executable, str(PY_SCRIPT), "--device", str(img)], check=False)
    assert p.returncode == 1 and "unsupported incompatible feature" in p.stderr

    with mounted_ext_image("pyport_out", size_mb=64) as (_img, mnt, _dev):
        for i in range(300):
            (mnt / f"some_longer_file_name_{i}").touch()
        run_cmd(["sync"])
        p = run_cmd([sys.executable, str(PY_SCRIPT), "--mount", str(mnt), "-o", "/dev/full"], check=False)
        assert p.returncode == 1


@pytest.mark.fast
def test_python_port_meta_bg_and_full_tables(built_binaries, tmp_path: Path):
    require_root()
    with mounted_ext_image("pyport_metabg", size_mb=40 * 1024,
                           mkfs_cmd=["mkfs.ext4", "-q", "-F", "-b", "4096", "-O", "meta_bg,^resize_inode"]) as (_img, mnt, _dev):
        for i in range(120):
            d = mnt / f"d{i}"
            d.mkdir()
            for j in range(4):
                (d / f"f{j}").touch()
        run_cmd(["sync"])
        out = tmp_path / "metabg.tsv"
        p = run_cmd([sys.executable, str(PY_SCRIPT), "--mount", str(mnt), "--active-only", "-o", str(out)])
        assert_clean_run(p)
        _h, rows = parse_tsv(out)
        active = {r["path"] for r in rows if r["status"] == "ACTIVE"}
        truth = set(run_cmd(["find", str(mnt), "-xdev"]).stdout.splitlines())
        assert active == truth

    with mounted_ext_image("pyport_fsck", size_mb=192) as (img, mnt, _dev):
        for i in range(400):
            (mnt / f"x{i}").touch()
        run_cmd(["sync"])
        for i in range(400):
            (mnt / f"x{i}").unlink()
        run_cmd(["umount", str(mnt)])
        run_cmd(["e2fsck", "-fy", str(img)], check=False)
        out_a = tmp_path / "a.tsv"
        out_b = tmp_path / "b.tsv"
        run_cmd([sys.executable, str(PY_SCRIPT), "--device", str(img), "--no-jbd2", "-o", str(out_a)])
        run_cmd([sys.executable, str(PY_SCRIPT), "--device", str(img), "--no-jbd2", "--full-tables", "-o", str(out_b)])
        ca = run_cmd([str(built_binaries["static"]), "--device", str(img), "--no-jbd2", "-o", str(tmp_path / "ca.tsv")])
        cb = run_cmd([str(built_binaries["static"]), "--device", str(img), "--no-jbd2", "--full-tables", "-o", str(tmp_path / "cb.tsv")])
        assert_clean_run(ca)
        assert_clean_run(cb)
        assert sorted_lines(out_a) == sorted_lines(tmp_path / "ca.tsv")
        assert sorted_lines(out_b) == sorted_lines(tmp_path / "cb.tsv")
        _h, rows_b = parse_tsv(out_b)
        assert sum(r["status"] == "ORPHAN_DELETED" for r in rows_b) == 400


@pytest.mark.fast
def test_python27_32bit_port_smoke(built_binaries, tmp_path: Path):
    py2 = python2_bin()
    if not py2:
        pytest.skip("No Python 2.7 interpreter available")
    require_root()
    probe = run_cmd([py2, "-c", "import sys, struct; print(struct.calcsize('P') * 8)"])
    assert "32" in probe.stdout or "64" in probe.stdout
    with mounted_ext_image("pyport_py2", size_mb=64) as (img, mnt, _dev):
        (mnt / "a.txt").write_text("a")
        (mnt / "dir").mkdir()
        (mnt / "dir" / "b.txt").write_text("b")
        os.symlink("/bin/sh", mnt / "link")
        run_cmd(["sync"])
        (mnt / "gone.txt").write_text("x")
        run_cmd(["sync"])
        (mnt / "gone.txt").unlink()
        run_cmd(["sync"])
        run_cmd(["umount", str(mnt)])
        out2 = tmp_path / "py2.tsv"
        events2 = tmp_path / "py2.events.tsv"
        p = run_cmd([py2, str(PY_SCRIPT), "--device", str(img), "-o", str(out2), "--events-out", str(events2)])
        assert_clean_run(p)
        out3 = tmp_path / "py3.tsv"
        events3 = tmp_path / "py3.events.tsv"
        p3 = run_cmd([sys.executable, str(PY_SCRIPT), "--device", str(img), "-o", str(out3), "--events-out", str(events3)])
        assert_clean_run(p3)
        assert sorted_lines(out2) == sorted_lines(out3)
        assert sorted_lines(events2) == sorted_lines(events3)

        # Legacy positional CLI used by the reference benchmark scripts
        body = tmp_path / "legacy.body"
        p4 = run_cmd([py2, str(PY_SCRIPT), "--active-only", "-o", str(body), str(img)])
        assert_clean_run(p4)
        assert len(body.read_text().splitlines()) >= 4
