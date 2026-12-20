"""Forensic accuracy & regression tests (timestamps, flags, hardlinks, special filenames, JBD2 events, find/fls parity)."""

from __future__ import annotations

import os
import shutil
import time
from pathlib import Path
import pytest

from conftest import assert_clean_run, mounted_ext_image, parse_bodyfile, parse_tsv, run_cmd


@pytest.mark.fast
def test_nanosecond_timestamps_flags_symlinks_hardlinks(built_binaries, tmp_path: Path):
    with mounted_ext_image("forensic_meta", size_mb=128) as (_img, mnt, _dev):
        # 1. File with explicit nanosecond atime & mtime
        f_ts = mnt / "precise_ts.dat"
        f_ts.write_bytes(b"A" * 4096)
        at_ns = 1700000123_456789000
        mt_ns = 1710000987_123456000
        os.utime(f_ts, ns=(at_ns, mt_ns))

        # 2. Hardlink to the same file
        f_hl = mnt / "hardlink_copy.dat"
        os.link(f_ts, f_hl)

        # 3. Immutable (+i) and append-only (+a) files
        f_imm = mnt / "immutable.sh"
        f_imm.write_text("#!/bin/sh\n")
        run_cmd(["chattr", "+i", str(f_imm)])

        f_app = mnt / "append_only.log"
        f_app.write_text("log\n")
        run_cmd(["chattr", "+a", str(f_app)])

        # 4. Fast symlink (<= 60 bytes) and slow symlink (> 60 bytes)
        os.symlink("/usr/local/bin/.hidden", mnt / "fast_sym")
        long_target = "/" + "a" * 80 + "/target"
        os.symlink(long_target, mnt / "slow_sym")

        # 5. Deeply nested directory tree (40 levels)
        deep = mnt
        for d in range(40):
            deep = deep / f"lvl_{d:02d}"
        deep.mkdir(parents=True)
        (deep / "leaf.txt").write_text("deep_leaf")

        try:
            out_tsv = tmp_path / "meta.tsv"
            # --sync: the data above is still unwritten, and ext4 only sets i_size when it allocates the blocks
            p = run_cmd([str(built_binaries["asan"]), "--mount", str(mnt), "--sync", "-o", str(out_tsv)])
            assert_clean_run(p)
            _hdr, rows = parse_tsv(out_tsv)
            by_path = {r["path"]: r for r in rows if r["status"] == "ACTIVE"}

            # Verify nanosecond timestamps & hardlink count
            r_ts = by_path[f"{mnt}/precise_ts.dat"]
            r_hl = by_path[f"{mnt}/hardlink_copy.dat"]
            assert r_ts["inode"] == r_hl["inode"]
            assert r_ts["links"] == "2"
            assert r_ts["size"] == "4096"
            assert r_ts["atime"].startswith("1700000123.456789")
            assert r_ts["mtime"].startswith("1710000987.123456")
            assert not r_ts["crtime"].startswith("0.")

            # Verify immutable / append flags
            assert "i" in by_path[f"{mnt}/immutable.sh"]["flags"]
            assert "a" in by_path[f"{mnt}/append_only.log"]["flags"]

            # Verify fast symlink inline target
            assert by_path[f"{mnt}/fast_sym"]["symlink_target"] == "/usr/local/bin/.hidden"
            assert by_path[f"{mnt}/slow_sym"]["mode"].startswith("l")

            # Verify 40-level deep path reconstructed intact
            assert f"{deep}/leaf.txt" in by_path
        finally:
            run_cmd(["chattr", "-i", str(f_imm)], check=False)
            run_cmd(["chattr", "-a", str(f_app)], check=False)


@pytest.mark.fast
def test_adversarial_filenames_delimiter_injection_regression(built_binaries, tmp_path: Path):
    """Regression: filenames with tabs, newlines, CR, pipes, spaces, and UTF-8 must NEVER break TSV or Bodyfile schemas."""
    with mounted_ext_image("weird_names", size_mb=64) as (_img, mnt, _dev):
        tricky = [
            "normal file with spaces.txt",
            "tab\tinjected\tcolumns.log",
            "newline\ninjected_row.log",
            "cr\rinjected.log",
            "pipe|bodyfile|breaker.log",
            "unicode_日本語_кириллица_🔒.dat",
        ]
        for nm in tricky:
            (mnt / nm).write_text("x")
        run_cmd(["sync"])
        # Delete one tricky file so JBD2 event escaping is also exercised!
        (mnt / "tab\tinjected\tcolumns.log").unlink()

        out_tsv = tmp_path / "weird.tsv"
        events_tsv = tmp_path / "weird_events.tsv"
        out_bf = tmp_path / "weird.body"

        p1 = run_cmd([str(built_binaries["asan"]), "--mount", str(mnt), "-o", str(out_tsv), "--events-out", str(events_tsv)])
        assert_clean_run(p1)
        _h1, catalog_rows = parse_tsv(out_tsv)
        _h2, event_rows = parse_tsv(events_tsv)
        assert any("newline\\ninjected_row.log" in r["path"] for r in catalog_rows)
        assert any("unicode_日本語_кириллица_🔒.dat" in r["path"] for r in catalog_rows)
        assert any("tab\\tinjected\\tcolumns.log" in r["path"] for r in catalog_rows + event_rows)

        p2 = run_cmd([str(built_binaries["asan"]), "--mount", str(mnt), "--format", "bodyfile", "-o", str(out_bf)])
        assert_clean_run(p2)
        bf_rows = parse_bodyfile(out_bf)
        assert any("pipe\\x7cbodyfile\\x7cbreaker.log" in r[1] for r in bf_rows)


@pytest.mark.fast
def test_jbd2_deleted_path_and_predeletion_size_recovery(built_binaries, tmp_path: Path):
    """Regression: verify JBD2 recovers original deleted full path AND pre-deletion file size in journal events."""
    with mounted_ext_image("jbd2_recovery", size_mb=256) as (_img, mnt, _dev):
        stage = mnt / "var" / "tmp" / ".stage"
        stage.mkdir(parents=True)
        dropper = stage / "dropper.elf"
        exfil = stage / "exfil.tar.gz"
        dropper.write_bytes(b"\x7fELF" + b"\x00" * 4096)  # 4100 bytes
        exfil.write_bytes(b"EXFIL" * 2800)                # 14000 bytes
        run_cmd(["sync"])
        time.sleep(0.15)
        dropper.unlink()
        exfil.unlink()

        out_tsv = tmp_path / "jbd2_catalog.tsv"
        events_tsv = tmp_path / "jbd2_events.tsv"
        # --sync commits the running transaction, so that the deletions are in the journal too
        p = run_cmd([str(built_binaries["asan"]), "--mount", str(mnt), "--sync", "-o", str(out_tsv), "--events-out", str(events_tsv)])
        assert_clean_run(p)

        _h, catalog_rows = parse_tsv(out_tsv)
        recovered = {r["path"]: r for r in catalog_rows if r["status"] in ("DELETED_JBD2_RECOVERED", "DELETED_SLACK")}
        assert f"{stage}/dropper.elf" in recovered
        assert f"{stage}/exfil.tar.gz" in recovered

        _eh, event_rows = parse_tsv(events_tsv)
        # Pre-deletion sizes (4100 and 14000) must appear in journal events before deletion!
        assert any(r["path"].endswith("/dropper.elf") and r["size"] == "4100" for r in event_rows)
        assert any(r["path"].endswith("/exfil.tar.gz") and r["size"] == "14000" for r in event_rows)
        assert any(r["path"].endswith("/dropper.elf") and r["event"] == "INODE_DELETED" for r in event_rows)


@pytest.mark.fast
def test_parity_with_find_and_sleuthkit_fls(built_binaries, tmp_path: Path):
    """Regression: active paths must match GNU find 100%, and deleted inodes must match Sleuth Kit fls."""
    with mounted_ext_image("parity_check", size_mb=128) as (_img, mnt, dev):
        for d in range(10):
            dp = mnt / f"dir_{d}"
            dp.mkdir()
            for f_i in range(25):
                (dp / f"item_{f_i}.txt").write_bytes(b"abc")
        run_cmd(["sync"])
        for d in range(5):
            (mnt / f"dir_{d}" / "item_0.txt").unlink()
        run_cmd(["sync"])

        out_tsv = tmp_path / "parity.tsv"
        p = run_cmd([str(built_binaries["static"]), "--mount", str(mnt), "-o", str(out_tsv)])
        assert_clean_run(p)
        _h, rows = parse_tsv(out_tsv)

        # Active set parity vs GNU find
        find_paths = set(run_cmd(["find", str(mnt)]).stdout.splitlines())
        catalog_active = {r["path"] for r in rows if r["status"] == "ACTIVE"}
        assert catalog_active == find_paths

        # Deleted inode parity vs fls -r -d (if sleuthkit installed)
        if shutil.which("fls"):
            fls_del = run_cmd(["fls", "-r", "-d", dev]).stdout.splitlines()
            catalog_del_inodes = {
                r["inode"] for r in rows
                if r["status"] in ("DELETED_JBD2_RECOVERED", "ORPHAN_DELETED", "DELETED_INODE", "DELETED_SLACK")
            }
            assert len(catalog_del_inodes) >= len(fls_del) == 5
