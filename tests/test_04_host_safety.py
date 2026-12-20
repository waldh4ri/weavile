"""Host-safety & SRE contract tests: 16 TiB OOM protection, priority controls, throttling, and live stress."""

from __future__ import annotations

import os
import re
import subprocess
import threading
import time
from pathlib import Path
import pytest

from conftest import (
    WORK_ROOT,
    assert_clean_run,
    mounted_ext_image,
    parse_tsv,
    require_root,
    run_cmd,
    snapshot_dmesg_errors,
)


@pytest.mark.safety
def test_16tb_sparse_disk_oom_protection_and_budget_cap(built_binaries, tmp_path: Path):
    """A 16 TiB disk (~1 billion inodes, 131,072 groups) MUST scan live in <32 MiB RAM and NEVER OOM."""
    require_root()
    size_16tb_mb = 16 * 1024 * 1024 - 4
    dmesg_before = snapshot_dmesg_errors()

    with mounted_ext_image("disk_16tb", size_mb=size_16tb_mb, mkfs_cmd=["mkfs.ext4", "-q", "-F", "-O", "64bit"]) as (_img, mnt, _dev):
        (mnt / "prod").mkdir()
        for i in range(1000):
            (mnt / "prod" / f"rec_{i:04d}.log").write_bytes(b"prod")
        run_cmd(["sync"])

        out_tsv = tmp_path / "16tb.tsv"
        p = run_cmd([
            str(built_binaries["static"]), "--mount", str(mnt),
            "--max-mem-mb", "128", "-o", str(out_tsv),
        ])
        assert_clean_run(p)

        m = re.search(r"Peak tracked RAM: ([0-9.]+) MiB", p.stderr)
        assert m, f"Missing Peak tracked RAM telemetry:\n{p.stderr}"
        peak_mb = float(m.group(1))
        assert peak_mb < 32.0, f"RAM usage too high on 16 TiB sparse disk: {peak_mb} MiB"

        _h, rows = parse_tsv(out_tsv)
        active_recs = [r for r in rows if r["status"] == "ACTIVE" and "rec_" in r["path"]]
        assert len(active_recs) == 1000

        # Forced memory-budget overflow MUST return a clean non-zero exit code, NEVER a crash/signal!
        p_cap = run_cmd([
            str(built_binaries["static"]), "--mount", str(mnt),
            "--max-mem-mb", "1", "-o", "/dev/null",
        ], check=False)
        assert_clean_run(p_cap, allow_nonzero=True)
        assert p_cap.returncode == 2  # WEAVILE_EXIT_MEM

    assert snapshot_dmesg_errors() == dmesg_before, "New kernel dmesg errors appeared during 16 TiB test!"


@pytest.mark.safety
def test_host_safety_oom_score_adj_and_nice_applied(built_binaries):
    """Verify running process sets /proc/<pid>/oom_score_adj=1000 and nice=19 to protect host services."""
    require_root()
    with mounted_ext_image("prio_check", size_mb=128) as (_img, mnt, _dev):
        (mnt / "d").mkdir()
        for i in range(50):
            (mnt / "d" / f"f_{i}").write_bytes(b"x")
        run_cmd(["sync"])

        # Throttle to 1 MiB/s so process stays alive ~0.5s while we inspect /proc/<pid>
        proc = subprocess.Popen(
            [str(built_binaries["static"]), "--mount", str(mnt), "--max-mbps", "1", "-o", "/dev/null"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        observed_oom = None
        observed_nice = None
        deadline = time.perf_counter() + 5.0
        while time.perf_counter() < deadline and proc.poll() is None:
            try:
                oom_val = Path(f"/proc/{proc.pid}/oom_score_adj").read_text().strip()
                stat_txt = Path(f"/proc/{proc.pid}/stat").read_text()
                # Field 19 (after closing ')' of comm) is nice value
                after_comm = stat_txt.rsplit(")", 1)[1].split()
                nice_val = int(after_comm[16])
                if oom_val == "1000":
                    observed_oom = oom_val
                    observed_nice = nice_val
                    break
            except OSError:
                pass
            time.sleep(0.01)

        proc.terminate()
        proc.wait(timeout=5)
        assert observed_oom == "1000", f"Expected oom_score_adj=1000, observed {observed_oom}"
        assert observed_nice == 19, f"Expected nice=19, observed {observed_nice}"


@pytest.mark.safety
def test_concurrent_live_write_delete_stress(built_binaries, tmp_path: Path):
    """Hammer a live mounted ext4 filesystem with concurrent creates/renames/unlinks during 5 consecutive scans."""
    require_root()
    dmesg_before = snapshot_dmesg_errors()

    with mounted_ext_image("live_stress", size_mb=256) as (_img, mnt, _dev):
        for d in range(20):
            dp = mnt / f"dir_{d:02d}"
            dp.mkdir()
            for i in range(100):
                (dp / f"base_{i:03d}.dat").write_bytes(b"x")

        stop = threading.Event()
        churn = mnt / "churn"
        churn.mkdir()
        ops = [0]

        def writer() -> None:
            idx = 0
            while not stop.is_set():
                p1 = churn / f"hot_{idx % 300}.tmp"
                p2 = churn / f"hot_{idx % 300}.dat"
                try:
                    p1.write_bytes(b"live" * 64)
                    p1.rename(p2)
                    if idx % 3 == 0:
                        p2.unlink(missing_ok=True)
                    ops[0] += 1
                except OSError:
                    pass
                idx += 1

        th = threading.Thread(target=writer, daemon=True)
        th.start()
        time.sleep(0.1)
        try:
            for run in range(5):
                out_tsv = tmp_path / f"stress_{run}.tsv"
                p = run_cmd([
                    str(built_binaries["asan"]), "--mount", str(mnt),
                    "--threads", "2", "--max-mem-mb", "128",
                    "-o", str(out_tsv),
                ])
                assert_clean_run(p)
                _h, rows = parse_tsv(out_tsv)
                assert len(rows) >= 2000
        finally:
            stop.set()
            th.join(timeout=3)

    assert ops[0] > 50, "Background writer did not execute enough concurrent operations"
    assert snapshot_dmesg_errors() == dmesg_before, "New kernel dmesg errors appeared during live stress!"
