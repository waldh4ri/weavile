#!/usr/bin/env python3
"""
run_benchmarks.py - Reproducible Linux ext4 Forensic Listing & Metadata Extraction Benchmark Suite.
Run as root on Linux / WSL2:
    sudo python3 benchmarks/run_benchmarks.py
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

WORK = Path("/var/tmp/weavile_bench")
PROJ = Path(__file__).resolve().parent.parent
FASTSCAN_BIN = str(PROJ / "out" / "weavile")
FASTSCAN_PY = str(PROJ / "python" / "weavile_scan.py")


def sh(cmd: list[str] | str, check: bool = True, capture: bool = False) -> subprocess.CompletedProcess:
    return subprocess.run(
        cmd,
        shell=isinstance(cmd, str),
        check=check,
        text=True,
        stdout=subprocess.PIPE if capture else None,
        stderr=subprocess.PIPE if capture else None,
    )


def drop_caches() -> None:
    sh(["sync"])
    with open("/proc/sys/vm/drop_caches", "w") as f:
        f.write("3\n")


def timed_cmd(cmd: list[str] | str, cold: bool = True) -> tuple[float, str, str]:
    if cold:
        drop_caches()
    t0 = time.perf_counter()
    p = subprocess.run(
        cmd,
        shell=isinstance(cmd, str),
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    dt = time.perf_counter() - t0
    if p.returncode != 0:
        print(f"WARNING: command failed ({p.returncode}): {cmd}\nSTDERR: {p.stderr[:400]}", file=sys.stderr)
    return dt, p.stdout, p.stderr


def populate_realistic_fs(
    mnt: Path,
    num_top_dirs: int,
    sub_dirs_per_top: int,
    files_per_sub: int,
    scatter_mb_per_top: int = 0,
    delete_count: int = 500,
) -> dict:
    """
    Create a realistic multi-level server directory tree.
    Optional scatter_mb_per_top allocates dummy file extents via fallocate between top-level dirs
    so directories and inodes are genuinely spread across multiple ext4 block groups!
    """
    t0 = time.perf_counter()
    created_files = 0
    created_dirs = 0
    to_delete: list[Path] = []

    for i in range(num_top_dirs):
        top = mnt / f"srv_{i:03d}"
        top.mkdir(exist_ok=True)
        created_dirs += 1

        # Interleave extent allocation so subsequent directories land in distant block groups
        if scatter_mb_per_top > 0:
            blob = top / f"data_blob_{i:03d}.bin"
            fd = os.open(blob, os.O_CREAT | os.O_WRONLY, 0o644)
            try:
                os.posix_fallocate(fd, 0, scatter_mb_per_top * 1024 * 1024)
            finally:
                os.close(fd)
            created_files += 1

        for j in range(sub_dirs_per_top):
            sub = top / f"app_{j:03d}"
            sub.mkdir(exist_ok=True)
            created_dirs += 1
            for k in range(files_per_sub):
                fp = sub / f"artifact_{i:03d}_{j:03d}_{k:04d}.log"
                fd = os.open(fp, os.O_CREAT | os.O_WRONLY, 0o644)
                os.close(fd)
                created_files += 1
                if len(to_delete) < delete_count and k == 0 and (i * sub_dirs_per_top + j) % 2 == 0:
                    to_delete.append(fp)

    # Sync so initial creation commits to JBD2 journal
    sh(["sync"])

    # Delete a batch of files (simulating attacker cleanup / log deletion)
    for fp in to_delete:
        fp.unlink()
    sh(["sync"])

    return {
        "created_dirs": created_dirs,
        "created_files": created_files,
        "deleted_files": len(to_delete),
        "live_entries": created_dirs + created_files - len(to_delete),
        "populate_sec": round(time.perf_counter() - t0, 2),
    }


def build_image(img: Path, size_gb: int, mnt: Path, **pop_kwargs) -> dict:
    if mnt.exists():
        subprocess.run(["umount", "-f", str(mnt)], stderr=subprocess.DEVNULL)
    if img.exists():
        img.unlink()
    mnt.mkdir(parents=True, exist_ok=True)

    # Create sparse file
    with open(img, "wb") as f:
        f.truncate(size_gb * 1024 * 1024 * 1024)

    sh(["mkfs.ext4", "-q", "-F", str(img)])
    sh(["mount", "-o", "loop", str(img), str(mnt)])
    try:
        info = populate_realistic_fs(mnt, **pop_kwargs)
    finally:
        sh(["sync"])
        sh(["umount", str(mnt)])

    # Inspect actual allocated disk usage & dumpe2fs metadata
    st = os.stat(img)
    info["logical_gb"] = size_gb
    info["actual_disk_mb"] = round(st.st_blocks * 512 / (1024 * 1024), 2)
    return info


def run_scenario(name: str, img: Path, mnt: Path, include_python: bool = True) -> dict:
    print(f"\n==================== SCENARIO: {name} ====================", flush=True)
    res: dict = {"scenario": name, "image": str(img)}
    out_dir = WORK / f"out_{name}"
    out_dir.mkdir(parents=True, exist_ok=True)

    # 1. Live VFS benchmarks (mounted read-only)
    sh(["mount", "-o", "loop,ro", str(img), str(mnt)])
    try:
        # 1a. GNU find -printf (cold)
        find_out = out_dir / "find.body"
        dt_find_cold, _, _ = timed_cmd(
            f"find {mnt} -printf '0|%p|%i|%M|%U|%G|%s|%A@|%T@|%C@|%W@\\n' > {find_out}",
            cold=True,
        )
        find_lines = sum(1 for _ in open(find_out, "rb"))
        # 1b. GNU find -printf (warm)
        dt_find_warm, _, _ = timed_cmd(
            f"find {mnt} -printf '0|%p|%i|%M|%U|%G|%s|%A@|%T@|%C@|%W@\\n' > {find_out}",
            cold=False,
        )
        print(f"  [find -printf]        cold={dt_find_cold:.4f}s | warm={dt_find_warm:.4f}s | lines={find_lines}")
        res["find_cold_s"] = round(dt_find_cold, 4)
        res["find_warm_s"] = round(dt_find_warm, 4)
        res["find_lines"] = find_lines

        # 1c. Python os.walk + os.lstat (cold)
        pywalk_out = out_dir / "pywalk.body"
        pywalk_code = (
            "import os, sys; root=sys.argv[1]; out=open(sys.argv[2],'w',buffering=1048576); "
            "c=0\n"
            "for dp, dns, fns in os.walk(root):\n"
            " for n in dns+fns:\n"
            "  p=os.path.join(dp,n)\n"
            "  st=os.lstat(p)\n"
            "  out.write(f'0|{p}|{st.st_ino}|{st.st_mode:o}|{st.st_uid}|{st.st_gid}|{st.st_size}|{int(st.st_atime)}|{int(st.st_mtime)}|{int(st.st_ctime)}|0\\n')\n"
            "  c+=1\n"
            "out.close(); print(c)"
        )
        dt_pywalk_cold, pywalk_stdout, _ = timed_cmd(
            ["python3", "-c", pywalk_code, str(mnt), str(pywalk_out)],
            cold=True,
        )
        print(f"  [python os.walk+stat] cold={dt_pywalk_cold:.4f}s | lines={pywalk_stdout.strip()}")
        res["pywalk_cold_s"] = round(dt_pywalk_cold, 4)
    finally:
        sh(["umount", str(mnt)])

    # 2. Sleuth Kit fls -r -m / (cold & warm)
    fls_out = out_dir / "fls.body"
    dt_fls_cold, _, _ = timed_cmd(f"fls -r -m / {img} > {fls_out}", cold=True)
    fls_lines = sum(1 for _ in open(fls_out, "rb"))
    dt_fls_warm, _, _ = timed_cmd(f"fls -r -m / {img} > {fls_out}", cold=False)
    print(f"  [TSK fls -r -m /]     cold={dt_fls_cold:.4f}s | warm={dt_fls_warm:.4f}s | lines={fls_lines}")
    res["fls_cold_s"] = round(dt_fls_cold, 4)
    res["fls_warm_s"] = round(dt_fls_warm, 4)
    res["fls_lines"] = fls_lines

    # 3. ext4_fastscan (C) --active-only (1t cold/warm, 4t cold)
    c_act_out = out_dir / "fastscan_active.body"
    dt_c_act_cold, _, err_c_act = timed_cmd(
        [FASTSCAN_BIN, "--device", str(img), "--active-only", "--threads", "1", "-o", str(c_act_out)],
        cold=True,
    )
    c_act_lines = sum(1 for _ in open(c_act_out, "rb"))
    dt_c_act_warm, _, _ = timed_cmd(
        [FASTSCAN_BIN, "--device", str(img), "--active-only", "--threads", "1", "-o", str(c_act_out)],
        cold=False,
    )
    dt_c_act_4t, _, _ = timed_cmd(
        [FASTSCAN_BIN, "--device", str(img), "--active-only", "--threads", "4", "-o", str(c_act_out)],
        cold=True,
    )
    print(f"  [C fastscan active]   cold(1t)={dt_c_act_cold:.4f}s | cold(4t)={dt_c_act_4t:.4f}s | warm(1t)={dt_c_act_warm:.4f}s | lines={c_act_lines}")
    for line in err_c_act.strip().splitlines():
        print(f"      {line}")
    res["c_active_cold_1t_s"] = round(dt_c_act_cold, 4)
    res["c_active_cold_4t_s"] = round(dt_c_act_4t, 4)
    res["c_active_warm_1t_s"] = round(dt_c_act_warm, 4)
    res["c_active_lines"] = c_act_lines
    res["c_active_stats"] = err_c_act.strip()

    # 4. ext4_fastscan (C) forensic + JBD2 (default; 1t cold, 4t cold, warm)
    c_for_out = out_dir / "fastscan_forensic.body"
    dt_c_for_cold, _, err_c_for = timed_cmd(
        [FASTSCAN_BIN, "--device", str(img), "--threads", "1", "-o", str(c_for_out)],
        cold=True,
    )
    c_for_lines = sum(1 for _ in open(c_for_out, "rb"))
    dt_c_for_4t, _, _ = timed_cmd(
        [FASTSCAN_BIN, "--device", str(img), "--threads", "4", "-o", str(c_for_out)],
        cold=True,
    )
    dt_c_for_warm, _, _ = timed_cmd(
        [FASTSCAN_BIN, "--device", str(img), "--threads", "1", "-o", str(c_for_out)],
        cold=False,
    )
    print(f"  [C fastscan forensic] cold(1t)={dt_c_for_cold:.4f}s | cold(4t)={dt_c_for_4t:.4f}s | warm(1t)={dt_c_for_warm:.4f}s | lines={c_for_lines}")
    for line in err_c_for.strip().splitlines():
        print(f"      {line}")
    res["c_forensic_cold_1t_s"] = round(dt_c_for_cold, 4)
    res["c_forensic_cold_4t_s"] = round(dt_c_for_4t, 4)
    res["c_forensic_warm_1t_s"] = round(dt_c_for_warm, 4)
    res["c_forensic_lines"] = c_for_lines
    res["c_forensic_stats"] = err_c_for.strip()

    # 5. Pure-Python ext4_fastscan.py (cold)
    if include_python:
        py_out = out_dir / "fastscan_py.body"
        dt_py_act, _, err_py_act = timed_cmd(
            ["python3", FASTSCAN_PY, "--active-only", "-o", str(py_out), str(img)],
            cold=True,
        )
        dt_py_for, _, err_py_for = timed_cmd(
            ["python3", FASTSCAN_PY, "--jbd2", "-o", str(py_out), str(img)],
            cold=True,
        )
        print(f"  [Py fastscan active]  cold={dt_py_act:.4f}s")
        print(f"  [Py fastscan forensic]cold={dt_py_for:.4f}s")
        for line in err_py_for.strip().splitlines():
            print(f"      {line}")
        res["py_active_cold_s"] = round(dt_py_act, 4)
        res["py_forensic_cold_s"] = round(dt_py_for, 4)

    # 6. e2image -Q (portable QCOW2 metadata snapshot) & e2image -r (raw sparse metadata)
    e2_qcow = out_dir / "meta.qcow2"
    e2_raw = out_dir / "meta.raw"
    for p in (e2_qcow, e2_raw):
        if p.exists():
            p.unlink()

    dt_e2q, _, _ = timed_cmd(["e2image", "-Q", str(img), str(e2_qcow)], cold=True)
    e2q_mb = os.path.getsize(e2_qcow) / (1024 * 1024)

    dt_e2r, _, _ = timed_cmd(["e2image", "-r", str(img), str(e2_raw)], cold=True)
    e2r_st = os.stat(e2_raw)
    e2r_actual_mb = e2r_st.st_blocks * 512 / (1024 * 1024)

    # Check gzip/zstd compressibility of e2image -Q (how small to ship over network)
    dt_gz, _, _ = timed_cmd(f"gzip -1 -c {e2_qcow} > {e2_qcow}.gz", cold=False)
    e2q_gz_mb = os.path.getsize(f"{e2_qcow}.gz") / (1024 * 1024)

    # Verify forensic completeness of e2image -r: does it preserve deleted inodes, slack dir entries, AND JBD2 journal?
    e2_verify_out = out_dir / "e2_verify.body"
    dt_e2_scan, _, err_e2_scan = timed_cmd(
        [FASTSCAN_BIN, "--device", str(e2_raw), "-o", str(e2_verify_out)],
        cold=True,
    )
    print(f"  [e2image -Q]          cold={dt_e2q:.4f}s | qcow2={e2q_mb:.2f} MiB | qcow2.gz={e2q_gz_mb:.2f} MiB (gzip={dt_gz:.2f}s)")
    print(f"  [e2image -r]          cold={dt_e2r:.4f}s | sparse_actual={e2r_actual_mb:.2f} MiB | fastscan(e2_raw)={dt_e2_scan:.4f}s")
    for line in err_e2_scan.strip().splitlines():
        if "[JBD2]" in line or "Inodes:" in line or "Entries:" in line:
            print(f"      [e2image-verify] {line}")

    res["e2image_qcow2_cold_s"] = round(dt_e2q, 4)
    res["e2image_qcow2_mb"] = round(e2q_mb, 2)
    res["e2image_qcow2_gz_mb"] = round(e2q_gz_mb, 2)
    res["e2image_raw_cold_s"] = round(dt_e2r, 4)
    res["e2image_raw_actual_mb"] = round(e2r_actual_mb, 2)
    res["e2image_verify_stats"] = err_e2_scan.strip()

    return res


def main() -> None:
    WORK.mkdir(parents=True, exist_ok=True)
    mnt = WORK / "mnt"
    all_results = []

    # Scenario A: 10 GB Realistic Active Server Disk (150k files, 10k dirs, scattered across block groups, 500 deleted files)
    img_a = WORK / "server_10gb.img"
    print("Building Scenario A: 10 GB scattered server disk (~150k files, ~10k dirs, 500 deleted)...", flush=True)
    meta_a = build_image(
        img_a,
        size_gb=10,
        mnt=mnt,
        num_top_dirs=100,
        sub_dirs_per_top=100,
        files_per_sub=15,
        scatter_mb_per_top=32,  # 100 * 32 MB = 3.2 GB of fallocated extents scattering dirs across ~30+ block groups!
        delete_count=500,
    )
    print(f"  Built Scenario A: {meta_a}", flush=True)
    res_a = run_scenario("A_10GB_150k_scattered", img_a, mnt, include_python=True)
    res_a["build_meta"] = meta_a
    all_results.append(res_a)

    # Copy the compact e2image -r metadata image (actually a 1 GB smaller image for Windows Python/dissect.extfs test)
    # Better: build a compact 2 GB test image in workspace for direct Windows .venv dissect.extfs vs ext4_fastscan.py benchmark!
    img_win = PROJ / "test_2gb_30k.img"
    print("\nBuilding Scenario W: 2 GB ext4 image in workspace for Windows .venv (dissect.extfs vs ext4_fastscan.py)...", flush=True)
    meta_w = build_image(
        WORK / "win_2gb.img",
        size_gb=2,
        mnt=mnt,
        num_top_dirs=40,
        sub_dirs_per_top=50,
        files_per_sub=15,
        scatter_mb_per_top=8,
        delete_count=200,
    )
    # Create e2image -r of Scenario W and copy as a compact raw image? No, e2image -r is sparse on NTFS or copy full small image!
    # Wait: 2 GB raw copy to NTFS takes 2 seconds, OR even better: 512 MB raw image with 30k files!
    shutil.copyfile(WORK / "win_2gb.img", img_win)
    print(f"  Copied 2 GB test image to {img_win}: {meta_w}", flush=True)

    # Scenario B: 100 GB Sparse Enterprise Disk (50k files across 800 block groups — tests INODE_UNINIT / itable_unused scaling!)
    img_b = WORK / "enterprise_100gb_sparse.img"
    print("\nBuilding Scenario B: 100 GB sparse enterprise disk (~50k files, 800 block groups)...", flush=True)
    meta_b = build_image(
        img_b,
        size_gb=100,
        mnt=mnt,
        num_top_dirs=50,
        sub_dirs_per_top=50,
        files_per_sub=20,
        scatter_mb_per_top=16,
        delete_count=300,
    )
    print(f"  Built Scenario B: {meta_b}", flush=True)
    res_b = run_scenario("B_100GB_50k_sparse", img_b, mnt, include_python=True)
    res_b["build_meta"] = meta_b
    all_results.append(res_b)

    out_json = PROJ / "benchmark_results.json"
    with open(out_json, "w") as f:
        json.dump(all_results, f, indent=2)
    print(f"\nSaved benchmark results to {out_json}", flush=True)


if __name__ == "__main__":
    main()
