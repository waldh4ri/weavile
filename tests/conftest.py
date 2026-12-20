"""Shared pytest fixtures and assertion helpers for the Weavile test stack."""

from __future__ import annotations

import contextlib
import os
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Dict, Iterator, List, Tuple

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_C = REPO_ROOT / "src" / "weavile.c"
BUILD_DIR = Path("/var/tmp/weavile_pytest_build")
WORK_ROOT = Path("/var/tmp/weavile_pytest_work")


def require_root() -> None:
    if os.geteuid() != 0:
        pytest.skip("Requires root privileges (for loopback ext4 mounting / live block device tests)")


def run_cmd(cmd: List[str] | str, check: bool = True, timeout: int = 60) -> subprocess.CompletedProcess:
    return subprocess.run(
        cmd,
        shell=isinstance(cmd, str),
        check=check,
        text=True,
        capture_output=True,
        timeout=timeout,
    )


def assert_clean_run(proc: subprocess.CompletedProcess, allow_nonzero: bool = False) -> None:
    """Assert zero signal crashes and zero ASan/UBSan sanitizer violations."""
    assert proc.returncode >= 0, f"Process crashed with signal {-proc.returncode}!\nSTDERR:\n{proc.stderr}"
    for bad in ("AddressSanitizer", "UndefinedBehaviorSanitizer", "LeakSanitizer", "runtime error:"):
        assert bad not in proc.stderr, f"Sanitizer error ({bad}) detected!\nSTDERR:\n{proc.stderr}"
    if not allow_nonzero:
        assert proc.returncode == 0, f"Unexpected non-zero exit ({proc.returncode}):\nSTDERR:\n{proc.stderr}"


def snapshot_dmesg_errors() -> int:
    """Count critical kernel errors currently in dmesg (if dmesg is readable)."""
    p = subprocess.run(["dmesg"], text=True, capture_output=True)
    if p.returncode != 0:
        return 0
    bad_tokens = ("Oops", "BUG:", "Kernel panic", "Out of memory", "Killed process", "EXT4-fs error")
    return sum(1 for line in p.stdout.splitlines() if any(t in line for t in bad_tokens))


def parse_tsv(path: Path) -> Tuple[List[str], List[Dict[str, str]]]:
    """Strictly parse TSV output, asserting every row has exact header column count."""
    text = path.read_text(encoding="utf-8", errors="replace")
    lines = text.splitlines()
    assert lines, f"TSV file {path} is empty"
    header = lines[0].split("\t")
    rows: List[Dict[str, str]] = []
    for idx, line in enumerate(lines[1:], start=2):
        cols = line.split("\t")
        assert len(cols) == len(header), (
            f"TSV schema corruption at line {idx}: expected {len(header)} cols, got {len(cols)}: {line!r}"
        )
        rows.append(dict(zip(header, cols)))
    return header, rows


def parse_bodyfile(path: Path) -> List[List[str]]:
    """Strictly parse Sleuth Kit bodyfile output (11 pipe-delimited columns per row)."""
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    rows: List[List[str]] = []
    for idx, line in enumerate(lines, start=1):
        cols = line.split("|")
        assert len(cols) == 11, (
            f"Bodyfile schema corruption at line {idx}: expected 11 cols, got {len(cols)}: {line!r}"
        )
        rows.append(cols)
    return rows


@pytest.fixture(scope="session")
def built_binaries() -> Dict[str, Path]:
    """Always compile fresh binaries from current src/weavile.c with -Wall -Wextra -Werror."""
    BUILD_DIR.mkdir(parents=True, exist_ok=True)
    WORK_ROOT.mkdir(parents=True, exist_ok=True)

    static_bin = BUILD_DIR / "weavile"
    asan_bin = BUILD_DIR / "weavile-asan"
    glibc_bin = BUILD_DIR / "weavile-glibc"

    if shutil.which("musl-gcc"):
        run_cmd([
            "musl-gcc", "-O3", "-static", "-Wall", "-Wextra", "-Werror", "-pthread",
            str(SRC_C), "-o", str(static_bin),
        ])
        run_cmd(["strip", str(static_bin)])
    else:
        run_cmd([
            "gcc", "-O3", "-static", "-Wall", "-Wextra", "-Werror", "-pthread",
            str(SRC_C), "-o", str(static_bin),
        ])

    run_cmd([
        "gcc", "-O1", "-g", "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
        "-Wall", "-Wextra", "-Werror", "-pthread",
        str(SRC_C), "-o", str(asan_bin),
    ])

    run_cmd([
        "gcc", "-O3", "-Wall", "-Wextra", "-Werror", "-pthread",
        str(SRC_C), "-o", str(glibc_bin),
    ])

    return {"static": static_bin, "asan": asan_bin, "glibc": glibc_bin}


@contextlib.contextmanager
def mounted_ext_image(
    name: str,
    size_mb: int = 64,
    mkfs_cmd: List[str] | None = None,
) -> Iterator[Tuple[Path, Path, str]]:
    """Create a sparse ext2/3/4 image, mount it live via loop device, and guarantee cleanup."""
    require_root()
    td = Path(tempfile.mkdtemp(prefix=f"ext4_{name}_", dir=str(WORK_ROOT)))
    img = td / f"{name}.img"
    mnt = td / "mnt"
    mnt.mkdir()

    try:
        with open(img, "wb") as f:
            f.truncate(size_mb * 1024 * 1024)
        cmd = list(mkfs_cmd) if mkfs_cmd else ["mkfs.ext4", "-q", "-F", "-b", "4096"]
        run_cmd(cmd + [str(img)], timeout=120)
        run_cmd(["mount", "-o", "loop", str(img), str(mnt)])
        dev = run_cmd(["findmnt", "-n", "-o", "SOURCE", str(mnt)]).stdout.strip()
        yield img, mnt, dev
    finally:
        subprocess.run(["umount", "-f", str(mnt)], stderr=subprocess.DEVNULL)
        shutil.rmtree(td, ignore_errors=True)
