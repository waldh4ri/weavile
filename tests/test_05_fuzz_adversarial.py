"""Deterministic ASan/UBSan adversarial fuzzing + saved regression corpus tests."""

from __future__ import annotations

import random
import struct
from pathlib import Path
import pytest

from conftest import REPO_ROOT, assert_clean_run, mounted_ext_image, run_cmd

CORPUS_DIR = REPO_ROOT / "tests" / "corpus"


@pytest.mark.fuzz
def test_degenerate_and_saved_corpus_inputs(built_binaries, tmp_path: Path):
    """Test degenerate edge inputs plus every saved binary regression file in tests/corpus/."""
    rng = random.Random(42)
    degenerates = {
        "empty_0B": b"",
        "tiny_512B": b"\xFF" * 512,
        "valid_magic_zero_geom": b"\x00" * 1024 + b"\x00" * 0x38 + b"\x53\xEF" + b"\x00" * 4096,
        "random_64K": rng.randbytes(65536),
    }
    for name, payload in degenerates.items():
        fp = tmp_path / f"{name}.img"
        fp.write_bytes(payload)
        p = run_cmd([str(built_binaries["asan"]), "--device", str(fp), "-o", "/dev/null"], check=False, timeout=10)
        assert_clean_run(p, allow_nonzero=True)

    if CORPUS_DIR.exists():
        for sample in sorted(CORPUS_DIR.glob("*.img")):
            p = run_cmd([
                str(built_binaries["asan"]), "--device", str(sample),
                "--max-mem-mb", "64", "-o", "/dev/null", "--events-out", "/dev/null", "--extents-out", "/dev/null",
            ], check=False, timeout=10)
            assert_clean_run(p, allow_nonzero=True)


@pytest.mark.fuzz
def test_adversarial_mutation_fuzz_150_cases(built_binaries, tmp_path: Path):
    """150 deterministic corruptions across SB, GDT, bitmaps, inodes, dirs, JBD2, and truncations under ASan+UBSan."""
    with mounted_ext_image("fuzz_seed", size_mb=32) as (img, mnt, _dev):
        (mnt / "d1").mkdir()
        for i in range(60):
            (mnt / "d1" / f"x_{i}.txt").write_bytes(b"fuzz")
        run_cmd(["sync"])
        for i in range(10):
            (mnt / "d1" / f"x_{i}.txt").unlink()
        run_cmd(["sync"])
        # Snapshot raw bytes while clean
        seed_bytes = img.read_bytes()

    rng = random.Random(20261217)
    fuzz_path = tmp_path / "mutated.img"
    regions = [
        ("superblock", 1024, 2048),
        ("gdt", 4096, 8192),
        ("bitmaps_and_itable", 8192, 512 * 1024),
        ("dirs_and_journal", 512 * 1024, len(seed_bytes)),
        ("truncation", 0, 0),
    ]

    for i in range(150):
        buf = bytearray(seed_bytes)
        rname, lo, hi = regions[i % len(regions)]
        if rname == "truncation":
            cut = rng.choice([1024, 1500, 2048, 4096, 8192, 65536, 500000])
            buf = buf[:cut]
        else:
            for _ in range(rng.randint(1, 32)):
                pos = rng.randint(lo, hi - 4)
                val = rng.choice([0, 0xFF, 0xFFFFFFFF, 0x7FFFFFFF, rng.getrandbits(32)])
                struct.pack_into("<I", buf, pos, val & 0xFFFFFFFF)

        fuzz_path.write_bytes(buf)
        p = run_cmd([
            str(built_binaries["asan"]), "--device", str(fuzz_path),
            "--max-mem-mb", "128", "-o", "/dev/null", "--events-out", "/dev/null", "--extents-out", "/dev/null",
        ], check=False, timeout=8)
        assert_clean_run(p, allow_nonzero=True)
