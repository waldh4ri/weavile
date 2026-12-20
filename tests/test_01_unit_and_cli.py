"""Unit and CLI contract tests for Weavile."""

from __future__ import annotations

from pathlib import Path
import pytest

from conftest import assert_clean_run, mounted_ext_image, parse_bodyfile, parse_tsv, run_cmd


@pytest.mark.fast
def test_cli_no_args_prints_usage(built_binaries):
    p = run_cmd([str(built_binaries["asan"])], check=False)
    assert_clean_run(p, allow_nonzero=True)
    assert p.returncode == 1
    assert "Usage:" in p.stderr


@pytest.mark.fast
def test_cli_invalid_flag(built_binaries):
    p = run_cmd([str(built_binaries["asan"]), "--totally-unknown-flag"], check=False)
    assert_clean_run(p, allow_nonzero=True)
    assert p.returncode == 1


@pytest.mark.fast
def test_cli_nonexistent_device(built_binaries):
    p = run_cmd([str(built_binaries["asan"]), "--device", "/nonexistent/ext4.img"], check=False)
    assert_clean_run(p, allow_nonzero=True)
    assert p.returncode != 0


@pytest.mark.fast
def test_cli_nonexistent_mount(built_binaries):
    p = run_cmd([str(built_binaries["asan"]), "--mount", "/nonexistent_mount_xyz"], check=False)
    assert_clean_run(p, allow_nonzero=True)
    assert p.returncode == 1


@pytest.mark.fast
def test_cli_non_ext4_file_rejected_cleanly(built_binaries, tmp_path: Path):
    bogus = tmp_path / "not_ext4.img"
    bogus.write_bytes(b"NTFS    " + b"\x00" * 65536)
    p = run_cmd([str(built_binaries["asan"]), "--device", str(bogus)], check=False)
    assert_clean_run(p, allow_nonzero=True)
    assert p.returncode != 0
    assert "not a valid ext2/3/4" in p.stderr


@pytest.mark.fast
def test_output_formats_tsv_bodyfile_stdout_and_none(built_binaries, tmp_path: Path):
    with mounted_ext_image("cli_formats", size_mb=64) as (_img, mnt, _dev):
        (mnt / "alpha.txt").write_text("hello")
        (mnt / "sub").mkdir()
        (mnt / "sub" / "beta.bin").write_bytes(b"123456")

        # 1. TSV to file
        tsv_out = tmp_path / "out.tsv"
        p = run_cmd([str(built_binaries["asan"]), "--mount", str(mnt), "--format", "tsv", "-o", str(tsv_out)])
        assert_clean_run(p)
        hdr, rows = parse_tsv(tsv_out)
        assert hdr == [
            "mount", "status", "inode", "mode", "flags", "uid", "gid", "links",
            "size", "atime", "mtime", "ctime", "crtime", "dtime", "path", "symlink_target",
            "generation", "blocks", "xattrs",
        ]
        paths = {r["path"] for r in rows if r["status"] == "ACTIVE"}
        assert f"{mnt}/alpha.txt" in paths
        assert f"{mnt}/sub/beta.bin" in paths

        # 2. Bodyfile to file
        bf_out = tmp_path / "out.body"
        p2 = run_cmd([str(built_binaries["asan"]), "--mount", str(mnt), "--format", "bodyfile", "-o", str(bf_out)])
        assert_clean_run(p2)
        bf_rows = parse_bodyfile(bf_out)
        assert any(r[1].endswith("/alpha.txt") for r in bf_rows)

        # 3. Streaming directly to stdout (-o -)
        p3 = run_cmd([str(built_binaries["static"]), "--mount", str(mnt), "--format", "tsv", "-o", "-"])
        assert_clean_run(p3)
        assert "alpha.txt" in p3.stdout and "beta.bin" in p3.stdout

        # 4. --format none
        p4 = run_cmd([str(built_binaries["asan"]), "--mount", str(mnt), "--format", "none"])
        assert_clean_run(p4)
        assert p4.stdout == ""
        assert "[DBG " not in p4.stderr

        # 5. --debug streams step-by-step triage trace strictly to stderr without polluting stdout
        p5 = run_cmd([str(built_binaries["asan"]), "--mount", str(mnt), "--debug", "-o", "-"])
        assert_clean_run(p5)
        for phase in ("[INIT]", "[DISCOVER]", "[TARGET]", "[PASS0]", "[PASS1]", "[PASS2]", "[PASS2.5]", "[JBD2]", "[PASS3]"):
            assert phase in p5.stderr, f"Missing debug phase {phase} in stderr"
        assert "[DBG " not in p5.stdout
        assert p5.stdout.startswith("mount\tstatus\tinode\t")
        assert "alpha.txt" in p5.stdout and "beta.bin" in p5.stdout
