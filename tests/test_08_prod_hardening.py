"""Production server kernel, mount-option, device-mapper, fscrypt, and Lockdown LSM hardening tests."""

from __future__ import annotations

import gzip
import os
import re
import shutil
import struct
import subprocess
import time
import urllib.request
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

PROD_KERNEL_CACHE = Path("/var/tmp/weavile_prod_kernel")


@pytest.mark.fast
@pytest.mark.parametrize(
    "label,mount_opts",
    [
        ("lazytime_commit600", "loop,lazytime,commit=600"),
        ("data_journal",       "loop,data=journal"),
        ("cis_noatime_nodev",  "loop,noatime,nodiratime,nodev,nosuid"),
    ],
)
def test_prod_mount_options_live(built_binaries, tmp_path: Path, label: str, mount_opts: str):
    """Verify live accuracy & JBD2 parsing under real production ext4 mount options."""
    require_root()
    img = tmp_path / f"{label}.img"
    mnt = tmp_path / "mnt"
    mnt.mkdir()
    with open(img, "wb") as f:
        f.truncate(128 * 1024 * 1024)
    run_cmd(["mkfs.ext4", "-q", "-F", "-b", "4096", str(img)])
    run_cmd(["mount", "-o", mount_opts, str(img), str(mnt)])
    try:
        (mnt / "app").mkdir()
        for i in range(40):
            # Include binary data in files to exercise data=journal filtering
            (mnt / "app" / f"data_{i:02d}.bin").write_bytes(b"\x02\x00\x00\x00\x0c\x00\x01\x02.\x00\x00\x00" + os.urandom(512))
        run_cmd(["sync"])
        # Update timestamp explicitly under lazytime (stays in VFS RAM until syncfs!)
        target = mnt / "app" / "data_00.bin"
        os.utime(target, ns=(1720000111_000000000, 1720000222_000000000))
        # Delete 5 files under commit=600 / data=journal
        for i in range(1, 6):
            (mnt / "app" / f"data_{i:02d}.bin").unlink()

        out_tsv = tmp_path / f"{label}.tsv"
        events_tsv = tmp_path / f"{label}_events.tsv"
        p = run_cmd([
            str(built_binaries["asan"]), "--mount", str(mnt), "--sync",
            "-o", str(out_tsv), "--events-out", str(events_tsv),
        ])
        assert_clean_run(p)
        _h, rows = parse_tsv(out_tsv)
        parse_tsv(events_tsv)

        by_path = {r["path"]: r for r in rows if r["status"] == "ACTIVE"}
        assert len([k for k in by_path if "/app/data_" in k]) == 35
        # Verify lazytime timestamp was flushed by syncfs() and captured accurately
        assert by_path[str(target)]["mtime"].startswith("1720000222.")
        # Verify deleted files were captured
        del_rows = [r for r in rows if r["status"] in ("DELETED_JBD2_RECOVERED", "DELETED_SLACK", "ORPHAN_DELETED")]
        assert len(del_rows) >= 5
    finally:
        subprocess.run(["umount", "-f", str(mnt)], stderr=subprocess.DEVNULL)


@pytest.mark.fast
def test_readonly_mounted_ext4(built_binaries, tmp_path: Path):
    """Verify Weavile works cleanly on read-only mounted filesystems (e.g., /boot or immutable /usr)."""
    require_root()
    img = tmp_path / "ro.img"
    mnt = tmp_path / "mnt"
    mnt.mkdir()
    with open(img, "wb") as f:
        f.truncate(64 * 1024 * 1024)
    run_cmd(["mkfs.ext4", "-q", "-F", "-b", "4096", str(img)])
    run_cmd(["mount", "-o", "loop", str(img), str(mnt)])
    (mnt / "kernel.bin").write_bytes(b"vmlinuz")
    run_cmd(["umount", str(mnt)])

    run_cmd(["mount", "-o", "loop,ro", str(img), str(mnt)])
    try:
        out_tsv = tmp_path / "ro.tsv"
        p = run_cmd([str(built_binaries["asan"]), "--mount", str(mnt), "-o", str(out_tsv)])
        assert_clean_run(p)
        _h, rows = parse_tsv(out_tsv)
        assert any(r["path"].endswith("/kernel.bin") and r["status"] == "ACTIVE" for r in rows)
    finally:
        subprocess.run(["umount", "-f", str(mnt)], stderr=subprocess.DEVNULL)


@pytest.mark.fast
def test_collector_exit_code_perm_denied(built_binaries):
    """Verify EACCES opening raw block device returns structured exit code 3 (WEAVILE_EXIT_PERM)."""
    require_root()
    pdir = Path(f"/tmp/weavile_perm_test_{os.getpid()}")
    pdir.mkdir(parents=True, exist_ok=True)
    os.chmod(pdir, 0o755)
    try:
        locked = pdir / "locked_dev.img"
        locked.write_bytes(b"\x00" * 65536)
        os.chmod(locked, 0o000)
        bin_copy = pdir / "weavile_test"
        shutil.copy2(built_binaries["static"], bin_copy)
        os.chmod(bin_copy, 0o755)

        p = run_cmd(
            ["su", "-s", "/bin/sh", "nobody", "-c", f"{bin_copy} --device {locked} -o /dev/null"],
            check=False,
        )
        assert p.returncode == 3, f"Expected WEAVILE_EXIT_PERM (3), got {p.returncode}:\n{p.stderr}"
        assert "[ERR][PERM]" in p.stderr
    finally:
        shutil.rmtree(pdir, ignore_errors=True)


@pytest.mark.fast
def test_fscrypt_encrypted_directory_flag_and_safe_output(built_binaries, tmp_path: Path):
    """Simulate an fscrypt-encrypted directory (EXT4_ENCRYPT_FL) with high-entropy ciphertext dirents."""
    require_root()
    img = tmp_path / "fscrypt_sim.img"
    mnt = tmp_path / "mnt"
    mnt.mkdir()
    with open(img, "wb") as f:
        f.truncate(64 * 1024 * 1024)
    run_cmd(["mkfs.ext4", "-q", "-F", "-b", "4096", str(img)])
    run_cmd(["mount", "-o", "loop", str(img), str(mnt)])
    (mnt / "vault").mkdir()
    (mnt / "vault" / "secret_doc.pdf").write_bytes(b"ciphertext")
    vault_ino = os.stat(mnt / "vault").st_ino
    run_cmd(["umount", str(mnt)])

    # Set EXT4_ENCRYPT_FL (0x00000800) on /vault's raw inode & replace dirent name with random ciphertext
    data = bytearray(img.read_bytes())
    gdt_it_blk = struct.unpack_from("<I", data, 4096 + 8)[0]
    inode_off = gdt_it_blk * 4096 + (vault_ino - 1) * 256
    old_flags = struct.unpack_from("<I", data, inode_off + 0x20)[0]
    struct.pack_into("<I", data, inode_off + 0x20, old_flags | 0x00000800)
    # Find directory block of /vault from inline extent leaf (i_block + 12)
    dir_blk = struct.unpack_from("<I", data, inode_off + 0x28 + 12 + 8)[0]
    boff = dir_blk * 4096
    pos = data.find(b"secret_doc.pdf", boff, boff + 4096)
    assert pos > 0
    # Overwrite plaintext filename with raw binary ciphertext (including \t, \n, \x00-free high-entropy bytes)
    cipher_name = bytes([0x9F, 0x09, 0x0A, 0xFE, 0x7C, 0xA1, 0x0D, 0xB3, 0xC4, 0xD5, 0xE6, 0xF7, 0x11, 0x22])
    data[pos : pos + len(cipher_name)] = cipher_name
    img.write_bytes(data)

    out_tsv = tmp_path / "fscrypt.tsv"
    p = run_cmd([str(built_binaries["asan"]), "--device", str(img), "-o", str(out_tsv)])
    assert_clean_run(p)
    _h, rows = parse_tsv(out_tsv)

    vault_row = next(r for r in rows if r["path"] == "/vault")
    assert "E" in vault_row["flags"], f"Expected 'E' in fscrypt dir flags, got {vault_row['flags']}"
    enc_child = next((r for r in rows if "<FSCRYPT_ENC:len=14:hex=9f090afe7ca10db3c4d5e6f7>" in r["path"]), None)
    assert enc_child is not None, f"Encrypted dirent not tagged cleanly:\n{rows}"
    assert enc_child["size"] == "10"  # Unencrypted inode size still preserved!


@pytest.mark.safety
def test_device_mapper_live_mount(built_binaries, tmp_path: Path):
    """Test Weavile on a live Linux device-mapper (/dev/mapper/...) block device (LVM/LUKS/dm-thin layer)."""
    require_root()
    if not shutil.which("dmsetup"):
        pytest.skip("dmsetup not available")

    img = tmp_path / "dm_backing.img"
    mnt = tmp_path / "dm_mnt"
    mnt.mkdir()
    with open(img, "wb") as f:
        f.truncate(64 * 1024 * 1024)
    loop_dev = run_cmd(["losetup", "--find", "--show", str(img)]).stdout.strip()
    dm_name = f"weavile_dm_{os.getpid()}"
    dm_path = f"/dev/mapper/{dm_name}"

    try:
        sectors = 64 * 1024 * 2  # 64 MiB in 512B sectors
        p_dm = run_cmd(["dmsetup", "create", dm_name, "--table", f"0 {sectors} linear {loop_dev} 0"], check=False)
        if p_dm.returncode != 0:
            pytest.skip(f"dmsetup linear target unavailable in this kernel: {p_dm.stderr.strip()}")
        run_cmd(["mkfs.ext4", "-q", "-F", "-b", "4096", dm_path])
        run_cmd(["mount", dm_path, str(mnt)])
        try:
            (mnt / "lvm_app").mkdir()
            for i in range(30):
                (mnt / "lvm_app" / f"vol_{i}.dat").write_bytes(b"dm_data")
            run_cmd(["sync"])
            (mnt / "lvm_app" / "vol_0.dat").unlink()

            out_tsv = tmp_path / "dm.tsv"
            events_tsv = tmp_path / "dm_events.tsv"
            p = run_cmd([str(built_binaries["static"]), "--mount", str(mnt), "-o", str(out_tsv), "--events-out", str(events_tsv)])
            assert_clean_run(p)
            _h, rows = parse_tsv(out_tsv)
            active = [r for r in rows if r["status"] == "ACTIVE" and "/lvm_app/vol_" in r["path"]]
            assert len(active) == 29
            assert any(r["path"].endswith("/vol_0.dat") and r["status"] == "DELETED_JBD2_RECOVERED" for r in rows)
        finally:
            subprocess.run(["umount", "-f", str(mnt)], stderr=subprocess.DEVNULL)
    finally:
        subprocess.run(["dmsetup", "remove", dm_name], stderr=subprocess.DEVNULL)
        subprocess.run(["losetup", "-d", loop_dev], stderr=subprocess.DEVNULL)


PROD_LOCKDOWN_INIT = r"""#!/bin/sh
export PATH=/bin:/sbin:/usr/bin:/usr/sbin
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev
mount -t securityfs securityfs /sys/kernel/security 2>/dev/null || true

# Apply CIS /proc hidepid=2 hardening!
mount -o remount,hidepid=2 /proc 2>/dev/null || true

mkdir -p /mnt/lazy /mnt/dj /tmp
KVER=$(uname -r)
LOCKDOWN=$(cat /sys/kernel/security/lockdown 2>/dev/null || echo "unsupported")

for m in virtio virtio_ring virtio_pci_legacy_dev virtio_pci_modern_dev virtio_pci virtio_blk crc16 libcrc32c crc32c_generic crc32c-intel crc32c mbcache jbd2 ext4; do
    modprobe "$m" 2>/dev/null || true
done

i=0
while [ ! -b /dev/vda ] && [ $i -lt 40 ]; do sleep 0.1; i=$((i+1)); done

# Mount vda with lazytime + commit=600, and vdb with data=journal!
mount -t ext4 -o lazytime,commit=600,noatime /dev/vda /mnt/lazy || { echo "PROD_FAIL|reason=mount_vda"; poweroff -f; }
mount -t ext4 -o data=journal /dev/vdb /mnt/dj || { echo "PROD_FAIL|reason=mount_vdb"; poweroff -f; }

mkdir -p /mnt/lazy/svc /mnt/dj/db
i=1
while [ $i -le 40 ]; do
    echo "svc_$i" > "/mnt/lazy/svc/f_${i}.log"
    echo "db_$i" > "/mnt/dj/db/tbl_${i}.ibd"
    i=$((i+1))
done
sync
i=1
while [ $i -le 5 ]; do
    rm -f "/mnt/lazy/svc/f_${i}.log"
    rm -f "/mnt/dj/db/tbl_${i}.ibd"
    i=$((i+1))
done

# Run Weavile --all under lockdown=confidentiality + AppArmor + hidepid=2 + init_on_alloc/free!
/bin/weavile --all --max-mem-mb 64 -o /tmp/catalog.tsv --events-out /tmp/events.tsv 2>/tmp/catalog.err
RC=$?

LAZY_ACT=$(grep -cE '^/mnt/lazy	ACTIVE	.*f_[0-9]+\.log' /tmp/catalog.tsv)
DJ_ACT=$(grep -cE '^/mnt/dj	ACTIVE	.*tbl_[0-9]+\.ibd' /tmp/catalog.tsv)
DEL_JBD2=$(grep -c 'DELETED_JBD2_RECOVERED' /tmp/catalog.tsv)
EVENTS=$(wc -l < /tmp/events.tsv 2>/dev/null || echo 0)
DMESG_ERR=$(dmesg | grep -ciE 'Oops|BUG:|Kernel panic|Out of memory|Killed process|EXT4-fs error|Call Trace' || true)

echo "PROD_RESULT|kernel=$KVER|lockdown=$LOCKDOWN|rc=$RC|lazy_act=$LAZY_ACT|dj_act=$DJ_ACT|del_jbd2=$DEL_JBD2|events=$EVENTS|dmesg_err=$DMESG_ERR"
umount /mnt/lazy /mnt/dj 2>/dev/null || true
poweroff -f
"""


def _ensure_debian_prod_kernel() -> tuple[Path, Path]:
    ext = PROD_KERNEL_CACHE / "extracted"
    vmlinuz_list = list((ext / "boot").glob("vmlinuz-*")) if (ext / "boot").exists() else []
    if not vmlinuz_list:
        PROD_KERNEL_CACHE.mkdir(parents=True, exist_ok=True)
        # Fetch official signed Debian 6.12 cloud kernel directly over HTTPS (works on Ubuntu/Debian/CI alike)
        pool_url = "https://deb.debian.org/debian/pool/main/l/linux-signed-amd64/"
        html = urllib.request.urlopen(pool_url, timeout=20).read().decode("utf-8", "ignore")
        matches = sorted(set(re.findall(r'linux-image-6\.12\.[^"<>]+?cloud-amd64_[^"<>]+?_amd64\.deb', html)))
        assert matches, f"No Debian 6.12 cloud kernel .deb found at {pool_url}"
        deb_name = matches[-1]
        deb_path = PROD_KERNEL_CACHE / deb_name
        if not deb_path.exists():
            urllib.request.urlretrieve(pool_url + deb_name, deb_path)
        ext.mkdir(parents=True, exist_ok=True)
        run_cmd(["dpkg-deb", "-x", str(deb_path), str(ext)], timeout=120)
        vmlinuz_list = list((ext / "boot").glob("vmlinuz-*"))
    mod_base = (ext / "usr" / "lib" / "modules") if (ext / "usr" / "lib" / "modules").exists() else (ext / "lib" / "modules")
    mod_root = next(mod_base.iterdir())
    return vmlinuz_list[0], mod_root


@pytest.mark.kernel_matrix
def test_real_prod_debian_cloud_kernel_lockdown_confidentiality(built_binaries, tmp_path: Path):
    """Boot REAL Debian Production Cloud Kernel (6.12) with lockdown=confidentiality + AppArmor + KSPP + hidepid=2."""
    if not shutil.which("qemu-system-x86_64") or not Path("/bin/busybox").exists():
        pytest.skip("Requires qemu-system-x86_64 and busybox-static")

    vmlinuz, mod_root = _ensure_debian_prod_kernel()

    # Build initramfs using Debian prod kernel's modules
    staging = tmp_path / "initrd_stage"
    for d in ["bin", "sbin", "usr/bin", "usr/sbin", "proc", "sys", "dev", "tmp", f"lib/modules/{mod_root.name}"]:
        (staging / d).mkdir(parents=True, exist_ok=True)
    bb = staging / "bin" / "busybox"
    shutil.copy2("/bin/busybox", bb)
    os.chmod(bb, 0o755)
    for app in ["sh", "mount", "umount", "mkdir", "rm", "sync", "sleep", "cat", "grep", "wc", "dmesg", "uname", "poweroff", "modprobe", "insmod"]:
        os.symlink("busybox", staging / "bin" / app)
    shutil.copy2(built_binaries["static"], staging / "bin" / "weavile")
    os.chmod(staging / "bin" / "weavile", 0o755)

    dst_mod = staging / "lib" / "modules" / mod_root.name
    for root, _dirs, files in os.walk(mod_root):
        rel = os.path.relpath(root, mod_root)
        for fn in files:
            src_f = Path(root) / fn
            if rel == "." and fn.startswith("modules."):
                shutil.copy2(src_f, dst_mod / fn)
                continue
            if not any(k in fn for k in ["virtio", "crc", "mbcache", "jbd2", "ext4", "crypto"]):
                continue
            out_dir = dst_mod / rel
            out_dir.mkdir(parents=True, exist_ok=True)
            if fn.endswith(".ko"):
                shutil.copy2(src_f, out_dir / fn)
            elif fn.endswith(".ko.xz"):
                with open(out_dir / fn[:-3], "wb") as out:
                    subprocess.run(["xz", "-d", "-c", str(src_f)], stdout=out, check=True)
            elif fn.endswith(".ko.zst"):
                run_cmd(["zstd", "-d", "-q", "-f", str(src_f), "-o", str(out_dir / fn[:-4])])
            elif fn.endswith(".ko.gz"):
                with gzip.open(src_f, "rb") as gz, open(out_dir / fn[:-3], "wb") as out:
                    shutil.copyfileobj(gz, out)

    subprocess.run(["depmod", "-b", str(staging), mod_root.name], stderr=subprocess.DEVNULL)
    init_f = staging / "init"
    init_f.write_text(PROD_LOCKDOWN_INIT)
    os.chmod(init_f, 0o755)

    initrd = tmp_path / "prod_initrd.cpio.gz"
    subprocess.run(f"cd {staging} && find . -print0 | cpio --null -ov --format=newc 2>/dev/null | gzip -1 > {initrd}", shell=True, check=True)

    disk_a = tmp_path / "lazy.img"
    disk_b = tmp_path / "dj.img"
    for dk in (disk_a, disk_b):
        with open(dk, "wb") as f:
            f.truncate(128 * 1024 * 1024)
        run_cmd(["mkfs.ext4", "-q", "-F", "-b", "4096", str(dk)])

    cmd = [
        "qemu-system-x86_64", "-m", "384M", "-smp", "2", "-nographic", "-no-reboot",
        "-kernel", str(vmlinuz), "-initrd", str(initrd),
        "-append", "console=ttyS0 quiet panic=-1 rdinit=/init lockdown=confidentiality apparmor=1 security=apparmor init_on_alloc=1 init_on_free=1 slab_nomerge",
        "-drive", f"file={disk_a},format=raw,if=virtio",
        "-drive", f"file={disk_b},format=raw,if=virtio",
    ]
    if Path("/dev/kvm").exists():
        cmd += ["-enable-kvm", "-cpu", "host"]

    p = subprocess.run(cmd, text=True, capture_output=True, timeout=60)
    res_line = next(
        (l[l.index("PROD_RESULT|"):].strip() for l in p.stdout.replace("\r", "\n").splitlines() if "PROD_RESULT|" in l),
        None,
    )
    assert res_line is not None, f"Prod kernel did not emit PROD_RESULT:\n{p.stdout[-1000:]}"

    parts = dict(kv.split("=", 1) for kv in res_line.split("|")[1:] if "=" in kv)
    assert "[confidentiality]" in parts["lockdown"], f"Lockdown confidentiality not active: {parts['lockdown']}"
    assert parts["rc"] == "0", f"Weavile failed under lockdown=confidentiality: {res_line}"
    assert int(parts["lazy_act"]) == 35
    assert int(parts["dj_act"]) == 35
    assert int(parts["del_jbd2"]) == 10, f"Expected 10 JBD2 recovered files across both mounts: {res_line}"
    assert int(parts["events"]) > 50
    assert int(parts["dmesg_err"]) == 0, f"Kernel dmesg errors detected under prod hardening: {res_line}"
