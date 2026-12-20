"""Real multi-kernel QEMU/KVM live matrix (Linux 3.10 -> 6.12) as parameterized pytest cases.

Alpine linux-virt kernels cover the LTS lines from 4.19; the CentOS 7 (3.10) and Debian 9 (4.9) distribution kernels cover
the oldest kernels still found on production hosts. Each kernel gets an ext4 that it can mount: 3.10 predates
metadata_csum, and only kernels from 5.15 or so know orphan_file.
"""

from __future__ import annotations

import gzip
import lzma
import os
import re
import shutil
import struct
import subprocess
import time
import urllib.request
from pathlib import Path
import pytest

from conftest import run_cmd

KERNEL_CACHE = Path("/var/tmp/kernel_matrix")
MKFS_MODERN = ["-O", "^orphan_file,^metadata_csum_seed"]
MKFS_NO_CSUM = ["-O", "^orphan_file,^metadata_csum_seed,^metadata_csum"]
KERNELS = [
    ("3.10-centos7", "https://vault.centos.org/7.9.2009/os/x86_64/Packages/kernel-3.10.0-1160.el7.x86_64.rpm", MKFS_NO_CSUM),
    ("4.9-debian9", "https://archive.debian.org/debian/pool/main/l/linux/linux-image-4.9.0-13-amd64_4.9.228-1_amd64.deb",
     MKFS_MODERN),
    ("4.19-lts", "alpine:v3.10", MKFS_MODERN),
    ("5.4-lts",  "alpine:v3.12", MKFS_MODERN),
    ("5.10-lts", "alpine:v3.14", MKFS_MODERN),
    ("5.15-lts", "alpine:v3.16", MKFS_MODERN),
    ("6.1-lts",  "alpine:v3.18", MKFS_MODERN),
    ("6.6-lts",  "alpine:v3.20", MKFS_MODERN),
    ("6.12-lts", "alpine:v3.21", MKFS_MODERN),
]
# Old kernels can panic patching their own text (text_poke) when KVM passes a recent host CPU through; give them a
# conservative virtual CPU instead (still accelerated by KVM)
QEMU_CPU = {"4.9-debian9": "kvm64"}

INIT_SCRIPT = r"""#!/bin/sh
export PATH=/bin:/sbin:/usr/bin:/usr/sbin
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev
mkdir -p /mnt/live /tmp

KVER=$(uname -r)
for m in virtio virtio_ring virtio_pci_legacy_dev virtio_pci_modern_dev virtio_pci virtio_blk crc16 libcrc32c crc32c_generic crc32c-intel crc32c mbcache jbd2 ext4; do
    modprobe "$m" 2>/dev/null || true
done

i=0
while [ ! -b /dev/vda ] && [ $i -lt 30 ]; do sleep 0.1; i=$((i+1)); done
mount -t ext4 /dev/vda /mnt/live || { echo "MATRIX_FAIL|kernel=$KVER|reason=mount_failed"; poweroff -f; }

mkdir -p /mnt/live/app/logs /mnt/live/churn
i=1
while [ $i -le 120 ]; do
    echo "payload_$i" > "/mnt/live/app/logs/entry_${i}.log"
    i=$((i+1))
done
ln -s /usr/bin/target_bin /mnt/live/app/fast_link
sync
i=1
while [ $i -le 10 ]; do rm -f "/mnt/live/app/logs/entry_${i}.log"; i=$((i+1)); done

# Phase 1: Deterministic live forensic fidelity check (active + deleted + JBD2 journal events)
/bin/weavile --all --max-mem-mb 64 -o /tmp/catalog1.tsv --events-out /tmp/events1.tsv 2>/tmp/catalog1.err
RC1=$?

ACTIVE=$(grep -cE '	ACTIVE	.*entry_[0-9]+\.log' /tmp/catalog1.tsv)
SYM=$(grep -c 'fast_link	/usr/bin/target_bin' /tmp/catalog1.tsv)
DEL_JBD2=$(grep -c 'DELETED_JBD2_RECOVERED' /tmp/catalog1.tsv)
DEL_SLACK=$(grep -c 'DELETED_SLACK' /tmp/catalog1.tsv)
DEL_ORPH=$(grep -c 'ORPHAN_DELETED' /tmp/catalog1.tsv)
EVENTS=$(wc -l < /tmp/events1.tsv 2>/dev/null || echo 0)

# Phase 2: Live concurrent write/rename/unlink stress test
(
    c=0
    while [ $c -lt 300 ]; do
        echo "hot_$c" > "/mnt/live/churn/w_$((c % 20)).tmp" 2>/dev/null
        mv "/mnt/live/churn/w_$((c % 20)).tmp" "/mnt/live/churn/w_$((c % 20)).dat" 2>/dev/null
        c=$((c+1))
    done
) &
WPID=$!

/bin/weavile --all --max-mem-mb 64 -o /tmp/catalog2.tsv 2>/tmp/catalog2.err
RC2=$?
wait $WPID 2>/dev/null || true

ACTIVE2=$(grep -cE '	ACTIVE	.*entry_[0-9]+\.log' /tmp/catalog2.tsv)
DMESG_ERR=$(dmesg | grep -ciE 'Oops|BUG:|Kernel panic|Out of memory|Killed process|EXT4-fs error|Call Trace' || true)

RC=$((RC1 + RC2))
echo "MATRIX_RESULT|kernel=$KVER|rc=$RC|active=$ACTIVE|active2=$ACTIVE2|sym=$SYM|del_jbd2=$DEL_JBD2|del_slack=$DEL_SLACK|del_orph=$DEL_ORPH|events=$EVENTS|dmesg_err=$DMESG_ERR"
umount /mnt/live 2>/dev/null || true
poweroff -f
"""


def _extract_rpm(rpm: Path, dest: Path) -> None:
    """An RPM is a 96-byte lead, a signature header padded to 8 bytes, a header, then a compressed cpio archive."""
    data = rpm.read_bytes()
    off = 96
    for padded in (True, False):
        assert data[off:off + 3] == b"\x8e\xad\xe8", f"{rpm} is not an RPM"
        nindex, hsize = struct.unpack(">II", data[off + 8:off + 16])
        off += 16 + 16 * nindex + hsize
        if padded:
            off = (off + 7) & ~7
    payload = data[off:]
    if payload[:6] == b"\xfd7zXZ\x00":
        cpio = lzma.decompress(payload)
    elif payload[:2] == b"\x1f\x8b":
        cpio = gzip.decompress(payload)
    else:
        cpio = subprocess.run(["zstd", "-d", "-c"], input=payload, capture_output=True, check=True).stdout
    subprocess.run(["cpio", "-idm", "--quiet", "--no-absolute-filenames"], input=cpio, cwd=dest, check=True)


def _fetch(url: str, dest: Path | None = None) -> bytes:
    """Downloads with retries: mirrors time out now and then."""
    for attempt in range(4):
        try:
            with urllib.request.urlopen(url, timeout=60) as r:
                data = r.read()
            if dest is not None:
                tmp = dest.with_suffix(dest.suffix + ".part")
                tmp.write_bytes(data)
                tmp.rename(dest)
            return data
        except OSError:
            if attempt == 3:
                raise
            time.sleep(5 * (attempt + 1))
    raise AssertionError("unreachable")


def _ensure_kernel(source: str, label: str) -> tuple[Path, Path]:
    kdir = KERNEL_CACHE / label
    ext_dir = kdir / "extracted"
    if not list((ext_dir / "boot").glob("vmlinuz*")):
        kdir.mkdir(parents=True, exist_ok=True)
        if source.startswith("alpine:"):
            url = f"https://dl-cdn.alpinelinux.org/alpine/{source[7:]}/main/x86_64/"
            html = _fetch(url).decode("utf-8", "ignore")
            pkg_url = url + re.findall(r'linux-virt-[0-9][^"<>]+?\.apk', html)[0]
        else:
            pkg_url = source
        pkg_path = kdir / pkg_url.rsplit("/", 1)[1]
        if not pkg_path.exists():
            _fetch(pkg_url, pkg_path)
        if ext_dir.exists():
            shutil.rmtree(ext_dir)
        ext_dir.mkdir(parents=True)
        if pkg_path.suffix == ".rpm":
            _extract_rpm(pkg_path, ext_dir)
        elif pkg_path.suffix == ".deb":
            run_cmd(["dpkg-deb", "-x", str(pkg_path), str(ext_dir)], timeout=300)
        else:
            subprocess.run(["tar", "-xzf", str(pkg_path), "-C", str(ext_dir)], stderr=subprocess.DEVNULL)
    vmlinuz = sorted((ext_dir / "boot").glob("vmlinuz*"))[0]
    mod_root = next((ext_dir / "lib" / "modules").iterdir())
    return vmlinuz, mod_root


def _pack_initramfs(mod_root: Path, static_bin: Path, out_cpio: Path) -> None:
    staging = out_cpio.parent / "initrd_stage"
    if staging.exists():
        shutil.rmtree(staging)
    for d in ["bin", "sbin", "usr/bin", "usr/sbin", "proc", "sys", "dev", "tmp", "mnt/live", f"lib/modules/{mod_root.name}"]:
        (staging / d).mkdir(parents=True, exist_ok=True)

    bb = staging / "bin" / "busybox"
    shutil.copy2("/bin/busybox", bb)
    os.chmod(bb, 0o755)
    for app in ["sh", "mount", "umount", "mkdir", "rm", "mv", "ln", "sync", "sleep", "cat", "grep", "wc", "dmesg", "uname", "poweroff", "modprobe", "insmod"]:
        os.symlink("busybox", staging / "bin" / app)

    dst_bin = staging / "bin" / "weavile"
    shutil.copy2(static_bin, dst_bin)
    os.chmod(dst_bin, 0o755)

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
            elif fn.endswith(".ko.gz"):
                with gzip.open(src_f, "rb") as gz, open(out_dir / fn[:-3], "wb") as out:
                    shutil.copyfileobj(gz, out)
            elif fn.endswith(".ko.zst"):
                run_cmd(["zstd", "-d", "-q", "-f", str(src_f), "-o", str(out_dir / fn[:-4])])
            elif fn.endswith(".ko.xz"):
                with lzma.open(src_f, "rb") as xz, open(out_dir / fn[:-3], "wb") as out:
                    shutil.copyfileobj(xz, out)

    subprocess.run(["depmod", "-b", str(staging), mod_root.name], stderr=subprocess.DEVNULL)
    init_f = staging / "init"
    init_f.write_text(INIT_SCRIPT)
    os.chmod(init_f, 0o755)
    subprocess.run(f"cd {staging} && find . -print0 | cpio --null -ov --format=newc 2>/dev/null | gzip -1 > {out_cpio}", shell=True, check=True)


@pytest.mark.kernel_matrix
@pytest.mark.parametrize("label,source,mkfs_opts", KERNELS, ids=[k[0] for k in KERNELS])
def test_real_kernel_live_in_qemu(built_binaries, tmp_path: Path, label: str, source: str, mkfs_opts: list):
    if not shutil.which("qemu-system-x86_64") or not Path("/bin/busybox").exists():
        pytest.skip("Requires qemu-system-x86_64 and busybox-static")

    vmlinuz, mod_root = _ensure_kernel(source, label)
    initrd = tmp_path / "initrd.cpio.gz"
    _pack_initramfs(mod_root, built_binaries["static"], initrd)

    disk = tmp_path / "disk.img"
    with open(disk, "wb") as f:
        f.truncate(128 * 1024 * 1024)
    run_cmd(["mkfs.ext4", "-q", "-F", *mkfs_opts, str(disk)])

    cmd = [
        "qemu-system-x86_64", "-m", "256M", "-smp", "2", "-nographic", "-no-reboot",
        "-kernel", str(vmlinuz), "-initrd", str(initrd),
        "-append", "console=ttyS0 quiet panic=-1 rdinit=/init",
        "-drive", f"file={disk},format=raw,if=virtio",
    ]
    kvm = os.access("/dev/kvm", os.R_OK | os.W_OK)
    if kvm:
        cmd += ["-enable-kvm", "-cpu", QEMU_CPU.get(label, "host")]

    p = subprocess.run(cmd, text=True, capture_output=True, timeout=45 if kvm else 600)
    result_line = next(
        (l[l.index("MATRIX_RESULT|"):].strip() for l in p.stdout.replace("\r", "\n").splitlines() if "MATRIX_RESULT|" in l),
        None,
    )
    assert result_line is not None, f"Kernel {label} did not emit MATRIX_RESULT:\n{p.stdout[-800:]}"

    parts = dict(kv.split("=", 1) for kv in result_line.split("|")[1:] if "=" in kv)
    assert parts["rc"] == "0", f"weavile failed on {parts['kernel']}: {result_line}"
    assert int(parts["active"]) == 110
    assert int(parts["active2"]) == 110
    assert int(parts["sym"]) >= 1
    assert int(parts["dmesg_err"]) == 0, f"Kernel dmesg errors detected on {parts['kernel']}!"
    assert (int(parts["del_jbd2"]) + int(parts["del_slack"]) + int(parts["del_orph"])) >= 10
