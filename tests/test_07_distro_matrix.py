"""17-distribution userland matrix (Podman or Docker) with live ext4 mounts.

Containers share the host kernel, so this checks distribution userlands, not kernels (test_06 covers kernels): the static
binary on each live mount, then the Python port, run by whatever interpreter the image ships (2.7 on CentOS 7 and Amazon
Linux 2, 3.6 on Rocky 8, ...), against the unmounted image, compared with the C binary on the same image.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path
import pytest

from conftest import REPO_ROOT, run_cmd

DISTROS = [
    ("centos7",       "docker.io/library/centos:7"),
    ("rocky8",        "docker.io/library/rockylinux:8"),
    ("rocky9",        "docker.io/library/rockylinux:9"),
    ("debian10",      "docker.io/library/debian:10"),
    ("debian11",      "docker.io/library/debian:11"),
    ("debian12",      "docker.io/library/debian:12"),
    ("debian13",      "docker.io/library/debian:13"),
    ("ubuntu1804",    "docker.io/library/ubuntu:18.04"),
    ("ubuntu2004",    "docker.io/library/ubuntu:20.04"),
    ("ubuntu2204",    "docker.io/library/ubuntu:22.04"),
    ("ubuntu2404",    "docker.io/library/ubuntu:24.04"),
    ("alpine310",     "docker.io/library/alpine:3.10"),
    ("alpine321",     "docker.io/library/alpine:3.21"),
    ("amazonlinux2",  "docker.io/library/amazonlinux:2"),
    ("amazonlinux23", "docker.io/library/amazonlinux:2023"),
    ("fedora41",      "docker.io/library/fedora:41"),
    ("opensuse156",   "registry.opensuse.org/opensuse/leap:15.6"),
]

INSIDE_SCRIPT = r"""#!/bin/sh
set -u
MOUNT_CMD="mount"
UMOUNT_CMD="umount"
if ! command -v mount >/dev/null 2>&1; then
    MOUNT_CMD="/opt/busybox mount"
    UMOUNT_CMD="/opt/busybox umount"
fi

if command -v mkfs.ext4 >/dev/null 2>&1; then
    mkfs.ext4 -q -F /work/disk.img 2>/dev/null || true
fi

mkdir -p /mnt/distro_live
$MOUNT_CMD -o loop /work/disk.img /mnt/distro_live || { echo "DISTRO_FAIL|reason=mount_failed"; exit 1; }

mkdir -p /mnt/distro_live/srv/data
i=1
while [ $i -le 100 ]; do
    echo "payload_$i" > "/mnt/distro_live/srv/data/doc_${i}.txt"
    i=$((i+1))
done
ln -s /etc/passwd /mnt/distro_live/srv/link_p
sync
i=1
while [ $i -le 10 ]; do rm -f "/mnt/distro_live/srv/data/doc_${i}.txt"; i=$((i+1)); done

/opt/weavile --mount /mnt/distro_live --max-mem-mb 64 -o /tmp/catalog.tsv --events-out /tmp/events.tsv 2>/tmp/catalog.err
RC=$?

ACTIVE=$(grep -cE '	ACTIVE	.*doc_[0-9]+\.txt' /tmp/catalog.tsv)
SYM=$(grep -c 'link_p	/etc/passwd' /tmp/catalog.tsv)
DEL_JBD2=$(grep -c 'DELETED_JBD2_RECOVERED' /tmp/catalog.tsv)
DEL_SLACK=$(grep -c 'DELETED_SLACK' /tmp/catalog.tsv)
DEL_ORPH=$(grep -c 'ORPHAN_DELETED' /tmp/catalog.tsv)

$UMOUNT_CMD /mnt/distro_live 2>/dev/null || true

# The Python port, with the image's own interpreter, against the now quiet image; the C binary on the same image is the
# reference.
PY=none
PYRC=-
PYSAME=-
for cand in python3 python2 python /usr/libexec/platform-python; do
    if command -v "$cand" >/dev/null 2>&1; then PY=$cand; break; fi
done
if [ "$PY" != none ]; then
    PYVER=$("$PY" -c 'import sys; print("%d.%d" % sys.version_info[:2])' 2>/dev/null)
    /opt/weavile --device /work/disk.img --max-mem-mb 64 -o /tmp/c.tsv --events-out /tmp/c_events.tsv 2>/dev/null
    "$PY" /opt/weavile_scan.py --device /work/disk.img --max-mem-mb 64 -o /tmp/py.tsv --events-out /tmp/py_events.tsv \
        2>/tmp/py.err
    PYRC=$?
    C_SUM=$(sort /tmp/c.tsv | cksum)$(sort /tmp/c_events.tsv | cksum)
    PY_SUM=$(sort /tmp/py.tsv | cksum)$(sort /tmp/py_events.tsv | cksum)
    if [ "$C_SUM" = "$PY_SUM" ]; then PYSAME=1; else PYSAME=0; tail -5 /tmp/py.err; fi
    PY="$PY-$PYVER"
fi

echo "DISTRO_RESULT|rc=$RC|active=$ACTIVE|sym=$SYM|del_jbd2=$DEL_JBD2|del_slack=$DEL_SLACK|del_orph=$DEL_ORPH|py=$PY|py_rc=$PYRC|py_same=$PYSAME"
exit $RC
"""


def _container_runtime() -> str | None:
    for rt in ("podman", "docker"):
        if shutil.which(rt):
            p = subprocess.run([rt, "info"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            if p.returncode == 0:
                return rt
    return None


@pytest.mark.distro_matrix
@pytest.mark.parametrize("tag,image", DISTROS, ids=[d[0] for d in DISTROS])
def test_distro_container_live(built_binaries, tmp_path: Path, tag: str, image: str):
    rt = _container_runtime()
    if not rt:
        pytest.skip("Requires working podman or docker runtime")

    script_f = tmp_path / "run_inside.sh"
    script_f.write_text(INSIDE_SCRIPT)
    os.chmod(script_f, 0o755)

    disk = tmp_path / "disk.img"
    with open(disk, "wb") as f:
        f.truncate(64 * 1024 * 1024)
    run_cmd(["mkfs.ext4", "-q", "-F", str(disk)])

    pull = subprocess.run([rt, "pull", "-q", image], text=True, capture_output=True, timeout=90)
    assert pull.returncode == 0, f"Failed to pull {image}: {pull.stderr}"

    mounts = [
        "-v", f"{built_binaries['static']}:/opt/weavile:ro",
        "-v", f"{tmp_path}:/work",
        "-v", f"{script_f}:/run_inside.sh:ro",
        "-v", f"{REPO_ROOT / 'python' / 'weavile_scan.py'}:/opt/weavile_scan.py:ro",
    ]
    if Path("/bin/busybox").exists():
        mounts += ["-v", "/bin/busybox:/opt/busybox:ro"]

    try:
        p = subprocess.run(
            [rt, "run", "--rm", "--privileged", *mounts, image, "/bin/sh", "/run_inside.sh"],
            text=True,
            capture_output=True,
            timeout=120,
        )
        res_line = next((l for l in p.stdout.splitlines() if l.startswith("DISTRO_RESULT|")), None)
        assert res_line is not None, f"Distro {tag} failed:\nSTDOUT:{p.stdout}\nSTDERR:{p.stderr}"
        parts = dict(kv.split("=", 1) for kv in res_line.split("|")[1:] if "=" in kv)
        assert parts["rc"] == "0"
        assert int(parts["active"]) == 90
        assert int(parts["sym"]) >= 1
        assert (int(parts["del_jbd2"]) + int(parts["del_slack"]) + int(parts["del_orph"])) >= 10
        if parts["py"] != "none":
            assert parts["py_rc"] == "0", f"Python port ({parts['py']}) failed on {tag}:\n{p.stdout}"
            assert parts["py_same"] == "1", f"Python port ({parts['py']}) output differs from C on {tag}:\n{p.stdout}"
    finally:
        subprocess.run([rt, "rmi", "-f", image], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
