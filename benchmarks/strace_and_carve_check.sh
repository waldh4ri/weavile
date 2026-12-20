#!/bin/bash
set -e
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WEAVILE="$ROOT/out/weavile"
IMG_A=/var/tmp/weavile_bench/server_10gb.img
IMG_B=/var/tmp/weavile_bench/enterprise_100gb_sparse.img
MNT=/var/tmp/weavile_bench/mnt

echo "=== STRACE SYSCALLS: Scenario A (10 GB, 150k files) ==="
echo "--- fls -r -m / ---"
strace -c -e trace=pread64,read,lseek fls -r -m / "$IMG_A" > /dev/null
echo "--- weavile --active-only ---"
strace -c -e trace=pread64,read,lseek "$WEAVILE" --active-only --device "$IMG_A" -o /dev/null 2>&1 | grep -E 'pread64|read|lseek|total|I/O:'
echo "--- find -printf (mounted ro) ---"
mount -o loop,ro "$IMG_A" "$MNT"
strace -c -e trace=openat,getdents64,newfstatat,statx,fstat find "$MNT" -printf '0|%p|%i|%M|%U|%G|%s|%A@|%T@|%C@|%W@\n' > /dev/null
umount "$MNT"

echo ""
echo "=== STRACE SYSCALLS: Scenario B (100 GB, 50k files) ==="
echo "--- fls -r -m / ---"
strace -c -e trace=pread64,read,lseek fls -r -m / "$IMG_B" > /dev/null
echo "--- weavile --active-only ---"
strace -c -e trace=pread64,read,lseek "$WEAVILE" --active-only --device "$IMG_B" -o /dev/null 2>&1 | grep -E 'pread64|read|lseek|total|I/O:'

echo ""
echo "=== INSPECT DELETED ENTRY IN DIRECTORY BLOCK (srv_000/app_000) ==="
debugfs -R "ls -l /srv_000/app_000" "$IMG_A" 2>/dev/null | head -n 5
debugfs -R "stat /srv_000/app_000" "$IMG_A" 2>/dev/null | grep -E "Inode:|EXTENTS"
