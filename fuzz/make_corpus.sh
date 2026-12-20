#!/bin/sh
# Seed corpus for the fuzz harness: small images, one per on-disk layout Weavile parses. No root needed.
# Usage: fuzz/make_corpus.sh <output dir>
set -eu
out=${1:?output directory}
mkdir -p "$out"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
src="$work/src"
mkdir -p "$src/d/sub" "$src/big"
i=0
while [ $i -lt 40 ]; do echo "file $i" > "$src/d/f$i"; i=$((i + 1)); done
i=0
while [ $i -lt 120 ]; do : > "$src/big/entry_with_a_long_name_$i"; i=$((i + 1)); done   # an htree directory
echo inline > "$src/d/sub/small"
ln -s /etc/passwd "$src/d/fast_link"
ln -s "/$(printf 'x%.0s' $(seq 1 100))" "$src/d/slow_link"
printf '\0\0\0\2\0\040\0\0\0\0\0\0\0\0\0\0\0\0\0\0' > "$work/cap"

mk() {   # name size mkfs-options...
    name=$1; size=$2; shift 2
    img="$out/$name.img"
    mkfs.ext4 -q -F "$@" -d "$src" "$img" "$size" 2>/dev/null || { echo "skip $name"; return 0; }
    debugfs -w -R "ea_set -f $work/cap /d/f1 security.capability" "$img" >/dev/null 2>&1 || true
    debugfs -w -R "ea_set /d/f2 user.note hello" "$img" >/dev/null 2>&1 || true
    debugfs -w -R "rm /d/f3" "$img" >/dev/null 2>&1 || true
    echo "$img"
}
mk ext4_1k 2M -b 1024 -N 256 -O ^has_journal
mk ext4_journal 4M -b 1024 -N 256 -J size=1
mk ext4_csum_seed 2M -b 1024 -N 256 -O ^has_journal,metadata_csum_seed
mk ext4_inline 2M -b 1024 -N 256 -I 256 -O ^has_journal,inline_data
mk ext4_128 2M -b 1024 -N 256 -I 128 -O ^has_journal
mk ext4_nocsum 2M -b 1024 -N 256 -O ^has_journal,^metadata_csum,uninit_bg
mk ext4_meta_bg 2M -b 1024 -N 256 -O ^has_journal,meta_bg,^resize_inode
mk ext4_bigalloc 4M -b 1024 -C 4096 -N 256 -O ^has_journal,bigalloc
mk ext3 4M -t ext3 -b 1024 -N 256 -J size=1
mk ext2 2M -t ext2 -b 1024 -N 256
