# Production Kernel Hardening & Forensic Collector Integration Guide

This guide documents every real-world Linux kernel option (`CONFIG_*`), Mandatory Access Control (MAC) policy, storage layer, and hardening baseline that can affect **Weavile** when integrated into a live Linux forensic collector running as `root` on production servers—along with exact mitigations, fallback exit codes, and verified test coverage.

---

## 1. Kernel Configuration & Hardening Compatibility Matrix

| Kernel Config / Hardening Feature | Typical Production Servers | Impact on Weavile (`O_RDONLY` as `root`) | How Weavile Handles It | Automated Test |
| :--- | :--- | :--- | :--- | :--- |
| **`CONFIG_SECURITY_LOCKDOWN_LSM`** (`lockdown=integrity` & `lockdown=confidentiality`) | RHEL 8/9, Rocky, Ubuntu Pro, UEFI Secure Boot, AWS Nitro / GCP Shielded VMs | **Allowed.** Blocks `/dev/mem`, `/dev/kcore`, unsigned kmods, hibernation—does **not** block `O_RDONLY` on block devices. | Never touches `/dev/mem` or kernel memory; pure `O_RDONLY` block reads. | `test_real_prod_debian_cloud_kernel_lockdown_confidentiality` (QEMU, `[confidentiality]` verified) |
| **`CONFIG_BLK_DEV_WRITE_MOUNTED=n`** (Linux 6.5+) | Hardened Debian/Ubuntu/RHEL 6.5+ kernels | **Allowed.** Blocks `O_WRONLY`/`O_RDWR` on mounted block devices, **never** blocks `O_RDONLY`. | Strictly opens block devices `O_RDONLY \| O_CLOEXEC`. | Verified across Linux 6.6, 6.12, 6.18 |
| **KSPP Kernel Memory Hardening** (`init_on_alloc=1`, `init_on_free=1`, `slab_nomerge`) | CIS Level 2 / STIG / hardened cloud kernels | **No impact.** Zero effect on userspace `pread()`. | Tested directly in hardened QEMU boot. | `test_real_prod_debian_cloud_kernel_lockdown_confidentiality` |
| **`/proc` `hidepid=2`** | CIS / STIG hardened servers | **No impact.** Process can always read its own `/proc/self/mountinfo`, `/proc/self/cgroup`, `/proc/self/oom_score_adj`, and `/proc/meminfo`. | Only accesses `/proc/self/*` and `/proc/meminfo`. | `test_real_prod_debian_cloud_kernel_lockdown_confidentiality` |
| **`CONFIG_FS_ENCRYPTION` (`fscrypt`, `EXT4_ENCRYPT_FL`)** | Encrypted `/home` or `/var` on Ubuntu/Debian/Cloud | **Filenames & file contents are AES ciphertext on raw disk**; inode metadata (`MACB`, `size`, `uid`, `gid`, `ino`) remains unencrypted. | Detects `EXT4_ENCRYPT_FL` (`flags=E`), disables slack carving on encrypted dirs, tags entries cleanly as `<FSCRYPT_ENC:len=N:hex=...>`, preserves full inode metadata. | `test_fscrypt_encrypted_directory_flag_and_safe_output` |
| **`mount -o lazytime,commit=600`** | SSD/EBS-tuned DB & cloud servers | Timestamps sit in VFS RAM up to 24h; JBD2 commits delayed up to 10m. | No `syncfs()` by default; pass `--sync` to flush `lazytime` inodes and commit active JBD2 transactions through a bounded-timeout child (3 s default) without freezing the host. | `test_prod_mount_options_live[lazytime_commit600]` |
| **`mount -o data=journal`** | High-integrity financial / DB servers | Regular file *data* blocks are logged into JBD2 alongside metadata. | Strict `.`/`..` + inode-bounds validation in JBD2 prevents regular file data blocks from triggering false directory parses. | `test_prod_mount_options_live[data_journal]` |
| **`mount -o ro` / `noatime,nodev,nosuid`** | CIS `/boot`, immutable `/usr`, read-only roots | None (`--sync` is a clean no-op on `ro` mounts; no `syncfs()` is called by default). | Handled natively. | `test_readonly_mounted_ext4` |
| **Device mounted elsewhere** (read-only, in a container's mount namespace, through a loop or device-mapper device) | Container hosts, appliances, analysts scanning a device by path | `--device` on it must not treat a changing filesystem as a quiet image, nor replay its journal over the kernel's view. | Detected as e2fsprogs' `ismounted.c` does (`/sys/fs/ext4/<dev>`, sysfs `holders`, loop backing files, `O_EXCL` open failing with `EBUSY`), read as live, no journal replay, `[WARN]` on `stderr`. | `test_device_mounted_in_another_namespace_is_read_live` |
| **Device Mapper: LVM, `dm-thin`, `dm-crypt` (LUKS), `dm-multipath`** | ~90% of enterprise Linux servers | `/proc/self/mountinfo` exposes `/dev/mapper/*` (`/dev/dm-*`); 4Kn NVMe or `dm-crypt --sector-size 4096` enforces 4 KiB `O_DIRECT` alignment. | Resolves `/dev/mapper/*` & `/sys/dev/block/M:m`; checks `BLKSSZGET` up front and auto-falls back from `O_DIRECT` to buffered `pread()` on `EINVAL`. | `test_device_mapper_live_mount` |
| **Cgroup v1/v2 `MemoryMax` (systemd / containers)** | Collector running inside a constrained systemd slice or container | `/proc/meminfo` reports *host* RAM, not the cgroup cap—ignoring cgroup limits risks cgroup OOM kills. | Parses `/proc/self/cgroup` and walks ancestor cgroups for `memory.max` (v2) and `memory.limit_in_bytes` (v1), capping RAM at `min(512 MiB, 25% MemAvailable, 50% cgroup_limit)`. | `test_16tb_sparse_disk_oom_protection_and_budget_cap` |
| **CIS `noexec` on `/tmp`, `/var/tmp`, `/dev/shm`** | CIS Level 1/2 servers | **Blocks execution** if dropped into `/tmp` or `/dev/shm` (`EACCES`). | Deploy Weavile alongside the parent collector in an executable path (e.g., `/opt/<collector>/bin/weavile` or `/usr/local/sbin/weavile`). | Deployment guideline |
| **SELinux (`Enforcing`)** | RHEL 8/9, Rocky, Alma, Fedora, CentOS | **Allowed** from `unconfined_t` (interactive root/sudo). **Blocked (`EACCES` + `avc: denied`)** if collector runs in a confined systemd domain without raw disk read permission. | Returns exit code **`3` (`WEAVILE_EXIT_PERM`)** with `[ERR][PERM]` so parent collector can log/alert and fall back to VFS. See policy snippet below. | `test_collector_exit_code_perm_denied` |
| **AppArmor (`Enforcing`)** | Ubuntu, Debian, SUSE | **Allowed** when unconfined. **Blocked (`EACCES`)** if parent collector has a strict AppArmor profile omitting `/dev/sd* r`, `/dev/dm-* r`, etc. | Returns exit code **`3` (`WEAVILE_EXIT_PERM`)**. See profile rules below. | `test_real_prod_debian_cloud_kernel_lockdown_confidentiality` |
| **`fapolicyd` / IMA (`ima_appraise=enforce`)** | STIG / high-assurance RHEL 8/9 | **Blocks execution** of untrusted/unsigned ad-hoc binaries. Once trusted, Weavile's raw block scan **avoids triggering 300k+ IMA file measurements or `auditd` path watches** that `find` causes! | Package Weavile via signed RPM/DEB (or add to `/etc/fapolicyd/trust.d/`). | Deployment guideline |
| **Strict `seccomp` / `TasksMax=1` / `CAP_SYS_NICE` dropped** | Sandboxed collector units | `fork()` (for the optional `--sync` timeout), `nice(19)`, `ioprio_set`, or `oom_score_adj` may return `EPERM`/`EAGAIN`. | All non-critical safety syscalls degrade gracefully without failing the scan; `syncfs()` is off by default, so no `fork()` happens unless `--sync`/`--sync-timeout N` is requested. | `test_host_safety_oom_score_adj_and_nice_applied` |

---

## 2. Integrating Weavile into a Parent Forensic Collector

### 2.1 Structured Exit Codes (For Clean Orchestration & VFS Fallback)

Parent collectors should inspect Weavile's exit code to decide whether to accept the raw scan, retry with a different cap, or fall back to VFS traversal:

| Exit Code | Constant | Meaning | Recommended Collector Action |
| :---: | :--- | :--- | :--- |
| **`0`** | `WEAVILE_EXIT_OK` | Scan completed cleanly and all metadata was readable | Ingest TSV / Bodyfile + JBD2 Journal Events |
| **`1`** | `WEAVILE_EXIT_ERR` | Invalid arguments, non-ext filesystem (e.g. XFS/Btrfs/overlay), wrong device behind a mount, or output write/close error | Fall back to VFS / FS-specific collector for that mount; fix output path/permissions on write errors |
| **`2`** | `WEAVILE_EXIT_MEM` | Hit `--max-mem-mb` or cgroup memory cap (listing is incomplete) | Retry with a higher cap, `--active-only --no-jbd2`, or stream VFS fallback |
| **`3`** | `WEAVILE_EXIT_PERM` | `EACCES`/`EPERM` opening raw block device (SELinux/AppArmor/`DevicePolicy`/missing root) | Log MAC/permission denial and fall back to VFS traversal |
| **`4`** | `WEAVILE_EXIT_INTR` | Interrupted cleanly by `SIGINT`/`SIGTERM`/`SIGHUP` | Clean shutdown |
| **`5`** | `WEAVILE_EXIT_PARTIAL` | Incomplete listing: unreadable blocks, corrupt/torn directory blocks or trees, lost block groups, or an incomplete/unreplayed-fast-commit journal | Treat output as partial evidence, inspect `WEAVILE_RESULT` counters (`unreadable_blocks`, `torn_dir_blocks`, `bad_dir_trees`, `lost_groups`, `unattributed_journal_blocks`, `unsettled_dirs`), and cross-check or retry |

A non-zero `alloc_mismatch` does not change the exit code: the listing is complete, but that many named, valid inodes are marked free by their bitmap or group descriptor (`ACTIVE_ALLOC_MISMATCH` rows, with a `[WARN]` on `stderr`). Raise them for review: it is what `e2fsck` would repair, and a way to hide files from tools that trust the bitmaps. The full contract of every column, status and counter is in [OUTPUT_FORMAT.md](OUTPUT_FORMAT.md).

### 2.2 Required `systemd` Service Directives (When Embedded in an Agent)

If your forensic collector runs as a hardened `systemd` service, ensure the unit does **not** set `PrivateDevices=yes` or `DevicePolicy=closed` without allowing block devices:

```ini
[Service]
# Allow read-only access to block devices (disable PrivateDevices=yes)
PrivateDevices=no
DeviceAllow=block-sd r
DeviceAllow=block-nvme r
DeviceAllow=block-blkext r
DeviceAllow=block-device-mapper r
DeviceAllow=block-virtblk r
DeviceAllow=block-xvd r
DeviceAllow=block-md r
# Keep write protection strict: Weavile NEVER writes to block devices
ProtectSystem=strict
MemoryMax=256M
```

### 2.3 SELinux Policy Snippet (Confined Collector Domain on RHEL/Rocky)

If your collector runs in a confined SELinux domain (e.g. `forensic_collector_t`) instead of `unconfined_t`:

```te
module weavile_collector 1.0;

require {
    type forensic_collector_t;
    type fixed_disk_device_t;
    class blk_file { getattr ioctl open read };
}

# Allow read-only raw metadata inspection (never write)
allow forensic_collector_t fixed_disk_device_t:blk_file { getattr ioctl open read };
```

### 2.4 AppArmor Profile Snippet (Ubuntu / Debian / SUSE)

```apparmor
# Read-only raw block device access + mount/cgroup discovery (run as root)
/proc/self/mountinfo r,
/proc/self/cgroup r,
/proc/self/oom_score_adj w,
/proc/meminfo r,
/sys/dev/block/** r,
/sys/fs/ext4/ r,
/sys/fs/ext4/** r,
/sys/block/ r,
/sys/devices/** r,          # holders and loop backing files: is the device mounted elsewhere?
/sys/fs/cgroup/memory.max r,
/sys/fs/cgroup/**/memory.max r,
/sys/fs/cgroup/memory/**/memory.limit_in_bytes r,
/dev/sd* r,
/dev/nvme* r,
/dev/vd* r,
/dev/xvd* r,
/dev/dm-* r,
/dev/md* r,
/dev/mapper/* r,
/dev/loop* r,
```

### 2.5 `fapolicyd` Trust Rule (RHEL 8/9 STIG)

Package Weavile inside your signed RPM/DEB, or register its SHA-256 in `/etc/fapolicyd/trust.d/weavile`:

```bash
# Format: <path> <size_bytes> <sha256>
echo "/opt/collector/bin/weavile $(stat -c%s /opt/collector/bin/weavile) $(sha256sum /opt/collector/bin/weavile | awk '{print $1}')" \
  | sudo tee /etc/fapolicyd/trust.d/weavile
sudo fapolicyd-cli --update
```
