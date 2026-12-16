# SUSFS-Next

<p align="center">
  <img src="https://raw.githubusercontent.com/bmax121/KernelPatch/main/doc/logo.png" width="90" alt="KernelPatch Logo"/>
</p>

<p align="center">
  <b>Next-Generation Ring-0 VFS Cloaking, Mount Sanitizer & Memory Shield for APatch</b><br>
  <i>Full SuSFS stealth capabilities delivered as a modular, no-recompile KernelPatch Module.</i>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Arch-ARM64-blue?style=flat-square" alt="ARM64"/>
  <img src="https://img.shields.io/badge/Privilege-Ring%200%20(EL1)-red?style=flat-square" alt="Ring 0"/>
  <img src="https://img.shields.io/badge/Target-APatch%20%2F%20KernelPatch-green?style=flat-square" alt="APatch"/>
  <img src="https://img.shields.io/badge/License-GPL--2.0-orange?style=flat-square" alt="License"/>
</p>

---

## Overview

Historically, achieving complete kernel-level root cloaking required downloading gigabytes of Android kernel source trees, manually applying SuSFS patch sets, and flashing custom boot images. This often resulted in dirty kernel build tags, broken OEM features, and high maintenance overhead across security updates.

**SUSFS-Next** brings the full defensive power of SuSFS to **APatch** as a standalone, modular **Kernel Patch Module (KPM)**. Running at **ARM64 EL1 (Ring 0)**, it hooks directly into Virtual File System (VFS) operations, procfs mount serializers, and process address space iterators.

- **For everyday users:** Completely hides APatch, Magisk, modules, and overlay mounts from all apps without flashing custom kernels or tripping build banners.
- **For developers:** Fully type-safe VFS function wrapping across `do_sys_openat2`, `do_faccessat`, `show_mountinfo`, and `show_map_vma` with GKI universal symbol resolution.

---

## Features

- **Mount Table Sanitization:**
  - Real-time scrubbing of `/proc/self/mountinfo`, `/proc/self/mounts`, and `/proc/mounts`.
  - Strips APatch nodes, OverlayFS staging mounts, and module mirrors for untrusted application UIDs.
- **In-Memory Map Shielding:**
  - Sanitizes `/proc/self/maps` and `/proc/self/smaps`.
  - Hides injected `.so` libraries, zygisk modules, and root binaries mapped into application address spaces.
- **Filesystem Probe Cloaking:**
  - Intercepts `do_sys_openat2`, `do_sys_open`, `do_faccessat`, and `vfs_statx`.
  - Returns `-ENOENT` (Error 2: No such file or directory) on blacklisted paths (`/data/adb`, `/system/bin/su`, `/system/xbin/su`), rendering direct inline assembly `svc #0` syscalls ineffective.
- **Dynamic Path Expansion:** Add and clear arbitrary target paths in memory via SuperCall without rebooting.
- **Root Whitelisting:** Full unrestricted visibility and access are strictly preserved for `uid 0`.

---

## Technical Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                    UNTRUSTED APPLICATION                    │
│      openat("/data/adb")  or  cat /proc/self/mountinfo      │
└──────────────────────────────┬──────────────────────────────┘
                               │ Inline Assembly Syscall (svc #0)
                               ▼
┌─────────────────────────────────────────────────────────────┐
│                     ARM64 EL1 (RING 0)                      │
│                                                             │
│   [VFS Syscall Dispatcher]                                  │
│             │                                               │
│             ├──► do_faccessat    ──► [SUSFS Hook] ──► -ENOENT
│             ├──► do_sys_openat2 ──► [SUSFS Hook] ──► -ENOENT
│             └──► show_mountinfo ──► [SUSFS Hook] ──► Scrub Buffer
│                                                             │
└─────────────────────────────────────────────────────────────┘
```

---

## Hook Target Matrix

| Kernel Function | Arguments | Interception Responsibility |
| :--- | :---: | :--- |
| `show_mountinfo` | 2 Args | Mount namespace serialization filtering |
| `show_vfsmnt` | 2 Args | Legacy procfs mount list filtering |
| `show_map_vma` / `show_map` | 2 Args | Process memory mapping sanitization |
| `do_faccessat` | 3 Args | File existence probe cloaking (`-ENOENT`) |
| `do_sys_openat2` / `do_sys_open` | 3-4 Args | Descriptor open cloaking (`-ENOENT`) |
| `vfs_statx` | 5 Args | Inode & file metadata probe cloaking |

---

## Comparison: Source SuSFS vs. SUSFS-Next KPM

| Capability | Source-Tree SuSFS | SUSFS-Next (KPM) |
| :--- | :---: | :---: |
| **Execution Level** | Ring 0 (Kernel Space) | Ring 0 (Kernel Space) |
| **Requires Custom Kernel Compile** | **Yes (Full Build)** | **No (0 seconds)** |
| **Preserves Stock OEM Kernel Banner** | No (Dirty / Custom flags) | **Yes (100% Stock)** |
| **Dynamic Path Management** | Limited | **Live via SuperCall** |
| **Module Unload / Hot Reload** | Impossible (Hardcoded) | **Instant in-memory** |

---

## Compatibility

| Parameter | Specification |
| :--- | :--- |
| **Root Solution** | APatch / KernelPatch |
| **CPU Architecture** | ARM64 (`aarch64`) |
| **Kernel Versions** | Linux 4.14, 4.19, 5.4, 5.10, 5.15, 6.1+ (GKI & Non-GKI) |
| **Tested Devices** | OnePlus 8T (KB2005, Kernel `4.19.157-perf+`) |
| **SELinux Mode** | Fully compatible with both Enforcing and Permissive |

---

## Installation

### 1. Load into Active Kernel
Push the compiled module and load it dynamically:
```bash
adb push susfs.kpm /data/local/tmp/
adb shell 'truncate "<your_superkey>" module load /data/local/tmp/susfs.kpm "load"'
```

### 2. Make Persistent Across Reboots
Install directly into the APatch KPM directory:
```bash
adb shell 'truncate "<your_superkey>" -c "mkdir -p /data/adb/ap/kpm/susfs && cp /data/local/tmp/susfs.kpm /data/adb/ap/kpm/susfs/susfs.kpm && chmod 644 /data/adb/ap/kpm/susfs/susfs.kpm"'
```

---

## Runtime Configuration (SuperCall CTL0)

You can configure cloaked paths dynamically without rebooting:

```bash
# Add a custom path to cloak:
truncate "<your_superkey>" module ctl0 susfs "add /data/adb/modules/my_module"

# List currently cloaked custom paths:
truncate "<your_superkey>" module ctl0 susfs "list"

# Clear custom cloaked paths:
truncate "<your_superkey>" module ctl0 susfs "clear"
```

---

## Building from Source

### Prerequisites
- Bare-metal ARM64 cross-compiler (`aarch64-linux-gnu-gcc`)
- KernelPatch source repository cloned to `~/KernelPatch`

### Build Command
```bash
git clone https://github.com/noah414900/susfs-next.git
cd susfs-next
make
```

Output binary: `susfs.kpm`

---

## License
Distributed under the **GPL-2.0 License**.
