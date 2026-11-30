# ZenFone 10 `.52` recovery: fastbootd pre-authorization mutation surface

**Target:** ASUS ZenFone 10 / `ASUS_AI2302`, Android 13, build `33.0220.0220.52`<br>
**Analysis:** static analysis of the verified recovery partition and its extracted ramdisk<br>
**Date:** 2026-11-30<br>
**Scope:** fastbootd command reachability, conditional persistent mutations, and raw writes relevant to `asuskey`, `asuskey2`, `devinfo`, and unlock state<br>
**Companion report:** `work/RECOVERY_SIDELOAD_AUDIT.md` contains the recovery ADB, sideload/rescue, OTA-verification, and full certificate-comparison audit.

## Reading rules

- **[F]** is a direct observation from shipped files, a hash inventory, or native control flow. Addresses are Ghidra virtual addresses, not file offsets. Half-open function ranges are used where given.
- **[I]** is an inference, security implication, or proposed test. It is not an observed runtime result.
- Evidence keys such as **FB-LOCK** resolve to full REA Evidence IDs in [Appendix A](#appendix-a-rea-evidence-index). Exact printable-string file offsets are retained in `work/recovery_analysis/*.strings.txt`.
- No target code was executed on a device. No device write, unlock, sideload, or fastboot command was attempted. No conclusion below is a runtime exploitability claim.

## Executive result

| Surface | Static result |
|---|---|
| Locked raw-partition/slot mutation | **[F]** `download`, `flash`, `erase`, `set_active`, logical create/delete/resize, and `update-super` reject the device while `GetDeviceLockStatus()` reports locked. The predicate fails closed unless `ro.boot.verifiedbootstate` is exactly `orange` (**FB-LOCK**, **FB-HANDLERS**). |
| fastboot authentication | **[F]** The USB command dispatcher has no host-authentication layer. Exposure is determined by each handler and, where called, the device-lock predicate (**FB-COMMANDS**, **FB-EXECUTE**). |
| GSI maintenance | **[F]** `gsi wipe` and `gsi disable` have no direct lock check. With metadata available and `/metadata/gsi/dsu/install_status` present, they conditionally write `wipe` or `disabled` to that file even in a non-`orange` state (**FB-GSI**, **GSI-INSTALLED**, **GSI-WIPE**, **GSI-DISABLE**). The reviewed functions do not themselves erase `/data/gsi`, change slots, reboot, or alter unlock state. |
| Snapshot cancel | **[F]** `snapshot-update cancel` has no direct lock check. Only boot-HAL states `2` (`snapshotted`) and `3` (`merging`) reach `setSnapshotMergeStatus(4)` (`CANCELLED`), which conditionally rewrites the 64-byte Virtual A/B record at `misc` offset `0x8000` (**FB-SNAPSHOT**, **FB-SNAPSHOT-STATUS**, **QTI-SNAPSHOT-SET**, **QTI-MISC-MERGE**). This is not an active-slot change. |
| Snapshot merge | **[F]** `snapshot-update merge` requires boot-HAL state `3` (`merging`). Its downstream path mounts/locks snapshot metadata, maps logical and snapshot partitions, processes merge state, can write update/merge bookkeeping, and unmaps recovery partitions (**FB-SNAPSHOT**, **SNAP-FINISH**, **SNAP-PROCESS**, **SNAP-CHECK**). **[I]** This is a potentially broad state-dependent mutation surface, not a demonstrated unlock bypass or an arbitrary write primitive. |
| OEM post-wipe request | **[F]** Exact `oem postwipedata userdata` is explicitly rejected without a wipe or HAL post-wipe call. The real post-wipe HAL call has one reviewed caller: unlocked `erase userdata`, after `wipe_block_device` succeeds (**FB-OEM**, **FB-POST-WIPE**, **FB-ERASE**, **FB-MOCK-POST-WIPE**). |
| `asuskey` / unlock-state writes | **[F]** No ASUS-key-specific flash routine, fastboot unlock command, or direct raw unlock-state writer was established. None of the reviewed GSI, snapshot, or OEM paths writes `asuskey*`, `devinfo`, `ro.boot.verifiedbootstate`, or an unlock state. Generic unlocked flashing can resolve physical `by-name` partitions, subject to node access and SELinux (**FB-FIND-PHYSICAL**, **FB-OPEN-PARTITION**). |

**[I] Overall verdict:** the earlier blanket “no concrete locked fastboot write” wording was too broad. The shipped binary contains **conditional non-`orange` GSI install-status writes, snapshot-cancel `misc` writes, and merge-time Virtual A/B/metadata activity**. These are distinct from the lock-gated raw-flash, erase, and active-slot operations. No reviewed GSI, snapshot, or OEM path establishes a locked-device unlock, controlled `asuskey*`/`devinfo` mutation, active-slot change, or reboot. Handler reachability, a mount/status query, a conditional persistent write, and exploitability must remain separate conclusions.

**[I] Priorities:** reproduce the bounded GSI/snapshot state transitions in synthetic harnesses and verify that all non-`orange` raw-partition and slot commands deny before mutation. Then exercise OEM/getvar and physical-partition resolution. The standalone audit prioritizes the separate pre-verification OTA/FUSE surfaces.

## 1. Artifact identity and extraction

### 1.1 Verified source

- **[F]** `work/raw/zf10_52_recovery.img`: 104,857,600 bytes, SHA-256 `1af0e4ac59f9034c56eee81112e93eaabdb3eb6c5fb1583fc3a2f054aecbe53f`.
- **[F]** The OTA manifest's 50 operation data hashes verified for this partition. The invalid earlier fetch digest was discarded and is not used here.
- **[F]** Boot header v4, header size `0x630`; kernel size zero; ramdisk offset `0x1000`; compressed ramdisk size 17,079,649 bytes; end-exclusive offset 17,083,745.
- **[F]** LZ4 ramdisk SHA-256 `73682282afbc83221a844f44da18a17a9fa105fbfc710347a3f44b6b3df7d511`; decompressed newc archive size 33,755,648 bytes and SHA-256 `a861ec76d3bd5a988edb509b07218c51033a6c55858c4b97678af08d41dca4ef`; 525 cpio entries.
- **[F]** Extraction metadata is in `work/recovery_analysis/unpack_metadata.json`; node inventory is in `work/recovery_analysis/cpio_inventory.json`. Extraction did not execute recovered programs.

### 1.2 Principal files

| File under `work/recovery_analysis/root/` unless noted | Size | SHA-256 |
|---|---:|---|
| `../../raw/zf10_52_recovery.img` | 104,857,600 | `1af0e4ac59f9034c56eee81112e93eaabdb3eb6c5fb1583fc3a2f054aecbe53f` |
| `system/bin/recovery` | 2,014,472 | `487ee127f4d939eb43cb4e6fc249c0fc6943f70fc0ae9c4738eb6a6b553de7da` |
| `system/bin/fastbootd` | 1,384,856 | `d69c61753d8321abd5b536696975a1964e0833e757557e741b27c12c709fee89` |
| `system/bin/adbd` | 2,203,392 | `8242f505d84e10cb52c03231365a77f5c7614892dbe548ea61db7aedc9cb1010` |
| `system/bin/minadbd` | 233,944 | `ef774bc704808bba58bc1098c23badc8ca1e630d4def3f83210997e22d10e0ea` |
| `system/lib64/libadbd_auth.so` | 267,440 | `70887abd12d8c6ea7a6b9af273fa37befc1a9cd41e9f84976fa4c968196af544` |
| `system/lib64/hw/android.hardware.fastboot@1.1-impl-mock.so` | 24,704 | `5b0719a5e994587ddc8f395c9da52539351b18ab70311d0925a60a3d483d8933` |
| `system/lib64/libgsi.so` | 15,136 | `ff908a3bf55c433d1f757825b6af509d0de0eee0f19096056476120aee7f50d2` |
| `system/lib64/hw/android.hardware.boot@1.0-impl-1.2-qti.so` | 29,480 | `63063563414ef2c8535eaa3e3bdb1c6cbae59c6fc3b53bf716ca1156615b4dd6` |
| `system/lib64/libboot_control_qti.so` | 167,432 | `7b9e77e6f1ac306433a447fb7ac455c0b04dd4531695ecb3e74c1bb8b8bc2150` |
| `system/etc/security/otacerts.zip` | 1,080 | `68bdddc51c32be8742ad99c5e0e974a614f0231f75bb67f80e15583429e98fc3` |
| `system/etc/init/hw/init.rc` | 10,290 | `f738dfe7abedf258b94a1975d3c1a9a5d2ae60b8dabc9705ecfc5bdbdb30403e` |
| `prop.default` | 27,237 | `986d46c9b8eeded84efd179f4eef46e61ce2d5723baafabc89b6098ac1df9ee9` |
| `sepolicy` | 1,135,606 | `7ca8580f9bb3a02b897f5949b40ec49a9651c560a262fa7a409555ce55903299` |
| `system/bin/update_engine_sideload` | 2,593,184 | `89387ba16952f8ceaab861aecceb672ad5d0e62249ab0a22c3a6640ce192f948` |
| `system/lib64/libfusesideload.so` | 57,136 | `8db54a660c27ba54a7e43a9b0c00dd91ca1df0883be4cd93bc5d4b9f95935683` |

**[F]** `otacerts.zip` contains one entry, `testkey.x509.pem`. It is a self-signed ASUS `AI2302` certificate (subject and issuer `C=CN, ST=Jiangsu, L=Suzhou, O=ASUSTeK COMPUTER INC., OU=FW R&D Center, CN=AI2302, emailAddress=admin@asus.com`), serial `AE1ED0497CDD8B7C`, valid 2023-02-16 through 2050-07-04, RSA-2048 with exponent 65537.

| Certificate bytes | ZF10 `.52` entry | Public AOSP `android-13.0.0_r31` `testkey.x509.pem` |
|---|---|---|
| PEM size / SHA-256 | 1,456 bytes / `7b68b084dda7fec38a7d674f22789ccc1e8388626609116416469f805c12a931` | 1,675 bytes / `a4384ba815b9499a5ce349b4e33c1755278873fe2eac150a068823f526e6dbde` |
| DER size / SHA-256 | 1,035 bytes / `ed4a0871794665c52589bf41ac9cfe7f03627c579d960a94cf6f67c2be2ba874` | 1,196 bytes / `a40da80a59d170caa950cf15c18c454d47a39b26989d8b640ecd745ba71bf5dc` |
| RSA public key / modulus SHA-256 | RSA-2048, exponent 65537 / `0bba89e6fe635239d7d16e17c9dda20ab00073de31f9932220c514d1e033c101` | RSA-2048, exponent 3 / `9be0d75bd0a4947485e874b0b8ca5be4cc938a3cb9b0594d724acaa75aa81ef7` |

**[F]** The public comparator was `target/product/security/testkey.x509.pem` fetched from `android.googlesource.com` at tag `android-13.0.0_r31`; both certificates were hashed as PEM and converted to DER with OpenSSL. Different DER bytes rule out public-AOSP-testkey identity **for this entry**. The different RSA moduli and exponents also rule out a matching public AOSP test private key for the shipped public key. **[I]** This does not establish who holds the corresponding ASUS private key, whether that key was disclosed or compromised, or any broader ASUS key-leak conclusion. The standalone audit records the full certificate fields and comparison procedure.

**[F]** Build identity in `prop.default` includes `asus/WW_AI2302/ASUS_AI2302:13/TKQ1.220928.001/33.0220.0220.52:user/release-keys`, `ro.build.type=user`, `ro.debuggable=0`, `ro.adb.secure=1`, and `ro.oem_unlock_supported=1`.

## 2. USB initialization and mode selection

- **[F]** `system/etc/init/hw/init.rc:94-97,230-234` registers disabled `fastbootd` and starts it when `sys.usb.config=fastboot`. Its service context is `u:r:fastbootd:s0`.
- **[F]** `init.rc:249-294` exposes fastboot as a USB function separate from the ADB/sideload function covered by the standalone audit. Mode is therefore a prerequisite for the corresponding userspace dispatcher.
- **[I]** “Pre-authorization” in this report means no fastboot host authentication. It does not imply that fastbootd mode can be entered remotely or without physical user interaction; mode-entry paths were outside this partition-only audit.

## 3. fastbootd

### 3.1 Command registration and lock predicate

**[F]** `FastbootDevice::FastbootDevice` at `0x1a008c` registers these 18 commands (**FB-COMMANDS**):

`set_active`, `download`, `getvar`, `shutdown`, `reboot`, `reboot-bootloader`, `reboot-fastboot`, `reboot-recovery`, `erase`, `flash`, `create-logical-partition`, `delete-logical-partition`, `resize-logical-partition`, `update-super`, `oem`, `gsi`, `snapshot-update`, and `fetch`.

**[F]** `FastbootDevice::ExecuteCommands` at `0x1a10c0` rejects control characters, reports unrecognized commands, and invokes the registered handler. No host-authentication exchange appears in this dispatcher (**FB-EXECUTE**).

**[F]** `GetDeviceLockStatus` at `0x1a7e0c` (body `[0x1a7e0c,0x1a7f2c)`) reads `ro.boot.verifiedbootstate`. It returns locked for an empty, absent, or non-`orange` value and unlocked only for the exact six-byte string `orange` (**FB-LOCK**). The `orange` literal is at fastbootd file offset `0x14772`.

**[I]** `ro.oem_unlock_supported=1` does not itself relax this predicate. A bootloader or another component can set the boot property before fastbootd starts; that state-transition mechanism is outside this recovery image's reviewed fastboot handlers.

### 3.2 Bounded locked-state mutation matrix

“Locked” below means every state for which `GetDeviceLockStatus()` returns locked: absent, empty, or any value other than exact `orange`. A reachable handler is not itself a write. The last column separates queries and rejections from conditional persistent effects.

| Command / handler | Starting state and argument condition | Established non-`orange` result |
|---|---|---|
| `download` — `0x19a688` | Any otherwise valid request | **[F]** Rejected with `Download is not allowed on locked devices`; no download buffer is accepted (**FB-DOWNLOAD**). |
| `flash` — `0x19c5c8` | Any partition/name request | **[F]** Rejected before `Flash()` with `Flashing is not allowed on locked devices`; no raw-partition write (**FB-FLASH-HANDLER**). |
| `erase` — `0x199d60` | At least a partition argument | **[F]** Rejected with `Erase is not allowed on locked devices`; no open-for-write, wipe, or post-wipe call (**FB-ERASE**). |
| `set_active` — `0x19aaa8` | Any slot request | **[F]** Rejected with `set_active command is not allowed on locked devices`; downstream slot/snapshot handling is on the unlocked path (**FB-SET-ACTIVE**). |
| `create-logical-partition` — `0x19ba64` | Any otherwise valid request | **[F]** Rejected with `Command not available on locked devices`; no logical-partition creation (**FB-CREATE**). |
| `delete-logical-partition` — `0x19be7c` | Any otherwise valid request | **[F]** Same locked-device rejection; no logical-partition deletion (**FB-DELETE**). |
| `resize-logical-partition` — `0x19c104` | Any otherwise valid request | **[F]** Same locked-device rejection; no logical-partition resize (**FB-RESIZE**). |
| `update-super` — `0x19c830` | Any otherwise valid request | **[F]** Rejected with `Command not available on locked devices`; no super update (**FB-UPDATE-SUPER**). |
| `fetch` — `0x19d0b8` | Any request | **[F]** Unconditionally fails with `Fetch is not allowed on user build` in this shipped binary (**FB-FETCH**). |
| `oem postwipedata userdata` — `0x19a3c4` | Exact 25-byte command string; fastboot HAL available | **[F]** Explicitly returns `Unable to do oem postwipedata userdata`. It neither calls `OemPostWipeData` nor wipes, writes, or reboots. A missing HAL fails earlier, also without a mutation (**FB-OEM**). |
| Other `oem …` — `0x19a3c4` | Fastboot HAL available | **[F]** Forwarded without a direct lock check to the shipped default mock, which reports the command unsupported; no OEM mutation was established (**FB-OEM**, **FB-MOCK**). |
| `gsi wipe` / `gsi disable` — `0x19c9d0` | Metadata automount succeeds and `install_status` exists; exact subcommand handling in §3.6 | **[F]** Conditional persistent write of `wipe` or `disabled` to `/metadata/gsi/dsu/install_status`. No direct lock check (**FB-GSI**, **GSI-WIPE**, **GSI-DISABLE**). |
| `snapshot-update` with no subcommand — `0x19ccac` | Boot-control HAL available | **[F]** Returns `none`, `snapshotted`, or `merging` from the boot-HAL state; status query only, with no persistent write in this branch (**FB-SNAPSHOT**, **FB-SNAPSHOT-STATUS**). |
| `snapshot-update cancel` — `0x19ccac` | Exactly two command words; setter branch requires current boot-HAL state `2` or `3` | **[F]** States `2`/`3` call `setSnapshotMergeStatus(4)` and conditionally rewrite the 64-byte Virtual A/B record at `misc` offset `0x8000`. Other states skip the setter; the handler then falls through to success rather than rejecting solely because of state (**FB-SNAPSHOT**, **QTI-SNAPSHOT-SET**, **QTI-MISC-MERGE**). |
| `snapshot-update merge` — `0x19ccac` | Exactly two command words; current boot-HAL state `3` | **[F]** Calls `FinishMergeInRecovery`; conditional device-mapper and Virtual A/B/metadata mutations follow. Other states do not enter this merge call (**FB-SNAPSHOT**, **SNAP-FINISH**, **SNAP-PROCESS**, **SNAP-CHECK**). |
| `getvar` — `0x1962c0` | Any registered variable | **[F]** No lock gate in the reviewed handler; returns device/state information. The reviewed getters are not setters (**FB-GETVAR**, **FB-GET-UNLOCKED**). |
| reboot/shutdown handlers | Registered commands | **[F]** Registration and dispatcher reachability were established, but their internals were not exhaustively traced. No GSI, snapshot, or OEM path reviewed here calls these handlers (**FB-COMMANDS**). |

**[I]** The matrix establishes bounded capabilities, not a universal locked-write denial and not an unlock exploit. GSI install-status changes, snapshot merge-state writes, merge-time metadata/device-mapper activity, raw-partition writes, active-slot changes, post-wipe operations, and unlock writes are separate capabilities with separate preconditions.

### 3.3 Getvar exposure

**[F]** The getvar table includes `GetVersion`, `GetBootloaderVersion`, `GetBasebandVersion`, `GetOsVersion`, `GetVndkVersion`, `GetProduct`, `GetSerial`, `GetVariant`, `GetSecure`, `GetUnlocked`, `GetMaxDownloadSize`, slot getters, partition size/type/logical getters, battery and health getters, `GetHardwareRevision`, `GetSuperPartitionName`, `GetSnapshotUpdateStatus`, ABI, system/vendor fingerprints, dynamic-partition state, first API level, security patch, treble state, and max-fetch size (**FB-GETVAR**).

**[F]** `GetUnlocked` at `0x1aa340` calls `GetDeviceLockStatus` and returns a string result; it does not change lock state (**FB-GET-UNLOCKED**).

**[I]** Getvar is an unauthenticated information oracle while fastbootd is active, including device/state data useful for harness selection. It is not itself an unlock operation.

### 3.4 Physical/logical partition resolution and raw writes

- **[F]** `FlashHandler` calls `Flash` at `0x1a2860`; `Flash` calls `OpenPartition` at `0x1a6cbc` and then `FlashBlockDevice` on the opened handle (**FB-FLASH**, **FB-OPEN-PARTITION**).
- **[F]** `OpenPartition` checks logical partitions first, otherwise calls `FindPhysicalPartition`. Logical partitions are mapped through fs_mgr before the handle is opened (**FB-OPEN-PARTITION**).
- **[F]** `FindPhysicalPartition` constructs `/dev/block/by-name/` plus the supplied name and requires `access(path, 2)` to succeed. It rejects a leading `../` and embedded `/../`; the base string is at fastbootd file offset `0x1327a` and the `../` literal at `0x11591` (**FB-FIND-PHYSICAL**).
- **[F]** This physical resolver contains no ASUS-key-specific name check or partition allowlist in the reviewed function.
- **[I]** Once the unlocked handler gate has been passed, a caller can request a physical partition such as `asuskey` if that node exists, is writable to the process, and SELinux permits the operation. The static resolver alone does not prove that a write succeeds. On a locked production boot, the reviewed `flash` and `erase` entry checks reject the request first.
- **[I]** Path traversal filtering is not a security boundary for raw-disk access: an allowed `by-name` node is already a raw device. Harnesses should test canonical names, aliases/slot suffixes, and traversal forms independently, with synthetic block devices rather than real storage.

### 3.5 OEM, post-wipe, and unlock commands

- **[F]** `OemCmdHandler` at `0x19a3c4` first requires the fastboot HAL. Except for one exact string, it forwards the command through the HAL and reports its status. The only shipped implementation identified is `android.hardware.fastboot@1.1-impl-mock.so`; `doOemCommand` at `0x103110` returns `Command not supported in default implementation` (**FB-OEM**, **FB-MOCK**).
- **[F]** The exact 25-byte string `oem postwipedata userdata` takes a special rejection branch at `0x19a444` and returns `Unable to do oem postwipedata userdata`. That branch does not call `OemPostWipeData`, the generic OEM HAL method, a wipe routine, a slot setter, or a reboot routine (**FB-OEM**).
- **[F]** The real `OemPostWipeData` at `0x199ba8` invokes the fastboot HAL's post-wipe/specific-erase method and reports its result. Its reviewed caller list contains only `EraseHandler` at `0x199d60`. That caller first requires an unlocked state, opens the named partition for writing, and successfully returns from `wipe_block_device`; it then makes the post-wipe call only when the partition name is exactly `userdata` (**FB-POST-WIPE**, **FB-ERASE**).
- **[F]** The shipped mock `doOemSpecificErase` at `0x1033d0` reports `Command not supported in default implementation`. Thus the exact host `oem postwipedata userdata` request is not a pre-wipe primitive, and the real callback is locked behind an already-successful unlocked userdata erase in this call graph (**FB-MOCK-POST-WIPE**, **FB-ERASE**).
- **[F]** No `flashing unlock`, `flashing lock`, or `oem unlock` command registration/string was found in fastbootd. No alternative fastboot HAL implementation was identified in the extracted recovery ramdisk.

**[I]** The post-wipe callback is a HAL-specific operation reached only after destructive erasure, not a way to request that erasure through the rejected OEM command. This image does not expose an ASUS OEM unlock implementation behind fastbootd's generic OEM forwarding path. A bootloader-mode implementation outside this recovery partition is a separate target and must not be inferred from this result.

### 3.6 GSI status mutations

- **[F]** `GsiHandler` occupies `[0x19c9d0,0x19ccac)` and requires exactly two command words (`gsi` plus one subcommand); any other argument count returns `Invalid arguments`. Its direct callees contain no `GetDeviceLockStatus` call (**FB-GSI**).
- **[F]** After the argument check, `AutoMountMetadata::AutoMountMetadata` at `0x1a8030` accepts an existing `/metadata` mount or attempts `EnsurePathMounted` through thunk `0x247290`. Mount/setup failure produces `Could not find GSI install`. The handler invokes `AutoMountMetadata::~AutoMountMetadata` at `0x1a829c` on the constructed scope's exit. The destructor calls `EnsurePathUnmounted("/metadata")` only when its two state bytes at offsets `0x18` and `0x19` are both nonzero; it does not unconditionally unmount a pre-existing mount (**FB-AUTOMOUNT**, **FB-AUTOMOUNT-DTOR**, **FB-GSI**).
- **[F]** The next gate is `libgsi.so` `IsGsiInstalled` at `0x102050`, which is exactly an `access("/metadata/gsi/dsu/install_status", 0)` existence test. If the file is absent, the handler returns `No GSI is installed` without calling either writer (**GSI-INSTALLED**, **FB-GSI**).
- **[F]** With those preconditions satisfied, exact `wipe` calls `UninstallGsi` at `0x1027bc`, and exact `disable` calls `DisableGsi` at `0x102884`. Other second-word values do not call either writer; after the preceding gates pass, the reviewed control flow falls through to `Success` rather than rejecting the unknown value (**FB-GSI**).
- **[F]** `UninstallGsi` passes the four-byte string `wipe` and `DisableGsi` passes the eight-byte string `disabled` to `android::base::WriteStringToFile` for `/metadata/gsi/dsu/install_status`. A write error reaches the handler's failure status; a successful call reaches success (**GSI-WIPE**, **GSI-DISABLE**, **FB-GSI**).
- **[F]** Neither shipped writer calls a directory removal, partition erase/mapping routine, active-slot setter, reboot routine, property setter, or unlock-state writer. The handler and writers contain no `/data/gsi` deletion call. Any later erasure or boot behavior requires a separate consumer of the marker file, which was not traced here.

**[I]** Therefore a non-`orange` fastboot client can request a concrete persistent GSI install-status mutation **if** the metadata and pre-existing status-file conditions hold. This is an expected maintenance-state transition with a narrow file target, not evidence of GSI data erasure in the call itself, arbitrary filesystem write, or locked-device unlock.

### 3.7 Snapshot status, cancel, merge, and cleanup

#### 3.7.1 Handler arguments and status query

- **[F]** `SnapshotUpdateHandler` occupies `[0x19ccac,0x19d0b8)` and first requires the boot-control HAL. It has no direct `GetDeviceLockStatus` callee (**FB-SNAPSHOT**).
- **[F]** With no non-empty subcommand, it calls `GetSnapshotUpdateStatus` at `0x1ab2c8`, returns the status text, and performs no persistent write in that branch. The status mapping uses numeric boot-HAL state `2` = `snapshotted`, `3` = `merging`, and other values = `none`; QTI `getSnapshotMergeStatus` at `0x1044f4` is the corresponding getter (**FB-SNAPSHOT**, **FB-SNAPSHOT-STATUS**, **BOOT-SNAPSHOT-GET**).
- **[F]** A non-empty subcommand requires exactly two command words; otherwise the handler returns `Invalid arguments`. Only exact `cancel` and `merge` select their respective operations; another value returns `Invalid parameter to snapshot-update` (**FB-SNAPSHOT**).

#### 3.7.2 Host-requested cancel: bounded `misc` write

1. **[F]** Exact `cancel` tests `(state & ~1) == 2`, so only states `2` and `3` invoke the boot-HAL setter with immediate argument `4` (`CANCELLED`). Other states skip the setter. Both cases then reach the handler's success status; cancel is not rejected solely because the state is outside `2`/`3` (**FB-SNAPSHOT**).
2. **[F]** QTI `BootControl::setSnapshotMergeStatus` at `0x1044b4` forwards to `libboot_control_qti.so` `set_snapshot_merge_status` at `0x10f240`. The latter calls `get_current_slot`, not an active-slot setter, and passes that slot plus merge status to `SetMiscVirtualAbMergeStatus` at `0x1129dc` (**BOOT-SNAPSHOT-SET**, **QTI-SNAPSHOT-SET**).
3. **[F]** `SetMiscVirtualAbMergeStatus` reads the existing 64-byte Virtual A/B record at `misc` offset `0x8000`, changes the merge-status and current-slot fields while retaining the other bytes, and requests a 64-byte write back to the same offset. `write_misc_partition` at `0x11331c` opens the selected `misc` device write-only, seeks to `0x8000`, calls `WriteFully` for 64 bytes, and calls `fsync` (**QTI-MISC-MERGE**, **QTI-MISC-WRITE**).
4. **[F]** The write remains conditional on device resolution and successful read/open/seek/write/sync operations. The fastboot handler does not branch on a persistent-write result after the setter call, so its `Success` response is not static proof that storage changed (**FB-SNAPSHOT**, **QTI-MISC-WRITE**).

**[I]** This is a concrete non-`orange` merge-state write primitive for an existing Virtual A/B record, not an active-slot write, snapshot cleanup, raw-partition flash, or unlock operation.

#### 3.7.3 Merge: mappings, merge I/O, and state bookkeeping

- **[F]** Exact `merge` proceeds only when the boot-HAL state is `3`; otherwise it returns `No snapshot merge is in progress`. It creates a `SnapshotManager` and calls `FinishMergeInRecovery` at `0x1d7600` (**FB-SNAPSHOT**).
- **[F]** `FinishMergeInRecovery` requires its recovery-mode predicate, obtains scoped metadata mounting/locking through `EnsureMetadataMounted` at `0x1d6b40`, derives slot information without calling a slot setter, and calls `CreateLogicalAndSnapshotPartitions` at `0x1ceae4` with a 20,000 ms duration. Failure to map returns `Unable to map partitions to complete merge` (**SNAP-FINISH**, **SNAP-ENSURE-META**, **SNAP-CREATE**).
- **[F]** `SnapshotManager::OpenFile` at `0x1d1ec4` opens the selected state file with flags `0x88000` and conditionally acquires `flock`; `EnsureMetadataMounted` and the create/map wrapper both reach this locking path. Although decompilation collapsed part of `CreateLogicalAndSnapshotPartitions`, its retained callees include `MapAllPartitions` at `0x1cec50` (**SNAP-OPEN-FILE**, **SNAP-ENSURE-META**, **SNAP-CREATE**).
- **[F]** `MapAllPartitions` reads dynamic-partition metadata with `ReadMetadata`, requires `EnsureImageManager`, iterates metadata partitions, skips entries in group `cow`, and calls `MapPartitionWithSnapshot` at `0x1cf114` for each other entry. A metadata-read, image-manager, or individual mapping failure returns false. These reviewed wrapper/map functions directly call `ReadMetadata`, not `WriteMetadata`; the downstream mapping helper was not exhaustively decompiled, so this is not a whole-path claim about every block or metadata effect (**SNAP-MAP**).
- **[F]** After mapping, `ProcessUpdateState` at `0x1c1238` repeatedly calls `CheckMergeState` at `0x1ca654`, waits two seconds between iterations while the returned state is `3`, and acknowledges merge failure when state `6` is returned. `FinishMergeInRecovery` expects returned state `5` before calling `UnmapAllPartitionsInRecovery` at `0x1d5b20`. The unmap routine reacquires the state-file lock, reads current-slot metadata, calls `UnmapPartitionWithSnapshot` at `0x1cde44` for every metadata partition, and combines their success results (**SNAP-PROCESS**, **SNAP-FINISH**, **SNAP-CHECK**, **SNAP-UNMAP**).
- **[F]** The nested `CheckMergeState` at `0x1ca9a0` reads snapshot update status, handles a cancelled state, lists snapshots, calls `CheckTargetMergeState` at `0x1cb360` for applicable targets, can call `MergeSecondPhaseSnapshots` at `0x1cbba0`, and writes update state `4` on its corresponding branch. The outer function also references `AcknowledgeMergeSuccess` at `0x1caed8` and `RemoveAllUpdateState` at `0x1c1ae0` (**SNAP-CHECK-LOCKED**, **SNAP-CHECK**).
- **[F]** `CheckTargetMergeState` reads each target's snapshot status and queries its device or snapuserd state. Its retained branches can call `DeleteSnapshot` at `0x1c7ad0` for an unexpected non-snapshot target, `SnapuserdClient::InitiateMerge` at `0x1f2528` for an eligible userspace snapshot, and—after `CheckMergeConsistency` succeeds on a completed-target branch—`WriteSnapshotStatus` at `0x1c3c18` followed by `OnSnapshotMergeComplete` at `0x1cbf0c`. Read/query/consistency/write failures select failure results rather than the normal completion result (**SNAP-CHECK-TARGET**).
- **[F]** `WriteUpdateState` at `0x1c152c` constructs updated status and calls `WriteSnapshotUpdateStatus` at `0x1c9598`; this is persistent snapshot bookkeeping, separate from the boot-HAL `misc` record and from `CheckTargetMergeState`'s per-snapshot `WriteSnapshotStatus` operation (**SNAP-WRITE-STATE**, **SNAP-CHECK-TARGET**).
- **[F]** `AcknowledgeMergeSuccess` at `0x1caed8` uses the same indirect device-info recovery predicate as `FinishMergeInRecovery`. Its recovery-true branch calls `WriteUpdateState(...,5,0)`; its recovery-false branch instead calls `RemoveAllUpdateState` and can subsequently call `SnapuserdClient::DetachSnapuserd`. Because the fastboot merge entry is already behind `FinishMergeInRecovery`'s required recovery-true check, its success-acknowledgement branch writes state `5`; the acknowledgement routine's removal branch is not the recovery-success write (**SNAP-ACK**, **SNAP-FINISH**).
- **[F]** `RemoveAllUpdateState` at `0x1c1ae0` first requires its supplied prolog callback to return true and `RemoveAllSnapshots` at `0x1c2294` to succeed. It then calls `RemoveFileIfExists` for the snapshot-boot, rollback, forward-merge, and old-partition-metadata indicator/state paths, and calls `WriteSnapshotUpdateStatus` with a default-constructed `SnapshotUpdateStatus`. Failure of either prerequisite returns false before this cleanup/write sequence. This cleanup is referenced by merge-state processing; host `snapshot-update cancel` does not directly call it (**SNAP-REMOVE-STATE**, **SNAP-CHECK**, **SNAP-ACK**).
- **[F]** `RemoveAllSnapshots` must first list snapshots successfully. It obtains flashing status, current slot, and per-snapshot deletion decisions; its retained branches conditionally unmap a snapshot partition, call `DeleteSnapshot`, and remove COW-image artifacts through the image manager. A flashing-status query failure is logged but does not itself stop the routine, while list/unmap/delete/artifact failures affect its false result and therefore prevent the outer state-file cleanup sequence. It queries the current slot but contains no active-slot setter (**SNAP-REMOVE-SNAPSHOTS**, **SNAP-REMOVE-STATE**).

**[I]** Merge is consequently a substantially broader, state-dependent operation than the no-argument status query or host cancel. It can write snapshot/update metadata, delete state-dependent snapshot targets, initiate merge I/O through snapuserd, and perform state-dependent cleanup for an already-in-progress update. The snapuserd/kernel merge-I/O implementation was not exhaustively traced, so these manager-level calls are not an arbitrary-block-write finding. The reviewed path does not itself select a new active slot, issue a reboot, erase `/data/gsi`, or write ASUS unlock state. It requires an existing merge and valid snapshot/metadata state; static reachability does not show that an attacker can create those preconditions on a locked device.

## 4. Related recovery transport and OTA audit

Normal recovery ADB authentication, unauthenticated minadbd sideload/rescue services, FUSE transport, OTA verification ordering, the pre-verification parser, and their harness plan are maintained in `work/RECOVERY_SIDELOAD_AUDIT.md`. That report has its own relevant Evidence index; this report does not duplicate those findings or mix them into the fastbootd mutation matrix. The trusted-certificate identity comparison is summarized in §1.2 because it corrects a relevant artifact-identity assumption.

## 5. `asuskey`, `asuskey2`, `devinfo`, and unlock state

### 5.1 Bounded whole-ramdisk string reconciliation

**[F]** A case-insensitive exact-byte scan covered 272 regular extracted files, totaling 33,683,403 bytes (symlinks were not followed):

| Needle | Matches | Locations / meaning |
|---|---:|---|
| `asuskey` | 4 | `vendor_file_contexts` twice, `vendor_property_contexts` once, binary `sepolicy` once. No match in `recovery`, `fastbootd`, `adbd`, or `minadbd`. |
| `asuskey2` | 0 | No exact ASCII match in the scanned regular files. |
| `devinfo` | 1 | A comment in `vendor_property_contexts` (`# for asus_sp / ssn /devinfo domain`), not a block-device path or writer. |
| `ro.boot.verifiedbootstate` | 4 | `plat_property_contexts`, `system/bin/init`, `system/bin/fastbootd`, and `system/bin/adbd`. |
| `flashing unlock`, `flashing lock`, `oem unlock` | 0 each | No exact ASCII match in the scanned regular files. |

**[F]** `vendor_file_contexts:645` labels `/dev/block/platform/soc/1d84000.ufshc/by-name/asuskey` as `u:object_r:asuskey_block_device:s0`. `vendor_property_contexts:473` labels `vendor.debug.asuskey.ready` as `vendor_asus_unlock_prop`.

**[F]** No `asuskey2` or `devinfo` block-device label was found in the extracted file contexts. The binary policy was inventoried and hashed, but its allow rules were not decompiled; a type label alone does not prove fastbootd write permission.

### 5.2 Write conclusions

- **[F]** No executable hardcoded `asuskey`, `asuskey2`, or `devinfo` raw-write routine was established by the string and focused control-flow searches.
- **[F]** Generic `flash` / `erase` can reach physical partition handling after their unlocked-state gate. No separate ASUS key parser or special unlock-state write was found in that path (**FB-HANDLERS**, **FB-FLASH**, **FB-OPEN-PARTITION**).
- **[F]** fastbootd reads `ro.boot.verifiedbootstate` to make decisions; the reviewed handlers do not write that read-only boot property. The default mock fastboot HAL provides no OEM unlock implementation (**FB-LOCK**, **FB-MOCK**).
- **[F]** The reviewed GSI status writers, snapshot-cancel chain, merge-manager path, and OEM/post-wipe path contain no `asuskey*`, `devinfo`, or unlock-state write and no active-slot setter or reboot call. This is a bounded traced-path result, not a whole-boot-chain consumer analysis.
- **[I]** If a device is already `orange`, generic physical flashing may provide a route to request a write to `asuskey`, subject to filesystem-node and SELinux checks. That is an unlocked raw-flash capability, not evidence of a locked-device unlock bypass.
- **[I]** Corrupting or erasing a key/state partition cannot be equated with a controlled unlock without analyzing the consumer in the boot chain. It may instead prevent boot or trigger recovery. No such consumer behavior is claimed here.
- **[I]** Zero string matches are bounded negatives only. Generated names, indirect fs_mgr paths, other partitions, bootloader components, and string-free ioctl/write sequences remain outside that negative result.

## 6. Prioritized harness plan

All targets below are proposed host-side, emulator, or synthetic-node harnesses. They do not require or authorize device writes.

### P0 — Lock-gated raw-partition and slot commands

- **[I] Entry:** registered handlers, with `GetDeviceLockStatus` or its property provider varied across absent, empty, `green`, `yellow`, `orange`, mixed-case, and overlong values.
- **[I] Checks:** `download`, `flash`, `erase`, `set_active`, logical create/delete/resize, and `update-super` must deny every non-exact-`orange` state before any download buffer, metadata, slot, or block-device mutation. `orange` is the explicit unlocked branch.
- **[I] Instrumentation:** mock `OpenPartition`, `FlashBlockDevice`, boot control, and metadata writers; record call order and hash synthetic storage before/after. Include `asuskey`, `asuskey2`, `devinfo`, aliases, slot suffixes, and traversal forms.
- **[I] Oracle:** for these explicitly lock-gated commands only, zero write/open-for-write calls in locked states, independent of partition name. Do not apply this blanket oracle to GSI/snapshot handlers, which have separate conditional writes.

### P0 — Conditional GSI state harness

- **[I] Entry:** `GsiHandler` `0x19c9d0` and shipped `libgsi.so`, with mocked metadata mount and file I/O; vary non-`orange` versus `orange` independently.
- **[I] States:** metadata already mounted, newly mounted, or mount failure; `install_status` absent/present; valid/invalid/missing subcommand; write success/failure.
- **[I] Oracles:** no status-file write when metadata or the existence precondition fails; with both preconditions satisfied, `wipe` writes exactly `wipe` and `disable` writes exactly `disabled` to `/metadata/gsi/dsu/install_status`; an unknown second word reaches success without either writer. Assert no `/data/gsi` removal, active-slot setter, reboot, or unlock-state write in these functions. Exercise both destructor state bytes and verify that a pre-existing `/metadata` mount is not unconditionally unmounted.

### P0 — Conditional snapshot state harness

- **[I] Entry:** `SnapshotUpdateHandler` `0x19ccac`, QTI boot control, and libsnapshot with synthetic `misc`, metadata files, and device-mapper backends.
- **[I] Status/cancel states:** no-argument status queries for all boot-HAL values must not write. `cancel` with exactly two command words must call the setter with immediate value `4` only from states `2` and `3`; verify the bounded 64-byte read/modify/write at `misc` offset `0x8000`, preservation of other bytes, `fsync`, and failure ordering. Other states and argument counts must not invoke the setter; with otherwise valid arguments, states outside `2`/`3` must still exercise the observed fall-through-to-success behavior.
- **[I] Merge states:** `merge` with exactly two command words enters `FinishMergeInRecovery` only from state `3`. Cover metadata lock/mount failure, missing/corrupt update state, snapshot enumeration and target-state combinations, mapping failure, in-progress merge waits, merge failure, completion, cleanup, and unmap failure. Include the unexpected-target `DeleteSnapshot`, eligible-userspace-snapshot `InitiateMerge`, completed-target consistency/status-write/completion, and cleanup-prolog failure branches. Record each metadata and synthetic block mutation separately.
- **[I] Oracles:** distinguish a status query, `misc` merge-status write, snapshot metadata update, logical/snapshot mapping, actual merge I/O, and cleanup. No result should be labeled an active-slot change, reboot, arbitrary raw write, or unlock without a corresponding observed callee and state transition.

### P1 — OEM/post-wipe, getvar, and raw-resolver differential harness

- **[I] OEM:** compare exact `oem postwipedata userdata`, near-match strings, missing HAL, and arbitrary OEM commands. Assert exact rejection or mock unsupported status without writes. Separately verify that `OemPostWipeData` is called only for unlocked `erase userdata` after a successful synthetic wipe, never after open/wipe failure.
- **[I] Getvar:** enumerate output and partition-name handling; ensure `getvar:unlocked` and snapshot status are read-only.
- **[I] Raw resolver:** test canonical physical/logical names, aliases, slot suffixes, and traversal forms against synthetic nodes, independently of the lock-gate tests.
- **[I] Oracles:** no hidden OEM side effect, no getter mutation, and no claim of real `asuskey*`/`devinfo` writability without node and SELinux evidence. ADB/OTA/FUSE harnesses remain in the standalone audit.

## 7. Coverage limits and non-findings

- **[F]** This was static shipped-artifact analysis. No runtime lock state, active USB mode, SELinux decision, HAL presence, GSI installation, snapshot state, metadata contents, mapping result, or block-node writability was observed. Static reachability does not show that the required state exists on a particular device.
- **[F]** Focused native coverage included the fastboot handlers above, lock predicate, command/getvar dispatch, physical/logical opening and flash path, shipped GSI writers, QTI snapshot-status persistence, and the recovery merge manager's principal state-processing path. It was not a whole-binary proof of absence for every indirect call or every device-mapper/kernel effect.
- **[F]** Ghidra reported type-propagation and removed-unreachable-block warnings in some large snapshot functions. Where pseudocode collapsed control flow, callee/reference evidence and the nested function were used rather than treating the collapsed return as behavior. Indirect vtable calls and decompiler types remain limitations.
- **[F]** Conditional non-`orange` persistent writes **were** established for GSI install status and snapshot cancel; merge reaches additional conditional metadata/device-mapper state processing. The stale blanket “no concrete locked fastboot write” non-finding is withdrawn. The explicitly lock-gated raw download/flash/erase/logical/slot commands still reject before their reviewed mutations.
- **[F]** No ASUS OEM unlock implementation, direct raw unlock-state writer, `asuskey*`/`devinfo` mutation, active-slot change, reboot, or immediate `/data/gsi` deletion was established in the reviewed GSI/snapshot/OEM paths. Later consumers of changed GSI or snapshot state are separate from the writes observed here.
- **[I]** ABL/bootloader unlock logic, consumers of ASUS key partitions, and the runtime exploitability of state-dependent maintenance operations require separate artifacts and analysis. This report deliberately does not extrapolate bootloader behavior from recovery strings, partition labels, or missing lock checks alone.

## Appendix A: REA evidence index

All Evidence IDs below refer to static shipped-artifact observations. Each newly traced fastbootd/library result was accepted only when its subject SHA-256 matched the corresponding artifact in §1.2. Report-local views used for paging do not replace the parent analysis record.

| Key | Symbol / address | Evidence ID |
|---|---|---|
| **FB-COMMANDS** | fastbootd `FastbootDevice::FastbootDevice`, `0x1a008c` | `ev_934f7e783b8511ad6d4145ab4b4fcbb764350a4846f00d243f2eab519adf68bc` |
| **FB-EXECUTE** | `FastbootDevice::ExecuteCommands`, `0x1a10c0` | `ev_311f50946baed7eef49275eeefd7115a9994252e46dcbe951b55d162b0608ccc` |
| **FB-LOCK** | `GetDeviceLockStatus`, `0x1a7e0c` | `ev_7fbe5e6426cc64cf847bb2cb59bc856735f61f8e97e296cba3974f2138c96cc8` |
| **FB-DOWNLOAD** | `DownloadHandler`, `0x19a688` | `ev_ac410105b9d9249abc69583dc075441243933b28fe36e6964dcfad6a94ebec54` |
| **FB-ERASE** | `EraseHandler`, `0x199d60` | `ev_a73065b14a17dc9093c803ac50c8fc30650191661286eea9e7278ce5796d8ae5` |
| **FB-SET-ACTIVE** | `SetActiveHandler`, `0x19aaa8` | `ev_d8402291a02ba32c72ca97e5b1b36d10376a4934ed2e1a6998d85ecb9b77881c` |
| **FB-CREATE** | `CreatePartitionHandler`, `0x19ba64` | `ev_b179ccee7aecd77e0e4174ceeed28daa57e9e2ac088f6aa689823d28a91b8a6a` |
| **FB-DELETE** | `DeletePartitionHandler`, `0x19be7c` | `ev_f51bd3bc745d2b27387e567e1b3bfce935c3537996850dbfe4e7999a31568efe` |
| **FB-RESIZE** | `ResizePartitionHandler`, `0x19c104` | `ev_76e4a45afcc296441956b588158eb3d6c3e082e00a90aae2ffeb2a0221add35c` |
| **FB-FLASH-HANDLER** | `FlashHandler`, `0x19c5c8` | `ev_5a10f34b36aa3fadb6fe209de31ff966b05098090b06ed87a27e565bad72225a` |
| **FB-UPDATE-SUPER** | `UpdateSuperHandler`, `0x19c830` | `ev_a465b1a11dfc85b500e90fb3d099aaf781ccd873b2b790b83be90b630dcad936` |
| **FB-GSI** | `GsiHandler`, `0x19c9d0` | `ev_80ecdff5689ba8b930e7cb335864e7d2916ebb298945b6aa72bde79e6c6a4701` |
| **FB-AUTOMOUNT** | `AutoMountMetadata::AutoMountMetadata`, `0x1a8030` | `ev_0cb9b7000e008531bac8e11a502d8bc725783053a7373d90ce0b04fbf6a762ff` |
| **FB-AUTOMOUNT-DTOR** | `AutoMountMetadata::~AutoMountMetadata`, `0x1a829c` | `ev_04179de7ca32d84188de88d44da2bff45768b85ef1859c6d2d5203444af996d6` |
| **GSI-INSTALLED** | `libgsi.so` `android::gsi::IsGsiInstalled`, `0x102050` | `ev_b304c936d26dda835064ac189f2054dba3a79e9bb3bb6c838ec247533e06d3b7` |
| **GSI-WIPE** | `libgsi.so` `android::gsi::UninstallGsi`, `0x1027bc` | `ev_5b00b1a8e8ff9cbc6bb6577dc714b3d5f25beb302524ebf5535280004949272d` |
| **GSI-DISABLE** | `libgsi.so` `android::gsi::DisableGsi`, `0x102884` | `ev_98506e3a2475c74dbce9ee770005e00256d409e9847af2c42001d62fac409bf4` |
| **FB-SNAPSHOT** | `SnapshotUpdateHandler`, `0x19ccac` | `ev_eaecbde21ad4b9f65a7d84fadc05ba739b9e5274a0d4153515f98d9b1e269764` |
| **FB-SNAPSHOT-STATUS** | `GetSnapshotUpdateStatus`, `0x1ab2c8` | `ev_41086d38843da75a9b3f39d00cfc8eb77d7677226859b377ddd9febfb41f150a` |
| **BOOT-SNAPSHOT-SET** | QTI boot HAL `BootControl::setSnapshotMergeStatus`, `0x1044b4` | `ev_9ac12936e0117bf8a7b0bb718a5d633c12bcf87e5d5d07d32b6c62a01c26772d` |
| **BOOT-SNAPSHOT-GET** | QTI boot HAL `BootControl::getSnapshotMergeStatus`, `0x1044f4` | `ev_56c5dce9ad501a5658557e4cfdad23103c0b13377834a2338a157cd053ef56bc` |
| **QTI-SNAPSHOT-SET** | `libboot_control_qti.so` `set_snapshot_merge_status`, `0x10f240` | `ev_86be8a80516d9cb0d4b85111da04c77486d134438c995094952c463c3204aa85` |
| **QTI-MISC-MERGE** | `libboot_control_qti.so` `SetMiscVirtualAbMergeStatus`, `0x1129dc` | `ev_5ccb29f9a2978eff3e2c34ef90551d5ae14f236818db009f129f604a61ba6353` |
| **QTI-MISC-WRITE** | `libboot_control_qti.so` `write_misc_partition`, `0x11331c` | `ev_865a66aab2ec68dedb2df83b0a71915761a6d9af0fa86c5a6f37c2045a16ae8b` |
| **SNAP-FINISH** | `SnapshotManager::FinishMergeInRecovery`, `0x1d7600` | `ev_244e733495260e66426c87ad480e9569a4f32b58431024c5d0d2ab4943eb7406` |
| **SNAP-PROCESS** | `SnapshotManager::ProcessUpdateState`, `0x1c1238` | `ev_c3c488aabd6739fa09699cccca5afd5f58825395c74118038a2232d9fe6f8b78` |
| **SNAP-CHECK** | `SnapshotManager::CheckMergeState`, `0x1ca654` | `ev_82a30283583465fef405f0214e2512447263e3a8d9b2abcab3a0b72d92f998ca` |
| **SNAP-CHECK-LOCKED** | `SnapshotManager::CheckMergeState(LockedFile*, …)`, `0x1ca9a0` | `ev_07c7aeb474a77d811c542dc2eac6be939298ae917fdfd1555aeb95ab0e39cfd3` |
| **SNAP-CHECK-TARGET** | `SnapshotManager::CheckTargetMergeState`, `0x1cb360` | `ev_d4268dcedfb396fc5e5414110f20401d010e50f2c3098db93a926c51f77bcfe3` |
| **SNAP-WRITE-STATE** | `SnapshotManager::WriteUpdateState`, `0x1c152c` | `ev_a59ee598c8885a645be49c0f611e08c8b8bb6cbd639c7ab80a1cc4b4916d0811` |
| **SNAP-OPEN-FILE** | `SnapshotManager::OpenFile`, `0x1d1ec4` | `ev_e208210dd2118ac29fa6a9f8ab267c2ed71edc1ff9593a10900e88b4e53470c3` |
| **SNAP-ENSURE-META** | `SnapshotManager::EnsureMetadataMounted`, `0x1d6b40` | `ev_d82cf78f1e4629641a6d828637d146c2c286d2d2c6b780b9cbd546a7de5c6447` |
| **SNAP-CREATE** | `SnapshotManager::CreateLogicalAndSnapshotPartitions`, `0x1ceae4` | `ev_0c13b50abf609fb9ffe03579d5cd94b24206d5ebc57e30d2131050a140b78793` |
| **SNAP-MAP** | `SnapshotManager::MapAllPartitions`, `0x1cec50` | `ev_1442f8047220c8031920b4fe14da6b202517341942858a2e8ad99ab7cfb8246c` |
| **SNAP-UNMAP** | `SnapshotManager::UnmapAllPartitionsInRecovery`, `0x1d5b20` | `ev_1d85b13914af8804de1c2e34e96958687962141febb7b2fd31e6517d1a5f2c51` |
| **SNAP-ACK** | `SnapshotManager::AcknowledgeMergeSuccess`, `0x1caed8` | `ev_8a54499ff381fcefae0c2b4966ad1da8f39a2f591fbd22f60eebda74fd9b1f9e` |
| **SNAP-REMOVE-STATE** | `SnapshotManager::RemoveAllUpdateState`, `0x1c1ae0` | `ev_fa29029d55d207ab41090865d6d1c2c3799fa09f455127e0ab65586c8bbb2586` |
| **SNAP-REMOVE-SNAPSHOTS** | `SnapshotManager::RemoveAllSnapshots`, `0x1c2294` | `ev_1737e380fd6b7d5e83aae4036e6c9e38eebdba43c09be71215a62f09b4d0b647` |
| **FB-FETCH** | `FetchHandler`, `0x19d0b8` | `ev_3cf9b61c70a6a2e6b18ec6e38da7dc9ac395b631f820ccf71d69086720dcb4ff` |
| **FB-GETVAR** | `GetVarHandler`, `0x1962c0` | `ev_56deac629acde7e3afb619414c0ddf3a3f9d3b7209a18a36a39588cfd91a8f39` |
| **FB-GET-UNLOCKED** | `GetUnlocked`, `0x1aa340` | `ev_761b40836c16d66f4137c977a41f589779e9dacdfca270d4edd115463a9ed428` |
| **FB-OEM** | `OemCmdHandler`, `0x19a3c4` | `ev_757071c3ed926fdf6e9add9ae2c980e43c5b71138933ea57480e99e8509cd5f4` |
| **FB-POST-WIPE** | `OemPostWipeData`, `0x199ba8` | `ev_8c14301d14b0f4f864031134c69c4f2212f6bae592d09f3800a0233f53f2e61c` |
| **FB-MOCK** | mock fastboot HAL `doOemCommand`, `0x103110` | `ev_167fb59defa8eac4c52515542056f2c7bc191d449ab55eceffefca865a89b46c` |
| **FB-MOCK-POST-WIPE** | mock fastboot HAL `doOemSpecificErase`, `0x1033d0` | `ev_ba53c13d0e97c9ae519242234e8c19026e16f04f0f9f5ade83c92bb846ed6df9` |
| **FB-FIND-PHYSICAL** | `FindPhysicalPartition`; base-path reference `0x1a74f0` | `ev_b9971d413d8baed8a5f8040110f1519ac23ba458b5b9e9764bedeeff2c5458f9` |
| **FB-OPEN-PARTITION** | `OpenPartition`, `0x1a6cbc` | `ev_152ed1773698cb7597bd1fb0941b086b2b06cf4aa97e510a1df0090e7d461267` |
| **FB-FLASH** | `Flash`, `0x1a2860` | `ev_5c5fdc91df29a02ace881ae77cf4e6dd6d7985476b0c5b9d766e8f89d7a21d45` |
| **FB-HANDLERS** | Collective reference to the individual fastboot handler records above | See **FB-DOWNLOAD**, **FB-ERASE**, **FB-SET-ACTIVE**, **FB-CREATE**, **FB-DELETE**, **FB-RESIZE**, **FB-FLASH-HANDLER**, **FB-UPDATE-SUPER** |
| Related ADB / sideload / OTA records | See `work/RECOVERY_SIDELOAD_AUDIT.md`, Appendix A | Not duplicated here |
