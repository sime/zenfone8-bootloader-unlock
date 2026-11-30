# ZF10 `oem set-permissive` post-boot and raw-write audit

**Firmware:** ASUS AI2302 Android 13 `.52` (`33.0220.0220.52-1.1.4-2308-user`)<br>
**Primary ABL:** `work/raw/zf10_52_linuxloader.efi`, SHA-256 `c6367be5b3647094b66e25a8cd95e6c53f07a1a3f2fa2d6f04a42a910c90930b`<br>
**Evidence type:** static instruction, configuration, source-matching, and host-side package analysis only<br>
**Runtime boundary:** no ZF10 or unlocked donor was attached or executed; no on-device result is claimed<br>
**Date:** 2026-11-30

## Verdict

**No concrete locked-ZF10 chain from `oem set-permissive` through normal Android userspace to an ABL-trusted raw-state write and unlock is demonstrated.**

The separate stages resolve as follows:

1. **The ABL request does not establish a permissive normal-Android system.** The `.52` ABL appends ` androidboot.selinux=permissive selinux=0`, but the shipped user-build second-stage `/system/bin/init` checks `security_getenforce()` and, unless the result is already `1`, calls `security_setenforce(1)`. Matching AOSP makes a failed set fatal. Thus the inspected successful second-stage path re-enforces SELinux rather than silently retaining the ABL-requested permissive state. This is a static normal-boot-path conclusion, not an observed runtime result or a claim about every transient first-stage state.
2. **Even hypothetical SELinux permissive is neither Unix root nor raw-block access.** The stock `user`/`release-keys` build has `ro.secure=1`, `ro.adb.secure=1`, and `ro.debuggable=0`; production `adbd` drops to UID/GID `2000` and rejects `adb root`. SELinux permissive does not change Unix UID/GID ownership, Linux capabilities, Binder UID/package/signature checks, or ABL image/token verification.
3. **The independent HW-fence `init=/sh` idea does not supply a root shell.** A fitting token exists, but the accessible initial ramdisk already supplies `/init`, so ordinary first-stage execution does not replace that file with `init=`. More decisively, none of the inspected normal-boot images ships `/sh`. `rdinit=/sh` has no clean fitting HW-fence spelling and names the same nonexistent file.
4. **A real but conditional raw `asuskey` writer exists.** Exported `com.asus.dm.c2dm.UnlockService` accepts a byte array through Binder transaction 7, writes `/ADF/asuskey.bin`, and triggers the root `writekey` service. `writekey` requires 256 readable bytes and writes exactly those 256 bytes to the start of the `asuskey` block device. It performs no RSA verification. However, the Java Binder method independently requires an allowlisted package name and an ASUS signature match; stock shell fails that check and cannot create the input through `/ADF`'s Unix permissions. No stock token-producing write caller was found in the analyzed `OpenBeta` APK.
5. **Raw byte corruption is not unlock acceptance.** The RD/xts consumer reads `0x100` bytes from `asuskey` but strictly verifies them with the embedded CN=Timo RSA-2048 key before setting unlock/authorization state. The ordinary unlock flow instead uses `asuskey2` and the strict AsusUnlock RSA verifier. On the fused configuration, authoritative device-state I/O is routed to the keymaster TA, not a plain `devinfo` byte. No concrete mutable raw location was found that overrides those consumers.

The useful conclusion is therefore narrower than “permissive gives unlock”: there is a shipped, signed-caller token-writing design and there are independent kernel-command-line weaknesses, but the required caller, valid signed token, and ABL/TA consumer transitions remain unbridged.

## 1. Scope and verified artifacts

Only normal-boot `boot`, `init_boot`, `vendor_boot`, `system`, and `vendor` were used for normal-Android conclusions. Recovery and fastbootd configuration were not substituted for normal-boot evidence.

Source OTA:

<https://dlcdnets.asus.com/pub/ASUS/ZenFone/AI2302/UL-ASUS_AI2302-ASUS-33.0220.0220.52-1.1.4-2308-user.zip>

The fetchers used verified ranges. Contiguous large-partition reads were split into OTA operations, but every operation's encoded data hash was checked independently before reconstruction. Revalidation produced **2,945/2,945 passing operation hashes** and exact final sizes and hashes:

| Partition | Operations verified | Final size | Final SHA-256 |
|---|---:|---:|---|
| `boot` | 48/48 | 100,663,296 | `253876123e19a4f36707aebdf6cd745c9a2707b9238d9ccfe4014e04532ee492` |
| `init_boot` | 4/4 | 8,388,608 | `9fd95ab11d99ce7ee4dd23c208bd27d50f4e0d2c798bc299db44e98e129412eb` |
| `vendor_boot` | 48/48 | 100,663,296 | `c1ad6dc3a08183e1d787a69b8dd844a5cf3cb6d065bfb75773951237ef9c0e44` |
| `system` | 1,962/1,962 | 4,112,568,320 | `252da6d0a9bda011cb4b357c6545dbcc8013ba08416539228407d26cddc0119c` |
| `vendor` | 883/883 | 1,851,502,592 | `dfc40917f6f0b159764419775402d4edb2715d9a3e517286c198f85c62adeb4e` |

The corresponding `fetch_*_metadata.json` files record each expected and actual operation hash, final hash, and `final_verified: true`. The images are under `work/raw/`; analysis outputs are under `work/permissive_postboot_analysis/`.

Important extracted subjects:

| Subject | SHA-256 |
|---|---|
| `boot/kernel.bin` | `69c07fab559acf6d3ec0a7eb0b46c4e81403b9915d222cae4c1e56915bb09a40` |
| Embedded kernel configuration | `e5c6382001230025cd962589e28b8614243e4f1c83e9a2164befa132778679a4` |
| `system/bin/init` | `468d1635a2abf4d5b7d7ada817193758e7a1414d9ee821fd8dd265dd2dd17fba` |
| `vendor/bin/writekey` | `bfe0a9299cbd38017f9bfb3f55e51af71b14b417cd8522b3cdd939a8c9bbed37` |
| APEX `adbd` | `a7b71e037d257feb0e23bec5e11c6fa0325f9640ff03301e1db9f48d2de31296` |
| `DMClient.apk` | `736f753668470818ee7e14525743827f3e65918cec8e90a4753556922ecabe6e` |
| `OpenBeta.apk` | `cd8cac9af7cd76594cc619498c3f8eef010b7324a6ae7814dae047bf8280c345` |
| `FileManager.apk` | `412ed17606395529b4f8f9d2157b38e9f4469ade29b4b069c7eee5b8e238de2c` |

The kernel identifies itself as:

```text
5.15.74-android13-8-00002-g0117d9519ebc-ab10296029
```

Matching Android common-kernel revision `0117d9519ebc` was used for `init=`, `rdinit=`, root-mount, and related command-line semantics. Shipped machine code, not generic AOSP behavior alone, decides the second-stage SELinux conclusion.

## 2. ABL permissive request versus shipped Android enforcement

### 2.1 What the ABL contributes

`work/PERMISSIVE_RESET_AUDIT.md` establishes the `.52` ABL path:

```text
fastboot oem set-permissive
  → cold reset with reason 0x0c
  → reset-reason case 0xe150c
  → append " androidboot.selinux=permissive selinux=0"
  → include that fragment in the Android kernel command line
```

No per-handler or reset-case unlock check was found. That proves an ABL command-line request, not an ABL unlock and not a final Android enforcement state.

The extracted kernel configuration contains:

```text
CONFIG_SECURITY_SELINUX=y
# CONFIG_SECURITY_SELINUX_BOOTPARAM is not set
CONFIG_SECURITY_SELINUX_DEVELOP=y
```

Consequently the ordinary `selinux=` kernel boot handler is compiled out. The remaining possible Android-stage influence is the `androidboot.selinux=permissive` property path, which must be tested against the shipped `init`, not assumed from its name.

### 2.2 Decisive second-stage machine code

The shipped `system/bin/init` contains this enforcement-setting sequence after policy loading and `/dev/selinux` relabeling:

```text
0x1362d4  bl   security_getenforce@plt
0x1362d8  cmp  w0, #1
0x1362dc  b.eq 0x1362fc              ; already enforcing
0x1362e0  mov  w0, #1
0x1362e4  bl   security_setenforce@plt
0x1362e8  cbz  w0, 0x1362fc          ; success
0x1362ec  ...                         ; fatal-error path
```

Evidence: `work/permissive_postboot_analysis/evidence/init_selinux.disasm.txt` (focused extraction from the full disassembly), around the listed VAs. This shipped path unconditionally selects enforcing mode when enforcement is not already enabled; it does not retain a permissive result based on the ABL argument.

The matching AOSP Android 13 source in `aosp_source/selinux_r31.cpp` corroborates the operation and its failure semantics:

```cpp
bool kernel_enforcing = (security_getenforce() == 1);
bool is_enforcing = IsEnforcing();
if (kernel_enforcing != is_enforcing) {
    if (security_setenforce(is_enforcing)) {
        PLOG(FATAL) << "security_setenforce(...) failed";
    }
}
```

`SelinuxInitialize()` invokes `SelinuxSetEnforcement()` before restoring and executing `/system/bin/init` as `second_stage`. In the shipped binary, `is_enforcing` has been compiled to the enforcing outcome visible above. A failed request therefore does not provide a silent “continue permissive” branch on the matching successful path.

**Bounded result:** the inspected successful second-stage normal-boot path ends this transition with SELinux enforcing. No ZF10 boot was observed, so this report does not claim a measured `getenforce` result, exclude every earlier first-stage interval, or generalize to another Android build.

## 3. SELinux permissive would still not provide stock root

The system properties are:

```text
ro.build.type=user
ro.build.tags=release-keys
ro.secure=1
ro.adb.secure=1
ro.debuggable=0
```

The APEX init declaration starts:

```text
service adbd /apex/com.android.adbd/bin/adbd --root_seclabel=u:r:su:s0
    socket adbd seqpacket 660 system system
    disabled
    seclabel u:r:adbd:s0
```

`--root_seclabel` selects a label for an allowed root mode; it does not itself authorize root. In the production `adbd` machine code, the ordinary privilege-dropping branch calls:

```text
0x9a400  mov w1, #0x7d0    ; 2000
0x9a404  bl  minijail_change_gid
0x9a40c  mov w1, #0x7d0    ; 2000
0x9a410  bl  minijail_change_uid
0x9a418  bl  minijail_enter
```

The focused instruction window is retained at `work/permissive_postboot_analysis/evidence/adbd_uid.disasm.txt`. The same binary contains the production rejection text `adbd cannot run as root in production builds`. Thus stock ADB shell identity and `adb root` behavior are independent of whether SELinux would deny an operation.

This distinction also applies to Binder. Java calls to `Binder.getCallingUid()`, `PackageManager.getNameForUid()`, and `PackageManager.checkSignatures()` are framework/package-manager authorization decisions. Permissive SELinux does not turn shell UID `2000` into an allowlisted ASUS package or make its signing certificate match FileManager's certificate.

## 4. Independent HW-fence short tokens: concrete consequences

`work/HW_FENCE_AUDIT.md` already proves the 31/32/>32-byte consumer boundary, ABL preservation of control bytes, and Linux tokenization. That parser proof is not repeated here. For an argument `A` after leading ASCII spaces are stripped:

```text
stored length = 21 + len(A)
```

Values through 31 stored bytes have the clean consumer path. The security question is what a resulting token actually changes:

| Argument `A` | Stored bytes | Source-supported consequence | Privilege/raw-write assessment |
|---|---:|---|---|
| `0 rodata=0` | 31 | Sets generic `rodata_enabled` false; strict kernel RWX finalization is skipped and the matching source logs `Kernel memory protection disabled.` | A real kernel memory-protection relaxation, but **not a write primitive by itself**. A separate kernel memory-corruption or privileged execution primitive would still be required. |
| `0 nokaslr` | 30 | Disables kernel address-space layout randomization. | Makes addresses more predictable; does not grant a UID, capability, block-device write, or ABL state change. |
| `0 rw` | 25 | Clears `MS_RDONLY` in kernel `root_mountflags`. | Does not itself remount Android `/system`, bypass dm-verity/AVB, alter `/ADF` ownership, or open a raw block node to shell. |
| `0 debug` | 28 | Raises kernel console log level. | Logging only. |
| `0 quiet` | 28 | Lowers kernel console log level. | Logging only. |
| `0 init=/sh` | 31 | Sets the post-ramdisk `execute_command` to `/sh` if that stage is reached. | **No usable shell:** ordinary `/init` runs first and `/sh` is not shipped. |
| HT + `init=/sh` | 30 | Same `execute_command` token after Linux whitespace parsing, if HT is delivered. | Same missing-file and first-stage limitations; no root shell. |
| HT + `rdinit=/sh` | 32 | Would select the initial ramdisk executable, but this is the exactly-32-byte over-read case, not a clean value. | No clean fitting spelling, and `/sh` is absent in any event. |

Relevant embedded configuration also includes:

```text
CONFIG_STRICT_KERNEL_RWX=y
CONFIG_STRICT_MODULE_RWX=y
CONFIG_RANDOMIZE_BASE=y
# CONFIG_DEVMEM is not set
```

In particular, `rodata=0` should be prioritized over logging/KASLR changes only as an exploitation enabler. It must not be reported as direct kernel write access. The configuration does not ship `/dev/mem` support through `CONFIG_DEVMEM`, and none of these tokens changes the later ABL RSA or TA checks.

### 4.1 Why `init=/sh` fails on the shipped normal boot

The matching kernel source initializes:

```c
static char *execute_command;
static char *ramdisk_execute_command = "/init";
```

`init=` changes only `execute_command`; `rdinit=` changes `ramdisk_execute_command`. During `kernel_init_freeable()`, the kernel tests access to `ramdisk_execute_command`. If accessible, it leaves that initial command in place. Later `kernel_init()` does:

```c
if (ramdisk_execute_command) {
    ret = run_init_process(ramdisk_execute_command);
    if (!ret)
        return 0;
}

if (execute_command) {
    ret = run_init_process(execute_command);
    if (!ret)
        return 0;
    panic("Requested init %s failed ...");
}
```

The normal-image inventories are:

| Image | Ramdisk entries | `/init` | `/sh` |
|---|---:|---|---|
| `boot` | 0 (header ramdisk size zero) | absent | absent |
| `init_boot` | 17 including trailer | present, executable, 2,621,256 bytes | absent |
| `vendor_boot` | 304 including trailer | absent | absent |

The extracted `system` and `vendor` roots also contain no root-level `/sh`. Therefore:

- With accessible `/init`, `init=/sh` does not replace the first program executed from the initial ramdisk.
- If a later `execute_command=/sh` attempt were reached, its explicit failure would panic rather than create a shell from a nonexistent file.
- `rdinit=/sh` would make the initial access check fail for the same missing file; it is also not a clean HW-fence value at the available length.

This rejects the concrete `/sh` spelling, not every imaginable initial-ramdisk exploit. No other executable, writable medium, or successful command delivery is inferred.

## 5. The conditional `asuskey` raw writer

### 5.1 Init trigger, Unix ownership, and raw-node access

`system/etc/init/init.asus.unlock.rc` ships:

```text
service writekey /vendor/bin/writekey
        class core
        oneshot
        disabled

on property:sys.debug.write.asuskey=1
        chmod 0644 /ADF/asuskey.bin
        start writekey
```

The vendor init script mounts and configures `/ADF` on `post-fs-data`:

```text
mount ext4 /dev/block/bootdevice/by-name/ADF /ADF nosuid nodev noatime barrier=1
chmod 0775 /ADF
chown system system /ADF
restorecon_recursive /ADF
```

`/ADF(/.*)?` is labeled `demoapp_file`. The directory mode has no world-write bit. A stock UID/GID-2000 shell is neither its `system` owner nor its `system` group, so it cannot create `/ADF/asuskey.bin` through ordinary Unix permissions. The later `chmod 0644` applies to an already-created input file; it does not make the directory writable and does not help shell create that file.

The raw device has a specific SELinux label:

```text
/dev/block/platform/soc/1d84000.ufshc/by-name/asuskey
    u:object_r:asuskey_block_device:s0
```

The shipped vendor policy gives `writekey` read/write/open access to `asuskey_block_device`; no equivalent shell write rule was found in the inspected platform/vendor policy. SELinux permissive would relax that MAC boundary, but not Unix mode bits. Neither shipped `ueventd.rc` contains an `asuskey` permission override. Matching `init` device code defaults an unmatched device node to `0600`, UID `0`, GID `0`. Thus hypothetical permissive alone still would not let UID/GID-2000 shell open the raw node.

The two properties have different roles:

- `sys.debug.write.asuskey=1` is the trigger; by itself it supplies no 256-byte input.
- `vendor.debug.asuskey.ready=1` is set by `writekey` only after a complete raw write; it is an output/readiness signal, not authorization.

Even under a hypothetical permissive premise in which a shell-originated property set is not blocked by SELinux, the missing `/ADF` producer and root-owned raw node remain independent barriers. No shell socket/service chain around those checks is assumed.

### 5.2 Exact `writekey` behavior

The `vendor/bin/writekey` disassembly at `work/permissive_postboot_analysis/writekey.disasm.txt` establishes the complete length and write sequence:

| VA | Operation | Consequence |
|---|---|---|
| `0x1080` | References `/ADF/asuskey.bin` | Fixed input pathname |
| `0x1130`–`0x1138` | `fopen(input, "rb")` | Input must be openable/readable |
| `0x1164`–`0x1174` | `fread(buf, 1, 0x100, input)` | Reads at most 256 bytes |
| `0x1184`–`0x1188` | Compares result with `0x100`; branches to error on mismatch | **Fewer than 256 readable bytes produces no raw write** |
| `0x11ac`–`0x11b8` | Closes and removes the input after the successful full read | Longer input is consumed only through its first 256 bytes, then the file is removed |
| `0x11c0`–`0x11cc` | `fopen("/dev/block/bootdevice/by-name/asuskey", "wb+")` | Opens the raw target |
| `0x11f8`–`0x1208` | `fwrite(buf, 1, 0x100, target)` | Writes exactly 256 bytes from the beginning |
| `0x1210`–`0x1214` | Requires `fwrite == 0x100` | Short writes take the error path |
| `0x1240`–`0x1248` | Closes the target and calls `sync()` | Completion follows a full write |
| `0x124c`–`0x1260` | Sets `vendor.debug.asuskey.ready=1` | Readiness is set only after the full write/sync sequence |

For input longer than 256 bytes, `fread(..., 1, 256)` returns 256 and the remaining bytes are ignored. For input shorter than 256 bytes, the error branch does not reach the input removal, block open, or raw write.

The service has no RSA parser, certificate operation, signature comparison, or call into the ABL verifier. It is a raw byte writer. Any authenticity decision occurs later and independently in a consumer.

### 5.3 Shipped Java producer and its non-SELinux gate

`DMClient.apk` declares:

```xml
<manifest android:sharedUserId="android.uid.system"
          package="com.asus.dm" ...>
...
<service android:name="com.asus.dm.c2dm.UnlockService"
         android:exported="true"/>
```

There is no declared service-level permission. Its shipped Java method corresponding to `writeSignKey(byte[])` does the following after authorization:

1. Opens `/ADF/asuskey.bin` with `FileOutputStream`.
2. Writes the caller-provided byte array.
3. Sets `sys.debug.write.asuskey=1`.
4. Checks `vendor.debug.asuskey.ready` in a five-iteration loop with one-second sleeps.
5. Reports success only if readiness is observed.

Primary evidence: `work/permissive_postboot_analysis/evidence/DMClient/UnlockService.java`, method `w0(byte[])`, with `UnlockService.fallback.java` providing instruction-oriented fallback corroboration. `work/permissive_postboot_analysis/evidence/OpenBeta/IAsusUnlockService.java` retains the bundled Binder interface, which maps this operation to **transaction 7** and parcels a byte array.

The authorization is not merely `exported=true`. Before opening the file, the method calls the equivalent of:

```java
h.Z(context, Binder.getCallingUid())
```

`e2.h.Z()` requires `PackageManager.getNameForUid(callingUid)` to equal one of:

```text
com.asus.unlock
com.asus.openbeta2
com.asus.unlocktool
com.asus.cn.unlock
```

It then requires `PackageManager.checkSignatures()` for that package's UID and `com.asus.filemanager` to report a match. This package/signature check remains effective under SELinux permissive. Stock shell's package identity does not satisfy the allowlist.

The shipped `OpenBeta` package is named `com.asus.openbeta2`. Its `META-INF/AMAX.RSA` and FileManager's corresponding certificate have the same ASUS AMAX subject and SHA-256 fingerprint:

```text
9A:F9:49:7B:EC:4A:32:A8:AA:06:9D:C2:0B:0E:77:3A:
86:6B:80:55:D2:AF:6B:FC:A7:7E:23:4A:3A:2B:21:93
```

That establishes that the stock OpenBeta package has the expected package name and certificate relationship. It does **not** establish a write invocation: both normal JADX output and the fallback DEX-derived output found `writeSignKey` only in OpenBeta's bundled Binder interface/stub/proxy, while its shipped service utilities contain reads such as IMEI/SSN getters. The complete literal-search transcript across 1,691 Java files in each output is retained at `work/permissive_postboot_analysis/evidence/OpenBeta/writeSignKey_search.txt`; the relevant `Utils`/`BindService` classes are retained beside it. No application write-call site was found in the analyzed OpenBeta code.

This is a bounded negative, not proof that no ASUS caller can exist. The other allowlisted downloadable/stock caller APKs, an official token-acquisition implementation, and an ASUS-issued token were not available in the analyzed artifact set. No unsigned or shell-reachable caller is inferred.

`DMClient`'s complete Java producer is sufficient for this path; `libunlock.asus.so` is not required. The inspected native libraries register JNI for `com/asus/unlock/device/Device`, a class not found in the analyzed DMClient or OpenBeta code. Native 32/64-bit disassembly is retained as corroborating analysis, but no native-only caller is assumed.

## 6. Consumer-side gates after a hypothetical raw write

The audit deliberately separates four outcomes:

| Stage | What would be established | What it would not establish |
|---|---|---|
| SELinux permissive | Linux MAC denials are logged rather than enforced during that state | Unix root, Binder signature acceptance, raw-node mode changes, or ABL unlock |
| `/ADF/asuskey.bin` creation | A caller supplied bytes to the intended staging file | A raw write occurred or the bytes are a valid token |
| 256-byte `asuskey` write | The first 256 raw bytes were replaced/corrupted | RSA verification passed, TA state changed, or ABL accepted unlock |
| ABL unlock acceptance | An authorized verifier/state path marked the device unlocked | Established only by the independent consumer path, not by the writer's return/property |

### 6.1 RD/xts token verification remains strict

`ZF10_PORTABILITY.md` §§5.8 and 5.12 and `work/RD_XTS_AUDIT.md` establish:

```text
oem xts-unlock
  → verify_RD_unlock (0xaf530)
  → read 0x100 bytes from item L"asuskey"
  → parse embedded X.509 at 0x2b2419 (length 0x3d5)
  → RSA_public_decrypt(..., RSA_PKCS1_PADDING=1)
  → compare recovered plaintext with the device-derived lowercase hex value
  → only on success set authorization and unlock state
```

The certificate is CN=Timo, RSA-2048, exponent 65537. OpenSSL's strict type-01 padding behavior and the nonzero-length ASCII comparison fail closed. The ignored decrypt return value does not create a bypass because failed padding leaves the zeroed output buffer unchanged, which cannot equal the nonempty ASCII device string.

Thus the `writekey` length exactly matches the token consumer's `0x100` read, but arbitrary 256-byte content is only token replacement/corruption. A valid ASUS signature over the expected device value is still required. No official token or token-producing stock write caller was found.

### 6.2 The ordinary unlock token is a different store and verifier

The ordinary ASUS unlock path uses `asuskey2` and the AsusUnlock RSA-2048 exponent-3 certificate with strict full PKCS#1 v1.5 encode-and-compare verification. A raw write to `asuskey` does not patch `asuskey2`, the AsusUnlock public key, the verifier, or its expected device identity.

The xts and ordinary flows must therefore not be merged merely because both can eventually influence unlock-related state. Each has its own signed-token gate.

### 6.3 Plain raw state does not override TA-backed state

The fused `.52` configuration carries `SecurityFlag = 0xC4`. The established VerifiedBootDxe behavior routes persistent authoritative device-state I/O through the VerifiedBoot protocol to the keymaster TA. Clearing that routing would implicate the signed `uefi` container, not an arbitrary plain `devinfo` byte.

Accordingly, even a separate hypothetical raw-block primitive would need a consumer-specific proof. The inspected evidence provides no concrete mutable raw location that:

- changes the keymaster-TA-backed unlock value directly;
- causes the RD/xts verifier to accept an unsigned token;
- causes the ordinary AsusUnlock verifier to accept an unsigned token; or
- patches signed verifier/configuration state without failing its independent authentication.

Runtime `SecurityFlag` and TA internals were not measured, but that limitation does not turn a plain raw write into demonstrated TA-state modification.

## 7. Final chain assessment and limitations

### Established statically

- The `.52` ABL deliberately appends a permissive-related Android command-line fragment without a local unlock check in the audited path.
- The shipped second-stage user-build `init` explicitly requests enforcing mode and treats failure as fatal in matching source.
- Stock production ADB remains UID/GID 2000 and rejects root mode in production.
- The clean HW-fence `init=/sh` spellings do not name a shipped file and do not replace the accessible initial `/init`; `rodata=0` is a protection relaxation, not a raw write.
- A signed-caller DMClient → `/ADF/asuskey.bin` → property trigger → root `writekey` → 256-byte `asuskey` producer/writer design is present.
- The Java producer has independent package-name and certificate checks; shell and `/ADF` Unix ownership do not provide a stock-shell route.
- `writekey` itself does not authenticate its input, but the RD/xts and ordinary ABL consumers do, and authoritative fused state is TA-routed.

### Not established

- Locked retail USB/fastboot delivery, final runtime kernel command line, transient first-stage state, or observed `getenforce` output.
- A normal-Android privilege escalation, Unix-root shell, arbitrary block-device write, or shell-reachable invocation of the signed Binder writer.
- A stock application call that supplies a valid official token to transaction 7. The analyzed OpenBeta APK exposes the interface but no write-call site was found; other allowed packages were not available for equivalent analysis.
- An ASUS-issued RD/xts or AsusUnlock token, either ASUS private key, or a verifier bypass.
- A raw write to keymaster-TA-backed state, an accepted ABL unlock, or an AVB/image-authentication bypass.
- Behavior of other firmware/Android builds or an exhaustive audit of every installed/downloadable Android package and every TA implementation.

**Final assessment:** `oem set-permissive` is not, on the inspected successful Android second-stage path, a persistent permissive-boot primitive. Even assuming permissive as a hypothetical, it does not remove the Unix, Binder, RSA, or TA boundaries. The shipped 256-byte `asuskey` writer is security-relevant because it can replace token bytes for an authorized signed caller, but neither stock shell reachability nor valid-token production nor ABL acceptance follows from it. No locked-to-normal-userspace raw-write/unlock chain is demonstrated, and further work should target a concrete missing caller/consumer transition rather than relabeling command-line, logging, KASLR, or byte-corruption effects as an unlock.
