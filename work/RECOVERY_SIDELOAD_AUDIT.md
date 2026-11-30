# ZenFone 10 `.52` recovery: sideload, rescue, ADB, and OTA audit

**Target:** ASUS ZenFone 10 / `ASUS_AI2302`, Android 13, build `33.0220.0220.52`<br>
**Analysis:** static analysis of the verified recovery partition and its extracted ramdisk<br>
**Date:** 2026-11-30<br>
**Scope:** normal recovery ADB authentication/root/services, unauthenticated sideload/rescue transport, pre-verification OTA parsing, `update_engine_sideload` verification and partition writes, SELinux constraints, trusted-certificate identity, and correlation with ASUS unlock-state names<br>
**Companion report:** `work/RECOVERY_FASTBOOTD_SURFACE.md` contains the fastbootd analysis and its separate Evidence index.

## Reading rules

- **[F]** is a direct observation from shipped files, deterministic local parsing/hashing, or native control flow. Addresses are Ghidra virtual addresses, not file offsets. Half-open function ranges are used where given.
- **[E]** is an observation from selected shipped AArch64 instructions executed under Unicorn with explicitly mocked interfaces. It is host control-flow evidence, not a device result. The companion `work/sideload_host_analysis/REPORT.md` uses **[S]** for its own direct shipped-instruction observations; that label has the same evidence role as **[F]** here.
- **[I]** is an inference, security implication, or proposed test. It is not an observed runtime result.
- Evidence keys resolve to full REA Evidence IDs in [Appendix A](#appendix-a-rea-evidence-index). Exact printable-string file offsets are retained in `work/recovery_analysis/*.strings.txt`.
- No target code was executed on a device. No device write, unlock, sideload, ADB authorization, or fastboot command was attempted. Host emulation did not perform an installation, mount, transport, or physical write. No conclusion below is a runtime exploitability claim.

## Executive result

**[I] Overall verdict: no local locked-device bootloader-unlock path was established in this recovery/sideload audit.** The reviewed image contains an intentionally unauthenticated but restricted sideload/rescue transport, a real rescue-requested data-wipe path, correctly signed OTA partition-update capability, and broad recovery-domain SELinux block-device permissions. Those facts do not combine into a demonstrated unsigned partition write, unknown-key ADB bypass, OTA signature bypass, controlled `asuskey*`/`devinfo` mutation, or bootloader unlock. This is a bounded static and explicitly mocked host-emulation result, not a proof that no vulnerability exists.

| Surface | Result |
|---|---|
| Normal recovery ADB authentication | **[F]** This `user` build requires ADB authentication unless the device is debuggable or verified-boot state is exactly `orange`. Shipped properties include `ro.secure=1`, `ro.debuggable=0`, and `ro.adb.secure=1` (**ADB-MAIN**, **ADB-PACKET**). The `orange` exemption is an already-unlocked-state exposure, not a locked-state bypass. |
| Normal ADB root and services | **[F]** The shipped `adbd_main` drops to UID/GID 2000 under `ro.secure=1`; `restart_root_service` rejects `adb root` on a non-debuggable production build. General shell/exec/sync services exist downstream of normal ADB connection/authentication, but the `adbd` domain has no `blk_file` allow rule and `shell` has only `getattr` on `dev_type:blk_file` (**ADB-PRIV**, **ADB-ROOT**, **ADB-SERVICES**). |
| adb sideload transport | **[F]** `minadbd` deliberately clears `auth_required`; sideload CNXN does not require RSA authorization. Its dispatcher exposes sideload/rescue/reboot services, not a general shell (**MINA-MAIN**, **MINA-CNXN**, **MINA-DISPATCH**). |
| Rescue services and wipe | **[F]** Active rescue mode exposes `rescue-install:`, `rescue-getprop:`, and `rescue-wipe:` without ADB host-key authorization. `rescue-wipe` accepts only target `userdata`, sends recovery's wipe command, and reaches `WipeData(device, false, false)`. That routine conditionally rewrites Virtual A/B merge state and requests erasure of `/data` plus present `/cache` and `/metadata` volumes. It does not expose an arbitrary partition selector or a reviewed ASUS unlock-state write (**MINA-WIPE**, **REC-RESCUE-COMMANDS**, **REC-RESCUE-WIPE**, **REC-WIPE-DATA**). |
| OTA acceptance | **[F]** Transport access is not a signature bypass. `InstallPackage` calls `verify_package`, which loads the embedded trust store and returns success only when `verify_file` verifies a whole-file signature. Metadata processing and updater execution occur after that success (**REC-INSTALL**, **REC-VERIFY-PACKAGE**, **REC-VERIFY-FILE**). |
| Pre-verification parser | **[F/E]** Attacker-controlled footer, EOCD, signature-container, and ASN.1 fields are parsed before a signature can be accepted. A 306-case original-instruction host suite matched its parser/digest oracles with no unexpected emulation error; two injected hash-update failures were ignored but continued only to an always-rejecting RSA mock. No concrete memory-safety or verification bypass was established (**REC-VERIFY-FILE**; `work/sideload_host_analysis/REPORT.md`). |
| `update_engine_sideload` | **[F]** Recovery constructs its A/B arguments only after package verification. On the shipped production configuration, mandatory payload-metadata verification precedes manifest parsing, partition enumeration, device opening, and writes. The signed manifest is copied into an install plan, resolved through static/dynamic boot control, and opened read/write by `PartitionWriter::Init`; this is signed-OTA capability, not an unsigned pre-auth write primitive (**REC-AB-COMMANDS**, **UE-APPLY**, **UE-METADATA-ASM**, **UE-INSTALL-PLAN**, **UE-PARTITION-INIT**). |
| SELinux and unlock state | **[F]** The decoded shipped policy is enforcing-oriented (`handle_unknown=deny`, no permissive types). `recovery` can read/write `dev_type:blk_file`, which includes `asuskey_block_device`, but policy permission alone supplies neither a host entry point nor an actual write. No separate minadbd/update-engine-sideload domain exists; both execute in the recovery domain in the reviewed flow. The policy defines a `writekey` domain and an init exec transition into it, but its labeled executable is absent from this ramdisk and no init service references it. |
| Trusted certificate identity | **[F]** The sole ZF10 certificate is an ASUS self-signed RSA-2048 certificate. Its PEM and DER bytes and RSA public key differ from public AOSP `testkey.x509.pem`; the public-AOSP-testkey assumption is therefore ruled out **for this entry**. This says nothing about ASUS private-key possession, compromise, or disclosure. |

**[I] Priorities:** use host-side or synthetic harnesses for the pre-verification OTA parser and FUSE transport first, then rescue/sideload state machines and normal ADB key/root handling. Keep update-engine manifest/write tests behind a mocked verification boundary and synthetic block devices. A trusted signing key is not needed to reach malformed-package rejection paths; no device write is required for these tests.

## 1. Artifact identity and trust store

### 1.1 Verified source and relevant files

- **[F]** `work/raw/zf10_52_recovery.img`: 104,857,600 bytes, SHA-256 `1af0e4ac59f9034c56eee81112e93eaabdb3eb6c5fb1583fc3a2f054aecbe53f`.
- **[F]** Boot header v4, header size `0x630`; kernel size zero; ramdisk offset `0x1000`; compressed ramdisk size 17,079,649 bytes; end-exclusive offset 17,083,745.
- **[F]** LZ4 ramdisk SHA-256 `73682282afbc83221a844f44da18a17a9fa105fbfc710347a3f44b6b3df7d511`; decompressed newc archive size 33,755,648 bytes and SHA-256 `a861ec76d3bd5a988edb509b07218c51033a6c55858c4b97678af08d41dca4ef`; 525 cpio entries.
- **[F]** Extraction metadata is in `work/recovery_analysis/unpack_metadata.json`; node inventory is in `work/recovery_analysis/cpio_inventory.json`. Extraction did not execute recovered programs. The companion fastbootd report records the complete principal-file inventory.

| File under `work/recovery_analysis/root/` | Size | SHA-256 |
|---|---:|---|
| `system/bin/recovery` | 2,014,472 | `487ee127f4d939eb43cb4e6fc249c0fc6943f70fc0ae9c4738eb6a6b553de7da` |
| `system/bin/adbd` | 2,203,392 | `8242f505d84e10cb52c03231365a77f5c7614892dbe548ea61db7aedc9cb1010` |
| `system/bin/minadbd` | 233,944 | `ef774bc704808bba58bc1098c23badc8ca1e630d4def3f83210997e22d10e0ea` |
| `system/lib64/libadbd_auth.so` | 267,440 | `70887abd12d8c6ea7a6b9af273fa37befc1a9cd41e9f84976fa4c968196af544` |
| `system/etc/security/otacerts.zip` | 1,080 | `68bdddc51c32be8742ad99c5e0e974a614f0231f75bb67f80e15583429e98fc3` |
| `system/etc/init/hw/init.rc` | 10,290 | `f738dfe7abedf258b94a1975d3c1a9a5d2ae60b8dabc9705ecfc5bdbdb30403e` |
| `prop.default` | 27,237 | `986d46c9b8eeded84efd179f4eef46e61ce2d5723baafabc89b6098ac1df9ee9` |
| `system/bin/update_engine_sideload` | 2,593,184 | `89387ba16952f8ceaab861aecceb672ad5d0e62249ab0a22c3a6640ce192f948` |
| `system/lib64/libfusesideload.so` | 57,136 | `8db54a660c27ba54a7e43a9b0c00dd91ca1df0883be4cd93bc5d4b9f95935683` |
| `sepolicy` | 1,135,606 | `7ca8580f9bb3a02b897f5949b40ec49a9651c560a262fa7a409555ce55903299` |

**[F]** Build identity in `prop.default` includes `asus/WW_AI2302/ASUS_AI2302:13/TKQ1.220928.001/33.0220.0220.52:user/release-keys`, `ro.build.type=user`, `ro.secure=1`, `ro.debuggable=0`, and `ro.adb.secure=1`.

### 1.2 Trusted-certificate comparison

**[F]** `otacerts.zip` contains exactly one entry, `testkey.x509.pem`. The shipped entry and the public AOSP Android 13 reference certificate compare as follows:

| Property | ZF10 `.52` `otacerts.zip` entry | Public AOSP `android-13.0.0_r31` `target/product/security/testkey.x509.pem` |
|---|---|---|
| PEM size | 1,456 bytes | 1,675 bytes |
| PEM SHA-256 | `7b68b084dda7fec38a7d674f22789ccc1e8388626609116416469f805c12a931` | `a4384ba815b9499a5ce349b4e33c1755278873fe2eac150a068823f526e6dbde` |
| DER size | 1,035 bytes | 1,196 bytes |
| DER SHA-256 | `ed4a0871794665c52589bf41ac9cfe7f03627c579d960a94cf6f67c2be2ba874` | `a40da80a59d170caa950cf15c18c454d47a39b26989d8b640ecd745ba71bf5dc` |
| Subject / issuer | Self-signed `C=CN, ST=Jiangsu, L=Suzhou, O=ASUSTeK COMPUTER INC., OU=FW R&D Center, CN=AI2302, emailAddress=admin@asus.com` | Self-signed `C=US, ST=California, L=Mountain View, O=Android, OU=Android, CN=Android, emailAddress=android@android.com` |
| Serial | `AE1ED0497CDD8B7C` | `936EACBE07F201DF` |
| Validity | 2023-02-16 06:36:50 UTC through 2050-07-04 06:36:50 UTC | 2008-02-29 01:33:46 UTC through 2035-07-17 01:33:46 UTC |
| Public key | RSA-2048, exponent 65537 | RSA-2048, exponent 3 |
| RSA modulus SHA-256 | `0bba89e6fe635239d7d16e17c9dda20ab00073de31f9932220c514d1e033c101` | `9be0d75bd0a4947485e874b0b8ca5be4cc938a3cb9b0594d724acaa75aa81ef7` |

**[F]** The AOSP comparator was fetched from `https://android.googlesource.com/platform/build/+/refs/tags/android-13.0.0_r31/target/product/security/testkey.x509.pem?format=TEXT`, base64-decoded, hashed as PEM, and converted to DER with OpenSSL. The ZF10 entry was extracted from the verified ZIP and processed the same way. Different DER hashes establish different certificates, independently of PEM formatting. OpenSSL modulus extraction also established different 256-byte RSA moduli and exponents, so this is a public-key mismatch rather than merely a certificate-metadata or encoding difference. The AOSP tag is a public reference comparator, not a claim about ASUS build provenance.

**[I] Bounded conclusion:** the generic filename does not make this entry the public AOSP test certificate, and the public AOSP test private key is not the matching private key for the shipped RSA public key. No corresponding ASUS private key was present in the reviewed trust store, and private-key possession remains unknown. This result does **not** establish an ASUS private-key compromise, disclosure, or any broader key-leak conclusion.

### 1.3 Method and AOSP baseline boundary

- **[F]** Shipped AArch64 control flow, shipped properties/init scripts/file contexts, deterministic archive parsing, and the decoded shipped `sepolicy` are the evidence for device-specific conclusions. Every REA result cited for recovery, adbd, minadbd, or update-engine was accepted only when its subject SHA-256 matched the artifact in §1.1. Source code and strings were not treated as substitutes for a mismatched binary subject.
- **[F]** Android 13 `android-13.0.0_r74` source was used as a behavioral baseline for AOSP recovery/minadbd/adbd/update-engine function names, data structures, and branch semantics. Matching source-path/line fingerprints and shipped call sites support focused comparisons; they do not establish ASUS's exact source revision or prove unreviewed code identical. Appendix B lists the baseline files and their limited roles.
- **[F]** ASUS-specific observations include the explicitly marked init changes that always start recovery ADB and console, mount ASUS/persist/metadata volumes, and copy the factory ADB key; the ASUS trust certificate; and recovery's extended `WipeData(Device*, bool, bool)` logging and merge-state handling. Generic AOSP sideload, verification, and update-engine structure is identified as such below.
- **[F]** SELinux results come from SETools 4.5.1 queries against the shipped binary policy, not from unrelated CIL or post-boot analysis files. Exact query output is retained in `work/recovery_analysis/sepolicy_allow_rules.txt` and `work/recovery_analysis/sepolicy_process_rules.txt`.

## 2. USB initialization and mode selection

- **[F]** `system/etc/init/hw/init.rc:85-101` starts recovery as `u:r:recovery:s0` and defines disabled `adbd` as `u:r:adbd:s0` with `--root_seclabel=u:r:su:s0`. That command-line label matters only on adbd's retained-root branch; it does not override the shipped privilege-drop conditions in §3.2.
- **[F]** `init.rc:103-107,138-144,223-234` contains ASUS modifications that select ADB on `fs` and start `adbd` when recovery runs. This is not limited to debuggable builds.
- **[F]** `init.rc:149-220` contains ASUS mount/logging setup for `asdf`, `metadata`, and `persist`; it also starts `console`. The console service at `init.rc:296-305` runs `/system/bin/sh` as user/group `shell` with `u:r:shell:s0`, not as a root recovery-domain shell. No runtime UART/console reachability was tested.
- **[F]** `init.rc:249-294` exposes sideload as an ADB USB function. Fastboot is a separate USB function and is analyzed only in the companion report.
- **[I]** “Pre-authorization” here means no ADB host-key authorization for the reviewed minadbd CNXN path. It does not imply that every recovery mode can be entered remotely or without physical user interaction; mode-entry paths were outside this partition-only audit.

## 3. Normal recovery `adbd`

### 3.1 Authentication and ASUS factory-key provisioning

- **[F]** `adbd_main` at `0x197088` clears `auth_required` for `orange` verified-boot state or debuggable builds; otherwise authentication remains required. `handle_packet` at `0x19dfec` sends an authentication request during CNXN when required (**ADB-MAIN**, **ADB-PACKET**).
- **[F]** `libadbd_auth.so` `IteratePublicKeys` at `0x10f0a4` reads `/adb_keys` and `/data/misc/adb/adb_keys`. Unknown-key authorization follows the framework prompt path; no authorization bypass was established (**ADB-KEYS**, **ADB-PROMPT**).
- **[F]** `init.rc:197-209` mounts `persist` at `/vendor/factory` and copies `/vendor/factory/adbkey.pub` to `/data/misc/adb/adb_keys`, then sets owner `system:shell` and mode `0640`. This is an ASUS init addition, not an AOSP default recovery-key provisioning rule.
- **[I]** On the shipped locked `user` boot state, a new USB host should not obtain normal ADB services without an accepted key or user authorization. If verified-boot state is already `orange`, the conditional `adbd_main` path disables authentication; that is a state-dependent exposure, not a locked-state bypass.
- **[I]** A matching private key for a factory-provisioned `adbkey.pub` would authenticate through the normal key path. The recovery image does not establish whether that file exists on a device or who holds its private key.

### 3.2 Privilege drop and `adb root`

- **[F]** The shipped `adbd_main` constructs its supplementary-group minijail, reads `ro.secure` with default `true`, and on the drop branch calls `minijail_change_gid(..., 2000)` and `minijail_change_uid(..., 2000)` before `minijail_enter`, `adbd_auth_init`, and `usb_init`. On a non-debuggable drop it also restricts capabilities (**ADB-PRIV**).
- **[F]** The matching AOSP r74 `daemon/main.cpp:66-95,123-165` `should_drop_privileges`/`drop_privileges` baseline initializes `drop = ro.secure`; only `ro.debuggable=1` together with `service.adb.root=1` clears it, while `service.adb.root=0` forces it. The shipped properties `ro.secure=1` and `ro.debuggable=0` therefore select the UID/GID-shell drop. The exact `orange` authentication exemption does not disable this separate privilege drop.
- **[F]** Shipped `restart_root_service` at `0x1af138` first accepts an already-root daemon; otherwise it calls `__android_log_is_debuggable` and returns `adbd cannot run as root in production builds` when false. The property-setting/restart branch is debuggable-only (**ADB-ROOT**). The init triggers that restart adbd on `service.adb.root=1` do not bypass this production check.
- **[I]** The shipped `--root_seclabel=u:r:su:s0` is not a locked-production root route: the retained-root/setcon branch is not selected by the reviewed property configuration. Independently, the shipped policy query returned no `su:blk_file` allow rules. No root ADB or `su`-domain raw-block path was established.

### 3.3 Authenticated service exposure and domain limits

- **[F]** `daemon_service_to_fd` at `0x1a859c` dispatches general ADB services including `ShellService`, `exec:`, `sync:`, remount/reboot, and root/unroot requests (**ADB-SERVICES**). Their presence is not a pre-auth result: the reviewed normal transport reaches this dispatcher through the authenticated ADB connection path described in §3.1, and root/unroot have the separate checks above.
- **[F]** The policy has `type_transition adbd shell_exec:process shell` and permits adbd's recovery-shell dynamic transition. `adbd` has no `blk_file` allow rules; `shell` has only `allow shell dev_type:blk_file getattr`. It does have character-device permissions unrelated to raw partitions, which were not misclassified as block-write access.
- **[F]** Both adbd and shell have generic `system_file` execute/execute-no-trans permissions, but their queried process transitions contain no transition to `recovery` or `update_engine`. Thus merely invoking a generic system binary from authenticated shell does not confer recovery's block-device permissions. No domain-escaping service call was found.
- **[I]** Normal recovery ADB is a post-authorization shell-domain surface, not an unauthenticated root shell or direct physical-partition writer. This conclusion does not rule out a separate userspace or kernel privilege-escalation vulnerability, which was outside this audit.

## 4. Unauthenticated `minadbd` sideload/rescue transport

### 4.1 CNXN and restricted service dispatcher

- **[F]** `minadbd` `main` at `0x10f058` clears its `auth_required` byte before `usb_init`; CNXN proceeds through `handle_online` / `send_connect` without RSA authentication (**MINA-MAIN**, **MINA-CNXN**).
- **[F]** The dispatcher at `0x10f9f4` exposes modern `sideload-host:` and reboot services in sideload mode. Legacy `sideload:` exits with status 4. Rescue mode instead exposes `rescue-install:`, `rescue-getprop:`, and `rescue-wipe:` (**MINA-DISPATCH**). The service names and mode split match the AOSP r74 minadbd baseline.
- **[F]** No general shell service was found in the reviewed minadbd dispatcher. This is a bounded dispatcher result, not a claim that every string containing `shell` is unreachable elsewhere.
- **[I]** An attached host can reach sideload/rescue protocol parsing without ADB key authorization while the corresponding mode is active. This is not the normal adbd shell service, and transport access alone does not prove that every callback's runtime preconditions hold.

### 4.2 FUSE streaming surface

- **[F]** `RunAdbFuseSideload` at `0x111408` requires a positive signed 64-bit file size and a block size representable as, and greater than zero in, signed int32 before the FUSE/install calls. No file-size upper bound was seen in this function alone (**MINA-FUSE**).
- **[F/E]** The downstream `libfusesideload.so` initializer independently accepts only block sizes `0x1000..0x400000`. Its nonzero-file block quotient is calculated in 64 bits, then stored and checked through the low 32 bits and zero-extended for digest allocation. Original-instruction cases reproduce the normal 262,144/262,145-block boundary and show that 64-bit quotients `2^32` and `2^32+1` narrow to counts zero and one and pass the narrowed count gate. The tests stop before the following FUSE-opening call. Separate narrowed-state read fixtures return zero-filled bytes beyond those stored counts; they are not continuous startup-to-read executions (`work/sideload_host_analysis/REPORT.md` §5).
- **[E]** A 37-case FUSE/provider suite also validates final-block zero padding, first-seen hash learning, repeated-block consistency enforcement, out-of-range zero filling, fragmented exact reads, `EINTR` retry, and EOF/disconnect rejection. Second-block fetch failures produced only a 16-byte `-EIO` reply in the modeled response sink, not partial success data. All 15 applicable buffer-guard cases passed; that does not prove memory safety outside the modeled slices.
- **[I]** The quotient narrowing is a concrete arithmetic/resource-semantics finding whose initialization and direct-fixture effects are established, not a demonstrated FUSE startup, installation, memory-corruption, or signature-bypass primitive. FUSE and declared-size handling remain meaningful pre-signature parser/resource surfaces. They are not themselves physical-partition writes; installation still passes through the independent verification sequence in §5. Full minadbd numeric parsing, cancellation, recovery early exit, daemon startup, and installer behavior remain unresolved.

### 4.3 Rescue wipe: an actual bounded mutation path

The shipped code establishes more than a `rescue-wipe` string or parser:

1. **[F]** `WipeDeviceService` at `0x110b28` splits the arguments on `:`, requires exactly two pieces with the first equal to `userdata`, parses a message size of at least eight, then calls `WriteCommandToFd(8, ...)` and waits for recovery's status (**MINA-WIPE**). AOSP r74 `minadbd/minadbd_services.cpp:280-305` identifies this service and command as `MinadbdCommand::kWipeData`; arbitrary partition names are rejected rather than forwarded.
2. **[F]** Recovery `ApplyFromAdb` at `0x1d9b18` adds the wipe callback only when its `rescue_mode` argument is true. Its shipped lambda at `0x1dbd48` calls `WipeData((Device *)..., false, false)` and combines the boolean result with the continue command status (**REC-RESCUE-COMMANDS**, **REC-RESCUE-WIPE**). Ordinary sideload mode does not register this callback.
3. **[F]** ASUS `WipeData(Device*, bool, bool)` at `0x1e84cc` logs to `/asdf/ASUSEvtlog.txt`, requires `FinishPendingSnapshotMerges` to succeed, reads the Virtual A/B `misc` record, and—when its merge-status byte is 3—writes the modified record before continuing. It then invokes the device pre-wipe hook, calls `EraseVolume("/data", ...)`, conditionally calls `EraseVolume` for `/cache` and `/metadata` when those mount-point volumes exist, and invokes the post-wipe hook if erasure succeeds (**REC-WIPE-DATA**, **REC-ERASE-VOLUME**).
4. **[F]** The AOSP r74 `install/adb_install.cpp:339-380` baseline has the same rescue command-to-`WipeData` design; the extra boolean parameters, ASUS event logging, and explicit merge-status reset/property handling are shipped ASUS differences. Actual writes remain conditional on active rescue mode, valid command syntax, snapshot/merge checks, device resolution, and successful storage operations.

**[I]** Rescue wipe is a genuine destructive unauthenticated-transport operation, not an arbitrary raw-partition primitive. Its host-selectable target is only `userdata`; the additional `misc` write is fixed Virtual A/B bookkeeping, and `/cache`/`metadata` are fixed recovery volumes. No reviewed branch selects `asuskey`, `asuskey2`, `devinfo`, an active slot, or an unlock state. `rescue-install` remains subject to OTA verification just like ordinary sideload installation.

## 5. OTA verification and installation ordering

### 5.1 Call chain and trust-store use

**[F]** The reviewed installation sequence is:

1. `ApplyFromAdb` at `0x1d9b18` creates a socket pair, forks `/system/bin/minadbd --socket_fd ...`, optionally adds `--rescue`, switches USB configuration, and listens for minadbd commands (**REC-ADB-INSTALL**).
2. `InstallWithFuseFromPath` at `0x1dbdcc` starts the FUSE provider, waits for `/sideload/package.zip`, creates a file package, and calls `InstallPackage` at `0x1e1924` (**REC-FUSE-INSTALL**).
3. `InstallPackage` sets up install mounts and calls `verify_package` at `0x1e4030`. Failure returns an install error before metadata parsing or updater execution; success reaches `Installing update...` (**REC-INSTALL**).
4. `verify_package` loads `/system/etc/security/otacerts.zip`, rejects an empty key set, and calls `verify_file` at `0x2ced5c`. It returns success only when `verify_file` returns zero (**REC-VERIFY-PACKAGE**).
5. Only after successful verification does `InstallPackage` parse package metadata and enter the update-binary/update-engine installation paths (**REC-INSTALL**).

**[I]** Sideload's missing ADB RSA authorization does not remove the independent OTA whole-file signature requirement. The meaningful pre-authorization surface is everything exercised before and during `verify_file`, plus transport/resource handling—not post-verification updater execution by an unsigned package.

### 5.2 `verify_file` parser observations

**[F]** `verify_file` occupies `[0x2ced5c,0x2cfc6c)` (3,856 bytes) in `system/bin/recovery` (**REC-VERIFY-FILE**). The complete retained pseudocode page and its referenced strings/callees were reviewed.

- **[F]** It rejects packages shorter than the six-byte footer, reads the footer at `size - 6`, and checks the `0xffff` marker.
- **[F]** It derives comment and signature-start lengths from the footer; rejects signature start greater than comment size, signature start inside the footer, and an EOCD/comment region larger than the file.
- **[F]** It reads `comment_size + 22` bytes for EOCD/comment parsing. The comment field is 16-bit, bounding this allocation/read to at most 65,557 bytes. It checks `PK\x05\x06` at the expected EOCD start and rejects another EOCD marker after that start.
- **[F]** It checks signature-length/EOCD consistency, parses the signature's ASN.1/DER container, and rejects missing or malformed required elements.
- **[F]** It computes SHA-1 and/or SHA-256 according to loaded key types, streams package data in chunks capped at `0x1000000`, and tries RSA or ECDSA verification against each trusted key. Success returns zero; exhaustion without a matching key logs `failed to verify whole-file signature` and returns failure.
- **[F]** Relevant literal file offsets in `recovery.strings.txt` include `not big enough to contain footer` at `0x36a5b`, `Signature start is in the footer` at `0x357d7`, `signature length doesn't match EOCD marker` at `0x39080`, `EOCD marker occurs after start of EOCD` at `0x39db7`, and `failed to verify whole-file signature` at `0x33db6`.

**[I]** The variable-size EOCD/comment stack allocation is attacker-influenced but bounded by the 16-bit comment field; the static review did not show an integer overflow or out-of-bounds access from that fact alone. ASN.1 helper internals, general ZIP/ZIP64 parsing, and every arithmetic edge were not exhaustively proven safe. No OTA parser vulnerability or signature bypass is claimed. The later host suite below supplements, but does not make exhaustive, this static coverage.

#### 5.2.1 Original-instruction host verification suite

`work/sideload_host_analysis/REPORT.md` records a 306-case Unicorn suite against recovery `verify_file` ELF range `[0x1ced5c,0x1cfc6c)` (Ghidra entry `0x2ced5c`). Package access and imported crypto are explicitly mocked; RSA and ECDSA always reject. The corrected callback model follows shipped emplacement instructions: 48-byte objects with the relocated SHA function at `+8`, rather than the superseded 32-byte/`+24` harness interpretation.

- **[E]** All 306 parser/digest oracles passed with zero unexpected emulation errors. The corpus includes footer/EOCD inconsistencies, the maximum 16-bit comment, ASN.1 truncation and deterministic DER-confined mutations, read failures, empty keys, and exact 16 MiB hash-update boundaries. All 306 returned verification failure; 39 reached the always-rejecting RSA mock and zero returned success. These totals describe the mock configuration and tested control flow, not trusted-key acceptance.
- **[E]** Two deliberately injected hash-update failures were ignored by the shipped caller and continued to the rejecting RSA mock. The independently reconstructed digest still matched the bytes accumulated by successful updates. No accepted forgery or signature bypass follows from the ignored return value alone.
- **[E]** The suite hit 415 of 964 static instruction addresses in the selected `verify_file` range. This is address coverage, not complete CFG/path coverage. Imported ASN.1/crypto internals and real trusted-key behavior remain outside the result.
- **[E]** Reproduction generated 306 retained case records and independently regenerated them byte-for-byte. See `work/sideload_host_analysis/REPRODUCE.md`; neither the suite nor its reproduction performs an installation or physical write.

### 5.3 Post-verification A/B handoff to `update_engine_sideload`

- **[F]** Recovery `SetUpAbUpdateCommands` at `0x1e0de0` finds `payload.bin`, selects `/system/bin/update_engine_sideload`, and builds `--payload=file://<package>`, `--offset=<payload-offset>`, `--headers=<payload_properties.txt contents>`, and `--status_fd=<fd>` (**REC-AB-COMMANDS**). The matching AOSP r74 `install/install.cpp:265-290` constructs the same four arguments.
- **[F]** This setup is on the A/B branch of `InstallPackage` after the successful `verify_package` sequence in §5.1, not on the unauthenticated transport path before whole-package verification (**REC-INSTALL**, **REC-AB-COMMANDS**).
- **[F]** The sideload executable's `main` at `0x1d04d8` defines payload/offset/headers/status-fd handling and invokes `UpdateAttempterAndroid::ApplyPayload` at `0x1d29cc`; the latter parses the key/value headers (**UE-MAIN**, **UE-APPLY**).
- **[I]** Therefore update-engine header, manifest, and operation parsers are post-outer-signature surfaces in the reviewed recovery flow. They should not be counted as unsigned pre-auth parsers merely because minadbd delivered their bytes.

### 5.4 Official-build verification configuration and trust source

- **[F]** Shipped `ApplyPayload` clears the install plan's `public_key_rsa` override. Its AOSP r74 `update_attempter_android.cc:209-263` counterpart then sets `hash_checks_mandatory = hardware_->IsOfficialBuild()`; the reviewed shipped field/call structure matches that baseline (**UE-APPLY**).
- **[F]** `HardwareAndroid::IsOfficialBuild` at `0x1cb094` is a direct `android::base::GetBoolProperty("ro.secure", true)` and returns its boolean result (**UE-OFFICIAL**), matching AOSP r74 `hardware_android.cc:136-145`. The shipped `ro.secure=1` selects mandatory hash/signature handling.
- **[F]** `DeltaPerformer::CreatePayloadVerifier` at `0x1f91d4` first tests its update-certificates path and, when present, calls `PayloadVerifier::CreateInstanceFromZipPath` with verification enabled. The shipped binary contains `/system/etc/security/otacerts.zip` at file offset `0x2b80d`, and that exact file is present and hash-verified in §1.1 (**UE-CREATE-VERIFIER**). Only the fallback with no certificates and an empty public key returns `{nullptr, false}`.
- **[F]** `DeltaPerformer::VerifyPayload` at `0x1ff2e8` checks downloaded size and payload hash, creates the verifier, requires nonempty signature data and a SHA-256 signed hash when verification is enabled, and calls `PayloadVerifier::VerifySignature`; failures return explicit errors (**UE-VERIFY**). Its `Not verifying signed delta payload -- missing public key` success branch is conditional on `perform_verification == false`, not a universal bypass of the shipped certificate-file branch.
- **[I]** The final `VerifyPayload` stage is not claimed to execute before the first partition operation. The pre-write authenticity boundary established here is mandatory metadata verification in §5.5, with operation/hash checking and final payload verification as subsequent stages. Independently, recovery has already verified the entire OTA ZIP before launching this executable.

### 5.5 Mandatory metadata verification precedes manifest parsing

The shipped instructions resolve the ordering despite decompiler loss of C++ return-value detail (**UE-METADATA**, **UE-METADATA-ASM**); AOSP r74 `payload_consumer/delta_performer.cc:290-389` provides the matching source-level baseline:

1. **[F]** `DeltaPerformer::ParsePayloadMetadata` at `0x1f8cc8` calls `CreatePayloadVerifier` at `0x1f8f10` and `PayloadMetadata::ValidateMetadataSignature` at `0x1f8f30`.
2. **[F]** A nonzero validation result branches at `0x1f8f38` to `0x1f8f9c`, which loads the install plan's `hash_checks_mandatory` byte at `0x1f8fa0`. If that byte is nonzero, the branch at `0x1f8fa4` enters the mandatory-signature failure path and does not parse the manifest. Only the nonmandatory branch logs `Ignoring metadata signature validation failures` and clears the error.
3. **[F]** Successful validation branches directly to `0x1f9040`; `PayloadMetadata::GetManifest` is called at `0x1f904c`. The failure-to-parse path sets the manifest error rather than marking the manifest parsed.
4. **[I]** Because §5.4 establishes the shipped production value as mandatory, an invalid payload-metadata signature does not reach manifest protobuf parsing in this configuration. This shipped assembly result takes precedence over the misleading source-like layout of portions of the Ghidra pseudocode.

### 5.6 Manifest-controlled partition resolution and physical writes

- **[F]** `DeltaPerformer::ParseManifestPartitions` at `0x1fc214` and the `InstallPlan::ParsePartitions` wrappers reach `ParseManifestToInstallPlan` at `0x206544`. The latter copies each manifest `partition_name`, source/target sizes and hashes, and postinstall fields into the install plan, then calls `LoadPartitionsFromSlots` at `0x205f20`; AOSP r74 `install_plan.cc:153-176,229-283` is the corresponding baseline. No partition-name allowlist was found in this reviewed conversion function (**UE-MANIFEST-PARTITIONS**, **UE-PARSE-PARTITIONS**, **UE-INSTALL-PLAN**, **UE-LOAD-PARTITIONS**).
- **[F]** `LoadPartitionsFromSlots` asks boot control for source/target devices. The shipped dynamic resolver at `0x1e7adc` appends the slot suffix, tries dynamic-partition metadata where applicable, and otherwise constructs a static path and requires that device to exist before returning it (**UE-DYNAMIC-DEVICE**), matching AOSP r74 `dynamic_partition_control_android.cc:1119-1179`. Resolution, slot state, dynamic metadata, and node existence are independent prerequisites; an arbitrary manifest string is not itself proof of a usable device path.
- **[F]** `DeltaPerformer::OpenCurrentPartition` at `0x1f84d4` constructs the partition writer and calls `PartitionWriter::Init` at `0x20a074`. `Init` copies the resolved target path, selects `O_RDWR` plus `O_DSYNC` for noninteractive operation, calls `OpenFile`, and reaches operation handling/discard-tail logic only after a successful open (**UE-OPEN-PARTITION**, **UE-PARTITION-INIT**). The AOSP r74 `partition_writer.cc:150-188` baseline confirms those flag and call semantics and shows that `DiscardPartitionTail(target_fd_, target_size)` runs immediately after the open, before individual replace/move operations; its failures are ignored. A tail discard is therefore a potential mutation stage distinct from the later operation writes.
- **[I]** This is a genuine signed-OTA physical/logical partition update mechanism. The absence of a name allowlist in the reviewed install-plan conversion does not prove that an arbitrary or unlock-state partition resolves, opens, passes operation hashes, or writes successfully. No concrete `asuskey*`/`devinfo` payload, resolved ASUS-key target, or actual unlock-state write was identified.
- **[I]** A correctly ASUS-signed OTA is a strong capability by design. Its ability to request partition updates must not be reported as an unsigned sideload write, a signature bypass, or a controlled bootloader unlock without a separate consumer/state-transition analysis.

## 6. SELinux domains, physical-write reachability, and unlock-state correlation

### 6.1 Shipped policy identity and query boundary

**[F]** SETools decoded the exact `sepolicy` hashed in §1.1 as policy version 30 with MLS enabled, 2,908 types, 56,331 allow rules, `handle_unknown=deny`, and no permissive types. The broad `update_engine_common` attribute expands to exactly `recovery` and `update_engine`; `asuskey_block_device` is a member of `dev_type`. These are static policy statements. Runtime enforcing status, actual node labels, DAC ownership/mode, and individual access decisions were not observed.

### 6.2 Which domain runs each reviewed component

| Component | Shipped launch/context evidence | Relevant process/domain result |
|---|---|---|
| `recovery` | `init.rc:85-87` explicitly sets `u:r:recovery:s0`. | Runs as `recovery`; its queried type transitions go only to `crash_dump` and `postinstall`, not to adbd/minadbd/update-engine-sideload domains. |
| `minadbd` | Recovery forks/execs `/system/bin/minadbd`; no specific minadbd file type or minadbd process domain exists in the queried policy. The generic `/system(/.*)?` label is `system_file`. | `recovery` has `system_file:file execute_no_trans`; no transition changes the child away from `recovery` in the reviewed launch path. |
| `update_engine_sideload` | Recovery execs the generic `system_file` binary after OTA verification. No `update_engine_sideload`/`update_engine_sideload_exec` type exists. | Also executes without leaving `recovery`. The separate `update_engine_exec` entrypoint rule belongs to the normal `update_engine` domain and is not a sideload-child transition. |
| Normal `adbd` | `init.rc:89-92` explicitly sets `u:r:adbd:s0`. | Runs as `adbd`, drops to UID/GID shell on this build, and transitions/dynamically transitions shell services to `shell`; it does not become `recovery`. |
| Recovery `console` | `init.rc:296-305` sets user `shell` and `u:r:shell:s0`. | Runs as `shell`, not as root or `recovery`. |

**[I]** Consequently, update-engine's physical-write capability must be evaluated primarily under `recovery`, not under the similarly named normal-system `update_engine` domain. Conversely, invoking the same generic binary from an authenticated shell does not transfer recovery's permissions to that shell.

### 6.3 Block-device allow-rule matrix

The following rows are direct queries against the shipped policy; `write` below summarizes the returned read/write/open/ioctl-style permission sets rather than claiming a successful runtime operation.

| Source domain | Queried `blk_file` result | Unlock-surface meaning |
|---|---|---|
| `recovery` | `dev_type:blk_file { append getattr ioctl lock map open read watch watch_reads write }`, plus several more specific block types through `update_engine_common`. | Broad raw-block capability if shipped code actually resolves and opens a node. Because `asuskey_block_device` belongs to `dev_type`, the policy would not by itself deny this class of access. |
| `adbd` | No `blk_file` allow rules returned. | General authenticated ADB services do not receive direct block-device access from this domain. |
| `shell` | Only `dev_type:blk_file getattr`; no write/append/ioctl rule returned for that class. | Authenticated shell/console is not a policy-authorized raw-block writer. |
| `su` | No `blk_file` allow rules returned. | The adbd root label alone does not establish ASUS-key or other block writes. |
| `writekey` | Direct `asuskey_block_device:blk_file` read/write/open/ioctl-style permissions. | A potentially relevant normal-system domain. Policy supplies an init exec transition, but §6.4 found no executable or service in this ramdisk that could use it. |

**[I]** SELinux permission is a necessary policy condition, not proof of reachability or mutation. In particular, `recovery`'s broad rule does not bypass OTA verification, manufacture an `asuskey` device path, or show that any reviewed pre-auth routine writes that node.

### 6.4 `writekey` and ASUS-key file-context reconciliation

- **[F]** `vendor_file_contexts:645` labels `/dev/block/platform/soc/1d84000.ufshc/by-name/asuskey` as `u:object_r:asuskey_block_device:s0`; line 901 labels `/vendor/bin/writekey` as `u:object_r:writekey_exec:s0`.
- **[F]** No `/vendor/bin/writekey` regular file or symlink exists in the 525-entry extracted recovery ramdisk inventory, and no extracted `.rc` file references `writekey`, `asuskey`, or `devinfo`.
- **[F]** `vendor_property_contexts:473` maps `vendor.debug.asuskey.ready` to `vendor_asus_unlock_prop`. Shipped-policy `property_service:set` queries return init through broad `property_type`, plus `vendor_init` and `writekey`; equivalent queries for `recovery`, `adbd`, and `shell` return no rules. These are potential property-set permissions, not an observed property write or proof of a bootloader state consumer.
- **[F]** The policy contains `writekey` and `writekey_exec`, allows `writekey` to use `writekey_exec` as an entrypoint, and contains `type_transition init writekey_exec:process writekey` together with `allow init writekey:process { rlimitinh siginh transition }`. Thus init could perform the domain transition **if** a service invoked a present, correctly labeled executable. The only transitions sourced from `writekey` were to `crash_dump` and `netutils_wrapper`; no `dyntransition` permission targeting `writekey` was returned.
- **[F]** An earlier query using `--type_transition -t writekey` returned no rows because the automatic transition's target type is the executable file type `writekey_exec`; the explicit `--type_transition -t writekey_exec` query above resolves that query-boundary issue. Both outputs are retained in `sepolicy_process_rules.txt`.
- **[I]** These entries plausibly support a component outside this recovery ramdisk, but that provenance is not established here. Within the reviewed artifact, the policy transition has no corresponding executable or init service to invoke, so it does not expose an invocable pre-auth writer. A normal/vendor/bootloader component or runtime-mounted resource would require a separate artifact and call-chain audit.

### 6.5 End-to-end reachability and mutation matrix

| Entry path | Authentication / verification gate | Established effect after other runtime prerequisites | What was **not** established |
|---|---|---|---|
| Normal adbd shell/exec/sync | Accepted ADB key or the separate debuggable/`orange` authentication exemption; production UID/GID-shell drop | General shell-domain services; `adb root` rejected on this production build | Unknown-key bypass, root shell, recovery-domain transition, or raw-block write |
| `sideload-host` / `rescue-install` | No ADB RSA authorization in active mode; FUSE/package parsing before trust decision; trusted whole-package signature required before updater execution | Correctly signed package can reach A/B or update-binary installation | Unsigned updater execution, general shell, or arbitrary physical write before verification |
| `rescue-getprop` | Active rescue mode; no ADB RSA authorization | Property-query service | Persistent write or unlock-state change |
| `rescue-wipe:userdata:<size>` | Active rescue mode; no ADB RSA authorization; fixed target parser and recovery snapshot/pre-wipe checks | `WipeData` conditional `misc` merge-state rewrite and `/data`, optional `/cache`, optional `/metadata` erasure | Arbitrary target selection, `asuskey*`/`devinfo` write, active-slot change, or controlled unlock |
| Signed A/B update-engine | Recovery whole-package verification first; mandatory payload-metadata verification before manifest parsing; device resolution/open/operation checks afterward | Read/write open of resolved static/dynamic target, potential tail discard, and signed operation application | A pre-auth call path, universal partition-name resolution, an actual ASUS-key write, or bootloader consumer approval |
| `writekey` policy entry | Policy has an init-to-`writekey` exec transition, but no executable or init service using it was established in this ramdisk | No reviewed recovery invocation or write | A host-reachable ASUS-key writer |

### 6.6 Bounded whole-ramdisk unlock-name search

**[F]** A case-insensitive exact-byte scan covered all 272 regular extracted files, totaling 33,683,403 bytes, without following symlinks. Machine-readable results are in `work/recovery_analysis/unlock_state_negative_search.json`.

| Needle | Matches | Locations / bounded interpretation |
|---|---:|---|
| `asuskey` | 4 | `vendor_file_contexts` twice, `vendor_property_contexts` once, binary `sepolicy` once. No match in `recovery`, `update_engine_sideload`, `adbd`, or `minadbd`. |
| `asuskey2` | 0 | No exact ASCII match in scanned regular files. |
| `devinfo` | 1 | A `vendor_property_contexts` comment (`# for asus_sp / ssn /devinfo domain`), not a block-device path or writer. |
| `writekey` | 4 | Two file-context entries and two binary-policy matches; no executable or init-script match. |
| `vendor.debug.asuskey.ready` | 1 | `vendor_property_contexts:473` only; no exact string in the reviewed native binaries or init scripts. Policy-set permissions are analyzed in §6.4 and do not establish a write. |
| `ro.boot.verifiedbootstate` | 4 | `plat_property_contexts`, `system/bin/init`, `system/bin/fastbootd`, and `system/bin/adbd`; not a recovery/update-engine/minadbd writer match. |
| `flashing unlock`, `flashing lock`, `oem unlock` | 0 each | No exact ASCII command string in the scanned regular files. |

- **[F]** The reviewed recovery/sideload paths read security/boot properties but do not write `ro.boot.verifiedbootstate`; `ro.oem_unlock_supported=1` is a build property, not evidence of an unlock operation.
- **[I]** Zero matches are bounded negatives, not whole-system proof. Generated partition names, indirect fs_mgr/boot-control paths, string-free write/ioctl sequences, consumers on other partitions, and ABL/bootloader code remain outside this exact-byte result. Conversely, generic partition resolution means a string match is not required for every conceivable signed write, so control-flow and policy evidence above remains necessary.
- **[I]** No reviewed path demonstrates a controlled unlock-state transition. Even if a raw-key/state partition could be corrupted in some other state, corruption or erasure cannot be equated with a successful unlock without analyzing its bootloader consumer; it could instead prevent boot or trigger recovery.

## 7. Prioritized harness plan

All targets below are proposed host-side, emulator, or synthetic-transport harnesses. They do not require or authorize device writes.

### Recorded first-round P0/P1 host results

The bounded first-round parser and FUSE/provider work is now implemented in `work/sideload_host_analysis/`. Its shipped-instruction suites cover **306 verifier cases and 37 FUSE/provider cases (343/343 modeled oracles passing)**. Independent regeneration of the verifier JSON, FUSE JSON, and bounded disassembly matches the retained artifacts byte-for-byte. Use the three commands in `work/sideload_host_analysis/REPRODUCE.md` to reproduce them.

This does **not** complete every objective below. In particular it does not establish real trusted-key acceptance, installer callback ordering, complete minadbd numeric parsing, disconnect/cancellation timing, recovery early exit, FUSE daemon or mount startup, full state-machine coverage, or update-engine synthetic writes. The wrapped-count initializer and separately constructed narrowed-state read fixtures must not be presented as one continuous startup-to-verification execution. The remaining bullets therefore continue to define useful follow-up work rather than a finished safety proof.

### P0 — Pre-verification OTA parser differential/fuzz harness

- **[I] Entry:** recovery `verify_file` `0x2ced5c`, reached through a mocked `VerifierInterface`; optionally replay through `verify_package` `0x1e4030` with the extracted certificate set.
- **[I] Inputs:** sizes 0–6 and integer boundaries; all footer markers; comment/signature-start combinations; truncated EOCD; duplicate/misplaced EOCD markers; maximum 16-bit comment; malformed/trailing ASN.1; RSA/ECDSA algorithm mismatches; short reads and seek/read failures.
- **[I] Oracles:** no out-of-bounds access, excessive stack/CPU use, crash, or hang; failure is closed on malformed/truncated input; only a correctly signed package with a trusted key returns success; no installer callback occurs after verification failure.
- **[I] Why first:** minadbd transport is unauthenticated in sideload mode, and these parsers run before signature acceptance. A valid signing key is not needed to exercise rejection paths.

### P1 — Sideload FUSE size and streaming state machine

- **[I] Entry:** `RunAdbFuseSideload` `0x111408` plus downstream FUSE provider and recovery file package.
- **[I] Inputs:** zero/negative sizes, `INT32_MAX`, `INT64_MAX`, inconsistent declared/actual sizes, tiny/large block sizes, short reads, out-of-order/repeated requests, disconnects, cancellation, and recovery early exit.
- **[I] Oracles:** no truncation to a dangerous allocation/offset, out-of-bounds access, uncontrolled memory/disk growth, deadlock, or install after incomplete verification. First resolve the downstream meaning of the existing too-large/too-small block-size checks.

### P1 — Rescue/sideload service-mode matrix

- **[I] Entry:** minadbd dispatcher `0x10f9f4`, `WipeDeviceService` `0x110b28`, recovery command callbacks, and synthetic `WipeData` backends.
- **[I] Checks:** unauthenticated CNXN in each mode; legacy versus host sideload; `rescue-install:`, `rescue-getprop:`, and `rescue-wipe:` argument parsing; reboot requests; malformed length-prefixed messages; mode switching and disconnects. For wipe, vary target (`userdata`, `asuskey`, `devinfo`, empty, traversal), message size, ordinary-sideload versus rescue mode, snapshot-merge result/state, pre/post-wipe results, and absent/present cache/metadata volumes.
- **[I] Oracles:** services do not cross modes unintentionally; no general shell appears; only exact `userdata` sends the wipe command; only rescue mode registers the callback; package installation still reaches `verify_package` before updater execution. On synthetic storage, assert the fixed merge-state write only on the observed state-3 branch and erasure only of the reviewed fixed volumes—never an attacker-selected ASUS-key/devinfo node.

### P1 — Update-engine verification and synthetic-write boundary

- **[I] Entry:** `ApplyPayload` `0x1d29cc`, `ParsePayloadMetadata` `0x1f8cc8`, install-plan conversion/resolution, and `PartitionWriter::Init` `0x20a074`, with mocked trust, boot control, and file descriptors.
- **[I] States:** `ro.secure` true/false/absent; certificate ZIP present/missing/malformed; valid/invalid/missing metadata and final signatures; expected/actual size/hash mismatches; static/dynamic partitions, slot suffixes, nonexistent nodes, `asuskey*`/`devinfo` names, aliases, and traversal-like names; open and operation failures.
- **[I] Oracles:** with mandatory checks enabled, invalid metadata never reaches `GetManifest`, partition enumeration, or open-for-write; verifier-absent fallback is tested separately rather than assumed away; only successfully resolved synthetic targets reach `O_RDWR`; no real node is opened. Record metadata verification, tail discard, operation verification/writes, final verification, and their order independently instead of treating them as one gate.

### P2 — ADB key/root/service differential harness

- **[I] States:** compare locked `user`, debuggable, and `orange` states independently with `ro.secure` and `service.adb.root`; absent/present factory `adbkey.pub`; unknown, known, and malformed keys; shell/exec/sync/root/unroot requests.
- **[I] Oracles:** assert CNXN authorization, UID/GID/capability drop, service exposure, and SELinux domain separately. Locked production uses UID/GID 2000 and rejects `adb root`; `orange` changes authentication but is not misreported as root or a locked-state bypass; no adbd/shell raw-block allow is inferred from generic executable permission.

## 8. Coverage limits and non-findings

- **[F]** This was static shipped-artifact and host-only analysis. Selected shipped instructions were executed under Unicorn with mocks, but no runtime USB mode, ADB authorization prompt, installed factory key, UID transition, SELinux decision, real sideload transport, rescue wipe, `misc` rewrite, trusted-key package acceptance, dynamic mapping, partition open, or physical write was observed. No device was tested or modified.
- **[F]** Focused native coverage included normal adbd authentication, privilege dropping, root/service dispatch; minadbd connection/dispatch/FUSE/wipe; recovery installation ordering, A/B argument construction, rescue callback and wipe routine; update-engine verifier setup, metadata ordering, manifest conversion, partition resolution/opening; and the principal OTA signature parser. It was not a whole-binary proof of absence for every indirect call or every possible update-binary payload. The later host suite's 415/964 verifier-address result and FUSE/provider coverage are likewise partial rather than complete CFG/path proofs.
- **[F]** Ghidra reported type-propagation/unreachable-block warnings in large functions including `InstallPackage` and `ApplyPayload`; indirect virtual calls and decompiler types remain limitations. For metadata ordering, direct call references and AArch64 branch/call instructions were used where pseudocode lost return-value detail. `verify_file`'s retained pseudocode page was complete, but DER helpers, general ZIP/ZIP64 parsing, protobuf internals, cryptographic implementations, and every arithmetic edge were not exhaustively audited. The host suite's mocked SHA/RSA/ECDSA, package, allocation, FUSE reply, and ADB transport boundaries do not resolve those imported or device/kernel behaviors.
- **[F]** The update-engine review established the principal verification-to-write chain, not exhaustive safety of every install operation, postinstall script, device-mapper/kernel effect, dynamic-metadata update, snapshot state, or bootloader consumer. The shipped A/B final-verification stage was not reordered or assumed to precede all writes.
- **[F]** AOSP r74 is a labeled behavioral baseline, not shipped-source provenance. Conclusions that affect the security boundary were tied to shipped control flow, shipped configuration, or explicit baseline-plus-binary correspondence. The public AOSP r31 certificate remains only a byte-for-byte comparator.
- **[F]** SELinux results are complete only for the recorded queries against the shipped policy. They do not establish runtime enforcing mode, actual node labels/permissions, or policies on other partitions. The absent `writekey` executable/service result is limited to this recovery ramdisk and does not deny its existence in a normal vendor image.
- **[F]** No concrete OTA memory-safety flaw, OTA signature bypass, ADB unknown-key bypass, production adb-root route, general minadbd shell, unsigned arbitrary-partition write, actual `asuskey*`/`devinfo` write, or controlled locked-device unlock was established. The confirmed rescue wipe and signed-update capabilities are not contradictions of those bounded non-findings.
- **[F]** Separately, the shipped certificate and RSA public key were shown to differ from public AOSP testkey; this is a bounded identity result, not a private-key-compromise finding.
- **[I]** Package-signing capability, rescue-mode entry requirements, runtime authorization behavior, unlock-state consumers, ABL/bootloader logic, and normal-system/vendor components require separate evidence. This report does not infer private-key possession from a certificate or filename, and does not extrapolate a bootloader unlock from partition labels, generic writers, or SELinux permissions.

## Appendix A: REA evidence index

All Evidence IDs below refer to static shipped-artifact observations. Report-local views used for paging do not replace the parent analysis record. Fastbootd records are intentionally not duplicated here; see the companion report's Appendix A.

| Key | Symbol / address | Evidence ID |
|---|---|---|
| **ADB-MAIN** | adbd `adbd_main`, `0x197088` | `ev_eaf792765f540a101f157147299aaafa8951667cab266e975979a06f48d8a11b` |
| **ADB-PRIV** | adbd `adbd_main` privilege-drop path, `0x197088` | `ev_a3204a72427c1624d7e48e9abcccab5f51078b2622f27477af80fc4cfe8fc6d1` |
| **ADB-ROOT** | adbd `restart_root_service`, `0x1af138` | `ev_276bdf2df50e81e1631d52536f55dc95931366d938eec483a9904da317e651dd` |
| **ADB-SERVICES** | adbd `daemon_service_to_fd`, `0x1a859c` | `ev_b4da4d882d21a471ca1ce8eb5f12258a028af2f6438e0161a93261a14f2dd032` |
| **ADB-PACKET** | adbd `handle_packet`, `0x19dfec` | `ev_5b9d030ff4b428d2008b05a1ed828aee59da412b57d16cabecb200911cc6a9d2` |
| **ADB-KEYS** | `libadbd_auth.so` `IteratePublicKeys`, `0x10f0a4` | `ev_2f1a4c5bdb5d81607e6a3bf9c8dcb35c4803836bb6cede1dd602b921d73ca8c4` |
| **ADB-PROMPT** | `libadbd_auth.so` framework prompt path | `ev_61ba96cde93f2b2ce6af1ff83a131be2cc5e59d8042367ae149a256fd5f82b9d` |
| **MINA-MAIN** | minadbd `main`, `0x10f058` | `ev_ffec836ae72403bf110572bd813d992002cf3792102bcd1af53e613705494d67` |
| **MINA-CNXN** | minadbd online/connect path | `ev_781643ea333bab10c6883d68f2fb3d4a92c7aef8ff7f06a49cda1dc184760f72` |
| **MINA-DISPATCH** | minadbd dispatcher, `0x10f9f4` | `ev_49d20d32e7eb48143cdb61b4b26590459d3da1771c24b6bfb911e54b474c73f1` |
| **MINA-FUSE** | `RunAdbFuseSideload`, `0x111408` | `ev_5388d4f87f493bc6859533163e52324e30ffa0f2b5cc0b15c70bcf598f4f3f6a` |
| **MINA-WIPE** | minadbd `WipeDeviceService`, `0x110b28` | `ev_bdd450b5f9c5ff2f9c05709484800988fbba86b90fa2cd13bd6076ae0726d7c1` |
| **REC-ADB-INSTALL** | recovery `ApplyFromAdb`, `0x1d9b18` | `ev_31d8e6aaf2a841a1a4d9ea1cbf8dc90a48220abe3acb877b4a2313d89bedd17f` |
| **REC-RESCUE-COMMANDS** | recovery `ApplyFromAdb` rescue command map, `0x1d9b18` | `ev_6333c449f01c9549ccec76bd98db022c62f6ca10b815ebcc1044f49a6330cacb` |
| **REC-RESCUE-WIPE** | recovery rescue wipe lambda, `0x1dbd48` | `ev_64c50e66aed8920f71726d50dbfd8dc3f2b6d5dc9d71f74457954338ff253292` |
| **REC-WIPE-DATA** | recovery `WipeData(Device*, bool, bool)`, `0x1e84cc` | `ev_e60e25d1509aef4d7b570b5ced5b2b6c1d624c041cd48a0a7ccfab246528b1b1` |
| **REC-ERASE-VOLUME** | recovery `EraseVolume`, `0x1e8240` | `ev_e22f29a4fb98f89a2598d01be89be923fa3183a024c7b0c498fbc75e258675e9` |
| **REC-AB-COMMANDS** | recovery `SetUpAbUpdateCommands`, `0x1e0de0` | `ev_303cab0073baeae06b171b0547e879bfa68cba6cafe1ff8156e0d9fe544a91e4` |
| **REC-FUSE-INSTALL** | `InstallWithFuseFromPath`, `0x1dbdcc` | `ev_29467ed249a780a1ed16e48f90c4c081210b947b0c0d50fdc8031e5e9bd96944` |
| **REC-INSTALL** | `InstallPackage`, `0x1e1924` | `ev_acbe5b4cb66be141ea8c712e967ba8ac45c67c0778e61bac232e8ad353aac69f` |
| **REC-VERIFY-PACKAGE** | `verify_package`, `0x1e4030` | `ev_e767b9fd01728fe88162a9dbc0146521781d441eee0c22a6821016b713da68c4` |
| **REC-VERIFY-FILE** | `verify_file`, `0x2ced5c` | `ev_bec55d8ea17bad42a2efa6b9a26a6afce88e87c86a64dcafbb9e96afeafb0085` |
| **UE-MAIN** | update-engine-sideload `main`, `0x1d04d8` | `ev_c7fab7236bc440cf39d618f0d7db8284f97e22be586252737a7b85b01ccd8fff` |
| **UE-APPLY** | `UpdateAttempterAndroid::ApplyPayload`, `0x1d29cc` | `ev_7527b5c45a65849ce277635accad737fa212058176a58b5bcd217e59cbcbae8e` |
| **UE-OFFICIAL** | `HardwareAndroid::IsOfficialBuild`, `0x1cb094` | `ev_78636f917a5f859a84edf861f636e17748d8ac69109f9582560f9a42a7abff81` |
| **UE-CREATE-VERIFIER** | `DeltaPerformer::CreatePayloadVerifier`, `0x1f91d4` | `ev_9bf44d141c66745f015bfaec2b8ceb0226f4528705f6d89973eb3aa9c22e1d4e` |
| **UE-VERIFY** | `DeltaPerformer::VerifyPayload`, `0x1ff2e8` | `ev_0eb541583e9185ce60379f36e3f811b57f876d09f71e0696802803a8a3487c09` |
| **UE-METADATA** | `DeltaPerformer::ParsePayloadMetadata`, `0x1f8cc8` | `ev_6f3116b5a3ffbc73245ba55aaff52746958800760b5f79be7098dc4f086d953d` |
| **UE-METADATA-ASM** | `ParsePayloadMetadata` direct AArch64 ordering, `0x1f8cc8` | `ev_4d97da1d109809487da30d85b65cfdba1251e35778b2c0d794b241ed927abed1` |
| **UE-MANIFEST-PARTITIONS** | `DeltaPerformer::ParseManifestPartitions`, `0x1fc214` | `ev_9357085b13a8bbc911631cdd9832f17cdfb7e8474ba2bc73333ec90957d856ce` |
| **UE-PARSE-PARTITIONS** | vector `InstallPlan::ParsePartitions`, `0x206528` | `ev_4745eaf378d1058825ec34c1e805ab8128bd2c586ad0597127865be8e23d7fe5` |
| **UE-INSTALL-PLAN** | vector `InstallPlan::ParseManifestToInstallPlan`, `0x206544` | `ev_b6ee8b6281bf270255c9b346095a02c27b332dccfa5839d5380713b1fbff2a09` |
| **UE-LOAD-PARTITIONS** | `InstallPlan::LoadPartitionsFromSlots`, `0x205f20` | `ev_c95be5c387905ad8870aa8e6077bcc3703221e2a269818ac3d73e981bd5ffa91` |
| **UE-DYNAMIC-DEVICE** | `DynamicPartitionControlAndroid::GetPartitionDevice`, `0x1e7adc` | `ev_5c7b4526d892c2c67ed393d922c0606989c5c80c2e4899967dc3355c1d0e86f2` |
| **UE-OPEN-PARTITION** | `DeltaPerformer::OpenCurrentPartition`, `0x1f84d4` | `ev_117d61a8138a982750bd96e73a0a3bb3e643959fb16eead3941c7187c4e89419` |
| **UE-PARTITION-INIT** | `PartitionWriter::Init`, `0x20a074` | `ev_ee14c468f51e1b0a4bd8a61251d2713448479449018e4e0d40d0fc018bbe2bf7` |

## Appendix B: AOSP r74 behavioral baseline and host evidence

The following public Android 13 files were fetched from `android.googlesource.com` at tag `android-13.0.0_r74` (using `?format=TEXT` and base64 decoding). They explain AOSP structure and provide a differential baseline; they are not represented as ASUS source or independent proof of shipped behavior.

| AOSP project / file | Limited use in this report |
|---|---|
| `platform/bootable/recovery`: `install/adb_install.cpp`, `install/wipe_data.cpp` | Minadbd command dispatch, rescue-only wipe callback, baseline `WipeData` structure; ASUS's shipped extra parameters/logging/`misc` branch are identified separately. |
| `platform/bootable/recovery`: `minadbd/minadbd_services.cpp` | Service/mode names, fixed `userdata` wipe parser, `kWipeData` command meaning, and response handling. |
| `platform/bootable/recovery`: `install/install.cpp` | `SetUpAbUpdateCommands` argument construction and post-verification installation structure. |
| `platform/packages/modules/adb`: `daemon/main.cpp`, `daemon/services.cpp`, `daemon/restart_service.cpp` | `should_drop_privileges`, UID/GID-shell minijail behavior, normal service names, and production `adb root` rejection. |
| `platform/system/update_engine`: `update_attempter_android.cc`, `hardware_android.cc` | Header parsing, cleared key override, `hash_checks_mandatory = IsOfficialBuild()`, and `ro.secure` semantics. |
| `platform/system/update_engine`: `payload_consumer/delta_performer.cc`, `payload_consumer/partition_writer.cc` | Metadata/final verification structure, manifest-before-operation ordering, current-partition opening, `O_RDWR`/`O_DSYNC`, immediate tail-discard ordering, and operation writes. |
| `platform/system/update_engine`: `install_plan.cc`, `dynamic_partition_control_android.cc` | Manifest-field copying, slot-based device resolution, dynamic/static fallback, and static-node existence checks. |
| `platform/system/sepolicy`: `public/recovery.te`, `private/adbd.te`, `private/update_engine.te` | AOSP recovery/update-engine relationship and adbd-to-shell baseline; all actual allow-rule results in §6 come from the shipped compiled policy instead. |

Local baseline caches were under `/private/var/folders/c6/gyqrgq092qgc8jh_nfjh2k8h0000gr/T/opencode/zf10_recovery_aosp_r74`, `zf10_update_engine_aosp_r74`, and `zf10_aosp_baseline_extra`. They are reproducibility aids, not evidence authorities.

Deterministic host-side supporting artifacts are:

- `work/recovery_analysis/unpack_metadata.json` and `cpio_inventory.json`: verified-image extraction metadata and 525-entry inventory.
- `work/recovery_analysis/sepolicy_allow_rules.txt`: policy identity, expanded attributes, block-device rules, ASUS-unlock property-set rules, and recovery transitions.
- `work/recovery_analysis/sepolicy_process_rules.txt`: adbd/shell/recovery/writekey process, execute, and transition queries.
- `work/recovery_analysis/unlock_state_negative_search.json`: exact whole-ramdisk byte-scan scope, paths, and counts.
- `work/recovery_analysis/*.strings.txt`: file-offset string evidence where cited; printable strings were used as leads and corroborated with control flow rather than treated as proof by themselves.
