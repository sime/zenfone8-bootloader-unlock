# ZF10 ABL `oem set-hw-fence-value` audit

## Verdict

The ZF10 `.52` ABL contains the vulnerable HW-fence fastboot handler. It accepts more than the intended `0` or `1`, prefixes the argument with ` msm_hw_fence.enable=`, and stores the result as a nonvolatile UEFI variable. A later normal boot reads that variable and appends it to the ordinary Linux kernel command line.

There is an important ZF10-specific limitation: **the consumer has only a 32-byte buffer**. Consequently:

- Stored values of **31 bytes or fewer** have a clean, statically reachable command-line-injection path on a fresh ABL boot.
- A stored value of **exactly 32 bytes** fills the buffer without a NUL terminator. In this `.52` fresh-boot path, however, the following byte at `0x2c4440` remains zero: both early-IPv4 population branches are skipped by a constant-false gate. The resulting read is therefore a deterministic one-byte over-read, not a context-dependent command-line suffix.
- Stored values **longer than 32 bytes** are expected to make `GetVariable` return `EFI_BUFFER_TOO_SMALL`; the error is ignored. On a fresh boot, the zero-initialized buffer should remain empty.
- The commonly reported argument `0 androidboot.selinux=permissive` produces a **53-byte stored value**. It therefore does **not** follow the clean injection path in this `.52` implementation.

A shorter spelling is available at the ABL/Linux-token level. If the post-strip argument is horizontal tab (HT, `0x09`) followed by `selinux=0`, the stored value is the 31-byte string ` msm_hw_fence.enable=\tselinux=0`. The audited dispatcher and writer preserve HT, and the matching `.52` kernel's `next_arg()` treats it as whitespace, producing a separate `selinux=0` token without an out-of-bounds read. Host-CLI and USB delivery of that control byte were not tested.

**This does not establish SELinux disable on the audited `.52` kernel.** Its embedded configuration says `# CONFIG_SECURITY_SELINUX_BOOTPARAM is not set`, compiling out the standard `selinux=` boot-parameter handler. Thus the clean token-injection result must not be relabeled as an observed or source-supported SELinux-permissive result for this kernel.

No per-command bootloader-unlock check exists in the audited handler or matching dispatcher source. This supports reachability once fastboot delivers the command to the handler, but it does not prove that a retail, locked ZF10 exposes the command through its complete USB/fastboot transport path.

**SELinux permissive is an Android/Linux-stage effect, not an ABL unlock.** This audit does not establish a ZF10 bootloader unlock, an ABL image-verification bypass, or a complete Android-to-ABL/GBL exploit chain.

## 1. Scope and evidence

| Item | Value |
|---|---|
| Primary target | `work/raw/zf10_52_linuxloader.efi` |
| Format | ARM64 PE32+ EFI image |
| File size | `0x2d0010` bytes |
| SHA-256 | `c6367be5b3647094b66e25a8cd95e6c53f07a1a3f2fa2d6f04a42a910c90930b` |
| Address convention | PE VA equals file offset; image base is zero |
| Analysis | Static ARM64 instruction analysis, bounded direct-xref scans, and comparison with CodeLinaro source |
| Dynamic testing | None; no ZF10 was attached and no on-device commands were run |

This report distinguishes:

- **Binary-confirmed:** directly observed in the `.52` EFI image.
- **Source-corroborated:** present in the closely matching public Qualcomm source and consistent with the binary.
- **Expected/inferred:** follows from UEFI semantics or normal control flow but was not dynamically tested on ZF10.

Conclusions about the ABL binary apply to `.52`. The locally present `.109` permissive-named artifacts were not used, and no claim is made about `.65`, `.109`, or other ASUS builds. A targeted kernel check used the verified `.52` `boot` image (`work/raw/zf10_52_boot.img`, SHA-256 `253876123e19a4f36707aebdf6cd745c9a2707b9238d9ccfe4014e04532ee492`), its extracted kernel (`69c07fab559acf6d3ec0a7eb0b46c4e81403b9915d222cae4c1e56915bb09a40`), its embedded configuration, and the Android common-kernel revision named by its version string.

## 2. Findings at a glance

| Question | Result |
|---|---|
| Does the writer enforce `0` or `1`? | **No.** Arbitrary argument text is concatenated in `.52`. |
| Is the value persisted? | The handler requests nonvolatile UEFI storage with attributes `7`; persistence across reboot is therefore expected, subject to the ASUS variable implementation. |
| Does the handler reboot immediately? | **No.** A transition through the normal `BootLinux` path is required. Matching source shows that `fastboot continue` can enter that path without a hardware reset. |
| Is the value appended to the ordinary kernel command line? | **Yes.** The final append is unconditional with respect to bootconfig routing. |
| Is arbitrary-length injection usable? | **No.** The independent 32-byte consumer boundary sharply limits usable values. |
| Is there a local unlock gate in the handler/dispatcher? | **None found.** Outer ASUS transport or entry-policy restrictions remain untested. |
| Does the standard SELinux payload fit? | **No.** `0 androidboot.selinux=permissive` gives 53 stored bytes. |
| Can a short spelling create a separate `selinux=0` token? | **Yes, statically.** HT + `selinux=0` gives 31 stored bytes and needs no over-read, provided the received suffix preserves HT. |
| Does that token disable SELinux on this `.52` kernel? | **Not through the standard kernel handler.** `CONFIG_SECURITY_SELINUX_BOOTPARAM` is disabled in the embedded `.52` kernel configuration. |
| Does SELinux permissive unlock ABL? | **No.** It changes Android/Linux security enforcement after the kernel starts; it does not itself change ABL lock state or ABL verification rules. |
| Public fix / CVE | Fix commit `170b1d75...`; Qualcomm lists **CVE-2026-24089**, not CVE-2026-24088. |

## 3. Writer: unrestricted argument becomes a persistent variable

### 3.1 Binary-confirmed behavior

The handler starts at `0xa2898` in the `.52` image. Its relevant behavior is equivalent to:

```c
CHAR8 HwFenceValue[256] = " msm_hw_fence.enable=";

while (*arg == ' ')
  arg++;

AsciiStrnCatS (HwFenceValue, 256, arg, AsciiStrLen (arg));

gRT->SetVariable (L"HwFenceConfiguration",
                  &gQcomTokenSpaceGuid,
                  7,
                  AsciiStrLen (HwFenceValue),  // NUL excluded
                  HwFenceValue);
```

Key instructions and data are:

| Address | Evidence |
|---|---|
| `0xa2898` | Handler entry |
| `0xa28cc`–`0xa28d8` | Initializes a 256-byte staging buffer with ` msm_hw_fence.enable=` |
| `0xa28dc`–`0xa28f8` | Skips leading spaces in the argument; no unlock-state call appears here |
| `0xa28f8`–`0xa2904` | Computes the argument length and concatenates the argument |
| `0xa2918` | Computes the completed staging-string length |
| `0xa2934` | Loads UTF-16 `HwFenceConfiguration` |
| `0xa2938` | Loads the GUID at `0x11fde8` |
| `0xa2940` | Sets variable attributes to `7` |
| `0xa2944` | Passes the string length, excluding NUL, as the stored size |
| `0xa2948` | Calls the UEFI runtime `SetVariable` member |

The GUID bytes decode to:

```text
882f8c2b-9646-435f-8de5-f208ff80c1bd
```

Attributes `7` are the combination of:

- `EFI_VARIABLE_NON_VOLATILE` (`1`)
- `EFI_VARIABLE_BOOTSERVICE_ACCESS` (`2`)
- `EFI_VARIABLE_RUNTIME_ACCESS` (`4`)

There is no comparison against `'0'` or `'1'`, no requirement that the argument length be one, and no validation of spaces or additional `name=value` tokens. The bounded 256-byte staging operation means this audit does **not** claim a writer-side stack overflow.

A successful `SetVariable` can produce fastboot `OKAY`; that response only confirms the variable write. It does not prove that the subsequent 32-byte consumer can use the value.

### 3.2 Source corroboration

The parent-revision `CmdOemSetHwFenceValue` has the same prefix, 256-byte destination, leading-space loop, unvalidated concatenation, variable name/GUID, attributes, and stored-length calculation. Its command-table entry is outside the compile-time sections for flash, unlock, critical-unlock, and boot commands.

The matching dispatcher walks the registered command list and directly calls the matching handler. It has no global `IsUnlocked()` rejection before this command. Other command handlers contain their own unlock checks, so the absence of one here is material.

Primary source links:

- [Vulnerable parent `FastbootCmds.c`](https://git.codelinaro.org/clo/la/abl/tianocore/edk2/-/blob/5868db44/QcomModulePkg/Library/FastbootLib/FastbootCmds.c)
- [Fixed `FastbootCmds.c`](https://git.codelinaro.org/clo/la/abl/tianocore/edk2/-/blob/170b1d75ee3c11fa73884c6fbf70c51ffeeee1b3/QcomModulePkg/Library/FastbootLib/FastbootCmds.c)

### 3.3 Dispatcher and control-byte preservation

The `.52` binary itself establishes what happens after a command has reached the ABL command buffer:

- Command-table record `0x1063a8` contains the name pointer `0xff587` (`oem set-hw-fence-value`, 22 bytes) and handler pointer `0xa2898`. The registration loop at `0x9d994`–`0x9d9ac` passes each table name/handler to `0x9dcec`; that routine records the name length and handler in the linked-list entry.
- `AcceptCmd` at `0x9c278` caps the received length at 64 and writes a NUL at `0x9c2b8`. It does not classify, tokenize, or reject HT, LF, or the other control bytes relevant here.
- At `0x9c5b4`–`0x9c5c4`, the dispatcher compares the input with each registered name using that name's recorded length. At `0x9c5cc`–`0x9c5e4`, it calls the selected handler with `x0 = x19 + name_length`. This is the untouched suffix; there is no delimiter check or intervening argument tokenizer.
- The handler's leading-delimiter loop at `0xa28e4`–`0xa28f0` compares only against `0x20`. HT (`0x09`) is not stripped. Its concatenation trampoline at `0xaca78` sets destination capacity `0x100` and enters the ordinary bounded string routine at `0x3790`; it does not filter control bytes.

Therefore, **if the received suffix after leading ASCII spaces is `\x09selinux=0`, the ABL preserves those ten argument bytes**. The same static statement applies to LF (`0x0a`), VT (`0x0b`), FF (`0x0c`), and CR (`0x0d`). An embedded NUL would instead terminate the C string and is not such a candidate.

This proof begins at the ABL's received command buffer. It does not show that a particular host `fastboot` CLI emits a literal control byte in the required position, nor does it exclude filtering in an unexamined outer USB/transport path. No host command or device session was run.

## 4. Consumer: 32-byte read followed by direct command-line append

### 4.1 Binary-confirmed flow

The normal command-line-construction path calls the HW-fence reader at `0x634f0`. The reader at `0x67320` performs:

```c
Status = gRT->GetVariable (L"HwFenceConfiguration",
                           &gQcomTokenSpaceGuid,
                           NULL,
                           &HwFenceCmdLineLen,
                           HwFenceCmdLine);
if (Status != EFI_SUCCESS)
  DEBUG (...);  // no clear, return, or other recovery
```

The concrete objects are:

| Object | Address | Observed value / role |
|---|---:|---|
| `HwFenceCmdLine` | `0x2c4420` | 32-byte static buffer, zero-filled in the image |
| `HwFenceCmdLineLen` | `0x2ac3a8` | Eight-byte value initialized to `0x20` (32) |
| GUID | `0x11fde8` | Same GUID used by the writer |
| UTF-16 name | `0x103aba` | `HwFenceConfiguration` |

Relevant instructions are:

- `0x67340`–`0x67364`: `GetVariable` setup and indirect call.
- `0x67354`: only direct reference to the size cell found by the bounded scan.
- `0x67368`–`0x67434`: failure handling is debug-only; there is no buffer clear and no length reset.
- `0x634f0`: only direct call to this reader found by the bounded scan.
- `0x634f8`–`0x63558`: immediately passes the buffer to `AsciiStrLen`, regardless of `GetVariable` success.
- `0x66b30`–`0x66b34`: places the buffer pointer in the final parameter structure at offset `+0x30`.
- `0x67eb0`–`0x67ecc`: loads that pointer and calls the command-line concatenation routine at `0x35e8`.

Thus the ordinary final-command-line append is present in the binary, not merely inferred from source.

### 4.2 Bootconfig does not gate the ordinary append

At `0x63568`, the buffer is also passed to the routine at `0x60c60`, which checks length/header-version conditions and looks for `androidboot.`. The result controls additional bootconfig-list handling and length accounting.

It does **not** guard the final ordinary append at `0x67eb0`–`0x67ecc`. The public `UpdateCmdLineParams` source makes this explicit:

```c
Src = Param->DisplayCmdLine;
AsciiStrCatS (Dst, MaxCmdLineLen, Src);

Src = Param->HwFenceCmdLine;
AsciiStrCatS (Dst, MaxCmdLineLen, Src);
```

The public `UpdateCmdLine.c` copies from the fixed and parent revisions are identical for this code. The fixed commit changes the fastboot writer, not this consumer.

Sources:

- [`UpdateCmdLine.c`: 32-byte objects, reader, routing, and final append](https://git.codelinaro.org/clo/la/abl/tianocore/edk2/-/blob/170b1d75ee3c11fa73884c6fbf70c51ffeeee1b3/QcomModulePkg/Library/BootLib/UpdateCmdLine.c)
- [`BootLinux.c`: normal-boot `UpdateCmdLine` integration](https://git.codelinaro.org/clo/la/abl/tianocore/edk2/-/blob/170b1d75ee3c11fa73884c6fbf70c51ffeeee1b3/QcomModulePkg/Library/BootLib/BootLinux.c)

## 5. The decisive 31/32/>32-byte boundary

Let `A` be the argument after leading spaces are removed. The stored byte length is:

```text
L = len(" msm_hw_fence.enable=") + len(A)
  = 21 + len(A)
```

The stored length excludes the staging buffer's NUL. `GetVariable` is then given exactly 32 bytes of destination capacity on a fresh ABL boot.

| Stored length `L` | Expected consumer behavior | Assessment |
|---|---|---|
| `L <= 31` | The variable fits, and at least one zero remains inside the 32-byte zero-initialized static buffer. `AsciiStrLen` stays within the buffer and the string is appended. | Clean static injection path, assuming successful storage/read and normal-boot delivery. |
| `L == 32` | The variable fills every byte. Neither the writer nor reader adds a NUL to the destination. On the audited fresh-boot path, `AsciiStrLen` reads one byte beyond the object and stops at the zero at `0x2c4440`. | One-byte out-of-bounds read, but a deterministic 32-byte string on this path; not an unreliable trailing-garbage case. |
| `L > 32` | Under normal UEFI `GetVariable` semantics, the supplied buffer is too small and the call returns `EFI_BUFFER_TOO_SMALL`. The consumer ignores the error. | On a fresh boot, the zero-filled buffer should remain empty, so no injected string should be appended. |

### 5.1 Why byte 32 is zero at both reads

The next static object begins at `0x2c4440`, immediately after the 32-byte HW-fence buffer. It is the early-IPv4 command-line buffer, and its image bytes are zero. A previous concern was that early-IP code might populate it between the length calculation and final append. Instruction-level runtime ordering rules that out for this `.52` path:

| Stage | Instruction evidence | State of `0x2c4440` |
|---|---|---|
| Initial state | The 32 bytes at file/VA `0x2c4440`–`0x2c445f` are zero. | Zero on a newly loaded ABL image. |
| HW-fence read and immediate length | Reader call `0x634f0`; buffer materialization `0x634f4`–`0x634fc`; `AsciiStrLen` call `0x63504`. This occurs before the first early-IP gate. | Still the initial zero; an exactly-32-byte `AsciiStrLen` stops here after reading byte 32. |
| First early-IP gate | `0x66910` calls `0x80ff0`; `0x66918` branches to `0x66a90` when false. The complete gate returns zero (`mov w0, wzr` at `0x81004`, return-value load at `0x81028`, `ret` at `0x81034`). | The branch is always taken, skipping the only identified population call: `0x6693c` to `0x80500`, with buffer address setup at `0x66920`–`0x66938`. No write occurs. |
| Final parameter-structure setup | `0x66e78` calls the same gate; `0x66e80` branches to `0x66eb0` when false. | The early-IP pointer assignments at `0x66e88`–`0x66ea8`, including `0x2c4440` at `0x66e8c`, are skipped. The buffer remains zero. |
| Final HW-fence append | `0x67eb0`–`0x67eb8` loads the HW-fence pointer from structure offset `+0x30`; `0x67ebc`–`0x67ecc` calls `0x35e8`. | The source's byte 32 is still zero. The later early-IP append gate at `0x68468` is also false and cannot retroactively alter this read. |

The bounded direct-address scan found only `0x66924` and `0x66e8c` as materializations of `0x2c4440`; both are behind the constant-false gate. The only direct call to the population routine `0x80500` is `0x6693c`. This covers the writes/population on the normal boot-construction path rather than merely assuming that the adjacent object stays unused.

There is also no earlier terminated copy that changes this analysis. The fragment lacks `androidboot.`, so the classifier at `0x60cb8`–`0x60ce4` returns false and `0x63578`–`0x63594` takes the accounting-only path. The original pointer is inserted at `0x66b30`–`0x66b34`. The first actual string copy is the final append: `0x373c`–`0x3750` copies up to the source NUL, and `0x3770` writes a destination NUL.

Thus exactly 32 stored bytes still cause a one-byte C-object over-read at both string-length/concatenation source operations, but the read has a known stopping byte on the audited fresh-boot path. This conclusion assumes normal image initialization and no unrelated memory corruption; it is not a claim about arbitrary reused ABL runtimes or every firmware build.

The `L > 32` result is an expectation from the UEFI contract, not an observed ZF10 runtime result. The external runtime-variable implementation was not dynamically tested. Repeated boot attempts within the same ABL runtime, stale buffer contents, or a noncompliant variable implementation could change oversized-value behavior; none is claimed as a working technique here.

## 6. Which example values actually reach the clean path?

Here `A` is the argument after the handler removes leading ASCII spaces. Control-byte spellings are shown with escapes, not as literal command text.

| Argument `A` | Stored length | Consumer/token result |
|---|---:|---|
| `0` or `1` | 22 | Clean; intended use |
| `0 quiet` | 28 | Clean; represents ` msm_hw_fence.enable=0 quiet` |
| `0 debug` | 28 | Clean; represents ` msm_hw_fence.enable=0 debug` |
| `\x09selinux=0` (HT + token) | **31** | Clean in-buffer NUL; Linux parsing produces an empty HW-fence value followed by separate `selinux=0` |
| `\x0aselinux=0` (LF + token) | **31** | Same static token result if LF survives command delivery |
| `selinux=0` | 30 | Fits, but has no separator; it is only the value of `msm_hw_fence.enable`, not a second token |
| `0 selinux=0` | **32** | Deterministic adjacent-NUL stop on the audited fresh-boot path; one-byte source over-read |
| `\x09enforcing=0` | 33 | Oversized for the consumer |
| `0 selinux=permissive` | 41 | Oversized for the consumer |
| `androidboot.selinux=permissive` | 51 | Oversized for the consumer |
| `0 androidboot.selinux=permissive` | **53** | Oversized for the consumer |

### 6.1 HT and the other Linux whitespace separators

The verified `.52` boot kernel contains version string `5.15.74-android13-8-00002-g0117d9519ebc-ab10296029` at extracted-kernel offset `0x206a220`. The corresponding Android common-kernel source provides the relevant parsing rules:

- [`next_arg()`](https://android.googlesource.com/kernel/common/+/0117d9519ebc/lib/cmdline.c#227), lines 227–273, stops an unquoted parameter at `isspace()` and then calls `skip_spaces()`.
- [`skip_spaces()`](https://android.googlesource.com/kernel/common/+/0117d9519ebc/lib/string.c#523), lines 523–527, also uses `isspace()`.
- The [`_ctype[]` table](https://android.googlesource.com/kernel/common/+/0117d9519ebc/lib/ctype.c#12), lines 12–17, marks bytes `0x09` through `0x0d` with `_S`: HT, LF, VT, FF, and CR are all separators. It also marks ordinary space `0x20`.

For `A = \x09selinux=0`, the persistent 31-byte fragment is:

```text
 msm_hw_fence.enable=\tselinux=0
```

After the initial space is skipped, Linux parses `msm_hw_fence.enable=` with an empty value, consumes HT as the separator, and parses `selinux=0` as the next parameter. LF, VT, FF, or CR in the same one-byte position have the same length and tokenizer result. This is cleaner than the exactly-32-byte spelling because byte 31 remains an in-buffer NUL.

The ABL-side byte preservation is established in §3.3. Actual host-shell argument splitting, host `fastboot` construction, USB delivery, and ZF10 runtime acceptance of HT or LF remain unobserved. LF in particular must not be assumed to survive a host command interface merely because Linux would recognize it after delivery.

### 6.2 The short token does not disable SELinux in the audited kernel

The `.52` kernel's embedded configuration, recovered between `IKCFG_ST` at kernel offset `0x1744460` and `IKCFG_ED`, contains:

```text
CONFIG_SECURITY_SELINUX=y
# CONFIG_SECURITY_SELINUX_BOOTPARAM is not set
CONFIG_SECURITY_SELINUX_DEVELOP=y
```

In the matching [`security/selinux/hooks.c`](https://android.googlesource.com/kernel/common/+/0117d9519ebc/security/selinux/hooks.c#127), lines 127–137, `selinux_enabled_setup()` and `__setup("selinux=", ...)` are inside `#ifdef CONFIG_SECURITY_SELINUX_BOOTPARAM`. The audited kernel therefore does not include the standard handler that would set `selinux_enabled_boot` from `selinux=0`. The token is clean command-line injection, **but it is not a standard-kernel SELinux-disable primitive on this `.52` kernel**. No separate ZF10 userspace interpretation that would change that result was established.

`CONFIG_SECURITY_SELINUX_DEVELOP=y` enables the separate `enforcing=` handler, but it does not provide a fitting alternative here: a separator plus `enforcing=0` requires 12 argument bytes, hence 33 stored bytes. The usual `androidboot.selinux=permissive` spellings are also oversized, as shown above. Their possible Android-userspace semantics do not rescue a value that this consumer cannot read.

These conclusions are a targeted `.52` kernel-parameter check, not a claim that every ZF10 kernel or Android build has the same configuration.

## 7. Reboots, persistence, and authorization gates

### Normal-boot transition

The handler only writes the variable and sends a fastboot response. It does not reset the device and does not itself append anything to a running kernel.

The value is consumed when `BootLinux` constructs a kernel command line. In matching source, `CmdContinue` calls `LoadImageAndAuth`, stops fastboot USB, and calls `BootLinux` directly. Therefore:

- a normal reboot is sufficient to reach consumption on a later boot;
- a hardware reboot is not inherently required if `fastboot continue` reaches this path;
- no immediate effect should be expected merely from receiving fastboot `OKAY`.

The use of `LoadImageAndAuth` before `BootLinux`, and `UpdateCmdLine` later in `BootLinux`, also means the command-line construction is not itself an ABL image-authentication bypass.

### Persistence

The requested nonvolatile attribute supports persistence across reboot and power cycles in principle. The reader does not delete or clear the variable after use. No consumer-side one-shot behavior was found.

Actual ASUS variable-store behavior, wear/allocation failures, factory-reset behavior, and the effect of other firmware components were not tested.

### Locked-fastboot reachability

Binary and source inspection found no per-command unlock/engineering/debug check in this handler. The matching registration is unconditional, and the matching dispatcher directly invokes the selected handler.

This is deliberately a bounded conclusion:

- **Established:** no local lock gate in the audited handler/dispatcher logic.
- **Not established:** successful command delivery over USB on a locked retail ZF10, absence of ASUS-specific filtering elsewhere, or behavior on another firmware version.

The bounded direct-xref scans also do not exclude indirect pointer-table references or unrelated implementations outside the audited path.

## 8. SELinux permissive is not an ABL unlock

ABL lock state, fastboot authorization, Android Verified Boot, and image authentication are bootloader concerns. SELinux enforcement is a Linux/Android-stage mandatory-access-control mechanism. A kernel-command-line token can influence the kernel or Android userspace only after the bootloader has performed its boot-path work and transferred control.

In particular, SELinux permissive by itself does not:

- change the ABL unlock flag or ASUS `devinfo`/key state;
- disable ABL or AVB image verification;
- make a locked bootloader accept unsigned images;
- grant root automatically, remove Unix UID/GID permissions, or make stock `adbd` root.

A public exploit chain may use Android permissive mode as one stage and then rely on a separate Android privilege escalation, privileged write primitive, and bootloader/GBL authentication flaw. Those additional stages are device- and firmware-specific. This audit found no independent ZF10 evidence completing such a chain.

The usual first stage is not established here through the standard HW-fence payload, because the 53-byte value exceeds this `.52` consumer's 32-byte capacity. The 31-byte HT + `selinux=0` spelling does create a clean token at the ABL/Linux-parser level if delivered, and `0 selinux=0` has a deterministic 32-byte fresh-boot path. However, the audited `.52` kernel compiles out the standard `selinux=` boot handler, so neither spelling establishes SELinux disable or permissive mode on that kernel. The completed `PERMISSIVE_POSTBOOT_AUDIT.md` evaluates other short tokens: `rodata=0` and `nokaslr` have real but limited kernel-hardening effects, while the concrete `init=/sh` proposal fails because the accessible initial `/init` runs first and `/sh` is not shipped.

Secondary exploit reporting is useful for understanding the general chain, but is not ZF10 proof:

- [Detailed Xiaomi-oriented chain discussion](https://bestwing.me/preempted-unlocking-xiaomi-via-two-unsanitized-strings.html)
- [Android Authority overview of the separate GBL exploit-chain reporting](https://www.androidauthority.com/qualcomm-snapdragon-8-elite-gbl-exploit-bootloader-unlock-3648651/)

## 9. Upstream fix and CVE mapping

Qualcomm commit [`170b1d75ee3c11fa73884c6fbf70c51ffeeee1b3`](https://git.codelinaro.org/clo/la/abl/tianocore/edk2/-/commit/170b1d75ee3c11fa73884c6fbf70c51ffeeee1b3) is titled:

```text
QcomModulePkg: add check for set-hw-fence-value command
```

Its Change-Id is `I7c4b8eb87264cf5afcb355336908b1b430875aee`. Before concatenation, it adds:

```c
if ((AsciiStrLen(arg) != 1) || (arg[0] != '0' && arg[0] != '1')) {
  ...
  FastbootFail (Resp);
  return;
}
```

That check blocks both multi-token short-value injection and the 32-byte/oversized edge cases. The `.52` binary lacks this validation and matches the parent behavior.

[Qualcomm's June 2026 security bulletin](https://docs.qualcomm.com/securitybulletin/june-2026-bulletin.html) lists **CVE-2026-24089** as “Memory corruption while processing fastboot commands with invalid input,” with a High rating and CVSS score 7.2. The correct mapping for this fix is CVE-2026-24089, **not CVE-2026-24088**.

This audit independently confirms the missing validation and the consumer's unterminated-string hazard in `.52`; it does not claim to have reproduced every impact described by the CVE.

## 10. Limitations and final assessment

No runtime claim in this report should be expanded beyond the evidence:

1. Only the `.52` ABL binary was audited for this issue; the kernel check was likewise specific to the verified `.52` boot image and its matching Android common-kernel source revision.
2. No locked ZF10 fastboot session, variable write, reboot, kernel log, or SELinux state was observed.
3. Oversized-value behavior follows standard UEFI semantics; the concrete external variable implementation was not exercised.
4. Exactly 32 bytes causes a one-byte source over-read, but on the audited fresh-boot path it stops at the initialized adjacent zero because the early-IP gate is constant false. Arbitrary reused runtimes, unrelated memory corruption, and other builds are outside that conclusion.
5. No complete USB transport-policy audit, exhaustive ZF10 kernel-parameter audit, Android privilege-escalation audit, or GBL audit was performed. The kernel work here was a targeted version, parser, and SELinux-configuration check.
6. Public source is strong corroboration because its constants and control flow match the binary, but it is not treated as a replacement for the binary evidence.
7. Static ABL preservation of HT/LF does not establish host-shell, host-`fastboot`, or USB delivery of those bytes. No such runtime acceptance is claimed.

**Final assessment:** `.52` contains a real persistent short-string kernel-command-line injection primitive in the HW-fence path, with no local per-command unlock gate found. HT + `selinux=0` is a 31-byte, in-bounds second-token construction if its control byte is delivered, and exactly 32 bytes has a known adjacent-NUL stop on the audited fresh-boot path. The standard public SELinux-permissive payload does not fit, however, and the `.52` kernel disables `CONFIG_SECURITY_SELINUX_BOOTPARAM`; consequently this audit does **not** establish SELinux disable through the short token. Neither SELinux permissive nor this handler alone constitutes an ABL unlock. A locked-to-unlocked ZF10 exploit claim would require separate runtime and chain evidence not established here.
