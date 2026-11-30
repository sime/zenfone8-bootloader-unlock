# ZF10 locked-fastboot pre-authorization surface

**Target:** `work/raw/zf10_52_linuxloader.efi`<br>
**PE SHA-256:** `c6367be5b3647094b66e25a8cd95e6c53f07a1a3f2fa2d6f04a42a910c90930b`<br>
**Address convention:** PE VA = file offset, ImageBase 0.<br>
**Evidence:** raw ARM64/Capstone instruction analysis. No ZF10 runtime test was performed.

## Executive result

| Surface | Locked/retail reachability before lock rejection | Safety consequence established here |
|---|---|---|
| `download:` (`0xa34e8`) | Entire numeric size parse and download setup are before any lock check. Zero and values above `DAT_002cbf50` are rejected. | Attacker controls subsequent download buffer and declared length; no download-size bypass established. |
| `boot` (`0xa2078`) | **Not reachable with an image while locked.** `0x18830()` is checked at `0xa2098`; zero goes directly to the locked-device error at `0xa20c8`–`0xa20ec`. | Boot-header reads at `0xa20f4` onward are post-unlock-gate. |
| `flash:` (`0x9e810`) | A firmware-image precheck at `0x9b904` is reached with attacker bytes and attacker length on secure units for 16 recognized firmware partitions, before the later authorization rejection. | This is a confirmed pre-authorization parser surface. Its memory safety is assessed separately in `FIRMWARE_PRECHECK_HARNESS.md`. |
| Sparse/other image parsing after `0x9ec20` | Name-dependent. The ordinary secure/no-authorization path rejects at `0x9f0d4`, but the completed exceptional-name audit identifies branches around that rejection. | See `ABL_SPECIAL_FLASH_PATHS.md`; reaching a parser or write call is not proof of a committed locked-media write or unlock. |

The `0x9b904` result here is a **reachability fact**. The separate instruction audit confirms out-of-bounds reads before flash authorization, but finds no attacker-indexed store or authorization bypass; an unlock or write primitive still requires independent evidence.

## 1. Dispatcher model

The table at `0x1062d8` contains 100 `{name, handler}` records. Relevant rows are:

| Command | Handler |
|---|---:|
| `flash:` | `0x9e810` |
| `erase:` | `0xa1a24` |
| `boot` | `0xa2078` |
| `download:` | `0xa34e8` |
| `oem disable_checkfw` | `0xa49ac` |

There is no single central locked-device gate covering all handlers. Each handler must therefore be mapped separately. Debug logging calls to `0x18c0`, `0x6de0`, and `0x18e8` are not lock checks.

`0x137d0()` locates the VerifiedBoot protocol and returns its byte at interface method `+0x38`, returning zero on locate/read failure. Its semantics as the secure/VB-state byte are independently visible in getvar construction:

```text
0x9d07c  bl   0x137d0
0x9d080  ...  "yes"
0x9d090  ...  selection based on returned byte
0x9d094  ...  "secure"
```

This byte is distinct from the cached device-unlock byte returned by `0x18830()` and from ASUS authorization flags A/B returned by `0x1ae10()`/`0x1ae60()` (global bytes `0x2b3ea2`/`0x2b3ea3`).

## 2. `download:` — attacker length before lock logic

Handler inputs are saved at `0xa34f8`–`0xa3500`. The numeric conversion wrapper `0xac844` passes the original command argument to `0x25ac`; the result is stored at `0x2cbf08`.

The following branches occur without any call to `0x18830`, `0x1ae10`, or `0x1ae60`:

```text
0xa3534  bl   0xac844          ; parse original argument
0xa3538  ...
0xa353c  str  x0, [x8, #0xf08] ; parsed size
0xa3540  cbz  x0, 0xa35cc      ; zero -> failure
0xa354c  ldr  x8, [x8, #0xf50] ; max download size
0xa3550  cmp  x0, x8
0xa3554  b.ls 0xa363c          ; accepted only if 0 < size <= max
0xa3558  ...                    ; oversize diagnostics
0xa35c4  ...                    ; "Requested download size is more than max allowed"
```

The accepted path constructs the `DATA` response and download setup at `0xa363c`–`0xa36dc`. The maximum is also exposed as `max-download-size` by `0x9cfcc`–`0x9d00c`.

**Boundary conclusion:** no malformed-size authorization bypass is established. The comparison is unsigned (`b.ls`), so a huge wrapped/negative-looking numeric value is above the maximum and rejected, while zero is rejected separately. This audit does not claim that every possible malformed numeric spelling was fuzzed; it establishes the visible fail-closed branches and the absence of a lock predicate.

## 3. `boot` — rejection precedes attacker-header reads

The handler saves image pointer/length at `0xa208c`–`0xa2090`, then immediately queries the cached unlock state:

```text
0xa2098  bl   0x18830
0xa209c  tst  w0, #0xff
0xa20a0  b.eq 0xa20c8
...
0xa20dc  ...  "Fastboot boot command is not available in locked device"
0xa20ec  b    0xacad0          ; FAIL response path
```

Only the nonzero/unlocked path reaches the minimum-length check (`0xa20a4`) and header-byte reads starting at `0xa20f4`. Thus `boot` is not a locked-device boot-image parser surface in this build.

## 4. `flash:` — exact precheck reachability

### 4.1 Original attacker arguments survive unchanged

At entry:

```text
0x9e82c  mov w21, w2            ; downloaded length
0x9e830  mov x20, x1            ; downloaded data pointer
0x9e838  mov x19, x0            ; partition-name argument
```

An instruction scan through the precheck call finds no later assignment to saved `x20`/`w20` or `x21`/`w21`. At the call:

```text
0x9eb18  mov x0, x20
0x9eb1c  mov w1, w21
0x9eb20  bl  0x9b904
```

Therefore the helper receives the original download pointer and original 32-bit length, not a validated ELF length or a reduced partition length.

### 4.2 Recognized-name requirement

The partition name is length-checked (`< 0x48` at `0x9e8cc`–`0x9e8d4`) and converted into a local UTF-16 buffer. Two pointer arrays identify the firmware-precheck names:

```text
0x106958: abl, xbl_config, uefisecapp, keymaster, uefi,
          multiimgoem, imagefv, aop_config, storsec, devcfg
0x1069a8: aop, tz, qupfw, featenabler, cpucp, shrm
```

Matches flow through partition-type classification to `0x9eb00`. Failure to match either list reaches `0x9ebe0` directly and skips this helper. Consequently, a probe must use one of these recognized names; an arbitrary name does not establish precheck reachability.

### 4.3 Precheck precedes authorization rejection

At `0x9eb00`:

```text
0x9eb00  bl    0x137d0          ; secure/VB-state byte
0x9eb08  tst   w0, #0xff
0x9eb0c  ldrb  w8, [x8, #0xee0] ; disable_checkfw flag at 0x2cbee0
0x9eb10  b.eq  0x9eb94          ; secure == 0 skips direct precheck
0x9eb14  cbnz  w8, 0x9eb94      ; disable_checkfw != 0 skips direct precheck
0x9eb18  mov   x0, x20
0x9eb1c  mov   w1, w21
0x9eb20  bl    0x9b904
0x9eb24  tst   w0, #0xff
0x9eb28  b.ne  0x9ebe0          ; check passed -> later processing
0x9eb74  ...                     ; format "check %s fail"
0x9eb90  b     0xa0450          ; failure response
```

Only after this does the ordinary secure/no-authorization path reach:

```text
0x9ebfc  bl   0x137d0
0x9ec04  b.eq 0x9ec20
0x9ec08  bl   0x1ae10           ; ASUS authorization flag A
0x9ec10  b.ne 0x9ec20
0x9ec14  bl   0x1ae60           ; ASUS authorization flag B
0x9ec1c  b.eq 0x9f0d4
...
0x9f0dc  ...  "Flashing of %s is not allowed in %a state"
0x9f0f4  b    0xa0450
```

Hence, on a secure retail unit with flags A/B clear, `0x9b904` executes **before** the explicit `Flashing ... is not allowed` rejection. This establishes pre-authorization reachability without assuming that flags A/B are the same as the Android unlock byte.

### 4.4 Locked devices cannot use the precheck-skip flag

`0x2cbee0` has exactly two code accesses in the PE:

- read at `0x9eb0c` described above;
- write of 1 at `0xa4a10` in `oem disable_checkfw`.

That writer is gated:

```text
0xa49fc  bl   0x1ae10           ; authorization flag A
0xa4a00  tst  w0, #0xff
0xa4a04  b.eq 0xa4a24
0xa4a08  ...
0xa4a10  strb w9, [x8, #0xee0]  ; set disable_checkfw = 1
...
0xa4a34  ...  "CmdDisableCheckfw not allowed in Lock State"
```

Thus the normal locked/no-authorization state cannot set the skip flag through this command. This closes the most obvious alternative explanation that `0x9b904` is reachable only after disabling firmware checks.

## 5. What is and is not a pre-rejection write

Before `0x9b904`, `flash:` clears/updates fastboot bookkeeping around `0x2cbedc`–`0x2cbf18`, converts/copies the partition name into stack storage, and assigns a small partition-type selector at `0x2cbeec`. These are ABL RAM-side command-processing effects, not writes to flash partitions or unlock state.

No write to `devinfo`, `asuskey*`, the cached unlock byte, or authorization flags A/B was found on the path from handler entry to the precheck. The completed precheck audit evaluates all five selector families and finds invalid reads but no attacker-indexed store, so this path does not support a stronger primitive than potential denial of service.

## 6. Remaining audit queue

1. **Completed:** `FIRMWARE_PRECHECK_HARNESS.md` instruction-verifies all 133 helper instructions, maps every accepted name to its selector, and runs 169/169 successful ASan/UBSan model checks. It establishes pre-authorization invalid reads/potential DoS, but no attacker-indexed store, flash write, or authorization bypass. Host ASan faults are not claimed as observed ZF10 crashes.
2. **Dispatch and provider resolution completed; final persistence remains unproven:** `ABL_SPECIAL_FLASH_PATHS.md` shows that `0xaa914(name)==0` bypasses the ordinary `0x9f0d4` rejection. It traces `asuskey*`, FFBM, FRP/`sig`, raw/sparse, GPT, metadata, custom-key, erase, and verity paths. Direct `frp` rejects, `sig` is RSA-gated, and `asuskey2` has only a proven RAM copy. Raw writes resolve through ABL `0x13290`/`0x129b0` and UFSDxe `WriteBlocks` to synchronous SCSI WRITE(10), without an additional ABL lock/authorization gate in the reviewed provider chain. Fused device-state I/O resolves through VerifiedBootDxe to keymaster-TA commands `0x202`/`0x203`. Physical-media persistence and TA field-level acceptance remain unknown; direct `devinfo` is raw partition I/O, not a demonstrated authoritative unlock-state transition, and no direct unlock setter was found.
3. **Sparse reachability completed:** the special-path report identifies sparse magic handling, both worker entries, bounds checks, and write sites. Malformed-image behavior beyond those edges and backend acceptance is not dynamically established.
4. **Post-boot consumer analysis completed:** keep the `oem set-permissive` and `oem set-hw-fence-value` Android-command-line paths separate from an ABL unlock or flash write. Their static boundaries are in `PERMISSIVE_RESET_AUDIT.md` and `HW_FENCE_AUDIT.md`. `PERMISSIVE_POSTBOOT_AUDIT.md` finds second-stage SELinux re-enforcement, no usable shipped `/sh`, no stock-shell route through the signed DMClient/`writekey` producer, and no RSA/TA consumer bypass.
