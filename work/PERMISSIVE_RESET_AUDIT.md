# ZF10 `oem set-permissive` reset-path audit

**Target:** `work/raw/zf10_52_linuxloader.efi`<br>
**Target SHA-256:** `c6367be5b3647094b66e25a8cd95e6c53f07a1a3f2fa2d6f04a42a910c90930b`<br>
**Source ABL SHA-256:** `51ee6aca46b91776539bfc7293e913ec4d6fee3f08ad46751310a2c20bdd77da`<br>
**Address convention:** ARM64 PE VA = file offset, ImageBase 0.<br>
**Evidence type:** static instruction-level analysis; no ZF10 was attached and no on-device behavior was observed.

## Verdict

The launch-generation `.52` ABL contains a fastboot-reachable factory path that requests Android SELinux permissive mode without checking the bootloader unlock state in either the command handler or the reset-reason case:

1. `fastboot oem set-permissive` calls handler `0xa7418`.
2. The handler invokes `0x493a0(0x0c)`, which performs a UEFI cold reset with a 25-byte payload consisting of UTF-16LE `RESET_PARAM` (including its NUL) followed by byte `0x0c`.
3. In the next ABL boot, the boot-reason switch at `0xe0fb0` maps reason `0x0c` directly to `0xe150c`.
4. That case appends ` androidboot.selinux=permissive selinux=0` to a command-line fragment at `0x2b4159`.
5. The fragment's length is included at `0x63b7c`–`0x63be8`, and its pointer is included in the later command-line fragment table at `0x66c30`–`0x66c38`.

This is a **candidate locked-to-Android security-bypass primitive**, not a demonstrated local bootloader unlock. The audited path does not write `devinfo`, `asuskey*`, the cached unlock byte returned by `0x18830`, or the secure-state byte read by `0x137d0`. SELinux permissive also does not itself remove Unix UID/GID restrictions, make stock `adbd` root, or disable ABL image verification.

Live validation is still required to establish that retail XBL/firmware preserves this reset payload and that the shipped Android userspace honors the resulting arguments. Static ABL evidence shows the intended ABL behavior, not an observed Android boot. The same complete path is instruction-verified in A15 `.109`; see §6.

## 1. Fastboot reachability

Command-table record 59 is at `0x106688` (table base `0x1062d8`, 16-byte records):

```text
name = "oem set-permissive"
handler = 0xa7418
```

The handler prologue and functional tail are:

```text
0xa7418  sub sp, sp, #0x60
...
0xa7468  add x0, sp, #8
0xa7470  add x2, x2, #0x896     ; "Rebooting the device into permissive mode now!\n"
0xa7474  bl  0xabfe4            ; bounded response copy, size 0x40
0xa7478  bl  0xabfdc            ; fastboot OKAY response
0xa747c  bl  0xab240
0xa7480  bl  0xabfb4
0xa7484  mov w0, #0xc
0xa7488  bl  0x493a0            ; reset with RESET_PARAM + reason
0xa748c  ...                    ; "Failed to reboot" if reset returns
```

The preceding `0x18c0`/`0x6de0`/debug-mask calls at `0xa7420`–`0xa7464` gate debug logging only. The handler has no call to `0x18830`, `0x137d0`, `0x1ae10`, or another known lock/authorization predicate before `0x493a0(0x0c)`. This is consistent with the already established dispatcher design: command dispatch is not protected by one central unlock check.

Public corroboration that this is an intentional ASUS factory command, rather than a name inferred from unrelated bytes:

- shakalaca's ROG Phone II fastboot dump lists `Set default permissive : >>> fastboot oem set-permissive`: <https://gist.github.com/shakalaca/bbc439916f389a7275083f90539059de>
- The command also appears in public ROG Phone 5 fastboot-command discussion: <https://xdaforums.com/t/rog5-fastboot-commands.4255537/>

Those sources establish command-family intent on other ASUS devices, not ZF10 runtime behavior.

## 2. Exact reset payload

`0x493a0` is a reset helper, not a flash/state-writing helper. It builds `RESET_PARAM` with the bounded Unicode copy at `0x49474`–`0x49484`, then writes the caller-provided byte immediately after the UTF-16 NUL:

```text
0x493b4  strb w0, [sp, #0x1c]   ; caller reason
0x493d8  ...                     ; UTF-16 "RESET_PARAM" at 0x1039fa
0x49488  ldrb w8, [sp, #0x1c]
0x4948c  strb w8, [sp, #0x80]   ; 24-byte string + NUL, then reason byte
...
0x494a8  ...                     ; special 0xff/EDL case is separate
0x49544  ...                     ; gRT->ResetSystem at offset 0x68
0x49550  ldr x1, [sp, #0x10]    ; EFI_INVALID_PARAMETER for nonzero reason
0x49554  mov w9, #0x19
0x49558  mov w2, w9             ; ResetDataSize = 25
0x4955c  mov w0, wzr            ; EfiResetCold
0x49560  add x3, sp, #0x68      ; ResetData
0x49564  blr x8
```

For this command the 25 reset-data bytes are therefore:

```text
52 00 45 00 53 00 45 00 54 00 5f 00 50 00 41 00
52 00 41 00 4d 00 00 00 0c
 R     E     S     E     T     _     P     A
 R     A     M    NUL   reason=0x0c
```

The separate `0xff` path uses platform-specific reset data `EDL`; it is not involved here.

## 3. Next-boot reason parsing and dispatch

The boot-flow function begins at `0xe0474`. It initializes two reason words at `0xe0484`, obtains one through `0x56660`, and obtains the reset reason through a protocol call at `0xe0d4c`–`0xe0d60` with `x1 = sp + 0x14`. The word at `sp + 0x14` is then used by the switch:

```text
0xe0fb0  ldr  w8, [sp, #0x14]
0xe0fb4  cmp  w8, #0x12
0xe0fb8  b.hi 0xe15fc          ; default: normal boot
0xe0fbc  ...                   ; table 0x11fca8
0xe0fc4  adr  x10, #0xe0fd4
0xe0fc8  ldrh w11, [x9, x8, lsl #1]
0xe0fcc  add  x10, x10, x11, lsl #2
0xe0fd0  br   x10
```

The 19 decoded table entries are:

| Reason | Destination | Meaning evidenced by destination |
|---:|---:|---|
| `0x00` | `0xe173c` | continue |
| `0x01` | `0xe0fd4` | set boot flag |
| `0x02` | `0xe0fe4` | set flag / call `0x1c900` |
| `0x03` | `0xe0ff8` | set boot flag |
| `0x04` | `0xe1008` | mode call with 0 |
| `0x05` | `0xe1010` | mode call with 1 |
| `0x06` | `0xe1024` | alternate boot target |
| `0x07` | `0xe1070` | append `ADB=Y androidboot.adb.enable=1` |
| `0x08` | `0xe115c` | call `0x49640` |
| `0x09` | `0xe1234` | other boot handling |
| `0x0a` | `0xe130c` | other boot handling |
| `0x0b` | `0xe14fc` | call `0x26f70`, reset reason 1 |
| **`0x0c`** | **`0xe150c`** | **permissive case** |
| `0x0d`–`0x11` | `0xe15fc` | unhandled/default |
| `0x12` | `0xe164c` | append `androidboot.asbootreason=reboot,pwr_resin` |

For index `0x0c`, table halfword `0x14e` at `0x11fcc0` gives `0xe0fd4 + 0x14e * 4 = 0xe150c` exactly.

## 4. Permissive case and command-line use

The case has no lock predicate:

```text
0xe150c  bl  0x18c0             ; debug-policy checks / logging
...
0xe1544  ...                     ; "+++++ SET_PERMISSIVE_MODE +++++\n"
0xe1554  adrp x0, #0x2b4000
0xe1558  adrp x2, #0xed000
0xe155c  add  x0, x0, #0x159    ; fragment 0x2b4159
0xe1560  add  x2, x2, #0x5d2    ; " androidboot.selinux=permissive selinux=0"
0xe1564  bl   0xe1984           ; bounded append/copy, destination size 0x40
...
0xe15b4  ...                     ; "----- SET_PERMISSIVE_MODE -----"
0xe15f8  b    0xe1738           ; common continuation
```

The fragment is not dead data:

- `0x63b7c`–`0x63be8` computes `AsciiStrLen(0x2b4159)` and adds it to the accumulated command-line length.
- `0x66c30`–`0x66c38` stores `0x2b4159` in the same fragment-pointer sequence as the other Android boot arguments.
- After the switch, execution rejoins the main boot flow at `0xe173c`; it does not return before Android boot.

The earlier secure/unlock checks at `0xe08f8`–`0xe0930` conditionally call `0x2e580`, but they do not guard or skip the reset-reason switch. In particular, the permissive case itself never calls `0x18830` or `0x137d0`.

## 5. Security and unlock implications

### Established statically

- The command is present in the actual fastboot table and has no per-handler lock check.
- The command requests reset reason `0x0c` using an explicit `RESET_PARAM` payload.
- Reason `0x0c` selects code that deliberately adds SELinux-permissive Android arguments.
- The case does not modify ABL unlock state or partition contents.

### Not established

- Actual ZF10 runtime execution and the final `/proc/cmdline` contents.
- Whether builds other than instruction-verified `.52` and `.109` retain the path.
- A route from permissive Android userspace to root, raw partition writes, or ABL-trusted state modification.
- Any bypass of locked `fastboot boot`, locked `flash:`, Android verified-boot signature checks, or the RSA unlock-token verifier.

### Correct prioritization

Treat this as a **post-boot chain candidate**, alongside the independent HW-fence command-line injection candidate, not as an ABL unlock. The completed `PERMISSIVE_POSTBOOT_AUDIT.md` consumer analysis finds that the shipped successful second-stage path re-enables SELinux enforcement and does not establish a stock-shell raw-write or unlock chain. Runtime observation on an attached, owned ZF10 would still be needed for the final kernel command line, measured `getenforce`, `adb shell id`, and lock state; no device is currently attached and no such result is claimed here.

## 6. A15 `.109` cross-build confirmation

The `.109` `abl` partition was fetched with `work/fetch_part.py` from:

<https://dlcdnets.asus.com/pub/ASUS/ZenFone/AI2302/UL-ASUS_AI2302-ASUS-35.0604.0404.109-1.1.4-2506-user.zip>

The fetcher verified both manifest size and SHA-256:

```text
abl size    = 0xb2000 (729088)
abl sha256  = 984c992c40ab01b2add597dac3de1bd81badf5e3544e43b4c7f6bda95464960c
PE sha256   = d744e86e918051013513d5f7808e79def1b43ac5e051fa91e7053f976e1d0323
PE file     = work/raw/zf10_109_linuxloader_permissive.efi
PE size     = 0x2d0010
```

The carved PE is `payload.bin[0xb8:]`, matching the established `.52` carve convention. This is not merely a string match:

| Check | `.52` | `.109` |
|---|---:|---:|
| fastboot handler | `0xa7418` | `0xa7d4c` |
| handler name record | `0x106688` | `0x106e28` |
| reset helper | `0x493a0` | `0x49450` |
| handler passes reason `0x0c` | `0xa7484`–`0xa7488` | `0xa7db8`–`0xa7dbc` |
| reset-data size 25 / cold reset | `0x49554`–`0x49564` | `0x49604`–`0x49614` |
| boot-reason switch | `0xe0fb0` | `0xe19b0` |
| jump table | `0x11fca8` | `0x120458` |
| index `0x0c` destination | `0xe150c` | `0xe1d60` |
| permissive fragment | `0x2b4159` | `0x2b4169` |
| fragment append | `0xe1554`–`0xe1564` | `0xe1da8`–`0xe1db8` |
| fragment included in length | `0x63b7c`–`0x63be8` | reference at `0x63d94` |
| fragment pointer in later assembly | `0x66c30`–`0x66c38` | reference at `0x66f50` |

The `.109` handler likewise contains only debug/logging predicates before the reset call and no known lock/authorization predicate. Its jump-table index `0x0c` resolves to the same permissive case, which appends the identical argument string and contains no lock check. Thus the path survived from launch-generation A13 `.52` through the inspected A15 `.109` build.
