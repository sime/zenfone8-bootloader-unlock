# ZF10 firmware-precheck instruction audit and sanitizer harness

## Scope and evidence

- **Target:** `work/raw/zf10_52_linuxloader.efi`
- **PE SHA-256:** `c6367be5b3647094b66e25a8cd95e6c53f07a1a3f2fa2d6f04a42a910c90930b`
- **Address convention:** PE VA = file offset, ImageBase 0.
- **Function:** `0x9b904`, called by `flash:` before the ordinary authorization rejection as established in `FASTBOOT_PREAUTH_SURFACE.md`.
- **Static method:** local Capstone 5.0.7 decoding of the raw PE. The shared REA target was not opened or switched. The reproducible decoder and raw transcript are `work/firmware_precheck_disasm.py` and `work/firmware_precheck_disasm.txt`.
- **Function coverage:** all 133 instructions / `0x214` bytes from `0x9b904` through the stack-check-failure call at `0x9bb14` decoded. Function-byte SHA-256 is `bc59321f50e8e1ae09b1c0ac15e5756d6253f3d86c5d6e49dd1a1357883a7b35`.
- **Runtime scope:** only the host C model ran under ASan/UBSan. No ZF10 code and no physical device were executed or tested.

## Executive findings

1. The real helper unconditionally attempts a **16-byte copy from the downloaded buffer before checking the ELF magic or partition type**. A declared length below 16 therefore causes an out-of-declared-input read.
2. After a matching `\x7fELF` prefix, five partition selectors derive two 32-bit offsets from `(length - 1) & 0xfffff000`. There is no bounds check before a 4-byte OEM load at `0x9ba2c` and a 4-byte model load at `0x9ba30`, in that order.
3. The C model's arithmetic, jump-table mapping, offsets, read order, constants, and boolean return behavior match the instructions. The sanitizer suite contains **169 cases: 169 passed**, including **108 expected ASan reports** and 61 ordinary returns. UBSan emitted no diagnostics.
4. The direct `flash:` caller and its gates establish **static pre-authorization reachability in a fresh/default secure-retail locked/no-authorization configuration** for the 16 recognized partitions: the secure/VB-state byte is nonzero, the initially zero bypass byte remains clear, and authorization flags A/B are clear. This does not equate `secure=yes` with the Android unlock byte.
5. These are pre-authorization **invalid-read / potential denial-of-service conditions**. A device fault is conditional on the real allocation and memory mapping; the host ASan result is not a device crash demonstration.
6. This helper is **not a write or unlock primitive**. Its input-derived operations are reads and comparisons. Its direct stores are to fixed stack locations, and its boolean result does not itself override the caller's later authorization flow.

## 1. Instruction reconstruction

### 1.1 Prologue copy and ELF gate

The entry saves `x0` as the buffer in `x20` and `w1` as the 32-bit length in `w19`:

```text
0x9b904  sub  sp, sp, #0x40
0x9b914  mov  x20, x0
0x9b918  mov  w19, w1
0x9b91c  add  x0, sp, #8
0x9b920  mov  x1, x20
0x9b924  mov  w2, #0x10
0x9b928  bl   0xac85c
0x9b92c  bl   0x438c
```

`0xac85c` is a stack-guard thunk: it loads the guard and stores it at `[sp, #0x18]`. It does **not** perform the input copy. The copy is `0x438c`, reached with destination `sp + 8`, source `x20`, and size 16. Its copy tail at `0x45ec` uses two 8-byte loads/stores for this size (`0x44d8`–`0x44e4`). A prefetch at `0x4480` is not a value-bearing data load and is not separately modeled. Thus the model's 16-byte prologue data read is correct.

The ELF check then compares four bytes at the local copy with the static bytes at `0xfe489`:

```text
0x9b934  add  x0, sp, #8
0x9b938  add  x1, x1, #0x489  ; 0xfe489: 7f 45 4c 46
0x9b93c  mov  w2, #4
0x9b940  bl   0x394c4          ; comparison helper
0x9b944  cbz  w0, 0x9b994      ; equal -> derived-offset path
```

A mismatch follows the diagnostic/failure path and returns zero. It does not execute the two derived loads. The copy still happens first, even when the length is too short or the eventual selector is the default case.

### 1.2 Length arithmetic and complete switch mapping

At `0x9b998`, `w19` becomes `length - 1` modulo 2^32. The helper loads the partition selector from global `0x2cbeec`, subtracts one, and uses an unsigned `<= 4` check. Values 1 through 5 enter a five-entry byte jump table at `0x1062bc`; zero and values above 5 take the default.

The table bytes are `00 11 06 15 0a`, scaled by four from branch base `0x9b9c4`. Define all arithmetic below as uint32 arithmetic and:

```text
P = (length - 1) & 0xfffff000
```

| Selector | Jump-table target | OEM offset (`w9`) | Model offset (`w8`) |
|---:|---:|---:|---:|
| 1 | `0x9b9c4` | `P \| 0xc8` | `P \| 0xcc` |
| 2 | `0x9ba08` | `P - 0x2e58` | `P - 0x2e54` |
| 3 | `0x9b9dc` | `P - 0x1e58` | `P - 0x1e54` |
| 4 | `0x9ba18` | `P - 0x3e58` | `P - 0x3e54` |
| 5 | `0x9b9ec` | `P - 0xf38` | `P - 0xf34` |
| default | `0x9b9fc` | no derived load | no derived load |

The type-1 operations are OR, not addition. The negative constants in types 2–4 are materialized as 32-bit values and added, while type 5 uses direct 32-bit subtraction. All wrap identically to the C model's `uint32_t` operations.

### 1.3 Read order, comparison, and returns

Every non-default switch arm converges on:

```text
0x9ba2c  ldr   w21, [x20, w9, uxtw]  ; OEM, first
0x9ba30  ldr   w20, [x20, w8, uxtw]  ; model, second
0x9ba34  mov   w8, #0x8550
0x9ba38  cmp   w21, #0x29
0x9ba3c  ccmp  w20, w8, #0, eq
0x9ba40  b.eq  0x9bab8
```

The `uxtw` addressing mode zero-extends each wrapped 32-bit index before the 64-bit base addition. Both loads occur before the comparison; an incorrect OEM value does not suppress the model load. A fault on the first load naturally prevents the second from executing.

Return behavior is:

- bad ELF magic: `w0 = 0`;
- default selector: set local diagnostic values to `-1`, perform no derived loads, and return `w0 = 0`;
- either loaded value different: return `w0 = 0`;
- OEM `0x29` **and** model `0x8550`: return `w0 = 1` at `0x9bb0c`.

When diagnostic paths are enabled, the mismatch calls print the loaded values and `length - 1`. They do not add another attacker-buffer access or alter the boolean result.

### 1.4 Stores and write-primitive assessment

A complete operand scan of `0x9b904`–`0x9bb14` found direct stores only in the prologue:

```text
0x9b908  stp x30, x21, [sp, #0x20]
0x9b90c  stp x20, x19, [sp, #0x30]
```

The guard thunk writes fixed stack slot `sp + 0x18`; the copy helper writes the fixed local destination `sp + 8` and its own stack frame. The epilogue restores registers and returns through `0xaca2c`.

There is no store to `[x20, ...]`, no store indexed by either derived offset, and no store to the partition selector, authorization flags, unlock state, or a flash partition. Diagnostic/logging callees may have ordinary logging side effects, but they receive static format strings and scalar values, not an attacker-selected destination. Their internal implementation was outside the memory-primitive audit boundary.

Consequently:

- the 16-byte copy is a fixed-destination stack write, not an arbitrary write;
- the two attacker-indexed operations are reads only;
- even memory values that make the helper return 1 only pass this precheck;
- the caller still reaches the later authorization logic documented in `FASTBOOT_PREAUTH_SURFACE.md`.

This establishes neither a flash-write primitive nor an unlock/authorization bypass.

## 2. Recognized partitions and exact invalid-read conditions

### 2.1 Caller selector mapping

Instruction tracing through `0x9e938`–`0x9eb00` gives the following mapping for all 16 recognized names:

| Type | Partition names | First declared length with both derived loads in bounds |
|---:|---|---:|
| 1 | `abl`, `uefi`, `multiimgoem`, `imagefv`, `aop_config`, `devcfg` | `0xd0` |
| 2 | `tz` | `0x3001` |
| 3 | `featenabler`, `cpucp`, `shrm` | `0x2001` |
| 4 | `aop`, `qupfw` | `0x4001` |
| 5 | `xbl_config`, `uefisecapp`, `keymaster`, `storsec` | `0x1001` |

The threshold column concerns only the derived loads. The real function additionally requires at least 16 bytes and matching ELF magic to reach these loads.

### 2.2 Prologue condition

For every selector, including the default:

- **length `0` through `15`:** the 16-byte copy reads beyond the declared input before the ELF gate.
- **length at least 16:** the copy is within the declared input; a bad ELF prefix returns zero without derived reads.

The separate `download:` handler rejects a zero download size. Length zero is retained in the harness for complete uint32 arithmetic coverage, but this audit does not claim that a normal zero-size `download:` command reaches `flash:`.

### 2.3 Type 1: end-of-buffer windows

For `length > 0`, compute `P` as above. After valid ELF magic:

- if `length < P + 0xcc`, the OEM 4-byte read is out of bounds;
- if `P + 0xcc <= length < P + 0xd0`, the OEM read is in bounds but the model read is out of bounds;
- if `length >= P + 0xd0` while `P` remains `(length - 1) & 0xfffff000`, both reads are in bounds.

Because `P` changes at each page transition, the invalid window recurs at lengths `P + 1` through `P + 0xcf`. Length zero is a special wrapped case: `P = 0xfffff000`, OEM `= 0xfffff0c8`, model `= 0xfffff0cc`, and both are outside the zero-length input.

At the first page this gives exact boundaries:

| Length | First invalid access |
|---:|---|
| `0x00000001`–`0x000000cb` | OEM (the model offset is also outside the declared input) |
| `0x000000cc`–`0x000000cf` | model |
| `0x000000d0`–`0x00001000` | none in the derived loads |
| `0x00001001`–`0x000010cb` | OEM at the next page |
| `0x000010cc`–`0x000010cf` | model at the next page |
| `0x000010d0`–`0x00002000` | none in the derived loads |

The full-function prologue takes precedence for lengths below 16.

### 2.4 Types 2–5: 32-bit-underflow windows

For these arms, the offsets either underflow to indices near 4 GiB or both reads are comfortably inside the declared input. There is no intermediate model-only boundary:

| Type | Both derived offsets out of bounds (OEM load is first) | Both derived loads in bounds |
|---:|---|---|
| 2 | `length <= 0x3000` | `length >= 0x3001` |
| 3 | `length <= 0x2000` | `length >= 0x2001` |
| 4 | `length <= 0x4000` | `length >= 0x4001` |
| 5 | `length <= 0x1000` | `length >= 0x1001` |

For example, type 2 at `length = 0x3000` has `P = 0x2000`, OEM offset `0xfffff1a8`, and model offset `0xfffff1ac`. At `length = 0x3001`, `P = 0x3000` and the offsets become `0x1a8` and `0x1ac`.

For lengths of at least 16 in these invalid ranges, a recognized partition and matching ELF prefix reach the bad OEM load before authorization. Lengths 1–15 are stopped earlier by the prologue read; length zero is again a helper-boundary case rather than a claimed normal-download path.

### 2.5 Invalid read versus observed DoS

The instructions establish reads beyond the attacker-declared image length. They do not establish the ABL's exact allocation extent, address mappings, or exception outcome for every such read:

- an access to an unmapped or protected address can cause a pre-authorization data abort, reset, or hang, giving a denial-of-service condition;
- an address that remains mapped can return stale or unrelated data and continue to the comparison;
- on a logging-enabled mismatch path, the diagnostic call receives both loaded 32-bit values with a static format string. If those firmware diagnostics are attacker-visible, this could disclose the two read values; no fastboot-response or other exfiltration channel was established by this audit;
- if two such readable locations happen to contain `0x29` and `0x8550`, the helper can return 1 despite the short declared image; that return alone does not alter the caller's later authorization flow.

No physical-device experiment was performed, so this report does not claim a measured device crash, a reliable precheck bypass, or a demonstrated information-disclosure channel.

## 3. Locked-device static reachability and authorization gates

### 3.1 Direct caller and argument forwarding

A complete four-byte-aligned raw scan for `BL 0x9b904` found one direct call, at `0x9eb20` in the `flash:` handler. This scan does not exhaustively exclude every possible indirect invocation; the reachability conclusion below uses only this proven direct path.

The handler captures its incoming buffer and length without narrowing or replacing them before the call:

```text
0x9e82c  mov  w21, w2       ; incoming 32-bit length
0x9e830  mov  x20, x1       ; incoming buffer
...
0x9eb18  mov  x0, x20
0x9eb1c  mov  w1, w21
0x9eb20  bl   0x9b904
```

The two recognized-name tables determine whether this call site is reached. Exhausting the second table without a match branches directly to `0x9ebe0`, skipping the precheck. Thus the proven precheck surface is the 16 recognized names in section 2.1, not arbitrary flash partition names.

### 3.2 Secure gate and bypass byte

Immediately before the call:

```text
0x9eb00  bl    0x137d0
0x9eb08  tst   w0, #0xff
0x9eb0c  ldrb  w8, [x8, #0xee0]  ; global 0x2cbee0
0x9eb10  b.eq  0x9eb94           ; secure == 0: skip precheck
0x9eb14  cbnz  w8, 0x9eb94       ; bypass != 0: skip precheck
0x9eb18  mov   x0, x20
0x9eb1c  mov   w1, w21
0x9eb20  bl    0x9b904
```

The independent `getvar secure` path calls the same `0x137d0` at `0x9d07c`. Its `csel` at `0x9d090` selects static string `"yes"` at `0xe67ff` for a nonzero low byte and `"no"` at `0xef9ab` for zero. Therefore the precheck call is specifically on the **`secure=yes` side** of this gate, provided byte `0x2cbee0` is zero.

As established in the read-only cross-reference `FASTBOOT_PREAUTH_SURFACE.md`, `0x137d0` returns a Verified Boot/secure-state byte. It is distinct from the cached Android unlock byte returned by `0x18830` and from ASUS authorization flags A/B returned by `0x1ae10`/`0x1ae60`. Thus `secure=yes` is a necessary condition on this proven path, not a standalone definition of the Android lock state. The locked reachability conclusion below is scoped to the ordinary locked/no-authorization configuration whose flags-A/B-clear path reaches the explicit flashing refusal.

The raw image initializes `0x2cbee0` to zero. A constant-propagating `ADRP`/`ADD` scan over raw code range `0`–`0x121000`, including nearby-base forms rather than only direct `ADRP` offsets, found exactly these statically formed accesses to the two gate globals:

| Address | Access | Meaning |
|---:|---|---|
| `0x9b99c` | `ldr w8, [x8, #0xeec]` | read partition selector `0x2cbeec` |
| `0x9e978` | `str w8, [x23, #0xeec]` | write selector 1 |
| `0x9e9cc` | `str w8, [x23, #0xeec]` | write selector 5 |
| `0x9ea68` | `str w8, [x23, #0xeec]` | write selector 3 |
| `0x9eac8` | `str w8, [x23, #0xeec]` | write selector 4 |
| `0x9eafc` | `str w8, [x23, #0xeec]` | shared selector-5/2 write |
| `0x9eb0c` | `ldrb w8, [x8, #0xee0]` | read bypass byte `0x2cbee0` |
| `0xa4a10` | `strb w9, [x8, #0xee0]` | write bypass byte 1 |

No little-endian qword pointer to either global occurs in the raw image. This is a complete inventory for the scanner's statically formed code addresses, not a mathematical exclusion of every theoretical runtime pointer construction.

The only identified bypass-byte write is authorization-gated:

```text
0xa49fc  bl    0x1ae10
0xa4a00  tst   w0, #0xff
0xa4a04  b.eq  0xa4a24
0xa4a0c  mov   w9, #1
0xa4a10  strb  w9, [x8, #0xee0]
...
0xa4a30  adrp/add x0, ..., #0x2af  ; 0xf42af
0xa4a38  b     0xac0cc             ; refusal path
```

The string at `0xf42af` is `CmdDisableCheckfw not allowed in Lock State`. The zero-`0x1ae10` branch refuses before the write; only its nonzero branch stores 1. In the wider handler analysis `0x1ae10` is authorization flag A, not the cached Android unlock byte. This proves the authorization gate on the observed setter rather than merely assuming that the bypass is unavailable in the locked/no-authorization state.

Accordingly, **static pre-authorization reachability is established for a fresh/default secure-retail locked/no-authorization configuration**: `0x137d0` has a nonzero low byte (`secure=yes`), the initial bypass byte remains zero, authorization flags A/B are clear, and one of the 16 recognized partitions reaches this direct handler with the forwarded buffer and length. The later flags-A/B-clear path reaches the explicit flashing refusal, proving that the invalid reads precede that rejection. If an authorized nonzero-flag-A path has already set the bypass byte, the precheck is skipped instead. No claim is made for every possible security configuration or for a device already in that altered state.

### 3.3 Precheck success is not authorization

At `0x9eb24`–`0x9eb28`, precheck return zero enters the failure response at `0x9eb2c`; nonzero continues at `0x9ebe0`. It does not directly flash, unlock, or alter a security-state variable. Additional control flow remains, including calls to `0x137d0` at `0x9ebfc`, authorization flag A (`0x1ae10`) at `0x9ec08`, and authorization flag B (`0x1ae60`) at `0x9ec14`. On the path through those checks, secure nonzero followed by both flags clear branches at `0x9ec1c` to `0x9f0d4`, whose format string is `Flashing of %s is not allowed in %a state`.

Other partition-dependent branches in the caller remain outside this helper-focused proof. The supported statement is that the helper's boolean result does not itself override these later gates or write authorization state—not that every conceivable caller path was reverse engineered.

## 4. Host model and explicit deviations

Files:

- `work/firmware_precheck_disasm.py`
- `work/firmware_precheck_disasm.txt`
- `work/firmware_precheck_harness.c`
- `work/firmware_precheck_run.py`
- `work/firmware_precheck_results.json`
- `work/firmware_precheck_results.txt`
- `work/firmware_precheck_oracle.py`
- `work/firmware_precheck_oracle.txt`

The model preserves the instruction-level details relevant to memory safety: 16-byte copy, four-byte ELF gate, uint32 wrapping, all five switch arms, default behavior, zero-extended address addition, OEM/model load order, comparison constants, and 0/1 return values.

Intentional host-only differences are:

1. **Explicit selector:** the C function accepts `partition_type` as an argument instead of reading global `0x2cbeec`.
2. **Derived-only test mode:** `derived` assumes the prologue copy and ELF gate succeeded so post-gate loads can be isolated. The firmware has no such entry mode; `full` is the faithful high-level path.
3. **No firmware diagnostics/guard emulation:** logging and stack-guard checks are omitted unless they affect the modeled reads or boolean return.
4. **Copy implementation:** the host uses `memcpy` between non-overlapping stack/mmapped objects; the firmware helper reaches a memmove-like copy tail. This is equivalent for the modeled non-overlapping objects.
5. **Exact-sized logical input:** the harness treats exactly `length` bytes as addressable. The real download allocation may be larger, so host ASan proves the declared-bound violation, not the ABL mapping result.
6. **Guarded address range:** the harness reserves 4 GiB of virtual address space as `PROT_NONE`, commits only pages containing the small test input, and poisons the partial-page tail under ASan. This prevents wrapped indices from landing in unrelated valid host memory. It is not a 4 GiB physical allocation; the final suite commits at most 32 KiB per case.
7. **Length zero:** one host page is committed for setup and then the logical tail is poisoned; zero logical bytes remain valid. This avoids host-specific `malloc(0)` behavior.
8. **Sanitizer termination:** ASan stops the case at the first detected invalid read. The firmware could instead fault differently or continue if the address is mapped.
9. **Seeding:** matching IDs are written only when both locations are inside the declared input. Setup never performs an out-of-bounds write to prepare a success case.

## 5. Sanitizer environment

Final results were produced with:

- host: macOS 26.6.2, arm64;
- Xcode 26.0.1 (`17A400`), Apple clang 17.0.0 (`clang-1700.3.19.1`);
- iOS Simulator SDK 26.0;
- booted iPhone 16 Pro simulator, UDID `2CCF4CFF-9B2C-43C4-ABEF-CB9F34014CCB`, iOS 18.3.1 (`22D8075`);
- target of the host executable: arm64 iOS Simulator, minimum version 16.0;
- sanitizers: `-fsanitize=address,undefined -fno-sanitize-recover=all`;
- optimization/debug flags: `-O1 -g -fno-omit-frame-pointer`;
- `ASAN_OPTIONS=detect_leaks=0:halt_on_error=1:symbolize=0`;
- `UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1`.

Native Apple Clang 17 and MacPorts Clang 18 ASan attempts deadlocked before `main`; an x86_64 attempt under Rosetta exited with `SIGILL`, and the installed Docker backend did not respond. The host-only iOS Simulator runtime avoided those host failures. These are host sanitizer-runtime limitations, not firmware results.

The JSON records the compile command, run prefix, clang version, sanitizer options, source/binary SHA-256 values, summary, and every case. The TXT transcript additionally contains every argument vector, expected/actual outcome, exit status, derived offsets, stdout, and complete sanitizer stderr.

## 6. Final coverage and results

**Final matrix: 169 cases, 169 passed, 0 failed.** Each case ran in a fresh subprocess with a 20-second timeout. “Passed” means the observed host outcome matched the independent instruction-derived prediction; it does not mean the invalid accesses are safe.

| Outcome | Cases |
|---|---:|
| ASan, 16-byte prologue read | 6 |
| ASan, 4-byte derived OEM read | 93 |
| ASan, 4-byte derived model read | 9 |
| ordinary return 1 | 44 |
| ordinary return 0 | 17 |
| **Total** | **169** |

Representative exact case outcomes (all offsets are hexadecimal):

| Case | Derived offsets (OEM/model) | Exit | Observed host outcome |
|---|---|---:|---|
| `full_t1_l00000000_elf_zero` | `fffff0c8 / fffff0cc` | 134 | ASan `use-after-poison`, prologue `READ of size 16`; derived reads not executed |
| `full_t1_l00000001_elf_zero` | `c8 / cc` | 134 | ASan `use-after-poison`, prologue `READ of size 16`; derived reads not executed |
| `full_t1_l00000010_elf_zero` | `c8 / cc` | 134 | ASan `use-after-poison`, OEM `READ of size 4` |
| `full_t1_l000000cc_elf_match` | `c8 / cc` | 134 | OEM read completed; ASan `use-after-poison`, model `READ of size 4` |
| `full_t1_l000000d0_elf_match` | `c8 / cc` | 0 | `RESULT return=1 oem=0x00000029 model=0x00008550` |
| `full_t1_l000000d0_elf_zero` | `c8 / cc` | 0 | Both reads in bounds; `RESULT return=0 oem=0x00000000 model=0x00000000` |
| `derived_t2_l00003000_elf_match` | `fffff1a8 / fffff1ac` | 134 | ASan `BUS`, OEM 4-byte read in the guard mapping |
| `derived_t2_l00003001_elf_match` | `1a8 / 1ac` | 0 | `RESULT return=1 oem=0x00000029 model=0x00008550` |
| `derived_t0_l00000000_elf_match` | none (default) | 0 | `RESULT return=0 reason=partition-default`; no derived read |

The 108 sanitizer cases comprise 36 partial-page `use-after-poison` reports and 72 `PROT_NONE` guard-mapping `BUS` reports. These host signal categories are not predictions of the target's exception type; the instruction-derived stage and access size are the relevant comparisons.

Additional accounting:

- 29 full-function cases and 140 derived-only cases;
- 108 total ASan reports;
- zero UBSan diagnostics;
- 10 safe, fully in-bounds mismatch controls (five full and five derived-only), each returning zero after both loads;
- bad-ELF and default-selector controls returning zero without derived reads;
- type-1 partial-read boundaries at `c7/c8/c9/cb/cc/cd/cf/d0/d1` and corresponding second-page boundaries;
- first-invalid/first-valid thresholds for every negative-offset arm;
- safe success controls for all five types;
- maximum declared test length `0x4001` (16,385 bytes), with at most 32 KiB committed by the guard mapping.

A separate no-allocation oracle compared the closed-form ranges in section 2 with independently calculated raw uint32 offsets and bounds for every length from 0 through `0x5000` for all five types (102,405 combinations); all matched. The script and zero-mismatch JSON output are `work/firmware_precheck_oracle.py` and `work/firmware_precheck_oracle.txt`.

This is a boundary suite, not exhaustive execution of all 2^32 lengths. The general inequalities in section 2 supply the full uint32 arithmetic argument; the dynamic suite tests representative and exact transition points without large committed allocations.

## 7. Reproduction

Regenerate the raw instruction evidence (requires Python Capstone):

```sh
python3 work/firmware_precheck_disasm.py > work/firmware_precheck_disasm.txt
python3 work/firmware_precheck_oracle.py
```

With a booted iOS Simulator:

```sh
FIRMWARE_PRECHECK_SIMULATOR_UDID=<booted-UDID> \
  python3 work/firmware_precheck_run.py
```

Without that variable the runner attempts native macOS ASan/UBSan, which is subject to the installed-runtime deadlock noted above. The runner rebuilds `work/firmware_precheck_harness` and rewrites both result files. Compiled binaries and dSYM directories are disposable and need not be committed.

## Conclusion

The real `0x9b904` helper has a length-blind 16-byte prologue copy and length-derived, unchecked 32-bit read offsets on every recognized firmware selector. The direct caller and authorization gates establish static pre-authorization reachability in a fresh/default secure-retail locked/no-authorization configuration for the 16 recognized partitions. The exact invalid ranges and partition-name mappings are established, and the host model matches the relevant instructions with all 169 final boundary/control cases passing. The supported security conclusion is a pre-authorization invalid-read and potential DoS surface—not an arbitrary write, flash-write, or unlock primitive. Actual target fault behavior remains conditional on the download allocation and memory mapping and was not device-tested.
