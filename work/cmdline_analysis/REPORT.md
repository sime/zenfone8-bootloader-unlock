# ZF10 .52 ABL: fastboot ASCII-to-UTF-16 conversion audit

## Scope and target

This report audits target helper `0x25d8`, its conversion thunk, the requested
fastboot handlers, and related callers that change the exploitability result.
It uses raw PE bytes, Capstone disassembly, an instruction-faithful C model, and
Unicorn host emulation. PE RVA equals file offset in this analysis; ImageBase is
zero. No decompiler, Hopper output, physical-device command, firmware write, or
modified target image was used.

- Target: `work/raw/zf10_52_linuxloader.efi`
- Required and observed SHA-256:
  `c6367be5b3647094b66e25a8cd95e6c53f07a1a3f2fa2d6f04a42a910c90930b`
- Raw evidence: `generated/static_disassembly.txt`
- Machine-readable static results: `results/static_results.json`
- Static checks: 132 exact instruction assertions plus whole-image direct-call
  inventories and bounded global-access scans

## Conclusions

1. **`0x25d8` is unbounded.** For `n` consecutive non-NUL source bytes, its loop
   writes exactly `2*n+2` destination bytes: n little-endian two-byte characters
   followed by a two-byte NUL. It receives no destination capacity and performs
   no destination-length check.
2. **The fastboot dispatcher truncates the complete command to 64 bytes.** The
   handler argument begins after the matched command prefix. Consequently, the
   requested shared CRC/hash body, `oem update-cmdline_`, both PMIC handlers, and
   `oem force-dtid_` cannot reach their saved canary or saved LR slots through an
   ordinary dispatch-window suffix. This is a reachability result for these
   paths, not a claim that the generic helper is safe.
3. **The related `oem asus-lock` caller is a material exception.** Entry 27 can
   supply 51 suffix bytes. Its conversion first touches the canary at n=36, the
   saved LR at n=40, fully overwrites the saved LR at n=44, and at n=51 writes
   through offset `sp+0xa7`, eight bytes beyond its `0xa0`-byte local frame.
   This conversion occurs before the handler's subsequent state/authorization
   and argument-processing paths.
4. **Saved-slot corruption, actual PC control, and a target crash are distinct.**
   Every requested handler and `asus-lock` checks its saved canary before
   restoring saved LR. Once conversion reaches the canary, the UTF-16 output
   cannot preserve the guard value. The normal epilogue branches to `0x119c`
   before the saved-LR load. `0x119c` deliberately enters a nonzero-local loop
   at `0x11f0`; the post-loop LR restoration is not reached by that control flow.
5. **No controlled RET, target-device crash, unlock, or corruption-driven
   persistence operation is demonstrated.** The synthetic full-LR values establish
   byte-level encoding constraints only. The ASan finding is in an exact-size host
   allocation that models a stack frame; it is not a target crash report. Later
   intentional `asus-lock` management setters are separate and clear state on
   selected branches; they do not turn this corruption into an unlock.

## 1. Dispatcher reachability and maximum suffixes

The protocol callback at `0x9e7a8` loads the upstream `{length, buffer}` pair
with `LDP x0, x1, [x19]` at `0x9e7e8` and calls dispatcher `0x9c278` at
`0x9e7ec`. The protocol receive allocation is not being equated with the
subsequent logical command limit.

Within the dispatcher:

- `0x9c2a8`: compare supplied length with `0x40`.
- `0x9c2a8..0x9c2b0`: select `min(length, 0x40)` with unsigned `CSEL ... LO`.
- `0x9c2b8`: write a NUL at the selected length.
- `0x9c5bc`: load the matched prefix length from the table record.
- `0x9c5dc`: compute `x0 = input + matched_prefix_length`.
- `0x9c5e4`: invoke the handler with that suffix pointer.

Thus the bound covers the **whole command including its prefix**, not just the
handler argument. An embedded NUL can shorten the conversion further. The
worst case below therefore uses 64 non-NUL command bytes and no embedded NUL.

| Table entry | Handler | Prefix bytes | Maximum suffix n |
|---|---:|---:|---:|
| 70 `oem crc32_` | `0xa7b00` | 10 | 54 |
| 71 `oem hash_` | `0xa7b00` | 9 | 55 |
| 76 `oem update-cmdline_` | `0xa818c` | 19 | 45 |
| 79 `oem get-pmic-reg_` | `0xa8604` | 17 | 47 |
| 80 `oem write-pmic-reg_` | `0xa8804` | 19 | 45 |
| 87 `oem force-dtid_` | `0xa8ccc` | 15 | 49 |
| 27 `oem asus-lock` | `0xa45cc` | 13 | 51 |

Entries 70 and 71 resolve to exactly the same handler and conversion site.
They are treated as one body; no generic CRC/hash discriminator or generic hash
semantics were investigated.

## 2. Conversion, guard, and epilogue semantics

### 2.1 Actual conversion loop

After the helper's `0x269c` zeroes index x8:

```text
0x26a0  ldrb  w9, [x20, x8]
0x26a4  cbz   w9, 0x26b4
0x26a8  strh  w9, [x19, x8, lsl #1]
0x26ac  add   x8, x8, #1
0x26b0  b     0x26a0
0x26b4  strh  wzr, [x19, x8, lsl #1]
```

x20 is the source and x19 is the destination. Each non-NUL source byte becomes
`[source_byte, 00]` in memory. The final terminator is `[00,00]`. The loop does
not test a destination bound.

The thunk at `0xac66c` restores `x0=x19` and tail-branches to `0x25d8` at
`0xac670`. It is not a second conversion routine. `0xac660` is instead a
prologue/guard thunk used by entry 76 and other functions.

### 2.2 Guard value and stack-failure behavior

The file-backed bytes at `0x121000` are `c0 c0 c0 c0 00 00 00 00`, interpreted
as guard value `0x00000000c0c0c0c0`. At `0xe05dc..0xe05e4`, the indexed store
loads this same constant into x9 and writes it to `0x121000`; these instructions
do not randomize it. The bounded straight-line scan resolved this one direct
store, not a proof against every imaginable indirect writer.

The guard compare thunk at `0xabf88` loads the current global guard, compares it
with the saved stack copy, and returns flags to the caller. On mismatch each
modeled handler calls `0x119c` **before** its saved-LR restore.

`0x119c` stores a local value of one at `0x11a4`. Diagnostic branches converge
on `0x11f0`, which reloads that local and branches back while it is nonzero.
`0x11f8`, which would restore LR after the loop, is therefore not reached by the
normal failure control flow. The Unicorn test observes three passes of this
loop and stops deliberately; it does not assert what a physical device does.

### 2.3 Why canary and saved-LR overwrite cannot be combined on the normal return

At the exact pair-aligned first-touch threshold, the UTF-16 terminator changes
the first two bytes of a slot. At n=36 for `asus-lock`, for example, the guard
changes from `0x00000000c0c0c0c0` to `0x00000000c0c00000`. Later characters
change more of it.

More generally, reaching all four original `c0` bytes requires conversion pairs
whose bytes are `[c0,00]`, which cannot reproduce adjacent `[c0,c0]` byte pairs
in the guard. Earlier partial contact also differs from the original. A source
NUL merely terminates conversion and cannot repair previous writes. Therefore
any sequential conversion that touches this canary leaves a mismatch.

For an eight-byte saved LR aligned to conversion pairs, full replacement uses
four source characters c0..c3 and produces:

```text
[c0,00,c1,00,c2,00,c3,00]  (little-endian bytes)
```

Bytes 1, 3, 5, and 7 are forced zero. The other four bytes are non-NUL source
bytes. In the deterministic `asus-lock` n=44 test, the actual saved value is
`0x002c007500640053` (bytes `53 00 64 00 75 00 2c 00`). This is only a memory
value: that same n=44 conversion corrupts the canary, so the normal epilogue
does not load the LR slot.

## 3. Exact stack layouts and thresholds

Offsets below use each handler's SP after its local allocation. `C=n` is the
smallest suffix length that changes any canary byte; `LR=n` is the equivalent
for saved x30. `LR full=n` means all eight saved-LR bytes came from input
characters. Threshold contact at the aligned boundary is often caused by the
UTF-16 terminator, not by an input character.

| Body | Frame | Destination | Canary | Saved LR (x30) | Maximum n | C=n | LR=n | LR full=n |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| shared CRC/hash | `0xf0` | `sp+0x48` | `sp+0xd8` | `sp+0xe0` | 54 / 55 | 72 | 76 | 80 |
| update-cmdline | `0xf0` | `sp+8` | `sp+0xc8` | `sp+0xd0` | 45 | 96 | 100 | 104 |
| get-PMIC | `0x110` | `sp+8` | `sp+0xd8` | `sp+0xf0` | 47 | 104 | 116 | 120 |
| write-PMIC | `0x110` | `sp+8` | `sp+0xd8` | `sp+0xe8` | 45 | 104 | 112 | 116 |
| force-DTID | `0xf0` | `sp+8` | `sp+0xc8` | `sp+0xd0` | 49 | 96 | 100 | 104 |
| asus-lock | `0xa0` | `sp+0x40` | `sp+0x88` | `sp+0x90` | 51 | 36 | 40 | 44 |

Other saved slots, including their first-touch thresholds, are:

| Body | Saved slots and first-touch n |
|---|---|
| shared CRC/hash | x19 at `sp+0xe8`, n=80 |
| update-cmdline / force-DTID | x20 at `sp+0xe0`, n=108; x19 at `sp+0xe8`, n=112 |
| get-PMIC | x29 at `sp+0xe0`, n=108; x21 at `sp+0xf8`, n=120; x20 at `sp+0x100`, n=124; x19 at `sp+0x108`, n=128 |
| write-PMIC | x29 at `sp+0xe0`, n=108; x22 at `sp+0xf0`, n=116; x21 at `sp+0xf8`, n=120; x20 at `sp+0x100`, n=124; x19 at `sp+0x108`, n=128 |
| asus-lock | x19 at `sp+0x98`, n=44; fully replaced at n=48 |

Canary-check call sites and subsequent restore order are:

- shared CRC/hash: `0xa7c04` then `LDP x30,x19` at `0xa7c0c`;
- update-cmdline: `0xa8570` then saved-register loads at `0xa8578..0xa857c`;
- get-PMIC: `0xa87e0` then loads at `0xa87e8..0xa87f0`;
- write-PMIC: `0xa89f0` then loads at `0xa89f8..0xa8a00`;
- force-DTID: `0xa8e90` then loads at `0xa8e98..0xa8e9c`;
- asus-lock: `0xa47d0` then `LDP x30,x19` at `0xa47d8`.

The epilogue thunks are `0xac704` for `0xf0` frames, `0xac924` for `0x110`
frames, and `0xac53c` for the `0xa0` frame. Each adjusts SP and returns only
after the successful guard path.

## 4. Conversion precedes parsing and gates

These calls are not protected by performing parsing or state checks first:

- **Shared CRC/hash:** conversion at `0xa7b50` precedes the subsequent call at
  `0xa7b58` and all later body logic; its semantics were not investigated.
  Both table entries use this same conversion call.
- **Update-cmdline:** prologue `0xac660` at `0xa81a0` and direct conversion at
  `0xa81a8` precede the option/parser sequence beginning at `0xa81ac` and
  `0xa81f4` onward.
- **Get-PMIC:** direct conversion at `0xa8620` precedes parse helpers at
  `0xa8624/0xa862c` and provider checks at `0xa8634`, `0xa8640`, and `0xa864c`.
  The PMIC worker call is later at `0xa86c0`.
- **Write-PMIC:** direct conversion at `0xa8828` precedes three parse calls at
  `0xa882c`, `0xa8834`, and `0xa883c`, then provider checks at `0xa8844`,
  `0xa8850`, and `0xa885c`.
- **Force-DTID:** direct conversion at `0xa8ce0` precedes checks at `0xa8ce4`,
  `0xa8cf0`, and `0xa8cfc`, the denied helper at `0xa8d08`, and numeric parsing
  at `0xa8d58`.
- **Asus-lock:** direct conversion at `0xa4600` precedes the state, argument,
  authorization, and lock-related helper paths beginning at `0xa4604`.

Accordingly, post-conversion gates cannot retroactively prevent writes already
made by the helper. They also cannot be used to claim that an unlock occurred.

### Force-DTID denied path `0x2d9a0`

The denied helper is not a DTID persistence or unlock routine. It initializes
its local numeric value to zero twice at `0x2d9b4..0x2d9bc`. At
`0x2dd58..0x2dd74`, it supplies that zero and format string
`" androidboot.pre-ftm=%d "` (`0xf6bac`) to the formatting call with a `0x40`
bound and RAM destination `0x2b4119`. Its normal return value is the local zero;
its direct calls do not include either cached-unlock setter. This establishes
RAM command-line formatting only, not an unlock-state or persistent-DTID effect.

## 5. Maximum-input measurements

The real conversion loop was emulated for both maximum shared-body prefixes and
each other maximum. `output end` is exclusive and relative to the modeled SP.

| Body | Maximum n | Output bytes | Output end | Canary touched? | Saved LR touched? |
|---|---:|---:|---:|---|---|
| CRC32 | 54 | 110 | `sp+0xb6` | no | no |
| hash | 55 | 112 | `sp+0xb8` | no | no |
| update-cmdline | 45 | 92 | `sp+0x64` | no | no |
| get-PMIC | 47 | 96 | `sp+0x68` | no | no |
| write-PMIC | 45 | 92 | `sp+0x64` | no | no |
| force-DTID | 49 | 100 | `sp+0x6c` | no | no |
| asus-lock | 51 | 104 | `sp+0xa8` | yes | yes; fully replaced by n=44 |

For the six named-body maximum cases (counting CRC/hash separately), both the C
model and Unicorn leave the guard and initial saved-LR sentinel unchanged. For
`asus-lock` n=51, the actual emulated writes alter the guard and saved LR and
continue beyond the local frame.

The static instruction deltas make the same negative result for the named
handlers: every maximum is strictly below its first-canary threshold. Synthetic
longer inputs are retained in the tests to validate threshold arithmetic, but
are explicitly labeled synthetic and are not dispatcher-reachability claims.

## 6. Other callers and bounded negative results

The complete aligned scan found 14 direct `BL 0x25d8` sites plus tail branch
`0xac670`. Five call sites enter that tail through `0xac66c`. The table below
summarizes the additional reachable/bounded paths relevant to exploitability.
First-canary n is calculated from the raw stack layout in the same way as above.

| Conversion site | Path | First-canary n | Proven source bound / result |
|---|---|---:|---|
| `0x9e93c` | `flash:` via tail thunk | 72 | local source length <72 and dispatch suffix <=58 |
| `0xa14ac` | downloaded-bundle metadata name | 252 | NUL required among first 72 bytes; maximum n=71 |
| `0xa1a98` | `erase` | 328 | local source length <72 and dispatch suffix <=58 |
| `0x9bc88` | `set_active` via tail thunk | 76 | dispatch suffix <=54 plus shorter local checks |
| `0x9bcc0` | `set_active` via tail thunk | 80 | dispatch suffix <=54 plus shorter local checks |
| `0xa33f4` | `getvar:` derived name | 72 | source length <72 and dispatch suffix <=57 |
| `0xa37f4` | `oem crc32check_` via tail thunk | 72 | dispatch suffix <=49 |
| `0xa4600` | `oem asus-lock` | 36 | **reachable; maximum n=51** |
| `0xa4ce8` | `oem partition`, source at suffix+1 | 72 | at most 50 source bytes |
| `0xab388` | generic helper in `0xab33c` | 72 | two direct callers in `asusfwck` pass fixed `asusfwck_a/b`, length 10 |
| `0xab788` | generic CRC helper in `0xab764` | 72 | four `asusfwck` callers use formatted strings bounded to at most 29 characters |
| `0x828fc` | non-table storage string helper | 72 | explicit unsigned source check admits only length <72 |
| `0x833a8` | second non-table storage helper | 84 | equivalent check admits only length <72 |
| `0x53880` | storage helper in `0x53540` | 256 | no conversion-length guard at this site; fastboot reachability not established |

The `getvar:` call at `0xa3268` is prologue thunk `0xac660`, not another
conversion. Direct callers of `0xab33c` and `0xab764` are restricted to the six
listed `asusfwck` sites in the raw scan. The 16 direct callers of `0x53540` are
recorded in `static_results.json`; the analysis did not establish a direct
fastboot-table-handler route to that helper. Its lack of a local conversion
bound remains a **coverage limit**, not a classification of safety.

Metadata/storage negative results apply only to the inspected bounds and paths.
They do not rule out unmodeled indirect callers, malformed non-fastboot inflows,
or independent defects in other helpers.

## 7. Host and Unicorn validation

### C model

`host_model.c` uses explicit byte stores to reproduce each little-endian STRH
without host alignment/endian undefined behavior. A generated header comes from
the same layout constants used by static analysis and Unicorn.

- UBSan completed all 66 matrix cases without diagnostics.
- ASan+UBSan completed the same padded-observation matrix without diagnostics.
- Exact-allocation runs passed both shared maxima, every other named-handler
  maximum, and `asus-lock` n=0, 35, 36, 40, 44, and 47.
- Exact-allocation `asus-lock` n=51 produced the expected ASan
  `heap-buffer-overflow`: a one-byte write exactly after the modeled 160-byte
  region. The allocation models a stack frame; the report does not imply a
  target heap overflow.

The padded matrix permits inspection of synthetic intra-frame changes without
turning them into unrelated host allocator corruption. The epilogue model
checks the guard first and does not perform the saved-LR load on mismatch.

### Unicorn

`unicorn_harness.py` executes target bytes `0x26a0..0x26b7` with x19, x20, and x8
initialized as the real callers require. It validates every STRH address/value
and every resulting frame byte against an independent reference. It ran 66
cases, including every maximum and synthetic canary/LR threshold.

Three integrated `asus-lock` epilogue tests start at `0xa47c8` using the frame
produced by the real conversion loop:

- n=35 leaves the guard intact; execution reaches the saved-LR LDP and stops
  before the tail branch;
- n=36 and n=51 take the mismatch path, execute `0x119c`, and observe the
  intentional `0x11f0` loop without executing the saved-LR restore;
- the post-loop `0x11f8` path is not reached.

At `0x11a8`, only the host-emulation call to `0x18c0` is stubbed to return zero
so selection of the failure loop is deterministic. No authorization or unlock
helper is emulated.

## 8. Cached unlock state versus other state providers

The following are kept separate; they are not aliases:

- secure/VB or other provider returns used as S/A/B gates;
- cached Android unlock state and its mirror;
- ASUS authorization/debug/lock flags.

`0x18830` reads cached unlock byte `0x2b313d`; the raw scan found 26 direct
callers. `0x19070` writes the mirror at `0x190b0` and requests whole-state
persistence through `0x12480` at `0x190bc`. The two direct callers of setter
`0x19070` are `0x18dac` and `0x18e18`; the corresponding critical setter
`0x191e0` is called at `0x18dbc` and `0x18e3c`.

Independent initialization writes at `0x1d530..0x1d54c` set both mirror bytes
to zero or one according to `0x137d0`, then also request state persistence.
These writes are initialization/provider-dependent, not derived from conversion
input.

The conversion destination is a local stack buffer, not cached byte
`0x2b313d`. Neither its corruption nor the denied `0x2d9a0` formatter is an
unlock-state mutation. In particular, this audit does not infer bypassed
authorization, a changed secure/VB state, an Android unlock, or persistence
from the presence of an overwriting helper or an intentional lock command.

## 9. Reproduction

From `work/cmdline_analysis`:

```sh
python3 run_reproduction.py
```

The runner reads only the hashed target, rebuilds host tools under
`results/build/`, performs static assertions, regenerates the shared C layout
header, runs Unicorn, compiles/runs UBSan and ASan+UBSan checks, and expects the
single ASan `asus-lock` n=51 failure. All other checked processes must exit
successfully. The runner also requires both sanitizer matrices to be nonempty,
byte-identical 66-observation logs, so an empty ASan log cannot be mistaken for
a pass. Leak detection is disabled for cross-platform sanitizer reproduction;
address and undefined-behavior checks remain enabled.

The final canonical run completed all 22 steps with the target hash unchanged.
A separate final recheck regenerated the static results, disassembly, and
Unicorn results in a temporary directory and matched the retained files
byte-for-byte. A second raw call-target scan independently reproduced all 16
direct callers of `0x53540`; none of those call sites is a table-handler entry.

On macOS 26.4+, older ASan runtimes can deadlock before `main` while dyld
initializes shadow memory. That behavior was reproduced here with a trivial
smoke program, not mistaken for a model result. The runner builds and inserts
`asan_dyld_shim_macos.c` **only into host sanitizer processes**. It implements
the documented upstream dyld-iterator workaround and never touches target
firmware. A working local or Linux Clang ASan environment needs no target-side
component.

Individual analyses can also be run with:

```sh
python3 static_audit.py
python3 generate_c_layouts.py
clang -std=c11 -O1 -g -Wall -Wextra -Werror -pedantic \
  -fno-omit-frame-pointer -fsanitize=undefined -fno-sanitize-recover=all \
  -Igenerated host_model.c -o results/build/host_model_ubsan
results/build/host_model_ubsan matrix
python3 unicorn_harness.py
```

Use the runner for the ASan commands because it supplies the platform-specific
startup workaround and checks the expected failing case.

## 10. Evidence map and limitations

- `static_audit.py`: target identity, instruction assertions, table identity,
  caller inventories, guard/global accesses, and generated disassembly.
- `common.py` / `generated/model_layouts.h`: shared exact offsets and thresholds.
- `host_model.c`: instruction-faithful byte conversion and ordered epilogue model.
- `unicorn_harness.py`: actual conversion instructions and actual `asus-lock`
  epilogue/failure-path instructions.
- `results/static_results.json`: static facts, direct callers, and all bounds.
- `results/unicorn_results.json`: per-case writes, saved values, and epilogues.
- `results/host_matrix_ubsan.txt` and `host_matrix_asan_ubsan.txt`: 66-case logs.
- `results/host_exact_safe_asan_ubsan.txt`: exact-size successful cases.
- `results/host_asan_expected_asus_lock_51.txt`: expected host-only ASan report.
- `results/reproduction_results.json`: final command/exit-status inventory.

Coverage is deliberately bounded. The whole-image direct-call scan is not a
complete indirect-CFG proof. The non-table `0x53540` converter remains outside
proven fastboot reachability. No physical-device behavior was tested. No claim
is made that a canary mismatch is itself a controlled return, that synthetic
lengths bypass the dispatcher, or that stack corruption proves an unlock.
