# ZF10 `.52` VerifiedBoot provider → keymaster device-state boundary

## Result

The `0x202`/`0x203` implementation in this keymaster TA is a thin, fixed-size storage transport. It does not decode the ABL mirror's unlock, custom-key, or authorization fields. The VerifiedBoot provider's write operation is normally a read/overlay/write sequence involving two TA calls, not a field-specific TA update.

The ABL gives meaning to the resulting bytes elsewhere:

- mirror byte `+0xd` is returned by the unlock-state accessor at ABL RVA `0x18830`;
- the ordinary fastboot unlock path compares that value with `1` and has a state-changing path that sets it to `1`;
- its setters submit the entire `0xec8`-byte mirror through the provider.

Consequently, **an actually persisted `+0xd = 1` mutation that is later reloaded into that mirror would make the reviewed ABL accessor report the unlocked value**. This is a statement about byte interpretation, not a demonstrated unlock method. The reviewed artifacts do not establish an attacker-reachable raw `0x203` route, a durable backend mutation, subsequent mirror reload, or acceptance by every other unlock/flash policy gate.

Most importantly, provider-visible success is not proof of storage success. The TA initially records a lower storage failure as `-8`, but then returns the shared-buffer cleanup result; the outer dispatcher overwrites response `+8` with that return value. Successful cleanup can therefore replace the internal error with zero. A provider allocation-failure path also converges on a zero return. Neither observation proves a write occurred, failed on hardware, or unlocked anything.

## Scope and method

This is static, read-only analysis of the ZF10 `.52` artifacts below. No target code was executed, no device was contacted, and no runtime persistence or unlock test was performed. Analysis used Python, raw ELF/PE parsing, gzip decompression, and Capstone AArch64 disassembly. REA/Ghidra decompilation was not needed for the focused claims.

### Artifacts and provenance

| Artifact | Size | SHA-256 / recovery |
|---|---:|---|
| `work/raw/zf10_52_keymaster.img` | `0x65000` | `11273404d1eee4a9193674ebc79991318bc576e9950a5986887184cf4d4eccc7` |
| `work/raw/zf10_52_uefi.img` | `0x29e000` | `8ddc93ab162be155e4da5a0552d657e729acaae6f7d156c01912a9f02ce64c20` |
| GUID-defined section | file offset `0x49010`, size `0x144192` | gzip payload begins at section `+0x18` |
| Decompressed firmware volume | recovered in memory | SHA-256 `d2a09ac0323e46d161e1a55b07f274d4422daa9b8f366607b4640f9faabaf1f2` |
| Recovered `VerifiedBootDxe` PE | structural size `0xf000` | FV offset `0x8389c`; SHA-256 `916ef3141394e780007aebf850af6789ee6a6bbe43f17e2616d49fdb87e86a95` |
| `work/raw/zf10_52_linuxloader.efi` (ABL) | `0x2d0010` | `c6367be5b3647094b66e25a8cd95e6c53f07a1a3f2fa2d6f04a42a910c90930b` |
| `work/raw/zf10_52_tz.img` (bounded `libcmnlib` trace) | `0x3c1000` | `91e75e027337c265aab31814a7333faa6f30f76181ea8e476bc6dd927cb3884e` |

The recovered PE contains `/QcomPkg/Drivers/VerifiedBootDxe/VerifiedBootDxe/DEBUG/VerifiedBootDxe.dll`. Recovery is reproducible in memory; no extracted binary is required by the evidence generator.

The inherited `d340ded5…e729c5` attribution belongs to `ShmBridgeDxeLA`, not this provider. It is not used here. In particular, addresses below are tied to the recovered `VerifiedBootDxe` hash above, not to that earlier attribution.

### Address coordinates

- TA analysis VA = linked ELF VA + `0x100000`.
- For the file-backed executable segment, TA file offset = analysis VA - `0x100000` + `0x1000`.
- Provider addresses are RVAs in the ImageBase-zero in-memory PE map. Its reviewed sections have matching raw offsets and RVAs, and the evidence generator confirms that this PE's in-memory map hashes identically to the structural PE bytes.
- ABL addresses are ImageBase-zero PE RVAs; the reviewed `.text` RVAs equal raw file offsets.

## 1. Dispatch and command identity

The TA dispatch entry format is **`<IIQ`**: 32-bit command, full 32-bit flags, and 64-bit stored handler ELF VA.

| Command | Table analysis VA | Table file offset | Flags | Handler analysis VA | Handler file offset | Recovered diagnostic name |
|---|---|---:|---:|---|---:|---|
| `0x202` | `0x15b720` | `0x5c720` | `0x100` | `0x11a8d4` | `0x1b8d4` | `READ_KM_DEVICE_STATE` |
| `0x203` | `0x15b730` | `0x5c730` | `0x100` | `0x11abe4` | `0x1bbe4` | `WRITE_KM_DEVICE_STATE` |
| `0x208` | `0x15b770` | `0x5c770` | `0` | `0x10bbd0` | `0xcbd0` | `SET_BOOT_STATE` |

`0x2202` and `0x2203` in a separate diagnostic command-name mapping produce `KM_NEW_READ_KM_DEVICE_STATE` and `KM_NEW_WRITE_KM_DEVICE_STATE`. These strings do not establish alternate field-aware implementations of the selected `0x202`/`0x203` handlers. The table flags are reported as stored; no unsupported semantic meaning is assigned to `0x100`.

## 2. What `0x202` and `0x203` actually do

Both selected handlers were completely decoded over their `0x310`-byte bodies: 196 instructions each.

After the control-envelope and RPMB-readiness checks, each handler:

1. accepts a 12- or 16-byte request control form and requires a response control length of at least 12;
2. decodes a shared-buffer address and declared buffer length from the request data;
3. requires a nonzero buffer address and **declared length greater than or equal to `0x2000`**;
4. obtains sector size `0x200` and multiplies by 16, yielding the fixed transfer size `0x2000`;
5. registers exactly `0x2000` bytes with the shared-buffer helper;
6. invokes the read primitive at `0x11d208` for `0x202`, or the write primitive at `0x11d2ac` for `0x203`, with exactly `0x2000` transfer bytes;
7. deregisters/prepares the shared buffer as required and returns the cleanup result.

The “at least” qualification matters. There is no shorter transfer merely because a caller declares fewer bytes; a shorter declared length takes the rejection path. The visible code also does not impose `0x2000` as an upper bound on the declared value. The provider discussed below supplies exactly `0x2000`, so its normal request is the exact-size case.

The primitive at `0x11d194` returns `0x200`. The read/write primitives shift the supplied byte offset and byte count right by 9 before calling the imported sector operations. On the successful registration path, the register result used as the starting-offset argument is zero, and the selected handlers request 16 sectors of `0x200` bytes. Their sector-call sites are:

- read: `0x11d278` → PLT stub `0x1003c0`;
- write: `0x11d2d0` → PLT stub `0x1003d0`.

The ELF `JMPREL` bindings identify these stubs as `qsee_stor_read_sectors` and `qsee_stor_write_sectors`, imported through `DT_NEEDED libcmnlib.so`. Their GOT entries are `0x15b1e8` and `0x15b1f0`; the selected relocation type is `0x402` for both.

### Bounded absence of field-aware validation

Across both complete handler bodies, the decoded immediates do not contain the focused mirror offsets/sizes:

```text
0xd  0xe  0x94  0x98  0x800  0xec8  0xd72  0xd73
```

The handlers pass the opaque shared buffer to storage helpers. The reviewed read/write primitives perform readiness/argument handling, sector conversion, imported sector calls, and error mapping; they do not add the missing mirror-field parsing. This is strong evidence that these two handlers are not field-specific unlock operations.

It is **not** a claim that no other TA command, provider routine, secure-world component, or backend authenticates anything. It also is not a claim that the fixed storage operation is publicly callable by an untrusted local party.

### Similar-looking serializer strings are not this transport

The separate TA serializer beginning at `0x139724` constructs strings at `0x139868` and `0x13988c` using labels at `0x1559b9` (`vb_state`) and `0x1559c2` (`bootloader_state`). That serializer is not the `0x202`/`0x203` data plane, and those label references are not unlock decisions.

## 3. Lower storage status can be masked

On a nonzero result from the selected read/write primitive, each handler writes the generic status `0xfffffff8` (`-8`) into response `+8`. The original lower error is logged but replaced by this generic value. On the lower-success arm, it writes zero there.

Both arms then converge on shared-buffer cleanup. The handler replaces its pending return value with the cleanup result (`mov w20, w0` at handler offset `+0x2d4`). If cleanup succeeds, that return value is zero.

The outer command entry then treats commands selected by `(command & ~1) == 0x202` specially. At `0x10b1f0..0x10b208`, it serializes the handler's `w0` return value into response `+8..+0xb`. This is after the handler wrote its internal storage/error status. Therefore:

```text
qsee_stor_* error
    -> handler-local response +8 = -8
    -> successful cleanup gives handler return 0
    -> outer dispatcher overwrites response +8 with 0
    -> provider can observe success despite the lower operation's error return
```

This is a reachable static status-propagation path, not proof that a real lower failure occurs. If cleanup itself fails, its result follows the same return/response path instead. In addition, the read primitive's not-ready arm at `0x11d25c` returns zero without issuing the sector read, another reason a zero result cannot be equated with verified media contents.

Evidence: `output/read_0x202.asm.txt`, `output/write_0x203.asm.txt`, `output/command_entry.asm.txt`, and `output/rpmb_primitives.asm.txt`.

## 4. VerifiedBoot provider behavior

The provider routine at RVA `0x15a4` accepts an operation selector, caller buffer, and caller length. The normal RPMB-oriented paths use command and response control lengths of 12 and a `0x2000`-byte staging allocation.

### Read path

The read path:

1. allocates `0x2000` bytes;
2. sends `0x202` with staging length `0x2000`;
3. checks transport `x0` and the **post-dispatch** response word at `+8`;
4. on visible success, copies `min(caller_length, 0x2000)` bytes from staging to the caller using helper `0x4b90`;
5. frees the staging allocation.

Relevant RVAs include the `0x202` construction/call at `0x1808..0x1830` and `0x18a8..0x18d4`, response checks at `0x1834..0x183c` and `0x18d8..0x18e0`, and final copy at `0x1a14..0x1a24`.

### Write path

The normal RPMB write path is:

1. allocate `0x2000` bytes;
2. issue `0x202` to fill staging;
3. require visible read success;
4. overlay caller bytes with `min(0x2000, caller_length)` at `0x19b0..0x19c4`;
5. issue `0x203` with staging length `0x2000` at `0x19cc..0x19f0`;
6. require transport and post-dispatch response success, then free staging and return.

For the ABL's `0xec8`-byte update, the initial read can preserve the remaining `0x1138` staging bytes **if that read actually populated the buffer successfully**. Given the masked status paths above, allocation behavior, and alternate source paths, preserving valid old trailing bytes must not be assumed solely from seeing both requests.

The provider initializes response status with a zero-containing template, so a zero response is not an independent durability signal. The bounded-copy helper at `0x4b90` selects the unsigned minimum of its two lengths at `0x4b9c..0x4ba8`.

### Error and alternate-path observations

The allocation-failure branch at `0x17fc` goes to `0x1974`, sets the pending result `x22 = 0` at `0x1984`, and joins the common successful-return path. The final function return moves `x22` to `x0` at `0x1640`. Thus an allocation failure can also be hidden from the caller; this does not imply that useful data was read or written.

The provider also has direct `devinfo` partition helpers:

- read partition helper at `0x28cc`;
- read/modify/write partition helper at `0x2a70`.

After a request error, policy helper `0x38e4` calls the security-state query at `0x3828`, tests mask `0x8723`, and returns an output flag that controls whether these alternate helpers are used. This is not evidence of cryptographic unlock authorization. It further means that seeing an ABL provider call does not uniquely identify which backing mechanism supplied or accepted the bytes. Cross-boot source precedence was not established.

Evidence: `output/provider_rw_device_state.txt`, `output/verifiedboot_fallback.asm.txt`, `output/verifiedboot_direct_state_helpers.asm.txt`, and `output/verifiedboot_memscpy.asm.txt`.

## 5. Keymaster boot state is separate RAM state

Command `0x208` dispatches to `km_set_boot_state` at `0x10bbd0`, not to either selected device-state handler.

The reviewed routine checks and later sets an initialized byte at `0x15ca58`, and uses a separate serialized RAM state based at `0x15ca7c`. The lock getter at `0x10bf30..0x10bf9c` checks initialization, reads the RAM state, computes the Boolean result with `cset w2, eq` at `0x10bf7c`, and writes it through the caller's pointer.

The focused direct-call census over the setter and getter finds no direct calls to `0x11a8d4`, `0x11abe4`, the selected read/write primitives, or the external sector stubs. This separates that TA boot-state mechanism from the opaque `0x202`/`0x203` persistent-buffer transport. It is not a claim that no other Keymaster operation can consume persistent data indirectly.

Evidence: `output/km_set_boot_state.asm.txt` and the focused checks in `device_state_evidence.json`.

## 6. ABL mirror fields and actual unlock consumers

The ABL mirror base is RVA `0x2b3130`; the focused state I/O calls use size `0xec8` through wrapper `0x12480`.

| Mirror field | Focused accessor/mutator evidence |
|---|---|
| unlock byte `+0xd` (`0x2b313d`) | `0x18844..0x18848`: load byte and return it from accessor `0x18830`; setter `0x19070` stores at `0x190b0` |
| unlock-critical byte `+0xe` (`0x2b313e`) | `0x18894..0x18898`: accessor `0x18880`; setter `0x191e0` stores at `0x19220` |
| custom-key length `+0x94` and bytes `+0x98` | custom-key setter `0x1dc10` checks maximum `0x800` then submits full state at `0x1de2c`; recovery type-2 fingerprint use is at `0x4d20c..0x4d350` |

The two unlock setters only submit a changed value, then use operation `1` and length `0xec8` at `0x190b4..0x190bc` and `0x19224..0x1922c`. The dispatch at `0x18d30` selects the ordinary or critical setter.

The ordinary fastboot function at `0xa1dc4` calls the `+0xd` accessor at `0xa1df0`, compares the returned byte with `1` at `0xa1df8`, and takes the state-changing branch at `0xa1e18` when it differs. That branch calls stub `0xac958`, which sets value `1` and tail-branches to the setter dispatch. The corresponding critical path starts at `0xa1f24` and calls the `+0xe` accessor at `0xa1f50`.

A separate observed worker branch calls an additional routine `0x2d090` at `0xe1358`; when its result is nonzero, `0xe1360..0xe1368` selects ordinary unlock value `1`. The wider authorization/token algorithm around that worker was not reverse engineered for this report. This excerpt is evidence of a separate normal state-mutation route, not a claim that its gate was bypassed.

### Precisely bounded unlock interpretation

Established:

- the ABL unlock-state accessor uses mirror `+0xd`;
- the ordinary fastboot path recognizes value `1` in its unlock-state decision;
- the state-mutating path sets that field and submits the full mirror through the provider;
- the selected TA handlers themselves do not recognize or validate that field.

Not established:

- that arbitrary external input can reach these trusted requests;
- that a chosen `0x203` buffer becomes the bytes at the real backing store;
- that an error response, or zero response, accurately reports media behavior;
- that a subsequent boot repopulates `0x2b3130` from those same bytes rather than another source;
- that `+0xd = 1` alone satisfies every AVB, authorization, anti-rollback, wipe, or flashing decision.

So the strongest justified answer is: **the field has unlock meaning after a successful reload, but raw transport reachability is not an unlock demonstration.** Static analysis here neither proves nor disproves a viable hardware exploit chain outside its reviewed coverage.

## 7. Persistence, authentication, atomicity, and rollback boundary

The selected sector-operation implementations are absent from this TA. The imports identify `libcmnlib.so`; their bodies are not in the analyzed TA image. Initialization at `0x11db18` queries RPMB enablement and invokes device/partition setup helpers, while secure-state helper `0x11da80` calls imported `qsee_get_secure_state`. Those gates do not reveal the backend's commit behavior.

### Bounded same-package `tz` wrapper trace

A separate trace through the pinned `work/raw/zf10_52_tz.img` locates `libcmnlib` at base `0xd860f000` and validates 10 selected exports plus 32 instructions. The keymaster storage initializer passes device type `3`, a null second argument, and an output-handle pointer at `0x11dbc8..0x11dbd8`. In the `tz` image:

- exported `qsee_stor_device_init` at `0xd863a034` selects exported `qsee_rpmbw_init` at `0xd86411ac` for type `3`;
- exported sector read/write entries at `0xd863a178`/`0xd863a1bc` load the returned handle's first word;
- handle first-word values `0x10..0x8e` select `qsee_rpmbw_{read,write}_sectors`, while other accepted values go to alternate helpers `0xd863babc`/`0xd863bbf8`;
- the named RPMB-wrapper branches use selectors `-0x23`, `-0x28`, and `-0x29` for init/read/write, reach common stub `0xd8695900`, and execute `svc #0x1400` at `0xd8695960`.

This establishes names and control flow only. The returned handle's contents come from the service side, so the trace cannot statically select the later sector branch. It also does not review the target of `svc #0x1400`. Consequently, an `RPMB`-bearing API name is not proof of authenticated storage, write-counter verification, replay rejection, atomic replacement, rollback protection, or a persistent commit.

Evidence: `output/tz_storage_dispatch.asm.txt`, generated by `inspect_tz_storage.py`. The wider `tz` image was not reverse engineered.

Accordingly, the following remain unresolved:

1. whether the backend authenticates the stored blob, and with what key or protocol;
2. whether RPMB MAC and write-counter verification are applied to this exact partition and operation;
3. replay rejection, anti-rollback scope, and whether restoring an older otherwise-valid blob is accepted;
4. atomic replacement of the whole `0x2000` transport or just the ABL's `0xec8` prefix;
5. torn-write behavior, power-loss durability, error reporting, and concrete persisted bytes;
6. which handle-selected storage branch runs on a real device, and the target implementation below `svc #0x1400`;
7. interaction and precedence between RPMB and the provider's alternate `devinfo` partition path;
8. whether a lower error or cleanup-masking case occurs on any actual device.

General RPMB properties must not be substituted for implementation evidence. Conversely, absence of MAC/counter handling in these thin TA handlers does not prove that a lower secure-world/RPMB layer lacks it.

## 8. Coverage and explicit non-conclusions

The evidence generator performs **474 focused assertions** against the pinned keymaster, UEFI/provider, and ABL bytes, including complete decoding of both selected handlers, ELF import relocation checks, provider recovery and instruction checks, and focused ABL call/field checks. All assertions pass. The separate `tz` reproducer validates **10 selected exports and 32 instruction assertions** in its pinned image.

Negative findings are intentionally bounded:

- the no-field-immediates result covers the two complete `0x310`-byte handler bodies and reviewed storage primitives, not every TA routine;
- direct-BL censuses cover aligned direct calls in the selected ABL `.text` range, with skipped undecodable data words where documented by the script;
- raw 64-bit function-pointer scans cover the specifically listed custom-key helpers, not arbitrarily computed or transformed pointers;
- the wider Keymaster command set, normal unlock authorization protocol, `libcmnlib.so` beyond the enumerated exports/branches, the implementation below `svc #0x1400`, and live boot behavior were not solved;
- no claim of persistent commit, atomicity, rollback rejection, authorization bypass, permanent unlock, or exploitability is made from request/response reachability.

## 9. Corrections to superseded readings

| Superseded reading | Corrected result |
|---|---|
| Provider identified by `d340ded5…e729c5` | That hash belongs to `ShmBridgeDxeLA`; the provider here is recovered `VerifiedBootDxe` SHA-256 `916ef314…e86a95`. |
| Dispatch decoded as `<IB3xQ`, yielding flags zero for `0x202`/`0x203` | Entries are `<IIQ`; both full flags values are `0x100`. |
| A shorter declared length selects a shorter transfer | Declared lengths below `0x2000` are rejected; registration and transfer remain fixed at `0x2000` for accepted requests. |
| Handler-local `-8` necessarily reaches the provider | Cleanup and outer dispatch can overwrite it with zero; provider-visible success is not proof of storage success. |
| The command-name jump tables parse device-state fields | They map diagnostic command strings; the selected handlers are opaque storage transports. |
| `SET_BOOT_STATE` RAM globals and serializer labels prove persistent device-state mutation | Those are separate mechanisms; they do not establish a concrete `0x203` persistent effect. |
| Read/overlay/write reachability demonstrates unlock | It does not. Only the ABL-side byte interpretation after actual persistence and reload is established. |

## 10. Reproduction

Run from the repository root. Python `-B` avoids writing bytecode caches; all requested output is textual. Capstone with AArch64 support is required. Each reader validates the input hash before analyzing it.

### Focused assertions and in-memory provider recovery

```sh
python3 -B work/keymaster_analysis/analyze_device_state.py \
  --json work/keymaster_analysis/device_state_evidence.json
```

The default inputs are the pinned files under `work/raw/`; no extracted `VerifiedBootDxe.efi` is read. Optional `--keymaster`, `--uefi`, and `--abl` arguments must point to bytes with the same expected sizes and hashes or verification fails.

### TA metadata, handlers, and storage boundary

```sh
python3 -B work/keymaster_analysis/inspect_ta_metadata.py \
  work/raw/zf10_52_keymaster.img \
  > work/keymaster_analysis/output/ta_metadata.txt

python3 -B work/keymaster_analysis/inspect_handlers.py \
  work/raw/zf10_52_keymaster.img read_0x202 \
  > work/keymaster_analysis/output/read_0x202.asm.txt
python3 -B work/keymaster_analysis/inspect_handlers.py \
  work/raw/zf10_52_keymaster.img write_0x203 \
  > work/keymaster_analysis/output/write_0x203.asm.txt
python3 -B work/keymaster_analysis/inspect_handlers.py \
  work/raw/zf10_52_keymaster.img command_entry \
  > work/keymaster_analysis/output/command_entry.asm.txt
python3 -B work/keymaster_analysis/inspect_handlers.py \
  work/raw/zf10_52_keymaster.img rpmb_primitives \
  > work/keymaster_analysis/output/rpmb_primitives.asm.txt
python3 -B work/keymaster_analysis/inspect_handlers.py \
  work/raw/zf10_52_keymaster.img km_set_boot_state \
  > work/keymaster_analysis/output/km_set_boot_state.asm.txt

python3 -B work/keymaster_analysis/inspect_tz_storage.py \
  > work/keymaster_analysis/output/tz_storage_dispatch.asm.txt
```

### Provider recovery and selected regions

```sh
python3 -B work/keymaster_analysis/inspect_provider.py \
  work/raw/zf10_52_uefi.img --start 0x15a4 --end 0x1ac4 \
  > work/keymaster_analysis/output/provider_rw_device_state.txt
python3 -B work/keymaster_analysis/inspect_provider.py \
  work/raw/zf10_52_uefi.img --start 0x38cc --end 0x3b00 \
  > work/keymaster_analysis/output/verifiedboot_fallback.asm.txt
python3 -B work/keymaster_analysis/inspect_provider.py \
  work/raw/zf10_52_uefi.img --start 0x2800 --end 0x2d80 \
  > work/keymaster_analysis/output/verifiedboot_direct_state_helpers.asm.txt
python3 -B work/keymaster_analysis/inspect_provider.py \
  work/raw/zf10_52_uefi.img --start 0x4b40 --end 0x4c40 \
  > work/keymaster_analysis/output/verifiedboot_memscpy.asm.txt
```

### ABL unlock accessors and consumers

`inspect_abl.py` lists all accepted region names in its CLI error/help output. This loop regenerates every retained focused ABL listing:

```sh
for region in \
  unlock_accessors \
  unlock_setters \
  unlock_setter_dispatch \
  fastboot_unlock \
  fastboot_unlock_critical \
  unlock_value_stub \
  observed_unlock_worker_branch
do
  python3 -B work/keymaster_analysis/inspect_abl.py \
    work/raw/zf10_52_linuxloader.efi "$region" \
    > "work/keymaster_analysis/output/abl_${region}.asm.txt"
done
```

`device_state_evidence.json` is the consolidated machine-readable result. The `output/` listings are supporting assembly, not independent runtime evidence.

## 11. Scoped additions and shared-worktree integration

### Exact TA-boundary additions retained here

The scoped additions material to this boundary are:

1. **Identity and layout:** `0x202` and `0x203` are present, use `<IIQ` dispatch entries with flags `0x100`, and resolve to `0x11a8d4`/`0x11abe4`. Accepted requests require a nonnull buffer and declared length at least `0x2000`; both register and operate on exactly `0x2000` bytes.
2. **Data plane, not unlock logic:** the two complete handler bodies and reviewed sector primitives do not parse the listed ABL state fields. `SET_BOOT_STATE` instead uses separate RAM globals; no direct call from its reviewed setter/getter to these device-state handlers or sector primitives was found.
3. **Custom-key boundary:** the ABL setter accepts at most `0x800` bytes and submits the full `0xec8` mirror; it does not directly call either normal unlock setter. The bounded direct-call/raw-pointer audit established a recovery-type-2 fingerprint consumer, not a general AVB key-selection consumer, without excluding arbitrary indirect runtime flow.
4. **Provider sequence:** normal RPMB-oriented provider writes use `0x202` read → bounded caller overlay → `0x203` write. This explains the request construction only, not backend commit. The alternate direct-`devinfo` helpers and security-state-dependent fallback prevent treating provider reachability as a unique storage path.
5. **Status limitation:** successful shared-buffer cleanup followed by outer-dispatch response serialization can hide the handler-local lower `-8`; a provider allocation failure can also return zero. These decoded edges invalidate “zero response means durable write,” but do not establish that an error occurred on hardware.
6. **Unlock interpretation:** ABL `+0xd` is the field read by the reviewed unlock accessor and compared with `1`; normal setters submit the full `0xec8` mirror. Only the conditional persisted-and-reloaded byte interpretation follows. No persistent mutation, authorization bypass, later reload, or universally accepted device unlock was established.
7. **Backend boundary:** the selected TA imports lead through named `libcmnlib` storage exports in the pinned `tz`; the focused trace ends with unresolved handle selection and `svc #0x1400`. Persistence, authentication, replay/rollback behavior, and atomicity remain unestablished.

### Shared-file change inventory

This scoped pass created or edited material **only under `work/keymaster_analysis/`**. It did not edit, revert, reformat, delete, or regenerate any file outside that directory; read-only analysis hashed only the pinned firmware inputs identified above. No outside hash manifest was updated. In particular, the existing `work/ABL_SPECIAL_FLASH_PATHS.md` additions and the sparse/GPT host supplement are retained intact for lead integration.

At the closing worktree inventory, the following **tracked files outside this scope already had shared modifications**. They are listed to make ownership/retention explicit; listing them is not an authorship claim by this TA pass, and none was changed by it:

| Shared modified path | Coordination disposition |
|---|---|
| `ZF10_PORTABILITY.md` | Pre-existing shared portability work; untouched. |
| `work/ABL_SPECIAL_FLASH_PATHS.md` | Existing shared ABL content, also being edited by sparse/GPT integration; untouched and retained. |
| `work/ZF10_SPARSE_GPT_HOST.md` | Sparse/GPT host supplement; untouched and retained. |
| `work/ZF10_SPARSE_GPT_HOST_CLOSURE.json` | Sparse/GPT host closure evidence; untouched and retained. |
| `work/ZF10_SPARSE_GPT_HOST_SHA256SUMS.txt` | Sparse/GPT scoped hashes, including the shared ABL file; untouched and retained. |
| `work/zf10_sparse_gpt_emulate.py` | Sparse/GPT host emulator edit; untouched and retained. |
| `work/zf10_sparse_gpt_validate.py` | Sparse/GPT host validator edit; untouched and retained. |
| `work/zf10_sparse_gpt_validation.json` | Sparse/GPT validation evidence; untouched and retained. |
| `work/zf10_sparse_gpt_validation.txt` | Sparse/GPT validation output; untouched and retained. |

Separate shared work also exists under `work/cmdline_analysis/` and `work/sparse_gpt_analysis/`. No file in either tree was changed by this scoped pass, and neither tree's contents are incorporated into the TA conclusions above. The scoped directory is text-only; recovered firmware, extracted/decompressed images, compiled outputs, and bytecode caches remain outside the commit.
