# Static Port Analysis: `705J141`, `705E140`, `705E141`

> This document describes the upstream port. For the E141-specific changes
> to trigger handling, receipts, and local testing, see the
> [B5.1 qualification notes](E141_QUALIFICATION.md). The stock addresses
> are unchanged.

> **Status: static-analysis candidates — `hardware_verified: false`.**
> The address maps come from static analysis of official `.dat` files.
> The [E141 B5.1 field report](HARDWARE_VERIFICATION_STATUS.md) covers one
> radio. Distribution still requires documented G1–G7 verification.

All work is clean-room: inputs are decoded with the project's own
`tools/ic_rza1_codec.py` (bit-identical to `docs/js/codec.js`); only hashes,
virtual addresses, offsets and 4-byte opcodes are recorded. Regenerate
everything with `tools/port_symbols.py` (see *Reproduce* below).

## 1. Firmware inventory (verified)

| Tag | File | `.dat` size | `.dat` SHA-256 | main size | main SHA-256 | App-ID (0x20005040) | Version |
| --- | --- | --- | --- | --- | --- | --- | --- |
| J140 ✅verified | `705J140.dat` | 12259086 | `2522f62211ad5fdb…` | 3558076 | `d25971deae61ab0d…` | `Q70RBTXTFUZ0LTF2` | `SX4075 V4.52-J00` |
| J141 | `705J141.dat` | 12259086 | `e28b01d20de35528…` | 3559008 | `dcdfd8badcba3b5e…` | `Q70RBTXTFUZ0LTF2` | `SX4075 V4.61-J00` |
| E140 | `705E140.dat` | 12279020 | `132383f8388641d0…` | 3558876 | `3df33f33de9b2754…` | `JEBA88IP1BQAY3AV` | `SX4075 V4.52-E00` |
| E141 | `705E141.dat` | 12279020 | `707d40103806f15d…` | 3559840 | `c6dcce4721b373bc…` | `JEBA88IP1BQAY3AV` | `SX4075 V4.61-E00` |

Full MD5/SHA-256 for both the container and the extracted main image are in
`docs/patches/index.json`. Key structural facts:

* The **16-byte application-identity anchor** at `0x20005040` is **per-region,
  not per-version**: both JP builds share `Q70RBTXTFUZ0LTF2`, both Export
  builds share `JEBA88IP1BQAY3AV`. The human version string lives right after
  it (`SX4075 V4.52/4.61-{J,E}00`). `hal_check_j140_identity` must compare the
  region-appropriate 16-byte ID.
* Export images are ~800 B (1.40) / ~1764 B (1.41) larger than JP; code is
  **relocated piecewise** (several independent shift regions), so same-offset
  comparison is meaningless and VAs must be resolved per symbol.

## 2. Resolved stock ARM symbol contract

`win` = longest leading byte window that matches **uniquely** in the target
image (confidence); `shift` = byte displacement from the J140 VA.

### J141  (`705J141.dat`, main SHA-256 `dcdfd8badcba3b5e…`)

| Symbol | J140 VA | J141 VA | shift | win |
| --- | --- | --- | --- | --- |
| `grp_fs_open` | `0x201f2864` | `0x201f2a9c` | +568 | 60B |
| `grp_fs_close` | `0x201f28bc` | `0x201f2af4` | +568 | 60B |
| `grp_fs_read` | `0x201f2914` | `0x201f2b4c` | +568 | 60B |
| `grp_fs_write` | `0x201f296c` | `0x201f2ba4` | +568 | 60B |
| `grp_fs_sync_all` | `0x201e9170` | `0x201e93a8` | +568 | 192B |
| `grp_fs_unmount` | `0x201f2acc` | `0x201f2d04` | +568 | 60B |
| `grp_fs_wait_raw` | `0x201ef558` | `0x201ef790` | +568 | 56B |
| `t28_sync_wait` | `0x200642c4` | `0x200642c4` | +0 | 60B |
| `l2c_clean_pa` | `0x2012547c` | `0x201254bc` | +64 | 192B |
| `delay_us` | `0x20005b6c` | `0x20005b6c` | +0 | 52B |
| `riic0_eeprom_read` | `0x2005bcb4` | `0x2005bcb4` | +0 | 156B |
| `wlan_flash_reset` | `0x2006d908` | `0x2006d930` | +40 | 88B |
| `wlan_bus_acquire` | `0x2006da84` | `0x2006daac` | +40 | 28B |
| `rspi2_tx_rx` | `0x2006a61c` | `0x2006a644` | +40 | 40B |
| `ic553_bus_acquire` | `0x2006a2b0` | `0x2006a2d8` | +40 | 192B |
| `rspi4_tx_rx` | `0x20069fc8` | `0x20069ff0` | +40 | 40B |
| `t28_fw_scan_0x3d` | `0x2006c69c` | `0x2006c6c4` | +40 | 24B |
| `os_delay` (Thumb) | `0x202d44d1` | `0x202d4701` | +560 | ordinal #0/7 |
| **HOOK_VA** (BL→t28_fw_scan) | `0x20071f18` | `0x20071f40` | +40 | unique BL |
| PAYLOAD_VA candidate | `0x2036a000` | `0x2036a000` | — | end `0x20369e60` |

### E140  (`705E140.dat`, main SHA-256 `3df33f33de9b2754…`)

| Symbol | J140 VA | E140 VA | shift | win |
| --- | --- | --- | --- | --- |
| `grp_fs_open` | `0x201f2864` | `0x201f2948` | +228 | 192B |
| `grp_fs_close` | `0x201f28bc` | `0x201f29a0` | +228 | 192B |
| `grp_fs_read` | `0x201f2914` | `0x201f29f8` | +228 | 192B |
| `grp_fs_write` | `0x201f296c` | `0x201f2a50` | +228 | 192B |
| `grp_fs_sync_all` | `0x201e9170` | `0x201e9254` | +228 | 192B |
| `grp_fs_unmount` | `0x201f2acc` | `0x201f2bb0` | +228 | 192B |
| `grp_fs_wait_raw` | `0x201ef558` | `0x201ef63c` | +228 | 56B |
| `t28_sync_wait` | `0x200642c4` | `0x200641d4` | -240 | 60B |
| `l2c_clean_pa` | `0x2012547c` | `0x20125560` | +228 | 192B |
| `delay_us` | `0x20005b6c` | `0x20005b6c` | +0 | 52B |
| `riic0_eeprom_read` | `0x2005bcb4` | `0x2005bbc4` | -240 | 28B |
| `wlan_flash_reset` | `0x2006d908` | `0x2006d870` | -152 | 88B |
| `wlan_bus_acquire` | `0x2006da84` | `0x2006d9ec` | -152 | 76B |
| `rspi2_tx_rx` | `0x2006a61c` | `0x2006a584` | -152 | 40B |
| `ic553_bus_acquire` | `0x2006a2b0` | `0x2006a218` | -152 | 192B |
| `rspi4_tx_rx` | `0x20069fc8` | `0x20069f30` | -152 | 40B |
| `t28_fw_scan_0x3d` | `0x2006c69c` | `0x2006c604` | -152 | 24B |
| `os_delay` (Thumb) | `0x202d44d1` | `0x202d45b1` | +224 | ordinal #0/7 |
| **HOOK_VA** (BL→t28_fw_scan) | `0x20071f18` | `0x20071e80` | -152 | unique BL |
| PAYLOAD_VA candidate | `0x2036a000` | `0x2036a000` | — | end `0x20369ddc` |

### E141  (`705E141.dat`, main SHA-256 `c6dcce4721b373bc…`)

| Symbol | J140 VA | E141 VA | shift | win |
| --- | --- | --- | --- | --- |
| `grp_fs_open` | `0x201f2864` | `0x201f2b80` | +796 | 60B |
| `grp_fs_close` | `0x201f28bc` | `0x201f2bd8` | +796 | 60B |
| `grp_fs_read` | `0x201f2914` | `0x201f2c30` | +796 | 60B |
| `grp_fs_write` | `0x201f296c` | `0x201f2c88` | +796 | 60B |
| `grp_fs_sync_all` | `0x201e9170` | `0x201e948c` | +796 | 192B |
| `grp_fs_unmount` | `0x201f2acc` | `0x201f2de8` | +796 | 60B |
| `grp_fs_wait_raw` | `0x201ef558` | `0x201ef874` | +796 | 56B |
| `t28_sync_wait` | `0x200642c4` | `0x200641d4` | -240 | 60B |
| `l2c_clean_pa` | `0x2012547c` | `0x201255a0` | +292 | 192B |
| `delay_us` | `0x20005b6c` | `0x20005b6c` | +0 | 52B |
| `riic0_eeprom_read` | `0x2005bcb4` | `0x2005bbc4` | -240 | 28B |
| `wlan_flash_reset` | `0x2006d908` | `0x2006d898` | -112 | 88B |
| `wlan_bus_acquire` | `0x2006da84` | `0x2006da14` | -112 | 28B |
| `rspi2_tx_rx` | `0x2006a61c` | `0x2006a5ac` | -112 | 40B |
| `ic553_bus_acquire` | `0x2006a2b0` | `0x2006a240` | -112 | 192B |
| `rspi4_tx_rx` | `0x20069fc8` | `0x20069f58` | -112 | 40B |
| `t28_fw_scan_0x3d` | `0x2006c69c` | `0x2006c62c` | -112 | 24B |
| `os_delay` (Thumb) | `0x202d44d1` | `0x202d47e9` | +792 | ordinal #0/7 |
| **HOOK_VA** (BL→t28_fw_scan) | `0x20071f18` | `0x20071ea8` | -112 | unique BL |
| PAYLOAD_VA candidate | `0x2036a000` | `0x2036b000` | — | end `0x2036a1a0` |

## 3. RAM / MMIO data anchors — carry over unchanged

Searching each J140 data-anchor literal as an aligned 32-bit word in the
three target images finds it **still referenced**, with identical reference
counts across all four variants. The data/BSS layout is stable across region
and point release, so these anchors in `rb3_backup_j140_hal.c` need **no**
change for any of the three targets:

| Anchor | VA | refs J140 / J141 / E140 / E141 |
| --- | --- | --- |
| TX inhibit base (`+0`\|=0x48, `+1`\|=0x01) | `0x203806F5` | 22 / 22 / 22 / 22 |
| T28 EE-suppress base (`+6`) | `0x203802BC` | 10 / 10 / 10 / 10 |
| RIIC0 state (idle=0) | `0x20399F24` | 2 / 2 / 2 / 2 |
| EEPROM mailbox (idle=0) | `0x20399F78` | 2 / 2 / 2 / 2 |

SoC MMIO (`PSR2` `0xFCFE3108`, WDT `0xFCFE0000`) is RZ/A1H-fixed and also
unchanged. **Net porting delta is: the 18 relocated code VAs + HOOK_VA +
PAYLOAD_VA + the region App-ID string. Every RAM/MMIO address is reusable.**

## 4. Confidence & cross-checks

* **Pipeline validated**: the J140 image extracted here reproduces the
  published reference `main.application.bin` SHA-256
  `d25971de…aceac4a9` exactly, so offsets map to the same VAs the verified
  build uses.
* **Unique windows**: every symbol matches on a window of at least 24 bytes
  (most are 40–192 bytes) that occurs exactly once in the target **and**
  exactly once in J140, counting overlapping occurrences, so a
  self-repeating signature can never be taken as unique.
* **Spacing invariant**: the `grp_fs_*` family keeps its exact `0x58`
  inter-function spacing in every variant.
* **Hook is structural**: each image contains **exactly one** ARM `BL`
  decoding to its (independently relocated) `t28_fw_scan_0x3d`; in J140 that
  site is precisely the documented `0x20071F18`. The stock opcode is
  `dfe9ffeb` in all four (the hook→scan distance is preserved).
* **`osDelay` triangulated two ways**: ordinal-#0 of the 7 Thumb SVC wrappers,
  and — for E141 — an independent unique-window hit; both give `0x202d47e8`.
  Its shift tracks neighbouring symbols to within 4 bytes in every variant.

## 5. Out of scope / still required

* **G1–G7 hardware verification** on each real radio — the only thing that
  flips `hardware_verified` to true. These maps are a starting point, not a
  green light to flash.
* **PAYLOAD_VA / NCBUF runtime check**: confirm the candidate payload VA sits
  below runtime BSS/data and that the `0x209F3380` non-cacheable SRAM arena is
  unused and survives WDT reset on each target. Note **E141 cannot reuse
  `0x2036A000`** (its image ends at `0x2036a1a0`); candidate is `0x2036B000`.
* **EEPROM reconstruction anchors** (the two J140 SUM8 checksums and the
  touch-screen marker in `reconstruct_eeprom.py`) are properties of EEPROM
  *user content*, not of the firmware `.dat`, and cannot be derived here.

## 6. Reproduce

```sh
# Never commit the .dat or extracted images (CI clean-room guard enforces this).
python3 tools/port_symbols.py --ref-dat 705J140.dat \
    --target-dat 705E140.dat --target-tag E140 \
    --emit-ld firmware/rb3_backup_symbols_e140.ld --emit-json /tmp/port_E140.json
```

Reference contract (J140) is embedded from the already-public
`firmware/rb3_backup_symbols.ld`; signatures are taken from your own J140
`.dat` at runtime. Output is deterministic.

## 7. Disassembly & placement verification (`tools/verify_port.py`)

`tools/verify_port.py` (requires `capstone` 5.x) moves confidence from
"byte-signature match" to "disassembly-checked". It re-resolves the map
through the same identity gate, then disassembles J140 and the candidate side
by side. It needs the user's own `.dat` files, so it is run locally; its
fail-closed logic is exercised in CI on synthetic code by
`tests/test_port_guards.py`.

What is compared, instruction by instruction, in each **symbol window**
(bounded disassembly from the symbol entry, up to 512 bytes or the first
return):

* **Full operand signature**: mnemonic, size, condition code, flag update,
  writeback, every register (destination included), shifts, immediates and
  memory operands. Only a branch target, a PC-relative displacement or a
  PC-relative `add/sub` immediate may differ, and each of those is then
  checked semantically. Identical encoding is counted separately and is never
  accepted as proof on its own.
* **PC-relative loads**: the literal address is decoded independently from
  the encoding (ARM `PC+8`, Thumb `Align(PC+4,4)`, sign from the U bit) and
  cross-checked with capstone. Any other PC-relative form (`ldrb`, `ldrh`,
  `ldrd`, register offset, store, PC as a data source) fails closed. A pool
  word missing on either side is reported as `unreadable` before any
  equality test. Equal words are **proven** only if, when they point into
  the image, the pointee is also consistent; a moved HAL anchor is reported
  as `HAL-ANCHOR MOVED`.
* **PC-relative addresses (ADR)**: the computed address must point to
  identical data (or equivalent code) in both images.
* **Branches**: a `BL`/`BLX` must reach the corresponding relocated symbol,
  the same instruction-aligned offset inside the window, or a callee whose
  body (in the target instruction set) has an equal operand signature.
* **`osDelay`** (Thumb): the same comparator, plus `svc #0` present.
* **Hook site**: a 36-byte context window around the hook; the hook must be
  the expected `dfe9ffeb` opcode and branch to `t28_fw_scan_0x3d` in both.
* **HAL RAM anchors and MMIO literals**: reference counts equal to J140.
* **Stock consumers of the HAL's RAM flags**: the HAL only works because
  stock code reads the flags it sets. Eleven J140 consumers are resolved in the
  target (each must have exactly one candidate passing the full comparator,
  then re-checked with all consumers named): the TX-inhibit gate (entry through
  the `F5 & 0x48` and `F6 & 0x01` exits), the EEPROM-commit suppression read
  (`[0x203802BC+6]`), the periodic flush gate and both flush routines, the
  shutdown commit and its three steps, the EEPROM mailbox and the stripe map.
* **Flag profiles**: every PC-relative load of each flag address
  (`0x203806F5/F6`, `0x203802BC/C2`, `0x20399F24`, `0x20399F78`) across the
  whole image, with the field offsets accessed through it and the bit tests
  applied, must match J140 as a multiset (191/34/19/10/4 loads in all four).
* **Boot scatter-load table**: the C runtime region table (copy and
  zero-fill regions) is parsed; no run-time region may overlap the payload or
  NCBUF window, which a literal scan alone cannot show for a `.bss` that
  spans the window.
* **Placement**: the full `RB3_CODE` and `RB3_NC` regions read from
  `firmware/rb3_backup.ld`, with the published payload size from
  `docs/patches/705J140_rb3_b5.json`, are not referenced by the target.

Result (capstone 5.0.7 and 5.0.9, Python 3.12 and 3.13):

| Target | Symbol windows | Flag consumers | Instructions proven / evidence (data literals) | osDelay | Hook | Flag profiles | MMIO | Placement + scatter-load | Overall |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| J141 | 17 checked (15 return, 2 cap) | 11/11 | 885 / 271 (3) | OK | OK | identical | 0/0, 5/5 | `0x2036A000`, clear | **passed** |
| E140 | 17 checked (15 return, 2 cap) | 11/11 | 887 / 269 (0) | OK | OK | identical | 0/0, 5/5 | `0x2036A000`, clear | **passed** |
| E141 | 17 checked (15 return, 2 cap) | 11/11 | 884 / 272 (3) | OK | OK | identical | 0/0, 5/5 | `0x2036B000`, clear | **passed** |

Notes:

* `wlan_bus_acquire` and `rspi4_tx_rx` reach the 512-byte cap: those two
  functions are sampled, not fully traversed.
* The Export TX-inhibit routine is not byte-identical to J140 as a whole: J140
  has one extra JP-only branch near its end (a 54 MHz frequency limit). The
  part the HAL relies on, from the entry through the `F5 & 0x48` and
  `F6 & 0x01` "inhibit" exits, is identical, which is why the consumer window
  stops there.
* Boot regions are identical in shape in all four: initialized data copied to
  `0x20380000`, `.bss` from `0x20381F44/48` to `0x20830E40`, and a second
  zero-filled region ending exactly at `0x209F3380`, where NCBUF starts.
* *Evidence* means a relocated instruction whose target or literal was
  checked semantically (same symbol, same pointee) but is not byte-identical.
  The 3 data literals in J141/E141 are firmware-owned `0x2038xxxx` data
  pointers that shift by +4 between 1.40 and 1.41 (e.g. `0x20380FC4` ->
  `0x20380FC8`); they are not HAL anchors.
* **E141 placement**: its image ends at `0x2036a1a0`, so the default
  `rb3_backup.ld` `RB3_CODE` ORIGIN `0x2036A000` would overlap the stock
  image by `0x1a0` bytes. The verifier prints this as `[REQ]`. Each generated
  `rb3_backup_symbols_*.ld` carries a linker `ASSERT` on `ORIGIN(RB3_CODE)`
  and `ADDR(.text)` against its own payload candidate (`0x2036B000` for
  E141), so a build that keeps the J140 origin is refused at link time
  instead of producing an image that overwrites stock code. This is covered by
  a test that runs GNU `ld` on `firmware/rb3_backup.ld`. The symbol map itself
  is unaffected, and no E141 build or patch exists in this PR.

**Fault injection.** The verifier was run against the real E140 image with 15
deliberate faults: a symbol moved by 4 bytes, two symbols swapped, a literal
redirected, an `ldr` destination register changed, a `cmp` immediate changed,
an ADR pointee altered, a HAL anchor moved, `svc #0` changed to `svc #1`,
`osDelay` replaced by a sibling SVC wrapper, the hook context altered, the
hook moved by 4 bytes, a callee body altered, the TX-inhibit mask changed from
`0x48` to `0x40`, the EEPROM-suppress read moved from `+6` to `+7`, and the
boot `.bss` moved across the payload window. All 15 are rejected. A subset
(moved symbol, swapped symbols, `ldr` destination register, ADR pointee,
sibling wrapper, TX mask, suppress offset, `.bss` across the payload) is kept
as a firmware-gated regression in `tests/test_port_guards.py`.

**This is the ceiling of static assurance.** What it does **not** prove, and
what still gates `hardware_verified`: memory reached by run-time pointer
arithmetic outside the declared regions (heap or RTOS pools carved at run
time), NCBUF survival across WDT reset, and that stock-firmware recovery
works on the target. Those require on-device G1–G7 verification.

Run:

```sh
pip install "capstone>=5,<6"
python3 tools/verify_port.py --ref-dat 705J140.dat \
    --target-dat 705E140.dat --target-tag E140
```

## 8. Resolver safety gates

`tools/port_symbols.py` refuses to emit a mapping unless every gate passes,
so a wrong input can never silently produce a `.ld`:

* **Reference gate**: the `--ref-dat` must be the official `705J140.dat`
  (container **and** ARM-image SHA-256); otherwise the run aborts.
* **Target gate**: for a known tag the target `.dat` must match that tag's
  container SHA-256, main SHA-256, App-ID and version string; a mismatch (e.g.
  `--target-dat 705E141.dat --target-tag E140`) aborts. A genuinely new variant
  requires `--allow-new-target` and still must pass region/App-ID consistency.
* **Minimum signature**: an ARM symbol is accepted only on a window of at
  least 24 bytes that is unique in the target and in J140, counting
  overlapping occurrences. Each resolved symbol records its `skip` and window
  length.
* **`osDelay` semantic guard**: the ordinal pick must carry the push prologue
  and a halfword-aligned Thumb `svc #0` at the J140-matching offset; where a
  direct unique-window hit exists (E141) the ordinal and direct results must
  agree, otherwise the run is blocked.
* **Hook**: the unique ARM `BL` to `t28_fw_scan_0x3d`; the decoder ignores
  the unconditional `BLX` space (condition `0xF`).
* **RAM anchors**: each of the four must still be referenced in the target
  **with the same reference count as J140**; a different count blocks.
* **Any other resolver warning blocks** (catch-all), so a new kind of
  anomaly cannot pass unnoticed.

`tools/verify_port.py` shares the same identity gate (no bypass), treats
`os_delay`, the hook and every stock function as mandatory, refuses to run
without capstone 5.x, and exits non-zero on any failed check.

**Regression tests** (`tests/test_port_guards.py`, run in CI with
`capstone>=5,<6` and `REQUIRE_CAPSTONE=1`, so a missing disassembler fails
the job instead of skipping): identity (wrong reference, swapped target,
App-ID, unknown tag, region mismatch); resolver (overlapping uniqueness,
reference-side uniqueness, BLX condition `0xF`, every blocking rule including
the catch-all); comparator (same pool word with different destination
registers, unreadable pool word on either or both sides, identical `ldr` over
a moved literal, literal sign and Thumb alignment, every unsupported
PC-relative form, ADR same/different pointee and rotated immediate, same
pointer with different pointee, identical `BL` with different callee body,
writeback difference, undecodable bytes, `osDelay` with missing or different
`svc`). With the user's own `.dat` files set in `IC705_*_DAT`, the same file
also checks that the committed `.ld` files are reproduced byte-for-byte, that
the verifier passes on each target, and that injected faults are rejected.

These are static integrity gates, not a substitute for on-device G1–G7
verification.

## 9. Candidate builds and patches (all four firmware versions)

The same sources now build for every analysed firmware:

```sh
make -C firmware                # J140, hardware verified, unchanged
make -C firmware TARGET=J141    # candidates: hardware_verified false
make -C firmware TARGET=E140
make -C firmware TARGET=E141
```

* **J140 is untouched.** Its constants moved to `firmware/rb3_target.h`
  with the same values. The preprocessed sources differ only where a string
  literal was split into adjacent literals that concatenate to the same bytes,
  and a build with the same compiler before and after the change is
  byte-identical. With the reference toolchain the J140 payload remains
  `882e500c…` and the published `705RB3B5.dat` remains `17841ee9…`.
* **Per-target constants are generated**, not typed:
  `tools/port_symbols.py --emit-h` writes `firmware/rb3_target_<tag>.h`
  (App-ID, version string, build ID, `osDelay` Thumb entry, payload and hook
  addresses), and the generated `.ld` binds the HAL's `j140_*` contract names
  to the target map. Both are regenerated byte-for-byte by the firmware-gated
  test.
* **Identity check**: a candidate payload checks the App-ID **and** the
  16-byte version string after it, because J140/J141 and E140/E141 share an
  App-ID. A J141 payload therefore refuses to run on J140 code. The verified
  J140 payload keeps its App-ID-only check (changing it would change the
  verified bytes); it is only ever placed in a J140 `.dat`, whose input hash
  both patchers check.
* **Payload references** (`tools/check_payload_refs.py`): using the ELF
  mapping symbols, every branch leaving the payload must land on a symbol of
  the target map, every literal or MOVW/MOVT constant in the stock code range
  must be a target symbol, the target `osDelay` or the identity area, no word
  may equal a J140-only address, and the stock calls by name and all other
  literals must match the J140 build from the same tree. All three candidates
  pass: 32 stock branches over the 17 functions, nothing left bound to J140.
* **Patches**: `tools/generate_patch_json.py --target-tag <tag>` re-runs the
  identity gates and the resolver, refuses a stale header or map, a payload
  that is not the ELF `.text` at the target address, a trampoline that does not
  tail-branch to the target `t28_fw_scan_0x3d`, or any payload-reference
  problem. `docs/patches/705J141_rb3_b5.json`, `705E140_rb3_b5.json` and
  `705E141_rb3_b5.json` carry `"hardware_verified": false` and were built
  with the reference Arm GNU Toolchain 14.3.Rel1 (the same compiler that
  reproduces the J140 payload `882e500c…`); `make TARGET=<tag> verify-hash`
  reproduces each payload byte-for-byte, from any build directory. The firmware-gated test applies each one to its official
  `.dat` and checks that only the 4-byte hook and the appended payload change.
* **Not offered for flashing.** The web page only lists `releases` (J140).
  `tools/patch_dat.py` refuses a patch that is not hardware verified unless
  `--allow-unverified-candidate` is given, for G1–G7 testers.
  `tools/verify_b5_backup.py` accepts the candidate build IDs and labels the
  result as a candidate build.

Qualification for each target covers G1–G7, including NCBUF retention
across a watchdog reset, WLAN and IC553 JEDEC IDs, updater acceptance
and a documented recovery path.
