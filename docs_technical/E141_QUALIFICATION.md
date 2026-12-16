# IC-705 Export 1.41 qualification

The B5.1 candidate uses the existing E141 stock symbol map. A single
unit passed the self-test, IC704-only and five-device backup checks.
[Full qualification](HARDWARE_VERIFICATION_STATUS.md) remains pending.
The public release list excludes this candidate.

## Scope

The input must match the unmodified `705E141.dat` in
[the candidate manifest](../docs/patches/705E141_rb3_b5.json). That file
also records the expected output, main image, and payload hashes. The
patch preserves the input's 64 KiB bootstrap and replaces one menu call
at `0x20071ea8` with a branch to the appended payload at `0x2036b000`.
The original scan entry is `0x2006c62c`.

Installing the resulting DAT changes internal flash. IC704 records the
installed system, including this modification. The patcher cannot tell
which bootloader, region, or slots are currently on a radio. It provides
no guarantee that an existing custom bootloader survives installation.
This patch requires an unmodified E141 input. It cannot capture a
pre-installation image of internal flash.

## Generate the offline patcher

Use Node.js 22 or newer in the repository root. Choose a fresh output
filename outside the public site.

```sh
node tools/build_e141_page.mjs --allow-unverified-candidate ../e141.html
```

Open the HTML locally in Chrome or Edge. It contains the open-source patch
and codec. The user supplies the DAT. The browser checks the input,
re-decodes the result, and compares the entire bootstrap before download.
The output name `705RB3B5.dat` is shared by all regions. Keep it in a
dedicated E141 directory. Never load a JP package on Export hardware.

## Qualification records

Only consider hardware qualification with a matching unit, reliable power
and an independently tested recovery method. No trigger belongs on the
card during installation. Keep Wi-Fi and Bluetooth off during testing.
Back up each run's artifacts privately before another run reuses the names.

**An armed card can start a backup at power-on.** The hook checks markers
under `/IC-705/` when the firmware scanner runs. On one E141 unit, a
backup started during startup before the Firmware Update menu opened.
The logs do not identify the caller. Opening the menu again during the
same boot skips a completed operation.

B5.1 checks the App-ID and version before any backup file operation.
An opened marker must contain exactly `ARMED\r\n` or
`CONSUMED\r\n`. An invalid marker, failed read or close, or multiple armed
markers cancel the selection. A failed open is treated as absent, since
the HAL does not distinguish a missing file from other open failures.

| Stage | Only armed marker | Expected evidence |
| --- | --- | --- |
| Self-test | `RB3_STG12.TRG` | Native and SD checks, no chip dump, return event 94 |
| IC704 | `RB3_STG3_IC704.TRG` | Two reads of the 16 MiB main flash, one file and matching hashes, return event 94 |
| All five devices | `RB3_FULL_BACKUP.TRG` | Five files, sync and unmount, watchdog restart, retained event 95 |

For the first two stages, preserve the consumed marker, self-test file,
manifest, SHA256SUMS, both progress files, completion record, and the
IC704 dump when requested. Start with the self-test. Stop on any failed
or unexpected result. Each verification directory must contain one run.

```sh
python3 tools/verify_b5_backup.py /private/selftest --e141-stage selftest
python3 tools/verify_b5_backup.py /private/ic704 --e141-stage ic704
python3 tools/verify_b5_backup.py /private/full
```

The first two checks cannot certify a full backup. After an automatic
restart, leave the card and power connected. The next scan can export the
retained receipt. A menu visit can provide another opportunity for a scan.
Do not re-arm the trigger. Verify mask 63, five files, event 95 and the
final post-restart receipt. The initial manifest's pending statuses describe
the pre-unmount state. B5.1 includes its build ID in the retained session hash
and returns immediately after a successful export. A missing receipt
leaves the result unconfirmed. The format lacks a unique run ID, so a
complete stale set can still pass. The zero-write field is a software
declaration. Independent observation is needed to establish G4.

## Repeat offline checks

```sh
make -C firmware TARGET=E141 verify-hash
python3 tests/test_python_tools.py
python3 tests/test_e141_verifier.py
python3 tests/test_e141_arm.py
IC705_E141_DAT=/private/705E141.dat node tests/test_js_patcher.mjs
```

Exact rebuilds use Arm GNU Toolchain 14.3.Rel1 on an x86-64 Linux host.
The ARM test requires Unicorn 2.1.4. It executes the menu branch,
trampoline, HAL, self-test and synthetic receipt path to the original
scan entry. File service and L2 calls are simulated. The C host tests
exercise all five synthetic devices and error handling. Neither test
boots the radio, observes real buses, proves RAM retention or validates
updater acceptance and recovery. For bounded static comparison against
a J140 reference, see [the port analysis](PORT_ANALYSIS_J141_E140_E141.md).
