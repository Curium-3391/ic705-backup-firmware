#!/usr/bin/env python3
"""
port_symbols.py — Clean-room symbol relocator for porting RB3-B5 to another
official IC-705 `.dat` (other region or firmware version).

Given your own legally owned, unmodified reference `.dat` (JP v1.40, the one
RB3-B5 is hardware-verified against) and a target `.dat`, this tool locates
the target virtual addresses (VAs) of every read-only stock ARM symbol in the
RB3-B5 contract, the single Firmware-Update menu hook site, the Thumb `osDelay`
entry, and verifies that the RAM data anchors carry over.

METHOD (fully static, no disassembler required):
  * Both images are decoded with the project's own `ic_rza1_codec` (identical
    to docs/js/codec.js), so the extracted `main.application.bin` is bit-exact.
  * Icom regional/version builds RELOCATE code: a symbol keeps its byte-exact
    machine code but moves to a new VA, and its literal pools (absolute
    addresses) change. We therefore match each symbol by its RELOCATION-
    INVARIANT instruction prefix: the longest leading byte window that occurs
    exactly ONCE in the target image. A long unique window (tens of bytes) is
    astronomically unlikely to be a coincidence, and is cross-checked below.
  * The menu hook is found structurally: the single ARM `BL` whose decoded
    target equals the (independently relocated) `t28_fw_scan_0x3d` VA.
  * `osDelay` is a Thumb SVC wrapper sharing its tail with 6 siblings; it is
    disambiguated by ordinal position among wrappers carrying its prologue.
  * RAM/MMIO data anchors are confirmed by checking the J140 literal word is
    still referenced (as an aligned 32-bit literal) in the target image.

CLEAN-ROOM: Only cryptographic hashes, VAs, offsets and 4-byte opcodes are
emitted. No proprietary Icom code is copied into the output. NEVER commit the
input `.dat` files or the extracted images.

Usage:
  python3 tools/port_symbols.py --ref-dat 705J140.dat --target-dat 705E140.dat \
          --target-tag E140 --emit-ld firmware/rb3_backup_symbols_e140.ld \
          --emit-json port_E140.json
"""
from __future__ import annotations

import argparse
import hashlib
import json
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import ic_rza1_codec as codec  # noqa: E402

# ---------------------------------------------------------------------------
# Public J140 reference contract (already published in firmware/*.ld and *.c).
# ---------------------------------------------------------------------------
BASE_VA = 0x20005000
J140_MAIN_SHA256 = "d25971deae61ab0db52ed80338516119367887728da6e67a29d05710aceac4a9"

# ARM (AAPCS32) read-only stock symbols: name -> J140 VA
ARM_SYMBOLS = {
    "grp_fs_open":       0x201F2864,
    "grp_fs_close":      0x201F28BC,
    "grp_fs_read":       0x201F2914,
    "grp_fs_write":      0x201F296C,
    "grp_fs_sync_all":   0x201E9170,
    "grp_fs_unmount":    0x201F2ACC,
    "grp_fs_wait_raw":   0x201EF558,
    "t28_sync_wait":     0x200642C4,
    "l2c_clean_pa":      0x2012547C,
    "delay_us":          0x20005B6C,
    "riic0_eeprom_read": 0x2005BCB4,
    "wlan_flash_reset":  0x2006D908,
    "wlan_bus_acquire":  0x2006DA84,
    "rspi2_tx_rx":       0x2006A61C,
    "ic553_bus_acquire": 0x2006A2B0,
    "rspi4_tx_rx":       0x20069FC8,
    "t28_fw_scan_0x3d":  0x2006C69C,
}
OS_DELAY_THUMB_VA = 0x202D44D1          # bit0=1 -> Thumb
OS_DELAY_OFF = (OS_DELAY_THUMB_VA & ~1) - 0x20005000  # os_delay entry offset in J140
HOOK_VA = 0x20071F18                     # single BL t28_fw_scan in menu handler

# RAM / MMIO data anchors used by rb3_backup_j140_hal.c
RAM_ANCHORS = {
    "TX_INHIBIT_base (0x203806F5 |0x48 ; +1 |0x01)": 0x203806F5,
    "T28_SUPPRESS_EE base (0x203802BC, EE flag at +6)": 0x203802BC,
    "RIIC0_STATE": 0x20399F24,
    "EEPROM_MBOX": 0x20399F78,
}
MMIO_FIXED = {  # SoC peripherals: identical on every RZ/A1H IC-705 build
    "PSR2 (WI_PWS)": 0xFCFE3108,
    "WDT CSR/CNT/RCSR base": 0xFCFE0000,
}

MIN_SIGNATURE_BYTES = 24   # reject an auto-generated address below this window

J140_DAT_SHA256 = "2522f62211ad5fdb313e793f94bb0574a22327660bdbde47ba9124f424114e45"
REGION_APP_ID = {"J": "Q70RBTXTFUZ0LTF2", "E": "JEBA88IP1BQAY3AV"}

# Known official firmware identities (clean-room: hashes + anchors only). A
# target is accepted for a known tag ONLY on an exact match of all fields,
# which blocks e.g. `--target-dat 705E141.dat --target-tag E140`.
KNOWN_FIRMWARE = {
    "J140": {"dat_sha256": "2522f62211ad5fdb313e793f94bb0574a22327660bdbde47ba9124f424114e45",
             "main_sha256": "d25971deae61ab0db52ed80338516119367887728da6e67a29d05710aceac4a9",
             "app_id16": "Q70RBTXTFUZ0LTF2", "version": "V4.52-J00"},
    "J141": {"dat_sha256": "e28b01d20de35528eec16999b4ffae9cbb0a6d07e36e510099e1fb2042f7bb6d",
             "main_sha256": "dcdfd8badcba3b5e660c0b76cdac254ab8811abc1e4a1f7ca6298a7e1d18e131",
             "app_id16": "Q70RBTXTFUZ0LTF2", "version": "V4.61-J00"},
    "E140": {"dat_sha256": "132383f8388641d02d0fadaccf9878d01a1960fa77a028328f0eb33dcfbc147b",
             "main_sha256": "3df33f33de9b2754a86cc61608334e61364e409f5a8ce905f0fac0e42afd3b3c",
             "app_id16": "JEBA88IP1BQAY3AV", "version": "V4.52-E00"},
    "E141": {"dat_sha256": "707d40103806f15d757767c0859315200a58322b6f0e32a3e7c87d8467db74c6",
             "main_sha256": "c6dcce4721b373bce1554abdc6a00d74726b4214f7d20e2e146577504b2692a9",
             "app_id16": "JEBA88IP1BQAY3AV", "version": "V4.61-E00"},
}


# ---------------------------------------------------------------------------
def extract_image(dat_path: Path) -> bytes:
    image, _boot, _ctx = codec.extract(dat_path.read_bytes())
    return image


def derive_svc_signatures(ref_img: bytes):
    """Derive the osDelay SVC-wrapper search needles from the reference image
    AT RUNTIME (your own legally owned J140 .dat), so NO firmware bytes are
    embedded in this tool or committed to the repo. The 4-byte entry prologue
    and the 16-byte tail (just past the early relative BL) are generic
    CMSIS-RTOS wrapper boilerplate, used only as search anchors."""
    prologue = ref_img[OS_DELAY_OFF: OS_DELAY_OFF + 4]
    tail = ref_img[OS_DELAY_OFF + 8: OS_DELAY_OFF + 24]
    return tail, prologue


def count_occurrences(hay: bytes, needle: bytes, limit: int = 2) -> int:
    """Count OVERLAPPING occurrences of needle in hay, stopping at `limit`.
    (bytes.count() counts only non-overlapping matches, so a self-repeating
    signature such as b'ABAB...' could wrongly look unique.)"""
    n, pos = 0, hay.find(needle)
    while pos >= 0 and n < limit:
        n += 1
        pos = hay.find(needle, pos + 1)
    return n


def longest_unique_window(ref: bytes, tgt: bytes, off: int,
                          start: int = 8, cap: int = 192, step: int = 4):
    """Longest leading window ref[off+skip : off+skip+w] that occurs exactly
    once in the target AND exactly once in the reference (overlapping matches
    counted). Returns (win_len, tgt_off, skip) or None. Handles an early
    relative branch by retrying from a few byte offsets if the plain prefix
    diverges first."""
    for skip in (0, 4, 8, 12):
        w = start
        while off + skip + w <= len(ref) and w <= cap:
            sig = ref[off + skip: off + skip + w]
            ct, cr = count_occurrences(tgt, sig), count_occurrences(ref, sig)
            if ct == 0:
                break  # diverged before unique at this skip; try next skip
            if ct == 1 and cr == 1:
                found = (w, tgt.find(sig) - skip, skip)  # back up to entry
                w2 = w
                while off + skip + w2 + step <= len(ref) and w2 + step <= cap:
                    w2 += step
                    s2 = ref[off + skip: off + skip + w2]
                    if count_occurrences(tgt, s2) == 1 and count_occurrences(ref, s2) == 1:
                        found = (w2, tgt.find(s2) - skip, skip)
                    else:
                        break
                return found
            w += step
    return None


def decode_arm_bl_target(word: int, src_va: int):
    """Target of an ARM BL (immediate). Condition 0xF is the unconditional
    BLX (immediate) encoding (Thumb target, different arithmetic): not a BL."""
    if (word >> 28) == 0xF or (word & 0x0F000000) != 0x0B000000:
        return None
    imm = word & 0x00FFFFFF
    if imm & 0x800000:
        imm -= 0x1000000
    return src_va + 8 + (imm << 2)


def find_unique_bl_to(img: bytes, target_va: int):
    hits = []
    for o in range(0, len(img) - 3, 4):
        word = struct.unpack_from("<I", img, o)[0]
        if decode_arm_bl_target(word, BASE_VA + o) == target_va:
            hits.append(o)
    return hits


def svc_wrapper_entries(img: bytes, tail: bytes, prologue: bytes):
    tails, s = [], 0
    while True:
        p = img.find(tail, s)
        if p < 0:
            break
        tails.append(p)
        s = p + 1
    return sorted(p - 8 for p in tails if img[p - 8:p - 4] == prologue)


def aligned_word_refs(img: bytes, value: int):
    needle = struct.pack("<I", value)
    out, s = [], 0
    while True:
        p = img.find(needle, s)
        if p < 0:
            break
        if p % 4 == 0:
            out.append(BASE_VA + p)
        s = p + 1
    return out


# ---------------------------------------------------------------------------
def port(ref_img: bytes, tgt_img: bytes, tag: str) -> dict:
    out = {
        "target_tag": tag,
        "base_va": f"0x{BASE_VA:08x}",
        "reference_main_sha256": J140_MAIN_SHA256,
        "reference_main_sha256_ok":
            hashlib.sha256(ref_img).hexdigest() == J140_MAIN_SHA256,
        "target_main_size": len(tgt_img),
        "target_main_sha256": hashlib.sha256(tgt_img).hexdigest(),
        "app_id_anchor": {
            "va": f"0x{BASE_VA + 0x40:08x}",
            "id16": tgt_img[0x40:0x50].decode("latin1"),
            "version_string": tgt_img[0x50:0x60].decode("latin1", "replace"),
        },
        "arm_symbols": {},
        "warnings": [],
    }

    # ARM functions. A resolved address is accepted only above the minimum
    # unique-signature length; shorter matches are reported but left unresolved.
    for name, va in ARM_SYMBOLS.items():
        off = va - BASE_VA
        r = longest_unique_window(ref_img, tgt_img, off)
        if r and r[0] >= MIN_SIGNATURE_BYTES:
            w, toff, skip = r
            out["arm_symbols"][name] = {
                "j140_va": f"0x{va:08x}",
                "va": f"0x{BASE_VA + toff:08x}",
                "shift": toff - off,
                "unique_window_bytes": w,
                "skip": skip,
            }
        else:
            win = r[0] if r else 0
            out["arm_symbols"][name] = {"j140_va": f"0x{va:08x}", "va": None,
                                        "unique_window_bytes": win}
            out["warnings"].append(
                f"{name}: unique window {win}B < {MIN_SIGNATURE_BYTES}B minimum"
                if r else f"{name}: no unique window found")

    # os_delay (Thumb) by ordinal among SVC wrappers. Needles derived at
    # runtime from the reference image (no firmware bytes embedded here).
    svc_tail, svc_prologue = derive_svc_signatures(ref_img)
    ref_entries = svc_wrapper_entries(ref_img, svc_tail, svc_prologue)
    ref_od_off = (OS_DELAY_THUMB_VA & ~1) - BASE_VA
    tgt_entries = svc_wrapper_entries(tgt_img, svc_tail, svc_prologue)
    od = {"j140_va": f"0x{OS_DELAY_THUMB_VA:08x}", "va": None}
    if ref_od_off in ref_entries and len(tgt_entries) == len(ref_entries):
        idx = ref_entries.index(ref_od_off)
        tgt_off = tgt_entries[idx]
        va = BASE_VA + tgt_off
        od = {
            "j140_va": f"0x{OS_DELAY_THUMB_VA:08x}",
            "va_arm_even": f"0x{va:08x}",
            "va_thumb": f"0x{va | 1:08x}",
            "shift": tgt_off - ref_od_off,
            "ordinal": idx,
            "wrapper_count": len(tgt_entries),
            "mode": "thumb (call via bx-ip veneer, see rb3_backup_entry.S)",
        }
        # Semantic guard: the candidate must carry the same push prologue AND a
        # Thumb `svc #0` (00 df) at the same relative offset as the J140 wrapper
        # -> confirms it is an SVC wrapper, not merely the Nth tail match.
        # Thumb instructions are halfword-aligned: only accept an aligned svc.
        svc_rel = next((p for p in range(ref_od_off, ref_od_off + 48, 2)
                        if ref_img[p:p + 2] == b"\x00\xdf"), -1)
        svc_ok = (tgt_img[tgt_off:tgt_off + 4] == ref_img[ref_od_off:ref_od_off + 4]
                  and svc_rel >= 0
                  and tgt_img[tgt_off + (svc_rel - ref_od_off):
                              tgt_off + (svc_rel - ref_od_off) + 2] == b"\x00\xdf")
        od["semantic_svc_confirmed"] = bool(svc_ok)
        if not svc_ok:
            out["warnings"].append("os_delay: svc #0 semantic check failed")
        # Independent cross-check: a direct unique-window hit, when one exists,
        # must agree with the ordinal pick.
        direct = longest_unique_window(ref_img, tgt_img, ref_od_off)
        if direct and direct[0] >= MIN_SIGNATURE_BYTES:
            od["direct_window_va"] = f"0x{BASE_VA + direct[1]:08x}"
            od["ordinal_matches_direct"] = (direct[1] == tgt_off)
            if not od["ordinal_matches_direct"]:
                out["warnings"].append("os_delay: ordinal pick != direct window hit")
    else:
        out["warnings"].append("os_delay: wrapper enumeration inconclusive")
    out["os_delay"] = od

    # Hook site (unique BL -> relocated t28_fw_scan)
    t28_va = out["arm_symbols"]["t28_fw_scan_0x3d"].get("va")
    hook = {"j140_hook_va": f"0x{HOOK_VA:08x}", "hook_va": None}
    if t28_va:
        sites = find_unique_bl_to(tgt_img, int(t28_va, 16))
        if len(sites) == 1:
            o = sites[0]
            hook = {
                "j140_hook_va": f"0x{HOOK_VA:08x}",
                "hook_va": f"0x{BASE_VA + o:08x}",
                "expected_orig_opcode": tgt_img[o:o + 4].hex(),
                "shift": (BASE_VA + o) - HOOK_VA,
                "verified_unique_bl_to_t28_fw_scan": True,
            }
        else:
            out["warnings"].append(
                f"hook: expected 1 BL to t28_fw_scan, found {len(sites)}")
    out["hook"] = hook

    # RAM anchors: must still be referenced AND with the same reference count
    # as J140 (a changed count means the data layout around the anchor moved).
    out["ram_anchors"] = {}
    for label, val in RAM_ANCHORS.items():
        refs = aligned_word_refs(tgt_img, val)
        jrefs = aligned_word_refs(ref_img, val)
        out["ram_anchors"][label] = {
            "va": f"0x{val:08x}",
            "referenced_in_target": len(refs),
            "referenced_in_j140": len(jrefs),
            "carries_over": len(refs) > 0,
            "count_matches_j140": len(refs) == len(jrefs),
        }
        if len(refs) == 0:
            out["warnings"].append(f"RAM anchor {label} 0x{val:08x} not referenced")
        elif len(refs) != len(jrefs):
            out["warnings"].append(
                f"RAM anchor {label}: ref count {len(refs)} != J140 {len(jrefs)}")
    out["mmio_fixed"] = {k: f"0x{v:08x}" for k, v in MMIO_FIXED.items()}

    # Payload placement (after image end, 4 KiB aligned)
    end = BASE_VA + len(tgt_img)
    payload = (end + 0xFFF) & ~0xFFF
    out["payload"] = {
        "image_end_va": f"0x{end:08x}",
        "payload_va_candidate": f"0x{payload:08x}",
        "j140_payload_va": "0x2036A000",
        "ncbuf_base_j140": "0x209F3380",
        "note": "Verify payload_va is below runtime BSS/data and NCBUF survives WDT reset.",
    }
    return out


LD_HEADER = """/*
 * {ld_name} - CANDIDATE stock {tag} ARM ROM symbols for RB3-B5 (AUTO-GENERATED)
 *
 *   >>> hardware_verified: FALSE  —  static-analysis candidate only <<<
 *   Generated by tools/port_symbols.py via relocation-invariant signature
 *   matching from the hardware-verified J140 reference contract.
 *   Base image: extracted {tag} main.application.bin
 *   SHA-256:    {sha}
 *
 *   DO NOT flash a build using these addresses until full G1-G7 on-device
 *   verification is completed and documented. See docs_technical/
 *   PORT_ANALYSIS_J141_E140_E141.md for method, confidence and cross-checks.
 */

"""


def emit_ld(result: dict, tag: str) -> str:
    lines = [LD_HEADER.format(ld_name=f"rb3_backup_symbols_{tag.lower()}.ld",
                              tag=tag, sha=result["target_main_sha256"])]
    pre = tag.lower()
    for name, info in result["arm_symbols"].items():
        va = info["va"] or "0x00000000 /* UNRESOLVED */"
        lines.append(f"PROVIDE({pre}_{name:<16} = {va});  /* win="
                     f"{info.get('unique_window_bytes','?')}B skip="
                     f"{info.get('skip','?')} shift={info.get('shift','?'):+} */")
    od = result["os_delay"]
    if od.get("va_thumb"):
        lines.append("")
        lines.append(f"/* osDelay is Thumb-2; call via explicit bx-ip veneer "
                     f"(rb3_backup_entry.S). Entry 0x{int(od['va_thumb'],16)&~1:08x} "
                     f"(thumb {od['va_thumb']}). */")
    hk = result["hook"]
    if hk.get("hook_va"):
        lines.append("")
        lines.append(f"/* HOOK_VA = {hk['hook_va']} (expected stock opcode "
                     f"{hk['expected_orig_opcode']}, BL -> t28_fw_scan). */")
    pl = result.get("payload") or {}
    if pl.get("payload_va_candidate"):
        cand = int(pl["payload_va_candidate"], 16)
        end = int(pl["image_end_va"], 16)
        j140 = int(pl["j140_payload_va"], 16)
        lines.append("")
        if cand == j140:
            lines.append(f"/* PAYLOAD_VA candidate = 0x{cand:08x} (image end 0x{end:08x}); "
                         f"same as rb3_backup.ld RB3_CODE ORIGIN. */")
        else:
            lines.append(f"/* PAYLOAD_VA candidate = 0x{cand:08x} (image end 0x{end:08x}). "
                         f"rb3_backup.ld RB3_CODE ORIGIN 0x{j140:08x} overlaps this image by "
                         f"0x{end - j140:x} bytes: a build for this target MUST move RB3_CODE. */")
        lines.append(f"ASSERT(ORIGIN(RB3_CODE) >= 0x{cand:08x} && ADDR(.text) >= 0x{cand:08x},")
        lines.append(f'       "{tag}: RB3_CODE/.text below 0x{cand:08x} would overwrite the stock image");')
    lines.append("")
    lines.append("/* Build aliases: the HAL and rb3_backup_entry.S call the stock functions by")
    lines.append("   their J140 contract names; a TARGET build binds them to this map. */")
    for name in result["arm_symbols"]:
        lines.append(f"PROVIDE(j140_{name:<16} = {pre}_{name});")
    lines.append("")
    return "\n".join(lines)


REGION_CODE = {"J": "JP", "E": "EX"}


def emit_target_header(result: dict, tag: str) -> str:
    """Per-target C constants for firmware/rb3_target.h (candidate builds only)."""
    tag = tag.upper()
    anchor = result["app_id_anchor"]
    app_id, version = anchor["id16"], anchor["version_string"]
    for label, text in (("App-ID", app_id), ("version string", version)):
        if len(text) != 16 or not all(0x20 <= ord(c) < 0x7F and c not in '"\\' for c in text):
            raise SystemExit(f"Refusing to emit a header: {label} {text!r} is not 16 plain ASCII chars")
    region = REGION_CODE.get(tag[:1])
    if region is None:
        raise SystemExit(f"Refusing to emit a header: unknown region letter in tag {tag}")
    od = int(result["os_delay"]["va_thumb"], 16)
    if not od & 1:
        raise SystemExit("Refusing to emit a header: osDelay entry is not Thumb")
    guard = f"RB3_TARGET_{tag}_H"
    return "\n".join([
        "/*",
        f" * rb3_target_{tag.lower()}.h - CANDIDATE per-target build constants for {tag} (AUTO-GENERATED)",
        " *",
        " *   >>> hardware_verified: FALSE  -  static-analysis candidate only <<<",
        " *   Generated by tools/port_symbols.py from the extracted",
        f" *   {tag} main.application.bin, SHA-256:",
        f" *   {result['target_main_sha256']}",
        " *   Selected by firmware/rb3_target.h when built with make TARGET=" + tag + ".",
        " */",
        f"#ifndef {guard}",
        f"#define {guard}",
        "",
        f'#define RB3_TARGET_TAG      "{tag}"',
        f'#define RB3_TARGET_NAME     "IC-705-{region}-{tag}"',
        f'#define RB3_BUILD_ID        "{build_id(tag)}"',
        f'#define RB3_APP_ID          "{app_id}"',
        f'#define RB3_VERSION_ID      "{version}"',
        f"#define RB3_OS_DELAY_THUMB  0x{od:08X}",
        f"#define RB3_PAYLOAD_VA      0x{int(result['payload']['payload_va_candidate'], 16):08X}",
        f"#define RB3_HOOK_VA         0x{int(result['hook']['hook_va'], 16):08X}",
        "",
        f"#endif /* {guard} */",
        "",
    ])


def identity_problems(ref_dat_sha, ref_main_sha, tgt_dat_sha, tgt_main_sha,
                      app_id, version, tag, allow_new_target):
    """Pure identity check (no I/O): returns a list of problem strings, empty
    when the reference and target match the requested tag. Unit-testable."""
    tag = tag.upper()
    problems = []
    if ref_dat_sha != J140_DAT_SHA256:
        problems.append("reference container SHA-256")
    if ref_main_sha != J140_MAIN_SHA256:
        problems.append("reference ARM-image SHA-256")
    known = KNOWN_FIRMWARE.get(tag)
    if known:
        if tgt_dat_sha != known["dat_sha256"]:
            problems.append("target container SHA-256")
        if tgt_main_sha != known["main_sha256"]:
            problems.append("target main SHA-256")
        if app_id != known["app_id16"]:
            problems.append(f"target App-ID '{app_id}'")
        if known["version"] not in version:
            problems.append(f"target version '{version}'")
    elif not allow_new_target:
        problems.append(f"unknown tag '{tag}' (re-run with --allow-new-target)")
    else:
        exp = REGION_APP_ID.get(tag[:1])
        if exp and app_id != exp:
            problems.append(f"region/App-ID mismatch for tag '{tag}' "
                            f"(expected '{exp}', got '{app_id}')")
    return problems


def validate_identity(ref_raw, tgt_raw, tag, allow_new_target=False):
    """Fail-closed identity gate shared by the resolver and the verifier.
    Returns (ref_img, tgt_img) on success; raises SystemExit on any mismatch."""
    try:
        ref_img = codec.extract(ref_raw)[0]
        tgt_img = codec.extract(tgt_raw)[0]
    except Exception as exc:  # undecodable container is itself a rejection
        raise SystemExit(f"ERROR: could not decode a .dat container ({exc}).")
    problems = identity_problems(
        hashlib.sha256(ref_raw).hexdigest(), hashlib.sha256(ref_img).hexdigest(),
        hashlib.sha256(tgt_raw).hexdigest(), hashlib.sha256(tgt_img).hexdigest(),
        tgt_img[0x40:0x50].decode("latin1"),
        tgt_img[0x50:0x60].decode("latin1", "replace"), tag, allow_new_target)
    if problems:
        raise SystemExit("ERROR: identity validation failed: "
                         + "; ".join(problems) + ". No symbol map generated.")
    return ref_img, tgt_img


def blocking_failures(result):
    """Fail-closed: list the reasons a map must NOT be emitted/used."""
    bad = []
    for name, info in result["arm_symbols"].items():
        if not info.get("va"):
            bad.append(f"unresolved ARM symbol {name} "
                       f"(window {info.get('unique_window_bytes', 0)}B)")
    od = result["os_delay"]
    if not od.get("va_thumb"):
        bad.append("unresolved os_delay")
    elif not od.get("semantic_svc_confirmed"):
        bad.append("os_delay svc #0 semantic check failed")
    if od.get("ordinal_matches_direct") is False:
        bad.append("os_delay ordinal pick disagrees with the direct window hit")
    if not result["hook"].get("hook_va"):
        bad.append("hook site not uniquely resolved")
    for label, a in result["ram_anchors"].items():
        if not a["carries_over"]:
            bad.append(f"RAM anchor not referenced: {label}")
        elif a.get("count_matches_j140") is False:
            bad.append(f"RAM anchor reference count differs from J140: {label}")
    # Catch-all: any resolver warning not covered above still blocks.
    if not bad and result.get("warnings"):
        bad.extend(f"resolver warning: {w}" for w in result["warnings"])
    return bad


def build_id(tag: str) -> str:
    revision = "V5.1" if tag == "E141" else "V5"
    return f"RB3-DEDICATED-BACKUP-FINAL-{tag}-{revision}"


def main() -> None:
    ap = argparse.ArgumentParser(description="Clean-room RB3-B5 symbol relocator")
    ap.add_argument("--ref-dat", type=Path, required=True,
                    help="Local unmodified reference 705J140.dat (never commit)")
    ap.add_argument("--target-dat", type=Path, required=True,
                    help="Local unmodified target .dat to port to (never commit)")
    ap.add_argument("--target-tag", required=True, help="e.g. E140, E141, J141")
    ap.add_argument("--emit-ld", type=Path, help="Write a candidate symbols .ld")
    ap.add_argument("--emit-json", type=Path, help="Write the full JSON map")
    ap.add_argument("--emit-h", type=Path, help="Write the per-target C header "
                    "(firmware/rb3_target_<tag>.h)")
    ap.add_argument("--allow-new-target", action="store_true",
                    help="permit a target .dat whose tag is not in the known-"
                         "firmware table (region/App-ID consistency still enforced)")
    args = ap.parse_args()

    # --- fail-closed identity gates: a wrong reference, or a target that does
    # not match its tag, ABORTS before anything is produced. ---
    tag = args.target_tag.upper()
    ref_img, tgt_img = validate_identity(
        args.ref_dat.read_bytes(), args.target_dat.read_bytes(),
        tag, args.allow_new_target)

    result = port(ref_img, tgt_img, tag)

    # fail-closed: never emit a usable map (or exit 0) when something mandatory
    # is unresolved. Unresolved symbols must not yield a linker map.
    blocking = blocking_failures(result)
    if blocking:
        for b in blocking:
            print(f"ERROR: {b}", file=sys.stderr)
        raise SystemExit(f"Refusing to emit a map: {len(blocking)} blocking "
                         f"failure(s). Nothing written.")

    if args.emit_json:
        args.emit_json.write_text(json.dumps(result, indent=2) + "\n")
    if args.emit_ld:
        args.emit_ld.write_text(emit_ld(result, tag))
    if args.emit_h:
        args.emit_h.write_text(emit_target_header(result, tag))

    # concise human summary
    print(f"# Port {tag}: identity VERIFIED against known-firmware table | "
          f"app_id='{result['app_id_anchor']['id16']}' "
          f"ver='{result['app_id_anchor']['version_string']}' "
          f"main_sha256={result['target_main_sha256'][:16]}…")
    for name, info in result["arm_symbols"].items():
        print(f"  {name:18s} {info['va']}  (win="
              f"{info.get('unique_window_bytes','?')}B skip={info.get('skip','?')})")
    od = result["os_delay"]
    print(f"  {'os_delay':18s} {od.get('va_thumb','FAIL')}  "
          f"(ordinal, svc_confirmed={od.get('semantic_svc_confirmed')}, "
          f"direct_match={od.get('ordinal_matches_direct', 'n/a')})")
    print(f"  HOOK_VA            {result['hook'].get('hook_va','FAIL')} "
          f"opcode={result['hook'].get('expected_orig_opcode','?')}")
    print(f"  payload candidate  {result['payload']['payload_va_candidate']}")
    for lbl, a in result["ram_anchors"].items():
        print(f"  RAM {a['va']} carries_over={a['carries_over']} "
              f"(refs={a['referenced_in_target']})  [{lbl}]")
    if result["warnings"]:
        print("  WARNINGS:", *result["warnings"], sep="\n    - ")


if __name__ == "__main__":
    main()
