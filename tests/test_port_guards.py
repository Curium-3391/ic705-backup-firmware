#!/usr/bin/env python3
"""Negative / fail-closed regression tests for the port tooling.

Every check runs WITHOUT any firmware image: the identity logic, the blocking
logic, the signature-window contract and the disassembly comparator are driven
with small synthetic ARM/Thumb buffers, so a regression that re-opens a
fail-closed gate is caught in CI.

Tests that need capstone are skipped when it is absent; with REQUIRE_CAPSTONE=1
(set in CI) a skip is a failure, so they can never be silently bypassed.

Optional firmware-backed checks (never in CI; your own legally owned files):
  IC705_J140_DAT=<705J140.dat>   identity E2E
  + IC705_E140_DAT / IC705_E141_DAT / IC705_J141_DAT
                                 committed .ld and target headers == resolver
                                 output, verifier passes, (E140) injected
                                 faults are rejected, candidate patches apply
                                 and change only the hook and the payload
  IC705_TOOLCHAIN_E2E=1          with arm-none-eabi-gcc on PATH: build all four
                                 targets, check payload references, compare
                                 with the committed payloads (same compiler)
"""
import os
import pathlib
import struct
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import port_symbols as ps  # noqa: E402

E140 = ps.KNOWN_FIRMWARE["E140"]
E141 = ps.KNOWN_FIRMWARE["E141"]
GOOD = dict(ref_dat=ps.J140_DAT_SHA256, ref_main=ps.J140_MAIN_SHA256,
            tgt_dat=E140["dat_sha256"], tgt_main=E140["main_sha256"],
            app=E140["app_id16"], ver="SX4075 V4.52-E00", tag="E140", allow=False)

# A32 encodings used by the synthetic buffers (little-endian words).
LDR_R0_PC0 = 0xE59F0000      # ldr  r0, [pc, #0]      -> word at +8
LDR_R1_PC0 = 0xE59F1000      # ldr  r1, [pc, #0]
LDR_R0_PCM4 = 0xE51F0004     # ldr  r0, [pc, #-4]
BX_LR = 0xE12FFF1E           # bx   lr
NOP = 0xE320F000             # nop


class _Skip(Exception):
    pass


def _vp():
    import importlib.util
    if importlib.util.find_spec("capstone") is None:
        raise _Skip("capstone not installed")
    import verify_port
    return verify_port


def _words(*ws):
    return b"".join(struct.pack("<I", w) for w in ws)


def _problems(**over):
    d = {**GOOD, **over}
    return ps.identity_problems(d["ref_dat"], d["ref_main"], d["tgt_dat"],
                                d["tgt_main"], d["app"], d["ver"], d["tag"],
                                d["allow"])


# ---------------------------------------------------------------- identity
def test_identity_accepts_correct_e140():
    assert _problems() == []


def test_identity_rejects_wrong_reference_container():
    assert "reference container SHA-256" in _problems(ref_dat="00" * 32)


def test_identity_rejects_wrong_reference_image():
    assert "reference ARM-image SHA-256" in _problems(ref_main="00" * 32)


def test_identity_rejects_e141_dat_under_e140_tag():
    p = _problems(tgt_dat=E141["dat_sha256"], tgt_main=E141["main_sha256"],
                  ver="SX4075 V4.61-E00")
    assert p and any("target" in x for x in p)


def test_identity_rejects_wrong_app_id():
    assert any("App-ID" in x for x in _problems(app="Q70RBTXTFUZ0LTF2"))


def test_identity_rejects_unknown_tag_without_flag():
    assert any("unknown tag" in x for x in _problems(tag="E999"))


def test_identity_new_tag_allowed_when_region_matches():
    assert _problems(tag="E999", allow=True) == []


def test_identity_new_tag_blocked_on_region_mismatch():
    assert _problems(tag="J999", allow=True)


# ---------------------------------------------------------------- resolver
def test_minimum_signature_threshold():
    assert ps.MIN_SIGNATURE_BYTES >= 24


def test_longest_unique_window_records_skip():
    ref = bytes(range(200))
    tgt = b"\xff" * 50 + ref[0:40] + b"\xee" * 50
    r = ps.longest_unique_window(ref, tgt, 0)
    assert r is not None and len(r) == 3 and r[2] == 0 and r[0] >= 8


def test_count_occurrences_counts_overlapping_matches():
    assert ps.count_occurrences(b"ABABA", b"ABA") == 2
    assert b"ABABA".count(b"ABA") == 1          # why bytes.count() is not enough


def test_self_overlapping_signature_is_not_unique():
    # b"AB"*4 occurs twice (overlapping) in b"AB"*5: never treated as unique.
    ref = b"AB" * 4 + bytes(range(100, 180))
    tgt = b"AB" * 5 + b"\x00" * 40
    assert ps.longest_unique_window(ref, tgt, 0) is None


def test_window_must_be_unique_in_reference_too():
    s = bytes(range(40))
    ref = s + s + b"\x01" * 16                   # duplicated in the reference
    tgt = b"\xff" * 10 + s + b"\xee" * 10        # once in the target
    assert ps.longest_unique_window(ref, tgt, 0) is None


def test_bl_decoder_ignores_blx_condition_0xf():
    assert ps.decode_arm_bl_target(0xFB000000, 0x1000) is None
    assert ps.decode_arm_bl_target(0xEB000000, 0x1000) == 0x1008


def _blk(**over):
    base = {
        "arm_symbols": {n: {"va": "0x1"} for n in ps.ARM_SYMBOLS},
        "os_delay": {"va_thumb": "0x1", "semantic_svc_confirmed": True},
        "hook": {"hook_va": "0x1"},
        "ram_anchors": {k: {"carries_over": True, "count_matches_j140": True}
                        for k in ps.RAM_ANCHORS},
    }
    base.update(over)
    return ps.blocking_failures(base)


def test_blocking_none_when_all_resolved():
    assert _blk() == []


def test_blocking_on_unresolved_symbol():
    syms = {n: {"va": "0x1"} for n in ps.ARM_SYMBOLS}
    syms["grp_fs_open"] = {"va": None, "unique_window_bytes": 12}
    assert any("grp_fs_open" in x for x in _blk(arm_symbols=syms))


def test_blocking_on_osdelay_not_confirmed():
    assert any("os_delay" in x for x in
               _blk(os_delay={"va_thumb": "0x1", "semantic_svc_confirmed": False}))


def test_blocking_on_osdelay_ordinal_disagreement():
    assert any("ordinal" in x for x in
               _blk(os_delay={"va_thumb": "0x1", "semantic_svc_confirmed": True,
                              "ordinal_matches_direct": False}))


def test_blocking_on_missing_hook():
    assert any("hook" in x for x in _blk(hook={"hook_va": None}))


def test_blocking_on_anchor_not_referenced():
    anc = {k: {"carries_over": True, "count_matches_j140": True} for k in ps.RAM_ANCHORS}
    anc[next(iter(anc))] = {"carries_over": False}
    assert _blk(ram_anchors=anc)


def test_blocking_on_anchor_count_mismatch():
    anc = {k: {"carries_over": True, "count_matches_j140": True} for k in ps.RAM_ANCHORS}
    anc[next(iter(anc))] = {"carries_over": True, "count_matches_j140": False}
    assert any("count" in x for x in _blk(ram_anchors=anc))


def test_blocking_catches_any_unclassified_warning():
    assert any("warning" in x for x in _blk(warnings=["something new"]))


def _emit_with_payload(image_end):
    cand = (image_end + 0xFFF) & ~0xFFF
    res = {"target_main_sha256": "00" * 32, "arm_symbols": {}, "os_delay": {}, "hook": {},
           "payload": {"image_end_va": f"0x{image_end:08x}",
                       "payload_va_candidate": f"0x{cand:08x}",
                       "j140_payload_va": "0x2036A000"}}
    return ps.emit_ld(res, "E999")


def test_emitted_ld_guards_payload_origin_with_linker_assert():
    ld = _emit_with_payload(0x2036A1A0)                     # E141-like overlap
    assert "ASSERT(ORIGIN(RB3_CODE) >= 0x2036b000 && ADDR(.text) >= 0x2036b000" in ld
    assert "MUST move RB3_CODE" in ld
    ld = _emit_with_payload(0x20369E60)                     # fits below 0x2036A000
    assert "ASSERT(ORIGIN(RB3_CODE) >= 0x2036a000" in ld


def test_linker_refuses_overlapping_payload_origin():
    # Real GNU ld run on firmware/rb3_backup.ld with an overlapping symbol map.
    # Needs host binutils (present on GitHub runners); silently skipped otherwise.
    import shutil
    if not (shutil.which("as") and shutil.which("ld")):
        print("  (no host binutils: link check not run)")
        return
    main = (ROOT / "firmware" / "rb3_backup.ld").read_text()
    with tempfile.TemporaryDirectory() as tmp:
        t = pathlib.Path(tmp)
        (t / "a.s").write_text(".text\n.globl rb3b_t28_trampoline_0x3d\n"
                               "rb3b_t28_trampoline_0x3d: nop\n")
        subprocess.run(["as", "a.s", "-o", "a.o"], cwd=t, check=True)
        (t / "rb3_backup_symbols.ld").write_text(_emit_with_payload(0x2036A1A0))

        def link(origin):
            (t / "main.ld").write_text(
                main.replace("ORIGIN = 0x2036A000", f"ORIGIN = {origin}")
                    .replace(".text 0x2036A000", f".text {origin}"))
            return subprocess.run(["ld", "-L", ".", "-T", "main.ld", "a.o", "-o", "o.elf"],
                                  cwd=t, capture_output=True, text=True)
        bad = link("0x2036A000")
        assert bad.returncode != 0 and "would overwrite the stock image" in bad.stderr, bad.stderr
        assert link("0x2036B000").returncode == 0


# ------------------------------------------------------- literal classification
def test_literal_verdict_identical_is_proof():
    assert _vp().literal_verdict(0x20380000, 0x20380000, {}, {}, 0, 0) == "proof"


def test_literal_verdict_moved_anchor_is_rejected():
    vp = _vp()
    anchor = next(iter(vp.ANCHOR_VALUES))
    assert vp.literal_verdict(anchor, anchor + 4, {}, {}, 0, 0) == "anchor"


def test_literal_verdict_unreconcilable_fails():
    assert _vp().literal_verdict(0xAABBCCDD, 0x11223344, {}, {}, 0, 0) == "fail"


def test_literal_verdict_missing_word_is_rejected_before_equality():
    vp = _vp()
    assert vp.literal_verdict(None, None, {}, {}, 0, 0) == "unreadable"
    assert vp.literal_verdict(None, 0x1234, {}, {}, 0, 0) == "unreadable"
    assert vp.literal_verdict(0x1234, None, {}, {}, 0, 0) == "unreadable"


# ---------------------------------------------------------- comparator (ARM)
def test_verify_func_rejects_empty_disassembly():
    vp = _vp()
    r = vp.verify_func(b"", b"", "x", vp.BASE, vp.BASE, {}, {})
    assert "empty disassembly" in r["issues"]


def test_verify_func_flags_same_ldr_encoding_different_literal():
    vp = _vp()
    anchor = next(iter(vp.ANCHOR_VALUES))
    J = _words(LDR_R0_PC0, BX_LR, anchor)
    E = _words(LDR_R0_PC0, BX_LR, anchor + 4)   # identical ldr; pool word moved
    r = vp.verify_func(J, E, "t", vp.BASE, vp.BASE, {}, {})
    assert any("HAL-ANCHOR MOVED" in x for x in r["issues"]), r["issues"]
    assert r["encoding_identical"] >= 1


def test_same_pool_word_different_destination_register_fails():
    # Reviewer case: ldr r0,[pc,#0] vs ldr r1,[pc,#0] loading the same word.
    vp = _vp()
    J = _words(LDR_R0_PC0, BX_LR, 0x12345678)
    E = _words(LDR_R1_PC0, BX_LR, 0x12345678)
    r = vp.verify_func(J, E, "t", vp.BASE, vp.BASE, {}, {})
    assert any("operands differ" in x for x in r["issues"]), r["issues"]
    assert r["proven"] < 2                    # the literal is NOT counted as proven


def test_unreadable_pool_word_both_sides_fails_without_crash():
    vp = _vp()
    J = E = _words(LDR_R0_PC0, BX_LR)          # pool word at +8 is past the end
    r = vp.verify_func(J, E, "t", vp.BASE, vp.BASE, {}, {})
    assert any("unreadable literal word" in x and "J:unreadable E:unreadable" in x
               for x in r["issues"]), r["issues"]


def test_unreadable_pool_word_target_side_fails():
    vp = _vp()
    J = _words(LDR_R0_PC0, BX_LR, 0x12345678)
    E = _words(LDR_R0_PC0, BX_LR)
    r = vp.verify_func(J, E, "t", vp.BASE, vp.BASE, {}, {})
    assert any("E:unreadable" in x for x in r["issues"]), r["issues"]


def test_unreadable_pool_word_reference_side_fails():
    vp = _vp()
    J = _words(LDR_R0_PC0, BX_LR)
    E = _words(LDR_R0_PC0, BX_LR, 0x12345678)
    r = vp.verify_func(J, E, "t", vp.BASE, vp.BASE, {}, {})
    assert any("J:unreadable" in x for x in r["issues"]), r["issues"]


def test_literal_address_sign_is_decoded_from_the_encoding():
    vp = _vp()
    for word, expect in ((LDR_R0_PC0 | 4, 12), (LDR_R0_PCM4, 4)):
        ins = next(vp._md.disasm(_words(word), vp.BASE))
        assert vp._pc_mem(ins, vp.MODE_ARM) == (vp.BASE + expect, 4)


def test_thumb_literal_uses_word_aligned_pc():
    vp = _vp()
    # 16-bit `ldr r0,[pc,#4]` at an address = 2 (mod 4): Align(pc,4) + 4
    code = bytes.fromhex("00bf") + struct.pack("<H", 0x4801)
    ins = list(vp._mt.disasm(code, vp.BASE))[1]
    assert vp._pc_mem(ins, vp.MODE_THUMB) == (((vp.BASE + 2 + 4) & ~3) + 4, 4)
    # 32-bit `ldr.w ip,[pc,#-8]`
    ins = next(vp._mt.disasm(bytes.fromhex("5ff808c0"), vp.BASE))
    assert vp._pc_mem(ins, vp.MODE_THUMB) == (((vp.BASE + 4) & ~3) - 8, 4)


def test_unsupported_pc_relative_forms_fail_closed():
    vp = _vp()
    forms = {"ldrb r0,[pc,#0]": 0xE5DF0000, "ldrh r0,[pc,#0]": 0xE1DF00B0,
             "ldrd r0,r1,[pc,#0]": 0xE1CF00D0, "ldr r0,[pc,r1]": 0xE79F0001,
             "str r0,[pc,#0]": 0xE58F0000, "mov r0,pc": 0xE1A0000F}
    for label, word in forms.items():
        buf = _words(word, BX_LR, 0x11111111, 0x22222222)
        r = vp.verify_func(buf, buf, "t", vp.BASE, vp.BASE, {}, {})
        assert any("unsupported" in x for x in r["issues"]), (label, r["issues"])


def test_adr_pointing_to_same_data_passes():
    vp = _vp()
    data = b"C:\\IC-705\\IC-705\x00\x00\x00\x00"
    J = E = _words(0xE28F0000, BX_LR) + data   # add r0, pc, #0  -> +8
    r = vp.verify_func(J, E, "t", vp.BASE, vp.BASE, {}, {})
    assert r["issues"] == [] and r["adr"] == [1, 1], r


def test_adr_pointing_to_different_data_fails():
    vp = _vp()
    J = _words(0xE28F0000, BX_LR) + b"C:\\IC-705\\IC-705\x00\x00\x00\x00"
    E = _words(0xE28F0000, BX_LR) + b"D:\\IC-705\\IC-705\x00\x00\x00\x00"
    r = vp.verify_func(J, E, "t", vp.BASE, vp.BASE, {}, {})
    assert any("points to different data" in x for x in r["issues"]), r["issues"]


def test_adr_rotated_immediate_is_decoded():
    vp = _vp()
    ins = next(vp._md.disasm(_words(0xE28F0B01), vp.BASE))   # add r0, pc, #0x400
    assert vp._pc_arith(ins, vp.MODE_ARM) == vp.BASE + 8 + 0x400


def test_same_pointer_value_different_pointee_fails():
    vp = _vp()
    ptr = vp.BASE + 0x10
    J = _words(LDR_R0_PC0, BX_LR, ptr, NOP) + b"A" * 16
    E = _words(LDR_R0_PC0, BX_LR, ptr, NOP) + b"B" * 16
    r = vp.verify_func(J, E, "t", vp.BASE, vp.BASE, {}, {})
    assert any("does not correspond" in x for x in r["issues"]), r["issues"]


def _bl_to_callee(callee):
    # bl +0x10 ; bx lr ; nop ; nop ; <callee>
    return _words(0xEB000002, BX_LR, NOP, NOP) + _words(*callee)


def test_identical_bl_encoding_with_different_callee_body_fails():
    vp = _vp()
    J = _bl_to_callee((0xE3A00001, BX_LR))       # mov r0, #1
    E = _bl_to_callee((0xE3A00002, BX_LR))       # mov r0, #2
    r = vp.verify_func(J, E, "t", vp.BASE, vp.BASE, {}, {})
    assert any("does not correspond" in x for x in r["issues"]), r["issues"]


def test_identical_bl_encoding_with_same_callee_body_passes():
    vp = _vp()
    J = E = _bl_to_callee((0xE3A00001, BX_LR))
    r = vp.verify_func(J, E, "t", vp.BASE, vp.BASE, {}, {})
    assert r["issues"] == [] and r["bl"] == [1, 1], r


def test_writeback_difference_is_rejected():
    vp = _vp()
    J = _words(0xE5910004, BX_LR)                # ldr r0, [r1, #4]
    E = _words(0xE5B10004, BX_LR)                # ldr r0, [r1, #4]!
    r = vp.verify_func(J, E, "t", vp.BASE, vp.BASE, {}, {})
    assert any("operands differ" in x for x in r["issues"]), r["issues"]


def test_window_ending_on_undecodable_bytes_fails():
    vp = _vp()
    buf = _words(NOP, 0xFFFFFFFF)
    r = vp.verify_func(buf, buf, "t", vp.BASE, vp.BASE, {}, {})
    assert any("undecodable" in x for x in r["issues"]), r["issues"]


def _flag_image(field, mask):
    # ldr r0,[pc,#8]; ldrb r1,[r0,#field]; tst r1,#mask; bx lr; <pool: anchor>
    vp = _vp()
    anchor = 0x203806F5
    return vp, anchor, _words(0xE59F0008, 0xE5D01000 | field, 0xE3110000 | mask, BX_LR, anchor)


def test_flag_profile_sees_load_field_and_mask():
    vp, anchor, img = _flag_image(0, 0x48)
    prof, noise = vp.flag_profile(img, anchor, vp.literal_load_sites(img))
    assert prof[("load", vp.MODE_ARM)] == 1 and noise == 0
    assert prof[("access", "ldrb", 0)] == 1
    assert prof[("test", 0, "tst", 0x48)] == 1


def test_flag_profile_detects_changed_mask_and_field():
    vp, anchor, ref = _flag_image(0, 0x48)
    base = vp.flag_profile(ref, anchor, vp.literal_load_sites(ref))[0]
    for field, mask in ((0, 0x40), (1, 0x48)):
        _, _, img = _flag_image(field, mask)
        assert vp.flag_profile(img, anchor, vp.literal_load_sites(img))[0] != base


def test_consumer_list_covers_every_hal_flag_dependency():
    vp = _vp()
    need = {"tx_inhibit_gate", "ee_suppress_flag_read", "ee_flush_gate", "ee_flush_a",
            "ee_flush_b", "shutdown_ee_commit", "eeprom_mailbox", "eeprom_stripe"}
    assert need <= set(vp.STOCK_CONSUMERS)
    assert {0x203806F5, 0x203806F6, 0x203802BC, 0x203802C2,
            0x20399F24, 0x20399F78} <= set(vp.FLAG_VALUES)


def test_scatter_bss_spanning_payload_is_detected():
    vp = _vp()
    end = 0x20369ABC
    copy_h, zero_h = 0x200052EC, 0x200052FC
    payload = (vp.CODE_ORIGIN, vp.CODE_ORIGIN + vp.CODE_LEN)
    good = [(0x20367B78, 0x20380000, 0x1F44, copy_h), (end, 0x20381F44, 0x4AEEFC, zero_h)]
    assert vp.scatter_copy_handlers(good, end) == {copy_h}
    assert vp.scatter_conflicts(good, end, [payload], {copy_h}) == []
    # a .bss that starts below the payload and runs across it: no literal points
    # inside the window, only the table reveals it
    bad = good + [(0x20360000, 0x20360000, 0x20000, zero_h)]
    assert any("overlaps" in x for x in vp.scatter_conflicts(bad, end, [payload], {copy_h}))
    # NCBUF directly after the last region (as on J140) is not an overlap
    edge = [(0x2084C000, 0x2084C000, vp.NCBUF - 0x2084C000, zero_h)]
    assert vp.scatter_conflicts(edge, end, [(vp.NCBUF, vp.NCBUF + vp.NCBUF_LEN)], {copy_h}) == []


def test_scatter_copy_source_outside_image_is_detected():
    vp = _vp()
    end = 0x20369ABC
    r = [(0x20369000, 0x20380000, 0x2000, 0x200052EC)]
    assert any("copy source" in x for x in vp.scatter_conflicts(r, end, [], {0x200052EC}))


# -------------------------------------------------------- comparator (Thumb)
def test_osdelay_window_with_svc_passes():
    vp = _vp()
    code = bytes.fromhex("10b5" "00df" "10bd")   # push {r4,lr}; svc #0; pop {r4,pc}
    r = vp.verify_osdelay(code, code, vp.BASE, vp.BASE, {}, {})
    assert r["issues"] == [], r["issues"]


def test_osdelay_window_without_svc_fails():
    vp = _vp()
    code = bytes.fromhex("10b5" "00bf" "10bd")   # push; nop; pop
    r = vp.verify_osdelay(code, code, vp.BASE, vp.BASE, {}, {})
    assert any("svc" in x for x in r["issues"]), r["issues"]


def test_osdelay_svc_number_difference_fails():
    vp = _vp()
    J = bytes.fromhex("10b5" "00df" "10bd")
    E = bytes.fromhex("10b5" "01df" "10bd")      # svc #1
    r = vp.verify_osdelay(J, E, vp.BASE, vp.BASE, {}, {})
    assert any("operands differ" in x for x in r["issues"]), r["issues"]


# ------------------------------------------------ candidate builds (no toolchain)
CANDIDATES = ("J141", "E140", "E141")


def _target_header(tag):
    import re
    text = (ROOT / "firmware" / f"rb3_target_{tag.lower()}.h").read_text()
    return {k: v.strip('"') for k, v in
            re.findall(r'#define (RB3_\w+)[ \t]+("[^"\n]*"|\S+)', text)}


def _target_syms(tag):
    import re
    text = (ROOT / "firmware" / ("rb3_backup_symbols.ld" if tag == "J140"
                                 else f"rb3_backup_symbols_{tag.lower()}.ld")).read_text()
    pre = tag.lower()
    return {m[0]: int(m[1], 16) for m in
            re.findall(rf"PROVIDE\({pre}_(\w+)\s*=\s*(0x[0-9a-fA-F]+)\)", text)}


def _bl_target(word, at):
    return at + 8 + ((((word & 0xFFFFFF) ^ 0x800000) - 0x800000) * 4)


def test_target_headers_match_symbol_maps_and_index():
    import json
    index = json.loads((ROOT / "docs/patches/index.json").read_text(encoding="utf-8"))
    for tag in CANDIDATES:
        h = _target_header(tag)
        kf = ps.KNOWN_FIRMWARE[tag]
        assert h["RB3_TARGET_TAG"] == tag and h["RB3_APP_ID"] == kf["app_id16"]
        assert h["RB3_VERSION_ID"].endswith(kf["version"]) and len(h["RB3_VERSION_ID"]) == 16
        revision = "V5.1" if tag == "E141" else "V5"
        assert h["RB3_BUILD_ID"] == f"RB3-DEDICATED-BACKUP-FINAL-{tag}-{revision}"
        u = next(u for u in index["unsupported_regions_seeking_contributors"]
                 if u["input"]["file"] == f"705{tag}.dat")
        cs = u["port_status"]["candidate_symbols"]
        assert int(h["RB3_OS_DELAY_THUMB"], 16) == int(cs["os_delay_thumb"], 16)
        assert int(h["RB3_HOOK_VA"], 16) == int(cs["HOOK_VA"], 16)
        assert int(h["RB3_PAYLOAD_VA"], 16) == int(cs["PAYLOAD_VA_candidate"], 16)
        assert _target_syms(tag) == {k: int(v, 16) for k, v in cs.items() if k in ps.ARM_SYMBOLS}


def test_candidate_ld_aliases_every_contract_symbol():
    import re
    for tag in CANDIDATES:
        text = (ROOT / "firmware" / f"rb3_backup_symbols_{tag.lower()}.ld").read_text()
        alias = dict(re.findall(r"PROVIDE\(j140_(\w+)\s*=\s*(\w+)\);", text))
        assert alias == {n: f"{tag.lower()}_{n}" for n in ps.ARM_SYMBOLS}, tag
        assert "ASSERT(ORIGIN(RB3_CODE) >=" in text


def test_candidate_patches_are_consistent_and_never_verified():
    import hashlib
    import json
    index = json.loads((ROOT / "docs/patches/index.json").read_text(encoding="utf-8"))
    assert {r["input"]["file"] for r in index["releases"]} == {"705J140.dat"}
    j140 = _target_syms("J140")
    j_od = 0x202D44D1
    for tag in CANDIDATES:
        patch = json.loads((ROOT / f"docs/patches/705{tag}_rb3_b5.json").read_text(encoding="utf-8"))
        h, syms, kf = _target_header(tag), _target_syms(tag), ps.KNOWN_FIRMWARE[tag]
        assert patch["hardware_verified"] is False and "NOT HARDWARE VERIFIED" in patch["description"]
        assert patch["input"]["sha256"] == kf["dat_sha256"]
        assert patch["input"]["main_sha256"] == kf["main_sha256"]
        hook, body = patch["ops"]
        hook_va, pay_va = int(h["RB3_HOOK_VA"], 16), int(h["RB3_PAYLOAD_VA"], 16)
        assert int(hook["at"], 16) == hook_va and hook["expected_orig_hex"] == "dfe9ffeb"
        w = int.from_bytes(bytes.fromhex(hook["hex"]), "little")
        assert w >> 24 == 0xEB and _bl_target(w, hook_va) == pay_va
        payload = bytes.fromhex(body["hex"])
        assert int(body["at"], 16) == pay_va and len(payload) <= 0x4000
        assert hashlib.sha256(payload).hexdigest() == patch["output"]["payload_sha256"]
        assert payload[:4] == bytes.fromhex("10402de9")                 # push {r4, lr}
        tail = int.from_bytes(payload[12:16], "little")
        assert tail >> 24 == 0xEA and _bl_target(tail, pay_va + 12) == syms["t28_fw_scan_0x3d"]
        jonly = {v for k, v in j140.items() if v != syms[k]} | {j_od}
        words = {int.from_bytes(payload[i:i + 4], "little") for i in range(0, len(payload) - 3, 4)}
        assert not (words & jonly), f"{tag}: J140 address left in payload {sorted(words & jonly)}"
        assert int(h["RB3_OS_DELAY_THUMB"], 16) in words
        for text in (h["RB3_BUILD_ID"], h["RB3_APP_ID"], h["RB3_VERSION_ID"], h["RB3_TARGET_NAME"]):
            assert text.encode() in payload, (tag, text)
        assert b"FINAL-J140-V5" not in payload and b"IC-705-JP-J140" not in payload
        u = next(u for u in index["unsupported_regions_seeking_contributors"]
                 if u["input"]["file"] == f"705{tag}.dat")
        assert u["port_status"]["candidate_patch_file"] == f"705{tag}_rb3_b5.json"
        assert u["port_status"]["candidate_output_sha256"] == patch["output"]["sha256"]


def test_cli_patcher_refuses_unverified_candidates():
    import json
    import patch_dat
    patch = json.loads((ROOT / "docs/patches/705E140_rb3_b5.json").read_text(encoding="utf-8"))
    assert patch_dat.unverified_refusal(patch, False)
    assert patch_dat.unverified_refusal(patch, True) is None
    j = json.loads((ROOT / "docs/patches/705J140_rb3_b5.json").read_text(encoding="utf-8"))
    assert patch_dat.unverified_refusal(j, False) is None
    assert patch_dat.unverified_refusal({**j, "hardware_verified": "true"}, False)


def test_makefile_target_list_and_payload_hashes():
    import json
    mk = (ROOT / "firmware" / "Makefile").read_text()
    assert "$(filter $(TARGET),J141 E140 E141)" in mk
    assert "EXPECTED_SHA256 := 882e500c8617f9e116662198ea770979ed1020bd3fe9a0a4ee977bc2ae25d294" in mk
    j = json.loads((ROOT / "docs/patches/705J140_rb3_b5.json").read_text(encoding="utf-8"))
    assert j["output"]["payload_sha256"] == "882e500c8617f9e116662198ea770979ed1020bd3fe9a0a4ee977bc2ae25d294"
    for tag in CANDIDATES:
        patch = json.loads((ROOT / f"docs/patches/705{tag}_rb3_b5.json").read_text(encoding="utf-8"))
        assert f"EXPECTED_SHA256_{tag} := {patch['output']['payload_sha256']}" in mk, tag
        assert "Arm GNU Toolchain 14.3.Rel1" in patch["candidate"]["toolchain"], tag


def test_build_dir_guard_claims_only_fresh_empty_directories():
    import check_build_dir as guard
    with tempfile.TemporaryDirectory() as tmp:
        out = pathlib.Path(tmp) / "out"
        guard.validate_build_dir(out, "E140")            # read-only check, absent path
        assert not out.exists()
        out.mkdir()
        guard.validate_build_dir(out, "E140")            # read-only check, empty path
        assert not (out / ".rb3_target").exists()
        guard.validate_build_dir(out, "E140", claim=True)
        assert (out / ".rb3_target").read_bytes() == b"E140\n"
        guard.validate_build_dir(out, "E140")            # same owner is accepted
        try:
            guard.validate_build_dir(out, "J140")
        except guard.BuildDirError as exc:
            assert "TARGET=E140" in str(exc) and "TARGET=J140" in str(exc)
        else:
            raise AssertionError("a different target was allowed to reuse the directory")


def test_build_dir_guard_rejects_nonempty_unstamped_directories():
    import check_build_dir as guard
    with tempfile.TemporaryDirectory() as tmp:
        out = pathlib.Path(tmp) / "out"
        out.mkdir()
        (out / "entry.o").write_bytes(b"synthetic stale object")
        try:
            guard.validate_build_dir(out, "J140", claim=True)
        except guard.BuildDirError as exc:
            assert "not empty" in str(exc) and "entry.o" in str(exc)
        else:
            raise AssertionError("an unstamped directory containing an object was accepted")
        assert not (out / ".rb3_target").exists()
        assert (out / "entry.o").read_bytes() == b"synthetic stale object"


def test_build_dir_guard_rejects_malformed_and_nonregular_stamps():
    import check_build_dir as guard
    with tempfile.TemporaryDirectory() as tmp:
        out = pathlib.Path(tmp) / "out"
        out.mkdir()
        stamp = out / ".rb3_target"
        stamp.write_text("E140\nJ140", encoding="ascii")
        try:
            guard.validate_build_dir(out, "E140")
        except guard.BuildDirError as exc:
            assert "malformed" in str(exc)
        else:
            raise AssertionError("a malformed ownership stamp was accepted")
        stamp.unlink()
        stamp.mkdir()
        try:
            guard.validate_build_dir(out, "E140")
        except guard.BuildDirError as exc:
            assert "not a regular file" in str(exc)
        else:
            raise AssertionError("a directory used as the ownership stamp was accepted")


def test_build_dir_guard_fails_closed_on_stamp_read_and_creation_errors():
    import check_build_dir as guard
    from unittest import mock
    with tempfile.TemporaryDirectory() as tmp:
        out = pathlib.Path(tmp) / "out"
        out.mkdir()
        stamp = out / ".rb3_target"
        stamp.write_text("E140", encoding="ascii")  # legacy no-newline format
        with mock.patch.object(guard.os, "open", side_effect=PermissionError(13, "denied")):
            try:
                guard.validate_build_dir(out, "E140")
            except guard.BuildDirError as exc:
                assert "cannot read ownership stamp" in str(exc)
            else:
                raise AssertionError("an unreadable ownership stamp was accepted")

        stamp.unlink()
        with mock.patch.object(guard.os, "open", side_effect=PermissionError(13, "denied")):
            try:
                guard.validate_build_dir(out, "E140", claim=True)
            except guard.BuildDirError as exc:
                assert "cannot create ownership stamp" in str(exc)
            else:
                raise AssertionError("an ownership-stamp creation failure was ignored")
        assert not stamp.exists()

        # A failed write must not leave a partial stamp that could be mistaken
        # for a valid ownership claim on the next invocation.
        with mock.patch.object(guard.os, "write", side_effect=OSError(5, "I/O error")):
            try:
                guard.validate_build_dir(out, "E140", claim=True)
            except guard.BuildDirError as exc:
                assert "cannot write ownership stamp" in str(exc)
            else:
                raise AssertionError("an ownership-stamp write failure was ignored")
        assert not stamp.exists()


def test_makefile_rejects_mixed_clean_build_goals_and_keeps_dry_runs_read_only():
    import shutil
    if not shutil.which("make"):
        raise _Skip("make not on PATH")
    fw = ROOT / "firmware"
    with tempfile.TemporaryDirectory() as tmp:
        out = pathlib.Path(tmp) / "out"

        def mk(target, *goals, dry=True, build_dir=out):
            cmd = ["make"] + (["-n"] if dry else []) + [
                f"TARGET={target}", f"BUILD_DIR={build_dir}"] + list(goals)
            return subprocess.run(cmd, cwd=fw, capture_output=True, text=True)

        # Curium's exact reproducer: clean mixed with a build goal must fail
        # before either deleting or creating anything in the shared directory.
        mixed = mk("E140", "clean", "all", dry=False)
        assert mixed.returncode != 0
        assert "clean' goal must be invoked alone" in mixed.stderr, mixed.stderr
        assert not out.exists()

        # With no artifacts left behind, the next target can safely preflight.
        next_target = mk("J140")
        assert next_target.returncode == 0, next_target.stderr
        assert "arm-none-eabi-gcc" in next_target.stdout  # default goal is all
        assert not out.exists()                           # -n did not mkdir or stamp

        # A dry run against an already-existing empty directory must not stamp it.
        out.mkdir()
        dry_existing = mk("E140")
        assert dry_existing.returncode == 0, dry_existing.stderr
        assert out.is_dir() and not (out / ".rb3_target").exists()

        # Even an ordinary unstamped directory is rejected if it is not empty.
        (out / "entry.o").write_bytes(b"E140 object")
        stale = mk("J140")
        assert stale.returncode != 0
        assert "has no .rb3_target ownership stamp but is not empty" in stale.stderr, stale.stderr
        assert (out / "entry.o").read_bytes() == b"E140 object"
        assert not (out / ".rb3_target").exists()

        # A standalone clean is the only supported way to release the path.
        cleaned = mk("J140", "clean", dry=False)
        assert cleaned.returncode == 0, cleaned.stderr
        assert not out.exists()


def test_makefile_fails_closed_when_ownership_stamp_cannot_be_read():
    import shutil
    if not shutil.which("make"):
        raise _Skip("make not on PATH")
    fw = ROOT / "firmware"
    with tempfile.TemporaryDirectory() as tmp:
        out = pathlib.Path(tmp) / "out"
        out.mkdir()
        (out / ".rb3_target").mkdir()  # a directory cannot be read as a stamp
        result = subprocess.run(
            ["make", "-n", "TARGET=J140", f"BUILD_DIR={out}", "all"],
            cwd=fw, capture_output=True, text=True)
        assert result.returncode != 0
        assert "ownership stamp" in result.stderr and "not a regular file" in result.stderr
        assert (out / ".rb3_target").is_dir()


def test_makefile_claims_stamp_only_during_real_build_and_rejects_target_switch():
    import shutil
    if not shutil.which("make"):
        raise _Skip("make not on PATH")
    fw = ROOT / "firmware"
    with tempfile.TemporaryDirectory() as tmp:
        out = pathlib.Path(tmp) / "out"

        def mk(target, *goals, dry=True):
            cmd = ["make"] + (["-n"] if dry else []) + [
                f"TARGET={target}", f"BUILD_DIR={out}"] + list(goals)
            return subprocess.run(cmd, cwd=fw, capture_output=True, text=True)

        dry = mk("E140", "host-test")
        assert dry.returncode == 0, dry.stderr
        assert not out.exists()                         # parse + -n are read-only

        built = mk("E140", "host-test", dry=False)    # native host build, no ARM toolchain
        assert built.returncode == 0, built.stderr
        assert (out / ".rb3_target").read_text().strip() == "E140"

        switched = mk("J140")
        assert switched.returncode != 0
        assert "was last used for TARGET=E140, not TARGET=J140" in switched.stderr, switched.stderr
        assert mk("E140").returncode == 0             # same target is fine

        cleaned = mk("E140", "clean", dry=False)
        assert cleaned.returncode == 0, cleaned.stderr
        assert not out.exists()
        assert mk("J140").returncode == 0             # new target can now preflight
        assert not out.exists()                        # dry run still does not claim it


def test_makefile_rejects_unsafe_clean_paths():
    import shutil
    if not shutil.which("make"):
        raise _Skip("make not on PATH")
    fw = ROOT / "firmware"
    for unsafe in (".", "..", "../"):
        result = subprocess.run(["make", "TARGET=J140", f"BUILD_DIR={unsafe}", "clean"],
                                cwd=fw, capture_output=True, text=True)
        assert result.returncode != 0, unsafe
        assert "BUILD_DIR" in result.stderr, (unsafe, result.stderr)


def test_payload_ref_checker_rejects_foreign_calls():
    _vp()                                         # capstone gate
    import check_payload_refs as cpr
    syms = cpr.load_symbol_map("E140")
    assert len(syms) == 17 and cpr.load_target_constants("E141")["RB3_PAYLOAD_VA"] == 0x2036B000
    assert cpr.load_target_constants("J140")["RB3_OS_DELAY_THUMB"] == 0x202D44D1


# ------------------------------------------------- firmware-backed (optional)
def _firmware():
    j = os.environ.get("IC705_J140_DAT")
    if not (j and pathlib.Path(j).exists()):
        return None, {}
    targets = {}
    for tag in ("E140", "E141", "J141"):
        p = os.environ.get(f"IC705_{tag}_DAT")
        if p and pathlib.Path(p).exists():
            targets[tag] = p
    return j, targets


def e2e_identity():
    j, _ = _firmware()
    raw = pathlib.Path(j).read_bytes()
    ps.validate_identity(raw, raw, "J140")


def e2e_committed_maps_match_and_verifier_passes():
    j, targets = _firmware()
    for tag, path in targets.items():
        with tempfile.TemporaryDirectory() as tmp:
            out, hdr = pathlib.Path(tmp) / "map.ld", pathlib.Path(tmp) / "target.h"
            subprocess.run([sys.executable, str(ROOT / "tools" / "port_symbols.py"),
                            "--ref-dat", j, "--target-dat", path, "--target-tag", tag,
                            "--emit-ld", str(out), "--emit-h", str(hdr)],
                           check=True, capture_output=True)
            committed = ROOT / "firmware" / f"rb3_backup_symbols_{tag.lower()}.ld"
            assert out.read_bytes() == committed.read_bytes(), f"{tag}: committed .ld differs"
            committed_h = ROOT / "firmware" / f"rb3_target_{tag.lower()}.h"
            assert hdr.read_bytes() == committed_h.read_bytes(), f"{tag}: committed header differs"
        rc = subprocess.run([sys.executable, str(ROOT / "tools" / "verify_port.py"),
                             "--ref-dat", j, "--target-dat", path, "--target-tag", tag],
                            capture_output=True).returncode
        assert rc == 0, f"{tag}: verifier exit {rc}"


def e2e_candidate_patches_apply_and_touch_only_hook_and_payload():
    import json
    import patch_dat
    _, targets = _firmware()
    for tag, path in targets.items():
        raw = pathlib.Path(path).read_bytes()
        patch = json.loads((ROOT / f"docs/patches/705{tag}_rb3_b5.json").read_text(encoding="utf-8"))
        out, _, sha = patch_dat.build_patched(raw, patch)
        assert sha == patch["output"]["sha256"]
        stock = ps.codec.extract(raw)[0]
        img = ps.codec.extract(out)[0]
        hook = int(patch["ops"][0]["at"], 16) - ps.BASE_VA
        pay = int(patch["ops"][1]["at"], 16) - ps.BASE_VA
        payload = bytes.fromhex(patch["ops"][1]["hex"])
        assert img[:hook] == stock[:hook] and img[hook + 4:len(stock)] == stock[hook + 4:]
        assert img[len(stock):pay] == bytes(pay - len(stock)) and img[pay:] == payload


def e2e_toolchain_builds_all_targets():
    """With an ARM toolchain on PATH: build the four targets from a clean copy,
    check payload references, and compare with the committed payloads when the
    compiler is the one recorded in them."""
    import json
    import shutil
    if not shutil.which("arm-none-eabi-gcc") or not shutil.which("make"):
        raise _Skip("arm-none-eabi-gcc or make not on PATH")
    import check_payload_refs as cpr
    version = subprocess.run(["arm-none-eabi-gcc", "--version"], capture_output=True,
                             text=True).stdout.splitlines()[0]
    with tempfile.TemporaryDirectory() as tmp:
        fw = pathlib.Path(tmp) / "firmware"
        shutil.copytree(ROOT / "firmware", fw, ignore=shutil.ignore_patterns("build"))
        # The Makefile checks build ownership via a sibling tools directory.
        tools = fw.parent / "tools"
        tools.mkdir()
        shutil.copy2(ROOT / "tools/check_build_dir.py", tools)
        for tag in ("J140",) + CANDIDATES:
            subprocess.run(["make", "-s", f"TARGET={tag}", "all"], cwd=fw, check=True,
                           stdout=subprocess.PIPE)
        ref = fw / "build" / "rb3_backup_fw.elf"
        ref_bin = (fw / "build" / "rb3_backup_fw.bin").read_bytes()
        if "14.3.1" in version:
            import hashlib
            assert hashlib.sha256(ref_bin).hexdigest() == \
                "882e500c8617f9e116662198ea770979ed1020bd3fe9a0a4ee977bc2ae25d294"
        for tag in CANDIDATES:
            elf = fw / "build" / tag.lower() / "rb3_backup_fw.elf"
            problems, _ = cpr.check(tag, elf, ref)
            assert not problems, (tag, problems)
            patch = json.loads((ROOT / f"docs/patches/705{tag}_rb3_b5.json").read_text(encoding="utf-8"))
            built = (fw / "build" / tag.lower() / "rb3_backup_fw.bin").read_bytes()
            recorded = patch["candidate"]["toolchain"]
            if version.split(")")[-1].strip().split()[0] in recorded:
                assert built.hex() == patch["ops"][1]["hex"], f"{tag}: build differs from committed payload"


def e2e_injected_faults_are_rejected():
    vp = _vp()
    j, targets = _firmware()
    if "E140" not in targets:
        raise _Skip("IC705_E140_DAT not set")
    J = ps.codec.extract(pathlib.Path(j).read_bytes())[0]
    E0 = ps.codec.extract(pathlib.Path(targets["E140"]).read_bytes())[0]
    res = ps.port(J, E0, "E140")
    esym = {n: int(v["va"], 16) for n, v in res["arm_symbols"].items()}
    jrev = {v: k for k, v in ps.ARM_SYMBOLS.items()}
    od0 = int(res["os_delay"]["va_thumb"], 16) & ~1

    def bad(E, sym=None, od=None):
        es = sym or esym
        erev = {v: k for k, v in es.items()}
        out = [i for n, je in ps.ARM_SYMBOLS.items()
               for i in vp.verify_func(J, E, n, je, es[n], jrev, erev)["issues"]]
        out += vp.verify_osdelay(J, E, ps.OS_DELAY_THUMB_VA & ~1, od or od0, jrev, erev)["issues"]
        return out

    def patch(va, data):
        b = bytearray(E0)
        b[va - ps.BASE_VA: va - ps.BASE_VA + len(data)] = data
        return bytes(b)

    assert bad(E0) == [], "unmodified E140 must pass"
    lit = next(i for i in vp.disasm_window(E0, esym["riic0_eeprom_read"])[0]
               if vp._kind(i) == "pcmem")
    w = struct.unpack("<I", bytes(lit.bytes))[0]
    adr = next(i for i in vp.disasm_window(E0, esym["t28_fw_scan_0x3d"])[0]
               if vp._kind(i) == "pcarith")
    sib = next(e for e in ps.svc_wrapper_entries(E0, *ps.derive_svc_signatures(J))
               if ps.BASE_VA + e != od0)
    cases = {
        "symbol off by +4": dict(sym={**esym, "grp_fs_open": esym["grp_fs_open"] + 4}),
        "symbols swapped": dict(sym={**esym, "grp_fs_read": esym["grp_fs_write"],
                                     "grp_fs_write": esym["grp_fs_read"]}),
        "ldr destination register": dict(E=patch(lit.address, struct.pack("<I", w ^ 0x1000))),
        "ADR pointee": dict(E=patch(vp._pc_arith(adr, vp.MODE_ARM), b"D")),
        "osDelay sibling wrapper": dict(od=ps.BASE_VA + sib),
    }
    for label, kw in cases.items():
        assert bad(kw.pop("E", E0), **kw), f"fault not detected: {label}"

    # Stock flag consumers: change the TX-inhibit mask and the EEPROM-suppress
    # field offset in the target; the consumer check and the flag profile must
    # both reject it.
    erev = {v: k for k, v in esym.items()}

    def consumer_word(name, pred):
        va, nb = vp.STOCK_CONSUMERS[name]
        _, passing = vp.resolve_consumer(J, E0, va, nb, jrev, erev)
        assert len(passing) == 1, f"{name} not resolved on unmodified E140"
        w = vp.disasm_window(E0, passing[0][0], vp.MODE_ARM, nb or 64, lambda i: False)[0]
        ins = next(i for i in w if pred(i))
        return ins.address, struct.unpack("<I", bytes(ins.bytes))[0]

    a1, w1 = consumer_word("tx_inhibit_gate", lambda i: i.mnemonic == "tst" and "#0x48" in i.op_str)
    a2, w2 = consumer_word("ee_suppress_flag_read", lambda i: i.mnemonic == "ldrb")
    sj = vp.literal_load_sites(J)
    for label, va, word, flag, name in (
            ("TX inhibit mask 0x48 -> 0x40", a1, (w1 & ~0xFF) | 0x40, 0x203806F5, "tx_inhibit_gate"),
            ("EEPROM suppress field +6 -> +7", a2, w2 + 1, 0x203802BC, "ee_suppress_flag_read")):
        E = patch(va, struct.pack("<I", word))
        va0, nb = vp.STOCK_CONSUMERS[name]
        _, passing = vp.resolve_consumer(J, E, va0, nb, jrev, erev)
        assert not passing, f"consumer check missed: {label}"
        assert vp.flag_profile(J, flag, sj)[0] != vp.flag_profile(E, flag, vp.literal_load_sites(E))[0], \
            f"flag profile missed: {label}"

    # Boot .bss moved across the payload window: only the scatter table shows it.
    tbl = vp.rd32(E0, vp.SCATTER_LITERALS_VA)
    zi_exec_va = tbl + 16 + 4                     # second entry, exec address
    E = patch(zi_exec_va, struct.pack("<I", vp.CODE_ORIGIN - 0x1000))
    regions = vp.scatter_regions(E)
    copy_h = vp.scatter_copy_handlers(vp.scatter_regions(J), ps.BASE_VA + len(J))
    assert any("overlaps" in x for x in vp.scatter_conflicts(
        regions, ps.BASE_VA + len(E), [(vp.CODE_ORIGIN, vp.CODE_ORIGIN + vp.CODE_LEN)], copy_h)), \
        "scatter check missed a .bss spanning the payload"


def _run():
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_") and callable(v)]
    j, targets = _firmware()
    if j:
        tests += [e2e_identity]
        if targets:
            tests += [e2e_committed_maps_match_and_verifier_passes, e2e_injected_faults_are_rejected,
                      e2e_candidate_patches_apply_and_touch_only_hook_and_payload]
    if os.environ.get("IC705_TOOLCHAIN_E2E") == "1":
        tests += [e2e_toolchain_builds_all_targets]
    require = os.environ.get("REQUIRE_CAPSTONE") == "1"
    failed = skipped = 0
    for fn in tests:
        try:
            fn()
            print(f"PASS {fn.__name__}")
        except _Skip as e:
            skipped += 1
            print(f"{'FAIL' if require else 'SKIP'} {fn.__name__}: {e}")
        except SystemExit as e:
            failed += 1
            print(f"FAIL {fn.__name__}: SystemExit {e}")
        except Exception as e:                       # noqa: BLE001
            failed += 1
            print(f"FAIL {fn.__name__}: {type(e).__name__}: {e}")
    if require and skipped:
        failed += skipped
        print("REQUIRE_CAPSTONE=1: skipped tests count as failures")
    if failed:
        print(f"\n{failed} test(s) FAILED")
        sys.exit(1)
    print(f"\nALL GUARD TESTS PASSED ({len(tests) - skipped} run, {skipped} skipped)")


if __name__ == "__main__":
    _run()
