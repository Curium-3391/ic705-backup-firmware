#!/usr/bin/env python3
"""
verify_port.py — Disassembly-level verification of a candidate symbol port
against the hardware-verified J140 reference. 100% static (no radio, no flash).

For a target .dat it re-resolves the symbol map with port_symbols.py (same
fail-closed identity gates), then compares bounded disassembly windows of the
J140 reference and of the target candidate, instruction by instruction:

  * Every instruction pair must have the same normalized signature: mnemonic
    (incl. condition), size, condition code, flag update, writeback and every
    operand (registers incl. the destination, shifts, immediates, memory
    base/index/scale). Only relocation-dependent fields are excluded from the
    signature: a branch target, a PC-relative displacement, and the immediate of
    a PC-relative address computation. Those are verified semantically instead.
  * Branches: the target must resolve to the same known symbol, to the same
    instruction boundary inside the window, or to a callee whose body has the
    same normalized signatures (in the correct ARM/Thumb state). Checked even
    when the branch encoding is identical.
  * PC-relative loads: only the LDR (literal) word forms are supported; their
    address is decoded independently from the encoding and must agree with
    Capstone. The loaded words are compared even when the encoding is
    identical; an unreadable word, a moved HAL anchor, a pointer whose pointee
    differs, or an unreconcilable value fails. Any other PC-relative memory form
    (byte/halfword/doubleword, register index, store) fails as unsupported.
  * PC-relative address computations (ADD/SUB with PC, i.e. ADR): decoded
    independently; the data they point to must match. Any other read of PC as a
    register operand fails as unsupported.

It applies the same comparator to the Thumb osDelay wrapper and to the menu hook
site context and to the stock functions that consume the HAL's RAM flags
(TX inhibit gate, EEPROM commit suppression, EEPROM mailbox), compares every
load of those flags and the field accesses and bit tests made through them,
cross-checks the four HAL RAM anchors and the WDT/PSR2 MMIO
references, and checks that the full RB3_CODE and NCBUF regions declared in
firmware/rb3_backup.ld carry no firmware references.

Coverage is a set of bounded symbol windows (default 512 bytes, to the first
return); a longer function is sampled, not fully traversed. Instructions are
reported as PROVEN (behavior established identical) or EVIDENCE (relocated and
consistent, not proof). Static checks never replace on-device G1-G7.

Requires: capstone 5.x  (pip install "capstone>=5,<6"); installed in CI.

Usage:
  python3 tools/verify_port.py --ref-dat 705J140.dat \
          --target-dat 705E140.dat --target-tag E140
"""
from __future__ import annotations

import argparse
import collections
import json
import re
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import port_symbols as ps              # noqa: E402

try:
    import capstone
    from capstone import arm as cs_arm
except ImportError:
    print('verify_port.py requires capstone 5.x:  pip install "capstone>=5,<6"',
          file=sys.stderr)
    sys.exit(2)

if not capstone.__version__.startswith("5."):
    print(f"verify_port.py is validated against capstone 5.x only (found "
          f"{capstone.__version__}); install \"capstone>=5,<6\".", file=sys.stderr)
    sys.exit(2)

REPO = Path(__file__).resolve().parent.parent
BASE = ps.BASE_VA
RAM_LO, RAM_HI = 0x20300000, 0x20A00000     # data/.bss/SRAM window
ANCHOR_VALUES = set(ps.RAM_ANCHORS.values())  # the four HAL RAM anchors
MODE_ARM, MODE_THUMB = "arm", "thumb"
DEFAULT_WINDOW = 512
POINTEE_BYTES = 16


# --- single source of truth for the layout -------------------------------
def _linker_region(name):
    txt = (REPO / "firmware" / "rb3_backup.ld").read_text()
    m = re.search(rf"\b{name}\b\s*\([^)]*\)\s*:\s*ORIGIN\s*=\s*(0x[0-9A-Fa-f]+)\s*,"
                  rf"\s*LENGTH\s*=\s*(0x[0-9A-Fa-f]+)", txt)
    if not m:
        raise SystemExit(f"ERROR: cannot read region {name} from firmware/rb3_backup.ld")
    return int(m.group(1), 16), int(m.group(2), 16)


def _published_payload_size(code_origin, code_len):
    patch = json.loads((REPO / "docs" / "patches" / "705J140_rb3_b5.json").read_text())

    def find(node):
        if isinstance(node, dict):
            for k, v in node.items():
                if k == "payload_size_bytes":
                    return v
                r = find(v)
                if r is not None:
                    return r
        elif isinstance(node, list):
            for v in node:
                r = find(v)
                if r is not None:
                    return r
        return None

    declared = find(patch)
    blob = [op for op in patch.get("ops", []) if int(op.get("at", "0"), 16) == code_origin]
    if declared is None or len(blob) != 1 or len(blob[0]["hex"]) // 2 != declared \
            or declared > code_len:
        raise SystemExit("ERROR: published J140 patch payload size is inconsistent "
                         "with firmware/rb3_backup.ld RB3_CODE.")
    return declared


CODE_ORIGIN, CODE_LEN = _linker_region("RB3_CODE")
NCBUF, NCBUF_LEN = _linker_region("RB3_NC")
PAYLOAD_LEN = _published_payload_size(CODE_ORIGIN, CODE_LEN)

_md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
_md.detail = True
_mt = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)
_mt.detail = True


def _cs(mode):
    return _md if mode == MODE_ARM else _mt


def _hx(v):
    return "unreadable" if v is None else f"{v:#x}"


# --- bounded reads (None when any byte is outside the image) --------------
def rdb(img, va, n):
    if va is None:
        return None
    off = va - BASE
    return img[off:off + n] if 0 <= off and off + n <= len(img) else None


def rd(img, va, size):
    b = rdb(img, va, size)
    return None if b is None else int.from_bytes(b, "little")


def rd32(img, va):
    return rd(img, va, 4)


# --- disassembly windows ---------------------------------------------------
def _is_return(ins):
    m, o = ins.mnemonic, ins.op_str
    return (m == "bx" and o == "lr") or (m.startswith(("pop", "ldm")) and "pc" in o)


def disasm_window(img, entry, mode=MODE_ARM, max_bytes=DEFAULT_WINDOW, stop=_is_return):
    """Return (instructions, end) with end in {stop, cap, decode-stop, empty}."""
    code = rdb(img, entry, 1) and img[entry - BASE: entry - BASE + max_bytes]
    if not code:
        return [], "empty"
    out, used = [], 0
    for ins in _cs(mode).disasm(code, entry):
        out.append(ins)
        used += ins.size
        if stop(ins):
            return out, "stop"
    if not out:
        return out, "empty"
    return out, ("cap" if used > len(code) - 4 else "decode-stop")


def disasm_func(img, entry, max_bytes=DEFAULT_WINDOW):
    return disasm_window(img, entry, MODE_ARM, max_bytes)[0]


# --- instruction classification -------------------------------------------
def branch_target(ins):
    grps = set(ins.groups)
    if (capstone.CS_GRP_JUMP in grps or capstone.CS_GRP_CALL in grps) and ins.operands:
        op = ins.operands[-1]
        if op.type == cs_arm.ARM_OP_IMM:
            return op.imm
    return None


def _pc_role(ins):
    """'mem' if a memory operand uses PC; 'read' if PC is read as a register
    operand; None otherwise (a pure write to PC is a return / register branch)."""
    for o in ins.operands:
        if o.type == cs_arm.ARM_OP_MEM and cs_arm.ARM_REG_PC in (o.mem.base, o.mem.index):
            return "mem"
    for o in ins.operands:
        if o.type == cs_arm.ARM_OP_REG and o.reg == cs_arm.ARM_REG_PC:
            pure_write = (o.access & capstone.CS_AC_WRITE) and not (o.access & capstone.CS_AC_READ)
            if not pure_write:
                return "read"
    return None


def _kind(ins):
    if branch_target(ins) is not None:
        return "branch"
    return {"mem": "pcmem", "read": "pcarith"}.get(_pc_role(ins), "plain")


def _sig(ins):
    """Normalized signature; relocation-dependent fields become placeholders."""
    kind = _kind(ins)
    ops, last = [], len(ins.operands) - 1
    for idx, o in enumerate(ins.operands):
        sh = (o.shift.type, o.shift.value)
        common = (sh, getattr(o, "subtracted", None), getattr(o, "vector_index", None))
        if o.type == cs_arm.ARM_OP_REG:
            ops.append(("R", o.reg) + common)
        elif o.type == cs_arm.ARM_OP_IMM:
            reloc = (kind == "branch" and idx == last) or kind == "pcarith"
            ops.append(("I", "<reloc>" if reloc else o.imm) + common)
        elif o.type == cs_arm.ARM_OP_MEM:
            m = o.mem
            disp = "<reloc>" if m.base == cs_arm.ARM_REG_PC else m.disp
            ops.append(("M", m.base, m.index, getattr(m, "scale", None), disp,
                        getattr(m, "lshift", None)) + common)
        else:
            ops.append(("O", o.type, getattr(o, "imm", None), getattr(o, "reg", None)) + common)
    return (ins.mnemonic, ins.size, ins.cc, ins.update_flags, ins.writeback, tuple(ops))


def _target_mode(ins, mode):
    """State of a branch target: BLX <imm> switches ARM<->Thumb."""
    if ins.mnemonic.startswith("blx"):
        return MODE_THUMB if mode == MODE_ARM else MODE_ARM
    return mode


# --- independent decoders for the supported PC-relative forms --------------
def _decode_pc_literal(ins, mode):
    """(address, size) of a supported LDR (literal) word load, else None."""
    b = bytes(ins.bytes)
    if mode == MODE_ARM and len(b) == 4:
        w = int.from_bytes(b, "little")
        if (w & 0x0F7F0000) == 0x051F0000:          # LDR (literal) A1, P=1 W=0 B=0
            imm, up, pc = w & 0xFFF, (w >> 23) & 1, ins.address + 8
            return (pc + imm if up else pc - imm), 4
    elif mode == MODE_THUMB and len(b) == 2:
        hw = int.from_bytes(b, "little")
        if (hw & 0xF800) == 0x4800:                 # LDR (literal) T1
            return ((ins.address + 4) & ~3) + (hw & 0xFF) * 4, 4
    elif mode == MODE_THUMB and len(b) == 4:
        hw1, hw2 = int.from_bytes(b[:2], "little"), int.from_bytes(b[2:], "little")
        if (hw1 & 0xFF7F) == 0xF85F:                # LDR.W (literal) T2
            imm, up, pc = hw2 & 0xFFF, (hw1 >> 7) & 1, (ins.address + 4) & ~3
            return (pc + imm if up else pc - imm), 4
    return None


def _capstone_pc_mem_addr(ins, mode):
    for o in ins.operands:
        if o.type == cs_arm.ARM_OP_MEM and o.mem.base == cs_arm.ARM_REG_PC:
            if o.mem.index:
                return None
            pc = ins.address + 8 if mode == MODE_ARM else (ins.address + 4) & ~3
            return pc + o.mem.disp
    return None


def _pc_mem(ins, mode):
    """(address, size) of a verified PC-relative load, or an error string."""
    dec = _decode_pc_literal(ins, mode)
    if dec is None:
        return f"unsupported PC-relative memory form '{ins.mnemonic} {ins.op_str}'"
    cs = _capstone_pc_mem_addr(ins, mode)
    if cs != dec[0]:
        return (f"PC-relative address decode mismatch (capstone {_hx(cs)} vs "
                f"encoding {_hx(dec[0])})")
    return dec


def _decode_pc_arith(ins, mode):
    """Address computed by a supported ADD/SUB-with-PC (ADR) form, else None."""
    b = bytes(ins.bytes)
    if mode == MODE_ARM and len(b) == 4:
        w = int.from_bytes(b, "little")
        op = w & 0x0FFF0000                          # ADD/SUB (imm) A1, Rn=PC, S=0
        if op in (0x028F0000, 0x024F0000):
            rot, imm8 = 2 * ((w >> 8) & 0xF), w & 0xFF
            imm = ((imm8 >> rot) | (imm8 << (32 - rot))) & 0xFFFFFFFF if rot else imm8
            pc = ins.address + 8
            return pc + imm if op == 0x028F0000 else pc - imm
    elif mode == MODE_THUMB and len(b) == 2:
        hw = int.from_bytes(b, "little")
        if (hw & 0xF800) == 0xA000:                  # ADR T1
            return ((ins.address + 4) & ~3) + (hw & 0xFF) * 4
    return None


def _capstone_pc_arith_addr(ins, mode):
    ops = ins.operands
    if mode == MODE_ARM and ins.mnemonic in ("add", "sub") and len(ops) == 3 \
            and ops[1].type == cs_arm.ARM_OP_REG and ops[1].reg == cs_arm.ARM_REG_PC \
            and ops[2].type == cs_arm.ARM_OP_IMM:
        pc = ins.address + 8
        return pc + ops[2].imm if ins.mnemonic == "add" else pc - ops[2].imm
    if mode == MODE_THUMB and ins.mnemonic == "adr" and ops and ops[-1].type == cs_arm.ARM_OP_IMM:
        return ((ins.address + 4) & ~3) + ops[-1].imm
    return None


def _pc_arith(ins, mode):
    dec = _decode_pc_arith(ins, mode)
    if dec is None:
        return f"unsupported PC read '{ins.mnemonic} {ins.op_str}'"
    cs = _capstone_pc_arith_addr(ins, mode)
    if cs != dec:
        return f"PC-relative address decode mismatch (capstone {_hx(cs)} vs encoding {_hx(dec)})"
    return dec


# --- body / pointee comparison ---------------------------------------------
def body_signature_equal(J, E, aj, ae, mode, max_insns=8, min_insns=1):
    """Same normalized signatures over the first instructions of two bodies."""
    wj = disasm_window(J, aj, mode, max_insns * 4)[0][:max_insns]
    we = disasm_window(E, ae, mode, max_insns * 4)[0][:max_insns]
    if len(wj) < min_insns or len(wj) != len(we):
        return False
    return all(_sig(x) == _sig(y) for x, y in zip(wj, we))


def pointee_consistent(J, E, vj, vb):
    """Do two pointers designate the same content? Identical bytes over a
    sample, or (for code) identical normalized signatures in the pointer's
    ARM/Thumb state. Unreadable on either side -> False."""
    if (vj & 1) != (vb & 1):
        return False
    aj, ab = vj & ~1, vb & ~1
    bj, bb = rdb(J, aj, POINTEE_BYTES), rdb(E, ab, POINTEE_BYTES)
    if bj is not None and bj == bb:
        return True
    mode = MODE_THUMB if vj & 1 else MODE_ARM
    return body_signature_equal(J, E, aj, ab, mode, max_insns=4, min_insns=2)


def literal_verdict(vj, vb, jrev, erev, len_j, len_e, J=None, E=None):
    """Classify a PC-relative literal from the two loaded words.
    proof      identical value (and identical pointee when it points into the image)
    evidence   relocated pointer to the same symbol / same content
    ram        both in the data/.bss window (not statically comparable)
    anchor     a HAL anchor moved (reject)
    unreadable a word could not be read on one or both sides (reject)
    fail       anything else (reject)"""
    if vj is None or vb is None:
        return "unreadable"
    in_j, in_e = 0 <= vj - BASE < len_j, 0 <= vb - BASE < len_e
    if vj == vb:
        if in_j or in_e:
            ok = J is not None and E is not None and pointee_consistent(J, E, vj, vb)
            return "proof" if ok else "fail"
        return "proof"
    if vj in ANCHOR_VALUES or vb in ANCHOR_VALUES:
        return "anchor"
    if (vj in jrev) or (vb in erev):
        return "evidence" if jrev.get(vj) is not None and jrev.get(vj) == erev.get(vb) else "fail"
    if in_j and in_e:
        ok = J is not None and E is not None and pointee_consistent(J, E, vj, vb)
        return "evidence" if ok else "fail"
    if RAM_LO <= vj < RAM_HI and RAM_LO <= vb < RAM_HI and not (in_j or in_e):
        return "ram"
    return "fail"


def branch_consistent(J, E, a, b, mode, wj, we, jrev, erev):
    """Does a branch reach the corresponding target? Evaluated even when the
    encoding is identical."""
    tj, tb = branch_target(a), branch_target(b)
    nj, nb = jrev.get(tj), erev.get(tb)
    if nj is not None or nb is not None:
        return nj is not None and nj == nb
    lo_j, hi_j = wj[0].address, wj[-1].address + wj[-1].size
    lo_e, hi_e = we[0].address, we[-1].address + we[-1].size
    in_j, in_e = lo_j <= tj < hi_j, lo_e <= tb < hi_e
    if in_j or in_e:
        return (in_j and in_e and (tj - lo_j) == (tb - lo_e)
                and tj in {i.address for i in wj} and tb in {i.address for i in we})
    return body_signature_equal(J, E, tj, tb, _target_mode(a, mode))


# --- the comparator ----------------------------------------------------------
def compare_windows(J, E, wj, we, mode, jrev, erev):
    res = {"issues": [], "n": len(we), "proven": 0, "evidence": 0, "ram": 0,
           "encoding_identical": 0, "bl": [0, 0], "lit": [0, 0], "adr": [0, 0]}
    issues = res["issues"]
    if not wj or not we:
        issues.append("empty disassembly")
        return res
    if len(wj) != len(we):
        issues.append(f"instruction count differs J{len(wj)}!=E{len(we)}")
    for a, b in zip(wj, we):
        at = f"@+{a.address - wj[0].address:#x}"
        kind = _kind(a)
        if _kind(b) != kind or _sig(a) != _sig(b):
            issues.append(f"{at} operands differ: '{a.mnemonic} {a.op_str}' vs "
                          f"'{b.mnemonic} {b.op_str}'")
            continue
        if a.bytes == b.bytes:
            res["encoding_identical"] += 1
        if kind == "branch":
            res["bl"][1] += 1
            if branch_consistent(J, E, a, b, mode, wj, we, jrev, erev):
                res["bl"][0] += 1
                res["evidence"] += 1
            else:
                issues.append(f"{at} {a.mnemonic} target J:{_hx(branch_target(a))} "
                              f"E:{_hx(branch_target(b))} does not correspond")
        elif kind == "pcmem":
            res["lit"][1] += 1
            pj, pe = _pc_mem(a, mode), _pc_mem(b, mode)
            if isinstance(pj, str) or isinstance(pe, str):
                issues.append(f"{at} {pj if isinstance(pj, str) else pe}")
                continue
            vj, vb = rd(J, pj[0], pj[1]), rd(E, pe[0], pe[1])
            verdict = literal_verdict(vj, vb, jrev, erev, len(J), len(E), J, E)
            if verdict in ("proof", "evidence", "ram"):
                res["lit"][0] += 1
                res["proven" if verdict == "proof" else "evidence"] += 1
                res["ram"] += verdict == "ram"
            elif verdict == "anchor":
                issues.append(f"{at} HAL-ANCHOR MOVED J:{_hx(vj)} E:{_hx(vb)}")
            elif verdict == "unreadable":
                issues.append(f"{at} unreadable literal word J:{_hx(vj)} E:{_hx(vb)} "
                              f"(at J:{_hx(pj[0])} E:{_hx(pe[0])})")
            else:
                issues.append(f"{at} literal J:{_hx(vj)} E:{_hx(vb)} does not correspond")
        elif kind == "pcarith":
            res["adr"][1] += 1
            pj, pe = _pc_arith(a, mode), _pc_arith(b, mode)
            if isinstance(pj, str) or isinstance(pe, str):
                issues.append(f"{at} {pj if isinstance(pj, str) else pe}")
            elif pointee_consistent(J, E, pj, pe):
                res["adr"][0] += 1
                res["evidence"] += 1
            else:
                issues.append(f"{at} PC-relative address J:{_hx(pj)} E:{_hx(pe)} "
                              f"points to different data")
        elif a.bytes == b.bytes:
            res["proven"] += 1
        else:
            res["evidence"] += 1          # same signature, alternate encoding
    return res


def verify_func(J, E, name, je, ee, jrev, erev, max_bytes=DEFAULT_WINDOW):
    wj, endj = disasm_window(J, je, MODE_ARM, max_bytes)
    we, ende = disasm_window(E, ee, MODE_ARM, max_bytes)
    res = compare_windows(J, E, wj, we, MODE_ARM, jrev, erev)
    res["end"] = ende
    if wj and we and endj != ende:
        res["issues"].append(f"window end differs (J {endj}, E {ende})")
    if "decode-stop" in (endj, ende):
        res["issues"].append("window ended on undecodable bytes")
    return res


def verify_osdelay(J, E, jva, eva, jrev, erev):
    def stop():
        seen = {"svc": False}

        def f(ins):
            if seen["svc"]:
                return True
            seen["svc"] = ins.mnemonic == "svc"
            return False
        return f
    wj, endj = disasm_window(J, jva, MODE_THUMB, 48, stop())
    we, ende = disasm_window(E, eva, MODE_THUMB, 48, stop())
    res = compare_windows(J, E, wj, we, MODE_THUMB, jrev, erev)
    if endj != "stop" or ende != "stop" or not any(i.mnemonic == "svc" for i in we):
        res["issues"].append("osDelay window does not end at svc + following instruction")
    return res


def verify_hook(J, E, hj, he, jrev, erev, expected_opcode):
    never = lambda ins: False  # noqa: E731
    wj, _ = disasm_window(J, hj - 16, MODE_ARM, 36, never)
    we, _ = disasm_window(E, he - 16, MODE_ARM, 36, never)
    res = compare_windows(J, E, wj, we, MODE_ARM, jrev, erev)
    hook_j = [i for i in wj if i.address == hj]
    hook_e = [i for i in we if i.address == he]
    if len(hook_j) != 1 or len(hook_e) != 1:
        res["issues"].append("hook instruction not on an instruction boundary")
    elif not (jrev.get(branch_target(hook_j[0])) == "t28_fw_scan_0x3d"
              == erev.get(branch_target(hook_e[0]))):
        res["issues"].append("hook BL does not target t28_fw_scan_0x3d in both images")
    elif bytes(hook_e[0].bytes).hex() != expected_opcode:
        res["issues"].append("hook opcode differs from the resolver's expected_orig_opcode")
    return res


# --- stock consumers of the HAL's RAM flags ------------------------------------
# The HAL relies on stock code reading the flags it sets (TX inhibit, EEPROM
# commit suppression, RIIC0 / mailbox idle state). Two independent checks:
#  1. every PC-relative load of a flag address, and every field access and bit
#     test made through it, must have the same profile as in J140;
#  2. each stock consumer the HAL depends on must resolve to exactly one
#     candidate that passes the full comparator.
FLAG_VALUES = sorted(set(ps.RAM_ANCHORS.values()) | {0x203806F6, 0x203802C2})

# name: (J140 VA, window bytes; None = to the first return)
STOCK_CONSUMERS = {
    "ee_suppress_flag_read": (0x2006542C, None),  # returns [0x203802BC+6]
    "ee_flush_gate":         (0x200D5120, 24),    # skips the flushes when it is set
    "ee_flush_a":            (0x2004E820, None),
    "ee_flush_b":            (0x200605C0, None),
    "shutdown_ee_commit":    (0x2005EA44, None),
    "shutdown_step_1":       (0x2005EA1C, None),
    "shutdown_step_2":       (0x2004E938, None),
    "shutdown_step_3":       (0x20060788, None),
    "eeprom_mailbox":        (0x2005E9BC, None),  # [0x20399F78] state machine
    "eeprom_stripe":         (0x2005C41C, None),
    "tx_inhibit_gate":       (0x2002EBCC, 0x64),  # entry through the F5&0x48 / F6&1 exits
}


def literal_load_sites(img):
    """{literal slot VA: [load instruction VA, ...]} for ARM LDR (literal) and
    Thumb LDR (literal) T1/T2 across the whole image."""
    sites = collections.defaultdict(list)
    for o, (w,) in enumerate(struct.iter_unpack("<I", img[: len(img) & ~3])):
        if (w & 0x0F7F0000) == 0x051F0000:
            imm = w & 0xFFF
            sites[BASE + o * 4 + 8 + (imm if w & (1 << 23) else -imm)].append(BASE + o * 4)
    hw = [h for (h,) in struct.iter_unpack("<H", img[: len(img) & ~1])]
    for o, h in enumerate(hw[:-1]):
        va = BASE + o * 2
        if (h & 0xF800) == 0x4800:
            sites[((va + 4) & ~3) + (h & 0xFF) * 4].append(va | 1)
        elif (h & 0xFF7F) == 0xF85F:
            imm = hw[o + 1] & 0xFFF
            sites[((va + 4) & ~3) + (imm if h & 0x80 else -imm)].append(va | 1)
    return sites


def flag_profile(img, value, sites, follow=24):
    """Multiset of (load mode, field access, bit test) made through `value`, and
    the number of Thumb LDR bit patterns that are really halves of a decodable
    ARM instruction (no instruction-set map exists, so a Thumb pattern counts
    only where the containing word is not valid ARM code)."""
    prof, noise = collections.Counter(), 0
    for slot in ps.aligned_word_refs(img, value):
        for site in sites.get(slot, ()):
            mode = MODE_THUMB if site & 1 else MODE_ARM
            if mode == MODE_THUMB:
                arm = disasm_window(img, site & ~3, MODE_ARM, 4, lambda i: False)[0]
                if arm and _kind(arm[0]) != "pcmem":
                    noise += 1
                    continue
            w, _ = disasm_window(img, site & ~1, mode, follow * 4)
            if not w or w[0].address != site & ~1 or _kind(w[0]) != "pcmem":
                prof[("not-a-load", mode)] += 1
                continue
            prof[("load", mode)] += 1
            base = w[0].operands[0].reg
            for k, ins in enumerate(w[1:], 1):
                mem = [o for o in ins.operands if o.type == cs_arm.ARM_OP_MEM]
                if mem and mem[0].mem.base == base:
                    prof[("access", ins.mnemonic, mem[0].mem.disp)] += 1
                    if ins.mnemonic.startswith("ldr") and ins.operands[0].type == cs_arm.ARM_OP_REG:
                        q = ins.operands[0].reg
                        for nx in w[k + 1:k + 5]:
                            imms = [o.imm for o in nx.operands if o.type == cs_arm.ARM_OP_IMM]
                            if imms and any(o.type == cs_arm.ARM_OP_REG and o.reg == q
                                            for o in nx.operands):
                                prof[("test", mem[0].mem.disp, nx.mnemonic, imms[-1])] += 1
                                break
                if ins.operands and ins.operands[0].type == cs_arm.ARM_OP_REG \
                        and ins.operands[0].reg == base and not ins.mnemonic.startswith("str"):
                    break                       # base register redefined
                if ins.group(capstone.CS_GRP_CALL):
                    break                       # caller-saved state ends here
    return prof, noise


# --- C runtime scatter-load table ----------------------------------------------
# __scatterload walks a table of (load, exec, size, handler) entries that copies
# initialized data and zero-fills .bss at boot. Its base/limit literals sit at a
# fixed place in the startup code (J140 0x200052E4/E8); a .bss region that
# spanned the payload or NCBUF window would wipe them at every boot without
# leaving any literal reference inside the window, so the table is parsed.
SCATTER_LITERALS_VA = 0x200052E4


def scatter_regions(img):
    """[(load, exec, size, handler)] or an error string."""
    base, limit = rd32(img, SCATTER_LITERALS_VA), rd32(img, SCATTER_LITERALS_VA + 4)
    if base is None or limit is None or not (BASE <= base < limit <= BASE + len(img)) \
            or (limit - base) % 16 or (limit - base) // 16 > 16:
        return f"scatter table literals unreadable or implausible ({_hx(base)}, {_hx(limit)})"
    return [struct.unpack_from("<4I", img, a - BASE) for a in range(base, limit, 16)]


def scatter_copy_handlers(regions, img_end):
    """Handlers whose region is a copy from inside the image (initialized data);
    the others zero-fill."""
    return {h for load, ex, size, h in regions if BASE <= load and load + size <= img_end}


def scatter_conflicts(regions, img_end, windows, copy_handlers):
    """Overlaps between any run-time region and the given (lo, hi) windows, and
    copy sources outside the image."""
    out = []
    for load, ex, size, h in regions:
        if h in copy_handlers and not (BASE <= load and load + size <= img_end):
            out.append(f"copy source {load:#x}+{size:#x} outside the image")
        for lo, hi in windows:
            if ex < hi and lo < ex + size:
                out.append(f"region {ex:#x}+{size:#x} overlaps {lo:#x}..{hi:#x}")
    return out


def resolve_consumer(J, E, va, nbytes, jrev, erev):
    """Candidates from every >=MIN_SIGNATURE_BYTES unique window starting in the
    first 256 bytes; returns (candidate count, [(va, result)] that pass)."""
    cands = set()
    for k in range(0, 256, 4):
        r = ps.longest_unique_window(J, E, va - BASE + k)
        if r and r[0] >= ps.MIN_SIGNATURE_BYTES:
            cands.add(BASE + r[1] - r[2] - k)
    never = lambda ins: False  # noqa: E731
    passing = []
    for ev in sorted(cands):
        if nbytes is None:
            res = verify_func(J, E, "consumer", va, ev, jrev, erev)
        else:
            res = compare_windows(J, E, disasm_window(J, va, MODE_ARM, nbytes, never)[0],
                                  disasm_window(E, ev, MODE_ARM, nbytes, never)[0],
                                  MODE_ARM, jrev, erev)
        if not res["issues"]:
            passing.append((ev, res))
    return len(cands), passing


def _aligned_refs(img, lo, hi):
    return sum(1 for o in range(0, len(img) - 3, 4)
               if lo <= struct.unpack_from("<I", img, o)[0] < hi)


def _line(ok, label, r, extra=""):
    print(f"[{'OK ' if ok else 'CHK'}] {label:18s} insns={r['n']:3d} "
          f"proven={r['proven']:3d} evidence={r['evidence']:2d} (ram {r['ram']}) "
          f"enc_id={r['encoding_identical']:3d} BL {r['bl'][0]}/{r['bl'][1]} "
          f"lit {r['lit'][0]}/{r['lit'][1]} adr {r['adr'][0]}/{r['adr'][1]}{extra}"
          + ("" if ok else "  :: " + "; ".join(r["issues"][:3])))


def main() -> None:
    ap = argparse.ArgumentParser(description="Disassembly-level RB3-B5 port verifier")
    ap.add_argument("--ref-dat", type=Path, required=True)
    ap.add_argument("--target-dat", type=Path, required=True)
    ap.add_argument("--target-tag", required=True)
    ap.add_argument("--allow-new-target", action="store_true")
    ap.add_argument("--window-bytes", type=int, default=DEFAULT_WINDOW,
                    help="bytes disassembled per symbol window (default 512)")
    args = ap.parse_args()

    # Same fail-closed identity gates as the resolver (no bypass).
    tag = args.target_tag.upper()
    J, E = ps.validate_identity(args.ref_dat.read_bytes(), args.target_dat.read_bytes(),
                                tag, args.allow_new_target)
    res = ps.port(J, E, tag)

    print(f"=== {tag}: disassembly verification vs J140 "
          f"(app_id '{res['app_id_anchor']['id16']}') ===")
    all_ok = True

    # Everything that blocks map emission also fails verification.
    for b in ps.blocking_failures(res):
        print(f"[CHK] resolver: {b}")
        all_ok = False

    esym = {n: int(v["va"], 16) for n, v in res["arm_symbols"].items() if v.get("va")}
    jrev = {v: k for k, v in ps.ARM_SYMBOLS.items()}
    erev = {v: k for k, v in esym.items()}
    totals = collections.Counter()
    ends = collections.Counter()
    for name, je in ps.ARM_SYMBOLS.items():
        ee = esym.get(name)
        if ee is None:
            print(f"[CHK] {name:18s} UNRESOLVED (mandatory)")
            all_ok = False
            continue
        r = verify_func(J, E, name, je, ee, jrev, erev, args.window_bytes)
        ok = not r["issues"]
        all_ok &= ok
        ends[r["end"]] += 1
        for k in ("proven", "evidence", "ram"):
            totals[k] += r[k]
        _line(ok, name, r, f" end={'return' if r['end'] == 'stop' else r['end']}")

    od = res["os_delay"]
    if not od.get("va_thumb"):
        print("[CHK] os_delay (Thumb)   UNRESOLVED (mandatory)")
        all_ok = False
    else:
        r = verify_osdelay(J, E, ps.OS_DELAY_THUMB_VA & ~1, int(od["va_thumb"], 16) & ~1,
                           jrev, erev)
        if not od.get("semantic_svc_confirmed"):
            r["issues"].append("svc #0 semantic check failed")
        if od.get("ordinal_matches_direct") is False:
            r["issues"].append("ordinal pick disagrees with direct window hit")
        ok = not r["issues"]
        all_ok &= ok
        for k in ("proven", "evidence", "ram"):
            totals[k] += r[k]
        _line(ok, "os_delay (Thumb)", r)

    hk = res["hook"]
    if not hk.get("hook_va"):
        print("[CHK] hook               UNRESOLVED (mandatory)")
        all_ok = False
    else:
        r = verify_hook(J, E, ps.HOOK_VA, int(hk["hook_va"], 16), jrev, erev,
                        hk["expected_orig_opcode"])
        ok = not r["issues"]
        all_ok &= ok
        for k in ("proven", "evidence", "ram"):
            totals[k] += r[k]
        _line(ok, f"hook @ {hk['hook_va']}", r)

    detail, anchors_ok = [], True
    for label, val in ps.RAM_ANCHORS.items():
        cj, ce = _aligned_refs(J, val, val + 1), _aligned_refs(E, val, val + 1)
        detail.append(f"{val:#x}:{ce}/{cj}")
        if ce == 0 or ce != cj:
            anchors_ok = False
            print(f"[CHK] HAL anchor {val:#x} refs target {ce} vs J140 {cj} [{label}]")
    all_ok &= anchors_ok
    print(f"[{'OK ' if anchors_ok else 'CHK'}] HAL RAM anchors carry over, counts == J140 "
          f"(target/J140: {', '.join(detail)})")

    sj, se = literal_load_sites(J), literal_load_sites(E)
    for val in FLAG_VALUES:
        (pj, nj), (pe, ne) = flag_profile(J, val, sj), flag_profile(E, val, se)
        n = pe[("load", MODE_ARM)] + pe[("load", MODE_THUMB)]
        must_load = val in ANCHOR_VALUES      # the others are reached as base+offset
        ok = pj == pe and (n > 0 or not must_load) \
            and not any(k[0] == "not-a-load" for k in pj + pe)
        all_ok &= ok
        how = f"{n} literal loads" if n else "no literal loads (base+offset), as in J140"
        print(f"[{'OK ' if ok else 'CHK'}] flag {val:#x}: {how}; field accesses and bit tests "
              f"== J140" + (f" [ignored Thumb patterns inside ARM code J:{nj} E:{ne}]"
                            if nj or ne else "")
              + ("" if ok else f" (J140-only {dict(pj - pe)}, target-only {dict(pe - pj)})"))

    # Resolve every consumer first, then re-verify with all of them named, so a
    # call between consumers must reach the corresponding consumer by name.
    cmap = {}
    for cname, (cva, nb) in STOCK_CONSUMERS.items():
        ncand, passing = resolve_consumer(J, E, cva, nb, jrev, erev)
        cmap[cname] = (ncand, passing)
    jrev2, erev2 = dict(jrev), dict(erev)
    for cname, (ncand, passing) in cmap.items():
        if len(passing) == 1:
            jrev2[STOCK_CONSUMERS[cname][0]] = cname
            erev2[passing[0][0]] = cname
    for cname, (cva, nb) in STOCK_CONSUMERS.items():
        ncand, passing = cmap[cname]
        if len(passing) != 1:
            all_ok = False
            print(f"[CHK] consumer {cname:22s} {len(passing)} passing of {ncand} candidates "
                  f"(exactly one required)")
            continue
        ncand, passing = resolve_consumer(J, E, cva, nb, jrev2, erev2)
        ok = len(passing) == 1
        all_ok &= ok
        if ok:
            r = passing[0][1]
            for k in ("proven", "evidence", "ram"):
                totals[k] += r[k]
            print(f"[OK ] consumer {cname:22s} J {cva:#x} -> {passing[0][0]:#x} "
                  f"insns={r['n']:3d} proven={r['proven']:3d} evidence={r['evidence']:2d}")
        else:
            print(f"[CHK] consumer {cname:22s} fails once consumers are named")

    mmio, mmio_ok = [], True
    for label, val in ps.MMIO_FIXED.items():
        cj, ce = _aligned_refs(J, val, val + 1), _aligned_refs(E, val, val + 1)
        mmio.append(f"{label} {ce}/{cj}")
        mmio_ok &= ce == cj
    all_ok &= mmio_ok
    print(f"[{'OK ' if mmio_ok else 'CHK'}] MMIO literal references == J140 "
          f"(target/J140: {', '.join(mmio)}; 0 means accessed via base+offset)")

    end = BASE + len(E)
    pl = (end + 0xFFF) & ~0xFFF
    j_pl = ((BASE + len(J)) + 0xFFF) & ~0xFFF
    refs_code, refs_nc = _aligned_refs(E, pl, pl + CODE_LEN), _aligned_refs(E, NCBUF, NCBUF + NCBUF_LEN)
    ok = refs_code == 0 and refs_nc == 0 and pl >= end and j_pl == CODE_ORIGIN
    all_ok &= ok
    print(f"[{'OK ' if ok else 'CHK'}] placement payload={pl:#x} (image end {end:#x}); "
          f"refs into RB3_CODE {CODE_LEN:#x} B = {refs_code}, into NCBUF {NCBUF_LEN:#x} B "
          f"= {refs_nc}; published payload {PAYLOAD_LEN} B; J140 base == linker ORIGIN: "
          f"{j_pl == CODE_ORIGIN}")

    rj, re_ = scatter_regions(J), scatter_regions(E)
    if isinstance(rj, str) or isinstance(re_, str):
        sc_ok, sc_txt = False, rj if isinstance(rj, str) else re_
    else:
        copy_h = scatter_copy_handlers(rj, BASE + len(J))
        probs = []
        if [r[3] for r in re_] != [r[3] for r in rj]:
            probs.append("region handlers or count differ from J140")
        if not copy_h or copy_h == {r[3] for r in rj}:
            probs.append("J140 copy and zero-fill handlers cannot be told apart")
        probs += scatter_conflicts(re_, end, [(pl, pl + CODE_LEN), (NCBUF, NCBUF + NCBUF_LEN)],
                                   copy_h)
        probs += [f"J140: {p}" for p in scatter_conflicts(
            rj, BASE + len(J), [(CODE_ORIGIN, CODE_ORIGIN + CODE_LEN), (NCBUF, NCBUF + NCBUF_LEN)],
            copy_h)]
        sc_ok = not probs
        sc_txt = "; ".join(probs) if probs else ", ".join(
            f"{ex:#x}..{ex + size:#x}" for _, ex, size, _ in re_)
    all_ok &= sc_ok
    print(f"[{'OK ' if sc_ok else 'CHK'}] boot scatter-load regions clear of payload and NCBUF "
          f"({sc_txt})")

    if pl == CODE_ORIGIN:
        print(f"[OK ] linker RB3_CODE ORIGIN {CODE_ORIGIN:#x} is clear of the target image")
    else:
        print(f"[REQ] linker RB3_CODE ORIGIN {CODE_ORIGIN:#x} overlaps the target image by "
              f"{end - CODE_ORIGIN:#x} B: a build for this target must place RB3_CODE at "
              f"{pl:#x} (symbol map is unaffected; enforced by a linker ASSERT in the generated .ld)")

    windows = sum(ends.values())
    end_txt = ", ".join(f"{v} {'return' if k == 'stop' else k}" for k, v in sorted(ends.items()))
    print(f"\ncoverage: {windows} symbol windows checked (bounded disassembly, up to "
          f"{args.window_bytes} B each, ending: {end_txt}); a longer function is sampled, "
          f"not fully traversed. Plus the osDelay wrapper and the hook context window.")
    print(f"instructions: {totals['proven']} PROVEN identical + {totals['evidence']} "
          f"accepted as EVIDENCE only ({totals['ram']} of them data/.bss literals that are "
          f"not statically comparable).")
    all_ok &= windows == len(ps.ARM_SYMBOLS)
    print(f"OVERALL: {windows} symbol windows checked + osDelay + hook + "
          f"{len(STOCK_CONSUMERS)} flag consumers + flag profiles + anchors + MMIO + "
          f"placement + scatter-load -> "
          f"{'ALL STATIC CHECKS PASSED' if all_ok else 'FAILED - see CHK lines'}")
    print("NOTE: branch targets, PC-relative loads and PC-relative addresses are "
          "checked even when encodings match; encoding identity alone is never proof. "
          "Runtime .bss/payload collision, NCBUF survival and the recovery path still "
          "require on-device G1-G7.")
    sys.exit(0 if all_ok else 1)


if __name__ == "__main__":
    main()
