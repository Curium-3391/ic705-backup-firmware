#!/usr/bin/env python3
"""
check_payload_refs.py - Fail-closed check that a linked RB3-B5 payload only
reaches the stock firmware it was built for.

It reads the payload ELF (ARM mapping symbols $a/$d separate code from data)
and checks:
  * every immediate branch leaving the payload lands on a symbol of the target
    map (firmware/rb3_backup_symbols[_<tag>].ld), recorded by name;
  * every literal-pool word that points into the stock code range is a target
    symbol, the target osDelay Thumb entry or the identity area 0x20005040..60;
  * MOVW/MOVT pairs are evaluated the same way;
  * no word anywhere in the payload equals a J140-only stock address
    (catches a reference that was not rebound for a candidate target);
  * with --ref-elf (the J140 payload built from the same tree and toolchain),
    the stock calls by name and every non-payload literal must match it, so
    each J140 call has its rebound counterpart and nothing else changed.

Requires capstone 5.x. Exit status 0 only when every check passes.

Usage:
  python3 tools/check_payload_refs.py --tag E140 --elf firmware/build/e140/rb3_backup_fw.elf \
      --ref-elf firmware/build/rb3_backup_fw.elf
"""
from __future__ import annotations

import argparse
import collections
import re
import struct
import sys
from pathlib import Path

try:
    import capstone
    from capstone import arm as cs_arm
except ImportError:
    print('check_payload_refs.py requires capstone 5.x:  pip install "capstone>=5,<6"',
          file=sys.stderr)
    sys.exit(2)

REPO = Path(__file__).resolve().parent.parent
FW = REPO / "firmware"
STOCK_LO = 0x20005000
STOCK_HI = 0x20380000            # stock code/rodata end well below RAM data
IDENTITY_VAS = {0x20005040: "app_id", 0x20005050: "app_id_end/version",
                0x20005060: "version_end"}


# --- inputs ---------------------------------------------------------------------
def load_symbol_map(tag: str) -> dict:
    """{name: VA} from the committed linker map of `tag` (J140: rb3_backup_symbols.ld)."""
    tag = tag.upper()
    path = FW / ("rb3_backup_symbols.ld" if tag == "J140"
                 else f"rb3_backup_symbols_{tag.lower()}.ld")
    pre = tag.lower()
    out = {}
    for m in re.finditer(rf"PROVIDE\(\s*{pre}_(\w+)\s*=\s*(0x[0-9A-Fa-f]+)\s*\)", path.read_text()):
        out[m.group(1)] = int(m.group(2), 16)
    if len(out) != 17:
        raise SystemExit(f"{path.name}: expected 17 stock symbols, found {len(out)}")
    return out


def load_target_constants(tag: str) -> dict:
    tag = tag.upper()
    text = (FW / ("rb3_target.h" if tag == "J140" else f"rb3_target_{tag.lower()}.h")).read_text()
    if tag == "J140":
        text = text[text.index("#else"):]           # the J140 default block
    vals = {k: int(v, 16) for k, v in
            re.findall(r"#define (RB3_\w+_VA|RB3_OS_DELAY_THUMB)\s+(0x[0-9A-Fa-f]+)", text)}
    for k in ("RB3_OS_DELAY_THUMB", "RB3_PAYLOAD_VA", "RB3_HOOK_VA"):
        if k not in vals:
            raise SystemExit(f"{tag}: {k} missing from target header")
    return vals


def parse_elf(path: Path):
    """(text_va, text_bytes, [(va, '$a'|'$d'|'$t')]) for a 32-bit LE ARM ELF."""
    b = path.read_bytes()
    if b[:4] != b"\x7fELF" or b[4] != 1 or b[5] != 1:
        raise SystemExit(f"{path}: not a 32-bit little-endian ELF")
    shoff, = struct.unpack_from("<I", b, 0x20)
    shentsize, shnum, shstrndx = struct.unpack_from("<HHH", b, 0x2E)
    secs = [struct.unpack_from("<10I", b, shoff + i * shentsize) for i in range(shnum)]
    shstr = secs[shstrndx]

    def name(off, strsec):
        s = b[strsec[4] + off:]
        return s[:s.index(b"\0")].decode()
    by = {name(s[0], shstr): s for s in secs}
    text = by.get(".text")
    if text is None:
        raise SystemExit(f"{path}: no .text")
    text_va, text_bytes = text[3], b[text[4]:text[4] + text[5]]
    symtab, strtab = by.get(".symtab"), by.get(".strtab")
    if symtab is None or strtab is None:
        raise SystemExit(f"{path}: no symbol table (mapping symbols are required)")
    maps = []
    for i in range(symtab[5] // 16):
        st_name, st_value, _, _, _, st_shndx = struct.unpack_from("<IIIBBH", b, symtab[4] + i * 16)
        n = name(st_name, strtab)
        if n in ("$a", "$d", "$t") or n.startswith(("$a.", "$d.", "$t.")):
            if text_va <= st_value < text_va + len(text_bytes):
                maps.append((st_value, n[:2]))
    maps.sort()
    if not maps or maps[0][0] != text_va:
        raise SystemExit(f"{path}: mapping symbols do not cover the start of .text")
    return text_va, text_bytes, maps


# --- analysis -------------------------------------------------------------------
def analyze(elf: Path):
    """Stock branches, literal words and MOVW/MOVT constants of one payload."""
    text_va, text, maps = parse_elf(elf)
    end = text_va + len(text)
    ranges = [(va, maps[i + 1][0] if i + 1 < len(maps) else end, k) for i, (va, k) in enumerate(maps)]
    if any(k == "$t" for *_, k in ranges):
        raise SystemExit(f"{elf}: Thumb code in the payload is not expected")
    md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
    md.detail = True
    branches, literals, movpairs, problems = [], [], [], []
    for lo, hi, kind in ranges:
        if kind != "$a":
            continue
        decoded = list(md.disasm(text[lo - text_va:hi - text_va], lo))
        if sum(i.size for i in decoded) != hi - lo:
            problems.append(f"undecodable ARM code in {lo:#x}..{hi:#x}")
        movw = {}
        for ins in decoded:
            if ins.group(capstone.CS_GRP_JUMP) or ins.group(capstone.CS_GRP_CALL):
                ops = ins.operands
                if ops and ops[0].type == cs_arm.ARM_OP_IMM:
                    t = ops[0].imm & 0xFFFFFFFF
                    if not (text_va <= t < end):
                        branches.append((ins.address, ins.mnemonic, t))
            for op in ins.operands:
                if op.type == cs_arm.ARM_OP_MEM and op.mem.base == cs_arm.ARM_REG_PC:
                    if op.mem.index != 0 or not ins.mnemonic.startswith("ldr") or ins.mnemonic[3:4] in ("b", "h", "d"):
                        problems.append(f"{ins.address:#x}: unexpected PC-relative form '{ins.mnemonic} {ins.op_str}'")
                        continue
                    a = ins.address + 8 + op.mem.disp
                    if not (text_va <= a and a + 4 <= end):
                        problems.append(f"{ins.address:#x}: literal outside the payload")
                        continue
                    literals.append((ins.address, struct.unpack_from("<I", text, a - text_va)[0]))
            if ins.mnemonic.startswith("movw"):
                movw[ins.operands[0].reg] = ins.operands[1].imm & 0xFFFF
            elif ins.mnemonic.startswith("movt"):
                r = ins.operands[0].reg
                movpairs.append((ins.address, ((ins.operands[1].imm & 0xFFFF) << 16) | movw.get(r, 0)))
    return {"text_va": text_va, "text": text, "end": end, "branches": branches,
            "literals": literals, "movpairs": movpairs, "problems": problems}


def check(tag: str, elf: Path, ref_elf: Path | None = None) -> tuple[list, dict]:
    tag = tag.upper()
    syms, consts = load_symbol_map(tag), load_target_constants(tag)
    by_va = {v: k for k, v in syms.items()}
    allowed_words = dict(by_va)
    allowed_words[consts["RB3_OS_DELAY_THUMB"]] = "os_delay"
    allowed_words.update(IDENTITY_VAS)
    a = analyze(elf)
    problems = list(a["problems"])
    if a["text_va"] != consts["RB3_PAYLOAD_VA"]:
        problems.append(f".text at {a['text_va']:#x}, target header says {consts['RB3_PAYLOAD_VA']:#x}")

    calls = collections.Counter()
    for addr, mn, t in a["branches"]:
        if t in by_va:
            calls[by_va[t]] += 1
        else:
            problems.append(f"{addr:#x}: {mn} to {t:#x}, not a {tag} stock symbol")
    lits = collections.Counter()
    for addr, w in a["literals"] + a["movpairs"]:
        if STOCK_LO <= w < STOCK_HI and a["text_va"] > w:
            if w not in allowed_words:
                problems.append(f"{addr:#x}: literal {w:#x} in stock code range is not an allowed {tag} reference")
            lits[allowed_words.get(w, f"{w:#x}")] += 1
        elif a["text_va"] <= w < a["end"]:
            lits["<payload>"] += 1
        else:
            lits[f"{w:#x}"] += 1
    if tag != "J140":
        j = load_symbol_map("J140")
        jonly = {v: k for k, v in j.items() if v not in by_va}
        jod = load_target_constants("J140")["RB3_OS_DELAY_THUMB"]
        if jod != consts["RB3_OS_DELAY_THUMB"]:
            jonly[jod] = "os_delay"
        text = a["text"]
        for off in range(0, len(text) - 3, 4):
            w, = struct.unpack_from("<I", text, off)
            if w in jonly:
                problems.append(f"{a['text_va'] + off:#x}: word {w:#x} is the J140 address of "
                                f"{jonly[w]} (not rebound)")
    summary = {"calls": calls, "literals": lits, "branches": len(a["branches"]),
               "pool_words": len(a["literals"]), "movt": len(a["movpairs"])}

    if ref_elf is not None:
        _, rs = check("J140", ref_elf)
        if rs.get("problems"):
            problems += [f"reference: {p}" for p in rs["problems"]]
        if calls != rs["calls"]:
            problems.append(f"stock calls differ from the J140 build: J140-only "
                            f"{dict(rs['calls'] - calls)}, {tag}-only {dict(calls - rs['calls'])}")
        extra = lits - rs["literals"]
        missing = rs["literals"] - lits
        allowed_extra = {"<payload>", "version_end", "app_id_end/version"}
        if missing or any(k not in allowed_extra for k in extra):
            problems.append(f"literals differ from the J140 build: J140-only {dict(missing)}, "
                            f"{tag}-only {dict(extra)}")
    summary["problems"] = problems
    return problems, summary


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[1])
    ap.add_argument("--tag", required=True)
    ap.add_argument("--elf", type=Path, required=True)
    ap.add_argument("--ref-elf", type=Path, help="J140 payload ELF from the same tree and toolchain")
    args = ap.parse_args()
    problems, s = check(args.tag, args.elf, args.ref_elf)
    print(f"{args.tag.upper()}: {s['branches']} stock branches -> "
          f"{sum(s['calls'].values())} by name over {len(s['calls'])} functions; "
          f"{s['pool_words']} literal words; {s['movt']} MOVT")
    for p in problems:
        print(f"[CHK] {p}")
    print("PAYLOAD REFERENCES OK" if not problems else f"FAILED ({len(problems)} problem(s))")
    sys.exit(0 if not problems else 1)


if __name__ == "__main__":
    main()
