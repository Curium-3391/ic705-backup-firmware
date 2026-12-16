#!/usr/bin/env python3
"""
generate_patch_json.py — Reproducibly generates a clean-room patch JSON
(docs/patches/705J140_rb3_b5.json) from:
  1) Compiled open-source rb3_backup_fw.bin (built from firmware/*.c & *.S)
  2) User's local unmodified official 705J140.dat (never committed to Git!)

The resulting JSON contains ONLY:
  - Input/output cryptographic digests (MD5 + SHA-256)
  - Single 4-byte ARM BL hook instruction at 0x20071F18 (+ 4-byte expected original opcode check)
  - Our open-source 13,660-byte Cortex-A9 read-only backup payload at 0x2036A000
ZERO proprietary Icom code is embedded in the patch JSON.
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

J140_BASE = 0x20005000
HOOK_VA = 0x20071F18
PAYLOAD_VA = 0x2036A000
EXPECTED_ORIG_OPCODE = bytes.fromhex("dfe9ffeb")


def md5_hex(b: bytes) -> str:
    return hashlib.md5(b).hexdigest()


def sha256_hex(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def encode_arm_bl(src_va: int, dst_va: int) -> bytes:
    delta = dst_va - (src_va + 8)
    assert delta % 4 == 0
    return struct.pack("<I", 0xEB000000 | ((delta >> 2) & 0x00FFFFFF))


REGION_NAMES = {"J": "JP (Japan Domestic)", "E": "EU / Global / USA (Export)"}
PAYLOAD_TRAMPOLINE_HEAD = bytes.fromhex("10402de9")   # push {r4, lr}


def elf_comment(path: Path) -> str:
    """The compiler identification strings from an ELF .comment section."""
    b = path.read_bytes()
    shoff, = struct.unpack_from("<I", b, 0x20)
    shentsize, shnum, shstrndx = struct.unpack_from("<HHH", b, 0x2E)
    secs = [struct.unpack_from("<10I", b, shoff + i * shentsize) for i in range(shnum)]
    strtab = secs[shstrndx]
    for sec in secs:
        nm = b[strtab[4] + sec[0]:].split(b"\0", 1)[0]
        if nm == b".comment":
            raw = b[sec[4]:sec[4] + sec[5]]
            return "; ".join(sorted({x.decode("ascii", "replace") for x in raw.split(b"\0") if x}))
    raise SystemExit(f"{path}: no .comment section (compiler identification)")


def generate_candidate(args) -> dict:
    """Patch JSON for a static-analysis candidate target (hardware_verified false).
    Every input is cross-checked and any mismatch aborts before writing."""
    import port_symbols as ps
    import check_payload_refs as cpr

    tag = args.target_tag.upper()
    if tag not in ps.KNOWN_FIRMWARE or tag == "J140":
        raise SystemExit(f"--target-tag {tag}: candidates are J141, E140, E141")
    for opt in ("ref_dat", "payload_elf", "ref_payload_elf"):
        if getattr(args, opt) is None:
            raise SystemExit(f"--{opt.replace('_', '-')} is required for a candidate target")
    ref_raw, raw = args.ref_dat.read_bytes(), args.official_dat.read_bytes()
    ref_img, stock = ps.validate_identity(ref_raw, raw, tag)
    res = ps.port(ref_img, stock, tag)
    blocking = ps.blocking_failures(res)
    if blocking:
        raise SystemExit("Resolver blocking failures: " + "; ".join(blocking))

    consts = cpr.load_target_constants(tag)
    hook_va = int(res["hook"]["hook_va"], 16)
    payload_va = int(res["payload"]["payload_va_candidate"], 16)
    if (consts["RB3_HOOK_VA"], consts["RB3_PAYLOAD_VA"], consts["RB3_OS_DELAY_THUMB"]) != \
            (hook_va, payload_va, int(res["os_delay"]["va_thumb"], 16)):
        raise SystemExit(f"firmware/rb3_target_{tag.lower()}.h is stale: regenerate it with "
                         f"tools/port_symbols.py --emit-h")
    syms = cpr.load_symbol_map(tag)
    if syms != {n: int(v["va"], 16) for n, v in res["arm_symbols"].items()}:
        raise SystemExit(f"firmware/rb3_backup_symbols_{tag.lower()}.ld is stale")

    problems, summary = cpr.check(tag, args.payload_elf, args.ref_payload_elf)
    if problems:
        raise SystemExit("Payload reference check failed:\n  " + "\n  ".join(problems))
    payload = args.payload_bin.read_bytes()
    text_va, text, _ = cpr.parse_elf(args.payload_elf)
    if payload != text or text_va != payload_va:
        raise SystemExit("--payload-bin is not the .text of --payload-elf at the target payload VA")
    if not payload.startswith(PAYLOAD_TRAMPOLINE_HEAD) or len(payload) > 0x4000:
        raise SystemExit("payload does not start with the trampoline or exceeds 16 KiB")
    tail = struct.unpack_from("<I", payload, 12)[0]
    tail_target = payload_va + 12 + 8 + ((((tail & 0xFFFFFF) ^ 0x800000) - 0x800000) * 4)
    if (tail >> 24) != 0xEA or tail_target != syms["t28_fw_scan_0x3d"]:
        raise SystemExit("trampoline tail branch does not reach the target t28_fw_scan_0x3d")

    expected = bytes.fromhex(res["hook"]["expected_orig_opcode"])
    hook_off = hook_va - J140_BASE
    if stock[hook_off:hook_off + 4] != expected or expected != EXPECTED_ORIG_OPCODE:
        raise SystemExit(f"Unexpected original opcode at 0x{hook_va:x}")
    bl_bytes = encode_arm_bl(hook_va, payload_va)
    image = bytearray(stock)
    image[hook_off:hook_off + 4] = bl_bytes
    payload_off = payload_va - J140_BASE
    if payload_off < len(image):
        raise SystemExit("Payload offset overlaps stock image")
    image.extend(bytes(payload_off - len(image)))
    image.extend(payload)
    patched_image = bytes(image)
    patched_dat = codec.repack(raw, patched_image, new_bootstrap=None)
    if codec.extract(patched_dat)[0] != patched_image:
        raise SystemExit("repacked .dat does not decode back to the patched image")

    region = REGION_NAMES[tag[0]]
    version = f"1.{tag[2:]}"
    build_id = ps.build_id(tag)
    scope = ("E141 B5.1 with strict one-shot markers and build-bound receipts"
             if tag == "E141" else "RB3 B5")
    return {
        "schema_version": 1,
        "id": f"rb3-b5-{tag.lower()}",
        "build_id": build_id,
        "description": f"CANDIDATE, NOT HARDWARE VERIFIED. IC-705 {region} v{version} read-only "
                       f"5-chip backup firmware ({scope}) built from the same sources as the "
                       f"verified J140 build against the static {tag} symbol port. Do not flash "
                       f"before full G1-G7 verification on {tag} hardware.",
        "hardware_verified": False,
        "verified_scope": "NONE (static-analysis candidate)",
        "bootloader_modified": False,
        "load_address": f"0x{J140_BASE:08x}",
        "image_size": len(patched_image),
        "candidate": {
            "symbols_file": f"firmware/rb3_backup_symbols_{tag.lower()}.ld",
            "target_header": f"firmware/rb3_target_{tag.lower()}.h",
            "build": f"make -C firmware TARGET={tag}",
            "toolchain": elf_comment(args.payload_elf.parent / "core.o"),
            "payload_refs_check": f"tools/check_payload_refs.py: {summary['branches']} stock "
                                  f"branches by name, {summary['pool_words']} literal words, "
                                  f"0 problems",
            "analysis": "docs_technical/PORT_ANALYSIS_J141_E140_E141.md",
        },
        "input": {
            "radio": "IC-705",
            "region": region,
            "version": version,
            "file": f"705{tag}.dat",
            "size_bytes": len(raw),
            "md5": md5_hex(raw),
            "sha256": sha256_hex(raw),
            "main_size_bytes": len(stock),
            "main_md5": md5_hex(stock),
            "main_sha256": sha256_hex(stock),
        },
        "output": {
            "file": "705RB3B5.dat",
            "size_bytes": len(patched_dat),
            "md5": md5_hex(patched_dat),
            "sha256": sha256_hex(patched_dat),
            "main_size_bytes": len(patched_image),
            "main_md5": md5_hex(patched_image),
            "main_sha256": sha256_hex(patched_image),
            "payload_size_bytes": len(payload),
            "payload_sha256": sha256_hex(payload),
        },
        "ops": [
            {
                "comment": f"Single ARM BL hook at stock Firmware Update menu entry "
                           f"(0x{hook_va:08X} -> 0x{payload_va:08X})",
                "at": f"0x{hook_va:08x}",
                "expected_orig_hex": expected.hex(),
                "hex": bl_bytes.hex(),
            },
            {
                "comment": f"Open-source Cortex-A9 read-only 5-chip backup payload compiled "
                           f"from firmware/ (make TARGET={tag})",
                "at": f"0x{payload_va:08x}",
                "hex": payload.hex(),
            },
        ],
    }


def main() -> None:
    ap = argparse.ArgumentParser(description="Generate clean-room RB3 B5 patch JSON")
    ap.add_argument("--official-dat", type=Path, required=True,
                    help="Local unmodified official .dat of the target (705J140.dat by default)")
    ap.add_argument("--payload-bin", type=Path, required=True, help="Compiled open-source rb3_backup_fw.bin")
    ap.add_argument("--out", type=Path, required=True, help="Output patch JSON path")
    ap.add_argument("--target-tag", default="J140",
                    help="J140 (verified, default) or a candidate: J141, E140, E141")
    ap.add_argument("--ref-dat", type=Path, help="candidate only: local 705J140.dat reference")
    ap.add_argument("--payload-elf", type=Path, help="candidate only: rb3_backup_fw.elf of this build")
    ap.add_argument("--ref-payload-elf", type=Path,
                    help="candidate only: the J140 rb3_backup_fw.elf from the same tree and toolchain")
    args = ap.parse_args()

    if args.target_tag.upper() != "J140":
        patch_obj = generate_candidate(args)
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(patch_obj, indent=2) + "\n", encoding="utf-8")
        print(json.dumps({"out": str(args.out), "hardware_verified": False,
                          "output_sha256": patch_obj["output"]["sha256"],
                          "payload_bytes": patch_obj["output"]["payload_size_bytes"]}, indent=2))
        return

    raw = args.official_dat.read_bytes()
    payload = args.payload_bin.read_bytes()
    stock, _, _ = codec.extract(raw)

    hook_off = HOOK_VA - J140_BASE
    if stock[hook_off : hook_off + 4] != EXPECTED_ORIG_OPCODE:
        raise SystemExit(
            f"Unexpected original opcode at 0x{HOOK_VA:x}: {stock[hook_off:hook_off+4].hex()} != {EXPECTED_ORIG_OPCODE.hex()}"
        )

    bl_bytes = encode_arm_bl(HOOK_VA, PAYLOAD_VA)
    image = bytearray(stock)
    image[hook_off : hook_off + 4] = bl_bytes
    payload_off = PAYLOAD_VA - J140_BASE
    if payload_off < len(image):
        raise SystemExit("Payload offset overlaps stock image")
    image.extend(bytes(payload_off - len(image)))
    image.extend(payload)
    patched_image = bytes(image)

    patched_dat = codec.repack(raw, patched_image, new_bootstrap=None)

    patch_obj = {
        "schema_version": 1,
        "id": "rb3-b5-j140",
        "build_id": "RB3-DEDICATED-BACKUP-FINAL-J140-V5",
        "description": "IC-705 JP v1.40 read-only 5-chip full-storage backup firmware (RB3 B5). Clean-room patch: 4-byte ARM BL hook + open-source Cortex-A9 payload.",
        "hardware_verified": True,
        "verified_scope": "IC-705 JP (705J140.dat v1.40) ONLY",
        "bootloader_modified": False,
        "load_address": f"0x{J140_BASE:08x}",
        "image_size": len(patched_image),
        "input": {
            "radio": "IC-705",
            "region": "JP",
            "version": "1.40",
            "file": "705J140.dat",
            "size_bytes": len(raw),
            "md5": md5_hex(raw),
            "sha256": sha256_hex(raw),
            "main_size_bytes": len(stock),
            "main_md5": md5_hex(stock),
            "main_sha256": sha256_hex(stock),
        },
        "output": {
            "file": "705RB3B5.dat",
            "size_bytes": len(patched_dat),
            "md5": md5_hex(patched_dat),
            "sha256": sha256_hex(patched_dat),
            "main_size_bytes": len(patched_image),
            "main_md5": md5_hex(patched_image),
            "main_sha256": sha256_hex(patched_image),
            "payload_size_bytes": len(payload),
            "payload_sha256": sha256_hex(payload),
        },
        "ops": [
            {
                "comment": "Single ARM BL hook at stock Firmware Update menu entry (0x20071F18 -> 0x2036A000)",
                "at": f"0x{HOOK_VA:08x}",
                "expected_orig_hex": EXPECTED_ORIG_OPCODE.hex(),
                "hex": bl_bytes.hex(),
            },
            {
                "comment": "Open-source Cortex-A9 read-only 5-chip backup payload compiled from firmware/",
                "at": f"0x{PAYLOAD_VA:08x}",
                "hex": payload.hex(),
            },
        ],
    }

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(patch_obj, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({
        "out": str(args.out),
        "output_md5": patch_obj["output"]["md5"],
        "output_sha256": patch_obj["output"]["sha256"],
        "payload_bytes": len(payload),
    }, indent=2))


if __name__ == "__main__":
    main()
