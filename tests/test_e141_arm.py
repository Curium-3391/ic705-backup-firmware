#!/usr/bin/env python3
"""Run the E141 menu hook and compiled self-test with Unicorn 2.1.4.

No vendor code is loaded. The CPU stops at the original scan entry. Only
the file service and L2 maintenance are stubbed. No storage chips, RTOS,
device boot, cache coherency or reset behavior are modeled.
"""
import argparse
import hashlib
import json
import struct
import sys
import tempfile
from pathlib import Path

from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM, UC_HOOK_CODE, UC_PROT_READ, UC_PROT_EXEC
from unicorn import arm_const as arm

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from verify_b5_backup import verify  # noqa: E402

HOOK, ENTRY, SCAN = 0x20071EA8, 0x2036B000, 0x2006C62C
APP, VERSION = b"JEBA88IP1BQAY3AV", b"SX4075 V4.61-E00"
TRIGGER, ARMED = "RB3_STG12.TRG", b"ARMED\r\n"
SERVICES = {
    0x201F2B80: "open", 0x201F2BD8: "close", 0x201F2C30: "read", 0x201F2C88: "write",
    0x201E948C: "sync", 0x200641D4: "wait", 0x201255A0: "clean",
}


class Menu:
    def __init__(self, hook, payload, files, *, app=APP, version=VERSION, fault=None):
        self.files = files.copy()
        self.calls = []
        self.fd = self.status = None
        self.fault = fault
        u = self.cpu = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        u.ctl_set_cpu_model(arm.UC_CPU_ARM_CORTEX_A9)
        for page in {addr & ~4095 for addr in [HOOK, SCAN, *SERVICES]}:
            u.mem_map(page, 4096, UC_PROT_READ | UC_PROT_EXEC)
        for addr, name in SERVICES.items():
            u.hook_add(UC_HOOK_CODE, self.service, name, begin=addr, end=addr)
        u.mem_map(0x20005000, 4096, UC_PROT_READ)
        u.mem_write(0x20005040, app + version)
        u.mem_map(ENTRY, 0x4000, UC_PROT_READ | UC_PROT_EXEC)
        u.mem_write(HOOK, hook)
        u.mem_write(ENTRY, payload)
        u.mem_map(0x20380000, 4096)  # saved TX / EEPROM flags
        u.mem_write(0x203806F5, b"\x02\x20")
        u.mem_write(0x203802C2, b"\x01")
        if (app, version) == (APP, VERSION):
            # Mismatched targets must never even read the retained session.
            u.mem_map(0x209F3000, 0x3000)
        u.mem_map(0x209E0000, 0x4000)  # synthetic stack

    def service(self, u, addr, size, name):
        self.calls.append(name)
        a, b, n, out = (u.reg_read(arm.UC_ARM_REG_R0 + i) for i in range(4))
        result = 0
        if name == "wait":
            assert (a, b, n) == (42, 0x46, 0) and self.status is not None
            result, self.status = self.status, None
        elif name == "clean":
            assert a % 32 == 0 and 0x209F3380 <= a < 0x209F4380
        elif name == "sync":
            assert self.fd is None
        else:
            assert self.status is None
            result, self.status = 42, 0  # request ID, asynchronous status
            if name == "open":
                path = bytes(u.mem_read(a, 128)).split(b"\0")[0].decode("ascii")
                prefix = "C:\\IC-705\\"
                assert path.startswith(prefix) and self.fd is None
                leaf = path[len(prefix):]
                assert leaf.isascii() and all(c.isalnum() or c in "._" for c in leaf)
                assert leaf not in ("", ".", "..") and b in (0, 0x8601, 0x8401)
                if not b and leaf not in self.files:
                    self.status = -1
                elif b == 0x8601 and leaf in self.files:
                    self.status = -8  # create-exclusive collision
                else:
                    self.fd = leaf
                    u.mem_write(n, (7).to_bytes(4, "little"))
            else:
                assert a == 7 and self.fd is not None
                if self.fault == name and self.fd == TRIGGER:
                    self.status = -1
                if name == "close":
                    self.fd = None
                else:
                    assert b == 0x209F3380 and 0 < n <= 4096
                    if name == "read":
                        data = self.files[self.fd][:n]
                        if data:
                            u.mem_write(b, data)
                    else:
                        assert name == "write"
                        data = self.files[self.fd] = bytes(u.mem_read(b, n))
                    u.mem_write(out, len(data).to_bytes(4, "little"))
        u.reg_write(arm.UC_ARM_REG_R0, result & 0xFFFFFFFF)
        u.reg_write(arm.UC_ARM_REG_PC, u.reg_read(arm.UC_ARM_REG_LR))

    def run(self):
        u = self.cpu
        saved = {arm.UC_ARM_REG_R4 + i: 0x12340000 + i for i in range(8)}
        saved[arm.UC_ARM_REG_SP] = 0x209E4000
        for reg, value in saved.items():
            u.reg_write(reg, value)
        u.emu_start(HOOK, SCAN, count=3_000_000)
        assert u.reg_read(arm.UC_ARM_REG_PC) == SCAN
        assert u.reg_read(arm.UC_ARM_REG_LR) == HOOK + 4
        assert all(u.reg_read(reg) == value for reg, value in saved.items())
        assert u.mem_read(0x203806F5, 2) == b"\x02\x20"
        assert u.mem_read(0x203802C2, 1) == b"\x01"
        assert self.fd is self.status is None


def check_receipts(hook, payload, build_id):
    # Arm GNU EABI layout of the NOLOAD arena. Supply a synthetic restart
    # gate with all completion flags set and no real storage data.
    start = 0x209F3380 + 4096 + 2048
    session = bytearray(776)
    struct.pack_into("<6I", session, 0, 100, 95, 0, 0, 0, 63)
    session[45:53] = b"\x01" * 8  # stage1_native_ok through sd_unmounted
    receipt = start + len(session) + 12  # latch words and saved flags
    for prefix in (b"", b"old-build", build_id.encode()):
        valid = prefix == build_id.encode()
        menu = Menu(hook, payload, {TRIGGER: ARMED} if valid else {})
        menu.cpu.mem_write(start, bytes(session))
        digest = hashlib.sha256(prefix + session).digest()
        menu.cpu.mem_write(receipt, struct.pack("<I", 0x42354350) + digest)
        menu.run()
        assert menu.cpu.mem_read(receipt, 4) == bytes(4)
        if valid:
            # Export takes priority over a new backup on the same menu entry.
            assert menu.files[TRIGGER] == ARMED
            assert json.loads(menu.files["RB5_COMPLETION.json"])["post_restart_receipt"] is True
            assert json.loads(menu.files["RB5_POST_RESTART.json"])["event"] == 95
        else:
            assert not menu.files and "write" not in menu.calls


def main():
    if not __debug__:
        raise SystemExit("Run without -O to enable ARM smoke-test assertions")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--payload", type=Path, help="test a locally built rb3_backup_fw.bin")
    args = parser.parse_args()
    patch = json.loads((ROOT / "docs/patches/705E141_rb3_b5.json").read_text(encoding="utf-8"))
    op, body = patch["ops"]
    assert (int(op["at"], 16), int(body["at"], 16)) == (HOOK, ENTRY)
    hook = bytes.fromhex(op["hex"])
    payload = args.payload.read_bytes() if args.payload else bytes.fromhex(body["hex"])
    digest = hashlib.sha256(payload).hexdigest()
    if not args.payload:
        assert digest == patch["output"]["payload_sha256"]

    armed = {TRIGGER: ARMED}
    for identity in ({"version": b"SX4075 V4.52-E00"}, {"app": b"Q70RBTXTFUZ0LTF2"}):
        wrong = Menu(hook, payload, armed, **identity)
        wrong.run()
        assert not wrong.calls and wrong.files == armed

    for files, fault in [
        ({}, None), ({TRIGGER: b"CONSUMED\r\n"}, None),
        ({TRIGGER: b""}, None), ({TRIGGER: b"ARMED"}, None), ({TRIGGER: ARMED + b"x"}, None),
        ({**armed, "RB3_FULL_BACKUP.TRG": ARMED}, None),
        ({**armed, "RB3_STG6_WLAN.TRG": b"?"}, None),
        (armed, "read"), (armed, "close"),
    ]:
        skipped = Menu(hook, payload, files, fault=fault)
        skipped.run()
        assert "open" in skipped.calls and "write" not in skipped.calls
        assert skipped.files == files and (not fault or fault in skipped.calls)

    valid = Menu(hook, payload, armed)
    valid.run()
    with tempfile.TemporaryDirectory() as folder:
        for name, data in valid.files.items():
            (Path(folder) / name).write_bytes(data)
        report = verify(folder, e141_stage="selftest")
        assert report["overall_ok"], report
    valid.files[TRIGGER] = ARMED
    valid.calls.clear()
    valid.run()
    assert not valid.calls and valid.files[TRIGGER] == ARMED
    check_receipts(hook, payload, "RB3-DEDICATED-BACKUP-FINAL-E141-V5.1")
    print(f"PASS E141 ARM menu hook, trigger guards, self-test, latch and receipts ({digest})")


if __name__ == "__main__":
    main()
