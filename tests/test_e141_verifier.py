#!/usr/bin/env python3
"""Exercise E141 verification against the B5 C core with synthetic storage."""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import verify_b5_backup  # noqa: E402

# Reuse the existing host HAL with a single armed trigger in a clean directory.
# No production firmware, radio, real backup or external SD card is required.
DRIVER = r"""
#define main host_suite_main
#include "rb3_backup_state_test.c"
#undef main
int main(int argc, char **argv) {
    mock_ctx_t m = {0};
    rb3b_session_state_t s;
    rb3b_hal_t hal = {
        .ctx = &m, .nc_stream_buf = g_test_nc_stream,
        .nc_text_buf = g_test_nc_text, .nc_text_cap = sizeof(g_test_nc_text),
        .check_j140_identity = m_check_id, .assert_tx_inhibit = m_tx_inh,
        .restore_tx_inhibit = m_tx_restore, .cache_clean_range = m_cache,
        .sd_open_write = m_open_w, .sd_open_read = m_open_r, .sd_write = m_write,
        .sd_read = m_read, .sd_close = m_close, .sd_sync_all = m_sync,
        .progress_sync = m_progress_sync, .set_eeprom_write_suppress = m_set_ee,
        .ic704_xip_read = m_ic704
    };
    if (argc != 2) return 1;
    reset_m(&m);
    m.ic704 = calloc(1, RB3B_IC704_SIZE);
    if (!m.ic704) return 1;
    arm_trigger("./", argv[1]);
    int rc = rb3b_run_from_sd_triggers(&hal, "./", &s);
    free(m.ic704);
    return rc != RB3B_OK || !s.runtime_state_restored || s.disruptive_entered;
}
"""


class E141StageTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        root = Path(tmp.name)
        exe = root / "simulate"
        fw = ROOT / "firmware"
        subprocess.run(["cc", "-std=c99", "-O2", "-Wall", "-Wextra", "-Werror",
                        "-DRB3_TARGET_E141", "-I", str(fw), str(fw / "rb3_backup_core.c"),
                        str(fw / "rb3_backup_sha256.c"), "-x", "c", "-", "-o", str(exe)],
                       input=DRIVER, text=True, check=True)
        cls.selftest, cls.ic704 = root / "selftest", root / "ic704"
        for directory, trigger in [(cls.selftest, "RB3_STG12.TRG"), (cls.ic704, "RB3_STG3_IC704.TRG")]:
            directory.mkdir()
            subprocess.run([str(exe), trigger], cwd=directory, check=True)

    def check_bad_file(self, directory, filename, data):
        path = directory / filename
        before = path.read_bytes() if path.exists() else None
        try:
            if data is None:
                path.unlink()
            else:
                path.write_bytes(data)
            result = verify_b5_backup.verify(directory, e141_stage=directory.name)
            self.assertFalse(result["overall_ok"], filename)
        finally:
            if before is None:
                path.unlink()
            else:
                path.write_bytes(before)

    def test_cli_and_default_separation(self):
        for directory in (self.selftest, self.ic704):
            result = subprocess.run([sys.executable, str(ROOT / "tools/verify_b5_backup.py"),
                                     str(directory), "--e141-stage", directory.name],
                                    capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            report = json.loads(result.stdout)
            self.assertTrue(report["overall_ok"] and report["candidate_build"])
            self.assertFalse(report["full_backup_verified"])
            self.assertEqual(list(report["files"]), ["IC704"] if directory == self.ic704 else [])
            self.assertFalse(verify_b5_backup.verify(directory)["overall_ok"])
        self.assertFalse(verify_b5_backup.verify(self.selftest, e141_stage="ic704")["overall_ok"])
        self.assertFalse(verify_b5_backup.verify(self.ic704, e141_stage="selftest")["overall_ok"])

    def test_wrong_target_stale_data_and_failures(self):
        for filename in ["RB3_SELFTEST.TXT", "RB3_session_manifest.json", "RB5_COMPLETION.json",
                         "RB5_PROGRESS_A.json", "RB5_PROGRESS_B.json"]:
            data = (self.selftest / filename).read_bytes()
            for target in (b"E140", b"J140", b"J141"):
                self.check_bad_file(self.selftest, filename, data.replace(b"E141", target))
        for content in [None, b"", b"ARMED\r\n", b"CONSUMED"]:
            self.check_bad_file(self.selftest, "RB3_STG12.TRG", content)
        for extra in ["RB3_FULL_BACKUP.TRG", "RB5_POST_RESTART.json", "IC705_EEPROM.bin"]:
            self.check_bad_file(self.selftest, extra, b"stale")
        for filename, field, value in [
            ("RB3_session_manifest.json", "build_id", "RB3-DEDICATED-BACKUP-FINAL-E141-V5"),
            ("RB3_session_manifest.json", "requested_mask", 63),
            ("RB3_session_manifest.json", "storage_write_operations", 1),
            ("RB3_session_manifest.json", "disruptive_entered", True),
            ("RB5_COMPLETION.json", "post_restart_receipt", True),
            ("RB5_COMPLETION.json", "sd_unmount_status", 0),
            ("RB5_COMPLETION.json", "sd_sync_status", -31),
            ("RB5_COMPLETION.json", "arm_sha256", "0" * 64),
            ("RB5_PROGRESS_A.json", "result", -10),
            ("RB5_PROGRESS_B.json", "event", 95),
        ]:
            doc = json.loads((self.ic704 / filename).read_text())
            doc[field] = value
            self.check_bad_file(self.ic704, filename, json.dumps(doc).encode())

    def test_incomplete_or_corrupt_dump(self):
        name = "IC704_ARM.bin"
        self.check_bad_file(self.ic704, name, None)
        self.check_bad_file(self.ic704, name, b"truncated")
        self.check_bad_file(self.ic704, name, b"\x01" + bytes(16777215))
        self.check_bad_file(self.ic704, "SHA256SUMS.txt", b"# stale\n")
        for field, value in [("status", -10), ("passed", False), ("sha256", "0" * 64)]:
            manifest = json.loads((self.ic704 / "RB3_session_manifest.json").read_text())
            manifest["targets"]["IC704"][field] = value
            self.check_bad_file(self.ic704, "RB3_session_manifest.json", json.dumps(manifest).encode())


if __name__ == "__main__":
    unittest.main()
