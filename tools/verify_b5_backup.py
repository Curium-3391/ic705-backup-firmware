#!/usr/bin/env python3
"""Read-only B5 acceptance requires a matching restart receipt by default.

Usage: python3 verify_b5_backup.py /path/to/IC-705
       python3 verify_b5_backup.py /path/to/IC-705 --e141-stage selftest
       python3 verify_b5_backup.py /path/to/IC-705 --e141-stage ic704
Use a separate directory for each run, including the consumed trigger.
No reconstruction or writes to the input directory are performed.
"""
import argparse
import hashlib
import json
import sys
import analyze_b5_progress
from pathlib import Path


E141_STAGES = {"selftest": (1, "RB3_STG12.TRG"), "ic704": (3, "RB3_STG3_IC704.TRG")}
E141_BUILD_ID = "RB3-DEDICATED-BACKUP-FINAL-E141-V5.1"
IC704_SIZE = 16 * 1024 * 1024


def _expect(record, name, **expected):
    for key, value in expected.items():
        if (not isinstance(record, dict) or type(record.get(key)) is not type(value)
                or record[key] != value):
            raise ValueError(f"{name}: missing or unexpected {key}")


def _check_e141_stage(directory, stage):
    """Check only the two non-disruptive E141 bring-up runs, never a full backup."""
    if stage not in E141_STAGES:
        raise ValueError("Expected E141 stage selftest or ic704")
    mask, trigger = E141_STAGES[stage]
    names = [p.name.upper() for p in directory.iterdir()]
    if [n for n in names if n.startswith("RB3_") and n.endswith(".TRG")] != [trigger]:
        raise ValueError(f"Expected only the consumed {trigger} trigger")
    if (directory / trigger).read_bytes() != b"CONSUMED\r\n":
        raise ValueError(f"{trigger} is not consumed")
    if "RB5_POST_RESTART.JSON" in names:
        raise ValueError("Unexpected restart report in a non-disruptive run")
    if (directory / "RB3_SELFTEST.TXT").read_text(encoding="ascii").splitlines() != [
        "RB3_BACKUP_FW_SELFTEST_OK", "TARGET=IC-705-EX-E141",
        f"BUILD_ID={E141_BUILD_ID}", "MODE=READONLY-STORAGE-ZERO-WRITE-ONESHOT",
    ]:
        raise ValueError("Missing or incorrect E141 self-test evidence")

    def load(name):
        return json.loads((directory / name).read_text(encoding="utf-8"))

    identity = dict(build_id=E141_BUILD_ID, requested_mask=mask)
    # The non-disruptive path syncs the report and returns to the menu.
    # The unmount status stays at its initial value (not requested).
    completed = dict(**identity, backup_status=0, completion_status=0, progress_log_status=0,
                     sd_sync_status=0, sd_unmount_status=1)
    manifest = load("RB3_session_manifest.json")
    _expect(manifest, "Manifest", **completed, overall_status=0, storage_write_operations=0,
            stage1_native_ok=True, stage2_sd_ok=True, tx_inhibit_ok=True,
            trigger_consumed=True, disruptive_entered=False)
    # Both alternating checkpoints are required. Event 98 records the report
    # sync result and 94 records the return, unlike restart gate 95.
    final_seq = 20 if stage == "selftest" else 91  # IC704 adds 7 events and 64 x 256 KiB
    for seq, event in [(final_seq - 1, 98), (final_seq, 94)]:
        name = "RB5_PROGRESS_A.json" if seq % 2 else "RB5_PROGRESS_B.json"
        _expect(load(name), name, **identity, seq=seq, event=event, offset=0,
                result=0, prior_log_status=0, post_restart=False, wlan_sha256="")

    filenames = {"IC704": "IC704_ARM.bin", "IC705": "IC705_EEPROM.bin",
                 "IC706": "IC706_EEPROM.bin", "WLAN": "WLAN_FLASH.bin",
                 "IC553": "IC553_DSP_FPGA.bin"}
    targets = manifest.get("targets")
    if not isinstance(targets, dict) or targets.keys() != filenames.keys():
        raise ValueError("Unexpected manifest target set")
    files = {}
    digest = ""
    sums = "# RB3 SELFTEST ONLY - NO STORAGE DUMPS REQUESTED\n"
    for key, name in filenames.items():
        selected = stage == "ic704" and key == "IC704"
        if selected:
            with (directory / name).open("rb") as stream:
                image = stream.read(IC704_SIZE + 1)
            if len(image) != IC704_SIZE:
                raise ValueError("IC704 size mismatch")
            digest = hashlib.sha256(image).hexdigest()
            files[key] = {"bytes": IC704_SIZE, "sha256": digest}
            sums = f"{digest}  {name}\n"
        elif name.upper() in names:
            raise ValueError(f"Unexpected dump {name} in this stage")
        _expect(targets[key], key, file=name, executed=selected, passed=selected, status=0,
                bytes=IC704_SIZE if selected else 0, sha256=digest if selected else "", jedec="000000")
    if (directory / "SHA256SUMS.txt").read_text(encoding="ascii") != sums:
        raise ValueError("SHA256SUMS does not match the selected stage")
    _expect(load("RB5_COMPLETION.json"), "Receipt", **completed, completion_log_status=0,
            post_restart_receipt=False, wlan_sha256="", arm_sha256=digest)
    return files


def verify(directory, *, e141_stage=None):
    directory = Path(directory)
    if e141_stage is not None:
        try:
            files = _check_e141_stage(directory, e141_stage)
        except (OSError, ValueError) as exc:
            return {"overall_ok": False, "e141_stage": e141_stage, "errors": [str(exc)]}
        return {"overall_ok": True, "e141_stage": e141_stage, "errors": [], "files": files,
                "candidate_build": True, "full_backup_verified": False,
                "note": "E141 stage evidence only. Hardware qualification and recovery remain unverified."}
    errors = []
    manifest = json.loads((directory / "RB3_session_manifest.json").read_text())
    receipt = json.loads((directory / "RB5_COMPLETION.json").read_text())
    sums = {}
    for line in (directory / "SHA256SUMS.txt").read_text().splitlines():
        if line.strip() and not line.startswith("#"):
            digest, name = line.split()
            sums[name] = digest
    if manifest.get("build_id") not in analyze_b5_progress.KNOWN_BUILD_IDS:
        errors.append("Manifest is not V5")
    candidate = manifest.get("build_id") in analyze_b5_progress.KNOWN_BUILD_IDS - {
        "RB3-DEDICATED-BACKUP-FINAL-J140-V5"}
    if receipt.get("build_id") != manifest.get("build_id"):
        errors.append("Receipt version mismatch")
    if not manifest.get("stage1_native_ok") or not manifest.get("stage2_sd_ok"):
        errors.append("Self-test did not pass")
    if not manifest.get("trigger_consumed") or manifest.get("backup_status") != 0:
        errors.append("Backup failed or trigger not consumed")
    if manifest.get("overall_status") != 0:
        errors.append("Manifest records an error")
    if receipt.get("requested_mask") != manifest.get("requested_mask"):
        errors.append("Receipt belongs to a different requested mask")
    if not receipt.get("post_restart_receipt"):
        errors.append("Final receipt missing: after automatic restart enter Firmware Update once without a new trigger")
    for key in ["backup_status", "completion_status", "sd_sync_status", "sd_unmount_status", "completion_log_status", "progress_log_status"]:
        if receipt.get(key) != 0:
            errors.append(f"Receipt {key}={receipt.get(key)}")
    progress = analyze_b5_progress.inspect(directory)
    final = progress["latest"]
    if not final or not final.get("post_restart") or final.get("event") != 95:
        errors.append("Missing retained restart-gate progress export")
    elif (final.get("build_id") != manifest.get("build_id")
          or final.get("requested_mask") != manifest.get("requested_mask")
          or final.get("wlan_sha256") != receipt.get("wlan_sha256")
          or final.get("result") != 0 or final.get("prior_log_status") != 0):
        errors.append("Retained progress records a failure or belongs to a different backup")
    files = {}
    expected = [(2,"IC704",IC704_SIZE), (4,"IC705",131072), (8,"IC706",131072),
                (16,"WLAN",4194304), (32,"IC553",2097152)]
    for bit, key, size in expected:
        if not manifest.get("requested_mask",0) & bit:
            continue
        target = manifest["targets"][key]
        path = directory / target["file"]
        if not target.get("executed") or not target.get("passed") or target.get("status") != 0:
            errors.append(f"{key} did not pass")
        if not path.exists():
            errors.append(f"Missing {path.name}")
            continue
        data = path.read_bytes()
        digest = hashlib.sha256(data).hexdigest()
        files[key] = {"bytes":len(data), "sha256":digest}
        if len(data) != size or target.get("bytes") != size:
            errors.append(f"{key} size mismatch")
        if digest != target.get("sha256") or digest != sums.get(path.name):
            errors.append(f"{key} hash mismatch")
        receipt_key = {"WLAN":"wlan_sha256", "IC704":"arm_sha256"}.get(key)
        if receipt_key and receipt.get(receipt_key) != digest:
            errors.append(f"{key} receipt belongs to a different backup")
    if manifest["targets"]["WLAN"].get("passed") and manifest["targets"]["WLAN"].get("jedec") != "C22816":
        errors.append("Unexpected WLAN JEDEC on this radio")
    if manifest["targets"]["IC553"].get("passed") and manifest["targets"]["IC553"].get("jedec") != "9D6015":
        errors.append("Unexpected IC553 JEDEC")
    result_note = ({"candidate_build": True,
                    "candidate_note": f"{manifest['build_id']} is a G1-G7 candidate build, not hardware verified"}
                   if candidate else {})
    return {"overall_ok":not errors, "errors":errors, "files":files, **result_note,
            "note":"Backup integrity and final sync/unmount receipt checked; physical power-key shutdown still requires operator observation."}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Verify a single B5 backup or E141 qualification stage")
    parser.add_argument("directory", type=Path)
    parser.add_argument("--e141-stage", choices=E141_STAGES,
                        help="verify only one non-disruptive E141 run including its consumed trigger")
    args = parser.parse_args()
    try:
        result = verify(args.directory, e141_stage=args.e141_stage)
    except (OSError, ValueError, KeyError, IndexError) as exc:
        result = {"overall_ok":False,"errors":[str(exc)]}
    print(json.dumps(result,indent=2))
    sys.exit(0 if result["overall_ok"] else 1)
