#!/usr/bin/env python3
"""Fail-closed ownership guard for firmware build directories.

The Makefile runs this module in read-only ``--check`` mode while parsing, so
``make -n`` never creates a directory or ownership stamp.  The ``--claim``
mode is a normal build recipe and creates the stamp only after the directory
has been checked again.
"""

from __future__ import annotations

import argparse
import os
import stat
import sys
from pathlib import Path
from typing import Union

STAMP_NAME = ".rb3_target"
VALID_TARGETS = {"J140", "J141", "E140", "E141"}

PathLike = Union[str, os.PathLike[str]]


class BuildDirError(RuntimeError):
    """The build directory cannot be safely assigned to the requested target."""


def _lstat(path: Path, description: str) -> os.stat_result:
    try:
        return os.lstat(path)
    except OSError as exc:
        raise BuildDirError(
            f"cannot inspect {description} '{path}': {exc.strerror or exc}"
        ) from exc


def _read_stamp(stamp: Path) -> str:
    """Read and validate a regular, non-symlink ownership stamp."""
    try:
        before = os.lstat(stamp)
    except OSError as exc:
        raise BuildDirError(
            f"cannot inspect ownership stamp '{stamp}': {exc.strerror or exc}"
        ) from exc

    if not stat.S_ISREG(before.st_mode):
        raise BuildDirError(
            f"ownership stamp '{stamp}' is not a regular file; refusing to guess its owner"
        )

    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(stamp, flags)
    except OSError as exc:
        raise BuildDirError(
            f"cannot read ownership stamp '{stamp}': {exc.strerror or exc}"
        ) from exc

    try:
        opened = os.fstat(fd)
        if not stat.S_ISREG(opened.st_mode):
            raise BuildDirError(
                f"ownership stamp '{stamp}' changed type while being read"
            )
        if (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino):
            raise BuildDirError(
                f"ownership stamp '{stamp}' changed while being read"
            )

        data = bytearray()
        while len(data) <= 8:
            try:
                chunk = os.read(fd, 9 - len(data))
            except OSError as exc:
                raise BuildDirError(
                    f"cannot read ownership stamp '{stamp}': {exc.strerror or exc}"
                ) from exc
            if not chunk:
                break
            data.extend(chunk)
    finally:
        try:
            os.close(fd)
        except OSError as exc:
            raise BuildDirError(
                f"cannot close ownership stamp '{stamp}': {exc.strerror or exc}"
            ) from exc

    # Accept both the legacy Makefile's printf('%s') representation and the
    # newline-terminated form written by this helper.
    for target in VALID_TARGETS:
        if bytes(data) in (target.encode("ascii"), target.encode("ascii") + b"\n"):
            return target

    raise BuildDirError(
        f"ownership stamp '{stamp}' is malformed or contains an unknown target"
    )


def _directory_state(directory: Path) -> bool:
    """Return False when absent; reject non-directories and symlinks."""
    try:
        info = os.lstat(directory)
    except FileNotFoundError:
        return False
    except OSError as exc:
        raise BuildDirError(
            f"cannot inspect build directory '{directory}': {exc.strerror or exc}"
        ) from exc

    if not stat.S_ISDIR(info.st_mode):
        raise BuildDirError(
            f"build directory '{directory}' is not a real directory; refusing to use it"
        )
    return True


def _check_empty_unstamped_directory(directory: Path) -> None:
    """An unstamped build directory must be empty; unknown artifacts fail closed."""
    try:
        with os.scandir(directory) as entries:
            first = next(entries, None)
    except OSError as exc:
        raise BuildDirError(
            f"cannot inspect contents of build directory '{directory}': "
            f"{exc.strerror or exc}"
        ) from exc

    if first is not None:
        raise BuildDirError(
            f"build directory '{directory}' has no {STAMP_NAME} ownership stamp "
            f"but is not empty (found '{first.name}'); refusing to reuse possible "
            "stale artifacts. Run 'make clean BUILD_DIR=...' or choose a fresh directory"
        )


def _create_stamp(stamp: Path, target: str) -> None:
    """Create the ownership stamp exclusively; never overwrite another claim."""
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(stamp, flags, 0o600)
    except FileExistsError:
        # A concurrent make may have claimed the directory after our check.
        owner = _read_stamp(stamp)
        if owner != target:
            raise BuildDirError(
                f"build directory is already owned by TARGET={owner}, "
                f"not TARGET={target}"
            )
        return
    except OSError as exc:
        raise BuildDirError(
            f"cannot create ownership stamp '{stamp}': {exc.strerror or exc}"
        ) from exc

    try:
        created_info = os.fstat(fd)
    except OSError as exc:
        try:
            os.close(fd)
        except OSError:
            pass
        raise BuildDirError(
            f"cannot inspect newly created ownership stamp '{stamp}': {exc.strerror or exc}"
        ) from exc

    try:
        payload = (target + "\n").encode("ascii")
        offset = 0
        while offset < len(payload):
            try:
                written = os.write(fd, payload[offset:])
            except OSError as exc:
                raise BuildDirError(
                    f"cannot write ownership stamp '{stamp}': {exc.strerror or exc}"
                ) from exc
            if written <= 0:
                raise BuildDirError(f"short write while creating ownership stamp '{stamp}'")
            offset += written
        try:
            os.fsync(fd)
        except OSError as exc:
            raise BuildDirError(
                f"cannot flush ownership stamp '{stamp}': {exc.strerror or exc}"
            ) from exc
    except Exception:
        # Remove only the file this process created; never unlink a replacement.
        try:
            current = os.lstat(stamp)
            if (current.st_dev, current.st_ino) == (
                created_info.st_dev,
                created_info.st_ino,
            ):
                os.unlink(stamp)
        except OSError:
            pass
        raise
    finally:
        try:
            os.close(fd)
        except OSError as exc:
            raise BuildDirError(
                f"cannot close ownership stamp '{stamp}': {exc.strerror or exc}"
            ) from exc

    # Verify the completed write through the same fail-closed read path.
    if _read_stamp(stamp) != target:
        raise BuildDirError(f"ownership stamp '{stamp}' failed its read-back check")


def validate_build_dir(directory: PathLike, target: str, *, claim: bool = False) -> None:
    """Check ownership, optionally claiming a fresh empty directory.

    ``claim=False`` is strictly read-only and is suitable for Makefile parse
    time, including dry runs. ``claim=True`` is used only by the stamp recipe.
    """
    if target not in VALID_TARGETS:
        raise BuildDirError(f"unsupported TARGET={target!r}")

    path = Path(directory)
    exists = _directory_state(path)
    if not exists:
        if claim:
            raise BuildDirError(
                f"build directory '{path}' does not exist when ownership claim was requested"
            )
        return

    stamp = path / STAMP_NAME
    try:
        stamp_info = os.lstat(stamp)
    except FileNotFoundError:
        _check_empty_unstamped_directory(path)
        if claim:
            _create_stamp(stamp, target)
        return
    except OSError as exc:
        raise BuildDirError(
            f"cannot inspect ownership stamp '{stamp}': {exc.strerror or exc}"
        ) from exc

    if not stat.S_ISREG(stamp_info.st_mode):
        raise BuildDirError(
            f"ownership stamp '{stamp}' is not a regular file; refusing to guess its owner"
        )

    owner = _read_stamp(stamp)
    if owner != target:
        raise BuildDirError(
            f"build directory '{path}' was last used for TARGET={owner}, "
            f"not TARGET={target}; run 'make clean BUILD_DIR={path}' first, "
            f"or use a per-target BUILD_DIR"
        )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--directory", required=True, help="firmware build directory")
    parser.add_argument("--target", required=True, choices=sorted(VALID_TARGETS))
    parser.add_argument(
        "--claim",
        action="store_true",
        help="create the ownership stamp after validating a fresh empty directory",
    )
    args = parser.parse_args(argv)

    try:
        validate_build_dir(args.directory, args.target, claim=args.claim)
    except BuildDirError as exc:
        print(f"build directory guard: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
