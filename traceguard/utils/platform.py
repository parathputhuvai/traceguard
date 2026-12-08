"""File identity (st_dev, st_ino, st_size), canonical path, and permission checks."""

from __future__ import annotations

import os
import stat
from dataclasses import dataclass
from typing import BinaryIO

from traceguard.utils.errors import (
    ERR_FILE_NOT_FOUND,
    ERR_NOT_REGULAR_FILE,
    ERR_PERMISSION_DENIED,
    TraceGuardException,
)


@dataclass(frozen=True)
class FileIdentity:
    """Canonical path and OS stat identity for rotation/truncation safety."""

    canonical_path: str
    dev: int
    ino: int
    size: int


def open_regular_log_file(file_path: str) -> tuple[BinaryIO, FileIdentity]:
    """Resolve, validate, and open a regular log file in read-only binary mode.

    Uses `os.fstat` on the opened file descriptor to avoid TOCTOU races between
    stat checks and file opening.
    """
    if not file_path or not isinstance(file_path, str):
        raise TraceGuardException(
            code=ERR_FILE_NOT_FOUND,
            message="Log file path must be a non-empty string.",
            file_path=str(file_path) if file_path is not None else None,
        )

    canonical_path = os.path.realpath(file_path)

    # Pre-check path existence and regular file status before opening (avoids blocking on FIFOs)
    try:
        path_stat = os.stat(canonical_path)
    except FileNotFoundError as exc:
        raise TraceGuardException(
            code=ERR_FILE_NOT_FOUND,
            message=f"Log file not found: {canonical_path}",
            file_path=canonical_path,
        ) from exc
    except PermissionError as exc:
        raise TraceGuardException(
            code=ERR_PERMISSION_DENIED,
            message=f"Permission denied accessing log file: {canonical_path}",
            file_path=canonical_path,
        ) from exc
    except OSError as exc:
        raise TraceGuardException(
            code=ERR_FILE_NOT_FOUND,
            message=f"Unable to stat log file '{canonical_path}': {exc}",
            file_path=canonical_path,
        ) from exc

    if not stat.S_ISREG(path_stat.st_mode):
        raise TraceGuardException(
            code=ERR_NOT_REGULAR_FILE,
            message=f"Target path is not a regular file: {canonical_path}",
            file_path=canonical_path,
            details={"mode": oct(path_stat.st_mode)},
        )

    try:
        fh = open(canonical_path, "rb")
    except FileNotFoundError as exc:
        raise TraceGuardException(
            code=ERR_FILE_NOT_FOUND,
            message=f"Log file disappeared before open: {canonical_path}",
            file_path=canonical_path,
        ) from exc
    except PermissionError as exc:
        raise TraceGuardException(
            code=ERR_PERMISSION_DENIED,
            message=f"Permission denied reading log file: {canonical_path}",
            file_path=canonical_path,
        ) from exc

    fd_stat = os.fstat(fh.fileno())
    if not stat.S_ISREG(fd_stat.st_mode):
        fh.close()
        raise TraceGuardException(
            code=ERR_NOT_REGULAR_FILE,
            message=f"Opened descriptor is not a regular file: {canonical_path}",
            file_path=canonical_path,
        )

    identity = FileIdentity(
        canonical_path=canonical_path,
        dev=int(fd_stat.st_dev),
        ino=int(fd_stat.st_ino),
        size=int(fd_stat.st_size),
    )
    return fh, identity
