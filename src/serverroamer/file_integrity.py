"""Bounded, stable comparison of explicitly selected regular files."""
from __future__ import annotations

import hashlib
import os
import stat
from pathlib import Path


def _identity(info: os.stat_result) -> tuple[int, int, int, int, int, int]:
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns, info.st_mode)


def fingerprint_with_mode(path: str | Path) -> tuple[str, int]:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as f:
        before = os.fstat(f.fileno())
        if not stat.S_ISREG(before.st_mode):
            raise ValueError('Regular file required')
        if before.st_size > 1048576:
            raise ValueError('File exceeds inspection limit')
        data = f.read(1048577)
        if len(data) > 1048576:
            raise ValueError('File exceeds inspection limit')
        after = os.fstat(f.fileno())
        current = os.stat(path, follow_symlinks=False)
        if _identity(before) != _identity(after) or _identity(after) != _identity(current):
            raise ValueError('File changed during inspection')
        return hashlib.sha256(data).hexdigest(), stat.S_IMODE(after.st_mode)


def fingerprint(path: str | Path) -> str:
    return fingerprint_with_mode(path)[0]
