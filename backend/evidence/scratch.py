# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Anbuchelvan Ganesan — NetForensiq (https://github.com/Anbu-00001/NetForensiq)
"""
Unencrypted working copies of exhibits, and getting rid of them after a crash.

An exhibit is decrypted to a temporary file to be read, and an upload is
written to one before it is sealed. Both are deleted when the work ends. When
the process is killed first (out of memory, a power cut) they stayed on disk
for good, outside the encrypted store (field audit of 9 Nov 2026, F-20).

Every such file or folder is created here and locked for as long as its owner
runs. The kernel drops the lock when the owner dies, however it dies, so a
copy nobody holds is a leftover. `sweep()` deletes those; it runs when the
server starts and before each import.

A live recording is not made here (capture/recorder.py), so a sweep never
deletes one: until it is sealed its packets exist nowhere else.
"""
import fcntl
import logging
import os
import shutil
import tempfile
import time
from pathlib import Path

log = logging.getLogger(__name__)

PREFIX = 'nf-scratch-'
# Between creating a copy and locking it another process could see it unlocked.
SETTLING_SECONDS = 60
_held = {}


def _hold(path):
    descriptor = os.open(path, os.O_RDONLY)
    fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
    _held[str(path)] = descriptor
    return str(path)


def new_file(suffix=''):
    handle, path = tempfile.mkstemp(prefix=PREFIX, suffix=suffix)      # mode 0600
    os.close(handle)
    return _hold(path)


def new_folder(purpose):
    return _hold(tempfile.mkdtemp(prefix=f'{PREFIX}{purpose}-'))        # mode 0700


def discard(path):
    """Delete a copy made here, and let go of it."""
    path = str(path)
    if os.path.isdir(path):
        shutil.rmtree(path, ignore_errors=True)
    else:
        Path(path).unlink(missing_ok=True)
    descriptor = _held.pop(path, None)
    if descriptor is not None:
        os.close(descriptor)


def sweep():
    """Delete copies whose owner has died. Returns how many there were."""
    removed = 0
    for path in Path(tempfile.gettempdir()).glob(PREFIX + '*'):
        try:
            if path.is_symlink() or time.time() - path.stat().st_mtime < SETTLING_SECONDS:
                continue
            descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        except OSError:
            continue                        # another user's, or already gone
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
            if path.is_dir():
                shutil.rmtree(path)
            else:
                path.unlink()
            removed += 1
        except OSError:
            pass                            # in use
        finally:
            os.close(descriptor)
    if removed:
        log.warning('Deleted %d unencrypted working copies left by a process that was killed.',
                    removed)
    return removed
