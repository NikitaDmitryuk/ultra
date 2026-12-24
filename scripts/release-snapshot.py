"""Bounded immutable inputs for a future release-contract verifier.

This captures bytes only: it does not validate the release contract, establish
provenance, or authorize execution. Callers must validate all captured inputs.
"""

import fcntl
import os
import stat
from types import MappingProxyType


class SnapshotError(Exception):
    pass


def capture_bundle(directory, *, max_file_bytes, max_total_bytes, max_files, names=None):
    """Capture a flat bundle once; return a read-only name-to-bytes mapping.

    Limits are mandatory so an untrusted bundle cannot consume unbounded memory.
    No file path may be used for verification or execution after this call.
    """
    if any(type(n) is not int or n <= 0 for n in
           (max_file_bytes, max_total_bytes, max_files)):
        raise ValueError('snapshot limits must be positive integers')
    directory_fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        if names is None:
            names = []
            with os.scandir(directory_fd) as entries:
                for entry in entries:
                    if len(names) == max_files:
                        raise SnapshotError('too many bundle entries')
                    names.append(entry.name)
        else:
            names = tuple(names)
            if (len(names) > max_files or len(set(names)) != len(names)
                    or any(not isinstance(name, str) or name in ('', '.', '..')
                           or '/' in name for name in names)):
                raise SnapshotError('invalid bundle inventory')
        captured = {}
        total = 0
        for name in names:
            fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                         dir_fd=directory_fd)
            try:
                if not stat.S_ISREG(os.fstat(fd).st_mode):
                    raise SnapshotError('bundle entry is not regular')
                chunks = []
                size = 0
                while True:
                    chunk = os.read(fd, min(1024 * 1024, max_file_bytes - size + 1,
                                            max_total_bytes - total - size + 1))
                    if not chunk:
                        break
                    size += len(chunk)
                    if size > max_file_bytes or total + size > max_total_bytes:
                        raise SnapshotError('bundle exceeds snapshot limits')
                    chunks.append(chunk)
                captured[name] = b''.join(chunks)
                total += size
            finally:
                os.close(fd)
        return MappingProxyType(captured)
    finally:
        os.close(directory_fd)


def sealed_memfd(content):
    """Create a sealed descriptor for already captured bytes; caller owns it.

    This does not assert the bytes have been verified or are executable.
    """
    if type(content) is not bytes:
        raise TypeError('content must be immutable bytes')
    fd = os.memfd_create('release-snapshot', os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
    try:
        view = memoryview(content)
        while view:
            written = os.write(fd, view)
            if written <= 0:
                raise SnapshotError('memfd write failed')
            view = view[written:]
        seals = fcntl.F_SEAL_SEAL | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_GROW | fcntl.F_SEAL_WRITE
        fcntl.fcntl(fd, fcntl.F_ADD_SEALS, seals)
        if fcntl.fcntl(fd, fcntl.F_GET_SEALS) & seals != seals:
            raise SnapshotError('memfd sealing failed')
        os.lseek(fd, 0, os.SEEK_SET)
        return fd
    except BaseException:
        os.close(fd)
        raise
