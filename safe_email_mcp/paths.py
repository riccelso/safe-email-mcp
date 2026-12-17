"""Descriptor-based access to local files on Linux."""

import os
import stat

from .runner import Rejected

DIRECTORY = os.O_DIRECTORY | os.O_NOFOLLOW


def directory_fd(path):
    """Open an absolute directory without following any symlink components."""
    if path.anchor != "/" or ".." in path.parts:
        raise Rejected
    flags = os.O_PATH | DIRECTORY
    fd = os.open("/", flags)
    try:
        for component in path.parts[1:]:
            next_fd = os.open(component, flags, dir_fd=fd)
            os.close(fd)
            fd = next_fd
        return fd
    except BaseException:
        os.close(fd)
        raise


def regular_fd(path):
    parent = directory_fd(path.parent)
    try:
        fd = os.open(path.name, os.O_PATH | os.O_NOFOLLOW, dir_fd=parent)
    finally:
        os.close(parent)
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        os.close(fd)
        raise Rejected
    return fd


def descriptor_path(fd):
    # The child can reopen the parent's pinned inode without inheriting the fd.
    return f"/proc/{os.getpid()}/fd/{fd}"
