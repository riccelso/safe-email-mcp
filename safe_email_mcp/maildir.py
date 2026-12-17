"""Read a local inbox through pinned directory and message descriptors."""

import os
import re
import stat
from pathlib import Path
from typing import NamedTuple

from .mail import MAX_RAW
from .paths import DIRECTORY, descriptor_path, directory_fd
from .runner import Rejected

MAX_ENTRIES = 20_000
MAILDIR_BASENAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.+,=@-]{0,254}")


class MaildirMessage(NamedTuple):
    basename: str
    stamp: tuple[int, int, int, int, int]


class Maildir:
    def __init__(self, resources, root, mailbox="INBOX"):
        if (type(root) is not str or len(os.fsencode(root)) > 4096 or not root.isprintable()
                or type(mailbox) is not str or not mailbox.isprintable()
                or mailbox in (".", "..") or "/" in mailbox or len(os.fsencode(mailbox)) > 255):
            raise Rejected
        root_fd = directory_fd(Path(root))
        try:
            inbox = os.open(mailbox, os.O_PATH | DIRECTORY, dir_fd=root_fd)
            try:
                # Check the Maildir layout, but never read its delivery staging directory.
                os.close(os.open("tmp", os.O_PATH | DIRECTORY, dir_fd=inbox))
                self.folders = []
                for name in ("new", "cur"):
                    fd = os.open(name, os.O_RDONLY | DIRECTORY, dir_fd=inbox)
                    resources.callback(os.close, fd)
                    self.folders.append((name, fd))
            finally:
                os.close(inbox)
        finally:
            os.close(root_fd)

    def _entries(self, basename=None):
        seen = set()
        count = 0
        for folder, fd in self.folders:
            with os.scandir(fd) as entries:
                for entry in entries:
                    count += 1
                    if count > MAX_ENTRIES:
                        raise Rejected
                    name = entry.name
                    identifier = name.split(":2,", 1)[0] if folder == "cur" else name
                    if basename is not None and identifier != basename:
                        continue
                    if not MAILDIR_BASENAME.fullmatch(identifier):
                        raise Rejected
                    info = entry.stat(follow_symlinks=False)
                    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or identifier in seen:
                        raise Rejected
                    seen.add(identifier)
                    yield identifier, fd, name, info

    def list_messages(self, offset, limit):
        # A move across folders can evade both scans without a failed stat.
        before = self._directory_stamps()
        entries = sorted(self._entries(), key=lambda row: (row[3].st_mtime_ns, row[0]), reverse=True)
        if self._directory_stamps() != before:
            raise Rejected
        return [MaildirMessage(basename, _stamp(info))
                for basename, _, _, info in entries[offset:offset + limit]]

    def _directory_stamps(self):
        return tuple(_stamp(os.fstat(fd)) for _, fd in self.folders)

    def read(self, message):
        matches = list(self._entries(message.basename))
        if len(matches) != 1:
            raise Rejected
        _, directory, name, expected = matches[0]
        if _stamp(expected) != message.stamp:
            raise Rejected
        fd = os.open(name, os.O_PATH | os.O_NOFOLLOW, dir_fd=directory)
        try:
            info = os.fstat(fd)
            if not _same_file(info, expected) or not 0 < info.st_size <= MAX_RAW:
                raise Rejected
            with open(descriptor_path(fd), "rb") as stream:
                raw = stream.read(MAX_RAW + 1)
                if len(raw) != info.st_size or not _same_file(os.fstat(stream.fileno()), info):
                    raise Rejected
                return raw
        finally:
            os.close(fd)


def _same_file(left, right):
    return stat.S_ISREG(left.st_mode) and left.st_nlink == 1 and _stamp(left) == _stamp(right)


def _stamp(info):
    return info.st_dev, info.st_ino, info.st_size, info.st_ctime_ns, info.st_mtime_ns
