"""Configure and run the read-only Himalaya and Wolf Base MCP."""

import os
import re
import tomllib
from contextlib import ExitStack
from pathlib import Path

from .maildir import Maildir
from .paths import descriptor_path, regular_fd
from .runner import Rejected, run_bounded
from .server import ACCOUNT_ALIAS, Service, _strict_json, serve
from .wolf import MODEL, TOKENIZER

BACKENDS = frozenset({"maildir", "imap"})
MAX_LOCAL_CONFIG = 256 * 1024
HIMALAYA_VERSION = re.compile(
    rb"himalaya v2\.2\.1(?: \+[A-Za-z0-9_-]+)*"
    rb"(?:\r?\nbuild: [ -~]+)?(?:\r?\ngit: [ -~]+)?\r?\n?"
)


def _absolute_setting(name):
    value = os.environ.get(name, "")
    path = Path(value)
    if not path.is_absolute() or len(os.fsencode(value)) > 4096 or not value.isprintable():
        raise Rejected
    return path


def _mail_settings(resources):
    if "SAFE_EMAIL_HIMALAYA_CONFIG" in os.environ or "SAFE_EMAIL_ACCOUNTS" in os.environ:
        if "SAFE_EMAIL_MOCK_MAILDIR" in os.environ:
            raise Rejected
        path = _absolute_setting("SAFE_EMAIL_HIMALAYA_CONFIG")
        # Himalaya interprets colons as a config list and expands shell variables.
        if any(c in str(path) for c in ":$~"):
            raise Rejected
        config = path.resolve(strict=True)
        if (any(c in str(config) for c in ":$~")
                or not str(config).isprintable() or len(os.fsencode(config)) > 4096):
            raise Rejected
        raw = os.environ.get("SAFE_EMAIL_ACCOUNTS", "").encode("utf-8")
        if not 0 < len(raw) <= 4096:
            raise Rejected
        try:
            accounts = _strict_json(raw)
        except (ValueError, RecursionError) as exc:
            raise Rejected from exc
        if (type(accounts) is not dict or not 1 <= len(accounts) <= 32
                or any(not re.fullmatch(ACCOUNT_ALIAS, alias) or type(backend) is not str
                       or backend not in BACKENDS for alias, backend in accounts.items())):
            raise Rejected
        fd = regular_fd(config)
        resources.callback(os.close, fd)
        config_path = descriptor_path(fd)
        maildirs = {}
        if "maildir" in accounts.values():
            with open(config_path, "rb") as stream:
                data = stream.read(MAX_LOCAL_CONFIG + 1)
            if len(data) > MAX_LOCAL_CONFIG:
                raise Rejected
            settings = tomllib.loads(data.decode("utf-8"))
            for name, backend in accounts.items():
                if backend == "maildir":
                    account = _table(_table(settings, "accounts"), name)
                    mailbox = _inbox_alias(account) or _inbox_alias(settings) or "INBOX"
                    maildirs[name] = Maildir(resources, _table(account, "maildir").get("root"),
                                             mailbox)
        return config_path, accounts, None, maildirs

    root = _absolute_setting("SAFE_EMAIL_MOCK_MAILDIR")
    return None, {"fixture": "maildir"}, "fixture", {"fixture": Maildir(resources, str(root))}


def _table(settings, name):
    value = settings.get(name, {})
    if type(value) is not dict:
        raise Rejected
    return value


def _inbox_alias(settings):
    aliases = _table(_table(settings, "mailbox"), "alias")
    matches = [alias for name, alias in aliases.items() if name.lower() == "inbox"]
    if matches and (len(matches) != 1 or type(matches[0]) is not str or not matches[0]):
        raise Rejected
    return matches[0] if matches else None


def _configured_service(resources):
    config, accounts, default_account, maildirs = _mail_settings(resources)
    python = _absolute_setting("SAFE_EMAIL_WOLF_PYTHON")
    model = _absolute_setting("SAFE_EMAIL_WOLF_MODEL_DIR").resolve(strict=True)
    if not python.is_file() or not all((model / name).is_file() for name in (TOKENIZER, MODEL)):
        raise Rejected
    fd = regular_fd(_absolute_setting("SAFE_EMAIL_HIMALAYA").resolve(strict=True))
    resources.callback(os.close, fd)
    himalaya = descriptor_path(fd)
    command = [himalaya, "--config", config] if config is not None else [himalaya]
    version = run_bounded([*command, "--version"],
                          data=b"", limit=1024, timeout=3)
    if not HIMALAYA_VERSION.fullmatch(version):
        raise Rejected
    worker = Path(__file__).with_name("wolf.py").resolve()
    return Service(himalaya, config, [str(python), "-I", "-B", str(worker), str(model)],
                   accounts=accounts, default_account=default_account, maildirs=maildirs)


def main():
    with ExitStack() as resources:
        try:
            service = _configured_service(resources)
        except (Rejected, OSError, ValueError, RuntimeError):
            resources.close()
            service = Service()
        serve(service)


if __name__ == "__main__":
    main()
