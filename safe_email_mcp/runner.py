"""Run trusted local executables with bounded pipes and per-process limits."""

import math
import os
import selectors
import signal
import subprocess
import tempfile
from time import monotonic, sleep


class Rejected(Exception):
    """The operation produced no releasable result."""


MAX_PIPE_BYTES = 256 * 1024
MIB = 1024 * 1024


def run_bounded(argv, *, data, limit, timeout, memory=512 * MIB):
    if (not isinstance(data, bytes) or len(data) > MAX_PIPE_BYTES
            or not 0 < limit <= MAX_PIPE_BYTES or not 0 < timeout <= 20
            or not 0 < memory <= 2048 * MIB or not argv or len(argv) > 24
            or not os.path.isabs(argv[0])
            or any(len(os.fsencode(arg)) > 4096 for arg in argv)):
        raise Rejected

    try:
        with tempfile.TemporaryDirectory(prefix="safe-email-", dir="/tmp") as work:
            env = {
                "PATH": "/usr/bin:/bin",
                "HOME": work,
                "TMPDIR": work,
                "XDG_CONFIG_HOME": work,
                "XDG_CACHE_HOME": work,
                "XDG_DATA_HOME": work,
                "XDG_STATE_HOME": work,
                "XDG_RUNTIME_DIR": work,
                "LANG": "C.UTF-8",
                "OMP_NUM_THREADS": "1",
                "OPENBLAS_NUM_THREADS": "1",
                "MKL_NUM_THREADS": "1",
                "TOKENIZERS_PARALLELISM": "false",
            }
            command = [
                "/usr/bin/setpriv", "--no-new-privs", "--",
                "/usr/bin/prlimit", f"--as={memory}", f"--cpu={math.ceil(timeout)}",
                "--core=0", "--nofile=64", "--fsize=1048576", "--", *argv,
            ]
            return _exchange(command, work, env, data, limit, timeout)
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        raise Rejected from exc


def _exchange(command, work, env, data, limit, timeout):
    if signal.getsignal(signal.SIGCHLD) == signal.SIG_IGN:
        raise Rejected
    deadline = monotonic() + timeout
    proc = subprocess.Popen(
        command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        cwd=work, env=env, shell=False, close_fds=True, start_new_session=True, umask=0o077,
    )
    try:
        with selectors.DefaultSelector() as selector:
            for stream in (proc.stdout, proc.stderr):
                os.set_blocking(stream.fileno(), False)
                selector.register(stream, selectors.EVENT_READ)
            if data:
                os.set_blocking(proc.stdin.fileno(), False)
                selector.register(proc.stdin, selectors.EVENT_WRITE)
            else:
                proc.stdin.close()

            output = bytearray()
            pending = memoryview(data)
            while selector.get_map():
                remaining = deadline - monotonic()
                if remaining <= 0:
                    raise Rejected
                for key, _ in selector.select(remaining):
                    stream = key.fileobj
                    try:
                        if stream is proc.stdin:
                            pending = pending[os.write(key.fd, pending[:8192]):]
                            if pending:
                                continue
                        else:
                            size = min(8192, limit - len(output) + 1) if stream is proc.stdout else 1
                            chunk = os.read(key.fd, size)
                            if chunk:
                                if stream is proc.stderr or len(output) + len(chunk) > limit:
                                    raise Rejected
                                output.extend(chunk)
                                continue
                    except BlockingIOError:
                        continue
                    selector.unregister(stream)
                    stream.close()
            while (remaining := deadline - monotonic()) > 0:
                # Keep the group leader's PID reserved until killpg has completed.
                status = os.waitid(os.P_PID, proc.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
                if status is not None:
                    if status.si_code != os.CLD_EXITED or status.si_status != 0:
                        raise Rejected
                    return bytes(output)
                sleep(min(remaining, 0.01))
            raise Rejected
    finally:
        try:
            # Only descendants that remain in this process group receive the signal.
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        finally:
            for stream in (proc.stdin, proc.stdout, proc.stderr):
                stream.close()
            proc.wait(timeout=0.25)
