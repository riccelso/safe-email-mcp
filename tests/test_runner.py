import os
import subprocess
import sys
import time
import unittest
from unittest.mock import patch

from safe_email_mcp.runner import Rejected, run_bounded


class RunnerTests(unittest.TestCase):
    def run_code(self, code, **kwargs):
        return run_bounded([sys.executable, "-I", "-B", "-c", code], **kwargs)

    def test_limit_is_inclusive(self):
        for size in (32, 33):
            args = dict(data=b"", limit=32, timeout=1)
            code = f'import sys; sys.stdout.buffer.write(b"x" * {size})'
            if size == 32:
                self.assertEqual(self.run_code(code, **args), b"x" * size)
            else:
                with self.assertRaises(Rejected):
                    self.run_code(code, **args)

    def test_full_duplex_and_private_work_directory(self):
        data = b"x" * 150000
        code = ('import sys,os; assert os.getcwd() == os.environ["HOME"]; '
                'sys.stdout.buffer.write(b"y"*100000); sys.stdout.flush(); '
                'assert len(sys.stdin.buffer.read()) == 150000')
        self.assertEqual(self.run_code(code, data=data, limit=100000, timeout=2), b"y" * 100000)

    def test_child_does_not_inherit_config_or_environment(self):
        code = (
            'import os; assert "HIMALAYA_CONFIG" not in os.environ; '
            'assert "FIXTURE_PARENT_VALUE" not in os.environ; '
            'assert all(os.environ[k] == os.getcwd() for k in '
            '("HOME", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME", '
            '"XDG_STATE_HOME", "XDG_RUNTIME_DIR", "TMPDIR")); print("isolated")'
        )
        with patch.dict(os.environ, {"HIMALAYA_CONFIG": "/synthetic/parent.toml",
                                    "FIXTURE_PARENT_VALUE": "synthetic"}):
            self.assertEqual(self.run_code(code, data=b"", limit=32, timeout=1), b"isolated\n")

    def test_child_launch_explicitly_disables_privilege_gain(self):
        # Test the launch policy even when the parent already has NoNewPrivs set.
        with patch("safe_email_mcp.runner.subprocess.Popen", wraps=subprocess.Popen) as launch:
            code = ('from pathlib import Path; '
                    'status = Path("/proc/self/status").read_text().splitlines(); '
                    'assert "NoNewPrivs:\\t1" in status; print("done")')
            self.assertEqual(self.run_code(code, data=b"", limit=32, timeout=1), b"done\n")
        self.assertEqual(launch.call_args.args[0][:3], ["/usr/bin/setpriv", "--no-new-privs", "--"])

    def test_child_does_not_inherit_open_file_descriptors(self):
        fd = os.open("/dev/null", os.O_RDONLY)
        try:
            os.set_inheritable(fd, True)
            code = ('from pathlib import Path; '
                    f'assert not Path("/proc/self/fd/{fd}").exists(); print("closed")')
            self.assertEqual(self.run_code(code, data=b"", limit=32, timeout=1), b"closed\n")
        finally:
            os.close(fd)

    def test_timeout_including_descendant_holding_pipe(self):
        for code in ["import time; time.sleep(20)",
                     "import os,time; pid=os.fork(); time.sleep(20) if pid==0 else os._exit(0)"]:
            start = time.monotonic()
            with self.assertRaises(Rejected):
                self.run_code(code, data=b"x" * 150000, limit=20, timeout=0.25)
            self.assertLess(time.monotonic() - start, 3)

    def test_group_cleanup_precedes_child_reap(self):
        calls = []
        wait = subprocess.Popen.wait
        killpg = os.killpg

        def record_wait(proc, *args, **kwargs):
            calls.append("wait")
            return wait(proc, *args, **kwargs)

        def record_killpg(*args):
            calls.append("killpg")
            return killpg(*args)

        with patch.object(subprocess.Popen, "wait", record_wait), \
                patch("safe_email_mcp.runner.os.killpg", record_killpg):
            self.assertEqual(self.run_code('print("done")', data=b"", limit=32, timeout=1),
                             b"done\n")
        self.assertEqual(calls, ["killpg", "wait"])


if __name__ == "__main__":
    unittest.main()
