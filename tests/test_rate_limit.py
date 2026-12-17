import json
import unittest
from concurrent.futures import ThreadPoolExecutor
from threading import Event
from unittest.mock import Mock, patch

from safe_email_mcp.maildir import MaildirMessage
from safe_email_mcp.runner import Rejected
from safe_email_mcp.server import Service, Session
from tests.test_stdio import HANDSHAKE, call, request


def ready(service):
    session = Session(service)
    for row in HANDSHAKE:
        session.handle(row)
    return session


class RateLimitTests(unittest.TestCase):
    def setUp(self):
        self.maildir = Mock()
        self.maildir.list_messages.return_value = [MaildirMessage("1", (1, 2, 3, 4, 5))]
        self.service = self.new_service()
        self.session = ready(self.service)

    def new_service(self):
        return Service("/fixture/cli", "/fixture/config", ["/fixture/guard"],
                       accounts={"local": "maildir", "remote": "imap"}, maildirs={"local": self.maildir})

    def test_limit_is_shared_across_tools_accounts_and_sessions(self):
        with patch("safe_email_mcp.server.time.monotonic", return_value=100), \
                patch("safe_email_mcp.server.run_bounded", side_effect=Rejected) as run:
            for identifier in range(2, 12):
                result = self.session.handle(call(identifier, "list_message_ids", {"account": "local"}))
                (token,) = json.loads(result["result"]["content"][0]["text"])
                self.assertRegex(token, r"^md_[0-9a-f]{32}$")
            for identifier in range(12, 22):
                result = self.session.handle(call(identifier, "read_plaintext", {"account": "remote", "id": "1"}))
                self.assertTrue(result["result"]["isError"])

            other_session = ready(self.service)
            denied_list = other_session.handle(call(2, "list_message_ids", {"account": "local"}))
            denied_read = other_session.handle(call(3, "read_plaintext", {"account": "remote", "id": "1"}))
            for denied in (denied_list, denied_read):
                self.assertIs(denied["result"].get("isError"), True)
            self.assertEqual(run.call_count, 10)
            self.assertEqual(self.maildir.list_messages.call_count, 10)

            fresh_session = ready(self.new_service())
            result = fresh_session.handle(call(2, "list_message_ids", {"account": "local"}))
            (token,) = json.loads(result["result"]["content"][0]["text"])
            self.assertRegex(token, r"^md_[0-9a-f]{32}$")

    def test_exact_rolling_window_expires_only_old_invocations(self):
        with patch("safe_email_mcp.server.time.monotonic", return_value=100) as clock:
            for _ in range(10):
                self.service.list_ids("local", 1)
            clock.return_value = 130
            for _ in range(10):
                self.service.list_ids("local", 1)
            clock.return_value = 159.999
            with self.assertRaises(Rejected):
                self.service.list_ids("local", 1)
            clock.return_value = 160
            for _ in range(10):
                self.service.list_ids("local", 1)
            with self.assertRaises(Rejected):
                self.service.list_ids("local", 1)
        self.assertEqual(self.maildir.list_messages.call_count, 30)

    def test_invalid_args_and_protocol_methods_do_not_consume_quota(self):
        with patch("safe_email_mcp.server.time.monotonic", return_value=100):
            for identifier in range(2, 62, 3):
                invalid = self.session.handle(call(identifier, "list_message_ids", {"account": "local", "page": 0}))
                self.assertEqual(invalid["error"]["code"], -32602)
                self.assertIn("result", self.session.handle(request(identifier + 1, "ping")))
                self.assertIn("result", self.session.handle(request(identifier + 2, "tools/list")))
            for identifier in range(62, 82):
                result = self.session.handle(call(identifier, "list_message_ids", {"account": "local"}))
                self.assertNotIn("isError", result["result"])
            self.assertIn("result", self.session.handle(request(82, "ping")))
            denied = self.session.handle(call(83, "list_message_ids", {"account": "local"}))
            self.assertIs(denied["result"].get("isError"), True)

    def test_concurrent_calls_are_rejected_while_scanner_is_running(self):
        started = Event()
        release = Event()
        self.maildir.read.return_value = b"Content-Type: text/plain\r\n\r\nfixture"

        def delayed_guard(*args, **kwargs):
            started.set()
            if not release.wait(5):
                raise AssertionError("the test did not release the guard")
            raise Rejected

        with ThreadPoolExecutor(max_workers=1) as pool, \
                patch("safe_email_mcp.server.run_bounded", side_effect=delayed_guard) as run, \
                patch("safe_email_mcp.server.time.monotonic", return_value=100):
            (token,) = json.loads(self.service.list_ids("local", 1))
            read = pool.submit(self.service.read, "local", token)
            try:
                self.assertTrue(started.wait(5))
                with self.assertRaises(Rejected):
                    self.service.list_ids("local", 1)
                self.maildir.list_messages.assert_called_once()
            finally:
                release.set()
            with self.assertRaises(Rejected):
                read.result(timeout=5)
            run.assert_called_once()
            for _ in range(18):
                self.service.list_ids("local", 1)
            with self.assertRaises(Rejected):
                self.service.list_ids("local", 1)
