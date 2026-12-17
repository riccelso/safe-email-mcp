import hashlib
import json
import os
import sys
import tempfile
import unittest
from contextlib import ExitStack, contextmanager
from pathlib import Path
from unittest.mock import patch

from safe_email_mcp.__main__ import _configured_service
from safe_email_mcp.runner import Rejected
from safe_email_mcp.server import Session
from safe_email_mcp.wolf import MODEL, TOKENIZER
from tests.test_stdio import HANDSHAKE, call


def allow_text(body):
    return json.dumps({
        "version": 1, "decision": "allow", "coverage": "full",
        "sha256": hashlib.sha256(body.encode()).hexdigest(),
    }).encode()


class MaildirTests(unittest.TestCase):
    def setUp(self):
        self.work = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.resources = self.enterContext(ExitStack())
        self.root = self.work / "mail"
        self.inbox = self.root / "INBOX"
        self.config = self.work / "synthetic.toml"
        self.config.write_text(f"[accounts.local.maildir]\nroot = {json.dumps(str(self.root))}\n")
        for folder in ("cur", "new", "tmp"):
            (self.inbox / folder).mkdir(parents=True)
        (self.work / MODEL).parent.mkdir(parents=True)
        (self.work / MODEL).touch()
        (self.work / TOKENIZER).touch()
        self.env = {
            "SAFE_EMAIL_HIMALAYA": sys.executable,
            "SAFE_EMAIL_HIMALAYA_CONFIG": str(self.config),
            "SAFE_EMAIL_ACCOUNTS": '{"local":"maildir"}',
            "SAFE_EMAIL_WOLF_PYTHON": sys.executable,
            "SAFE_EMAIL_WOLF_MODEL_DIR": str(self.work),
        }

    def configure(self):
        with patch.dict(os.environ, self.env, clear=True), \
                patch("safe_email_mcp.__main__.run_bounded", return_value=b"himalaya v2.2.1\n"):
            return _configured_service(self.resources)

    def test_configured_root_must_be_a_real_directory(self):
        self.root.rename(self.work / "other")
        self.root.symlink_to(self.work / "other", target_is_directory=True)
        with self.assertRaises((Rejected, OSError)):
            self.configure()

    def test_fixture_inbox_components_must_be_real_directories(self):
        self.env.pop("SAFE_EMAIL_HIMALAYA_CONFIG")
        self.env.pop("SAFE_EMAIL_ACCOUNTS")
        self.env["SAFE_EMAIL_MOCK_MAILDIR"] = str(self.root)
        new = self.inbox / "new"
        new.rename(self.work / "other")
        new.symlink_to(self.work / "other", target_is_directory=True)
        with self.assertRaises((Rejected, OSError)):
            self.configure()

    def test_listing_hides_local_filename_and_returned_id_reads_message(self):
        filename = "LOCAL_FILENAME_SENTINEL,S=64,W=67"
        body = "A synthetic message."
        (self.inbox / "new" / filename).write_bytes(
            ("Subject: LOCAL_HEADER_SENTINEL\r\nContent-Type: text/plain\r\n\r\n" + body).encode())
        session = Session(self.configure())
        for row in HANDSHAKE:
            session.handle(row)

        listing = session.handle(call(2, "list_message_ids", {"account": "local"}))
        self.assertNotIn("LOCAL_FILENAME_SENTINEL", json.dumps(listing))
        self.assertNotIn("LOCAL_HEADER_SENTINEL", json.dumps(listing))
        (message_id,) = json.loads(listing["result"]["content"][0]["text"])
        self.assertRegex(message_id, r"^md_[0-9a-f]{32}$")
        with patch("safe_email_mcp.server.run_bounded", return_value=allow_text(body)) as run:
            rejected = session.handle(call(3, "read_plaintext", {"account": "local", "id": filename}))
            self.assertEqual(rejected["error"]["code"], -32602)
            self.assertNotIn(filename, json.dumps(rejected))
            read = session.handle(call(4, "read_plaintext", {"account": "local", "id": message_id}))
        self.assertEqual(read["result"]["content"], [{"type": "text", "text": body}])
        run.assert_called_once()

    def test_untrusted_maildir_entries_never_reach_the_guard_or_cli(self):
        session = Session(self.configure())
        for row in HANDSHAKE:
            session.handle(row)
        outside = self.work / "synthetic-outside"
        outside.write_bytes(b"Subject: fixture\r\n\r\nsynthetic outside")
        new = self.inbox / "new"
        for identifier in range(1, 4):
            path = new / str(identifier)
            path.write_bytes(b"Content-Type: text/plain\r\n\r\nfixture")
            os.utime(path, (identifier, identifier))
        tokens = json.loads(session.service.list_ids("local", 1))
        for name in ("1", "2", "3"):
            (new / name).unlink()
        (new / "1").symlink_to(outside)
        (new / "2").hardlink_to(outside)
        os.mkfifo(new / "3")
        with patch("safe_email_mcp.server.run_bounded", side_effect=Rejected) as run:
            for token in tokens:
                with self.subTest(token=token):
                    result = session.handle(call(2, "read_plaintext",
                                                 {"account": "local", "id": token}))
                    self.assertTrue(result["result"]["isError"])
            result = session.handle(call(3, "list_message_ids", {"account": "local"}))
            self.assertTrue(result["result"]["isError"])
            run.assert_not_called()

    def test_pagination_excludes_messages_still_in_delivery(self):
        for identifier in range(1, 23):
            path = self.inbox / "new" / str(identifier)
            path.write_bytes(f"Content-Type: text/plain\r\n\r\nfixture {identifier}".encode())
            os.utime(path, (identifier, identifier))
        (self.inbox / "tmp" / "23").write_bytes(b"Content-Type: text/plain\r\n\r\nstaging")
        service = self.configure()
        first = json.loads(service.list_ids("local", 1))
        second = json.loads(service.list_ids("local", 2))
        self.assertEqual((len(first), len(second)), (20, 2))
        self.assertEqual(len(set(first + second)), 22)
        self.assertEqual(json.loads(service.list_ids("local", 3)), [])
        self.assertEqual(json.loads(service.list_ids("local", 1)), first)
        for token, identifier in ((first[0], 22), (first[-1], 3), (second[0], 2), (second[1], 1)):
            body = f"fixture {identifier}"
            with patch("safe_email_mcp.server.run_bounded", return_value=allow_text(body)):
                self.assertEqual(service.read("local", token), body)

    def test_unsupported_maildir_names_reject_every_page(self):
        raw = b"Content-Type: text/plain\r\n\r\nfixture"
        for identifier in range(1, 23):
            path = self.inbox / "new" / str(identifier)
            path.write_bytes(raw)
            os.utime(path, (identifier, identifier))
        session = Session(self.configure())
        for row in HANDSHAKE:
            session.handle(row)
        (token, _) = json.loads(session.service.list_ids("local", 2))

        for folder, name in (("new", "PRIVATE space"), ("cur", "PRIVATE café:2,S"),
                             ("new", os.fsdecode(b"PRIVATE\xff")), ("cur", ".PRIVATE:2,S")):
            with self.subTest(folder=folder, name=name):
                path = self.inbox / folder / name
                path.write_bytes(raw)
                os.utime(path, (1, 1))
                try:
                    with patch("safe_email_mcp.server.run_bounded", return_value=allow_text("fixture")) as run:
                        for page in (1, 2, 3):
                            response = session.handle(call(3, "list_message_ids", {
                                "account": "local", "page": page,
                            }))["result"]
                            self.assertTrue(response.get("isError"), f"page {page} returned a success result")
                            self.assertEqual(response["content"], [
                                {"type": "text", "text": "Mail operation unavailable or rejected."},
                            ])
                        run.assert_not_called()
                        self.assertEqual(session.service.read("local", token), "fixture")
                        run.assert_called_once()
                finally:
                    path.unlink()

        self.assertEqual(json.loads(session.service.list_ids("local", 2))[0], token)

    def test_listing_rejects_entries_moved_during_scan(self):
        raw = b"Content-Type: text/plain\r\n\r\nfixture"
        new = self.inbox / "new"
        (new / "1").write_bytes(raw)
        service = self.configure()
        original_scandir = os.scandir
        new_inode = new.stat().st_ino

        for source, destination in ((new / "7", self.inbox / "tmp" / "7"),
                                    (self.inbox / "cur" / "7:2,S", new / "7")):
            with self.subTest(source=source.parent.name, destination=destination.parent.name):
                source.write_bytes(raw)
                os.utime(new, (1, 1))

                @contextmanager
                def scan_with_move(fd):
                    with original_scandir(fd) as entries:
                        if os.fstat(fd).st_ino == new_inode:
                            entries = list(entries)
                            source.rename(destination)
                        yield entries

                try:
                    with patch("safe_email_mcp.maildir.os.scandir", side_effect=scan_with_move):
                        with self.assertRaises((Rejected, OSError)):
                            service.list_ids("local", 1)
                finally:
                    destination.unlink()

        self.assertEqual(len(json.loads(service.list_ids("local", 1))), 1)

    def test_handles_are_account_and_process_scoped_and_eviction_is_bounded(self):
        self.config.write_text(self.config.read_text() +
                               f"[accounts.other.maildir]\nroot = {json.dumps(str(self.root))}\n")
        self.env["SAFE_EMAIL_ACCOUNTS"] = '{"local":"maildir","other":"maildir"}'
        for number in range(1, 4):
            path = self.inbox / "new" / str(number)
            path.write_bytes(b"Content-Type: text/plain\r\n\r\nfixture")
            os.utime(path, (number, number))
        service = self.configure()
        with patch("safe_email_mcp.server.MAX_MAILDIR_TOKENS", 2), \
                patch("safe_email_mcp.server.PAGE_SIZE", 1), \
                patch("safe_email_mcp.server.run_bounded", return_value=allow_text("fixture")) as run:
            (first,) = json.loads(service.list_ids("local", 1))
            (second,) = json.loads(service.list_ids("local", 2))
            self.assertEqual(json.loads(service.list_ids("local", 1)), [first])
            (other,) = json.loads(service.list_ids("other", 1))
            self.assertNotEqual(first, other)
            restarted = self.configure()
            self.assertNotEqual(json.loads(restarted.list_ids("local", 1)), [first])
            for instance, account, token in ((service, "local", second), (service, "other", first),
                                             (restarted, "local", first)):
                with self.assertRaises(Rejected):
                    instance.read(account, token)
            run.assert_not_called()
            self.assertEqual(service.read("local", first), "fixture")
            self.assertEqual(service.read("other", other), "fixture")

    def test_cached_token_requires_current_unique_inbox_entry(self):
        path = self.inbox / "new" / "LOCAL_PRIVATE_BASENAME"
        raw = b"Content-Type: text/plain\r\n\r\nfixture"
        path.write_bytes(raw)
        session = Session(self.configure())
        for row in HANDSHAKE:
            session.handle(row)
        (token,) = json.loads(session.service.list_ids("local", 1))
        read = call(2, "read_plaintext", {"account": "local", "id": token})
        duplicate = self.inbox / "cur" / (path.name + ":2,S")
        duplicate.write_bytes(raw)
        with patch("safe_email_mcp.server.run_bounded") as run:
            error = session.handle(read)["result"]
            self.assertTrue(error["isError"])
            self.assertEqual(session.handle(call(3, "list_message_ids", {"account": "local"}))["result"], error)
            duplicate.unlink()
            original = path.rename(self.inbox / "tmp" / path.name)
            self.assertEqual(session.handle(read)["result"], error)
            path.write_bytes(raw)
            self.assertEqual(session.handle(read)["result"], error)
            self.assertNotIn(path.name, json.dumps(error))
            self.assertNotIn(token, json.dumps(error))
            run.assert_not_called()
        self.assertEqual(original.read_bytes(), raw)
        (new_token,) = json.loads(session.service.list_ids("local", 1))
        self.assertNotEqual(new_token, token)
        with patch("safe_email_mcp.server.run_bounded", return_value=allow_text("fixture")):
            self.assertEqual(session.service.read("local", new_token), "fixture")

    def test_token_collision_rejects_entire_page(self):
        for name in ("1", "2"):
            (self.inbox / "new" / name).write_bytes(b"Content-Type: text/plain\r\n\r\nfixture")
        service = self.configure()
        with patch("safe_email_mcp.server.hmac.digest", return_value=bytes(32)), \
                patch("safe_email_mcp.server.run_bounded") as run:
            with self.assertRaises(Rejected):
                service.list_ids("local", 1)
            with self.assertRaises(Rejected):
                service.read("local", "md_" + "0" * 32)
            run.assert_not_called()

    def test_file_replaced_after_enumeration_is_never_scanned(self):
        path = self.inbox / "new" / "7"
        path.write_bytes(b"Content-Type: text/plain\r\n\r\nfirst synthetic delivery")
        replacement = self.inbox / "tmp" / "7"
        replacement.write_bytes(b"Content-Type: text/plain\r\n\r\nother synthetic delivery")
        service = self.configure()
        (token,) = json.loads(service.list_ids("local", 1))
        original_open = os.open

        def finish_delivery(name, flags, **kwargs):
            if name == "7":
                replacement.replace(path)
            return original_open(name, flags, **kwargs)

        with patch("safe_email_mcp.maildir.os.open", side_effect=finish_delivery), \
                patch("safe_email_mcp.server.run_bounded") as run:
            with self.assertRaises(Rejected):
                service.read("local", token)
            run.assert_not_called()

    def test_read_uses_the_opened_inbox_after_directory_rotation(self):
        body = "Original synthetic fixture."
        original = ("Content-Type: text/plain\r\n\r\n" + body).encode()
        (self.inbox / "cur" / "7:2,S").write_bytes(original)
        service = self.configure()
        moved = self.work / "retired"
        self.inbox.rename(moved)
        self.inbox.symlink_to(moved, target_is_directory=True)
        with patch("safe_email_mcp.server.run_bounded", return_value=allow_text(body)) as run:
            (token,) = json.loads(service.list_ids("local", 1))
            self.assertEqual(service.read("local", token), body)
        run.assert_called_once()
        self.assertEqual(json.loads(run.call_args.kwargs["data"])["text"], body)
        self.assertEqual((moved / "cur" / "7:2,S").read_bytes(), original)
