import base64
import unittest

from safe_email_mcp.mail import Rejected, plaintext


def part(kind, body, extra=b""):
    return b"Content-Type: " + kind + b"\r\n" + extra + b"\r\n" + body


def multi(kind, children, boundary=b"fixture"):
    return part(b"multipart/" + kind + b'; boundary="' + boundary + b'"',
                b"".join(b"--" + boundary + b"\r\n" + c + b"\r\n" for c in children)
                + b"--" + boundary + b"--\r\n")


class MimeTests(unittest.TestCase):
    def test_extracts_only_inline_plain(self):
        message = multi(b"mixed", [
            multi(b"alternative", [
                part(b"text/plain; charset=utf-8", base64.b64encode("café".encode()),
                     b"Content-Transfer-Encoding: base64\r\n"),
                part(b"text/html", b"HTML_SENTINEL"),
            ], b"alt"),
            part(b"text/plain", b"FILE_SENTINEL", b"Content-Disposition: attachment\r\n"),
        ])
        self.assertEqual(plaintext(message), "café")

    def test_quoted_printable(self):
        self.assertEqual(plaintext(part(b"text/plain; charset=UTF-8", b"caf=C3=A9",
                                        b"Content-Transfer-Encoding: quoted-printable\r\n")), "café")

    def test_rejects_unsafe_or_ambiguous_mime(self):
        plain = part(b"text/plain", b"hidden")
        for raw in [
            part(b"text/html", b"<p>hidden</p>"),
            part(b"text/plain", b"<html>hidden</html>"),
            part(b"text/plain; name*=utf-8''file.txt", b"hidden"),
            part(b"text/plain", b"hidden", b"Content-Disposition: attachment\r\n"),
            part(b"message/rfc822", plain),
            multi(b"related", [plain]),
            part(b"text/plain", b"bad", b"Content-Type: text/html\r\n"),
            part(b"text/plain", b"%%%%", b"Content-Transfer-Encoding: base64\r\n"),
            part(b"text/plain", b"=GG", b"Content-Transfer-Encoding: quoted-printable\r\n"),
            part(b"text/plain; charset=utf-8", b"\xff"),
            part(b"text/plain", b"\x1b[31mhidden"),
            multi(b"alternative", [plain, plain]),
            part(b'multipart/mixed; boundary="b"', b"--b\r\n" + plain),
            multi(b"mixed", [part(b"text/html", b"html"), plain]),
            multi(b"mixed", [plain] * 100),
            part(b"text/plain", b"x" * 40000),
            b"x" * 300000,
        ]:
            with self.subTest(prefix=raw[:64]), self.assertRaises(Rejected):
                plaintext(raw)
