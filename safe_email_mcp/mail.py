"""Select the inline text/plain presentation of a bounded RFC 5322 message."""

import base64
import codecs
import quopri
import re
import unicodedata
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser

from .runner import MAX_PIPE_BYTES, Rejected

MAX_RAW = MAX_PIPE_BYTES
MAX_TEXT = 32 * 1024
MAX_PARTS = 64
MAX_DEPTH = 10
MIME_HEADERS = ("Content-Type", "Content-Disposition", "Content-Transfer-Encoding")
CHARSETS = frozenset({"ascii", "utf-8", "iso8859-1", "cp1252"})
BODY_TYPES = frozenset({"multipart/mixed", "multipart/alternative"})
MARKUP = re.compile(r"<(?:[!?]|/?[a-z][a-z0-9:_-]*(?=[\s/>]))", re.IGNORECASE)
BAD_QP = re.compile(rb"[^\x09\x0a\x20-\x7e]|=(?![0-9a-fA-F]{2}|\n)")


def plaintext(raw):
    if type(raw) is not bytes or not 0 < len(raw) <= MAX_RAW:
        raise Rejected

    # Limit parser work independently of the size of the selected presentation.
    lines = re.split(rb"\r\n|\n|\r", raw)
    if len(lines) > 4096 or not any(not line for line in lines[:-1]):
        raise Rejected
    if re.search(rb"\r(?!\n)", raw):
        raise Rejected

    count = 0

    def new_part(*args, **kwargs):
        nonlocal count
        count += 1
        if count > MAX_PARTS:
            raise Rejected
        return EmailMessage(*args, **kwargs)

    try:
        message = BytesParser(_class=new_part, policy=policy.default).parsebytes(raw)
        _validate_tree(message, 1)
        body = _presentation(message)
        if body is None:
            raise Rejected
        return _decode(body)
    except (ValueError, LookupError, TypeError, RecursionError) as exc:
        raise Rejected from exc


def _validate_tree(part, depth):
    if depth > MAX_DEPTH or part.defects:
        raise Rejected
    headers = list(part.raw_items())
    if (len(headers) > 64 or sum(len(k) + len(v) for k, v in headers) > 16 * 1024
            or any(not re.fullmatch(r"[!-9;-~]+", name) for name, _ in headers)):
        raise Rejected
    for name in MIME_HEADERS:
        values = part.get_all(name, [])
        if len(values) > 1 or any(value.defects for value in values):
            raise Rejected

    kind = part.get_content_maintype()
    if kind == "multipart":
        if not part.is_multipart() or _encoding(part) not in {"7bit", "8bit", "binary"}:
            raise Rejected
        boundary = part.get_boundary()
        if not boundary or len(boundary) > 70 or not boundary.isascii():
            raise Rejected
    if part.is_multipart():
        for child in part.iter_parts():
            _validate_tree(child, depth + 1)


def _file(part):
    disposition = part.get_content_disposition()
    return (disposition not in (None, "inline") or part.get_filename() is not None
            or part.get_param("name") is not None)


def _presentation(part):
    if _file(part):
        return None
    kind = part.get_content_type()
    if kind == "text/plain" and not part.is_multipart():
        return part
    if kind not in BODY_TYPES:
        return None

    inline = [child for child in part.iter_parts() if not _file(child)]
    if not inline:
        return None
    if kind == "multipart/mixed":
        # Mixed siblings are independent. Require a plain primary presentation
        # and reject other inline containers or plain fragments as ambiguous.
        first, *rest = inline
        if any(child.is_multipart() or child.get_content_type() != "text/html" for child in rest):
            raise Rejected
        return _presentation(first)

    choices = [_presentation(child) for child in inline]
    plain = [choice for choice in choices if choice is not None]
    if len(plain) > 1:
        raise Rejected
    return plain[0] if plain else None


def _encoding(part):
    return str(part.get("Content-Transfer-Encoding", "7bit")).strip().lower()


def _decode(part):
    encoding = _encoding(part)
    if encoding in ("base64", "quoted-printable"):
        payload = part.get_payload().encode("ascii")
        if encoding == "base64":
            compact = re.sub(rb"[\t\r\n ]", b"", payload)
            decoded = base64.b64decode(compact, validate=True)
            if base64.b64encode(decoded) != compact:
                raise Rejected
        else:
            payload = payload.replace(b"\r\n", b"\n")
            if BAD_QP.search(payload) or payload.endswith(b"=\n"):
                raise Rejected
            decoded = quopri.decodestring(payload)
    elif encoding in ("7bit", "8bit", "binary"):
        decoded = part.get_payload(decode=True)
        if encoding == "7bit" and not decoded.isascii():
            raise Rejected
    else:
        raise Rejected

    charset = codecs.lookup(part.get_content_charset("ascii")).name
    if len(decoded) > MAX_TEXT or charset not in CHARSETS:
        raise Rejected
    text = decoded.decode(charset).replace("\r\n", "\n")
    if (not text.strip() or len(text.encode("utf-8")) > MAX_TEXT or MARKUP.search(text)
            or any(c not in "\t\n" and unicodedata.category(c).startswith("C") for c in text)):
        raise Rejected
    return text
