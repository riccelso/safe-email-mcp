"""Conservative release policy for mail that has already passed the scanner."""

import base64
import re
import unicodedata

from .runner import Rejected

PROSE_PUNCTUATION = frozenset(" \t\n.,!?;'\"()-’‘“”–—")
INVISIBLE_LETTERS = frozenset("\u115f\u1160")
# A period may end the body or precede a conventional same-line sentence break.
AMBIGUOUS_PERIOD = re.compile(r"(?<![\w)'’\"”])\.|\.(?![)'’\"”]*(?:[ \t\n]*\Z| [A-Z][a-z]))")
OBFUSCATION = re.compile(
    r"\b(?:localhost|hxxps?|base32|base64|rot13|d[ \t\n-]*o[ \t\n-]*t|"
    r"h[ \t\n-]+t[ \t\n-]+t[ \t\n-]+p(?:[ \t\n-]+s)?)\b",
    re.ASCII | re.IGNORECASE,
)
ASCII_TOKEN = re.compile(r"[A-Za-z0-9-]+")
HEX = re.compile(r"[0-9A-Fa-f]+")
HEX_ADDRESS = re.compile(r"0[xX][0-9A-Fa-f]+")


class NavigationWithheld(Rejected):
    """The decoded body fell outside the navigation release policy."""


def _outside_prose(text):
    return (
        any(ch not in PROSE_PUNCTUATION and not (ch.isalpha() or "0" <= ch <= "9") for ch in text)
        or any(ch in INVISIBLE_LETTERS for ch in text)
        or unicodedata.normalize("NFKC", text) != text
        or AMBIGUOUS_PERIOD.search(text) is not None
        or OBFUSCATION.search(text) is not None
    )


def _encoded_navigation(data):
    text = data.decode("utf-8", errors="replace")
    return all(ch.isprintable() or ch in "\t\n\r" for ch in text) and "\ufffd" not in text and _outside_prose(text)


def require_prose(text):
    if _outside_prose(text):
        raise NavigationWithheld

    for match in ASCII_TOKEN.finditer(text):
        token = match[0]
        size = len(token)
        if size >= 24 or (size >= 7 and token.isdecimal()) or HEX_ADDRESS.fullmatch(token):
            raise NavigationWithheld
        # Inspect short unpadded encodings that fit the prose alphabet. Never emit decoded bytes.
        if size >= 8 and size % 2 == 0 and HEX.fullmatch(token) and _encoded_navigation(bytes.fromhex(token)):
            raise NavigationWithheld
        if size >= 6 and size % 4 != 1:
            data = base64.b64decode(token + "=" * (-size % 4), altchars=b"-_", validate=True)
            if _encoded_navigation(data):
                raise NavigationWithheld
