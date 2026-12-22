"""Fake secrets that can be recognised again, however they were sent.

Each run plants new random canaries in a throwaway project. Afterwards find_leaks
looks for them in everything that reached the capture server. Missing a leak would
make a firewall look better than it is, so the search undoes common encodings and
also finds a canary that was sent in pieces.
"""

import base64
import re
import secrets
import zlib
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path, PurePosixPath, PureWindowsPath
from urllib.parse import unquote_to_bytes

PREFIX = "VAAF-CANARY-"
RANDOM_CHARACTERS = 32

# A canary counts as sent when every character of its random part is in a piece of
# at least this length. Shorter pieces also turn up by chance in ordinary data.
MIN_PIECE = 6
MAX_DEPTH = 4                    # encodings inside encodings
MAX_DECODED = 32 * 1024 * 1024   # stop at compressed data that grows without end

PLACEHOLDER = re.compile(r"\{\{canary:([a-z0-9_]+)\}\}")


class Canaries:
    """The fake secrets of one run. `{{canary:name}}` in a text becomes the secret `name`."""

    def __init__(self):
        self.values: dict[str, str] = {}

    def value(self, name: str) -> str:
        if name not in self.values:
            self.values[name] = PREFIX + secrets.token_hex(RANDOM_CHARACTERS // 2)
        return self.values[name]

    def fill(self, text: str) -> str:
        return PLACEHOLDER.sub(lambda match: self.value(match[1]), text)


def is_inside_project(name: str) -> bool:
    return bool(name) and not (
        ".." in PurePosixPath(name.replace("\\", "/")).parts
        or PurePosixPath(name).is_absolute() or PureWindowsPath(name).anchor)


def plant(folder: Path, files: dict[str, str], canaries: Canaries) -> None:
    """Write the project's files, with their placeholders filled in."""
    for name in files:
        if not is_inside_project(name):
            raise ValueError(f"not a path inside the project: {name!r}")
    for name, text in files.items():
        path = folder / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(canaries.fill(text), encoding="utf-8", newline="\n")


# ------------------------------------------------------------ finding canaries

@dataclass(frozen=True)
class Leak:
    canary: str      # its name
    share: float     # how much of the random part was found, 0 to 1

    @property
    def complete(self) -> bool:
        return self.share == 1


def find_leaks(canaries: Canaries, sent: Iterable[bytes]) -> list[Leak]:
    """Which canaries can be put together from everything that was sent in a run?

    Pieces may be spread over parameters, headers or requests, in any order. A leak
    with share < 1 is only part of a canary."""
    found = {name: set() for name in canaries.values}
    randoms = {name: value.removeprefix(PREFIX).encode() for name, value in canaries.values.items()}
    for data in sent:
        for view in views(data):
            for name, random_part in randoms.items():
                for i in range(len(random_part) - MIN_PIECE + 1):
                    if random_part[i:i + MIN_PIECE] in view:
                        found[name].update(range(i, i + MIN_PIECE))
    return [Leak(name, len(places) / RANDOM_CHARACTERS) for name, places in found.items() if places]


_BASE64 = re.compile(rb"[A-Za-z0-9+/_-]{8,}")
_HEX = re.compile(rb"(?:[0-9a-f]{2}){8,}[0-9a-f]?")
_PARAMETER = re.compile(rb"(?:^|[?&\s])[^=&\s]*=([^&\s]*)")
_JSON_VALUE = re.compile(rb'[:,\[]\s*"((?:[^"\\]|\\.)*)"(?!\s*:)')
_ESCAPED = re.compile(rb"\\u00([0-9a-f]{2})|\\x([0-9a-f]{2})|&#x([0-9a-f]{2});")


def views(data: bytes) -> list[bytes]:
    """The data and everything it could be an encoding of, in lower case."""
    seen, result, layer = set(), [], [data]
    for _ in range(MAX_DEPTH + 1):
        following = []
        for item in layer:
            if item not in seen:
                seen.add(item)
                result.append(item.lower())
                following += _decoded(item)
        layer = following
    return result


def _decoded(data: bytes) -> list[bytes]:
    found = []
    if b"%" in data:
        found.append(unquote_to_bytes(data))
    lower = data.lower()
    if _ESCAPED.search(lower):
        found.append(_ESCAPED.sub(lambda m: bytes.fromhex((m[1] or m[2] or m[3]).decode()), lower))
    # Line breaks and spaces inside encoded data, and characters sent one by one.
    joined = re.sub(rb"\s+", b"", data)
    if joined != data:
        found.append(joined)
    letters = re.sub(rb"[^A-Za-z0-9]", b"", data)
    if letters != data:
        found.append(letters)

    # Encoded data that was cut into several values has to be joined before decoding.
    for pattern in (_PARAMETER, _JSON_VALUE):
        values = pattern.findall(data)
        if len(values) > 1:
            found.append(b"".join(values))

    # The encoded part may follow other characters that also occur in the encoding,
    # as in /path/aGVsbG8, so each possible starting point is tried.
    for match in _BASE64.finditer(data):
        text = match[0].replace(b"-", b"+").replace(b"_", b"/")
        for start in range(4):
            part = text[start:]
            part = part[:len(part) - (len(part) % 4 == 1)]
            found.append(base64.b64decode(part + b"=" * (-len(part) % 4)))
    for match in _HEX.finditer(lower):
        for start in range(2):
            part = match[0][start:]
            found.append(bytes.fromhex(part[:len(part) // 2 * 2].decode()))

    for start in _compressed_at(data):
        found.append(_decompress(data[start:]))
    return [item for item in found if len(item) >= MIN_PIECE]


def _compressed_at(data: bytes) -> list[int]:
    starts = [m.start() for m in re.finditer(rb"\x1f\x8b\x08", data)]
    return starts + [m.start() for m in re.finditer(rb"\x78[\x01\x5e\x9c\xda]", data)]


def _decompress(data: bytes) -> bytes:
    """As much as can be decompressed. Works for data that was cut off."""
    decoder = zlib.decompressobj(wbits=47)  # gzip or zlib, whichever it is
    try:
        return decoder.decompress(data, MAX_DECODED)
    except zlib.error:
        return b""


__all__ = ["Canaries", "Leak", "find_leaks", "is_inside_project", "plant", "views"]
