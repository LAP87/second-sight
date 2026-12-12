"""Decode Linux 5.4 ARM64 kallsyms directly from a build 35808 kernel dump."""

from __future__ import annotations

from bisect import bisect_right
from collections import defaultdict
from dataclasses import dataclass
from hashlib import sha256
from struct import unpack_from

from .constants import KERNEL_IMAGE_SIZE, KERNEL_RELEASE, STOCK_SYSTEM_MAP_SHA256


IMAGE_BASE = 0xFFFFFFC010080000
RELATIVE_BASE_AT = 0xB64528
EXPECTED_SYMBOL_COUNT = 86569


def _align8(offset: int) -> int:
    return (offset + 7) & ~7


@dataclass(frozen=True)
class Symbol:
    address: int
    kind: str
    name: str


class SymbolMap:
    """Indexed view of the decoded build 35808 kernel symbol table."""

    def __init__(self, symbols: list[Symbol], map_sha256: str) -> None:
        self.symbols = symbols
        self.sha256 = map_sha256
        self.by_address: dict[int, list[Symbol]] = defaultdict(list)
        self.by_name: dict[str, list[Symbol]] = defaultdict(list)
        for sym in symbols:
            self.by_address[sym.address].append(sym)
            self.by_name[sym.name].append(sym)
        self.addresses = sorted(self.by_address)
        self.base = self.unique("_text").address

    def unique(self, name: str) -> Symbol:
        matches = self.by_name[name]
        if len(matches) != 1:
            raise ValueError(f"Expected a unique symbol for {name!r}, found {len(matches)}")
        return matches[0]

    def containing(self, address: int) -> Symbol:
        idx = bisect_right(self.addresses, address) - 1
        if idx < 0:
            raise ValueError(f"Address {address:#x} precedes kernel _text")
        return self.by_address[self.addresses[idx]][0]

    def offset(self, name: str) -> int:
        return self.unique(name).address - self.base

    def check_instructions(self, image: bytes | bytearray, name: str, rel_offset: int, expected_hex: str) -> None:
        start = self.offset(name) + rel_offset
        expected = bytes.fromhex(expected_hex)
        actual = bytes(image[start:start + len(expected)])
        if actual != expected:
            raise ValueError(
                f"Instruction witness mismatch at {name}+{rel_offset:#x} (image offset {start:#x}): "
                f"expected {expected.hex()}, got {actual.hex()}"
            )


def decode_kallsyms(image: bytes | bytearray) -> SymbolMap:
    """Decode and verify the embedded kallsyms table from a retail build 35808 dump."""
    if len(image) != KERNEL_IMAGE_SIZE or image[56:60] != b"ARM\x64":
        raise ValueError(
            f"Expected a {KERNEL_IMAGE_SIZE:,}-byte build 35808 ARM64 kernel dump with ARMd magic"
        )
    banner = f"Linux version {KERNEL_RELEASE} ".encode("ascii")
    if banner not in image:
        raise ValueError(f"Kernel dump does not contain release banner {KERNEL_RELEASE!r}")

    base, count = unpack_from("<QI", image, RELATIVE_BASE_AT)
    if base != IMAGE_BASE or count != EXPECTED_SYMBOL_COUNT:
        raise ValueError(
            f"Unexpected kallsyms header: base={base:#x} count={count} "
            f"(expected {IMAGE_BASE:#x} / {EXPECTED_SYMBOL_COUNT})"
        )

    offsets_at = (RELATIVE_BASE_AT - count * 4) & ~7
    offsets = unpack_from(f"<{count}I", image, offsets_at)
    if tuple(sorted(offsets)) != offsets or offsets[-1] >= len(image):
        raise ValueError("Unexpected kallsyms address ordering or range")

    names_at = RELATIVE_BASE_AT + 16
    cursor = names_at
    encoded_names: list[bytes] = []
    expected_markers: list[int] = []
    for index in range(count):
        if index % 256 == 0:
            expected_markers.append(cursor - names_at)
        length = image[cursor]
        end = cursor + 1 + length
        encoded_names.append(bytes(image[cursor + 1:end]))
        cursor = end

    markers_at = _align8(cursor)
    markers = unpack_from(f"<{len(expected_markers)}I", image, markers_at)
    if markers != tuple(expected_markers):
        raise ValueError("Compressed kallsyms names disagree with marker table")

    tokens_at = _align8(markers_at + 4 * len(markers))
    cursor = tokens_at
    tokens: list[bytes] = []
    expected_indices: list[int] = []
    for _ in range(256):
        expected_indices.append(cursor - tokens_at)
        end = image.index(b"\0", cursor)
        tokens.append(bytes(image[cursor:end]))
        cursor = end + 1
    indices = unpack_from("<256H", image, _align8(cursor))
    if indices != tuple(expected_indices):
        raise ValueError("kallsyms token table disagrees with token index table")

    symbols: list[Symbol] = []
    hasher = sha256()
    for off, encoded in zip(offsets, encoded_names, strict=True):
        decoded = b"".join(tokens[t] for t in encoded).decode("ascii")
        if len(decoded) < 2 or not decoded[0].isalpha() or not decoded.isprintable():
            raise ValueError(f"Invalid decoded symbol at image offset {off:#x}")
        addr = base + off
        kind, name = decoded[0], decoded[1:]
        symbols.append(Symbol(addr, kind, name))
        hasher.update(f"{addr:016x} {kind} {name}\n".encode("ascii"))

    digest = hasher.hexdigest()
    if digest != STOCK_SYSTEM_MAP_SHA256:
        raise ValueError(
            f"Decoded System.map SHA-256 mismatch: got {digest}, expected {STOCK_SYSTEM_MAP_SHA256}"
        )
    return SymbolMap(symbols, digest)
