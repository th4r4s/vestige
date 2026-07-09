"""Cryptocurrency-address extraction with mandatory checksum validation.

Archived pages are littered with hex strings, base58-ish tokens and QR-code
captions that *look* like wallet addresses but aren't. The only reliable
false-positive filter for crypto addresses is their built-in checksum, so this
module never surfaces a candidate that hasn't passed cryptographic validation:

- **base58 / Base58Check** (double-SHA256 4-byte checksum) — Bitcoin P2PKH &
  P2SH, TRON, Litecoin, Dogecoin, Ripple/XRP (XRP's own alphabet) and extended
  public keys (``xpub``/``ypub``/``zpub``/``tpub``/``vpub``).
- **bech32 / bech32m** (BIP173 / BIP350 polymod) — native SegWit ``bc1q…`` /
  Taproot ``bc1p…`` and Litecoin ``ltc1…``.
- **EIP-55** mixed-case checksum for Ethereum/EVM ``0x…`` addresses, which needs
  *Keccak-256* — NOT ``hashlib.sha3_256`` (that is the FIPS-202 variant with a
  different padding). A compact Keccak-f[1600] permutation is implemented below.

Everything is pure-Python stdlib (``hashlib`` for SHA-256 only); no external
crypto dependency. Candidate regexes are kept deliberately tight and the
checksum does the real rejecting.

Public API: :func:`extract_crypto`.
"""

from __future__ import annotations

import base64
import hashlib
import logging
import re
from typing import Iterable

from bs4 import BeautifulSoup

from vestige.entities import Contact

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Keccak-256 (Ethereum EIP-55) — Keccak-f[1600] sponge, pure Python
# ---------------------------------------------------------------------------

_KECCAK_RC = (
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A,
    0x8000000080008000, 0x000000000000808B, 0x0000000080000001,
    0x8000000080008081, 0x8000000000008009, 0x000000000000008A,
    0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089,
    0x8000000000008003, 0x8000000000008002, 0x8000000000000080,
    0x000000000000800A, 0x800000008000000A, 0x8000000080008081,
    0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
)

# Rho rotation offsets r[x][y]. Source table is indexed [y][x]; transposed here.
_KECCAK_ROT_YX = (
    (0, 1, 62, 28, 27),
    (36, 44, 6, 55, 20),
    (3, 10, 43, 25, 39),
    (41, 45, 15, 21, 8),
    (18, 2, 61, 56, 14),
)
_KECCAK_R = [[_KECCAK_ROT_YX[y][x] for y in range(5)] for x in range(5)]

_MASK64 = (1 << 64) - 1


def _rotl64(value: int, shift: int) -> int:
    return ((value << shift) | (value >> (64 - shift))) & _MASK64


def _keccak_f1600(state: list[list[int]]) -> None:
    """In-place Keccak-f[1600] permutation on a 5x5 lane matrix ``state[x][y]``."""
    for rnd in range(24):
        # theta
        c = [state[x][0] ^ state[x][1] ^ state[x][2] ^ state[x][3] ^ state[x][4]
             for x in range(5)]
        d = [c[(x - 1) % 5] ^ _rotl64(c[(x + 1) % 5], 1) for x in range(5)]
        for x in range(5):
            dx = d[x]
            col = state[x]
            for y in range(5):
                col[y] ^= dx
        # rho + pi
        b = [[0] * 5 for _ in range(5)]
        for x in range(5):
            for y in range(5):
                b[y][(2 * x + 3 * y) % 5] = _rotl64(state[x][y], _KECCAK_R[x][y])
        # chi
        for x in range(5):
            for y in range(5):
                state[x][y] = b[x][y] ^ ((~b[(x + 1) % 5][y]) & b[(x + 2) % 5][y])
        # iota
        state[0][0] ^= _KECCAK_RC[rnd]


def keccak256(data: bytes) -> bytes:
    """Return the 32-byte Keccak-256 digest of ``data`` (Ethereum's hash).

    This is the *original* Keccak with ``pad10*1`` multi-rate padding, distinct
    from FIPS-202 SHA3-256 (which appends the ``01`` domain-separation bits).
    """
    rate = 136  # bytes = 1088 bits
    state = [[0] * 5 for _ in range(5)]

    msg = bytearray(data)
    msg.append(0x01)
    while len(msg) % rate != 0:
        msg.append(0x00)
    msg[-1] |= 0x80

    for off in range(0, len(msg), rate):
        block = msg[off:off + rate]
        for i in range(rate // 8):
            lane = int.from_bytes(block[i * 8:i * 8 + 8], "little")
            state[i % 5][i // 5] ^= lane
        _keccak_f1600(state)

    out = bytearray()
    i = 0
    while len(out) < 32:
        out += state[i % 5][i // 5].to_bytes(8, "little")
        i += 1
    return bytes(out[:32])


# ---------------------------------------------------------------------------
# base58 / Base58Check
# ---------------------------------------------------------------------------

_B58_BTC = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
# Ripple/XRP uses the same 58 characters in a different order.
_B58_XRP = "rpshnaf39wBUDNEGHJKLM4PQRST7VWXYZ2bcdeCg65jkm8oFqi1tuvAxyz"


def _b58decode(text: str, alphabet: str) -> bytes | None:
    """Decode a base58 string under ``alphabet``; ``None`` on any bad char."""
    num = 0
    for ch in text:
        idx = alphabet.find(ch)
        if idx < 0:
            return None
        num = num * 58 + idx
    body = num.to_bytes((num.bit_length() + 7) // 8, "big") if num else b""
    pad = len(text) - len(text.lstrip(alphabet[0]))
    return b"\x00" * pad + body


def _b58check(text: str, alphabet: str = _B58_BTC) -> bytes | None:
    """Return the Base58Check payload (version + data) or ``None`` if invalid."""
    raw = _b58decode(text, alphabet)
    if raw is None or len(raw) < 5:
        return None
    payload, checksum = raw[:-4], raw[-4:]
    digest = hashlib.sha256(hashlib.sha256(payload).digest()).digest()
    if digest[:4] != checksum:
        return None
    return payload


# ---------------------------------------------------------------------------
# bech32 / bech32m (BIP173 / BIP350)
# ---------------------------------------------------------------------------

_BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
_BECH32_CONST = 1
_BECH32M_CONST = 0x2BC830A3


def _bech32_polymod(values: Iterable[int]) -> int:
    gen = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)
    chk = 1
    for v in values:
        top = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ v
        for i in range(5):
            chk ^= gen[i] if ((top >> i) & 1) else 0
    return chk


def _bech32_hrp_expand(hrp: str) -> list[int]:
    return [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]


def _bech32_decode(bech: str) -> tuple[str | None, list[int] | None, str | None]:
    """Decode a bech32/bech32m string → (hrp, data, spec) or (None, None, None)."""
    if any(ord(x) < 33 or ord(x) > 126 for x in bech):
        return (None, None, None)
    if bech.lower() != bech and bech.upper() != bech:
        return (None, None, None)
    bech = bech.lower()
    pos = bech.rfind("1")
    if pos < 1 or pos + 7 > len(bech) or len(bech) > 90:
        return (None, None, None)
    if any(c not in _BECH32_CHARSET for c in bech[pos + 1:]):
        return (None, None, None)
    hrp = bech[:pos]
    data = [_BECH32_CHARSET.index(c) for c in bech[pos + 1:]]
    const = _bech32_polymod(_bech32_hrp_expand(hrp) + data)
    if const == _BECH32_CONST:
        spec = "bech32"
    elif const == _BECH32M_CONST:
        spec = "bech32m"
    else:
        return (None, None, None)
    return (hrp, data[:-6], spec)


def _convertbits(data: Iterable[int], frombits: int, tobits: int, pad: bool) -> list[int] | None:
    acc = 0
    bits = 0
    ret: list[int] = []
    maxv = (1 << tobits) - 1
    max_acc = (1 << (frombits + tobits - 1)) - 1
    for value in data:
        if value < 0 or (value >> frombits):
            return None
        acc = ((acc << frombits) | value) & max_acc
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            ret.append((acc >> bits) & maxv)
    if pad:
        if bits:
            ret.append((acc << (tobits - bits)) & maxv)
    elif bits >= frombits or ((acc << (tobits - bits)) & maxv):
        return None
    return ret


def _decode_segwit(hrp: str, address: str) -> tuple[int, list[int]] | None:
    """Validate a native SegWit address for ``hrp``; return (witver, program)."""
    got_hrp, data, spec = _bech32_decode(address)
    if got_hrp != hrp or data is None or not data:
        return None
    witver = data[0]
    program = _convertbits(data[1:], 5, 8, False)
    if program is None or len(program) < 2 or len(program) > 40:
        return None
    if witver > 16:
        return None
    if witver == 0 and len(program) not in (20, 32):
        return None
    if witver == 0 and spec != "bech32":
        return None
    if witver != 0 and spec != "bech32m":
        return None
    return (witver, program)


# ---------------------------------------------------------------------------
# Ethereum / EIP-55
# ---------------------------------------------------------------------------

_ETH_BODY_RE = re.compile(r"[0-9a-fA-F]{40}")


def _eip55_checksum(body_lower: str) -> str:
    """Return the EIP-55 mixed-case form (no ``0x``) of a 40-hex lowercase body."""
    digest = keccak256(body_lower.encode("ascii")).hex()
    out = []
    for ch, h in zip(body_lower, digest):
        if ch.isdigit():
            out.append(ch)
        else:
            out.append(ch.upper() if int(h, 16) >= 8 else ch)
    return "".join(out)


def _eth_is_valid(address: str) -> bool:
    """True if ``address`` (``0x`` + 40 hex) is a plausible EVM address.

    All-lowercase or all-uppercase forms carry no checksum, so they are accepted
    outright. A mixed-case address MUST satisfy EIP-55, otherwise it is treated
    as a typo / false positive and rejected.
    """
    body = address[2:]
    if not _ETH_BODY_RE.fullmatch(body):
        return False
    has_upper = any(c in "ABCDEF" for c in body)
    has_lower = any(c in "abcdef" for c in body)
    if not (has_upper and has_lower):
        return True
    return _eip55_checksum(body.lower()) == body


# ---------------------------------------------------------------------------
# Candidate scanning + network classification
# ---------------------------------------------------------------------------

# base58 alphabet excludes 0/O/I/l. Length spans a 25-char address up to a
# ~111-char extended public key.
_B58_CANDIDATE_RE = re.compile(r"[1-9A-HJ-NP-Za-km-z]{25,120}")

# bech32/bech32m: hrp + separator "1" + data (loose; the polymod validates).
_BECH32_CANDIDATE_RE = re.compile(r"(?i)\b(?:bc|ltc)1[023456789ac-hj-np-z]{6,87}\b")

# EVM address, isolated from longer hex runs (tx hashes, calldata).
_ETH_CANDIDATE_RE = re.compile(r"(?<![0-9A-Fa-fx])0x[0-9a-fA-F]{40}(?![0-9a-fA-F])")

# Single-byte Base58Check version → network, for 21-byte address payloads.
_B58_VERSION_NET = {
    0x00: "BTC",   # P2PKH  "1..."
    0x05: "BTC",   # P2SH   "3..."
    0x41: "TRON",  # "T..."
    0x30: "LTC",   # "L..."
    0x32: "LTC",   # P2SH   "M..."
    0x1E: "DOGE",  # "D..."
}

_BECH32_HRP_NET = {"bc": "BTC", "ltc": "LTC"}


def _classify_base58(candidate: str) -> str | None:
    """Return the network for a valid Base58Check candidate, else ``None``."""
    payload = _b58check(candidate, _B58_BTC)
    if payload is not None:
        if len(payload) == 78:  # xpub/ypub/zpub/tpub/vpub (4-byte version + key)
            return "XPUB"
        if len(payload) == 21:
            return _B58_VERSION_NET.get(payload[0])
        return None
    # Ripple/XRP: same checksum, different alphabet, version byte 0x00.
    if candidate.startswith("r"):
        payload = _b58check(candidate, _B58_XRP)
        if payload is not None and len(payload) == 21 and payload[0] == 0x00:
            return "XRP"
    return None


# ---------------------------------------------------------------------------
# TON (The Open Network / Telegram) — user-friendly address, CRC16 checksum
# ---------------------------------------------------------------------------

#: A TON "user-friendly" address is 48 base64url chars decoding to 36 bytes:
#: [tag][workchain][32-byte hash][2-byte CRC16-CCITT over the first 34].
_TON_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9_+/=-])[A-Za-z0-9_-]{48}(?![A-Za-z0-9_+/=-])")

#: Valid first (tag) byte: bounceable 0x11 / non-bounceable 0x51, each optionally
#: OR'd with 0x80 for the test-only flag → the "EQ/UQ/kQ/0Q…" address prefixes.
_TON_TAGS = frozenset({0x11, 0x51, 0x91, 0xD1})


def _crc16_ccitt(data: bytes) -> int:
    """CRC16-CCITT (XMODEM, poly 0x1021, init 0x0000) — TON's address checksum."""
    crc = 0
    for byte in data:
        crc ^= byte << 8
        for _ in range(8):
            crc = ((crc << 1) ^ 0x1021) & 0xFFFF if crc & 0x8000 else (crc << 1) & 0xFFFF
    return crc


def _ton_is_valid(addr: str) -> bool:
    """True for a well-formed TON user-friendly address (tag + CRC16 checked)."""
    try:
        raw = base64.urlsafe_b64decode(addr)
    except Exception:  # noqa: BLE001 — binascii.Error on non-decodable input
        return False
    if len(raw) != 36 or raw[0] not in _TON_TAGS:
        return False
    if raw[1] not in (0x00, 0xFF):  # basechain / masterchain only
        return False
    return _crc16_ccitt(raw[:34]) == int.from_bytes(raw[34:36], "big")


def _iter_scan_text(html: str) -> str:
    """Concatenate visible text + anchor hrefs (covers payment URIs) to scan."""
    soup = BeautifulSoup(html, "html.parser")
    parts = [soup.get_text(" ", strip=False)]
    for a in soup.find_all("a", href=True):
        parts.append(a["href"])
    return "\n".join(parts)


def extract_crypto(html: str) -> list[Contact]:
    """Extract checksum-validated cryptocurrency addresses from an HTML page.

    Scans the page's visible text and anchor ``href`` values (so ``bitcoin:``,
    ``ethereum:``, ``litecoin:`` and ``tron:`` payment URIs are covered too),
    detects candidate addresses with tight regexes and **hard-gates every hit on
    its checksum**. Only validated addresses are returned.

    Returns a list of ``Contact(kind="crypto", value="<NET> <address>",
    raw=<match>, label="<NET>")`` deduplicated by ``(network, address)``, with
    ``NET`` in ``{BTC, ETH, TRON, LTC, DOGE, XRP, XPUB, TON}``.
    """
    blob = _iter_scan_text(html)
    results: list[Contact] = []
    seen: set[tuple[str, str]] = set()

    def _add(network: str, address: str, raw: str) -> None:
        key = (network, address)
        if key in seen:
            return
        seen.add(key)
        results.append(
            Contact(
                kind="crypto",
                value=f"{network} {address}",
                raw=raw,
                label=network,
            )
        )

    # Ethereum / EVM.
    for m in _ETH_CANDIDATE_RE.finditer(blob):
        addr = m.group(0)
        if _eth_is_valid(addr):
            _add("ETH", addr, addr)

    # bech32 / bech32m (Bitcoin & Litecoin native SegWit / Taproot).
    for m in _BECH32_CANDIDATE_RE.finditer(blob):
        addr = m.group(0)
        got_hrp, _, _ = _bech32_decode(addr)
        if got_hrp is None:
            continue
        net = _BECH32_HRP_NET.get(got_hrp)
        if net and _decode_segwit(got_hrp, addr) is not None:
            _add(net, addr.lower(), addr)

    # base58 / Base58Check (BTC legacy, TRON, LTC, DOGE, XRP, extended keys).
    for m in _B58_CANDIDATE_RE.finditer(blob):
        addr = m.group(0)
        net = _classify_base58(addr)
        if net:
            _add(net, addr, addr)

    # TON (Telegram) user-friendly addresses — CRC16-checked.
    for m in _TON_CANDIDATE_RE.finditer(blob):
        addr = m.group(0)
        if _ton_is_valid(addr):
            _add("TON", addr, addr)

    return results
