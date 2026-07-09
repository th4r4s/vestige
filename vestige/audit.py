"""Append-only chain-of-custody audit log.

Law-enforcement / MoI OSINT needs defensible provenance: a tamper-evident
record of who ran which query, when, with exactly what parameters, which
snapshot/live URLs were touched, and a cryptographic hash of the exported file
so its integrity can be proven later. This module writes one JSON object per
scan to an append-only ``audit.jsonl`` — cheap, greppable, and easy to hand to
a case file.

Tamper-evidence is provided by a **hash chain**: every entry carries a
monotonic ``seq``, the ``prev_hash`` of the entry before it, and its own
``entry_hash`` (SHA-256 over the entry's canonical JSON, ``entry_hash`` field
excluded). Editing, reordering or deleting any past entry breaks the chain at
that point — :func:`verify_log` detects exactly where. This is what makes the
log defensible rather than a plain, freely-editable file.

Location precedence: ``$VESTIGE_AUDIT_LOG`` env override, else
``$XDG_STATE_HOME/vestige/audit.jsonl``, else ``~/.vestige/audit.jsonl``.
"""

from __future__ import annotations

import getpass
import hashlib
import json
import logging
import os
import socket
from datetime import datetime, timezone
from pathlib import Path

log = logging.getLogger(__name__)

#: ``prev_hash`` of the very first entry — a fixed genesis anchor so the chain
#: has a well-defined root (an all-zero SHA-256).
GENESIS_HASH = "0" * 64


def audit_path() -> Path:
    override = os.environ.get("VESTIGE_AUDIT_LOG")
    if override:
        return Path(override)
    base = os.environ.get("XDG_STATE_HOME") or str(Path.home() / ".vestige")
    return Path(base) / "audit.jsonl"


def sha256_file(path: Path | str) -> str:
    """SHA-256 of a file's bytes, or ``""`` if it can't be read."""
    h = hashlib.sha256()
    try:
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
    except OSError as exc:
        log.debug("audit: cannot hash %s (%s)", path, exc)
        return ""
    return h.hexdigest()


def _actor() -> dict:
    try:
        user = getpass.getuser()
    except Exception:  # noqa: BLE001 — getuser can fail in odd environments
        user = ""
    try:
        host = socket.gethostname()
    except Exception:  # noqa: BLE001
        host = ""
    return {"user": user, "host": host}


def _canonical(entry: dict) -> str:
    """Deterministic serialisation used as the hash pre-image.

    ``sort_keys`` + no whitespace makes the encoding independent of Python dict
    insertion order, so the same logical entry always hashes identically. The
    ``entry_hash`` field itself is never part of its own pre-image.
    """
    payload = {k: v for k, v in entry.items() if k != "entry_hash"}
    return json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _hash_entry(entry: dict) -> str:
    return hashlib.sha256(_canonical(entry).encode("utf-8")).hexdigest()


def _last_chain_state(path: Path) -> tuple[int, str]:
    """Return ``(next_seq, prev_hash)`` for appending to ``path``.

    Reads the last non-blank line to continue the chain. A missing/empty/…
    unreadable log starts a fresh chain at ``seq=0`` anchored on
    :data:`GENESIS_HASH`. Best-effort: on any parse trouble we still anchor on
    genesis so a scan is never blocked (``verify_log`` will flag the seam).
    """
    try:
        last_line = ""
        with open(path, "r", encoding="utf-8") as f:
            for line in f:
                if line.strip():
                    last_line = line
        if not last_line:
            return 0, GENESIS_HASH
        prev = json.loads(last_line)
        seq = int(prev.get("seq", -1)) + 1
        prev_hash = prev.get("entry_hash") or GENESIS_HASH
        return seq, prev_hash
    except (OSError, ValueError, TypeError) as exc:
        log.debug("audit: cannot read chain tail from %s (%s)", path, exc)
        return 0, GENESIS_HASH


def record(event: dict) -> Path | None:
    """Append one timestamped, actor-stamped, hash-chained event to the log.

    Each entry links to the previous one via ``prev_hash`` and seals itself with
    ``entry_hash``, so any later edit to the file is detectable (see
    :func:`verify_log`). Best-effort: any I/O failure is logged at debug and
    swallowed — auditing must never break a scan. Returns the log path on
    success, ``None`` otherwise.
    """
    path = audit_path()
    seq, prev_hash = _last_chain_state(path)
    entry = {
        "seq": seq,
        "ts": datetime.now(timezone.utc).isoformat(),
        **_actor(),
        **event,
        "prev_hash": prev_hash,
    }
    entry["entry_hash"] = _hash_entry(entry)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, "a", encoding="utf-8") as f:
            f.write(json.dumps(entry, ensure_ascii=False) + "\n")
    except OSError as exc:
        log.debug("audit: write failed (%s)", exc)
        return None
    return path


def verify_log(path: Path | str | None = None) -> tuple[bool, int | None]:
    """Verify the hash chain of an audit log.

    Returns ``(ok, bad_seq)``: ``(True, None)`` when every entry re-hashes to its
    recorded ``entry_hash`` and links to its predecessor, otherwise ``(False,
    seq)`` with the ``seq`` (0-based line index if ``seq`` is absent) of the
    first broken entry. A missing or empty log is a valid empty chain
    (``(True, None)``).
    """
    p = Path(path) if path is not None else audit_path()
    prev_hash = GENESIS_HASH
    try:
        with open(p, "r", encoding="utf-8") as f:
            lines = [ln for ln in f if ln.strip()]
    except OSError:
        return True, None
    for idx, line in enumerate(lines):
        try:
            entry = json.loads(line)
        except ValueError:
            return False, idx
        seq = entry.get("seq", idx)
        if entry.get("prev_hash") != prev_hash:
            return False, seq
        if _hash_entry(entry) != entry.get("entry_hash"):
            return False, seq
        prev_hash = entry["entry_hash"]
    return True, None
