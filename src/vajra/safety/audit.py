"""Tamper-evident audit log.

Every decision and action is appended as a hash-chained entry: each record's hash
covers the previous record's hash, so any later edit or deletion breaks the chain
and is detectable with :meth:`AuditLog.verify`. This is what makes an Vajra report
trustworthy as an engagement artifact.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

GENESIS = "0" * 64


def _canonical(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str)


@dataclass(frozen=True)
class AuditEntry:
    seq: int
    timestamp: str
    event: str
    data: dict[str, Any]
    prev_hash: str
    entry_hash: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "seq": self.seq,
            "timestamp": self.timestamp,
            "event": self.event,
            "data": self.data,
            "prev_hash": self.prev_hash,
            "entry_hash": self.entry_hash,
        }


def _compute_hash(seq: int, timestamp: str, event: str, data: dict[str, Any], prev: str) -> str:
    payload = _canonical(
        {"seq": seq, "timestamp": timestamp, "event": event, "data": data, "prev_hash": prev}
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


class AuditLog:
    """Append-only hash-chained log. Optionally mirrors each entry to a JSONL file."""

    def __init__(self, path: str | Path | None = None) -> None:
        self._entries: list[AuditEntry] = []
        self._path = Path(path) if path else None
        if self._path:
            self._path.parent.mkdir(parents=True, exist_ok=True)

    @property
    def head_hash(self) -> str:
        return self._entries[-1].entry_hash if self._entries else GENESIS

    def append(self, event: str, data: dict[str, Any] | None = None) -> AuditEntry:
        data = data or {}
        seq = len(self._entries)
        timestamp = datetime.now(timezone.utc).isoformat()
        prev = self.head_hash
        entry_hash = _compute_hash(seq, timestamp, event, data, prev)
        entry = AuditEntry(seq, timestamp, event, data, prev, entry_hash)
        self._entries.append(entry)
        if self._path:
            with self._path.open("a", encoding="utf-8") as fh:
                fh.write(_canonical(entry.to_dict()) + "\n")
        return entry

    def entries(self) -> list[AuditEntry]:
        return list(self._entries)

    def verify(self) -> bool:
        """Recompute the chain; return True iff every link is intact."""
        prev = GENESIS
        for i, e in enumerate(self._entries):
            if e.seq != i or e.prev_hash != prev:
                return False
            expected = _compute_hash(e.seq, e.timestamp, e.event, e.data, e.prev_hash)
            if expected != e.entry_hash:
                return False
            prev = e.entry_hash
        return True
