"""Append-only JSONL audit trace: one line per event."""
from __future__ import annotations

import json
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Optional


class AuditLog:
    def __init__(self, path: Optional[str | Path] = None, run_id: Optional[str] = None):
        self.path = Path(path) if path else None
        self.run_id = run_id or uuid.uuid4().hex[:8]
        self._lock = threading.Lock()
        self.events: list[dict[str, Any]] = []  # in-memory copy, handy for tests and eval
        if self.path:
            self.path.parent.mkdir(parents=True, exist_ok=True)

    def event(self, type: str, **fields: Any) -> dict[str, Any]:
        record = {"ts": round(time.time(), 3), "run_id": self.run_id, "type": type, **fields}
        with self._lock:
            self.events.append(record)
            if self.path:
                with self.path.open("a", encoding="utf-8") as fh:
                    fh.write(json.dumps(record, ensure_ascii=False, default=str) + "\n")
        return record

    def of_type(self, type: str) -> list[dict[str, Any]]:
        return [e for e in self.events if e["type"] == type]
