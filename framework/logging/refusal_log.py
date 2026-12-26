"""Record of every request a model provider refused.

Always on, unlike the test log, because a refusal nobody recorded looks like a
tool that found nothing. It holds what the provider said and which model and
tool were involved, never the prompt or the analyst's data. With the test log
on, request_id joins a refusal to the full input in turns.jsonl.

The reason is kept in the provider's own words. 'explained' is False when the
provider gave only a catch-all such as Google's OTHER, so a reader does not
mistake an unexplained block for a cyber-policy decision.
"""

from __future__ import annotations

import json
import os
import secrets
import threading
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

REFUSALS_FILE = "refusals.jsonl"
MAX_MESSAGE_CHARS = 500


def refusals_path() -> Path:
    workspace = Path(os.environ.get("EVENTMILL_WORKSPACE", "./workspace"))
    return workspace / "logs" / REFUSALS_FILE


def describe(refusal: Any) -> str:
    """The provider's reason in one phrase, from an LLMRefusal or None."""
    if refusal is None:
        return "no reason given"
    text = f"reason {refusal.reason}" if refusal.reason else "no reason given"
    if not refusal.explained:
        text += ", not explained by the provider"
    elif refusal.message:
        text += f": {refusal.message[:200]}"
    return text


class RefusalLog:
    """Process-wide recorder. The dispatcher reports; the shell names the tool."""

    def __init__(self) -> None:
        self.tool: str | None = None
        self.pillar: str | None = None
        self._lock = threading.Lock()

    def set_context(self, tool: str | None, pillar: str | None) -> None:
        self.tool = tool
        self.pillar = pillar

    def record(self, refusal: Any, **facts: Any) -> dict[str, Any]:
        now = datetime.now(UTC)
        message = getattr(refusal, "message", None)
        row: dict[str, Any] = {
            "refusal_id": f"rf-{now:%Y%m%d-%H%M%S}-{secrets.token_hex(2)}",
            "timestamp": now.isoformat(timespec="milliseconds"),
            "pillar": self.pillar,
            "tool": self.tool,
            "stage": getattr(refusal, "stage", None),
            "reason": getattr(refusal, "reason", None),
            "explained": bool(getattr(refusal, "explained", False)),
            "message": message[:MAX_MESSAGE_CHARS] if message else None,
            "categories": list(getattr(refusal, "categories", ()) or ()),
            "provider_request_id": getattr(refusal, "request_id", None),
        }
        row.update(facts)
        with self._lock:
            try:
                path = refusals_path()
                path.parent.mkdir(parents=True, exist_ok=True)
                with open(path, "a", encoding="utf-8") as f:
                    f.write(json.dumps(row, ensure_ascii=False) + "\n")
            except OSError:
                # Recording must never break the analyst's turn.
                pass
        return row


def summarize_refusals(path: Path | None = None) -> list[tuple[str, int]]:
    """Counts by model, tool and reason, most frequent first."""
    path = path or refusals_path()
    counts: Counter[str] = Counter()
    if path.is_file():
        with open(path, encoding="utf-8") as f:
            for line in f:
                try:
                    row = json.loads(line)
                except json.JSONDecodeError:
                    continue
                counts[
                    f"{row.get('model')} · {row.get('tool') or 'no tool'} · "
                    f"{row.get('reason') or 'no reason given'}"
                ] += 1
    return counts.most_common()


REFUSAL_LOG = RefusalLog()
