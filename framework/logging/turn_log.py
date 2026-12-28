"""Per-turn test log: model cost and timing, plus the analyst's input and output.

Off by default. 'testlog on' in the shell (or EVENTMILL_TESTLOG=1 at start)
turns on both files at once, because a tester needs both to review a run:

  costs.jsonl  one line per model call, plus one "turn" line totalling the turn:
               timestamp, request_id, provider, model, tier, tokens in and out,
               estimated cost, seconds taken
  turns.jsonl  one line per analyst turn: timestamp, request_id, pillar, the
               command, what the analyst pasted, and everything the shell
               printed back

The request_id joins the two files. It is also printed after each turn so a
tester can quote it. The log records; it never judges. Whether a card was
right is the tester's call.

Costs are estimates from the provider manifest's pricing block, at standard
rates (see framework.llm.providers.price_for). A model with no price is
logged with cost null rather than another model's rate.

What the analyst pastes is incident data. These files sit in the local
workspace (ephemeral on Cloud Run) until 'testlog export' copies them to the
common bucket, and they are not written at all unless a tester turns them on.
"""

from __future__ import annotations

import json
import os
import secrets
import threading
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

COSTS_FILE = "costs.jsonl"
TURNS_FILE = "turns.jsonl"
ENV_ENABLE = "EVENTMILL_TESTLOG"
ENV_DIR = "EVENTMILL_TESTLOG_DIR"
# Bounds one turn's record, so a runaway output cannot grow the file without
# limit. Far above any card; a bulk tool run that exceeds it is marked cut.
MAX_TEXT_CHARS = 200_000


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="milliseconds")


def _clip(text: str) -> tuple[str, bool]:
    if len(text) <= MAX_TEXT_CHARS:
        return text, False
    return text[:MAX_TEXT_CHARS], True


def default_directory() -> Path:
    override = os.environ.get(ENV_DIR)
    if override:
        return Path(override)
    workspace = Path(os.environ.get("EVENTMILL_WORKSPACE", "./workspace"))
    return workspace / "logs" / "testlog"


def new_request_id() -> str:
    """Sortable and short enough to quote: t-20261220-143005-3f9a."""
    stamp = datetime.now(UTC).strftime("%Y%m%d-%H%M%S")
    return f"t-{stamp}-{secrets.token_hex(2)}"


@dataclass
class _Turn:
    request_id: str
    command: str
    pillar: str | None
    started: float
    timestamp: str
    inputs: list[dict[str, str]] = field(default_factory=list)
    calls: list[dict[str, Any]] = field(default_factory=list)
    tool: str | None = None
    session_id: str | None = None


class TurnLog:
    """Process-wide recorder. The shell brackets turns; the dispatcher reports calls."""

    def __init__(self) -> None:
        self.enabled = False
        self.directory: Path = default_directory()
        self._turn: _Turn | None = None
        self._lock = threading.Lock()

    # --- switching ---------------------------------------------------------

    def enable(self, directory: Path | None = None) -> Path:
        self.directory = Path(directory) if directory else default_directory()
        self.directory.mkdir(parents=True, exist_ok=True)
        self.enabled = True
        return self.directory

    def disable(self) -> None:
        self.enabled = False
        self._turn = None

    def paths(self) -> tuple[Path, Path]:
        return self.directory / COSTS_FILE, self.directory / TURNS_FILE

    # --- turns -------------------------------------------------------------

    @property
    def request_id(self) -> str | None:
        return self._turn.request_id if self._turn else None

    def begin(
        self, command: str, pillar: str | None, session_id: str | None = None
    ) -> str | None:
        if not self.enabled:
            return None
        with self._lock:
            self._turn = _Turn(
                request_id=new_request_id(),
                command=command,
                pillar=pillar,
                started=time.monotonic(),
                timestamp=_now(),
                session_id=session_id,
            )
            return self._turn.request_id

    def add_input(self, label: str, text: str) -> None:
        """Input beyond the command line: a pasted alert, a check result."""
        with self._lock:
            if self._turn is not None:
                self._turn.inputs.append({"label": label, "text": text})

    def set_command(self, command: str) -> None:
        with self._lock:
            if self._turn is not None:
                self._turn.command = command

    def current(self) -> tuple[str, bool] | None:
        """The open turn's command and whether it carries pasted input."""
        turn = self._turn
        return (turn.command, bool(turn.inputs)) if turn else None

    def set_tool(self, tool: str) -> None:
        with self._lock:
            if self._turn is not None:
                self._turn.tool = tool

    def record_call(self, **call: Any) -> None:
        """One model call, from the dispatcher. Written immediately.

        A call outside any turn (a script, the API server with the log on)
        gets a request_id of its own, so no call goes unrecorded.
        """
        if not self.enabled:
            return
        with self._lock:
            turn = self._turn
            row: dict[str, Any] = {
                "kind": "call",
                "timestamp": _now(),
                "request_id": turn.request_id if turn else new_request_id(),
                "session_id": turn.session_id if turn else None,
                "call_seq": (len(turn.calls) + 1) if turn else 1,
                "pillar": turn.pillar if turn else None,
                "tool": turn.tool if turn else None,
            }
            row.update(call)
            if turn is not None:
                turn.calls.append(row)
            self._append(COSTS_FILE, row)

    def end(self, output: str, *, keep: bool) -> dict[str, Any] | None:
        """Close the turn. Writes the turn total and, when keep, the I/O record.

        keep is the shell's judgement that this was an analyst turn (a tool
        run, a pasted alert, a question) rather than housekeeping such as
        'help'. A turn that called a model is always kept.
        """
        with self._lock:
            turn, self._turn = self._turn, None
        if turn is None or not self.enabled:
            return None
        if not (keep or turn.calls):
            return None
        elapsed = round(time.monotonic() - turn.started, 3)
        summary = self._summary(turn, elapsed)
        self._append(COSTS_FILE, summary)
        text, cut = _clip(output)
        self._append(
            TURNS_FILE,
            {
                "kind": "turn",
                "timestamp": turn.timestamp,
                "request_id": turn.request_id,
                "session_id": turn.session_id,
                "pillar": turn.pillar,
                "command": turn.command,
                "tool": turn.tool,
                "inputs": [
                    {"label": i["label"], "text": _clip(i["text"])[0]}
                    for i in turn.inputs
                ],
                "output": text,
                "output_truncated": cut,
                "model_calls": len(turn.calls),
                "elapsed_s": elapsed,
            },
        )
        return summary

    def session_lines(self, session_id: str) -> dict[str, list[str]]:
        """This session's lines from each file; files with none are left out.

        People sharing an instance share the files, so an export for one
        person must not carry another's pasted alerts.
        """
        found: dict[str, list[str]] = {}
        for path in self.paths():
            if not path.is_file():
                continue
            with open(path, encoding="utf-8") as f:
                for line in f:
                    try:
                        row = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    if row.get("session_id") == session_id:
                        found.setdefault(path.name, []).append(line)
        return found

    # --- internals ---------------------------------------------------------

    @staticmethod
    def _summary(turn: _Turn, elapsed: float) -> dict[str, Any]:
        costs = [c.get("cost_usd") for c in turn.calls]
        known = [c for c in costs if c is not None]
        models = []
        for c in turn.calls:
            label = f"{c.get('provider_id')}/{c.get('model')}"
            if label not in models:
                models.append(label)
        return {
            "kind": "turn",
            "timestamp": _now(),
            "request_id": turn.request_id,
            "session_id": turn.session_id,
            "pillar": turn.pillar,
            "tool": turn.tool,
            "command": turn.command.split()[0] if turn.command.strip() else "",
            "models": models,
            "model_calls": len(turn.calls),
            "failed_calls": sum(1 for c in turn.calls if not c.get("ok")),
            "refused_calls": sum(
                1 for c in turn.calls if c.get("error_kind") == "content_filtered"
            ),
            "input_tokens": sum(int(c.get("input_tokens") or 0) for c in turn.calls),
            "output_tokens": sum(int(c.get("output_tokens") or 0) for c in turn.calls),
            "thinking_tokens": sum(
                int(c.get("thinking_tokens") or 0) for c in turn.calls
            ),
            # None when no call could be priced; partial when some could not.
            "cost_usd": round(sum(known), 6) if known else None,
            "cost_complete": len(known) == len(costs),
            "model_seconds": round(
                sum(float(c.get("elapsed_s") or 0) for c in turn.calls), 3
            ),
            "elapsed_s": elapsed,
        }

    def _append(self, name: str, row: dict[str, Any]) -> None:
        try:
            self.directory.mkdir(parents=True, exist_ok=True)
            with open(self.directory / name, "a", encoding="utf-8") as f:
                f.write(json.dumps(row, ensure_ascii=False) + "\n")
        except OSError:
            # A test log must never break the analyst's turn.
            pass


def format_summary(summary: dict[str, Any]) -> str:
    """The one line printed after a logged turn."""
    calls = summary["model_calls"]
    parts = [f"testlog {summary['request_id']}"]
    if calls:
        parts.append(f"{calls} model call{'s' if calls != 1 else ''}")
        if summary.get("refused_calls"):
            parts.append(f"{summary['refused_calls']} refused")
        parts.append(
            f"{summary['input_tokens']:,} in / {summary['output_tokens']:,} out tokens"
        )
        cost = summary["cost_usd"]
        if cost is None:
            parts.append("cost unknown")
        else:
            parts.append(
                f"~${cost:.4f}" + ("" if summary["cost_complete"] else " (partial)")
            )
        parts.append(f"model {summary['model_seconds']:.1f}s")
    else:
        parts.append("no model call")
    parts.append(f"turn {summary['elapsed_s']:.1f}s")
    return "[" + " · ".join(parts) + "]"


class Tee:
    """Copies everything written to a stream into a buffer, for the turn record."""

    def __init__(self, stream: Any) -> None:
        self._stream = stream
        self._parts: list[str] = []
        self._size = 0

    def write(self, text: str) -> int:
        if self._size <= MAX_TEXT_CHARS:
            self._parts.append(text)
            self._size += len(text)
        return self._stream.write(text)

    def flush(self) -> None:
        self._stream.flush()

    def getvalue(self) -> str:
        return "".join(self._parts)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._stream, name)


TURN_LOG = TurnLog()
