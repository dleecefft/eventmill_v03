"""
First Moves: paste an alert, get the organisation's first moves in seconds.

One light-tier LLM call, grounded by a pack the organisation prepared before the
incident (tools, systems, contacts, contain-on-sight rules), then checked in
code before the analyst sees it. With no model, a refusal, or an unusable reply,
the card is built from the pack rules alone, so the analyst always gets one.

Actions:
  respond        alert text in, card out
  check_pack     list gaps in the pack (no LLM)
  pack_template  copy the current pack to a folder for an organisation to edit

Design: docs/specs/incident_assist_design.md in the eventmill_v03 workspace,
sections 3, 4.3, 5 and 7.
"""

from __future__ import annotations

import importlib.util
import os
import shutil
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

_PLUGIN_DIR = Path(__file__).resolve().parent
DEFAULT_PACK_DIR = _PLUGIN_DIR / "pack"
PACK_ENV = "EVENTMILL_FIRST_MOVES_PACK"

ACTIONS = ("respond", "check_pack", "pack_template")
MAX_ALERT_CHARS = 65536
# Thinking tokens come out of max_tokens; the card itself is about 1,500.
MAX_TOKENS = 8000
THINKING_LEVEL = "low"


def _load_sibling(module_file: str, alias: str):
    """Load a module next to this file (the loader imports plugins flat)."""
    if alias in sys.modules:
        return sys.modules[alias]
    spec = importlib.util.spec_from_file_location(alias, _PLUGIN_DIR / module_file)
    if spec is None or spec.loader is None:
        raise ImportError(f"Cannot load {module_file} beside {__file__}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[alias] = module
    spec.loader.exec_module(module)
    return module


cardlib = _load_sibling("card.py", "first_moves_card")
promptlib = _load_sibling("prompt.py", "first_moves_prompt")


@dataclass
class ToolResult:
    ok: bool
    result: dict[str, Any] | None = None
    error_code: str | None = None
    message: str | None = None
    output_artifacts: list[dict[str, Any]] | None = None
    details: dict[str, Any] | None = None


@dataclass
class ValidationResult:
    ok: bool
    errors: list[str] | None = None


def _hints():
    try:
        from framework.plugins.protocol import QueryHints
    except ImportError:  # pragma: no cover - framework always present at runtime
        return None
    return QueryHints(needs_structured_output=True, thinking_level=THINKING_LEVEL)


class FirstMoves:
    """Grounded first-moves card for a pasted alert."""

    def metadata(self) -> dict[str, Any]:
        return {
            "tool_name": "first_moves",
            "version": "0.1.0",
            "pillar": "incident_response",
        }

    def validate_inputs(self, payload: dict[str, Any]) -> ValidationResult:
        errors: list[str] = []
        action = payload.get("action", "respond")
        if action not in ACTIONS:
            errors.append(
                f"Invalid action '{action}'. Must be one of: {', '.join(ACTIONS)}"
            )
        if action == "respond":
            text = payload.get("alert_text")
            path = payload.get("alert_file") or payload.get("file_path")
            if not (isinstance(text, str) and text.strip()) and not path:
                errors.append("'respond' needs 'alert_text' or 'alert_file'")
            if isinstance(text, str) and len(text) > MAX_ALERT_CHARS:
                errors.append(
                    f"alert_text is over {MAX_ALERT_CHARS} characters; trim it or use alert_file"
                )
        if action == "pack_template" and not payload.get("output_dir"):
            errors.append("'pack_template' needs 'output_dir'")
        if errors:
            return ValidationResult(ok=False, errors=errors)
        return ValidationResult(ok=True)

    # -----------------------------------------------------------------

    def _pack_dir(self, payload: dict[str, Any]) -> Path:
        chosen = payload.get("pack_dir") or os.environ.get(PACK_ENV)
        return Path(chosen) if chosen else DEFAULT_PACK_DIR

    def execute(self, payload: dict[str, Any], context: Any) -> ToolResult:
        action = payload.get("action", "respond")
        pack_dir = self._pack_dir(payload)
        try:
            pack = cardlib.load_pack(pack_dir)
        except cardlib.PackError as exc:
            return ToolResult(ok=False, error_code="INPUT_INVALID", message=str(exc))

        if action == "check_pack":
            return self._check_pack(pack, pack_dir)
        if action == "pack_template":
            return self._pack_template(pack_dir, Path(payload["output_dir"]))
        return self._respond(payload, context, pack, pack_dir)

    def _check_pack(self, pack: dict[str, Any], pack_dir: Path) -> ToolResult:
        gaps = cardlib.check_pack(pack)
        lines = [
            f"Pack: {pack_dir}",
            f"{len(gaps)} gap(s)" if gaps else "No gaps found.",
        ]
        lines += [f"  - {g}" for g in gaps]
        return ToolResult(
            ok=True,
            result={
                "action": "check_pack",
                "pack_dir": str(pack_dir),
                "gaps": gaps,
                "visualization": "\n".join(lines),
            },
        )

    def _pack_template(self, pack_dir: Path, output_dir: Path) -> ToolResult:
        if output_dir.exists() and any(output_dir.iterdir()):
            return ToolResult(
                ok=False,
                error_code="INPUT_INVALID",
                message=f"{output_dir} is not empty; choose an empty folder",
            )
        output_dir.mkdir(parents=True, exist_ok=True)
        written = []
        for name in cardlib.PACK_FILES:
            shutil.copyfile(pack_dir / name, output_dir / name)
            written.append(str(output_dir / name))
        viz = "\n".join(
            [
                f"Pack copied to {output_dir}. Edit the four files, then use it with:",
                f"  run first_moves --action check_pack --pack_dir {output_dir}",
                f"  or set {PACK_ENV}={output_dir} before starting the shell.",
            ]
            + [f"  {w}" for w in written]
        )
        return ToolResult(
            ok=True,
            result={"action": "pack_template", "files": written, "visualization": viz},
        )

    def _read_alert(self, payload: dict[str, Any]) -> tuple[str | None, str | None]:
        text = payload.get("alert_text")
        if isinstance(text, str) and text.strip():
            return text, None
        path = payload.get("alert_file") or payload.get("file_path")
        try:
            data = Path(path).read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            return None, f"cannot read alert file {path}: {exc}"
        if len(data) > MAX_ALERT_CHARS:
            data = data[:MAX_ALERT_CHARS]
        return data, None

    def _respond(
        self,
        payload: dict[str, Any],
        context: Any,
        pack: dict[str, Any],
        pack_dir: Path,
    ) -> ToolResult:
        started = time.monotonic()
        alert_text, err = self._read_alert(payload)
        if err:
            return ToolResult(ok=False, error_code="ARTIFACT_NOT_FOUND", message=err)

        llm = getattr(context, "llm_query", None)
        use_llm = (
            payload.get("use_llm", True)
            and llm is not None
            and getattr(context, "llm_enabled", True)
        )
        calls: list[dict[str, Any]] = []
        card = None
        reason = "no model connected" if llm is None else "model use turned off"

        if use_llm:
            card, reason = self._ask_model(
                llm, alert_text, pack, payload.get("analyst_note"), calls
            )

        if card is None:
            card = cardlib.fallback_card(
                alert_text, pack, reason or "model reply unusable"
            )
            mode = "fallback"
        else:
            card["_source"] = {"mode": "llm"}
            mode = "llm"

        card, notes = cardlib.validate_card(card, alert_text, pack)
        text = cardlib.render_card(card, notes, pack)
        elapsed = round(time.monotonic() - started, 2)
        return ToolResult(
            ok=True,
            result={
                "action": "respond",
                "mode": mode,
                "fallback_reason": None if mode == "llm" else reason,
                "decision": card["decision"]["value"],
                "card": card,
                "validator_notes": notes,
                "llm_calls": calls,
                "pack_dir": str(pack_dir),
                "alert_chars": len(alert_text),
                "elapsed_seconds": elapsed,
                "visualization": text + f"\n({mode}, {elapsed}s)",
            },
        )

    def _ask_model(self, llm, alert_text, pack, analyst_note, calls):
        prompt = promptlib.build_prompt(
            alert_text, cardlib.compact_pack_text(pack), analyst_note
        )
        reply_text = None
        problem = "empty reply"
        for attempt in range(2):
            try:
                response = llm.query_text(
                    prompt=(
                        prompt
                        if attempt == 0
                        else promptlib.repair_prompt(reply_text or "", problem)
                    ),
                    system_context=promptlib.SYSTEM_CONTEXT,
                    max_tokens=MAX_TOKENS,
                    hints=_hints(),
                )
            except Exception as exc:  # noqa: BLE001 - the fallback card still prints
                calls.append(
                    {
                        "attempt": attempt,
                        "ok": False,
                        "error": f"{type(exc).__name__}: {exc}",
                    }
                )
                return None, f"model call raised {type(exc).__name__}"
            calls.append(
                {
                    "attempt": attempt,
                    "ok": bool(getattr(response, "ok", False)),
                    "model_used": getattr(response, "model_used", None),
                    "truncated": bool(getattr(response, "truncated", False)),
                    "finish_reason": getattr(response, "finish_reason", None),
                    "token_usage": getattr(response, "token_usage", None),
                    "reply_chars": len(getattr(response, "text", None) or ""),
                }
            )
            if not getattr(response, "ok", False):
                return (
                    None,
                    f"model call failed: {getattr(response, 'error', None) or 'unknown error'}",
                )
            if getattr(response, "truncated", False):
                return None, "model reply hit the output cap"
            reply_text = getattr(response, "text", None)
            card, problem = cardlib.parse_card(reply_text)
            if card is not None:
                return card, None
        return None, f"model reply unusable after one repair ({problem})"

    def summarize_for_llm(self, result: ToolResult) -> str:
        if not result.ok:
            return f"first_moves failed: {result.message}"
        data = result.result or {}
        action = data.get("action")
        if action == "check_pack":
            gaps = data.get("gaps", [])
            return f"first_moves check_pack: {len(gaps)} gap(s). " + "; ".join(gaps[:8])
        if action == "pack_template":
            return (
                f"first_moves pack_template: {len(data.get('files', []))} files written"
            )
        card = data.get("card", {})
        parts = [
            f"first_moves ({data.get('mode')}, {data.get('elapsed_seconds')}s): "
            f"{card.get('decision', {}).get('value', '?').upper()} on "
            f"{card.get('host') or card.get('system_id') or 'unknown system'}, "
            f"stage {card.get('stage')}, rule {card.get('matched_rule')}.",
        ]
        for item in (card.get("containment") or [])[:3]:
            parts.append(f"Action: {item.get('action_id')} on {item.get('target')}.")
        fc = card.get("fastest_check") or {}
        if fc.get("question"):
            parts.append(f"Check: {fc['question'][:200]}")
        notes = data.get("validator_notes") or []
        if notes:
            parts.append(
                f"{len(notes)} validator note(s): "
                + "; ".join(n[:120] for n in notes[:4])
            )
        return " ".join(parts)
