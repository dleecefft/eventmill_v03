"""
First Moves: paste an alert, get the organisation's first moves in seconds.

A decision tree built one branch at a time. One light-tier LLM call reads the
alert against a pack the organisation prepared before the incident (tools and a
response capability catalog, systems and protected targets, contacts, routing
rules, policy) and returns a provisional assessment, intrusion or not, high or
lower confidence, plus the check most likely to change it. Code checks the card
before the analyst sees it. The analyst runs the check and sends the result
back (check_result plus prior_card) for the next branch. With no model, a
refusal, or an unusable reply, the card is built from the pack rules alone and
is always lower confidence.

Actions:
  respond        alert text in, card out; with check_result, the next branch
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
from datetime import UTC, datetime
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
obslib = _load_sibling("observations.py", "first_moves_observations")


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


def _call_cost(call: dict[str, Any]) -> dict[str, Any]:
    """Tokens and estimated cost of one call; None where nothing was reported."""
    usage = call.get("token_usage") or {}
    out: dict[str, Any] = dict.fromkeys(
        ("input_tokens", "output_tokens", "thinking_tokens", "cost_usd", "prices_as_of")
    )
    if not usage:
        return out
    out["input_tokens"] = int(usage.get("prompt_tokens") or 0)
    out["output_tokens"] = int(usage.get("completion_tokens") or 0)
    if usage.get("thinking_tokens") is not None:
        out["thinking_tokens"] = int(usage["thinking_tokens"])
    try:
        from framework.llm.providers import (
            billed_output_tokens,
            estimate_cost_usd,
            price_for,
        )
    except ImportError:  # pragma: no cover - framework always present at runtime
        return out
    out["output_tokens"] = billed_output_tokens(usage)
    if call.get("provider_id"):
        price = price_for(call["provider_id"], call.get("model_used"))
        out["cost_usd"] = estimate_cost_usd(price, usage)
        out["prices_as_of"] = (price or {}).get("as_of")
    return out


def model_usage(calls: list[dict[str, Any]]) -> dict[str, Any]:
    """What the model calls behind one card used. Output includes thinking."""
    rows = [_call_cost(c) for c in calls]

    def total(key: str) -> Any:
        known = [r[key] for r in rows if r[key] is not None]
        return sum(known) if known else None

    cost = total("cost_usd")
    return {
        "calls": len(calls),
        "failed_calls": sum(1 for c in calls if not c.get("ok")),
        "models": list(
            dict.fromkeys(
                "/".join(str(c[k]) for k in ("provider_id", "model_used") if c.get(k))
                or "model not reported"
                for c in calls
            )
        ),
        "input_tokens": total("input_tokens"),
        "output_tokens": total("output_tokens"),
        "thinking_tokens": total("thinking_tokens"),
        "usage_complete": all(r["input_tokens"] is not None for r in rows),
        "cost_usd": None if cost is None else round(cost, 6),
        "cost_complete": all(r["cost_usd"] is not None for r in rows),
        "prices_as_of": next((r["prices_as_of"] for r in rows if r["prices_as_of"]), None),
        "model_seconds": round(sum(c.get("elapsed_seconds") or 0 for c in calls), 2),
    }


def render_usage(usage: dict[str, Any]) -> str:
    if not usage["calls"]:
        return "MODEL USAGE: no model call"
    count = f"{usage['calls']} call{'s' if usage['calls'] != 1 else ''}"
    if usage["failed_calls"]:
        count += f" ({usage['failed_calls']} failed)"
    lines = [
        f"MODEL USAGE: {', '.join(usage['models'])}, {count}, "
        f"{usage['model_seconds']:.1f}s"
    ]
    if usage["input_tokens"] is None:
        lines.append("  Tokens: not reported by the provider")
    else:
        thinking = usage["thinking_tokens"]
        lines.append(
            f"  Tokens: {usage['input_tokens']:,} in, {usage['output_tokens']:,} out"
            + ("" if thinking is None else f" ({thinking:,} of them thinking)")
            + ("" if usage["usage_complete"] else "; some calls reported none")
        )
    if usage["cost_usd"] is None:
        lines.append("  Cost: unknown")
    else:
        lines.append(
            f"  Cost: about ${usage['cost_usd']:.4f}, estimated from prices of "
            f"{usage['prices_as_of'] or 'unknown date'}"
            + ("" if usage["cost_complete"] else "; some calls not priced")
        )
    return "\n".join(lines)


class FirstMoves:
    """Grounded first-moves card for a pasted alert."""

    def metadata(self) -> dict[str, Any]:
        return {
            "tool_name": "first_moves",
            "version": "0.6.0",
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
            result = payload.get("check_result")
            if result is not None and not isinstance(result, str):
                errors.append("'check_result' must be text")
            elif isinstance(result, str) and len(result) > MAX_ALERT_CHARS:
                errors.append(
                    f"check_result is over {MAX_ALERT_CHARS} characters; paste the part that answers the check"
                )
            origin = payload.get("check_result_from")
            if origin is not None and origin not in cardlib.CHECK_SOURCES:
                errors.append(
                    "'check_result_from' must be one of: "
                    + ", ".join(cardlib.CHECK_SOURCES)
                )
            prior = payload.get("prior_card")
            if prior is not None and not isinstance(prior, dict):
                errors.append(
                    "'prior_card' must be the card object from the last result"
                )
            contained = payload.get("contained")
            if contained is not None and not (
                isinstance(contained, list)
                and all(isinstance(c, str) for c in contained)
            ):
                errors.append("'contained' must be a list of host or system names")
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
        pack, posture_notes = cardlib.with_posture(pack, payload.get("posture"))
        if action == "pack_template":
            return self._pack_template(pack_dir, Path(payload["output_dir"]))
        return self._respond(payload, context, pack, pack_dir, posture_notes)

    def _check_pack(self, pack: dict[str, Any], pack_dir: Path) -> ToolResult:
        gaps = cardlib.check_pack(pack)
        invalid, advisory = obslib.check(pack)
        gaps += [f"observation profiles, invalid: {g}" for g in invalid]
        gaps += [f"observation profiles, optional: {g}" for g in advisory]
        lines = [
            f"Pack: {pack_dir}",
            f"{len(gaps)} gap(s)" if gaps else "No gaps found.",
        ]
        lines += [f"  - {g}" for g in gaps]
        settings = cardlib.calibration(pack)
        lines += [
            "Response settings. Agree these with the incident lead and system owners:",
            *settings,
        ]
        response_gap = obslib.response_gap(pack)
        if response_gap:
            lines += obslib.render_gap(response_gap)
        return ToolResult(
            ok=True,
            result={
                "action": "check_pack",
                "pack_dir": str(pack_dir),
                "gaps": gaps,
                "calibration": settings,
                "observation_profiles": obslib.profiles(pack),
                "response_gap": response_gap,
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
        for name in cardlib.PACK_FILES + cardlib.OPTIONAL_PACK_FILES:
            source = pack_dir / name
            if name.startswith("observation_") and not source.is_file():
                source = DEFAULT_PACK_DIR / name
            if not source.is_file():
                continue
            shutil.copyfile(source, output_dir / name)
            written.append(str(output_dir / name))
        viz = "\n".join(
            [
                f"Pack copied to {output_dir}. Edit the files, then use it with:",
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
        posture_notes: list[str] | None = None,
    ) -> ToolResult:
        started = time.monotonic()
        alert_text, err = self._read_alert(payload)
        if err:
            return ToolResult(ok=False, error_code="ARTIFACT_NOT_FOUND", message=err)

        check_result = payload.get("check_result") or None
        check_result_from = payload.get("check_result_from")
        prior_card = payload.get("prior_card")
        contained = [c.strip() for c in payload.get("contained") or [] if c.strip()]
        facts = cardlib.parse_alert(alert_text, pack)
        llm = getattr(context, "llm_query", None)
        use_llm = (
            payload.get("use_llm", True)
            and llm is not None
            and getattr(context, "llm_enabled", True)
        )
        calls: list[dict[str, Any]] = []
        refusal = None
        card = None
        reason = "no model connected" if llm is None else "model use turned off"

        logged = None if check_result_from == "org" else check_result
        evidence = f"{alert_text}\n{logged}" if logged else alert_text
        if use_llm:
            prompt = promptlib.build_prompt(
                alert_text,
                cardlib.compact_pack_text(
                    pack,
                    cardlib.tools_in_play(pack, evidence, prior_card),
                    cardlib.productlib.search_window(evidence, datetime.now(UTC)),
                ),
                payload.get("analyst_note"),
                parsed_facts=dict(
                    facts,
                    disruption_options=cardlib.options_for_prompt(
                        pack, f"{alert_text}\n{check_result or ''}"
                    ),
                ),
                policy=pack.get("policy"),
                open_check=cardlib.open_question(prior_card, check_result),
                case=cardlib.case_so_far(
                    alert_text,
                    check_result,
                    prior_card,
                    pack,
                    facts,
                    check_result_from,
                ),
                prior_card=prior_card,
                check_result=check_result,
                check_result_from=check_result_from,
                contained=contained,
            )
            card, reason = self._ask_model(llm, prompt, calls)
            refusal = calls[-1].get("refusal") if calls else None

        checks = {
            "check_result": check_result,
            "check_result_from": check_result_from,
            "contained": contained,
            "prior_card": prior_card,
            "facts": facts,
        }
        notes: list[str] = []
        mode = "llm"
        if card is not None:
            card["_source"] = {"mode": "llm"}
            try:
                card, notes = cardlib.validate_card(card, alert_text, pack, **checks)
            except Exception as exc:  # noqa: BLE001 - a bad reply must not stop triage
                reason = f"model reply could not be checked ({type(exc).__name__})"
                card = None
        if card is None:
            mode = "fallback"
            card = cardlib.fallback_card(
                alert_text, pack, reason or "model reply unusable", logged
            )
            if refusal:
                card["_source"]["refusal"] = refusal
            card, notes = cardlib.validate_card(card, alert_text, pack, **checks)
        try:
            obslib.annotate(
                card,
                pack,
                f"{alert_text}\n{logged or ''}",
                datetime.now(UTC),
                prior_card,
            )
        except Exception as exc:  # noqa: BLE001 - advice about delay never costs a card
            notes.append(f"observation delay not shown ({type(exc).__name__})")
        notes = [*(posture_notes or []), *notes]
        usage = model_usage(calls)
        text = cardlib.render_card(card, notes, pack)
        elapsed = round(time.monotonic() - started, 2)
        return ToolResult(
            ok=True,
            result={
                "action": "respond",
                "mode": mode,
                "fallback_reason": None if mode == "llm" else reason,
                "refusal": refusal,
                "decision": card["decision"]["value"],
                "assessment": card["assessment"],
                "branch": card["branch"],
                "card": card,
                "validator_notes": notes,
                "llm_calls": calls,
                "model_usage": usage,
                "pack_dir": str(pack_dir),
                "alert_chars": len(alert_text),
                "elapsed_seconds": elapsed,
                "visualization": f"{text}\n{render_usage(usage)}\n({mode}, {elapsed}s)",
            },
        )

    def _ask_model(self, llm, prompt, calls):
        reply_text = None
        problem = "empty reply"
        for attempt in range(2):
            asked = time.monotonic()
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
                        "elapsed_seconds": round(time.monotonic() - asked, 2),
                    }
                )
                return None, f"model call raised {type(exc).__name__}"
            calls.append(
                {
                    "attempt": attempt,
                    "ok": bool(getattr(response, "ok", False)),
                    "elapsed_seconds": round(time.monotonic() - asked, 2),
                    "provider_id": getattr(response, "provider_id", None),
                    "model_used": getattr(response, "model_used", None),
                    "truncated": bool(getattr(response, "truncated", False)),
                    "finish_reason": getattr(response, "finish_reason", None),
                    "token_usage": getattr(response, "token_usage", None),
                    "reply_chars": len(getattr(response, "text", None) or ""),
                }
            )
            if getattr(response, "error_kind", None) == "content_filtered":
                said = getattr(response, "refusal", None)
                calls[-1]["refusal"] = {
                    "model": getattr(response, "model_used", None),
                    "stage": getattr(said, "stage", None),
                    "reason": getattr(said, "reason", None),
                    "explained": bool(getattr(said, "explained", False)),
                    "message": getattr(said, "message", None),
                }
                return None, "the model refused the request"
            if not getattr(response, "ok", False):
                return (
                    None,
                    f"model call failed: {getattr(response, 'error', None) or 'unknown error'}",
                )
            if getattr(response, "truncated", False):
                return None, "model reply hit the output cap"
            reply_text = getattr(response, "text", None)
            if not (reply_text or "").strip():
                # The repair prompt carries the reply, not the alert, so with
                # no reply the model would be asked to repair nothing.
                return None, "the model sent an empty reply and gave no reason"
            card, problem = cardlib.parse_card(reply_text)
            if card is not None:
                problem = cardlib.reply_problem(card)
                if problem is None:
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
        a = card.get("assessment") or {}
        step = (card.get("branch") or {}).get("step", 1)
        parts = [
            f"first_moves ({data.get('mode')}, {data.get('elapsed_seconds')}s, "
            f"step {step}): {cardlib.banner_for(card)} on "
            f"{card.get('host') or card.get('system_id') or 'unknown system'}; "
            f"{a.get('verdict', 'unclear')}, {a.get('confidence', 'lower')} confidence; "
            f"stage {card.get('stage')}, route {card.get('matched_rule')}.",
        ]
        refusal = data.get("refusal")
        if refusal:
            parts.append(
                f"MODEL REFUSED ({refusal.get('model')}, reason "
                f"{refusal.get('reason') or 'not given'}): this card is pack rules "
                "only, and the refusal says nothing about the alert."
            )
        for item in (card.get("containment") or [])[:3]:
            parts.append(f"Action: {item.get('action_id')} on {item.get('target')}.")
        for item in (card.get("blocked_by_pack") or [])[:2]:
            parts.append(
                f"Blocked by pack: {item.get('action_id')} on {item.get('target')}."
            )
        fc = card.get("fastest_check") or {}
        if fc.get("question"):
            parts.append(f"Check (not run): {fc['question'][:200]}")
            if (fc.get("observation") or {}).get("state") == "too_early":
                parts.append("Too early: an empty result proves nothing yet.")
        notes = data.get("validator_notes") or []
        if notes:
            parts.append(
                f"{len(notes)} validator note(s): "
                + "; ".join(n[:120] for n in notes[:4])
            )
        return " ".join(parts)
