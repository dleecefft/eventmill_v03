#!/usr/bin/env python3
"""Small, paid API smoke test for EventMill's foundation model tiers.

From the eventmill_v01 directory:
    python scripts/probe_foundation_models.py          # show planned calls
    python scripts/probe_foundation_models.py --run    # send one tiny prompt/model

Reads this checkout's .env. API keys and response bodies are never printed.
"""

from __future__ import annotations

import argparse
import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from dotenv import load_dotenv


ROOT = Path(__file__).resolve().parent.parent
PROMPT = "Reply with only the word OK."
PROVIDERS = ("gcp_gemini", "anthropic", "openai")
EXTRA_MODELS = (
    ("openai_daybreak", "cyber", "gpt-6-sol", "OPENAI_DAYBREAK_API_KEY"),
    ("anthropic_cyber", "cyber", "claude-mythos-5-2", "ANTHROPIC_CYBER_API_KEY"),
    ("deepseek", "flash", "deepseek-flash", "DEEPSEEK_API_KEY"),
    ("deepseek", "pro", "deepseek-v4-pro", "DEEPSEEK_API_KEY"),
    ("kimi", "flagship", "kimi-k3.1-pro", "MOONSHOT_API_KEY"),
    ("kimi", "fast", "kimi-k3.1-pro-highspeed", "MOONSHOT_API_KEY"),
)


def planned_calls() -> list[tuple[str, str, str, str]]:
    calls = []
    for provider in PROVIDERS:
        manifest = json.loads(
            (ROOT / "framework" / "llm" / "providers" / f"{provider}.json").read_text(
                encoding="utf-8"
            )
        )
        for tier in ("light", "heavy"):
            spec = manifest["tiers"][tier]
            override = (
                f"EVENTMILL_MODEL_{tier.upper()}" if provider == "gcp_gemini"
                else f"EVENTMILL_MODEL_{provider.upper()}_{tier.upper()}"
            )
            pinned = {
                "gcp_gemini": {"light": "gemini-4-hydrogen", "heavy": "gemini-4-carbon"},
                "openai": {"light": "gpt-6.2-sol", "heavy": "gpt-6.3-astra"},
                "anthropic": {"light": "claude-sonnet-5-5", "heavy": "claude-opus-5-5"},
            }
            model = (pinned[provider][tier] if provider in pinned
                     else os.getenv(override) or spec["model_id"])
            calls.append((provider, tier, model,
                          spec["api_key_env"]))
    return calls + list(EXTRA_MODELS)


def payload_for(provider: str, model: str) -> tuple[str, dict, str]:
    if provider == "gcp_gemini":
        url = ("https://generativelanguage.googleapis.com/v1beta/models/"
               f"{urllib.parse.quote(model, safe='')}:generateContent")
        return url, {"contents": [{"parts": [{"text": PROMPT}]}],
                     "generationConfig": {
                         "maxOutputTokens": 1024,
                         "thinkingConfig": {"thinkingLevel": "LOW"},
                     }}, "google"
    if provider in ("anthropic", "anthropic_cyber"):
        return "https://api.anthropic.com/v1/messages", {
            "model": model, "max_tokens": 1024 if provider == "anthropic_cyber" else 128,
            "messages": [{"role": "user", "content": PROMPT}],
        }, "anthropic"
    if provider in ("openai", "openai_daybreak"):
        payload = {
            "model": model, "input": PROMPT, "max_output_tokens": 256, "store": False,
        }
        if provider == "openai_daybreak":
            payload["access_programs"] = {"cyber": "daybreak_blue"}
        return "https://api.openai.com/v1/responses", payload, "bearer"
    base = {"deepseek": "https://api.deepseek.com/chat/completions",
            "kimi": "https://api.moonshot.ai/v1/chat/completions"}[provider]
    return base, {"model": model, "max_tokens": 256,
                  "messages": [{"role": "user", "content": PROMPT}]}, "bearer"


def probe(provider: str, model: str, key: str, timeout: float) -> str:
    url, payload, auth = payload_for(provider, model)
    headers = {"Content-Type": "application/json"}
    if auth == "google":
        headers["x-goog-api-key"] = key
    elif auth == "anthropic":
        headers.update({"x-api-key": key, "anthropic-version": "2023-06-01"})
    else:
        headers["Authorization"] = f"Bearer {key}"
    request = urllib.request.Request(
        url, data=json.dumps(payload).encode("utf-8"), headers=headers, method="POST"
    )
    start = time.monotonic()
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            body = json.load(response)
        if provider == "gcp_gemini":
            answer = "".join(p.get("text", "") for c in body.get("candidates", [])
                             for p in c.get("content", {}).get("parts", []))
        elif provider in ("anthropic", "anthropic_cyber"):
            answer = "".join(p.get("text", "") for p in body.get("content", []))
        elif provider in ("openai", "openai_daybreak"):
            answer = "".join(p.get("text", "") for item in body.get("output", [])
                             for p in item.get("content", []))
        else:
            answer = body.get("choices", [{}])[0].get("message", {}).get("content") or ""
        # The prompt is deliberately trivial; this checks access and a usable reply.
        if (provider == "openai_daybreak"
                and (body.get("access_programs") or {}).get("cyber") != "daybreak_blue"):
            return f"NO DAYBREAK {time.monotonic() - start:.1f}s"
        return f"{'PASS' if answer.strip().upper() == 'OK' else 'REPLY'} {time.monotonic() - start:.1f}s"
    except urllib.error.HTTPError as exc:
        return f"HTTP {exc.code} {time.monotonic() - start:.1f}s"
    except (urllib.error.URLError, TimeoutError, ValueError) as exc:
        return f"ERROR {type(exc).__name__} {time.monotonic() - start:.1f}s"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", action="store_true", help="send paid API requests")
    parser.add_argument("--timeout", type=float, default=60.0, help="seconds per call")
    args = parser.parse_args()
    load_dotenv(ROOT / ".env", override=False)
    failures = 0
    for provider, tier, model, key_name in planned_calls():
        if provider == "openai_daybreak" and not os.getenv(key_name):
            key_name = "OPENAI_DAYBREAK_KEY"
        key = os.getenv(key_name, "").strip()
        state = "missing" if not key or key.lower() == "placeholder" else "configured"
        if args.run and state == "configured":
            state = probe(provider, model, key, args.timeout)
        elif args.run:
            state = "SKIP missing key"
        print(f"{provider:12} {tier:8} {model:27} {key_name:22} {state}")
        if args.run and not state.startswith("PASS"):
            failures += 1
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
