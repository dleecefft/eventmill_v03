#!/usr/bin/env python3
"""Separate experiment: one tiny paid prompt per foundation model.

NOT the release check. To prove Event Mill's own providers work, use
'providers probe' in the shell, which runs the application's real clients.
This script calls the vendors' HTTP APIs directly, so it can also try models
Event Mill has no client for (DeepSeek, Kimi). Passing here says a key and a
model answer, not that Event Mill can use them.

From the eventmill_v01 directory:
    python scripts/probe_foundation_models.py                 # show planned calls
    python scripts/probe_foundation_models.py --run           # call the standard three
    python scripts/probe_foundation_models.py --run --provider anthropic_cyber
    python scripts/probe_foundation_models.py --run --provider deepseek --provider kimi

Event Mill's providers, models and key names come from the provider files under
framework/llm/providers/, with any EVENTMILL_MODEL_* override applied. The cyber
providers and the experimental models run only when named.

Reads this checkout's .env. API keys and response bodies are never printed.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from dotenv import load_dotenv


ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from framework.llm.providers import (  # noqa: E402
    load_provider_manifest,
    load_tier_specs,
)

PROMPT = "Reply with only the word OK."
STANDARD = ("gcp_gemini", "anthropic", "openai")
CYBER = ("anthropic_cyber", "openai_cyber")
# Not Event Mill providers: no client, no provider file, nothing to bind.
EXPERIMENTAL = (
    ("deepseek", "flash", "deepseek-flash", "DEEPSEEK_API_KEY"),
    ("deepseek", "pro", "deepseek-v4-pro", "DEEPSEEK_API_KEY"),
    ("kimi", "flagship", "kimi-k3.1-pro", "MOONSHOT_API_KEY"),
    ("kimi", "fast", "kimi-k3.1-pro-highspeed", "MOONSHOT_API_KEY"),
)
CHOICES = STANDARD + CYBER + ("deepseek", "kimi")


def access_programs(provider: str) -> dict[str, str] | None:
    manifest = load_provider_manifest(provider) or {}
    return (manifest.get("request_constraints") or {}).get("access_programs")


def planned_calls(chosen: list[str] | None = None) -> list[tuple[str, str, str, str]]:
    names = chosen or list(STANDARD)
    calls = []
    for provider in STANDARD + CYBER:
        if provider in names:
            specs = load_tier_specs(provider)
            calls += [
                (provider, tier, specs[tier].model_id, specs[tier].api_key_env)
                for tier in ("light", "heavy")
            ]
    return calls + [call for call in EXPERIMENTAL if call[0] in names]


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
            "model": model, "max_tokens": 1024,
            "messages": [{"role": "user", "content": PROMPT}],
        }, "anthropic"
    if provider in ("openai", "openai_cyber"):
        payload = {
            "model": model, "input": PROMPT, "max_output_tokens": 1024, "store": False,
        }
        programs = access_programs(provider)
        if programs:
            payload["access_programs"] = programs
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
        elif provider in ("openai", "openai_cyber"):
            answer = "".join(p.get("text", "") for item in body.get("output", [])
                             for p in item.get("content", []))
        else:
            answer = body.get("choices", [{}])[0].get("message", {}).get("content") or ""
        # The prompt is deliberately trivial; this checks access and a usable reply.
        asked = payload.get("access_programs")
        if asked and body.get("access_programs") != asked:
            return f"NO ACCESS PROGRAM {time.monotonic() - start:.1f}s"
        return f"{'PASS' if answer.strip().upper() == 'OK' else 'REPLY'} {time.monotonic() - start:.1f}s"
    except urllib.error.HTTPError as exc:
        return f"HTTP {exc.code} {time.monotonic() - start:.1f}s"
    except (urllib.error.URLError, TimeoutError, ValueError) as exc:
        return f"ERROR {type(exc).__name__} {time.monotonic() - start:.1f}s"


def main() -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--run", action="store_true", help="send paid API requests")
    parser.add_argument(
        "--provider", action="append", choices=CHOICES, metavar="ID",
        help=f"probe only this one; repeat for more ({', '.join(CHOICES)})",
    )
    parser.add_argument("--timeout", type=float, default=60.0, help="seconds per call")
    args = parser.parse_args()
    load_dotenv(ROOT / ".env", override=False)
    failures = 0
    for provider, tier, model, key_name in planned_calls(args.provider):
        key = os.getenv(key_name, "").strip()
        state = "missing" if not key or key.lower() == "placeholder" else "configured"
        if args.run and state == "configured":
            state = probe(provider, model, key, args.timeout)
        elif args.run:
            state = "SKIP missing key"
        print(f"{provider:15} {tier:8} {model:24} {key_name:24} {state}")
        if args.run and not state.startswith("PASS"):
            failures += 1
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
