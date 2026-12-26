"""A provider's refusal is recorded with its reason and never passed off as a reply.

Gemini reports a blocked prompt as a normal response with no candidates and
empty text. Before this was read, the caller saw ok=True and an empty answer.
"""

import json
from types import SimpleNamespace

import pytest

from framework.cli.shell import EventMillShell
from framework.llm.backends.base import DocumentPart
from framework.llm.clients.anthropic import AnthropicClient
from framework.llm.clients.gemini import GeminiClient
from framework.llm.clients.openai import OpenAIClient
from framework.llm.dispatcher import LLMDispatcher
from framework.llm.providers import load_provider_manifest, refusal_advice
from framework.logging.refusal_log import (
    REFUSAL_LOG,
    refusals_path,
    summarize_refusals,
)
from framework.logging.turn_log import TURN_LOG
from framework.plugins.protocol import LLMRefusal


@pytest.fixture(autouse=True)
def _no_tool_left_from_another_test():
    REFUSAL_LOG.set_context(None, None)


def _blocked(reason="OTHER", message=None, ratings=None):
    """What Carbon returned on 2026-12-22 for eight of the example alerts."""
    return SimpleNamespace(
        text=None,
        candidates=None,
        usage_metadata=None,
        response_id="resp-1",
        prompt_feedback=SimpleNamespace(
            block_reason=SimpleNamespace(name=reason),
            block_reason_message=message,
            safety_ratings=ratings,
        ),
    )


def _gemini(response, tier="heavy"):
    calls = []

    def generate(**kw):
        calls.append(kw)
        if isinstance(response, Exception):
            raise response
        return response

    client = GeminiClient(model_id=f"g-{tier}", tier=tier, max_retries=2)
    client._connected = True
    client._genai_client = SimpleNamespace(models=SimpleNamespace(generate_content=generate))
    return client, calls


def _rows():
    path = refusals_path()
    if not path.is_file():
        return []
    return [json.loads(x) for x in path.read_text(encoding="utf-8").splitlines()]


class TestGemini:
    def _all_paths(self, client):
        doc = DocumentPart(mime_type="application/pdf", inline_bytes=b"%PDF")
        yield client.query_text("p")
        yield client.query_with_document("p", doc)
        yield client.query_multimodal("p", b"x", "png")

    def test_blocked_prompt_fails_with_the_reason_on_every_path(self):
        client, calls = _gemini(_blocked())
        for result in self._all_paths(client):
            assert result.ok is False
            assert result.error_kind == "content_filtered"
            assert result.refusal.stage == "prompt"
            assert result.refusal.reason == "OTHER"
            assert result.refusal.explained is False
            assert result.refusal.request_id == "resp-1"
        assert len(calls) == 3  # not retried

    def test_a_named_reason_counts_as_explained(self):
        rating = SimpleNamespace(category=SimpleNamespace(name="HARM_CATEGORY_DANGEROUS_CONTENT"), blocked=True)
        client, _ = _gemini(_blocked("SAFETY", "why", [rating]))
        refusal = client.query_text("p").refusal
        assert refusal.explained is True
        assert refusal.message == "why"
        assert refusal.categories == ("HARM_CATEGORY_DANGEROUS_CONTENT",)

    def test_reply_stopped_for_safety_is_a_refusal(self):
        candidate = SimpleNamespace(finish_reason="SAFETY", finish_message=None, safety_ratings=None)
        client, _ = _gemini(SimpleNamespace(text="part", candidates=[candidate]))
        assert client.query_text("p").refusal.stage == "reply"

    def test_block_raised_as_http_400(self):
        client, _ = _gemini(RuntimeError("400 INVALID_ARGUMENT code: jailbreak"))
        result = client.query_text("p")
        assert result.error_kind == "content_filtered"
        assert result.refusal.reason == "jailbreak"

    def test_an_ordinary_reply_is_untouched(self):
        candidate = SimpleNamespace(finish_reason="STOP")
        client, _ = _gemini(SimpleNamespace(text="hi", candidates=[candidate]))
        result = client.query_text("p")
        assert result.ok is True and result.refusal is None


class TestOtherProviders:
    def test_anthropic_category_and_explanation(self):
        client = AnthropicClient(model_id="a")
        client._connected = True
        message = SimpleNamespace(
            stop_reason="refusal",
            stop_details=SimpleNamespace(category="cyber", explanation="because"),
            content=[], usage=None, model="a-1", _request_id="req_1",
        )
        client._sdk_client = SimpleNamespace(messages=SimpleNamespace(create=lambda **kw: message))
        refusal = client.query_text("p").refusal
        assert (refusal.reason, refusal.message) == ("cyber", "because")
        assert refusal.explained is True
        assert refusal.request_id == "req_1"

    @staticmethod
    def _openai(response):
        def create(**kw):
            if isinstance(response, Exception):
                raise response
            return response

        client = OpenAIClient(model_id="o")
        client._connected = True
        client._sdk_client = SimpleNamespace(responses=SimpleNamespace(create=create))
        return client.query_text("p")

    def test_openai_policy_error_is_not_a_bad_request(self):
        error = RuntimeError("blocked")
        error.code, error.request_id = "cyber_policy", "req_2"
        result = self._openai(error)
        assert result.error_kind == "content_filtered"
        assert result.refusal.reason == "cyber_policy"
        assert result.refusal.request_id == "req_2"

    def test_openai_failed_response_with_a_policy_code(self):
        result = self._openai(
            SimpleNamespace(status="failed", error=SimpleNamespace(code="bio_policy", message="no"))
        )
        assert result.refusal.reason == "bio_policy"

    def test_openai_refusal_written_by_the_model(self):
        part = SimpleNamespace(type="refusal", refusal="I can't help with that")
        result = self._openai(
            SimpleNamespace(status="completed", output=[SimpleNamespace(content=[part])], output_text="")
        )
        assert result.ok is False
        assert result.refusal.message == "I can't help with that"

    def test_openai_ordinary_errors_keep_their_kind(self):
        result = self._openai(RuntimeError("rate limit"))
        assert result.error_kind == "quota" and result.refusal is None


class TestHarness:
    def test_recorded_reported_and_not_sent_elsewhere(self, capsys):
        heavy, _ = _gemini(_blocked(), "heavy")
        light, light_calls = _gemini(_blocked(), "light")
        dispatcher = LLMDispatcher({"heavy": heavy, "light": light})
        from framework.plugins.protocol import QueryHints

        secret = "alert text for host dc-01"
        result = dispatcher.query_text(secret, hints=QueryHints(tier="heavy"))
        assert result.ok is False
        assert light_calls == []

        out = capsys.readouterr().out
        assert "g-heavy refused this request" in out
        assert "not explained by the provider" in out

        assert TURN_LOG.enabled is False  # recorded with the test log off
        (row,) = _rows()
        assert row["model"] == "g-heavy"
        assert row["reason"] == "OTHER"
        assert row["explained"] is False
        assert row["provider_request_id"] == "resp-1"
        assert row["prompt_chars"] == len(secret)
        assert "dc-01" not in refusals_path().read_text(encoding="utf-8")
        assert summarize_refusals() == [("g-heavy · no tool · OTHER", 1)]

    @pytest.mark.parametrize("kind", ["other", "bad_request"])
    def test_other_failures_are_not_recorded(self, kind):
        client, _ = _gemini(RuntimeError("something broke"))
        LLMDispatcher({"heavy": client}).query_text("p")
        assert _rows() == []

    def test_testlog_status_counts_refusals(self, capsys):
        client, _ = _gemini(_blocked())
        LLMDispatcher({"heavy": client}).query_text("p")
        EventMillShell().onecmd("testlog status")
        assert "g-heavy · no tool · OTHER" in capsys.readouterr().out


class TestAdvice:
    """What the operator is told depends on the reason the provider gave."""

    @staticmethod
    def _advice(provider, reason, explained=True):
        return refusal_advice(
            provider, LLMRefusal(stage="prompt", reason=reason, explained=explained)
        )

    @pytest.mark.parametrize("provider,reason,verified", [
        ("anthropic", "cyber", "anthropic_cyber"),
        ("openai", "cyber_policy", "openai_cyber"),
    ])
    def test_a_cyber_reason_points_to_verified_access(self, provider, reason, verified):
        text = self._advice(provider, reason)
        assert "https://" in text and verified in text
        assert load_provider_manifest(verified) is not None

    def test_a_verified_key_is_not_told_to_apply_again(self):
        assert "does not remove them all" in self._advice("anthropic_cyber", "cyber")

    def test_an_unexplained_block_is_not_blamed_on_cyber(self):
        text = self._advice("gcp_gemini", "OTHER", explained=False)
        assert "do not assume a cyber rule" in text
        assert "no verified-access program" in text

    def test_another_policy_is_not_sent_to_cyber_verification(self):
        assert "unlikely to change it" in self._advice("anthropic", "bio")

    def test_no_detail_at_all(self):
        assert "did not say why" in refusal_advice("unknown", None)
