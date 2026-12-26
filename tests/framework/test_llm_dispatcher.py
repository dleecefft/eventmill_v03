"""
Tests for LLM tier routing.

Pins the precedence rule the framework depends on:
    per-call QueryHints > manifest model_tier > light

Output size never selects a tier - both Gemini 3.x tiers are
capacity-identical, so tier means reasoning depth and cost only.
"""

from __future__ import annotations

import pytest

from framework.llm.backends.base import DocumentPart
from framework.llm.clients.gemini import (
    GeminiClient,
    _build_config,
    _finish_reason,
    _model_version,
    _usage,
)
from framework.llm.dispatcher import (
    LLMDispatcher,
    TierScopedLLMClient,
)
from framework.llm.providers import (
    TierSpec,
    default_media_resolution,
    load_tier_specs,
    max_output_tokens_for_tier,
    thinking_reserve_tokens,
    tokens_per_pdf_page,
)
from framework.plugins.protocol import ArtifactRef, LLMResponse, QueryHints


class FakeClient:
    """Stand-in for a provider client that records what it was asked to do.

    Implements only the public model-client interface. It used to need a
    ``_build_prompt`` because the dispatcher called it; Stage 1 removed that
    reach-through, so this is now a fake of the protocol and nothing else.
    """

    def __init__(self, model_id: str, connected: bool = True,
                 fail_with: str | None = None):
        self.model_id = model_id
        self.connected = connected
        self.total_tokens_used = 0
        self.calls: list[dict] = []
        self._fail_with = fail_with

    def query_text(self, prompt, system_context=None, max_tokens=4096,
                   grounding_data=None, hints=None):
        self.calls.append(
            {"kind": "text", "max_tokens": max_tokens, "hints": hints}
        )
        if self._fail_with:
            return LLMResponse(ok=False, error=self._fail_with)
        return LLMResponse(ok=True, text=f"answer from {self.model_id}")

    def query_multimodal(self, prompt, image_data, image_format,
                         system_context=None, max_tokens=4096, hints=None):
        self.calls.append(
            {"kind": "multimodal", "max_tokens": max_tokens, "hints": hints}
        )
        if self._fail_with:
            return LLMResponse(ok=False, error=self._fail_with)
        return LLMResponse(ok=True, text=f"answer from {self.model_id}")

    def query_with_document(self, prompt, doc, system_context=None,
                            max_tokens=8192, hints=None):
        self.calls.append(
            {"kind": "document", "max_tokens": max_tokens, "hints": hints,
             "doc": doc}
        )
        if self._fail_with:
            return LLMResponse(ok=False, error=self._fail_with)
        return LLMResponse(ok=True, text=f"answer from {self.model_id}")

    def with_model(self, model_id):
        rebound = FakeClient(model_id, connected=self.connected)
        rebound.total_tokens_used = self.total_tokens_used
        return rebound


def _specs() -> dict[str, TierSpec]:
    """Tier specs mirroring the real Gemini 3.x values.

    Both tiers are capacity-identical (1,048,576 in / 65,536 out) — tier
    signals reasoning depth and cost, not how much fits.
    """
    return {
        "light": TierSpec("light", "flash", "K_LIGHT", 65536, 1_048_576, "low",
                          ("text", "native_pdf", "remote_uri_gs")),
        "heavy": TierSpec("heavy", "pro", "K_HEAVY", 65536, 1_048_576, "high",
                          ("text", "native_pdf", "remote_uri_gs",
                           "deep_reasoning"),
                          fallback_model_id="flash"),
    }


def _asymmetric_specs() -> dict[str, TierSpec]:
    """Specs with differing output caps, to exercise per-tier clamping."""
    return {
        "light": TierSpec("light", "flash", "K_LIGHT", 8192, 1_048_576, "low",
                          ("text",)),
        "heavy": TierSpec("heavy", "pro", "K_HEAVY", 65536, 1_048_576, "high",
                          ("text", "deep_reasoning")),
    }


@pytest.fixture
def clients():
    return {"light": FakeClient("flash"), "heavy": FakeClient("pro")}


@pytest.fixture
def dispatcher(clients):
    return LLMDispatcher(clients=clients, tier_specs=_specs())


# ---------------------------------------------------------------------------
# Precedence
# ---------------------------------------------------------------------------


class TestRoutingPrecedence:
    def test_explicit_light_hint_beats_token_heuristic(self, dispatcher, clients):
        # 16384 would route heavy on token count alone.
        dispatcher.query_text(
            "p", max_tokens=16384, hints=QueryHints(tier="light"),
        )
        assert clients["light"].calls
        assert not clients["heavy"].calls

    def test_explicit_heavy_hint_routes_heavy_at_low_token_counts(
        self, dispatcher, clients,
    ):
        dispatcher.query_text("p", max_tokens=100, hints=QueryHints(tier="heavy"))
        assert clients["heavy"].calls
        assert not clients["light"].calls

    def test_needs_reasoning_forces_heavy(self, dispatcher, clients):
        dispatcher.query_text(
            "p", max_tokens=100,
            hints=QueryHints(tier="light", needs_reasoning=True),
        )
        assert clients["heavy"].calls
        assert not clients["light"].calls

    def test_unhinted_calls_default_to_light_at_any_size(self, dispatcher, clients):
        """Output size must not select a tier - the tiers are the same size."""
        dispatcher.query_text("p", max_tokens=100)
        dispatcher.query_text("p", max_tokens=60_000)
        assert len(clients["light"].calls) == 2
        assert not clients["heavy"].calls

    def test_hints_without_a_tier_express_no_opinion(self, clients):
        """thinking_level alone must not override the analyst's pinned tier."""
        pinned = LLMDispatcher(
            clients=clients, preferred_tier="heavy", tier_specs=_specs(),
        )
        pinned.query_text("p", max_tokens=100, hints=QueryHints(thinking_level="low"))
        assert clients["heavy"].calls
        assert not clients["light"].calls

    def test_pinned_tier_beats_the_light_default(self, clients):
        pinned = LLMDispatcher(
            clients=clients, preferred_tier="heavy", tier_specs=_specs(),
        )
        pinned.query_text("p", max_tokens=16384)
        assert clients["heavy"].calls
        assert not clients["light"].calls

    def test_hints_beat_pinned_tier(self, clients):
        pinned = LLMDispatcher(
            clients=clients, preferred_tier="light", tier_specs=_specs(),
        )
        pinned.query_text("p", max_tokens=100, hints=QueryHints(tier="heavy"))
        assert clients["heavy"].calls


# ---------------------------------------------------------------------------
# Manifest tier via TierScopedLLMClient
# ---------------------------------------------------------------------------


class TestTierScopedClient:
    def test_manifest_tier_applied_when_plugin_passes_no_hints(
        self, dispatcher, clients,
    ):
        scoped = TierScopedLLMClient(dispatcher, default_tier="light")
        scoped.query_text("p", max_tokens=4096)
        assert clients["light"].calls
        assert not clients["heavy"].calls

    def test_plugin_hints_override_manifest_tier(self, dispatcher, clients):
        scoped = TierScopedLLMClient(dispatcher, default_tier="light")
        scoped.query_text("p", max_tokens=100, hints=QueryHints(tier="heavy"))
        assert clients["heavy"].calls
        assert not clients["light"].calls

    def test_heavy_manifest_tier_routes_heavy_at_low_token_counts(
        self, dispatcher, clients,
    ):
        scoped = TierScopedLLMClient(dispatcher, default_tier="heavy")
        scoped.query_text("p", max_tokens=100)
        assert clients["heavy"].calls

    def test_unknown_tier_falls_back_to_light(self, dispatcher):
        assert TierScopedLLMClient(
            dispatcher, default_tier="none",
        ).default_tier == "light"
        assert TierScopedLLMClient(
            dispatcher, default_tier="",
        ).default_tier == "light"

    def test_multimodal_carries_the_manifest_tier(self, dispatcher, clients):
        scoped = TierScopedLLMClient(dispatcher, default_tier="heavy")
        scoped.query_multimodal("p", b"\x00", "png", max_tokens=100)
        assert clients["heavy"].calls
        assert not clients["light"].calls


    def test_partial_hints_keep_the_manifest_tier(self, dispatcher, clients):
        """Hints that say nothing about tier must not demote a heavy plugin.

        QueryHints carries tier-irrelevant fields (thinking_level,
        media_resolution). Setting one of those alone used to route the
        plugin to light, because tier defaulted to "light" rather than None.
        """
        scoped = TierScopedLLMClient(dispatcher, default_tier="heavy")
        scoped.query_text("p", max_tokens=100, hints=QueryHints(thinking_level="low"))
        assert clients["heavy"].calls
        assert not clients["light"].calls

    def test_partial_hints_are_otherwise_preserved(self, dispatcher, clients):
        scoped = TierScopedLLMClient(dispatcher, default_tier="heavy")
        scoped.query_text(
            "p", max_tokens=100,
            hints=QueryHints(thinking_level="low", media_resolution="low"),
        )
        sent = clients["heavy"].calls[0]["hints"]
        assert sent.tier == "heavy"
        assert sent.thinking_level == "low"
        assert sent.media_resolution == "low"


# ---------------------------------------------------------------------------
# Output-token clamping
# ---------------------------------------------------------------------------


class TestTokenClamping:
    def test_clamps_to_the_model_output_cap(self, dispatcher, clients):
        # Both Gemini 3.x tiers cap output at 65,536.
        dispatcher.query_text("p", max_tokens=200_000, hints=QueryHints(tier="light"))
        assert clients["light"].calls[0]["max_tokens"] == 65536

    def test_does_not_clamp_within_cap(self, dispatcher, clients):
        dispatcher.query_text("p", max_tokens=16384, hints=QueryHints(tier="heavy"))
        assert clients["heavy"].calls[0]["max_tokens"] == 16384

    def test_clamping_is_per_tier(self, clients):
        """A tier with a lower cap clamps independently of the other."""
        d = LLMDispatcher(clients=clients, tier_specs=_asymmetric_specs())
        d.query_text("p", max_tokens=16384, hints=QueryHints(tier="light"))
        d.query_text("p", max_tokens=16384, hints=QueryHints(tier="heavy"))
        assert clients["light"].calls[0]["max_tokens"] == 8192
        assert clients["heavy"].calls[0]["max_tokens"] == 16384

    def test_no_clamping_without_tier_specs(self, clients):
        loose = LLMDispatcher(clients=clients, tier_specs={})
        loose.query_text("p", max_tokens=999_999, hints=QueryHints(tier="light"))
        assert clients["light"].calls[0]["max_tokens"] == 999_999

    def test_clamps_to_the_model_that_actually_runs(self):
        """An env override can point a tier at a model with a different cap.

        The heavy tier here runs light's model, so it must clamp to 8,192 -
        clamping to the heavy tier's 65,536 would be rejected by the provider.
        """
        clients = {"light": FakeClient("flash"), "heavy": FakeClient("flash")}
        d = LLMDispatcher(clients=clients, tier_specs=_asymmetric_specs())
        d.query_text("p", max_tokens=16384, hints=QueryHints(tier="heavy"))
        assert clients["heavy"].calls[0]["max_tokens"] == 8192


# ---------------------------------------------------------------------------
# Quota fallback across tiers
# ---------------------------------------------------------------------------


class TestQuotaFallback:
    def test_falls_back_to_other_tier_and_reclamps(self):
        clients = {
            "heavy": FakeClient("pro", fail_with="429 RESOURCE_EXHAUSTED quota"),
            "light": FakeClient("flash"),
        }
        # Asymmetric caps so the re-clamp on fallback is observable.
        d = LLMDispatcher(clients=clients, tier_specs=_asymmetric_specs())
        result = d.query_text("p", max_tokens=16384, hints=QueryHints(tier="heavy"))

        assert result.ok
        # Heavy took it at full size, light got it clamped to its own cap.
        assert clients["heavy"].calls[0]["max_tokens"] == 16384
        assert clients["light"].calls[0]["max_tokens"] == 8192

    def test_falls_back_when_the_key_lacks_access_to_the_model(self):
        """One legacy key binds both tiers but may not be entitled to Pro."""
        clients = {
            "heavy": FakeClient("pro", fail_with="403 PERMISSION_DENIED for model"),
            "light": FakeClient("flash"),
        }
        d = LLMDispatcher(clients=clients, tier_specs=_specs())
        result = d.query_text("p", max_tokens=100, hints=QueryHints(tier="heavy"))

        assert result.ok
        assert clients["light"].calls

    def test_non_quota_error_does_not_fall_back(self):
        clients = {
            "heavy": FakeClient("pro", fail_with="400 INVALID_ARGUMENT"),
            "light": FakeClient("flash"),
        }
        d = LLMDispatcher(clients=clients, tier_specs=_specs())
        result = d.query_text("p", max_tokens=100, hints=QueryHints(tier="heavy"))

        assert not result.ok
        assert not clients["light"].calls


# ---------------------------------------------------------------------------
# Degraded configurations
# ---------------------------------------------------------------------------


class TestDegradedSetups:
    def test_single_light_client_serves_a_heavy_request(self):
        """Legacy single-key setup must answer, not raise."""
        clients = {"light": FakeClient("flash")}
        d = LLMDispatcher(clients=clients, tier_specs=_specs())
        result = d.query_text("p", max_tokens=100, hints=QueryHints(tier="heavy"))
        assert result.ok
        assert clients["light"].calls

    def test_unroutable_tier_key_still_answers(self):
        """A client registered under a non-tier key is better than no client."""
        clients = {"default": FakeClient("flash")}
        d = LLMDispatcher(clients=clients, tier_specs=_specs())
        result = d.query_text("p", max_tokens=100)
        assert result.ok

    def test_no_connected_client_returns_error_not_exception(self):
        clients = {"light": FakeClient("flash", connected=False)}
        d = LLMDispatcher(clients=clients, tier_specs=_specs())
        result = d.query_text("p", max_tokens=100)
        assert not result.ok
        assert "No LLM client connected" in (result.error or "")


# ---------------------------------------------------------------------------
# Provider manifest
# ---------------------------------------------------------------------------


class TestProviderManifest:
    def test_ships_light_and_heavy_tiers(self):
        specs = load_tier_specs()
        assert set(specs) == {"light", "heavy"}
        assert "deep_reasoning" in specs["heavy"].capabilities
        assert "deep_reasoning" not in specs["light"].capabilities

    def test_tiers_are_capacity_identical(self):
        """Gemini 3.x: tier signals reasoning depth and cost, not capacity.

        Guards against a stale-cap regression — the manifest previously
        declared light at 8,192 output tokens against a real 65,536.
        """
        specs = load_tier_specs()
        assert (
            specs["light"].max_output_tokens
            == specs["heavy"].max_output_tokens
            == 65_536
        )
        assert (
            specs["light"].max_context_tokens
            == specs["heavy"].max_context_tokens
            == 1_048_576
        )

    def test_preview_heavy_tier_declares_a_fallback(self):
        """The heavy model is a Preview endpoint and can be retired."""
        specs = load_tier_specs()
        assert specs["heavy"].fallback_model_id
        assert specs["heavy"].fallback_model_id != specs["heavy"].model_id

    def test_ga_light_tier_needs_no_fallback(self):
        """3.8 Flash is a GA endpoint, confirmed live 2026-09-12, so it cannot
        be retired out from under us the way the heavy tier's preview can. A
        fallback here would only mask a mistyped model id."""
        assert load_tier_specs()["light"].fallback_model_id == ""

    def test_a_redundant_model_pin_is_not_treated_as_a_substitution(
        self, monkeypatch,
    ):
        """A deployment .env that pins a tier to the model the manifest already
        names is redundant, not a substitution — it must not warn about an
        output cap that was never wrong."""
        specs = load_tier_specs()
        monkeypatch.setenv("EVENTMILL_MODEL_LIGHT", specs["light"].model_id)
        repinned = load_tier_specs()
        assert repinned["light"].model_id == specs["light"].model_id
        assert repinned["light"].max_output_tokens == specs["light"].max_output_tokens

    def test_model_id_override_from_env(self, monkeypatch):
        monkeypatch.setenv("EVENTMILL_MODEL_LIGHT", "gemini-experimental")
        assert load_tier_specs()["light"].model_id == "gemini-experimental"

    def test_unknown_provider_returns_empty(self):
        assert load_tier_specs("no_such_provider") == {}

    def test_tier_output_cap_helper_matches_the_manifest(self):
        specs = load_tier_specs()
        assert max_output_tokens_for_tier("heavy") == specs["heavy"].max_output_tokens
        assert max_output_tokens_for_tier("no_such_tier") == 65_536

    def test_thinking_reserve_grows_with_thinking_level(self):
        """Thinking tokens are spent from max_output_tokens, so a caller that
        wants a long reply has to hold some of the cap back for reasoning."""
        reserves = [
            thinking_reserve_tokens(lv)
            for lv in ("minimal", "low", "medium", "high")
        ]
        assert reserves == sorted(reserves)
        assert all(0 < r < max_output_tokens_for_tier("heavy") for r in reserves)
        assert thinking_reserve_tokens() == thinking_reserve_tokens("medium")
        assert thinking_reserve_tokens("nonsense") == thinking_reserve_tokens("medium")


# ---------------------------------------------------------------------------
# Truncated replies
# ---------------------------------------------------------------------------


class _FakeEnum:
    """finish_reason arrives as an SDK enum, not a string."""
    name = "MAX_TOKENS"


class _FakeUsage:
    prompt_token_count = 1000
    candidates_token_count = 5200
    thoughts_token_count = 11000
    total_token_count = 17200


class _FakeSDKResponse:
    def __init__(self, reason=None, usage=None, model_version=None):
        self.text = '{"refined_iocs": [{"value": "1.2.3'
        self.candidates = (
            [type("C", (), {"finish_reason": reason})()] if reason is not None else []
        )
        self.usage_metadata = usage
        if model_version is not None:
            self.model_version = model_version


class _FakeGenaiClient:
    def __init__(self, response):
        self.models = type("M", (), {"generate_content": lambda _self, **kw: response})()


def _doc_client(response) -> GeminiClient:
    """A GeminiClient wired to a canned SDK response.

    The document path is a method on the provider client since Stage 1, so
    these exercise it there rather than on the dispatcher.
    """
    client = GeminiClient(model_id="pro", max_retries=0)
    client._connected = True
    client._genai_client = _FakeGenaiClient(response)
    return client


class TestTruncationIsVisible:
    """The SDK returns a half-written reply with no error — a caller that only
    checks ok gets a partial answer it believes is complete."""

    def test_finish_reason_reads_enum_or_string(self):
        assert _finish_reason(_FakeSDKResponse(_FakeEnum())) == "MAX_TOKENS"
        assert _finish_reason(_FakeSDKResponse("STOP")) == "STOP"
        assert _finish_reason(_FakeSDKResponse()) is None

    def test_usage_reports_thinking_tokens(self):
        usage = _usage(_FakeSDKResponse(usage=_FakeUsage()))
        assert usage["thinking_tokens"] == 11000
        assert usage["completion_tokens"] == 5200
        assert usage["total_tokens"] == 17200
        assert _usage(_FakeSDKResponse()) is None

    @staticmethod
    def _run(response):
        return _doc_client(response).query_with_document(
            prompt="p",
            doc=DocumentPart(mime_type="application/pdf", inline_bytes=b"%PDF"),
            system_context=None,
            max_tokens=16384,
        )

    def test_document_query_flags_a_capped_reply(self):
        result = self._run(_FakeSDKResponse(_FakeEnum(), _FakeUsage()))
        assert result.ok is True          # the provider reports no error
        assert result.truncated is True   # but the JSON stops mid-record
        assert result.finish_reason == "MAX_TOKENS"
        assert result.token_usage["thinking_tokens"] == 11000

    def test_complete_reply_is_not_flagged(self):
        result = self._run(_FakeSDKResponse("STOP", _FakeUsage()))
        assert result.ok is True and result.truncated is False
        assert result.finish_reason == "STOP"


# ---------------------------------------------------------------------------
# Which model actually ran
# ---------------------------------------------------------------------------


class TestServedModelIsRecorded:
    """model_used is what was asked for; model_version is what the provider
    says served the request. Comparing two models over one corpus needs the
    second — an alias resolving to a different build is otherwise invisible."""

    def test_helper_reads_the_reported_version(self):
        assert _model_version(
            _FakeSDKResponse(model_version="gemini-3.8-flash-001")
        ) == "gemini-3.8-flash-001"

    def test_helper_is_none_when_the_provider_reports_nothing(self):
        assert _model_version(_FakeSDKResponse()) is None
        assert _model_version(_FakeSDKResponse(model_version="")) is None

    def test_document_query_records_configured_and_served_separately(self):
        result = _doc_client(
            _FakeSDKResponse("STOP", _FakeUsage(), "gemini-3.1-pro-001")
        ).query_with_document(
            prompt="p",
            doc=DocumentPart(mime_type="application/pdf", inline_bytes=b"%PDF"),
            system_context=None,
            max_tokens=16384,
        )
        assert result.model_used == "pro"                     # configured
        assert result.model_version == "gemini-3.1-pro-001"   # served

    def test_text_query_carries_the_served_version(self):
        client = GeminiClient(model_id="flash")
        client._connected = True
        client._genai_client = _FakeGenaiClient(
            _FakeSDKResponse("STOP", _FakeUsage(), "gemini-3.8-flash-001")
        )
        result = client.query_text("p")
        assert result.ok is True
        assert result.model_used == "flash"
        assert result.model_version == "gemini-3.8-flash-001"

    @pytest.mark.parametrize("reason", ("MAX_TOKENS", "CONTINUATION"))
    def test_an_unfinished_reply_is_marked_truncated(self, reason):
        """An SDK too old to follow a Gemini 4 segment returns CONTINUATION."""
        client = GeminiClient(model_id="pro")
        client._connected = True
        client._genai_client = _FakeGenaiClient(
            _FakeSDKResponse(reason, _FakeUsage())
        )
        assert client.query_text("p").truncated is True

    def test_a_provider_that_reports_nothing_leaves_it_none(self):
        client = GeminiClient(model_id="flash")
        client._connected = True
        client._genai_client = _FakeGenaiClient(
            _FakeSDKResponse("STOP", _FakeUsage())
        )
        assert client.query_text("p").model_version is None


# ---------------------------------------------------------------------------
# Gemini 3.x generation controls
# ---------------------------------------------------------------------------


class TestGenerationControls:
    """thinking_level and media_resolution must reach GenerateContentConfig."""

    @staticmethod
    def _cfg(hints):
        return _build_config("sys", 4096, hints)

    def test_no_hints_leaves_provider_defaults(self):
        cfg = self._cfg(None)
        assert cfg.thinking_config is None
        assert cfg.media_resolution is None

    def test_default_hints_leave_provider_defaults(self):
        cfg = self._cfg(QueryHints())
        assert cfg.thinking_config is None
        assert cfg.media_resolution is None

    def test_needs_reasoning_implies_high_thinking(self):
        cfg = self._cfg(QueryHints(needs_reasoning=True))
        assert cfg.thinking_config.thinking_level == "HIGH"

    def test_explicit_thinking_level_wins_over_needs_reasoning(self):
        cfg = self._cfg(QueryHints(needs_reasoning=True, thinking_level="minimal"))
        assert cfg.thinking_config.thinking_level == "MINIMAL"

    def test_bulk_work_can_request_low_thinking(self):
        cfg = self._cfg(QueryHints(tier="light", thinking_level="low"))
        assert cfg.thinking_config.thinking_level == "LOW"

    @pytest.mark.parametrize("hints", (None, QueryHints()))
    def test_the_manifest_level_is_sent_when_a_call_names_none(self, hints):
        """Gemini Helium's own default is "high"; the framework budgets medium."""
        level = GeminiClient(tier="light")._default_level()
        cfg = _build_config("sys", 4096, hints, level)
        assert cfg.thinking_config.thinking_level == "MEDIUM"

    def test_the_default_never_outranks_a_named_level(self):
        cfg = _build_config("sys", 4096, QueryHints(thinking_level="low"), "medium")
        assert cfg.thinking_config.thinking_level == "LOW"
        cfg = _build_config("sys", 4096, QueryHints(needs_reasoning=True), "medium")
        assert cfg.thinking_config.thinking_level == "HIGH"

    def test_media_resolution_is_applied(self):
        cfg = self._cfg(QueryHints(media_resolution="low"))
        assert cfg.media_resolution == "MEDIA_RESOLUTION_LOW"

    def test_unknown_values_are_ignored_not_fatal(self):
        cfg = self._cfg(QueryHints(thinking_level="turbo", media_resolution="ultra"))
        assert cfg.thinking_config is None
        assert cfg.media_resolution is None

    def test_system_context_and_max_tokens_still_set(self):
        cfg = _build_config("be terse", 1234, QueryHints())
        assert cfg.system_instruction == "be terse"
        assert cfg.max_output_tokens == 1234

    def test_automatic_function_calling_is_disabled(self):
        """No plugin passes tools, so AFC has nothing to call.

        Left unset, the SDK still routes generate_content through its
        AFC-capable path and logs "Direct use of automatic function calling
        (AFC) ... is not recommended" once per process - describing a loop that
        then runs a single iteration and returns. Disabling it skips that path
        and keeps the warning out of every run's output, which is what stops
        operators learning to skim past warnings that do matter.
        """
        from google.genai import _extra_utils

        for hints in (None, QueryHints(), QueryHints(thinking_level="low")):
            cfg = _build_config("sys", 4096, hints)
            assert cfg.automatic_function_calling.disable is True
            assert _extra_utils.should_disable_afc(cfg) is True, (
                "the SDK must agree, or the AFC path still runs"
            )

    def test_hints_reach_the_client_not_just_routing(self, dispatcher, clients):
        """Regression: the dispatcher routed on hints but dropped them."""
        hints = QueryHints(tier="light", thinking_level="low")
        dispatcher.query_text("p", max_tokens=100, hints=hints)
        assert clients["light"].calls[0]["hints"] is hints


# ---------------------------------------------------------------------------
# PDF context budget
# ---------------------------------------------------------------------------


class TestPdfContextGuard:
    """A PDF that cannot fit must be refused with an actionable message."""

    @staticmethod
    def _artifact(pages):
        return ArtifactRef(
            "a1", "pdf_report", "/nonexistent.pdf",
            metadata={"mime_type": "application/pdf", "pages": pages},
        )

    def _check(self, dispatcher, pages, resolution):
        return dispatcher._pdf_context_overflow(
            dispatcher.client_at("heavy"),
            self._artifact(pages),
            QueryHints(media_resolution=resolution),
        )

    def test_thousand_pages_fits_at_medium(self, dispatcher):
        assert self._check(dispatcher, 1000, "medium") is None

    def test_thousand_pages_fits_at_low(self, dispatcher):
        assert self._check(dispatcher, 1000, "low") is None

    def test_thousand_pages_refused_at_high(self, dispatcher):
        r = self._check(dispatcher, 1000, "high")
        assert r is not None and not r.ok
        assert r.fallback_reason == "pdf_exceeds_context_at_resolution"
        # The message must name the resolution that would work.
        assert "medium" in r.error

    def test_small_pdf_fits_at_high(self, dispatcher):
        assert self._check(dispatcher, 200, "high") is None

    def test_above_provider_page_limit_refused(self, dispatcher):
        r = self._check(dispatcher, 1200, "medium")
        assert r is not None and not r.ok
        assert r.fallback_reason == "pdf_exceeds_provider_page_limit"

    def test_above_provider_size_limit_refused(self, dispatcher):
        art = ArtifactRef(
            "a1", "pdf_report", "",
            metadata={
                "mime_type": "application/pdf",
                "pages": 40,
                "size_bytes": 200 * 1024 * 1024,
            },
        )
        r = dispatcher._pdf_context_overflow(
            dispatcher.client_at("heavy"), art, QueryHints(),
        )
        assert r is not None and not r.ok
        assert r.fallback_reason == "pdf_exceeds_provider_size_limit"

    # --- the limits must come from the provider that was routed to ---

    @staticmethod
    def _client_for(provider_id):
        """A heavy client that declares which provider it belongs to."""
        c = FakeClient("pro")
        c.provider_id = provider_id
        return c

    def _check_on(self, dispatcher, provider_id, pages, resolution="medium"):
        return dispatcher._pdf_context_overflow(
            self._client_for(provider_id),
            self._artifact(pages),
            QueryHints(media_resolution=resolution),
        )

    def test_150_pages_passes_on_gemini(self, dispatcher):
        """Gemini takes 1000 pages, so the operator's 150-page report is fine."""
        assert self._check_on(dispatcher, "gcp_gemini", 150) is None

    @staticmethod
    def _over_limit(provider: str) -> int:
        from framework.llm.providers import pdf_handling
        return pdf_handling(provider)["max_pages"] + 1

    def test_over_the_page_limit_refused_on_anthropic(self, dispatcher):
        """Regression: the guard read Gemini's 1000-page cap for every provider,
        so a PDF over Anthropic's limit passed here and failed at the vendor."""
        from framework.llm.providers import pdf_handling
        pages = self._over_limit("anthropic")
        assert pages < 1000, "must be a page count Gemini's cap would pass"
        r = self._check_on(dispatcher, "anthropic", pages)
        assert r is not None and not r.ok
        assert r.fallback_reason == "pdf_exceeds_provider_page_limit"
        assert f"{pdf_handling('anthropic')['max_pages']:,}" in r.error, (
            "must name the limit that was exceeded"
        )
        assert "anthropic" in r.error, "must name the provider that imposes it"

    def test_over_the_page_limit_refused_on_openai(self, dispatcher):
        r = self._check_on(dispatcher, "openai", self._over_limit("openai"))
        assert r is not None and not r.ok
        assert r.fallback_reason == "pdf_exceeds_provider_page_limit"

    def test_refusal_offers_the_two_ways_out(self, dispatcher):
        """Triage tool: a limit is acceptable, an unexplained one is not."""
        r = self._check_on(dispatcher, "anthropic", self._over_limit("anthropic"))
        assert "gcp_gemini" in r.error, "must point at the provider that can"
        assert "split" in r.error.lower(), "must offer splitting as the other way"

    def test_openai_cyber_inherits_openai_pdf_limits(self, dispatcher):
        """A provider id is not a vendor, but each reads its OWN manifest."""
        from framework.llm.providers import pdf_handling
        pages = pdf_handling("openai")["max_pages"] + 1
        r = self._check_on(dispatcher, "openai_cyber", pages)
        assert r is not None and not r.ok
        assert r.fallback_reason == "pdf_exceeds_provider_page_limit"

    def test_cyber_inherits_anthropic_pdf_limits(self, dispatcher):
        """The CVP workspace serves the same models, so the same page cap applies."""
        from framework.llm.providers import pdf_handling
        pages = pdf_handling("anthropic")["max_pages"] + 1
        r = self._check_on(dispatcher, "anthropic_cyber", pages)
        assert r is not None and not r.ok
        assert r.fallback_reason == "pdf_exceeds_provider_page_limit"

    def test_size_limit_read_from_the_selected_provider(self, dispatcher):
        """40 MB: inside Gemini's 50 MB, outside Anthropic's 24 MB."""
        art = ArtifactRef(
            "a1", "pdf_report", "",
            metadata={
                "mime_type": "application/pdf",
                "pages": 40,
                "size_bytes": 40 * 1024 * 1024,
            },
        )
        assert dispatcher._pdf_context_overflow(
            self._client_for("gcp_gemini"), art, QueryHints(),
        ) is None
        r = dispatcher._pdf_context_overflow(
            self._client_for("anthropic"), art, QueryHints(),
        )
        assert r is not None and not r.ok
        assert r.fallback_reason == "pdf_exceeds_provider_size_limit"
        from framework.llm.providers import pdf_handling
        assert f"{pdf_handling('anthropic')['max_size_mb']} MB" in r.error

    def test_page_cost_uses_the_selected_provider_rate(self, dispatcher):
        """Anthropic bills ~2400 tokens/page (measured) against Gemini's 560.

        Costing an Anthropic call at Gemini's rate understates it by ~4x,
        which is the same class of error as reading the wrong page cap.
        """
        from framework.llm.providers import tokens_per_pdf_page
        assert tokens_per_pdf_page("medium", "gcp_gemini") == 560
        assert tokens_per_pdf_page("medium", "anthropic") > 4 * 560

    def test_unknown_provider_client_still_defaults(self, dispatcher):
        """A fake declaring no provider_id must not crash the guard."""
        assert dispatcher._pdf_context_overflow(
            FakeClient("pro"), self._artifact(150), QueryHints(),
        ) is None

    def test_page_count_comes_from_metadata_when_present(self):
        """A GCS-resolved artifact has no local file to read."""
        art = ArtifactRef(
            "a1", "pdf_report", "/nonexistent.pdf",
            storage_uri="gs://bucket/report.pdf",
            metadata={"mime_type": "application/pdf", "pages": 42},
        )
        assert LLMDispatcher._pdf_page_count(art) == 42

    def test_page_count_unknown_for_unsizable_artifact(self):
        art = ArtifactRef(
            "a1", "pdf_report", "",
            storage_uri="gs://bucket/report.pdf",
            metadata={"mime_type": "application/pdf"},
        )
        assert LLMDispatcher._pdf_page_count(art) is None

    def test_context_limit_follows_the_model_that_actually_runs(self, clients):
        """An override can point a tier at a model with a smaller window.

        _clamp_tokens is keyed by model id for this reason; the context guard
        must agree, or a PDF is waved through against a budget the running
        model does not have.
        """
        specs = {
            "light": TierSpec("light", "flash", "K_LIGHT", 65536, 1_048_576,
                              "low", ("text", "native_pdf")),
            "heavy": TierSpec("heavy", "pro", "K_HEAVY", 65536, 128_000,
                              "high", ("text", "native_pdf")),
        }
        # The heavy client runs light's model, so it gets light's window.
        clients["heavy"] = FakeClient("flash")
        d = LLMDispatcher(clients=clients, tier_specs=specs)
        art = ArtifactRef(
            "a1", "pdf_report", "",
            metadata={"mime_type": "application/pdf", "pages": 500},
        )
        assert d._pdf_context_overflow(
            clients["heavy"], art, QueryHints(media_resolution="medium"),
        ) is None
        # A client genuinely on the small-window model is refused.
        refused = d._pdf_context_overflow(
            FakeClient("pro"), art, QueryHints(media_resolution="medium"),
        )
        assert refused is not None and not refused.ok
        assert "128,000" in (refused.error or "")

    def test_unknown_page_count_defers_to_provider(self, dispatcher):
        art = ArtifactRef(
            "a1", "pdf_report", "",
            metadata={"mime_type": "application/pdf"},
        )
        result = dispatcher._pdf_context_overflow(
            dispatcher.client_at("heavy"), art, QueryHints(media_resolution="high"),
        )
        assert result is None


class TestPdfPageCost:
    """Per-page cost is set by media_resolution under Gemini 3.x, not a constant."""

    def test_cost_rises_with_resolution(self):
        assert tokens_per_pdf_page("low") == 280
        assert tokens_per_pdf_page("medium") == 560
        assert tokens_per_pdf_page("high") == 1120

    def test_default_is_medium(self):
        assert default_media_resolution() == "medium"
        assert tokens_per_pdf_page() == tokens_per_pdf_page("medium")

    def test_unknown_resolution_falls_back_to_default(self):
        assert tokens_per_pdf_page("nonsense") == 560


# ---------------------------------------------------------------------------
# Retired model fallback
# ---------------------------------------------------------------------------


class TestRetiredModelFallback:
    """A pinned Preview model can start returning NOT_FOUND without warning."""

    def test_detects_model_not_found(self):
        for err in (
            "404 NOT_FOUND",
            "models/gemini-3.1-pro-preview is not found for API version v1beta",
            "publisher model was not found",
        ):
            assert LLMDispatcher._is_model_not_found(err), err

    def test_does_not_confuse_quota_with_not_found(self):
        assert not LLMDispatcher._is_model_not_found("429 RESOURCE_EXHAUSTED quota")

    def test_a_404_outside_status_position_is_not_a_retired_model(self):
        """A false positive rewrites the tier's model for the whole session."""
        for err in (
            "400 INVALID_ARGUMENT: request id req-404abc rejected",
            "400 INVALID_ARGUMENT: byte offset 40412 invalid",
            "500 INTERNAL: upstream said 4045 bytes",
        ):
            assert not LLMDispatcher._is_model_not_found(err), err

    def test_no_fallback_when_tier_declares_none(self, clients):
        d = LLMDispatcher(clients=clients, tier_specs=_specs())
        # light declares no fallback_model_id
        failed = LLMResponse(ok=False, error="404 NOT_FOUND")
        assert d._retry_on_retired_model(clients["light"], failed) is None

    def test_non_not_found_errors_do_not_substitute(self, clients):
        d = LLMDispatcher(clients=clients, tier_specs=_specs())
        failed = LLMResponse(ok=False, error="500 INTERNAL")
        assert d._retry_on_retired_model(clients["heavy"], failed) is None

    def test_a_classified_error_kind_is_preferred_over_the_text(self, clients):
        """A client that classified its own failure decides the routing.

        The error text here says nothing about a retired model; error_kind
        does. Routing on the enum is what keeps the next provider's exception
        vocabulary out of the dispatcher.
        """
        d = LLMDispatcher(clients=clients, tier_specs=_specs())
        failed = LLMResponse(
            ok=False, error="the provider said something else entirely",
            error_kind="model_not_found",
        )
        substitute = d._retry_on_retired_model(clients["heavy"], failed)
        assert substitute is not None
        assert substitute.model_id == "flash"

    def test_an_unclassified_failure_still_falls_back_to_the_text(self, clients):
        """error_kind is additive: a client that sets none keeps working."""
        d = LLMDispatcher(clients=clients, tier_specs=_specs())
        failed = LLMResponse(ok=False, error="404 NOT_FOUND")
        assert d._retry_on_retired_model(clients["heavy"], failed) is not None

    def test_multimodal_retries_on_a_retired_model(self, clients, monkeypatch):
        clients["heavy"]._fail_with = "404 NOT_FOUND"
        d = LLMDispatcher(clients=clients, tier_specs=_specs())
        substitute = FakeClient("flash")
        monkeypatch.setattr(d, "_retry_on_retired_model", lambda c, e: substitute)

        result = d.query_multimodal(
            "p", b"data", "png", hints=QueryHints(tier="heavy"),
        )
        assert result.ok
        assert substitute.calls[0]["kind"] == "multimodal"

    def test_document_query_retries_on_a_retired_model(self, clients):
        """The document path defaults to the Preview model, so it needs this most.

        No monkeypatching: the whole path runs, from the heavy client's 404
        through with_model() to the substitute serving the retry. The
        substitute a FakeClient returns carries no failure, so a second
        attempt that reaches it succeeds.
        """
        clients["heavy"]._fail_with = "404 NOT_FOUND"
        d = LLMDispatcher(clients=clients, tier_specs=_specs())
        art = ArtifactRef(
            "a1", "pdf_report", "", metadata={"mime_type": "application/pdf"},
        )
        result = d.query_with_document("p", art)

        assert result.ok
        assert clients["heavy"].calls[0]["kind"] == "document"
        # The tier was rebound to the fallback model for the rest of the session.
        assert d.client_at("heavy").model_id == "flash"

    def test_the_substitute_carries_the_spend_forward(self, clients):
        """total_tokens_used sums over the live clients, so a substitute that
        started at zero would undercount the session."""
        clients["heavy"]._fail_with = "404 NOT_FOUND"
        clients["heavy"].total_tokens_used = 1234
        d = LLMDispatcher(clients=clients, tier_specs=_specs())
        d.query_text("p", hints=QueryHints(tier="heavy"))

        assert d.client_at("heavy").total_tokens_used == 1234


# ---------------------------------------------------------------------------
# Native document capability
# ---------------------------------------------------------------------------


class TestNativeDocumentCapability:
    """The provider manifest decides, not a hardcoded MIME list."""

    @staticmethod
    def _specs_where_only_heavy_is_native():
        return {
            "light": TierSpec("light", "flash", "K_LIGHT", 65536, 1_048_576,
                              "low", ("text",)),
            "heavy": TierSpec("heavy", "pro", "K_HEAVY", 65536, 1_048_576,
                              "high", ("text", "native_pdf")),
        }

    def test_capability_follows_the_manifest(self, clients):
        d = LLMDispatcher(
            clients=clients, tier_specs=self._specs_where_only_heavy_is_native(),
        )
        assert d._model_supports_native_doc(clients["heavy"], "application/pdf")
        assert not d._model_supports_native_doc(clients["light"], "application/pdf")

    def test_supported_when_any_connected_tier_declares_it(self, clients):
        d = LLMDispatcher(
            clients=clients, tier_specs=self._specs_where_only_heavy_is_native(),
        )
        assert d.supports_native_document("application/pdf")

    def test_unsupported_when_no_tier_declares_it(self, clients):
        specs = {
            "light": TierSpec("light", "flash", "K_LIGHT", 65536, 1_048_576,
                              "low", ("text",)),
            "heavy": TierSpec("heavy", "pro", "K_HEAVY", 65536, 1_048_576,
                              "high", ("text",)),
        }
        d = LLMDispatcher(clients=clients, tier_specs=specs)
        assert not d.supports_native_document("application/pdf")

    def test_unknown_mime_type_is_never_native(self, dispatcher):
        assert not dispatcher.supports_native_document("application/zip")


class TestTransientErrorClassification:
    """A gateway timeout is the failure long generations actually hit.

    The marker list originally carried only the camelCase "DeadlineExceeded",
    which Google never emits, so 503 and 429 retried while 504 was fatal.
    """

    def _retriable(self, message: str) -> bool:
        return GeminiClient._is_retriable(Exception(message))

    def test_gateway_timeout_retries(self):
        assert self._retriable(
            "504 DEADLINE_EXCEEDED. {'error': {'code': 504, 'message': "
            "'Deadline expired before operation could complete.', "
            "'status': 'DEADLINE_EXCEEDED'}}"
        )

    def test_status_code_alone_retries(self):
        assert self._retriable("504 Gateway Timeout")

    def test_screaming_snake_form_retries(self):
        assert self._retriable("DEADLINE_EXCEEDED")

    def test_camel_case_form_still_retries(self):
        assert self._retriable("DeadlineExceeded")

    def test_other_transient_errors_unchanged(self):
        for message in ("503 UNAVAILABLE", "429 RESOURCE_EXHAUSTED",
                        "Read timed out", "Timeout"):
            assert self._retriable(message), message

    def test_permanent_errors_do_not_retry(self):
        for message in ("400 INVALID_ARGUMENT", "403 PERMISSION_DENIED",
                        "404 NOT_FOUND"):
            assert not self._retriable(message), message

    def test_free_tier_quota_never_retries(self):
        """Quota will not recover inside the backoff window."""
        assert not self._retriable(
            "429 RESOURCE_EXHAUSTED free_tier quota exceeded"
        )
