"""
One vendor reached under several provider ids.

Adopting a lab's specialist model alongside its general one broke an identity
the rest of the system had been able to assume: that a provider id names a
vendor. Two provider ids now reach OpenAI through one client class, so what
used to be a class attribute has to be per instance, and "how many vendors
agree" stops being answerable from provider ids alone.

These are the guards on that. Nothing here makes a network call — connect()
builds an SDK handle without touching the wire, and the dispatcher is exercised
against a fake.
"""

from pathlib import Path

import pytest

from framework.cli.shell import EventMillShell
from framework.llm import factory
from framework.llm.dispatcher import LLMDispatcher
from framework.llm.providers import load_provider_manifest, load_tier_specs, vendor_of
from framework.plugins.protocol import LLMResponse

# One vendor under several provider ids. This reaches the same models as
# "openai" on a different key, so it binds and is attributed independently,
# but it is the same lab.
OPENAI_CYBER_PROVIDERS = ("openai_cyber",)

OPENAI_BACKED = ("openai",) + OPENAI_CYBER_PROVIDERS

EXPECTED_VENDORS = {
    "gcp_gemini": "google",
    "anthropic": "anthropic",
    "openai": "openai",
    "openai_cyber": "openai",
    "anthropic_cyber": "anthropic",
}

CYBER_PROVIDERS = ("anthropic_cyber",)


@pytest.fixture(autouse=True)
def clean_llm_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """Strip every LLM env var so a developer's .env cannot change an outcome."""
    for name in (
        "EVENTMILL_LLM_PROVIDERS",
        "EVENTMILL_MODEL_LIGHT", "EVENTMILL_MODEL_HEAVY",
        "EVENTMILL_MAX_OUTPUT_LIGHT", "EVENTMILL_MAX_OUTPUT_HEAVY",
        "GEMINI_API_KEY", "GEMINI_FLASH_API_KEY", "GEMINI_PRO_API_KEY",
        "ANTHROPIC_API_KEY", "OPENAI_API_KEY", "OPENAI_CYBER_API_KEY",
        "ANTHROPIC_CYBER_API_KEY",
    ):
        monkeypatch.delenv(name, raising=False)
    for provider_id in EXPECTED_VENDORS:
        token = provider_id.upper()
        for tier in ("LIGHT", "HEAVY"):
            monkeypatch.delenv(f"EVENTMILL_MODEL_{token}_{tier}", raising=False)
            monkeypatch.delenv(f"EVENTMILL_MAX_OUTPUT_{token}_{tier}", raising=False)
    load_provider_manifest.cache_clear()


# ---------------------------------------------------------------------------
# Manifests
# ---------------------------------------------------------------------------


class TestOpenAICyberIsAnOrdinaryProvider:
    """Nothing about these is a special case. That is the design."""

    @pytest.mark.parametrize("provider_id", OPENAI_CYBER_PROVIDERS)
    def test_it_names_models_a_blue_approval_reaches(
        self, provider_id: str,
    ) -> None:
        # OpenAI's Daybreak guide, read 2026-12-29. GPT-6.1 and later need Red
        # approval, so matching 'openai' would lock out a Blue project.
        blue = {
            "gpt-5.6-luna", "gpt-5.6-terra", "gpt-5.6-sol",
            "gpt-6-luna", "gpt-6-sol",
        }
        own = load_tier_specs(provider_id)
        assert {s.model_id for s in own.values()} <= blue

    def test_the_old_provider_id_is_refused(
        self, monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setenv("EVENTMILL_LLM_PROVIDERS", "openai_daybreak_blue")
        with pytest.raises(factory.UnknownProviderError):
            factory.configured_providers()

    def test_it_reads_a_key_that_is_not_the_standard_one(self) -> None:
        for provider_id in OPENAI_CYBER_PROVIDERS:
            assert factory.key_env_vars(provider_id) == ("OPENAI_CYBER_API_KEY",)
        assert factory.key_env_vars("openai") == ("OPENAI_API_KEY",)


class TestDaybreakAccessIsRequested:
    """OpenAI grants cyber access per request, not by key alone."""

    @staticmethod
    def _sent(provider_id: str, document: bool) -> dict:
        from types import SimpleNamespace

        from framework.llm.backends.base import DocumentPart
        from framework.llm.clients.openai import OpenAIClient

        sent: dict = {}

        def create(**kw: object) -> SimpleNamespace:
            sent.update(kw)
            return SimpleNamespace(status="completed", output_text="ok")

        client = OpenAIClient(model_id="m", tier="heavy", provider_id=provider_id)
        client._connected = True
        client._sdk_client = SimpleNamespace(
            responses=SimpleNamespace(create=create)
        )
        if document:
            doc = DocumentPart(mime_type="application/pdf", inline_bytes=b"%PDF")
            result = client.query_with_document("p", doc)
        else:
            result = client.query_text("p")
        assert result.ok, result.error
        return sent

    @pytest.mark.parametrize("document", [False, True])
    def test_only_the_cyber_provider_asks_for_it(self, document: bool) -> None:
        cyber = self._sent("openai_cyber", document)
        assert cyber["extra_body"] == {
            "access_programs": {"cyber": "daybreak_blue"}
        }
        standard = self._sent("openai", document)
        assert "extra_body" not in standard
        assert cyber["store"] is False and standard["store"] is False


class TestCyberIsAnOrdinaryProvider:
    """The CVP workspace provider: same models as 'anthropic', its own key."""

    @pytest.mark.parametrize("provider_id", CYBER_PROVIDERS)
    def test_both_tiers_are_declared_on_the_standard_models(
        self, provider_id: str,
    ) -> None:
        specs = load_tier_specs(provider_id)
        standard = load_tier_specs("anthropic")
        assert set(specs) == {"light", "heavy"}
        assert {s.model_id for s in specs.values()} == {
            s.model_id for s in standard.values()
        }

    @pytest.mark.parametrize("provider_id", CYBER_PROVIDERS)
    def test_heavy_falls_back_only_within_this_key(self, provider_id: str) -> None:
        # Sonnet on the same workspace key is the only same-provider fallback.
        # Nothing may name 'anthropic' here: that is another credential, and a
        # silent switch to it would bill and log somewhere nobody chose.
        specs = load_tier_specs(provider_id)
        assert specs["light"].fallback_model_id == ""
        assert specs["heavy"].fallback_model_id == "claude-sonnet-5-6"

    def test_it_reads_a_key_that_is_not_the_standard_one(self) -> None:
        for provider_id in CYBER_PROVIDERS:
            assert factory.key_env_vars(provider_id) == ("ANTHROPIC_CYBER_API_KEY",)
        assert factory.key_env_vars("anthropic") == ("ANTHROPIC_API_KEY",)

    def test_the_standard_key_never_reaches_the_cyber_provider(
        self, monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-standard")
        for provider_id in CYBER_PROVIDERS:
            clients, failures = factory.build_clients(provider_id, connect=False)
            assert clients == {}
            assert failures
            assert all("ANTHROPIC_CYBER_API_KEY" in f for f in failures)

    def test_the_cyber_key_never_reaches_the_standard_provider(
        self, monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        # The reverse direction: the workspace key must not quietly serve the
        # standard provider, which would apply the adjustment to traffic that
        # was never routed to it.
        monkeypatch.setenv("ANTHROPIC_CYBER_API_KEY", "sk-ant-cyber")
        clients, failures = factory.build_clients("anthropic", connect=False)
        assert clients == {}
        assert failures
        assert all("ANTHROPIC_API_KEY" in f for f in failures)

    def test_a_missing_cyber_key_leaves_every_other_provider_available(
        self, monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setenv("GEMINI_FLASH_API_KEY", "k-flash")
        monkeypatch.setenv("GEMINI_PRO_API_KEY", "k-pro")
        monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant")
        monkeypatch.setenv("OPENAI_API_KEY", "sk-standard")
        monkeypatch.setenv("ANTHROPIC_CYBER_API_KEY", factory.PLACEHOLDER)
        available = set(factory.available_providers())
        assert available == {"gcp_gemini", "anthropic", "openai"}
        assert not available & set(CYBER_PROVIDERS)

    @pytest.mark.parametrize("provider_id", CYBER_PROVIDERS)
    def test_the_client_stamps_its_own_provider_id(self, provider_id: str) -> None:
        # The class is shared with 'anthropic'; the id must come from the
        # instance, and must survive with_model, or attribution drifts.
        from framework.llm.clients.anthropic import AnthropicClient

        client = AnthropicClient(
            model_id="claude-opus-5-6", tier="heavy",
            api_key_env_var="ANTHROPIC_CYBER_API_KEY", provider_id=provider_id,
        )
        assert client.provider_id == provider_id
        assert client.with_model("claude-sonnet-5-6").provider_id == provider_id


# ---------------------------------------------------------------------------
# Vendor is a separate question from provider
# ---------------------------------------------------------------------------


class TestVendorIsNotProviderId:
    @pytest.mark.parametrize(
        "provider_id,vendor", sorted(EXPECTED_VENDORS.items()),
    )
    def test_every_provider_declares_its_vendor(
        self, provider_id: str, vendor: str,
    ) -> None:
        assert vendor_of(provider_id) == vendor

    def test_two_provider_ids_resolve_to_one_vendor(self) -> None:
        # The whole reason the field exists.
        assert {vendor_of(p) for p in OPENAI_BACKED} == {"openai"}

    def test_a_colour_is_not_its_own_vendor(self) -> None:
        for provider_id in OPENAI_CYBER_PROVIDERS:
            assert vendor_of(provider_id) != provider_id

    def test_an_unreadable_manifest_falls_back_to_the_provider_id(self) -> None:
        # A provider whose manifest cannot be read must not silently join
        # another vendor's bloc, so it is its own vendor until told otherwise.
        assert vendor_of("no_such_provider") == "no_such_provider"


# ---------------------------------------------------------------------------
# Client identity
# ---------------------------------------------------------------------------


class TestIdentityIsPerInstance:
    """The failure this guards: one class, one class-level provider_id.

    Both OpenAI-backed providers are served by OpenAIClient. While
    identity lived on the class, every one of them reported "openai" — so
    responses were misattributed, and every manifest lookup the client made
    read openai.json no matter which model it was really talking to.
    """

    def test_a_client_answers_as_the_provider_it_was_built_for(self) -> None:
        from framework.llm.clients.openai import OpenAIClient

        cyber = OpenAIClient(
            model_id="gpt-5.6-sol", tier="heavy",
            api_key_env_var="OPENAI_CYBER_API_KEY",
            provider_id="openai_cyber",
        )
        assert cyber.provider_id == "openai_cyber"
        assert OpenAIClient(model_id="gpt-5.6-sol", tier="heavy").provider_id == (
            "openai"
        )

    def test_a_substitute_keeps_the_identity(self) -> None:
        # with_model is the retired-model retry path. A substitute that shed
        # its identity would put a provider in the record that never served
        # the call.
        from framework.llm.clients.openai import OpenAIClient

        cyber = OpenAIClient(
            model_id="gpt-5.6-sol", tier="heavy",
            provider_id="openai_cyber",
        )
        assert cyber.with_model("gpt-5.6-terra").provider_id == (
            "openai_cyber"
        )

    def test_manifest_lookup_reads_the_instance_provider(self) -> None:
        # Only one of the two files declares access_programs, so reading the
        # wrong one would hide the difference.
        from framework.llm.clients.openai import OpenAIClient

        cyber = OpenAIClient(
            model_id="gpt-5.6-sol", tier="heavy", provider_id="openai_cyber",
        )
        std = OpenAIClient(model_id="gpt-5.6-sol", tier="heavy")
        assert cyber._access_programs() == {"cyber": "daybreak_blue"}
        assert std._access_programs() is None

    def test_the_sdk_install_hint_names_an_extra_that_exists(self) -> None:
        # Derived from the provider id, this produced
        # eventmill[llm-openai_cyber] and eventmill[llm-gcp_gemini],
        # neither of which is a real extra.
        pyproject = Path("pyproject.toml").read_text(encoding="utf-8")
        for provider_id in OPENAI_BACKED:
            assert factory.sdk_install_target(provider_id) == "eventmill[llm-openai]"
        assert "llm-gcp_gemini" not in factory.sdk_install_target("gcp_gemini")
        for provider_id in factory.known_providers():
            target = factory.sdk_install_target(provider_id)
            if "[" in target:
                extra = target.split("[", 1)[1].rstrip("]")
                assert f"{extra} = [" in pyproject, (
                    f"{provider_id} points at an extra pyproject does not define"
                )


# ---------------------------------------------------------------------------
# Binding
# ---------------------------------------------------------------------------


class TestConcurrentBinding:
    def test_openai_backed_providers_bind_without_overwriting(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.delenv("K_SERVICE", raising=False)
        monkeypatch.setenv("OPENAI_API_KEY", "sk-standard")
        monkeypatch.setenv("OPENAI_CYBER_API_KEY", "sk-cyber")
        monkeypatch.setenv("EVENTMILL_LLM_PROVIDERS", " ".join(OPENAI_BACKED))
        shell = EventMillShell(workspace_path=tmp_path)
        shell.do_connect("")

        bound = shell.llm_client._clients
        assert set(bound) == {
            (provider_id, tier)
            for provider_id in OPENAI_BACKED for tier in ("light", "heavy")
        }
        # Four registrations, four distinct clients: none evicted another.
        assert len({id(c) for c in bound.values()}) == 4
        for (provider_id, _), client in bound.items():
            assert client.provider_id == provider_id, (
                f"{provider_id} bound a {client.provider_id} client"
            )
        assert {c.model_id for c in bound.values()} == {
            "gpt-6.2-sol", "gpt-6.3-astra",
            "gpt-5.6-terra", "gpt-5.6-sol",
        }

    def test_the_standard_key_never_reaches_the_cyber_provider(
        self, monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        # Separate entitlements. A fallback from one key to the other would
        # look like it worked while billing and logging somewhere else.
        monkeypatch.setenv("OPENAI_API_KEY", "sk-standard")
        for provider_id in OPENAI_CYBER_PROVIDERS:
            clients, failures = factory.build_clients(provider_id, connect=False)
            assert clients == {}
            assert failures
            assert all("OPENAI_CYBER_API_KEY" in f for f in failures)

    def test_a_missing_cyber_key_leaves_every_other_provider_available(
        self, monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        # The placeholder-seeded steady state: adopting a vendor must never be
        # a precondition for the vendors already in use.
        monkeypatch.setenv("GEMINI_FLASH_API_KEY", "k-flash")
        monkeypatch.setenv("GEMINI_PRO_API_KEY", "k-pro")
        monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant")
        monkeypatch.setenv("OPENAI_API_KEY", "sk-standard")
        monkeypatch.setenv("OPENAI_CYBER_API_KEY", factory.PLACEHOLDER)
        available = set(factory.available_providers())
        assert available == {"gcp_gemini", "anthropic", "openai"}
        assert not available & set(OPENAI_CYBER_PROVIDERS)


# ---------------------------------------------------------------------------
# Attribution
# ---------------------------------------------------------------------------


class _FakeOpenAICyberClient:
    """Minimal client that answers as the OpenAI cyber provider."""

    provider_id = "openai_cyber"
    model_id = "gpt-5.6-sol"
    connected = True
    total_tokens_used = 0

    def supports(self, capability: str) -> bool:
        return True

    def query_text(self, **kwargs: object) -> LLMResponse:
        return LLMResponse(ok=True, text="{}", model_used=self.model_id)


class TestResponseAttribution:
    def test_the_dispatcher_stamps_the_vendor(self) -> None:
        """Vendor is derived once, centrally, from the provider manifest.

        Asking every client to remember which lab it speaks for is how
        attribution drifts — which is the mistake the class-level provider_id
        had already made.
        """
        dispatcher = LLMDispatcher(
            {("openai_cyber", "heavy"): _FakeOpenAICyberClient()}
        )
        result = dispatcher.query_text(prompt="x", provider="openai_cyber")

        assert result.ok
        assert result.provider_id == "openai_cyber"
        assert result.vendor == "openai"

    def test_provider_and_vendor_answer_different_questions(self) -> None:
        # A reader counting how far a route's support extends needs the
        # vendor; a reader comparing two models needs the provider. Collapsing
        # them is what would let one lab's two models read as two independent
        # opinions.
        dispatcher = LLMDispatcher(
            {("openai_cyber", "heavy"): _FakeOpenAICyberClient()}
        )
        result = dispatcher.query_text(prompt="x", provider="openai_cyber")
        assert result.provider_id != result.vendor
