"""Tests for the per-turn test log ('testlog on').

Three layers: price lookup and cost arithmetic in the provider manifests, the
TurnLog recorder itself, and its two producers: the dispatcher, which reports
every model call, and the shell, which brackets each analyst turn and copies
its input and output.
"""

import io
import json
from pathlib import Path

import pytest

from framework.cli.shell import EventMillShell
from framework.llm.dispatcher import LLMDispatcher
from framework.llm.providers import (
    TierSpec,
    billed_output_tokens,
    estimate_cost_usd,
    price_for,
)
from framework.logging import turn_log as tl
from framework.plugins.protocol import LLMResponse
from framework.session.models import Pillar

EXAMPLES = (
    Path(__file__).resolve().parents[2]
    / "plugins/incident_response/first_moves/examples"
)


def _rows(path: Path) -> list[dict]:
    if not path.is_file():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


@pytest.fixture(autouse=True)
def _log_left_off():
    """A failing test must not leave the process-wide log on for the next."""
    yield
    tl.TURN_LOG.disable()


@pytest.fixture
def log(tmp_path, monkeypatch):
    """The process-wide TURN_LOG, pointed at a temp dir and switched off after."""
    tl.TURN_LOG.enable(tmp_path / "testlog")
    yield tl.TURN_LOG
    tl.TURN_LOG.disable()


# ---------------------------------------------------------------------------
# Prices and cost
# ---------------------------------------------------------------------------


class TestPricing:
    def test_every_foundation_tier_model_has_a_price(self):
        from framework.llm.providers import load_provider_manifest

        for provider in (
            "gcp_gemini", "anthropic", "openai", "anthropic_cyber", "openai_cyber",
        ):
            manifest = load_provider_manifest(provider)
            for tier in manifest["tiers"].values():
                assert price_for(provider, tier["model_id"]), (provider, tier)

    def test_unknown_model_has_no_price(self):
        assert price_for("openai", "gpt-unlisted") is None

    def test_introductory_rate_ends_on_its_date(self):
        intro = price_for("gcp_gemini", "gemini-3.8-flash", today="2026-12-31")
        after = price_for("gcp_gemini", "gemini-3.8-flash", today="2027-01-01")
        assert intro["input_per_mtok"] == 0.75
        assert after["input_per_mtok"] == 1.50
        assert after["output_per_mtok"] == 7.50

    def test_gemini_thinking_is_billed_as_output(self):
        # Gemini reports thoughts apart from candidates; total includes both.
        usage = {
            "prompt_tokens": 1000,
            "completion_tokens": 300,
            "thinking_tokens": 200,
            "total_tokens": 1500,
        }
        assert billed_output_tokens(usage) == 500

    def test_anthropic_and_openai_thinking_is_not_counted_twice(self):
        # Reasoning sits inside completion_tokens there.
        usage = {
            "prompt_tokens": 1000,
            "completion_tokens": 500,
            "thinking_tokens": 200,
            "total_tokens": 1500,
        }
        assert billed_output_tokens(usage) == 500

    def test_cost_arithmetic(self):
        price = {"input_per_mtok": 2.0, "output_per_mtok": 10.0}
        usage = {
            "prompt_tokens": 1_000_000,
            "completion_tokens": 100_000,
            "total_tokens": 1_100_000,
        }
        assert estimate_cost_usd(price, usage) == 3.0

    def test_no_usage_or_no_price_is_unknown_not_zero(self):
        assert estimate_cost_usd(None, {"prompt_tokens": 5}) is None
        assert (
            estimate_cost_usd({"input_per_mtok": 1, "output_per_mtok": 1}, None) is None
        )


# ---------------------------------------------------------------------------
# The recorder
# ---------------------------------------------------------------------------


class TestTurnLog:
    def test_off_by_default_writes_nothing(self, tmp_path):
        fresh = tl.TurnLog()
        fresh.directory = tmp_path
        assert fresh.begin("alert", "incident_response") is None
        fresh.record_call(model="m", cost_usd=0.1)
        assert fresh.end("out", keep=True) is None
        assert not list(tmp_path.iterdir())

    def test_one_request_id_joins_both_files(self, log):
        rid = log.begin("alert", "incident_response")
        log.add_input("alert", "Severity: High\nportal-web-01")
        log.set_tool("first_moves")
        log.record_call(
            provider_id="gcp_gemini",
            model="gemini-3.8-flash",
            input_tokens=3000,
            output_tokens=800,
            cost_usd=0.00525,
            elapsed_s=4.2,
            ok=True,
        )
        log.record_call(
            provider_id="gcp_gemini",
            model="gemini-3.8-flash",
            input_tokens=3500,
            output_tokens=600,
            cost_usd=0.0049,
            elapsed_s=3.1,
            ok=True,
        )
        summary = log.end("FIRST MOVES | CHECK NEXT", keep=True)

        costs, turns = log.paths()
        calls = [r for r in _rows(costs) if r["kind"] == "call"]
        totals = [r for r in _rows(costs) if r["kind"] == "turn"]
        io_rows = _rows(turns)
        assert [c["request_id"] for c in calls] == [rid, rid]
        assert [c["call_seq"] for c in calls] == [1, 2]
        assert calls[0]["tool"] == "first_moves"
        assert totals[0]["request_id"] == rid == io_rows[0]["request_id"]
        assert summary["input_tokens"] == 6500
        assert summary["output_tokens"] == 1400
        assert summary["cost_usd"] == pytest.approx(0.01015)
        assert summary["cost_complete"] is True
        assert summary["model_seconds"] == pytest.approx(7.3)
        assert io_rows[0]["inputs"][0]["text"].startswith("Severity: High")
        assert io_rows[0]["output"] == "FIRST MOVES | CHECK NEXT"
        assert io_rows[0]["model_calls"] == 2
        for row in calls + totals + io_rows:
            assert row["timestamp"]

    def test_unpriced_call_makes_the_total_partial(self, log):
        log.begin("ask", None)
        log.record_call(
            model="a", input_tokens=10, output_tokens=5, cost_usd=0.01, ok=True
        )
        log.record_call(
            model="b", input_tokens=10, output_tokens=5, cost_usd=None, ok=True
        )
        summary = log.end("", keep=True)
        assert summary["cost_usd"] == 0.01
        assert summary["cost_complete"] is False
        assert "(partial)" in tl.format_summary(summary)

    def test_housekeeping_turn_is_not_written(self, log):
        log.begin("help", None)
        assert log.end("lots of help text", keep=False) is None
        costs, turns = log.paths()
        assert _rows(costs) == [] and _rows(turns) == []

    def test_a_turn_with_a_model_call_is_always_written(self, log):
        log.begin("status", None)
        log.record_call(model="m", ok=True, cost_usd=0.0)
        assert log.end("", keep=False) is not None

    def test_call_outside_a_turn_still_gets_an_id(self, log):
        log.record_call(model="m", ok=True)
        row = _rows(log.paths()[0])[0]
        assert row["request_id"].startswith("t-")

    def test_huge_output_is_capped_and_marked(self, log, monkeypatch):
        monkeypatch.setattr(tl, "MAX_TEXT_CHARS", 10)
        log.begin("run", None)
        log.end("x" * 50, keep=True)
        row = _rows(log.paths()[1])[0]
        assert row["output"] == "x" * 10
        assert row["output_truncated"] is True

    def test_summary_line(self):
        line = tl.format_summary(
            {
                "request_id": "t-1",
                "model_calls": 1,
                "input_tokens": 3412,
                "output_tokens": 812,
                "cost_usd": 0.0056,
                "cost_complete": True,
                "model_seconds": 6.94,
                "elapsed_s": 7.41,
            }
        )
        assert line == (
            "[testlog t-1 · 1 model call · 3,412 in / 812 out tokens"
            " · ~$0.0056 · model 6.9s · turn 7.4s]"
        )


# ---------------------------------------------------------------------------
# The dispatcher reports every call
# ---------------------------------------------------------------------------


class UsageClient:
    """A provider client that answers with token usage, or fails once."""

    provider_id = "gcp_gemini"

    def __init__(self, model_id, tier, fail_kind=None):
        self.model_id = model_id
        self.tier = tier
        self.connected = True
        self.total_tokens_used = 0
        self._fail_kind = fail_kind

    def query_text(
        self,
        prompt,
        system_context=None,
        max_tokens=4096,
        grounding_data=None,
        hints=None,
    ):
        if self._fail_kind:
            return LLMResponse(
                ok=False,
                error="quota",
                error_kind=self._fail_kind,
                model_used=self.model_id,
            )
        return LLMResponse(
            ok=True,
            text="ok",
            model_used=self.model_id,
            finish_reason="STOP",
            token_usage={
                "prompt_tokens": 2000,
                "completion_tokens": 400,
                "thinking_tokens": 100,
                "total_tokens": 2500,
            },
        )


def _dispatcher(light, heavy):
    specs = {
        "light": TierSpec(
            "light", light.model_id, "K", 65536, 1_048_576, "low", ("text",)
        ),
        "heavy": TierSpec(
            "heavy",
            heavy.model_id,
            "K",
            65536,
            1_048_576,
            "high",
            ("text", "deep_reasoning"),
        ),
    }
    return LLMDispatcher(clients={"light": light, "heavy": heavy}, tier_specs=specs)


class TestDispatcherReports:
    def test_a_call_is_logged_with_tokens_cost_and_time(self, log):
        d = _dispatcher(
            UsageClient("gemini-3.8-flash", "light"),
            UsageClient("gemini-3.1-pro-preview", "heavy"),
        )
        log.begin("alert", "incident_response")
        result = d.query_text("hi", max_tokens=100)
        assert result.ok
        call = _rows(log.paths()[0])[0]
        assert call["provider_id"] == "gcp_gemini"
        assert call["model"] == "gemini-3.8-flash"
        assert call["tier"] == "light"
        assert call["input_tokens"] == 2000
        assert call["output_tokens"] == 500  # candidates + thoughts
        assert call["thinking_tokens"] == 100
        assert call["cost_usd"] == pytest.approx(
            estimate_cost_usd(
                price_for("gcp_gemini", "gemini-3.8-flash"),
                {"prompt_tokens": 2000, "completion_tokens": 400, "total_tokens": 2500},
            )
        )
        assert call["elapsed_s"] >= 0
        assert call["ok"] is True

    def test_a_tier_fallback_logs_both_calls(self, log, capsys):
        d = _dispatcher(
            UsageClient("gemini-3.8-flash", "light", fail_kind="quota"),
            UsageClient("gemini-3.1-pro-preview", "heavy"),
        )
        log.begin("alert", "incident_response")
        d.query_text("hi", max_tokens=100)
        calls = _rows(log.paths()[0])
        assert [c["model"] for c in calls] == [
            "gemini-3.8-flash",
            "gemini-3.1-pro-preview",
        ]
        assert calls[0]["ok"] is False and calls[0]["error_kind"] == "quota"
        assert calls[0]["usage_reported"] is False

    def test_log_off_records_nothing(self, tmp_path):
        tl.TURN_LOG.disable()
        d = _dispatcher(
            UsageClient("gemini-3.8-flash", "light"),
            UsageClient("gemini-3.1-pro-preview", "heavy"),
        )
        assert d.query_text("hi", max_tokens=100).ok
        assert not (tmp_path / "testlog").exists()


# ---------------------------------------------------------------------------
# The shell brackets turns
# ---------------------------------------------------------------------------


@pytest.fixture
def shell(tmp_path, monkeypatch):
    monkeypatch.delenv("K_SERVICE", raising=False)
    monkeypatch.delenv("EVENTMILL_FIRST_MOVES_PACK", raising=False)
    monkeypatch.delenv(tl.ENV_ENABLE, raising=False)
    sh = EventMillShell(workspace_path=tmp_path)
    sh.session_manager.new_session("test")
    sh.session_manager.set_pillar(Pillar.INCIDENT_RESPONSE)
    sh.llm_client = None
    return sh


def _turn(shell, line):
    """What cmdloop does with one line."""
    line = shell.precmd(line)
    stop = shell.onecmd(line)
    return shell.postcmd(stop, line)


def _paste(shell, text):
    shell.use_rawinput = False
    shell.stdin = io.StringIO(text)


class TestShellTurns:
    def test_testlog_on_then_an_alert_logs_input_and_card(
        self, shell, tmp_path, capsys, monkeypatch
    ):
        monkeypatch.setenv(tl.ENV_DIR, str(tmp_path / "tl"))
        _turn(shell, "testlog on")
        alert = (EXAMPLES / "waf_command_strings_alert.txt").read_text(encoding="utf-8")
        _paste(shell, alert + ".\n")
        _turn(shell, "alert --no-llm")
        out = capsys.readouterr().out
        tl.TURN_LOG.disable()

        costs, turns = tmp_path / "tl" / "costs.jsonl", tmp_path / "tl" / "turns.jsonl"
        io_rows = _rows(turns)
        totals = _rows(costs)
        assert len(io_rows) == 1, "the 'testlog on' turn itself is not logged"
        row = io_rows[0]
        assert row["command"] == "alert --no-llm"
        assert row["tool"] == "first_moves"
        assert row["pillar"] == "incident_response"
        assert row["inputs"][0]["label"] == "alert"
        assert row["inputs"][0]["text"].startswith("Severity: High")
        assert "FIRST MOVES" in row["output"]
        assert row["model_calls"] == 0
        assert totals[0]["kind"] == "turn"
        assert totals[0]["request_id"] == row["request_id"]
        assert f"[testlog {row['request_id']}" in out
        assert "no model call" in out
        assert (
            "[testlog" not in row["output"]
        ), "the summary line is not part of the output"

    def test_a_pasted_alert_is_a_turn(self, shell, tmp_path, capsys, monkeypatch):
        monkeypatch.setenv(tl.ENV_DIR, str(tmp_path / "tl"))
        _turn(shell, "testlog on")
        alert = (EXAMPLES / "edr_web_shell_alert.txt").read_text(encoding="utf-8")
        _turn(shell, alert)
        tl.TURN_LOG.disable()
        row = _rows(tmp_path / "tl" / "turns.jsonl")[0]
        assert row["command"] == "<paste>"
        assert row["inputs"][0]["text"] == alert.strip("\n").replace("\r", "")

    def test_result_logs_the_check_result(self, shell, tmp_path, monkeypatch):
        monkeypatch.setenv(tl.ENV_DIR, str(tmp_path / "tl"))
        _turn(shell, "testlog on")
        _turn(shell, "alert --no-llm php-fpm shell on portal-web-01")
        _turn(shell, "result --no-llm no child processes in 60 minutes")
        tl.TURN_LOG.disable()
        rows = _rows(tmp_path / "tl" / "turns.jsonl")
        assert [r["inputs"][-1]["label"] for r in rows] == ["alert", "check_result"]
        assert rows[1]["inputs"][-1]["text"] == "no child processes in 60 minutes"
        assert "Branch 2" in rows[1]["output"]

    def test_housekeeping_is_not_logged(self, shell, tmp_path, monkeypatch):
        monkeypatch.setenv(tl.ENV_DIR, str(tmp_path / "tl"))
        _turn(shell, "testlog on")
        _turn(shell, "help")
        _turn(shell, "status")
        tl.TURN_LOG.disable()
        assert _rows(tmp_path / "tl" / "turns.jsonl") == []

    def test_stdout_is_restored_after_each_turn(self, shell, tmp_path, monkeypatch):
        import sys

        monkeypatch.setenv(tl.ENV_DIR, str(tmp_path / "tl"))
        before = sys.stdout
        _turn(shell, "testlog on")
        _turn(shell, "alert --no-llm php-fpm shell on portal-web-01")
        tl.TURN_LOG.disable()
        assert sys.stdout is before

    def test_an_interrupted_turn_is_closed_by_the_next(
        self, shell, tmp_path, monkeypatch
    ):
        import sys

        monkeypatch.setenv(tl.ENV_DIR, str(tmp_path / "tl"))
        before = sys.stdout
        _turn(shell, "testlog on")
        shell.precmd("run first_moves")  # no postcmd: as after Ctrl-C
        _turn(shell, "help")
        tl.TURN_LOG.disable()
        assert sys.stdout is before
        assert len(_rows(tmp_path / "tl" / "turns.jsonl")) == 1

    def test_env_var_turns_it_on_at_start(self, tmp_path, monkeypatch):
        monkeypatch.delenv("K_SERVICE", raising=False)
        monkeypatch.setenv(tl.ENV_ENABLE, "1")
        monkeypatch.setenv(tl.ENV_DIR, str(tmp_path / "tl"))
        EventMillShell(workspace_path=tmp_path)
        try:
            assert tl.TURN_LOG.enabled
        finally:
            tl.TURN_LOG.disable()

    def test_status_totals(self, shell, tmp_path, capsys, monkeypatch):
        monkeypatch.setenv(tl.ENV_DIR, str(tmp_path / "tl"))
        _turn(shell, "testlog on")
        tl.TURN_LOG.begin("alert", "incident_response")
        tl.TURN_LOG.record_call(
            model="m", input_tokens=1000, output_tokens=200, cost_usd=0.002, ok=True
        )
        tl.TURN_LOG.end("", keep=True)
        capsys.readouterr()
        _turn(shell, "testlog status")
        out = capsys.readouterr().out
        tl.TURN_LOG.disable()
        assert "1 turn(s), 1 model call(s), 1,000 in / 200 out tokens, ~$0.0020" in out
