"""
Tests for the 'alert' command (First Moves capture mode).

The web TTY (ttyd over cmd.Cmd) reads one line per command, so a pasted
multi-line alert would otherwise run as forty "Unknown command" lines. Capture
mode must swallow every pasted line as data until the terminator.
"""

import io
import json
from pathlib import Path

import pytest

from framework.cli.shell import EventMillShell
from framework.session.models import Pillar

EXAMPLE = (
    Path(__file__).resolve().parents[2]
    / "plugins"
    / "incident_response"
    / "first_moves"
    / "examples"
    / "isp_portal_alert.json"
)


@pytest.fixture
def shell(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> EventMillShell:
    monkeypatch.delenv("K_SERVICE", raising=False)
    monkeypatch.delenv("EVENTMILL_FIRST_MOVES_PACK", raising=False)
    sh = EventMillShell(workspace_path=tmp_path)
    sh.session_manager.new_session("test")
    sh.session_manager.set_pillar(Pillar.INCIDENT_RESPONSE)
    sh.llm_client = None
    return sh


def _paste(shell: EventMillShell, text: str) -> None:
    shell.use_rawinput = False
    shell.stdin = io.StringIO(text)


def _spy_run(shell: EventMillShell, monkeypatch) -> list[dict]:
    calls: list[dict] = []
    real = shell.do_run

    def spy(arg: str) -> None:
        name, _, raw = arg.partition(" ")
        calls.append({"tool": name, "payload": json.loads(raw)})
        real(arg)

    monkeypatch.setattr(shell, "do_run", spy)
    return calls


def _forbid_default(shell: EventMillShell, monkeypatch) -> list[str]:
    hits: list[str] = []
    monkeypatch.setattr(shell, "default", lambda line: hits.append(line))
    return hits


class TestPillar:
    def test_incident_response_is_a_pillar(self):
        assert Pillar.is_valid("incident_response")

    def test_tool_is_loaded_in_its_pillar(self, shell):
        names = [
            p.tool_name for p in shell.plugin_loader.get_by_pillar("incident_response")
        ]
        assert "first_moves" in names


class TestCaptureMode:
    def test_forty_line_paste_is_one_alert(self, shell, monkeypatch, capsys):
        body = EXAMPLE.read_text(encoding="utf-8")
        padded = (
            body
            + "\n"
            + "\n".join(f'"pad_{i}": "x",' for i in range(40 - body.count("\n")))
        )
        _paste(shell, padded + "\n.\n")
        runs = _spy_run(shell, monkeypatch)
        stray = _forbid_default(shell, monkeypatch)

        shell.onecmd("alert")

        out = capsys.readouterr().out
        assert stray == []
        assert len(runs) == 1 and runs[0]["tool"] == "first_moves"
        sent = runs[0]["payload"]["alert_text"]
        assert sent.count("\n") + 1 == padded.count("\n") + 1
        assert "Captured" in out
        assert "CONTAIN NOW" in out
        assert "portal-web-01" in out

    def test_ctrl_d_ends_capture(self, shell, monkeypatch, capsys):
        _paste(
            shell,
            "Suspicious shell execution on portal-web-01\nphp-fpm spawned /bin/sh\n",
        )
        runs = _spy_run(shell, monkeypatch)
        shell.onecmd("alert")
        assert runs and "php-fpm" in runs[0]["payload"]["alert_text"]

    def test_lines_after_terminator_stay_commands(self, shell, monkeypatch):
        _paste(shell, "an alert line\n.\nhelp\n")
        runs = _spy_run(shell, monkeypatch)
        shell.onecmd("alert")
        assert runs[0]["payload"]["alert_text"] == "an alert line"
        assert shell.stdin.readline() == "help\n"

    def test_empty_capture_sends_nothing(self, shell, monkeypatch, capsys):
        _paste(shell, ".\n")
        runs = _spy_run(shell, monkeypatch)
        shell.onecmd("alert")
        assert runs == []
        assert "Nothing captured" in capsys.readouterr().out

    def test_single_shell_command_is_not_an_alert(self, shell, monkeypatch, capsys):
        _paste(shell, "help\n.\n")
        runs = _spy_run(shell, monkeypatch)
        shell.onecmd("alert")
        assert runs == []
        assert "looks like the shell command" in capsys.readouterr().out

    def test_oversize_paste_is_capped(self, shell, monkeypatch, capsys):
        big = "\n".join("A" * 1000 for _ in range(80))
        _paste(shell, big + "\n.\n")
        runs = _spy_run(shell, monkeypatch)
        shell.onecmd("alert --no-llm")
        assert len(runs[0]["payload"]["alert_text"]) <= EventMillShell.ALERT_MAX_CHARS
        assert "rest is ignored" in capsys.readouterr().out


class TestOtherForms:
    def test_one_liner(self, shell, monkeypatch, capsys):
        runs = _spy_run(shell, monkeypatch)
        shell.onecmd("alert password spray against Exchange Online, 412 failures")
        assert runs[0]["payload"]["alert_text"].startswith("password spray")
        assert "CHECK FIRST" in capsys.readouterr().out

    def test_file(self, shell, monkeypatch, capsys):
        runs = _spy_run(shell, monkeypatch)
        shell.onecmd(f"alert --file {EXAMPLE}")
        assert runs[0]["payload"]["alert_file"] == str(EXAMPLE)
        assert "CONTAIN NOW" in capsys.readouterr().out

    def test_file_from_loaded_artifact_id(self, shell, monkeypatch, tmp_path):
        path = tmp_path / "my_alert.txt"
        path.write_text("php-fpm spawned /bin/sh on portal-web-01", encoding="utf-8")
        art = shell.session_manager.register_artifact(
            artifact_type="text", file_path=str(path), source_tool=None
        )
        runs = _spy_run(shell, monkeypatch)
        shell.onecmd(f"alert --file {art.artifact_id}")
        assert runs[0]["payload"]["alert_file"] == str(path)

    def test_missing_file(self, shell, monkeypatch, capsys):
        runs = _spy_run(shell, monkeypatch)
        shell.onecmd("alert --file nope.json")
        assert runs == []
        assert "Cannot find" in capsys.readouterr().out

    def test_note_and_no_llm(self, shell, monkeypatch):
        runs = _spy_run(shell, monkeypatch)
        shell.onecmd(
            f'alert --no-llm --note "portal already isolated" --file {EXAMPLE}'
        )
        payload = runs[0]["payload"]
        assert payload["use_llm"] is False
        assert payload["analyst_note"] == "portal already isolated"
        assert payload["alert_file"] == str(EXAMPLE)
