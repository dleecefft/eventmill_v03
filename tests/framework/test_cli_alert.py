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
        assert "FIRST MOVES" in out and "If the check does not clear it" in out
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
        assert "NO ASSESSMENT, ESCALATE" in capsys.readouterr().out

    def test_file(self, shell, monkeypatch, capsys):
        runs = _spy_run(shell, monkeypatch)
        shell.onecmd(f"alert --file {EXAMPLE}")
        assert runs[0]["payload"]["alert_file"] == str(EXAMPLE)
        assert "keyword routing, not proof" in capsys.readouterr().out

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

    def test_contained_flag(self, shell, monkeypatch, capsys):
        runs = _spy_run(shell, monkeypatch)
        shell.onecmd(
            "alert --contained portal-web-01,peer-app-01 --no-llm "
            "Command injection attempt on portal-web-01 from 198.51.100.23"
        )
        payload = runs[0]["payload"]
        assert payload["contained"] == ["portal-web-01", "peer-app-01"]
        assert payload["alert_text"].startswith("Command injection")
        assert "Keep portal-web-01, peer-app-01 contained" in capsys.readouterr().out


class TestResult:
    WAF = (
        Path(__file__).resolve().parents[2]
        / "plugins/incident_response/first_moves/examples"
    )

    def test_result_before_any_card_says_so(self, shell, monkeypatch, capsys):
        runs = _spy_run(shell, monkeypatch)
        shell.onecmd("result nothing found")
        assert runs == []
        assert "Paste an alert first" in capsys.readouterr().out

    def test_result_sends_prior_card_alert_and_check_result(
        self, shell, monkeypatch, capsys
    ):
        alert = (self.WAF / "waf_command_strings_alert.txt").read_text(encoding="utf-8")
        positive = (self.WAF / "check_result_positive.txt").read_text(encoding="utf-8")
        runs = _spy_run(shell, monkeypatch)
        _paste(shell, alert + ".\n")
        shell.onecmd("alert --no-llm")
        _paste(shell, positive + ".\n")
        shell.onecmd("result --no-llm")
        out = capsys.readouterr().out
        assert len(runs) == 2
        payload = runs[1]["payload"]
        assert payload["check_result"].startswith("DeviceProcessEvents")
        assert payload["prior_card"]["alert_summary"].startswith("Command injection")
        assert payload["alert_text"].startswith("Severity: High")
        assert "Paste the check result now" in out
        assert "Branch 2, after your check" in out

    def test_result_keeps_contained_from_the_alert(self, shell, monkeypatch):
        runs = _spy_run(shell, monkeypatch)
        shell.onecmd("alert --contained portal-web-01 --no-llm php-fpm shell on portal-web-01")
        shell.onecmd("result --no-llm no child processes in 60 minutes")
        assert runs[1]["payload"]["contained"] == ["portal-web-01"]
        assert runs[1]["payload"]["check_result"] == "no child processes in 60 minutes"

    def test_a_posture_lasts_for_the_case_until_changed(self, shell, monkeypatch, capsys):
        runs = _spy_run(shell, monkeypatch)
        shell.onecmd("alert --posture high_alert --no-llm php-fpm shell on portal-web-01")
        shell.onecmd("result --no-llm --from host nothing new")
        shell.onecmd("result --from host --posture normal --no-llm nothing new")
        assert [r["payload"]["posture"] for r in runs] == ["high_alert", "high_alert", "normal"]
        assert runs[1]["payload"]["check_result"] == "nothing new"
        assert "Posture: high alert" in capsys.readouterr().out

    @pytest.mark.parametrize(
        "line",
        [
            "result --no-llm --from host php-fpm ran sh",
            "result --from host --contained portal-web-01 --no-llm php-fpm ran sh",
        ],
    )
    def test_result_says_where_the_evidence_came_from(self, shell, monkeypatch, line):
        runs = _spy_run(shell, monkeypatch)
        shell.onecmd("alert --no-llm php-fpm shell on portal-web-01")
        shell.onecmd(line)
        assert runs[1]["payload"]["check_result_from"] == "host"
        assert runs[1]["payload"]["check_result"] == "php-fpm ran sh"

    def test_result_refuses_an_unknown_origin(self, shell, monkeypatch, capsys):
        runs = _spy_run(shell, monkeypatch)
        shell.onecmd("alert --no-llm php-fpm shell on portal-web-01")
        shell.onecmd("result --from moon x")
        assert len(runs) == 1
        assert "--from host" in capsys.readouterr().out

    def test_result_from_a_file_alert_resends_the_file(self, shell, monkeypatch):
        runs = _spy_run(shell, monkeypatch)
        shell.onecmd(f"alert --no-llm --file {EXAMPLE}")
        shell.onecmd("result --no-llm php-fpm ran 40 distinct commands")
        assert runs[1]["payload"]["alert_file"] == str(EXAMPLE)
        assert "alert_text" not in runs[1]["payload"]


# ---------------------------------------------------------------------------
# Paste at the prompt (the first web TTY test pasted without typing 'alert')
# ---------------------------------------------------------------------------

IIS_ALERT = [
    "Severity: High",
    "Alert: Possible IIS2Bleed exploitation attempt (CVE-2026-145705)",
    "Source: Perimeter WAF",
    "Time: 2026-12-14 02:17 UTC",
    "Detail: HTTP/2 GET /assets/logo.png with a two-part Range header to "
    "selfcare-iis-01 from 203.0.113.45. Action: allowed.",
]


class BurstStdin:
    """Lines arrive in bursts, like a terminal paste; waiting() is select()."""

    def __init__(self, *bursts: list[str]):
        self.bursts = [list(b) for b in bursts]

    def _drop_empty(self) -> None:
        while self.bursts and not self.bursts[0]:
            self.bursts.pop(0)

    def readline(self) -> str:
        self._drop_empty()
        if not self.bursts:
            return ""
        return self.bursts[0].pop(0) + "\n"

    def waiting(self) -> bool:
        return bool(self.bursts and self.bursts[0])


def _terminal(shell, monkeypatch, *bursts) -> BurstStdin:
    stdin = BurstStdin(*bursts)
    shell.use_rawinput = False
    shell.stdin = stdin
    monkeypatch.setattr(shell, "_stdin_has_data", lambda timeout: stdin.waiting())
    monkeypatch.setattr(shell, "_paste_detection_available", lambda: True)
    return stdin


def _drive(shell, stdin: BurstStdin) -> None:
    """What cmd.Cmd.cmdloop does with each line."""
    while True:
        line = stdin.readline()
        if not line:
            return
        shell.onecmd(shell.precmd(line.rstrip("\n")))


def _alert_runs(shell, monkeypatch) -> list[str]:
    texts: list[str] = []
    real = shell.do_run

    def spy(arg: str) -> None:
        name, _, raw = arg.partition(" ")
        if name == "first_moves" and raw.startswith("{"):
            texts.append(json.loads(raw)["alert_text"])
        real(arg)

    monkeypatch.setattr(shell, "do_run", spy)
    return texts


class TestPasteAtPrompt:
    def test_bare_paste_is_one_alert(self, shell, monkeypatch, capsys):
        stdin = _terminal(shell, monkeypatch, IIS_ALERT)
        texts = _alert_runs(shell, monkeypatch)
        hits = _forbid_default(shell, monkeypatch)
        _drive(shell, stdin)
        assert texts == ["\n".join(IIS_ALERT)]
        assert hits == []
        assert "Pasted 5 lines: read as one alert" in capsys.readouterr().out

    def test_run_first_moves_with_open_quote_then_paste(self, shell, monkeypatch):
        burst = ["run first_moves 'Severity: High"] + IIS_ALERT[1:]
        stdin = _terminal(shell, monkeypatch, burst)
        texts = _alert_runs(shell, monkeypatch)
        _drive(shell, stdin)
        assert texts == ["\n".join(IIS_ALERT)]

    def test_paste_whose_first_word_is_a_command_does_not_run_it(
        self, shell, monkeypatch
    ):
        loads: list[str] = []
        monkeypatch.setattr(shell, "do_load", lambda arg: loads.append(arg))
        stdin = _terminal(shell, monkeypatch, ["load: balancer vip-7 down", *IIS_ALERT])
        texts = _alert_runs(shell, monkeypatch)
        _drive(shell, stdin)
        assert loads == []
        assert len(texts) == 1 and texts[0].startswith("load: balancer")

    def test_paste_in_another_pillar_runs_nothing(self, shell, monkeypatch, capsys):
        shell.session_manager.set_pillar(Pillar.LOG_ANALYSIS)
        stdin = _terminal(shell, monkeypatch, IIS_ALERT)
        texts = _alert_runs(shell, monkeypatch)
        hits = _forbid_default(shell, monkeypatch)
        _drive(shell, stdin)
        assert texts == [] and hits == []
        out = capsys.readouterr().out
        assert "paste of 5 lines; none of it was run" in out
        assert "pillar incident_response" in out

    def test_readline_joined_paste_is_one_alert(self, shell, monkeypatch):
        texts = _alert_runs(shell, monkeypatch)
        shell.onecmd(shell.precmd("\n".join(IIS_ALERT)))
        assert texts == ["\n".join(IIS_ALERT)]

    def test_typed_command_still_runs(self, shell, monkeypatch):
        seen: list[str] = []
        monkeypatch.setattr(shell, "do_tools", lambda arg: seen.append(arg))
        stdin = _terminal(shell, monkeypatch, ["tools"])
        _drive(shell, stdin)
        assert seen == [""]


class TestEntryPoints:
    def test_run_first_moves_alone_opens_capture_that_ends_with_paste(
        self, shell, monkeypatch, capsys
    ):
        stdin = _terminal(shell, monkeypatch, ["run first_moves"], IIS_ALERT, ["tools"])
        seen: list[str] = []
        monkeypatch.setattr(shell, "do_tools", lambda arg: seen.append(arg))
        texts = _alert_runs(shell, monkeypatch)
        _drive(shell, stdin)
        assert texts == ["\n".join(IIS_ALERT)]
        assert seen == [""]  # no '.' needed: the next typed line is a command again
        assert "Input validation failed" not in capsys.readouterr().out

    def test_first_moves_is_an_alias(self, shell, monkeypatch):
        stdin = _terminal(shell, monkeypatch, ["first_moves"], IIS_ALERT)
        texts = _alert_runs(shell, monkeypatch)
        _drive(shell, stdin)
        assert texts == ["\n".join(IIS_ALERT)]

    def test_run_first_moves_with_one_line(self, shell, monkeypatch):
        texts = _alert_runs(shell, monkeypatch)
        shell.onecmd("run first_moves High severity: web shell on portal-web-01")
        assert texts == ["High severity: web shell on portal-web-01"]

    def test_one_line_alert_at_prompt(self, shell, monkeypatch, capsys):
        texts = _alert_runs(shell, monkeypatch)
        shell.onecmd("High severity webshell detected on portal-web-01")
        assert texts == ["High severity webshell detected on portal-web-01"]

    def test_short_unknown_word_gets_a_hint_not_a_model_call(
        self, shell, monkeypatch, capsys
    ):
        texts = _alert_runs(shell, monkeypatch)
        shell.onecmd("toolz")
        assert texts == []
        assert "paste it here" in capsys.readouterr().out

    def test_tools_listing_and_pillar_message_point_at_paste(self, shell, capsys):
        shell.onecmd("pillar incident_response")
        shell.onecmd("tools")
        out = capsys.readouterr().out
        assert "Paste an alert straight in" in out
        assert "type 'result'" in out
        assert "alert  (or just paste)" in out


SEQUENCE = EXAMPLE.parent / "sequences" / "web_app_to_database"


def _event(number: str) -> list[str]:
    path = next(SEQUENCE.glob(f"{number}_*"))
    return path.read_text(encoding="utf-8").strip().split("\n")


class TestCommandPastedWithItsAlert:
    @pytest.mark.parametrize("joined", [False, True])
    def test_the_note_is_not_part_of_the_alert(self, shell, monkeypatch, joined):
        runs = _spy_run(shell, monkeypatch)
        note = 'alert --no-llm --contained portal-web-01 --note "KNOWN: web shell"'
        bursts = [[note, *_event("05")]] if joined else [[note], _event("05")]
        _drive(shell, _terminal(shell, monkeypatch, *bursts))
        assert len(runs) == 1
        payload = runs[0]["payload"]
        assert payload["analyst_note"] == "KNOWN: web shell"
        assert payload["contained"] == ["portal-web-01"]
        assert payload["use_llm"] is False
        assert payload["alert_text"] == "\n".join(_event("05"))

    def test_a_wrapped_note_and_text_on_the_same_line(self, shell, monkeypatch):
        runs = _spy_run(shell, monkeypatch)
        first, *rest = _event("04")
        burst = ['alert --note "read security.php and ', f'db.php"   {first}', *rest]
        _drive(shell, _terminal(shell, monkeypatch, burst))
        assert runs[0]["payload"]["analyst_note"] == "read security.php and db.php"
        assert runs[0]["payload"]["alert_text"] == "\n".join(_event("04"))

    def test_options_after_the_note_and_curly_quotes(self, shell, monkeypatch):
        runs = _spy_run(shell, monkeypatch)
        shell.onecmd("alert --note \u201ca b\u201d --contained h1 --no-llm shell on h1")
        payload = runs[0]["payload"]
        assert (payload["analyst_note"], payload["contained"]) == ("a b", ["h1"])
        assert payload["alert_text"] == "shell on h1" and not payload["use_llm"]

    @pytest.mark.parametrize("number", ["04", "05"])
    def test_an_unclosed_note_sends_nothing(self, shell, monkeypatch, capsys, number):
        runs = _spy_run(shell, monkeypatch)
        stray = _forbid_default(shell, monkeypatch)
        burst = ['alert --note "KNOWN: web shell', *_event(number)]
        _drive(shell, _terminal(shell, monkeypatch, burst))
        assert runs == [] and stray == []
        assert "quote at both ends" in capsys.readouterr().out

    @pytest.mark.parametrize("flag", ["--from host", "--from-host", "--from=host"])
    def test_a_result_continues_the_case(self, shell, monkeypatch, capsys, flag):
        runs = _spy_run(shell, monkeypatch)
        bursts = [_event("01"), [f"result --no-llm {flag}", *_event("02")]]
        _drive(shell, _terminal(shell, monkeypatch, *bursts))
        payload = runs[1]["payload"]
        assert payload["check_result"] == "\n".join(_event("02"))
        assert payload["check_result_from"] == "host"
        assert payload["alert_text"] == "\n".join(_event("01"))
        assert "Branch 2, after your check" in capsys.readouterr().out

    @pytest.mark.parametrize("first", ["Result: blocked", "result of scan", "alert: x"])
    def test_an_alert_that_starts_with_the_word_is_still_an_alert(
        self, shell, monkeypatch, first
    ):
        texts = _alert_runs(shell, monkeypatch)
        _drive(shell, _terminal(shell, monkeypatch, [first, *IIS_ALERT]))
        assert len(texts) == 1 and texts[0].endswith(IIS_ALERT[-1])

    def test_a_new_session_forgets_the_last_card(self, shell, monkeypatch, capsys):
        runs = _spy_run(shell, monkeypatch)
        shell.onecmd("alert --no-llm php-fpm shell on portal-web-01")
        shell.onecmd("new second test")
        shell.onecmd("result --from host php-fpm ran sh")
        assert len(runs) == 1
        assert "Paste an alert first" in capsys.readouterr().out

    def test_the_readme_walkthrough_runs(self, shell, monkeypatch):
        """Every command in the walkthrough, with the event it is given."""
        text = (SEQUENCE.parent / "README.md").read_text(encoding="utf-8")
        body = text.split("### 4. Paste the events")[1].split("### 5.")[0]
        commands = [
            line.strip()
            for line in body.splitlines()
            if line.startswith(("    alert ", "    result "))
        ]
        assert len(commands) == 5
        runs = _spy_run(shell, monkeypatch)
        bursts = [_event("01")]
        for number, command in enumerate(commands, 2):
            bursts += [[command], _event(f"{number:02}")]
        _drive(shell, _terminal(shell, monkeypatch, *bursts))
        sent = [r["payload"] for r in runs]
        assert [("prior_card" in p, "analyst_note" in p) for p in sent] == [
            (False, False),
            (True, False),
            (False, True),
            (False, True),
            (False, True),
            (True, False),
        ]
        for number, payload in enumerate(sent, 1):
            got = payload.get("check_result") or payload["alert_text"]
            assert got == "\n".join(_event(f"{number:02}"))
        assert sent[5]["contained"] == ["portal-web-01"]
