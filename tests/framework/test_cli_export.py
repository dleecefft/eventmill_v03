"""Tests for `export --all` and auto-export of run outputs."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from framework.cli.shell import EventMillShell
from framework.cloud.resolver import StorageResolverConfig, create_local_resolver
from framework.logging.turn_log import TURN_LOG
from framework.session.models import Pillar

PREFIX = "testmill"


@pytest.fixture
def storage_base(tmp_path: Path) -> Path:
    return tmp_path / "storage"


@pytest.fixture
def shell(tmp_path: Path, storage_base: Path, monkeypatch: pytest.MonkeyPatch) -> EventMillShell:
    monkeypatch.delenv("K_SERVICE", raising=False)
    monkeypatch.delenv("EVENTMILL_AUTO_EXPORT", raising=False)
    monkeypatch.delenv("EVENTMILL_AUTO_EXPORT_TOOLS", raising=False)
    monkeypatch.setenv("EVENTMILL_WORKSPACE", str(tmp_path))
    monkeypatch.chdir(tmp_path)
    sh = EventMillShell(workspace_path=tmp_path)
    sh.storage_resolver = create_local_resolver(
        base_path=storage_base,
        config=StorageResolverConfig(bucket_prefix=PREFIX),
    )
    sh.session_manager.new_session("test")
    sh.session_manager.set_pillar(Pillar.THREAT_MODELING)
    return sh


def _register(shell: EventMillShell, path: Path, source_tool: str | None, artifact_type: str = "text") -> str:
    path.write_text(f"content of {path.name}", encoding="utf-8")
    art = shell.session_manager.register_artifact(
        artifact_type=artifact_type,
        file_path=str(path),
        source_tool=source_tool,
        metadata={},
    )
    return art.artifact_id


def _folder(shell: EventMillShell) -> str:
    return f"test_{shell.session_manager.get_current_session().session_id}"


def _exports(storage_base: Path) -> list[str]:
    root = storage_base / f"{PREFIX}-common" / "exports"
    if not root.exists():
        return []
    return sorted(
        str(p.relative_to(root)).replace("\\", "/")
        for p in root.rglob("*")
        if p.is_file() and not p.name.endswith(".meta.json")
    )


class TestExportAll:
    def test_exports_tool_outputs_and_skips_inputs(self, shell, tmp_path, storage_base, capsys):
        _register(shell, tmp_path / "input.log", source_tool=None, artifact_type="log_stream")
        _register(shell, tmp_path / "graph.mmd", source_tool="attack_path_visualizer")
        _register(shell, tmp_path / "iocs.json", source_tool="threat_intel_ingester", artifact_type="json_events")

        shell.do_export("--all")
        out = capsys.readouterr().out

        assert _exports(storage_base) == [
            f"{_folder(shell)}/graph.mmd",
            f"{_folder(shell)}/iocs.json",
        ]
        assert "Exported 2/2" in out
        assert "1 loaded input(s) skipped" in out

    def test_subfolder(self, shell, tmp_path, storage_base):
        _register(shell, tmp_path / "graph.mmd", source_tool="attack_path_visualizer")
        shell.do_export("--all incident-42")
        assert _exports(storage_base) == [f"{_folder(shell)}/incident-42/graph.mmd"]

    def test_nothing_to_export(self, shell, tmp_path, capsys):
        _register(shell, tmp_path / "input.log", source_tool=None, artifact_type="log_stream")
        shell.do_export("--all")
        out = capsys.readouterr().out
        assert "No tool-produced artifacts" in out
        assert "1 loaded input(s) skipped" in out

    def test_missing_file_reported_but_others_continue(self, shell, tmp_path, storage_base, capsys):
        _register(shell, tmp_path / "gone.txt", source_tool="attack_path_visualizer")
        (tmp_path / "gone.txt").unlink()
        _register(shell, tmp_path / "kept.txt", source_tool="attack_path_visualizer")
        shell.do_export("--all")
        out = capsys.readouterr().out
        assert "missing on disk" in out
        assert "Exported 1/2" in out
        assert _exports(storage_base) == [f"{_folder(shell)}/kept.txt"]

    def test_single_export_still_works(self, shell, tmp_path, storage_base, capsys):
        aid = _register(shell, tmp_path / "graph.mmd", source_tool="attack_path_visualizer")
        shell.do_export(aid)
        assert "Uploaded" in capsys.readouterr().out
        assert _exports(storage_base) == ["attack_path_visualizer/graph.mmd"]


class TestSharedInstance:
    def test_same_name_and_file_do_not_collide(self, shell, tmp_path, storage_base):
        folders = []
        for user in ("a", "b"):
            shell.session_manager.new_session("Web app: DB test!")
            shell.session_manager.set_pillar(Pillar.INCIDENT_RESPONSE)
            (tmp_path / user).mkdir()
            _register(shell, tmp_path / user / "card.json", source_tool="first_moves")
            shell.do_export("all")
            folders.append(shell._session_folder())
        assert folders[0] != folders[1]
        assert all(f.startswith("web-app-db-test_sess_") for f in folders)
        assert _exports(storage_base) == sorted(f"{f}/card.json" for f in folders)

    @pytest.mark.parametrize("name", ["", "   ", "???"])
    def test_a_session_without_a_usable_name_uses_its_id(self, shell, name):
        session = shell.session_manager.new_session(name)
        assert shell._session_folder() == session.session_id

    def test_two_files_with_one_name_both_survive(self, shell, tmp_path, storage_base):
        for sub in ("x", "y"):
            (tmp_path / sub).mkdir()
            last = _register(shell, tmp_path / sub / "out.json", source_tool=sub)
        shell.do_export("--all")
        assert _exports(storage_base) == sorted(
            [f"{_folder(shell)}/out.json", f"{_folder(shell)}/{last}_out.json"]
        )

    def test_a_card_is_saved_in_the_sessions_own_folder(self, shell, storage_base):
        shell.session_manager.set_pillar(Pillar.INCIDENT_RESPONSE)
        shell.llm_client = None
        shell.do_alert("--no-llm php-fpm spawned sh on portal-web-01")
        (card,) = shell.session_manager.list_artifacts()
        session_id = shell.session_manager.get_current_session().session_id
        assert Path(card.file_path).parent.name == session_id
        shell.do_export("--all")
        (sent,) = _exports(storage_base)
        assert sent.startswith(f"{_folder(shell)}/first_moves_")


class TestSessionTestLog:
    @pytest.fixture(autouse=True)
    def _log(self, tmp_path):
        TURN_LOG.enable(tmp_path / "testlog")
        yield
        TURN_LOG.disable()

    def _turn(self, shell, text):
        """One analyst turn through the shell's own turn bracketing."""
        line = f"alert --no-llm {text}"
        shell._turn_begin(line)
        shell.do_alert(line.split(" ", 1)[1])
        TURN_LOG.record_call(model="m", cost_usd=0.01, ok=True)
        shell._turn_finish()

    def _sent(self, storage_base, folder, name):
        path = storage_base / f"{PREFIX}-common" / "exports" / folder / name
        return [json.loads(x) for x in path.read_text(encoding="utf-8").splitlines()]

    def test_only_this_sessions_lines_are_sent(self, shell, storage_base, capsys):
        shell.session_manager.set_pillar(Pillar.INCIDENT_RESPONSE)
        self._turn(shell, "sh on portal-web-01 other-analyst")
        shell.session_manager.new_session("mine")
        shell.session_manager.set_pillar(Pillar.INCIDENT_RESPONSE)
        self._turn(shell, "sh on portal-web-01 my-alert")
        TURN_LOG.disable()
        shell.do_export("--all")

        folder = shell._session_folder()
        (turn,) = self._sent(storage_base, folder, "testlog-turns.jsonl")
        assert "my-alert" in turn["command"]
        assert "other-analyst" not in json.dumps(turn)
        costs = self._sent(storage_base, folder, "testlog-costs.jsonl")
        assert [c["kind"] for c in costs] == ["call", "turn"]
        assert {c["request_id"] for c in costs} == {turn["request_id"]}
        assert "Session folder" in capsys.readouterr().out

    def test_the_log_is_sent_when_there_is_nothing_else(self, shell, storage_base):
        shell._turn_begin("ask something")
        TURN_LOG.record_call(model="m", cost_usd=0.01, ok=True)
        shell._turn_finish()
        shell.do_export("--all")
        assert _exports(storage_base) == [
            f"{_folder(shell)}/testlog-costs.jsonl",
            f"{_folder(shell)}/testlog-turns.jsonl",
        ]

    def test_lines_without_a_session_are_not_sent(self, shell, storage_base, capsys):
        TURN_LOG.record_call(model="m", cost_usd=0.01, ok=True)
        shell.do_export("--all")
        assert "nothing logged for this session" in capsys.readouterr().out
        assert _exports(storage_base) == []


class TestAutoExport:
    PAYLOAD = json.dumps({
        "format": "mermaid",
        "attack_type": "test",
        "stages": [
            {"name": "Initial Access", "mitre_technique_id": "T1566", "stage_present": True, "controls": []},
            {"name": "Impact", "mitre_technique_id": "T1486", "stage_present": True, "controls": []},
        ],
    })

    def test_off_by_default_locally(self, shell, storage_base, capsys):
        shell.do_run("attack_path_visualizer " + self.PAYLOAD)
        assert "Auto-export" not in capsys.readouterr().out
        assert _exports(storage_base) == []

    def test_visualizer_output_exported_when_enabled(self, shell, storage_base, monkeypatch, capsys):
        monkeypatch.setenv("EVENTMILL_AUTO_EXPORT", "1")
        shell.do_run("attack_path_visualizer " + self.PAYLOAD)
        out = capsys.readouterr().out
        assert "Auto-export" in out
        assert "Uploaded" in out
        exported = _exports(storage_base)
        assert len(exported) == 1
        assert exported[0].startswith("attack_path_visualizer/attack_path_visualizer_")

    def test_cloud_run_detection(self, shell, storage_base, monkeypatch):
        monkeypatch.setenv("K_SERVICE", "eventmill")
        shell.do_run("attack_path_visualizer " + self.PAYLOAD)
        assert len(_exports(storage_base)) == 1

    def test_tool_list_filters(self, shell, storage_base, monkeypatch, capsys):
        monkeypatch.setenv("EVENTMILL_AUTO_EXPORT", "1")
        monkeypatch.setenv("EVENTMILL_AUTO_EXPORT_TOOLS", "threat_intel_ingester")
        shell.do_run("attack_path_visualizer " + self.PAYLOAD)
        assert "Auto-export" not in capsys.readouterr().out
        assert _exports(storage_base) == []

    def test_wildcard_and_empty(self, shell, monkeypatch):
        monkeypatch.setenv("EVENTMILL_AUTO_EXPORT", "1")
        monkeypatch.setenv("EVENTMILL_AUTO_EXPORT_TOOLS", "*")
        assert shell._auto_export_enabled("anything")
        monkeypatch.setenv("EVENTMILL_AUTO_EXPORT_TOOLS", "")
        assert not shell._auto_export_enabled("attack_path_visualizer")

    def test_failure_does_not_fail_run(self, shell, monkeypatch, capsys):
        monkeypatch.setenv("EVENTMILL_AUTO_EXPORT", "1")

        def boom(**kwargs):
            raise RuntimeError("bucket unreachable")

        monkeypatch.setattr(shell.storage_resolver, "upload", boom)
        shell.do_run("attack_path_visualizer " + self.PAYLOAD)
        out = capsys.readouterr().out
        assert "Completed successfully" in out
        assert "Export failed: bucket unreachable" in out
