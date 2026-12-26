"""Which secrets deploy-cloudrun-secrets.sh mounts, run against a fake gcloud."""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = "cloud_install/deploy-cloudrun-secrets.sh"
BASH = shutil.which("bash")
OPENAI = "eventmill-openai-cyber"
ANTHROPIC = "eventmill-anthropic-cyber"
STANDARD = "gcp_gemini anthropic openai"

FAKE_GCLOUD = """#!/bin/bash
echo "$*" >> "${FAKE_LOG}"
case "$*" in
    "secrets describe ${FAKE_MISSING:-none} "*)
        echo "NOT_FOUND: Secret was not found" >&2; exit 1 ;;
    "secrets versions describe latest --secret=${FAKE_EMPTY:-none} "*)
        echo "NOT_FOUND: Secret Version not found" >&2; exit 1 ;;
    "secrets versions access"*) echo "a-real-value" ;;
    *get-iam-policy*) echo "member" ;;
    "auth print-access-token"*) ;;
    "projects describe"*) echo "123" ;;
esac
exit 0
"""

pytestmark = pytest.mark.skipif(
    BASH is None or "system32" in BASH.lower(), reason="needs a POSIX bash"
)


@pytest.fixture
def deploy(tmp_path):
    fake = tmp_path / "bin"
    fake.mkdir()
    gcloud = fake / "gcloud"
    gcloud.write_text(FAKE_GCLOUD, encoding="utf-8", newline="\n")
    gcloud.chmod(0o755)
    # The script is run from an LF copy: a Windows checkout may hold CRLF.
    repo = tmp_path / "repo"
    (repo / "cloud_install").mkdir(parents=True)
    (repo / "framework/cloud").mkdir(parents=True)
    for name in (
        SCRIPT, "cloud_install/Dockerfile.cloudrun", "framework/cloud/resolver.py"
    ):
        text = (ROOT / name).read_text(encoding="utf-8")
        (repo / name).write_text(text, encoding="utf-8", newline="\n")
    log = tmp_path / "calls.log"

    def run(providers=None, **extra):
        env = {
            k: v
            for k, v in os.environ.items()
            if not k.startswith(("EVENTMILL_", "CLOUD_RUN_", "GOOGLE_"))
        }
        env.update(
            PATH=f"{fake}{os.pathsep}{env['PATH']}",
            FAKE_LOG=log.as_posix(),
            GOOGLE_CLOUD_PROJECT="demo-project",
            CLOUD_RUN_REGION="us-central1",
            SKIP_BUILD="1",
        )
        # The list comes from the env file, as it does for an operator.
        config = tmp_path / "deploy.env"
        line = f'export EVENTMILL_LLM_PROVIDERS="{providers}"\n' if providers else ""
        config.write_text(line, encoding="utf-8", newline="\n")
        env["EVENTMILL_DEPLOY_ENV"] = config.as_posix()
        env.update(extra)
        log.write_text("", encoding="utf-8")
        done = subprocess.run(
            [BASH, SCRIPT],
            cwd=repo, env=env, stdin=subprocess.DEVNULL, capture_output=True,
            text=True, encoding="utf-8", timeout=120,
        )
        calls = log.read_text(encoding="utf-8").splitlines()
        deploys = [c for c in calls if c.startswith("run deploy")]
        return done, deploys[0] if deploys else "", calls

    return run


KEYS = {
    "gcp_gemini": {
        "GEMINI_FLASH_API_KEY=eventmill-gemini-flash-api",
        "GEMINI_PRO_API_KEY=eventmill-gemini-pro-api",
    },
    "anthropic": {"ANTHROPIC_API_KEY=eventmill-anthropic-api"},
    "openai": {"OPENAI_API_KEY=eventmill-openai-api"},
    "openai_cyber": {f"OPENAI_CYBER_API_KEY={OPENAI}"},
    "anthropic_cyber": {f"ANTHROPIC_CYBER_API_KEY={ANTHROPIC}"},
}
LOGIN = {"TTYD_USERNAME=eventmill-ttyd-user", "TTYD_PASSWORD=eventmill-ttyd-cred"}


def mounts(call):
    value = call.split("--set-secrets=")[1].split(" ")[0]
    return sorted(m.removesuffix(":latest") for m in value.split(","))


@pytest.mark.parametrize(
    ("providers", "extra", "bound"),
    [
        ("gcp_gemini", {}, "gcp_gemini"),
        ("anthropic", {}, "anthropic"),
        ("openai openai", {}, "openai"),
        (STANDARD, {}, STANDARD),
        (f"{STANDARD} anthropic_cyber", {}, f"{STANDARD} anthropic_cyber"),
        (None, {}, " ".join(KEYS)),
        (
            None,
            {"EVENTMILL_MOUNT_OPENAI_CYBER": "0"},
            f"{STANDARD} anthropic_cyber",
        ),
        (STANDARD, {"EVENTMILL_MOUNT_OPENAI_CYBER": "1"}, STANDARD),
    ],
    ids=[
        "gemini", "anthropic", "twice", "standard", "v03", "unset", "switch-off",
        "switch-cannot-add",
    ],
)
def test_only_named_providers_are_checked_and_mounted(
    deploy, providers, extra, bound
):
    done, call, calls = deploy(providers, **extra)
    assert done.returncode == 0, done.stdout + done.stderr
    expected = LOGIN.union(*(KEYS[p] for p in bound.split()))
    assert mounts(call) == sorted(expected)
    assert f"EVENTMILL_LLM_PROVIDERS={providers or bound}" in call
    touched = " ".join(c for c in calls if c.startswith("secrets"))
    for provider, keys in KEYS.items():
        for key in keys:
            assert (key.split("=")[1] in touched) is (provider in bound.split())


def test_an_unlisted_missing_secret_does_not_stop_the_deploy(deploy):
    done, call, _ = deploy("gcp_gemini", FAKE_MISSING="eventmill-openai-api")
    assert done.returncode == 0, done.stdout + done.stderr
    assert call


@pytest.mark.parametrize("fault", ["FAKE_MISSING", "FAKE_EMPTY"])
@pytest.mark.parametrize("secret", [OPENAI, "eventmill-anthropic-api"])
def test_a_listed_unusable_secret_stops_before_the_deploy(deploy, fault, secret):
    done, call, _ = deploy(f"{STANDARD} openai_cyber", **{fault: secret})
    assert done.returncode == 1
    assert not call
    assert secret in done.stdout
    assert "Take it out of EVENTMILL_LLM_PROVIDERS" in done.stdout
    assert "Nothing was built or deployed" in done.stdout


@pytest.mark.parametrize(
    ("providers", "extra"),
    [
        (f"{STANDARD} openai_cyber", {"EVENTMILL_MOUNT_OPENAI_CYBER": "0"}),
        ("gcp_gemini anthropik", {}),
        (" ", {}),
    ],
    ids=["contradiction", "typo", "blank"],
)
def test_a_bad_list_is_refused(deploy, providers, extra):
    done, call, _ = deploy(providers, **extra)
    assert done.returncode == 1
    assert "ERROR" in done.stdout
    assert not call
