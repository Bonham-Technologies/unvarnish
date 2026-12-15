"""Keychain keys work from a locked install (UNVAR-183): `keyring` is the `keychain` extra in
pyproject.toml and uv.lock, and `config check` and `run --dry-run` stop early, naming the install
command, when a backend reads its key from the keychain and `keyring` is not installed."""

import sys
import tomllib
import types
from pathlib import Path

import pytest
from typer.testing import CliRunner

from unvarnish.cli import app
from unvarnish.config import BackendConfig, EngagementConfig
from unvarnish.engagement import Engagement
from unvarnish.model.registry import (
    KEYRING_INSTALL_HINT,
    BackendConfigError,
    keychain_problems,
    load_api_key,
)

ROOT = Path(__file__).resolve().parents[1]
runner = CliRunner()
SYNC_COMMAND = "uv sync --locked --extra keychain"
PIP_COMMAND = "unvarnish[keychain] @ git+https://github.com/Bonham-Technologies/unvarnish"


@pytest.fixture
def no_keyring(monkeypatch):
    """`import keyring` raises ImportError, as on a locked install without the extra."""
    monkeypatch.setitem(sys.modules, "keyring", None)


def _engagement(tmp_path, backends: dict, models: dict) -> Engagement:
    eng = Engagement.create(tmp_path / "e", client="Acme")
    data = eng.config.model_dump()
    data.update({"backends": backends, "models": models})
    eng.config = EngagementConfig.model_validate(data)
    eng.save_config()
    return eng


KEYCHAIN_BACKEND = {"anthropic": {"type": "anthropic", "api_key_keychain": "unvarnish-anthropic"}}
DEFAULT_MODEL = {"default": {"backend": "anthropic", "model": "claude-sonnet-5-5"}}


def test_pyproject_declares_the_keychain_extra():
    data = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    extra = data["project"]["optional-dependencies"]["keychain"]
    assert [d for d in extra if d.split(">")[0].split("=")[0].strip() == "keyring"], extra


def test_uv_lock_pins_keyring_for_the_extra():
    lock = tomllib.loads((ROOT / "uv.lock").read_text(encoding="utf-8"))
    packages = {p["name"]: p for p in lock["package"]}
    assert "keyring" in packages
    extra = packages["unvarnish"]["optional-dependencies"]["keychain"]
    assert [d for d in extra if d["name"] == "keyring"]


def test_readme_names_the_install_commands():
    text = (ROOT / "README.md").read_text(encoding="utf-8")
    assert SYNC_COMMAND in text
    assert PIP_COMMAND in text
    # pipx and `uv tool install` put only unvarnish's own commands on PATH, not keyring's.
    assert "uvx keyring set" in text


def test_the_runtime_error_names_the_install_command(no_keyring):
    cfg = BackendConfig(type="anthropic", api_key_keychain="svc")
    with pytest.raises(BackendConfigError) as info:
        load_api_key(cfg, "anthropic")
    message = str(info.value)
    assert "api_key_keychain needs the 'keyring' package" in message
    assert KEYRING_INSTALL_HINT in message
    assert SYNC_COMMAND in KEYRING_INSTALL_HINT and PIP_COMMAND in KEYRING_INSTALL_HINT


def test_keychain_key_is_read_when_keyring_is_present(monkeypatch):
    calls = []
    fake = types.SimpleNamespace(get_password=lambda svc, name: calls.append((svc, name)) or "k")
    monkeypatch.setitem(sys.modules, "keyring", fake)
    cfg = BackendConfig(type="anthropic", api_key_keychain="svc")
    assert load_api_key(cfg, "anthropic") == "k"
    assert calls == [("svc", "anthropic")]
    assert keychain_problems(EngagementConfig.model_validate(
        {"backends": {"anthropic": cfg.model_dump()}, "models": DEFAULT_MODEL})) == []


def test_keychain_problems_lists_only_backends_a_model_uses(no_keyring):
    config = EngagementConfig.model_validate({
        "backends": {
            **KEYCHAIN_BACKEND,
            "unused": {"type": "anthropic", "api_key_keychain": "x"},
            "env": {"type": "anthropic", "api_key_env": "K", "api_key_keychain": "y"},
            "fallback": {"type": "anthropic", "api_key_keychain": "z"},
        },
        "models": {**DEFAULT_MODEL,
                   "phases": {"extract": {"backend": "env", "model": "m"},
                              "verify": {"backend": "anthropic", "model": "m2"}},
                   "refusal_fallback": {"backend": "fallback", "model": "m"}},
    })
    problems = keychain_problems(config)
    assert len(problems) == 2, problems
    assert problems[0].startswith("backend 'anthropic': ")
    assert problems[1].startswith("backend 'fallback': ")
    assert all(KEYRING_INSTALL_HINT in p for p in problems)


def test_keychain_problems_is_empty_without_models(no_keyring):
    assert keychain_problems(EngagementConfig.model_validate(
        {"backends": KEYCHAIN_BACKEND})) == []


def _flat(output: str) -> str:
    return " ".join(output.split())


def test_config_check_fails_early_with_the_install_command(tmp_path, no_keyring):
    eng = _engagement(tmp_path, KEYCHAIN_BACKEND, DEFAULT_MODEL)
    r = runner.invoke(app, ["config", "check", "--no-probe", "-e", str(eng.root)])
    assert r.exit_code == 2, r.output
    out = _flat(r.output)
    assert "api_key_keychain needs the 'keyring' package" in out
    assert SYNC_COMMAND in out and PIP_COMMAND in out


def test_dry_run_fails_early_with_the_install_command(tmp_path, no_keyring, synthetic_repo):
    eng = _engagement(tmp_path, KEYCHAIN_BACKEND, DEFAULT_MODEL)
    assert runner.invoke(app, ["add", "bot", "--repo", str(synthetic_repo),
                               "-e", str(eng.root)]).exit_code == 0
    r = runner.invoke(app, ["run", "--dry-run", "-e", str(eng.root)])
    assert r.exit_code == 2, r.output
    out = _flat(r.output)
    assert "api_key_keychain needs the 'keyring' package" in out
    assert SYNC_COMMAND in out and PIP_COMMAND in out
    assert "would run" not in out


def test_dry_run_with_an_env_key_is_unaffected(tmp_path, no_keyring, synthetic_repo,
                                                 monkeypatch):
    monkeypatch.setenv("UNVARNISH_TEST_KEY", "k")
    backends = {"anthropic": {"type": "anthropic", "api_key_env": "UNVARNISH_TEST_KEY"}}
    eng = _engagement(tmp_path, backends, DEFAULT_MODEL)
    assert runner.invoke(app, ["add", "bot", "--repo", str(synthetic_repo),
                               "-e", str(eng.root)]).exit_code == 0
    r = runner.invoke(app, ["run", "--dry-run", "-e", str(eng.root)])
    assert r.exit_code == 0, r.output
    assert "keyring" not in r.output
