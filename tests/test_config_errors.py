"""UNVAR-50: invalid content in engagement.yaml or tool.yaml is a one-line error, not a
traceback."""
from __future__ import annotations

from pathlib import Path

import pytest
import yaml
from typer.testing import CliRunner

from unvarnish.cli import app
from unvarnish.config import ConfigError, read_yaml
from unvarnish.engagement import Engagement
from unvarnish.phases.ingest import ingest_tool, load_tool_meta

runner = CliRunner()


@pytest.fixture
def eng(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Engagement:
    monkeypatch.setenv("UNVARNISH_CONFIG_DIR", str(tmp_path / "user-config"))
    src = tmp_path / "src"
    src.mkdir()
    (src / "a.py").write_text("x = 1\n", encoding="utf-8")
    e = Engagement.create(tmp_path / "acme", client="Acme")
    ingest_tool(e, "t1", str(src), "files")
    return e


def _set(path: Path, dotted: str, value) -> None:
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    *parents, leaf = dotted.split(".")
    node = data
    for key in parents:
        node = node.setdefault(key, {})
    node[leaf] = value
    path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")


def _break_concurrency(e: Engagement) -> None:
    _set(e.config_file, "pipeline.concurrency", "zero")


def _break_line_drift(e: Engagement) -> None:
    _set(e.config_file, "baseline.line_drift", -3)


def _break_tools(e: Engagement) -> None:
    _set(e.config_file, "tools", "t1")


def _break_engagement_yaml(e: Engagement) -> None:
    with e.config_file.open("a", encoding="utf-8") as fh:
        fh.write("report: [unclosed\n")


def _break_tool_yaml(e: Engagement) -> None:
    with e.tool_paths("t1").meta_file.open("a", encoding="utf-8") as fh:
        fh.write("origin: : [\n")


CASES = [
    pytest.param(_break_concurrency, "pipeline.concurrency", id="concurrency-zero"),
    pytest.param(_break_line_drift, "baseline.line_drift", id="line-drift-negative"),
    pytest.param(_break_tools, "tools", id="tools-not-a-list"),
    pytest.param(_break_engagement_yaml, "engagement.yaml", id="engagement-yaml-syntax"),
    pytest.param(_break_tool_yaml, "tools/t1/tool.yaml", id="tool-yaml-syntax"),
]


@pytest.mark.parametrize(("breaker", "named"), CASES)
@pytest.mark.parametrize("command", [["status"], ["run", "--dry-run"]])
def test_invalid_config_is_one_error_line_exit_2(eng, breaker, named, command):
    breaker(eng)
    r = runner.invoke(app, [*command, "-e", str(eng.root)])
    assert r.exit_code == 2, r.output
    assert isinstance(r.exception, SystemExit), r.exception  # nothing escaped
    assert "Traceback" not in r.output
    errors = [line for line in r.output.splitlines() if line.startswith("error:")]
    assert len(errors) == 1, r.output
    assert named in errors[0]


def test_each_problem_gets_its_own_line_naming_file_and_key(eng):
    _break_concurrency(eng)
    _break_line_drift(eng)
    r = runner.invoke(app, ["status", "-e", str(eng.root)])
    assert r.exit_code == 2, r.output
    errors = [line for line in r.output.splitlines() if line.startswith("error:")]
    assert len(errors) == 2, r.output
    assert all("engagement.yaml" in line for line in errors)
    assert any("pipeline.concurrency" in line and "'zero'" in line for line in errors)
    assert any("baseline.line_drift" in line for line in errors)


def test_invalid_tool_yaml_value_names_the_key(eng):
    _set(eng.tool_paths("t1").meta_file, "origin_kind", "ftp")
    r = runner.invoke(app, ["status", "-e", str(eng.root)])
    assert r.exit_code == 2, r.output
    assert "tools/t1/tool.yaml" in r.output and "origin_kind" in r.output
    assert "Traceback" not in r.output


def test_user_config_problem_names_the_user_config(eng, tmp_path):
    user = tmp_path / "user-config" / "config.yaml"
    user.parent.mkdir(parents=True)
    user.write_text("pipeline:\n  parallel_tools: many\n", encoding="utf-8")
    data = yaml.safe_load(eng.config_file.read_text(encoding="utf-8"))
    del data["pipeline"]  # so the user config's value is the one in force
    eng.config_file.write_text(yaml.safe_dump(data), encoding="utf-8")
    r = runner.invoke(app, ["status", "-e", str(eng.root)])
    assert r.exit_code == 2, r.output
    assert str(user) in r.output and "pipeline.parallel_tools" in r.output


def test_square_brackets_in_the_message_survive(eng):
    _set(eng.config_file, "tools", "[t1")  # a string that looks like Rich markup
    r = runner.invoke(app, ["status", "-e", str(eng.root)])
    assert r.exit_code == 2, r.output
    assert "'[t1'" in r.output


def test_config_check_reports_scanner_options_of_the_wrong_type(eng):
    _set(eng.config_file, "scanners.oversized_files.file_lines", "lots")
    r = runner.invoke(app, ["config", "check", "--no-probe", "-e", str(eng.root)])
    assert r.exit_code == 2, r.output
    assert "scanners.oversized_files.file_lines" in r.output and "'lots'" in r.output


def test_config_check_accepts_the_default_scanner_options(eng):
    _set(eng.config_file, "scanners.bus_factor.single_author_share", 1)  # an int is a number
    r = runner.invoke(app, ["config", "check", "--no-probe", "-e", str(eng.root)])
    assert r.exit_code == 0, r.output
    assert "scanners." not in r.output


@pytest.mark.parametrize("which", ["engagement", "tool"])
def test_a_file_that_is_not_a_mapping_is_an_error(eng, which):
    path = eng.config_file if which == "engagement" else eng.tool_paths("t1").meta_file
    path.write_text("- just\n- a list\n", encoding="utf-8")
    r = runner.invoke(app, ["status", "-e", str(eng.root)])
    assert r.exit_code == 2, r.output
    assert "must contain a mapping" in r.output and "Traceback" not in r.output


def test_scanners_that_is_not_a_mapping_names_the_key(eng):
    _set(eng.config_file, "scanners", "lots")
    r = runner.invoke(app, ["status", "-e", str(eng.root)])
    assert r.exit_code == 2, r.output
    assert isinstance(r.exception, SystemExit), r.exception
    assert "engagement.yaml: scanners:" in r.output and "'lots'" in r.output


def _other_args(command: str, eng: Engagement) -> list[str]:
    src = eng.root.parent / "src"
    return {
        "add": ["add", "t2", "--files", str(src)],
        "compare": ["compare"],
        "export": ["export"],
        "ask": ["ask", "what does it do?"],
        "cost": ["cost"],
        "config check": ["config", "check", "--no-probe"],
        "cache clear": ["cache", "clear", "--yes"],
        "scanners list": ["scanners", "list"],
    }[command]


@pytest.mark.parametrize("command", ["add", "compare", "export", "ask", "cost", "config check",
                                     "cache clear", "scanners list"])
def test_every_command_that_loads_the_engagement_reports_invalid_config(eng, command):
    _break_concurrency(eng)
    r = runner.invoke(app, [*_other_args(command, eng), "-e", str(eng.root)])
    assert r.exit_code == 2, r.output
    assert isinstance(r.exception, SystemExit), r.exception
    assert "Traceback" not in r.output
    assert "engagement.yaml: pipeline.concurrency" in r.output


@pytest.mark.parametrize("command", ["export", "ask"])
def test_commands_that_read_tools_refuse_an_invalid_tool_yaml(eng, command):
    _break_tool_yaml(eng)
    r = runner.invoke(app, [*_other_args(command, eng), "-e", str(eng.root)])
    assert r.exit_code == 2, r.output
    assert isinstance(r.exception, SystemExit), r.exception
    assert "tools/t1/tool.yaml: invalid YAML" in r.output


def test_a_long_value_is_shortened(eng):
    _set(eng.config_file, "pipeline.concurrency", "x" * 500)
    r = runner.invoke(app, ["status", "-e", str(eng.root)])
    assert r.exit_code == 2, r.output
    assert "x" * 50 in r.output and "x" * 100 not in r.output


def test_scanners_list_reports_an_invalid_engagement(eng):
    _break_tools(eng)
    r = runner.invoke(app, ["scanners", "list", "-e", str(eng.root)])
    assert r.exit_code == 2, r.output
    assert "tools" in r.output and "Traceback" not in r.output


FAKE_KEY = "sk-ant-" + "api03-abcdefghijklmnopqrstuvwxyz0123456789"  # split: not a real key


def test_a_key_pasted_into_the_wrong_field_is_not_printed(eng):
    _set(eng.config_file, "backends", {"claude": FAKE_KEY})  # a key where a mapping belongs
    r = runner.invoke(app, ["status", "-e", str(eng.root)])
    assert r.exit_code == 2, r.output
    assert "backends.claude" in r.output and "redacted" in r.output
    assert "abcdefghij" not in r.output


def test_config_check_does_not_print_a_key_given_as_a_scanner_option(eng):
    _set(eng.config_file, "scanners.client_exposure.client_roots", FAKE_KEY)
    r = runner.invoke(app, ["config", "check", "--no-probe", "-e", str(eng.root)])
    assert r.exit_code == 2, r.output
    assert "scanners.client_exposure.client_roots" in r.output
    assert "abcdefghij" not in r.output


def test_config_check_shortens_a_long_scanner_option(eng):
    _set(eng.config_file, "scanners.client_exposure.client_roots", "x" * 500)
    r = runner.invoke(app, ["config", "check", "--no-probe", "-e", str(eng.root)])
    assert r.exit_code == 2, r.output
    assert "x" * 50 in r.output and "x" * 100 not in r.output


def test_config_check_names_the_user_config_for_its_scanner_option(eng, tmp_path):
    user = tmp_path / "user-config" / "config.yaml"
    user.parent.mkdir(parents=True)
    user.write_text("scanners:\n  oversized_files:\n    file_lines: lots\n", encoding="utf-8")
    data = yaml.safe_load(eng.config_file.read_text(encoding="utf-8"))
    del data["scanners"]  # so the user config's value is the one in force
    eng.config_file.write_text(yaml.safe_dump(data), encoding="utf-8")
    r = runner.invoke(app, ["config", "check", "--no-probe", "-e", str(eng.root)])
    assert r.exit_code == 2, r.output
    errors = [line for line in r.output.splitlines() if line.startswith("error:")]
    assert len(errors) == 1, r.output
    assert str(user) in errors[0] and "scanners.oversized_files.file_lines" in errors[0]


SECRET_PART = "abcdefghij"  # inside FAKE_KEY; must never reach the output


@pytest.mark.parametrize("where", [
    pytest.param(lambda e: _set(e.config_file, "scanners.secrets.effort",
                                {"credential": FAKE_KEY}), id="in-a-validator-message"),
    pytest.param(lambda e: _set(e.config_file, "scanners.hygiene.effort", {FAKE_KEY: "S"}),
                 id="as-an-effort-rule-name"),
    pytest.param(lambda e: _set(e.config_file, "backends", {FAKE_KEY: "x"}),
                 id="in-the-dotted-key"),
])
def test_a_key_anywhere_in_an_error_line_is_redacted(eng, where):
    where(eng)
    r = runner.invoke(app, ["status", "-e", str(eng.root)])
    assert r.exit_code == 2, r.output
    assert "error:" in r.output and "redacted" in r.output
    assert SECRET_PART not in r.output


def test_a_key_used_as_an_unknown_setting_is_redacted(eng, caplog):
    _set(eng.config_file, FAKE_KEY, 1)
    with caplog.at_level("WARNING", logger="unvarnish.config"):
        r = runner.invoke(app, ["config", "check", "--no-probe", "-e", str(eng.root)])
    assert "unknown setting" in r.output and "unknown setting" in caplog.text
    assert SECRET_PART not in r.output and SECRET_PART not in caplog.text


def test_a_config_error_never_holds_a_key():
    from unvarnish.config import ConfigError

    exc = ConfigError([f"engagement.yaml: x: {FAKE_KEY}"])
    assert SECRET_PART not in str(exc) and SECRET_PART not in "".join(exc.problems)


@pytest.mark.parametrize("which", ["engagement", "tool"])
def test_a_file_that_is_not_utf8_is_one_error_line(eng, which):
    path = eng.config_file if which == "engagement" else eng.tool_paths("t1").meta_file
    path.write_bytes(path.read_text(encoding="utf-8").encode("utf-16"))  # Notepad, PowerShell
    r = runner.invoke(app, ["status", "-e", str(eng.root)])
    assert r.exit_code == 2, r.output
    assert isinstance(r.exception, SystemExit), r.exception
    errors = [line for line in r.output.splitlines() if line.startswith("error:")]
    assert len(errors) == 1 and "UTF-8" in errors[0], r.output
    assert ("engagement.yaml" if which == "engagement" else "tools/t1/tool.yaml") in errors[0]


def test_a_tool_yaml_that_cannot_be_read_is_one_error_line(eng):
    meta = eng.tool_paths("t1").meta_file
    meta.unlink()
    meta.mkdir()  # exists, but reading it fails (IsADirectoryError, an OSError)
    r = runner.invoke(app, ["status", "-e", str(eng.root)])
    assert r.exit_code == 2, r.output
    assert isinstance(r.exception, SystemExit), r.exception
    assert "error: tools/t1/tool.yaml: cannot be read" in r.output


# UNVAR-149: a repeated key is an error, not a silently dropped first block.
def test_duplicate_top_level_key_names_both_lines(eng):
    text = eng.config_file.read_text(encoding="utf-8")
    eng.config_file.write_text(
        "scanners:\n  oversized_files:\n    file_lines: 3\n" + text + "scanners:\n  sast: {}\n",
        encoding="utf-8")
    lines = eng.config_file.read_text(encoding="utf-8").splitlines()
    last = [i for i, ln in enumerate(lines, 1) if ln == "scanners:"][1]
    with pytest.raises(ConfigError) as exc:
        read_yaml(eng.config_file, "engagement.yaml")
    assert exc.value.problems == [
        f"engagement.yaml: duplicate key 'scanners' at line {last} (first at line 1)"]


def test_duplicate_nested_key_errors(tmp_path):
    f = tmp_path / "c.yaml"
    f.write_text("scanners:\n  oversized_files:\n    file_lines: 3\n    file_lines: 9\n",
                 encoding="utf-8")
    with pytest.raises(ConfigError) as exc:
        read_yaml(f, "c.yaml")
    assert "duplicate key 'file_lines' at line 4 (first at line 3)" in exc.value.problems[0]


def test_duplicate_key_in_tool_yaml_errors(eng):
    meta = eng.tool_paths("t1").meta_file
    with meta.open("a", encoding="utf-8") as fh:
        fh.write("name: again\nname: twice\n")
    with pytest.raises(ConfigError) as exc:
        load_tool_meta(eng.tool_paths("t1"))
    assert "tools/t1/tool.yaml: duplicate key 'name'" in exc.value.problems[-1]


def test_config_check_rejects_a_duplicate_key(eng):
    with eng.config_file.open("a", encoding="utf-8") as fh:
        fh.write("scanners:\n  sast: {}\n")
    r = runner.invoke(app, ["config", "check", "--no-probe", "-e", str(eng.root)])
    assert r.exit_code == 2, r.output
    assert "duplicate key 'scanners'" in r.output and "first at line" in r.output


def test_merge_keys_and_valid_files_load_like_safe_load(tmp_path):
    f = tmp_path / "c.yaml"
    f.write_text("base: &b {a: 1, b: 2}\nx:\n  <<: *b\n  a: 5\ny: [1, 2]\n", encoding="utf-8")
    assert read_yaml(f, "c.yaml") == yaml.safe_load(f.read_text(encoding="utf-8"))


def test_a_merge_source_that_merges_and_overrides_is_not_a_duplicate(tmp_path):
    # `inner` is flattened while `x` merges it, before `inner` itself is constructed: the key
    # its own merge brought in must not count against its own `k`.
    f = tmp_path / "c.yaml"
    f.write_text("c: &c {k: 0}\na:\n  inner: &b {<<: *c, k: 1}\nx: {<<: *b, j: 3}\n",
                 encoding="utf-8")
    assert read_yaml(f, "c.yaml") == yaml.safe_load(f.read_text(encoding="utf-8"))


def test_odd_keys_keep_their_yaml_errors_and_name_scalar_duplicates(tmp_path):
    f = tmp_path / "c.yaml"
    f.write_text("? {a: 1, a: 2}\n: x\n", encoding="utf-8")
    with pytest.raises(ConfigError, match="unhashable key"):
        read_yaml(f, "c.yaml")
    f.write_text("yes: 1\non: 2\n", encoding="utf-8")  # both are True in YAML 1.1
    with pytest.raises(ConfigError, match=r"duplicate key True at line 2 \(first at line 1\)"):
        read_yaml(f, "c.yaml")


@pytest.mark.parametrize("bad", ["a|b", "a`b", "Upper", "-lead", "x" * 65, "", "abc\n"])
def test_config_tool_name_outside_the_tool_name_rule_is_one_line_error(eng: Engagement, bad: str):
    """UNVAR-141: `tools:` in engagement.yaml was not checked against TOOL_NAME_RE on load."""
    from unvarnish.engagement import TOOL_NAME_RE, load_config

    _set(eng.config_file, "tools", ["t1", bad])
    with pytest.raises(ConfigError) as err:
        load_config(eng.config_file)
    text = str(err.value)
    assert repr(bad) in text and TOOL_NAME_RE.pattern in text
    assert "tools" in text


def test_config_tool_name_from_a_yaml_block_scalar_keeps_no_trailing_newline(eng: Engagement):
    """`- |` keeps a final newline, and `$` in TOOL_NAME_RE matches before one (UNVAR-141)."""
    from unvarnish.engagement import load_config

    eng.config_file.write_text("tools:\n- |\n  alpha\n", encoding="utf-8")
    with pytest.raises(ConfigError, match=r"tool name 'alpha\\n'"):
        load_config(eng.config_file)


def test_config_valid_tool_names_load_unchanged(eng: Engagement):
    from unvarnish.engagement import load_config

    _set(eng.config_file, "tools", ["t1", "a_b-2", "9x"])
    assert load_config(eng.config_file).tools == ["t1", "a_b-2", "9x"]


def test_register_tool_refuses_a_trailing_newline(eng: Engagement):
    """UNVAR-209: `$` matches before a final newline, so `.match` let 'abc\\n' through."""
    with pytest.raises(ValueError, match=r"tool name 'abc\\n'"):
        eng.register_tool("abc\n")
    assert "abc\n" not in eng.config.tools


def test_ingest_tool_refuses_a_trailing_newline(eng: Engagement, tmp_path: Path):
    origin = tmp_path / "origin-209"
    origin.mkdir()
    with pytest.raises(ValueError, match=r"tool name 'abc\\n'"):
        ingest_tool(eng, "abc\n", str(origin), "files")


def test_external_sarif_entry_refuses_a_tool_name_with_a_trailing_newline():
    from unvarnish.scanners.external import validate_sarif_entries

    validate_sarif_entries([{"tool": "abc", "file": "x.sarif"}])
    with pytest.raises(ValueError, match=r"\.tool must be a tool name"):
        validate_sarif_entries([{"tool": "abc\n", "file": "x.sarif"}])
