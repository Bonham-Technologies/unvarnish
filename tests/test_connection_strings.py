"""Passwords in keyword connection strings and .NET settings (UNVAR-286)."""

import json
import time
from pathlib import PurePosixPath

import pytest

from unvarnish.analysis.languages import Classification, classify, detect_language
from unvarnish.artifacts import read_artifact
from unvarnish.phases import inventory
from unvarnish.phases.base import PhaseStatus, build_context
from unvarnish.phases.git import GitPhase
from unvarnish.phases.ingest import ingest_tool
from unvarnish.phases.inventory import InventoryPhase
from unvarnish.phases.scan import ScanPhase
from unvarnish.scanners.line_mask import safe_excerpt
from unvarnish.scanners.secret_mask import ToolSecrets
from unvarnish.scanners.secrets import (
    SecretsScanner,
    _match_line,
    _rule,
    redact_line,
    redact_text,
    scan_text,
)
from unvarnish.schemas.scan import ScannerFindings

PW = "Not4Real-pw9"  # an invented value, in no system

REPORTED = [
    ("app.py", f'CONN = "Server=db1;Database=erp;User Id=sa;Password={PW};"'),
    ("app.py", f'CONN = "Server=db1;Database=erp;User Id=sa;Password={PW}"'),
    ("app.py", f"CONN = 'Password={PW};Server=db1'"),
    ("app.py", f'CONN = "Server=db1;" "UID=sa;PWD={PW}"'),
    ("db.py", f"c = connect('DRIVER={{ODBC Driver 17 for SQL Server}};SERVER=db1;PWD={PW}')"),
    ("db.py", f"c = pyodbc.connect(f'DRIVER={{{{SQL Server}}}};UID={{user}};PWD={PW};')"),
    ("db.py", f'c = psycopg2.connect("host=db1 dbname=erp user=app password={PW}")'),
    ("db.py", f'c = psycopg2.connect("password={PW} host=db1")'),
    ("db.py", f"""c = psycopg2.connect("host=db1 password='{PW}' port=5432")"""),
    ("Db.java", f'String u = "jdbc:sqlserver://db1:1433;databaseName=erp;user=sa;password={PW};";'),
    ("Db.java", f'String u = "jdbc:postgresql://db1/erp?user=app&password={PW}&ssl=true";'),
    ("Db.java", f'String u = "jdbc:mysql://db1/erp?password={PW}";'),
    ("Db.cs", f'var c = @"Data Source=.\\SQLEXPRESS;Initial Catalog=erp;User ID=sa;Pwd = {PW} ;";'),
    ("Db.cs", f'var c = "Provider=Microsoft.Jet.OLEDB.4.0;Data Source=C:\\\\a.mdb;'
              f'Jet OLEDB:Database Password={PW};";'),
    ("Db.cs", f'// old: Data Source=db1;User Id=sa;Password={PW}'),
    ("Module1.bas", f'cn.Open "ODBC;DSN=erp;UID=sa;PWD={PW}"'),
    ("appsettings.json", f'  "Default": "Server=tcp:db1,1433;User ID=sa;Password={PW};App=x",'),
    ("config.json", f'{{"raw": "{{\\"c\\": \\"Server=db1;Password={PW}\\"}}"}}'),
    ("web.config", f'<add name="Erp" connectionString="Server=db1;Uid=sa;Password={PW};" />'),
    ("web.config", f'<add name="E" connectionString="metadata=res://*/M.csdl;provider=System.Data.'
                   f'SqlClient;provider connection string=&quot;data source=db1;user id=sa;'
                   f'password={PW};App=EF&quot;" />'),
    ("app.config", f"<value>Data Source=db1;User Id=sa;Password={PW}</value>"),
    ("app.config", f'<add key="SmtpPassword" value="{PW}"/>'),
    ("app.config", f"<add value='{PW}' key='Smtp:Password' />"),
    ("deploy.sh", f'docker run -e "ConnectionStrings__Default=Server=db1;Password={PW}" app'),
    ("deploy.sh", f"""bash -c "run --conn 'Server=db1;Password={PW}' --now" """),
    ("Dockerfile", f"ENV CONN=Server=db1;Database=erp;Uid=sa;Pwd={PW}"),
    ("run.bat", f"set CONN=Server=db1;Uid=sa;Pwd={PW}"),
    ("notes.md", f"Use `Server=db1;Database=erp;Uid=sa;Pwd={PW}` to connect."),
]


@pytest.mark.parametrize(("path", "line"), REPORTED)
def test_a_password_named_by_key_is_reported_and_hidden_everywhere(path, line):
    found = scan_text(path, line)
    assert [m.raw for m in found] == [PW], line
    assert PW not in redact_line(line, found)
    assert PW not in redact_text(line)
    assert PW not in safe_excerpt(line)
    shown = ToolSecrets().mask_text(path, line)
    assert PW not in shown and len(shown) == len(line)


@pytest.mark.parametrize("value", [
    "", "{password}", "{cfg['pw']}", "{0}", "{self.pw!r}", "%PASSWORD%", "%s", "${DB_PASSWORD}",
    "$(DbPassword)", "***", "********", "<password>", "&lt;password&gt;", "#{DbPassword}",
    "#{DbPassword}#", "{{ db_password }}", "__DB_PASSWORD__", "[password]", "yourPassword",
    "your password", "myPassword", "[masked****]", "…[redacted 12 chars]", "…[redacted]",
])
@pytest.mark.parametrize("form", [
    'c = "Server=db1;Database=erp;User Id=sa;Password=%;Encrypt=True"',
    'c = "Server=db1;Uid=sa;Pwd=%"',
])
def test_a_placeholder_is_not_reported(value, form):
    line = form.replace("%", value, 1)
    assert scan_text("db.cs", line) == []
    assert redact_text(line) == line


@pytest.mark.parametrize(("path", "line"), [
    ("db.cs", 'c = "Server=db1;Database=erp;Integrated Security=true;";'),
    ("db.cs", 'c = "Server=" + host + ";Password=" + pw + ";";'),
    ("db.js", "a.x=1;host=t1.host;password=t1.pwd1;b=2"),
    ("db.js", 'a="x";host=t1.host;password=t1.pwd1;b="y"'),
    ("db.py", 'log("host=%s password=%s" % (h, p))'),
    ("db.py", 'connect(host="db1", password="short1")'),
    ("db.py", 'u = "https://web1/login?host=a1&password=Not4Real"'),
    ("db.py", 'u = "password=Not4Real-pw9"'),
    ("db.sh", 'mytool --host=db1 --password=Not4Real-pw9'),
    ("README.md", "HOST=db1 PASSWORD=Not4Real npm start"),
    ("a.xml", '<user name="a" password="abc12" host="db1"/>'),
    ("web.config", '<add key="ResetPassword" value="Account.ResetPassword"/>'),
    ("web.config", '<add key="ForgotPassword" value="Forgot your password?"/>'),
    ("web.config", '<add key="ResetPassword" value="~/Account/Reset1"/>'),
    ("web.config", '<add key="SmtpPassword" value=""/>'),
    ("web.config", '<add key="SmtpPassword" value="#{SmtpPassword}"/>'),
    ("web.config", '<add key="PublicKeyToken" value="b77a5c561934e089"/>'),
    ("web.config", '<add key="SmtpHost" value="mail1.corp.example"/>'),
])
def test_what_is_no_connection_string_is_not_reported(path, line):
    assert scan_text(path, line) == []


@pytest.mark.parametrize(("line", "raw"), [
    ('c = "Server=db1;Password=it\'s;4Real;"', "it's"),
    ("c = \"Server=db1;Password='a;b\"\"4Real';Encrypt=True\"", 'a;b""4Real'),
    ('c = "Driver=x;PWD={a;b}}4Real};"', "a;b}}4Real"),
    ('c = "Server=db1;Password=two words 4;"', "two words 4"),
    ('<add name="E" connectionString="Server=db1;Password=a&amp;b4Real;X=1"/>', "a&amp;b4Real"),
    ('c = "Server=\'\';Password=\'\';Uid=sa"', None),
    ('c = "Server=db1;Password=a\\"b4Real;X=1"', 'a\\"b4Real'),
])
def test_a_value_is_read_to_its_real_end(line, raw):
    assert [m.raw for m in scan_text("db.cs", line)] == ([raw] if raw else [])


def test_what_another_rule_reports_keeps_its_rule_and_value():
    env = f"CONN=Server=db1;Uid=sa;Password={PW};"
    assert [(m.rule, m.raw) for m in scan_text(".env", env)] == [("config_assignment", PW + ";")]
    whole = f'secret = "Server=db1;Password={PW};"'
    assert [(m.rule, m.raw) for m in scan_text("a.py", whole)] == [
        ("generic_assignment", f"Server=db1;Password={PW};")]
    assert PW in {m.raw for m in scan_text("a.py", whole, mask=True)}


HOSTILE = [
    f'Server=db1;Password={PW};', f'"Server=db1;Password={PW}" ', "Password=", "Password='",
    "Password={a;", "Password='';", 'Password="" ', "'Password=", '"a=', '""a=', "\\\"a=",
    "&quot;a=", "&quot;Password=&apos;", "Password=a ", "host=a password=b4c ", "<add ",
    '<add key="Password" value="Not4Real-pw9" ', " a=", "Password = ", "jdbc:x?password=a1b&",
    "`a=", "'a='b=", "{", "(Password=a1b2;", "Server=(\"Password=abc;",
]


@pytest.mark.parametrize("piece", HOSTILE)
@pytest.mark.parametrize("path", ["app.js", "web.config"])
def test_a_one_line_megabyte_is_read_in_bounded_time(piece, path):
    line = "Server=db1;" + piece * (1_000_000 // len(piece))
    began = time.perf_counter()
    for name in ("connection_string_pairs", "config_add_setting"):
        _match_line(_rule(name), path, 1, line, None)
    assert time.perf_counter() - began < 15


CONFIG = f"""<?xml version="1.0"?>
<configuration>
  <connectionStrings>
    <add name="Erp" connectionString="Server=db1;Database=erp;User Id=sa;Password={PW};" />
  </connectionStrings>
  <appSettings>
    <add key="SmtpPassword" value="{PW}x" />
    <add key="ApiUrl" value="https://erp.internal.lan/api" />
  </appSettings>
</configuration>
"""


@pytest.mark.parametrize(("name", "text", "language"), [
    ("web.config", CONFIG, "xml"),
    ("App.Config", "\ufeff" + CONFIG, "xml"),
    ("NuGet.Config", "\n  <configuration/>", "xml"),
    ("rebar.config", "{deps, []}.\n", None),
    ("empty.config", "", None),
])
def test_an_xml_config_file_is_configuration(name, text, language):
    sample = text.encode("utf-8")
    assert detect_language(PurePosixPath(name), sample) == language
    found = classify(PurePosixPath(name), language, sample)
    assert (found == Classification.config) == (language == "xml")


def _tool(engagement, folder, files):
    folder.mkdir()
    for name, text in files.items():
        (folder / name).write_text(text, encoding="utf-8")
    ingest_tool(engagement, folder.name, str(folder), "files")
    return build_context(engagement, folder.name)


def test_a_config_file_is_scanned_and_its_passwords_kept_out_of_the_artifact(
        engagement, tmp_path):
    ctx = _tool(engagement, tmp_path / "erp", {"Web.config": CONFIG, "app.py": "x = 1\n"})
    for phase in (InventoryPhase(), GitPhase(), ScanPhase()):
        assert phase.run(ctx).status == PhaseStatus.ok
    stored = ctx.paths.scanner_findings.read_text(encoding="utf-8")
    assert PW not in stored
    findings = [f for f in json.loads(stored)["data"]["findings"]
                if f["evidence"][0]["path"] == "Web.config"]
    secrets = {(f["title"], f["severity"], f["evidence"][0]["line_start"])
               for f in findings if f["scanner"] == "secrets"}
    assert secrets == {
        ("Database connection string with embedded password", "critical", 4),
        ("Hardcoded credential in a configuration file", "critical", 7)}
    assert any(f["scanner"] == "hardcoded_infra" for f in findings)


def test_only_a_tool_with_a_config_file_is_inventoried_again(engagement, tmp_path, monkeypatch):
    with_config = _tool(engagement, tmp_path / "a", {"web.config": CONFIG})
    without = _tool(engagement, tmp_path / "b", {"app.py": "x = 1\n"})
    phase = InventoryPhase()
    before = phase.inputs_hash(with_config), phase.inputs_hash(without)
    monkeypatch.setattr(inventory, "XML_CONFIG", "before")
    assert phase.inputs_hash(with_config) != before[0]
    assert phase.inputs_hash(without) == before[1]


def test_a_one_line_megabyte_of_connection_strings_is_scanned_in_bounded_time(
        engagement, tmp_path):
    """Each password is its own finding, and hiding one on the line reads the line once."""
    line = "".join(f'"Server=db1;Uid=sa;Password=Not4Real{i:x}q" ' for i in range(24_000))
    assert len(line) > 1_000_000
    ctx = _tool(engagement, tmp_path / "big", {"web.config": f"<a>{line}</a>"})
    for phase in (InventoryPhase(), GitPhase()):
        assert phase.run(ctx).status == PhaseStatus.ok
    began = time.perf_counter()
    assert ScanPhase(scanners=[SecretsScanner()]).run(ctx).status == PhaseStatus.ok
    assert time.perf_counter() - began < 60
    found = read_artifact(ctx.paths.scanner_findings, ScannerFindings).data.findings
    assert len(found) == 24_000
    assert {f.evidence[0].excerpt for f in found} == {"[line redacted]"}
