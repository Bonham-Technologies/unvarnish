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
from unvarnish.scanners.hardcoded_infra import scrub_text
from unvarnish.scanners.line_mask import safe_excerpt
from unvarnish.scanners.secret_mask import ToolSecrets
from unvarnish.scanners.secrets import (
    SecretsScanner,
    _match_line,
    _rule,
    redact_line,
    redact_text,
    scan_history_lines,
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
    ("Db.java", f'String u = "jdbc:db2://db1:50000/erp:password={PW};user=app;";'),
    ("notes.txt", f"host=db1 dbname=erp user=app password={PW} port=5432"),
    ("notes.md", f"Use `Server=db1;Database=erp;Uid=sa;Pwd={PW}` to connect."),
    # outside quotes in source code: a comment, or a line of a longer string
    ("app.py", f"# Server=db1;Uid=sa;Pwd={PW}"),
    ("app.py", f"    Server=db1;Database=erp;Uid=sa;Pwd={PW};"),
    ("Db.cs", f"// old: Server=db1;Database=erp;Uid=sa;Pwd={PW};"),
    ("q.sql", f"-- Driver={{SQL Server}};Server=db1;Uid=sa;Pwd={PW};"),
    ("job.ps1", f"# Server=db1;Uid=sa;Pwd={PW}"),
    ("app.py", f"# host=db1 dbname=erp user=app password={PW}"),
    ("run.sh", f"host=db1 user=app password={PW} ./load.sh"),
    # one pair to a literal, on a line of its own
    ("db.py", f'    "PWD={PW};"'),
    ("Module1.bas", f'    & "Password={PW};" _'),
    ("Db.cs", f'conn += ";Pwd={PW}";'),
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
    "your password", "myPassword", "your-password-here", "@Password", "@db_password", "REDACTED",
    "{pw or ''}", '{cfg?.Pw ?? ""}', '{cfg["pw"]}', '{cfg.get("pw")}', "\\(pw)", "%[2]s",
    "([^", "[^", ".*?", "(.*?)", r"\S+", "[masked****]", "…[redacted 12 chars]", "…[redacted]",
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
    ("db.js", "host=t;password=u;b=2"),
    ("db.js", "host=rows[0];password=rows[1];b=2"),
    ("db.js", 'host=n.value;password=document.getElementById("p1").value;'),
    ("db.py", "# as in `host = cfg.host; password = cfg.password1`"),
    ("db.js", "host = h1; password = db_password1;"),
    ("db.js", "host=h1;password=getPw(1);"),
    ("db.cs", "string host=h1;string password=db_password1;"),
    ("db.sh", "server=$1;password=$2"),
    ("README.md", "host = cfg.host; password = cfg.password1;"),
    ("db.py", 'log("host=%s password=%s" % (h, p))'),
    ("db.py", 'connect(host="db1", password="short1")'),
    ("db.py", 'u = "https://web1/login?host=a1&password=Not4Real"'),
    ("db.py", 'u = "password=Not4Real-pw9"'),
    ("db.py", 'u = "password=Not4Real-pw9; expires=1"'),
    ("db.py", 'u = "PWD=%s;"'),
    ("db.py", 'print("host=%s password=%s\\n" % (h, p))'),
    ("db.c", 'printf("host=%s password=%s\\n", h, p);'),
    ("Db.java", 'System.out.printf("host=%s password=%s%n", h, p);'),
    ("db.py", 'c = "Server=%s;Uid=%s;Pwd=%s\\n" % (s, u, p)'),
    ("db.py", 'log.debug("Connecting: host=%s, user=%s, password=%s, db=%s", h, u, p, d)'),
    ("db.py", 'log.debug(f"Connecting: host={host}, password={password}, db={db}")'),
    ("db.py", 's = "host={}, user={}, password={}, db={}".format(h, u, p, d)'),
    ("db.py", 'return f"Cfg(host={self.host}, password={self.password})"'),
    ("db.py", 'return "Cfg(host=%r, password=%r)" % (h, p)'),
    ("Db.java", 'return String.format("Db[host=%s, user=%s, password=%s]", h, u, p);'),
    ("db.go", 'return fmt.Sprintf("Config{host=%s, password=%s}", h, p)'),
    ("Db.cs", 'return $"Db(Server={Server}, Password={Password})";'),
    ("Db.java", 'log.info("host={} password={}.", h, p);'),
    ("Db.cs", 'Console.WriteLine("Server={0}; Password={1}.", s, p);'),
    ("Db.cs", 'Console.WriteLine("Server={0};Password={1} could not be opened", s, p);'),
    ("db.js", 'log("host=" + h + ` user=${u} password=${p}, db=${d}`)'),
    ("db.js", 'log(`host=${h} password=${p}\\n`)'),
    ("db.py", r'''m = re.match(r"(?i)server=([\w.]+);pwd=([\w!@#]+)", s)'''),
    ("run.bat", "set C=Server=db1;Uid=sa;Pwd=!PW!"),
    ("run.sh", 'C="Server=db1;Uid=sa;Pwd=`cat pw1.txt`"'),
    ("Db.cs", 'c = $"Server=db1;Pwd={await GetPw()};X=1";'),
    ("appsettings.json", '"C": "Server=db1;Password=@Microsoft.KeyVault(SecretUri=https://v1/s);"'),
    # a field in brackets, a longer printf verb, and fields of other languages
    ("Db.java", 'log.debug("Connecting host=[{}] user=[{}] password=[{}]", h, u, p);'),
    ("db.c", 'printf("host=%s;password=[%s];", h, p);'),
    ("db.py", 's = "host=({}) password=({})".format(h, p)'),
    ("db.py", 's = f"host={h} password=[{p}]"'),
    *[("db.c", f'printf("host=%s password={verb}", h, p);')
      for verb in ("%.8s", "%+v", "%#v", "%ls", "%*s", "%-10.8s", "[%(pw)s]")],
    ("db.rs", 'println!("host={h} password={password:?}");'),
    ("db.rs", 'println!("host={:?} password={:#?}", h, p);'),
    ("Db.cs", 'c = $"Server=db1;Password={cfg.Password!};";'),
    ("Db.cs", 'c = $"Server=db1;Password={_config.GetValue<string>("Pw")};";'),
    ("Db.cs", 'c = $"Server=db1;Password={_config.GetValue<string>(name)};";'),
    ("Db.cs", 'c = $"Server=db1;Password={(string)p};";'),
    ("Db.cs", 'c = string.Format("Server={0};Password={0,10};", s);'),
    ("db.py", """s = f"host={h} password={'*' * len(p)}\""""),
    ("db.py", 's = f"host={h} password={p[:2]}***"'),
    ("db.rb", 'c = "host=%{h} password=%{p}"'),
    ("db.rb", 'c = "Server=db1;Password=#{ENV.fetch("PW")};"'),
    # part of a regular expression, and words in a message
    ("db.py", 'm = re.search(r"password=[A-Za-z0-9]+;", s)'),
    ("db.py", 'm = re.search(r"pwd=[a-z]{8,};", s)'),
    ("db.py", 'm = re.search(r"pwd=\\d+;", s)'),
    ("db.js", 'a = "password=required;"'),
    ("db.js", 'a = "password=yes;"'),
    ("db.py", 'log("host=db1 password=(hidden)")'),
    ("db.py", 'raise E("Server=...;Password=... is required")'),
    ("db.sh", 'mytool --host=db1 --password=Not4Real-pw9'),
    ("README.md", "HOST=db1 PASSWORD=Not4Real npm start"),
    ("README.md", "conn = connect(host=host, user=user, password=db_password1)"),
    ("README.md", "Call `connect(host=host, password=db_password1)` first."),
    ("db.py", "# as in `password=db_password1, host=host,` or `host=h; password=getpw(1)`"),
    ("README.md", "    user=user, password=get_password(), host=host)"),
    ("README.md", "    password=db_password1, host=host,"),
    ("README.md", "The driver= option and the password= option are 2 ways"),
    ("bin/tool", "host = h1; password = getpw(1)"),
    ("db.py", 'c = f"host={h} password={pw or 1} port=1"'),
    ("a.js", 's.replace(/(server=.*;password=)[^;]+/, "$1***")'),
    ("web.config", '<add key="ResetPassword" value="reset-password"/>'),
    ("web.config", '<add key="Secret" value="@Microsoft.KeyVault(VaultName=a;SecretName=b)"/>'),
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
    ('u = "jdbc:mysql://db1/erp?password=two words4&ssl=true"', "two words4"),
    ('c = "Server=db1;Password=MyPass!99;X=1"', "MyPass!99"),
    ('c = "Server=db1;Password=%s4Real;X=1"', "%s4Real"),
    ('c = "Server=db1;Password=!Pw4Real!;X=1"', "!Pw4Real!"),
    *[(f'c = "Server=db1;Password={pw};X=1"', pw)
      for pw in ("[Not4R]!9x", "(Not4R)!9x", "(hidden)9x", "[a-z]Not4R9", "{p}Not4R9", "...Not4R9",
                 "%.8sNot4R9", "***Not4R9", "yesNot4R9")],
    ('c = "Server=db1;Password={Not4Real9!};X=1"', "Not4Real9!"),
    ('log("host=%s password=Not4Real-x9\\n")', "Not4Real-x9\\n"),
    ('c = "Server=db1;Password=my-password-4Real;X=1"', "my-password-4Real"),
    ('c = "Server=db1;Password={Not4Real-x9;X=1"', "{Not4Real-x9"),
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
    'validationKey="0123456789abcdef', "decryptionKey = ",
]


@pytest.mark.parametrize("piece", HOSTILE)
@pytest.mark.parametrize("path", ["app.js", "web.config"])
def test_a_one_line_megabyte_is_read_in_bounded_time(piece, path):
    line = "Server=db1;" + piece * (1_000_000 // len(piece))
    began = time.perf_counter()
    for name in ("connection_string_pairs", "config_add_setting", "machine_key"):
        _match_line(_rule(name), path, 1, line, None)
    assert time.perf_counter() - began < 15


BLANKS = " " * 1_000_000


@pytest.mark.parametrize("line", [
    f'"Password=a{BLANKS}b!;Server=db1"', f'"Server=db1;Password={{{BLANKS}x!}};X=1"',
    f'"Server=db1;Password={{a{BLANKS}!}};X=1"', "host=db1 " + "password=a1b, " * 70_000,
    f'"Server=db1;Password=#{{{"}" * 5_000_000}x"',
], ids=["pairs", "field", "expression", "arguments", "braces"])
def test_a_value_of_a_megabyte_is_read_in_bounded_time(line):
    began = time.perf_counter()
    _match_line(_rule("connection_string_pairs"), "web.config", 1, line, None)
    assert time.perf_counter() - began < 15


def test_a_quote_in_a_url_password_leaves_no_tail_in_an_infrastructure_excerpt():
    line = 'u = "jdbc:postgresql://10.1.2.3/erp?user=app&password=Not4\'Real-pw9&ssl=true"'
    assert "Real-pw9" not in scrub_text(line)


@pytest.mark.parametrize("text", [f"use host=db1 and password={PW} here",
                                  f"connect(host=db1, password={PW}, port=1)"])
def test_free_text_is_masked_where_a_file_is_not_reported(text):
    assert scan_text("README.md", text) == []
    assert PW not in redact_text(text)


VALIDATION, DECRYPTION = "0123456789abcdef" * 4, "FEDCBA9876543210" * 3  # invented


@pytest.mark.parametrize("text", [
    f'<machineKey validationKey="{VALIDATION}" decryptionKey="{DECRYPTION}" validation="SHA1"/>',
    f'<machineKey\n  decryptionKey=\'{DECRYPTION},IsolateApps\'\n  validationKey="{VALIDATION}"/>',
])
def test_the_keys_of_a_machine_key_are_reported_and_masked(text):
    found = scan_text("web.config", text)
    assert {m.raw for m in found} == {VALIDATION, DECRYPTION}
    assert {_rule(m.rule).tag for m in found} == {"config_assignment"}
    for shown in (redact_text(text), safe_excerpt(text),
                  ToolSecrets().mask_text("web.config", text)):
        assert VALIDATION not in shown and DECRYPTION not in shown


def test_a_generated_machine_key_is_not_reported():
    line = ('<machineKey validationKey="AutoGenerate,IsolateApps" '
            'decryptionKey="AutoGenerate" validation="SHA1"/>')
    assert scan_text("web.config", line) == []


def test_a_setting_that_holds_a_connection_string_is_one_finding():
    line = f'<add key="DbPassword" value="Server=db1;Password={PW}"/>'
    assert [(m.rule, m.raw) for m in scan_text("web.config", line)] == [
        ("connection_string_pairs", PW)]


def test_a_removed_connection_string_is_found_in_history():
    diff = ["\x1eabc", "+++ b/web.config", "@@ -0,0 +1 @@",
            f'+<add name="E" connectionString="Server=db1;Uid=sa;Password={PW};" />',
            "\x1edef", "+++ b/README.md", "@@ -0,0 +1 @@",
            "+conn = connect(host=host, password=db_password1)"]
    assert [(m.path, m.raw) for m in scan_history_lines(diff)] == [("web.config", PW)]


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
