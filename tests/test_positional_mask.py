"""Passwords given by position in Windows scripts, and the comments of the languages
UNVAR-280 made readable."""

from __future__ import annotations

import time

import pytest

from unvarnish.scanners import ai_usage, client_exposure, hidden_text
from unvarnish.scanners.hardcoded_infra import comment_line, find_infra, scrub_text
from unvarnish.scanners.line_mask import safe_excerpt
from unvarnish.scanners.positional_mask import mask_positional

VALUE = "Passw0rd" + "!Q9"
HOST = "files.corp.internal"


@pytest.mark.parametrize("line", [
    rf"net use Z: \\{HOST}\share {VALUE} /user:svc",
    rf"net use Z: \\{HOST}\share /user:svc {VALUE}",
    rf'net use \\{HOST}\share "{VALUE} two" /user:corp\svc /persistent:no',
    rf"@net.exe use %DRIVE% \\{HOST}\share {VALUE} /user:%WHO% >nul 2>&1",
    rf"net use X: \\{HOST}\a /user:a b1 && net use Y: \\{HOST}\b /user:b {VALUE}",
    rf'sh.Run "net use Z: \\{HOST}\share {VALUE} /user:svc", 0, True',
    rf"net user svc {VALUE} /add & ping {HOST}",
    f"schtasks /create /S {HOST} /U svc /P {VALUE} /TN nightly",
    f"schtasks /create /S {HOST} /RU svc /RP {VALUE}",
    f"cmdkey /add:{HOST} /user:svc /pass:{VALUE}",
    rf'net.MapNetworkDrive "Z:", "\\{HOST}\s", False, "svc", "{VALUE}"',
    rf'net.MapNetworkDrive "Z:\", "\\{HOST}\s\", False, "svc", "{VALUE}"',
    f'conn.Open "DSN={HOST}", "sa", "{VALUE}"',
    f'http.open "GET", "http://{HOST}/x", False, "svc", "{VALUE}"',
    f"$dbh = DBI->connect('dbi:Pg:host={HOST}', 'svc', '{VALUE}', {{ RaiseError => 1 }});",
    f'c.Credentials = New NetworkCredential("svc", "{VALUE}", "{HOST}")',
    f'Set s = locator.ConnectServer("{HOST}", "root\\cimv2", "svc", "{VALUE}")',
    f'Set o = ns.OpenDSObject("LDAP://{HOST}", "svc", "{VALUE}", 1)',
    f'http.SetCredentials "svc", "{VALUE}", 0 \' {HOST}',
    f'a.connect("{HOST}", "u", "x"); b.connect(\'{HOST}\', \'u\', \'{VALUE}\')',
])
def test_a_password_known_by_its_place_is_hidden(line):
    shown = safe_excerpt(line, scrub_text)
    assert VALUE not in shown
    assert "Passw0rd" not in shown
    assert "…" in shown


def test_an_escaped_quote_in_a_password_shows_nothing_of_it():
    line = f'conn.connect("{HOST}", "svc", "ab\\"{VALUE}")'
    assert mask_positional(line) == f'conn.connect("{HOST}", "svc", "…")'


@pytest.mark.parametrize("line", [
    rf"net use Z: \\{HOST}\share /user:svc /persistent:no",
    rf'net use Z: "\\{HOST}\share name" %PASS% /user:svc',
    "# net use of memory grows with each report",
    "The net user count rose.",
    'open(my $fh, "<", "/srv/app/list.txt") or die;',
    'codecs.open("/srv/app/list.txt", "r", "utf-8")',
    f'window.open("https://{HOST}/x", "_blank", "noopener")',
    f'rs.Open "select a from b", conn, 3, 3 \' {HOST}',
    f'sock.connect(("{HOST}", 8080))',
    "set /p NAME=Who",
])
def test_an_ordinary_line_is_unchanged(line):
    assert mask_positional(line) == line


@pytest.mark.parametrize("unit", ["open(", 'open("a",', "net use Z: ", "/pass ", 'connect("\\"',
                                  "net user a ", '"', 'open(\\"', 'connect(\\"'])
def test_a_long_line_is_read_in_bounded_time(unit):
    start = time.perf_counter()
    mask_positional(unit * (200_000 // len(unit)))
    assert time.perf_counter() - start < 1


def test_a_line_of_too_many_calls_is_hidden_from_where_reading_stops():
    line = "open(" * 4000 + f'http.open("GET", "http://{HOST}", 0, "svc", "{VALUE}")'
    assert VALUE not in mask_positional(line)


@pytest.mark.parametrize("show", [ai_usage.scrub, client_exposure.excerpt, hidden_text._excerpt])
def test_the_scanners_own_excerpts_hide_it_too(show):
    shown = show(rf"net use Z: \\{HOST}\share {VALUE} /user:svc")
    assert "Passw0rd" not in shown and HOST in shown


@pytest.mark.parametrize("language,line", [
    ("batch", "REM see {}"), ("batch", ":: see {}"), ("batch", "@rem {}"),
    ("vbscript", "' see {}"), ("visual_basic", "  ' see {}"), ("vba", "Rem {}"),
    ("razor", "@* see {} *@"), ("asp_net", "<%-- {} --%>"), ("erb", "<%# {} %>"),
    ("jinja", "{{# {} #}}"), ("handlebars", "{{{{! {} }}}}"),
])
def test_a_link_in_a_comment_is_documentation(language, line):
    text = line.format("https://wiki.contoso-tools.io/page")
    assert comment_line(text, language)
    assert find_infra(text, "a.x", language) == []
    assert not comment_line(text, "python")


def test_a_link_in_code_is_still_reported():
    line = 'curl https://api.contoso-tools.io/v1 -o out.json'
    assert [kind for kind, _, _ in find_infra(line, "a.bat", "batch")] == ["url"]
