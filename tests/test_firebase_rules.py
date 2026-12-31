"""Firebase Security Rules in `client_exposure` (UNVAR-281)."""

from __future__ import annotations

import json
import time
from datetime import date
from pathlib import Path

import pytest
from typer.testing import CliRunner

from unvarnish.config import DEFAULT_SCANNER_OPTIONS
from unvarnish.phases.inventory import census_files
from unvarnish.scanners import firebase_rules
from unvarnish.scanners.base import ScanContext
from unvarnish.scanners.client_exposure import RULES, ClientExposureScanner, exposure_counts
from unvarnish.scanners.cwe import rule_cwe
from unvarnish.scanners.effort import EFFORT_RULES
from unvarnish.schemas.finding import Severity
from unvarnish.schemas.git import GitStats
from unvarnish.schemas.inventory import Census, CensusTotals, Dependencies, Metrics

TODAY = date(2026, 12, 31)
CLIENT = ("export const app = initializeApp({\n  apiKey: import.meta.env.VITE_FIREBASE_API_KEY,\n"
          "  authDomain: 'demo.firebaseapp.com',\n  projectId: 'demo',\n});\n")


def _scan(root: Path, files: dict[str, str], **options):
    for rel, text in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    ctx = ScanContext(
        tool="demo", source_root=root,
        census=Census(tool="demo", files=census_files(root), totals=CensusTotals()),
        metrics=Metrics(tool="demo", files=[]), git=GitStats(tool="demo", available=False),
        dependencies=Dependencies(tool="demo", dependencies=[]),
        options=DEFAULT_SCANNER_OPTIONS["client_exposure"] | options)
    scanner = ClientExposureScanner(today=TODAY)
    return scanner.run(ctx), scanner.notes


def _rule(finding) -> str:
    return finding.effort_note.rsplit("client_exposure.", 1)[1].rstrip(")")


def _by_rule(findings) -> dict:
    out = {_rule(f): f for f in findings}
    assert len(out) == len(findings)
    return out


def _firestore(body: str) -> str:
    return ("rules_version = '2';\nservice cloud.firestore {\n"
            "  match /databases/{database}/documents {\n" + body + "\n  }\n}\n")


def _storage(body: str) -> str:
    return ("rules_version = '2';\nservice firebase.storage {\n"
            "  match /b/{bucket}/o {\n" + body + "\n  }\n}\n")


@pytest.mark.parametrize("allow", [
    "allow read, write: if true;", "allow read, write;", "allow read, write: if (true);",
    "allow read, write: if request.auth != null || true;", "allow read, write",
    "allow read, write: if true // for now\n", "allow read, write:\n      if true;",
])
def test_an_open_firestore_wildcard_is_one_high_finding(tmp_path, allow):
    found, _ = _scan(tmp_path, {"firestore.rules": _firestore(
        f"    match /{{document=**}} {{\n      {allow}\n    }}")})
    assert [_rule(f) for f in found] == ["firestore_rules_open"]
    f = found[0]
    assert f.severity == Severity.high and f.cwe == ["CWE-862"]
    assert [(e.path, e.line_start) for e in f.evidence] == [("firestore.rules", 5)]
    assert "read, write on `/{document=**}`" in f.evidence[0].note


def test_an_open_database_root_is_high_and_a_nested_public_read_medium(tmp_path):
    found, _ = _scan(tmp_path, {"database.rules.json": (
        '{\n  // everything\n  "rules": {\n    ".read": true,\n    ".write": "true",\n'
        '    "posts": {\n      ".read": true,\n      "$id": { ".write": "auth.uid === $id" }\n'
        "    }\n  }\n}\n")})
    rules = _by_rule(found)
    assert set(rules) == {"database_rules_open", "firebase_rules_public_path"}
    high, medium = rules["database_rules_open"], rules["firebase_rules_public_path"]
    assert high.severity == Severity.high and high.cwe == ["CWE-862"]
    assert [e.line_start for e in high.evidence] == [4, 5]
    assert medium.severity == Severity.medium
    assert [e.line_start for e in medium.evidence] == [7]
    assert "`/posts`" in medium.evidence[0].note


def test_storage_rules_have_their_own_rule(tmp_path):
    found, _ = _scan(tmp_path, {"storage.rules": _storage(
        "    match /{allPaths=**} {\n      allow read, write: if true;\n    }\n"
        "    match /public/{file=**} {\n      allow read;\n    }\n"
        "    match /uploads/{file} {\n      allow write: if true;\n    }")})
    rules = _by_rule(found)
    assert set(rules) == {"storage_rules_open", "firebase_rules_public_path"}
    assert [e.line_start for e in rules["storage_rules_open"].evidence] == [5, 11]
    assert [e.line_start for e in rules["firebase_rules_public_path"].evidence] == [8]


@pytest.mark.parametrize("condition", [
    "request.auth != null", "request.auth.uid != null", "null != request.auth",
    "(request.auth != null && request.auth.uid != null)", "true && request.auth != null"])
def test_only_a_signed_in_check_on_a_wildcard_is_a_low_review_finding(tmp_path, condition):
    found, _ = _scan(tmp_path, {"firestore.rules": _firestore(
        f"    match /{{document=**}} {{ allow read, write: if {condition}; }}\n"
        "    match /config/site { allow read: if request.auth != null; }")})
    assert [_rule(f) for f in found] == ["firebase_rules_signed_in"]
    assert found[0].severity == Severity.low and "review" in found[0].tags
    assert found[0].cwe == ["CWE-863"] and len(found[0].evidence) == 1


def test_a_signed_in_check_in_the_database_rules(tmp_path):
    found, _ = _scan(tmp_path, {"database.rules.json": json.dumps(
        {"rules": {".read": "auth != null", ".write": "auth.uid != null"}})})
    assert [_rule(f) for f in found] == ["firebase_rules_signed_in"]


@pytest.mark.parametrize("condition,rule,words", [
    ("request.time < timestamp.date(2027, 1, 30)", "firebase_rules_dated", "until 2027-01-30"),
    ("timestamp.date(2027, 1, 30) > request.time", "firebase_rules_dated", "until 2027-01-30"),
    ("request.time < timestamp.date(2026, 12, 31)", "firebase_rules_expired",
     "expired on 2026-12-31"),
    ("request.time < timestamp.date(2025, 3, 1)", "firebase_rules_expired",
     "expired on 2025-03-01"),
])
def test_a_dated_rule_is_open_until_then_or_expired(tmp_path, condition, rule, words):
    found, _ = _scan(tmp_path, {"firestore.rules": _firestore(
        f"    match /{{document=**}} {{ allow read, write: if {condition}; }}")})
    assert [_rule(f) for f in found] == [rule]
    assert words in found[0].evidence[0].note
    assert found[0].severity == RULES[rule].severity


def test_a_dated_database_rule_is_read_in_milliseconds(tmp_path):
    found, _ = _scan(tmp_path, {"database.rules.json": json.dumps(
        {"rules": {".read": "now < 1801526400000", ".write": "now < 1600000000000"}})})
    rules = _by_rule(found)
    assert "until 2027-02-02" in rules["firebase_rules_dated"].evidence[0].note
    assert "expired on 2020-09-13" in rules["firebase_rules_expired"].evidence[0].note


@pytest.mark.parametrize("condition,kind", [
    ("request.time < timestamp.date(2020, 1, 1) || request.auth != null", "signed_in"),
    ("request.time < timestamp.date(2020, 1, 1) || request.auth.uid == uid", "checked"),
    ("request.time < timestamp.date(2027, 1, 1) || request.auth.uid == uid", "dated"),
    ("request.time < timestamp.date(2027, 1, 1) && request.auth.uid == uid", "checked"),
    ("true && false", "closed"), ("true || isAdmin()", "open"), ("isOpen()", "checked"),
    ("request.time < timestamp.date(2027, 13, 45)", "checked"), ("(((", "checked"),
    ("(" * 900 + "true" + ")" * 900, "checked"), ("", "checked"),
])
def test_conditions(condition, kind):
    assert firebase_rules.judge(condition, TODAY).kind == kind


def test_owner_rules_comments_and_functions_give_no_finding(tmp_path):
    found, notes = _scan(tmp_path, {
        "firestore.rules": _firestore(
            "    // match /{document=**} { allow read, write: if true; }\n"
            "    /* allow read, write: if true; */\n"
            "    function open() { return true; }\n"
            "    match /users/{uid} {\n"
            "      allow read, write: if request.auth.uid == uid;\n"
            "      allow create: if request.auth != null && request.auth.uid == uid;\n"
            "      allow delete: if resource.data.keys().hasOnly({'a': 1}) && false;\n"
            "      match /notes/{note} { allow read: if open(); }\n    }\n"
            "    match /{document=**} { allow read, write: if false; }"),
        "database.rules.json": '{"rules": {"users": {"$uid": {".read": "$uid === auth.uid", '
                               '/* ".write": true */ ".validate": true}}}}',
        "src/firebase.js": CLIENT})
    assert found == [] and notes == []


def test_a_client_config_with_no_rules_file_leaves_a_note(tmp_path):
    found, notes = _scan(tmp_path, {"lib/firebase.js": CLIENT})
    assert found == [] and len(notes) == 1
    assert "rules not checked" in notes[0].lower() and "`lib/firebase.js`" in notes[0]
    (tmp_path / "b").mkdir()
    assert _scan(tmp_path / "b", {"src/app.js": "const a = 1;\n"}) == ([], [])


def test_rules_paths_in_firebase_json_are_followed(tmp_path):
    open_rules = _firestore("    match /{document=**} { allow read: if true; }")
    found, notes = _scan(tmp_path, {
        "app/firebase.json": json.dumps({
            "firestore": [{"database": "(default)", "rules": "config/main.rules"}],
            "database": {"rules": "./config/rtdb.json"}, "storage": {"rules": "gone.rules"}}),
        "app/config/main.rules": open_rules,
        "app/config/rtdb.json": '{"rules": {".write": true}}',
        "other/unnamed.rules": open_rules})
    rules = _by_rule(found)
    assert {r: f.evidence[0].path for r, f in rules.items()} == {
        "firestore_rules_open": "app/config/main.rules",
        "database_rules_open": "app/config/rtdb.json"}
    assert len(notes) == 1 and "`app/gone.rules`" in notes[0]


def test_open_rules_count_as_open_tables_and_ignore_rules_switch_them_off(tmp_path):
    files = {"firestore.rules": _firestore(
        "    match /{document=**} {\n      allow read: if true;\n      allow write: if true;\n"
        "    }\n    match /posts/{id} { allow read; }")}
    found, _ = _scan(tmp_path, files)
    assert exposure_counts(found) == {"credentials": 0, "open_tables": 1}
    left, _ = _scan(tmp_path, files, ignore_rules=["firestore_rules_open"])
    assert [_rule(f) for f in left] == ["firebase_rules_public_path"]
    with pytest.raises(ValueError, match="ignore_rules"):
        _scan(tmp_path, files, ignore_rules=["no_such_rule"])


def test_every_rule_is_listed_with_severity_band_and_cwe(tmp_path, monkeypatch):
    from unvarnish.cli import app

    assert set(RULES) == set(EFFORT_RULES["client_exposure"])
    assert all(rule_cwe("client_exposure", r) for r in RULES)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("COLUMNS", "200")
    out = CliRunner().invoke(app, ["scanners", "list"]).output
    row = next(ln for ln in out.splitlines() if "storage_rules_open" in ln)
    assert "high" in row and "M" in row and "CWE-862" in row


@pytest.mark.parametrize("unit", ["match /{a=**} { ", "allow read: if ", "allow read", "{", "(",
                                  "match /", "'", "/*", "allow read,", '".read": ', "\n \n"])
@pytest.mark.parametrize("service", ["firestore", "database"])
def test_a_hostile_file_is_read_in_bounded_time(unit, service):
    start = time.perf_counter()
    firebase_rules.read_grants(unit * (300_000 // len(unit)), service, TODAY)
    assert time.perf_counter() - start < 5


@pytest.mark.parametrize("allow", [
    f"allow read, write: // {'x' * 150}\n if true;",
    f"allow read, write: if // {'x' * 150}\n true;",
    f"allow read, write: if true /* {'x' * 2100} */;",
    f"allow read, write // {'x' * 150}\n ;",
    f"allow read, // {'x' * 150}\n write: if true;"])
def test_a_long_comment_does_not_hide_an_open_rule(tmp_path, allow):
    found, _ = _scan(tmp_path, {"firestore.rules": _firestore(
        f"    match /{{document=**}} {{ {allow} }}")})
    assert [_rule(f) for f in found] == ["firestore_rules_open"]


def test_a_dated_read_of_one_path_says_until_and_not_expired(tmp_path):
    found, _ = _scan(tmp_path, {"firestore.rules": _firestore(
        "    match /posts/{id} { allow read: if request.time < timestamp.date(2027, 3, 1); }")})
    assert [_rule(f) for f in found] == ["firebase_rules_public_path"]
    assert "until 2027-03-01" in found[0].evidence[0].note


def test_a_signed_in_check_with_an_expired_date_is_expired():
    access = firebase_rules.judge(
        "request.auth != null && request.time < timestamp.date(2020, 1, 1)", TODAY)
    assert access.kind == "dated"


@pytest.mark.parametrize("condition", ["auth !== null", "null !== auth", "auth.uid !== null"])
def test_a_strict_signed_in_check_in_the_database_rules(tmp_path, condition):
    found, _ = _scan(tmp_path, {"database.rules.json": json.dumps(
        {"rules": {".read": condition}})})
    assert [_rule(f) for f in found] == ["firebase_rules_signed_in"]


def test_a_path_with_unprintable_characters_can_be_stored(tmp_path):
    found, notes = _scan(tmp_path, {
        "database.rules.json": '{"rules": {"a\\ud800\\u001b[31m`": {".read": true}}}',
        "firebase.json": '{"storage": {"rules": "b\\ud800.rules"}}'})
    assert len(found) == 1 and len(notes) == 1
    found[0].model_dump_json()
    notes[0].encode("utf-8")
    assert "\x1b" not in found[0].evidence[0].note


def test_a_missing_rules_path_is_redacted_and_cut(tmp_path):
    key = "AKIA" + "QWERTYUIOP234567"
    _, notes = _scan(tmp_path, {"firebase.json": json.dumps(
        {"firestore": {"rules": f"{key}/{'a' * 5000}"}})})
    assert len(notes) == 1 and key not in notes[0] and len(notes[0]) < 500


def test_a_firebase_json_with_a_byte_order_mark_is_read(tmp_path):
    found, _ = _scan(tmp_path, {
        "firebase.json": '\ufeff{"firestore": {"rules": "x.rules"}}',
        "x.rules": _firestore("    match /{document=**} { allow read; }")})
    assert [_rule(f) for f in found] == ["firestore_rules_open"]


def test_a_rule_on_a_very_long_line_is_reported_without_an_excerpt(tmp_path):
    rules = _firestore("match /{document=**} { allow read; } " + "// x" * 1000)
    found, _ = _scan(tmp_path, {"firestore.rules": rules})
    assert [_rule(f) for f in found] == ["firestore_rules_open"]
    evidence = found[0].evidence[0]
    assert evidence.excerpt is None and "`/{document=**}`" in evidence.note


def test_a_rules_file_too_large_to_read_is_named(tmp_path):
    _, notes = _scan(tmp_path, {
        "firestore.rules": " " * (firebase_rules.MAX_RULES_BYTES + 1), "src/firebase.js": CLIENT})
    assert len(notes) == 1 and "`firestore.rules`" in notes[0] and "too large" in notes[0]


@pytest.mark.parametrize("name,text", [
    ("firestore.rules", "service cloud.firestore {" + "match /a{allow read;" * 45_000),
    ("firestore.rules", "service cloud.firestore {match /{a=**} {" + "allow read;" * 80_000),
    ("firestore.rules", "service cloud.firestore {" + "".join(
        f"match /a{i}{{allow write;}}" for i in range(35_000))),
    ("firestore.rules", "service cloud.firestore {match /{a=**} {" + "allow read;" * 30 + "/*"
     + "".join(f" sb_secret_{i:020d}" for i in range(30_000)) + "*/}}"),
    ("database.rules.json", '{"rules":' + '{".read":true,"a":' * 50_000),
    ("database.rules.json", '{"rules":{"' + "k" * 400_000 + '":{' + '".read":true,' * 40_000),
    ("database.rules.json", '\\"' * 450_000)])
def test_a_hostile_file_is_scanned_in_bounded_time(tmp_path, name, text):
    start = time.perf_counter()
    _scan(tmp_path, {name: text})
    assert time.perf_counter() - start < 20
