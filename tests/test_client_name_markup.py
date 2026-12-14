"""UNVAR-193: a client or consultant name is literal text in the status title and in every
document, never Rich markup or Markdown."""
from typer.testing import CliRunner

from tests.test_compare_phase import _compare_stub, _two_tools
from unvarnish.cli import app
from unvarnish.engagement import Engagement
from unvarnish.export.pandoc import document_title
from unvarnish.phases.compare import run_comparison

runner = CliRunner()


def test_status_shows_a_client_name_that_looks_like_rich_markup(tmp_path):
    root = tmp_path / "smith"
    r = runner.invoke(app, ["init", str(root), "--client", "Smith [/Jones] LLP"])
    assert r.exit_code == 0, r.output
    r = runner.invoke(app, ["status", "-e", str(root)])
    assert r.exit_code == 0, r.output
    assert "Smith [/Jones] LLP" in r.output


def test_status_keeps_a_bracketed_tag_like_client_name(tmp_path):
    root = tmp_path / "tag"
    runner.invoke(app, ["init", str(root), "--client", "Acme [l] Ltd"])
    r = runner.invoke(app, ["status", "-e", str(root)])
    assert r.exit_code == 0, r.output
    assert "Acme [l] Ltd" in r.output


def test_documents_print_client_and_consultant_literally(tmp_path, synthetic_repo):
    eng = Engagement.create(tmp_path / "e", client="A [x](https://e.example) *b*",
                            consultant="C [y](https://c.example) _d_")
    stub = _compare_stub()
    _two_tools(eng, synthetic_repo, stub)
    run_comparison(eng, backend=stub)
    escaped_client = r"A \[x\](https\://e.example) \*b\*"
    escaped_consultant = r"C \[y\](https\://c.example) \_d\_"
    docs = [eng.comparison_doc, eng.brief_doc]
    for tool in ("alpha", "beta"):
        p = eng.tool_paths(tool)
        docs += [p.findings_doc, p.architecture_doc, p.requirements_doc]
    for doc in docs:
        text = doc.read_text(encoding="utf-8")
        assert "[x](https://e.example)" not in text, doc.name
        assert "[y](https://c.example)" not in text, doc.name
        assert escaped_client in text, doc.name
        assert escaped_consultant in text, doc.name


def test_export_title_reads_the_client_name_without_markdown_escapes():
    # pandoc takes `pagetitle` literally: the HTML <title> and the Word and PDF Title must not
    # carry the backslashes `plain` adds in the H1.
    md = r"# A \[x\](https\://e.example) \*b\* AT\&T C\:\\D: Leadership Brief" + "\n\nbody\n"
    expected = r"A [x](https://e.example) *b* AT&T C:\D: Leadership Brief"
    assert document_title(md, "brief") == expected
