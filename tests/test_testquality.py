"""How much each tool's tests check (UNVAR-180): test lines against source lines, test
functions counted with tree-sitter, assertion-free and skipped tests, and whether anything
runs the suite. All of it is read from the source; no test runs and no model is asked."""

from __future__ import annotations

import os
import subprocess
import time
from pathlib import Path

import pytest

from unvarnish.analysis import testquality
from unvarnish.analysis.languages import Classification
from unvarnish.analysis.testquality import (
    count_test_lines,
    find_test_runners,
    measure_test_functions,
)
from unvarnish.analysis.treesitter import grammar_cached
from unvarnish.phases.inventory import census_files
from unvarnish.scanners.base import ScanContext
from unvarnish.scanners.hygiene import HygieneScanner
from unvarnish.schemas.git import GitStats
from unvarnish.schemas.inventory import Census, CensusTotals, Dependencies, FileRecord, Metrics
from unvarnish.schemas.scan import ScannerFindings


def _need(*languages: str) -> None:
    missing = [lang for lang in languages if not grammar_cached(lang)]
    if missing:
        pytest.skip(f"grammar not cached: {missing} (run `unvarnish grammars fetch`)")


def _write(root: Path, files: dict[str, str]) -> Path:
    for rel, text in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    return root


def _census(root: Path, extra: list[FileRecord] = ()) -> Census:
    return Census(tool="t", files=[*census_files(root), *extra], totals=CensusTotals())


def _measure(tmp_path: Path, files: dict[str, str]):
    root = _write(tmp_path / "src", files)
    return measure_test_functions(_census(root), root)


def _by_name(measure) -> dict[str, object]:
    return {f.name: f for f in measure.functions}


# --- Python ---------------------------------------------------------------------------

PY_TESTS = '''\
import unittest

import pytest


def helper_checks(x):
    assert x


def calls_helper(x):
    helper_checks(x)


def test_assert():
    assert 1 + 1 == 2


def test_nothing():
    value = compute()
    # assert value == 3
    print("assert in a string")


def test_with_raises():
    with pytest.raises(ValueError):
        int("x")


def test_uses_helper():
    calls_helper(3)


@pytest.mark.parametrize("n", [1, 2, 3])
def test_param(n):
    pass


@pytest.mark.skip(reason="later")
def test_skipped_decorator():
    pass


def test_skipped_call():
    pytest.skip("not here")


def test_mock_assert(m):
    m.assert_called_once_with(1)


def not_a_test():
    pass


class TestThing(unittest.TestCase):
    def test_equal(self):
        self.assertEqual(1, 1)

    def test_empty(self):
        self.thing = 1

    def helper(self):
        pass


@unittest.skip("all off")
class TestOff:
    def test_off(self):
        pass


def outer():
    def test_nested():
        pass
'''


def test_python_functions_assertions_and_skips(tmp_path):
    _need("python")
    m = _measure(tmp_path, {"tests/test_a.py": PY_TESTS})
    fns = _by_name(m)
    assert set(fns) == {"test_assert", "test_nothing", "test_with_raises", "test_uses_helper",
                        "test_param", "test_skipped_decorator", "test_skipped_call",
                        "test_mock_assert", "test_equal", "test_empty", "test_off"}
    assert fns["test_assert"].asserts and fns["test_with_raises"].asserts
    assert fns["test_mock_assert"].asserts and fns["test_equal"].asserts
    # a same-file helper that asserts counts, through another helper too (fixed point)
    assert fns["test_uses_helper"].asserts
    # comments and strings never count as assertions
    assert not fns["test_nothing"].asserts and not fns["test_nothing"].skipped
    assert not fns["test_empty"].asserts
    # parametrised: one function, counted once
    assert not fns["test_param"].asserts
    assert fns["test_skipped_decorator"].skipped and fns["test_skipped_call"].skipped
    assert fns["test_off"].skipped
    free = sorted(f.name for f in m.assertion_free)
    assert free == ["test_empty", "test_nothing", "test_param"]
    assert m.skipped == 3
    assert m.measured == ["python"] and m.not_measured == []
    t = fns["test_nothing"]
    assert t.path == "tests/test_a.py" and (t.line_start, t.line_end) == (18, 21)


def test_conftest_helpers_and_fixture_apps_are_not_tests(tmp_path):
    _need("python")
    m = _measure(tmp_path, {
        "tests/conftest.py": "def make_client():\n    assert True\n",
        "tests/fixtures/app/main.py": "def run():\n    return 1\n",
        "tests/test_b.py": "def test_b():\n    assert make_client()\n",
    })
    assert [f.name for f in m.functions] == ["test_b"]


def test_python_assertion_names_end_at_a_word_boundary(tmp_path):
    """`checkout`, `expected_value` and `asyncio.ensure_future` are not assertions; a name
    that starts with the verb and goes on with `_` or a capital is. `check_output` counts:
    it raises when the command fails, and the finding errs towards silence."""
    _need("python")
    names = {"future": "asyncio.ensure_future(job())", "checkout": "repo.checkout('main')",
             "expected": "expected_value()", "checker": "checker.run()",
             "output": "subprocess.check_output(['x'])", "called": "m.assert_called_once()",
             "camel": "self.assertEqual(1, 1)", "verify": "verify(m)",
             "should": "should_be(1)", "check": "check(1)", "ensure": "ensure_ok(r)"}
    src = "".join(f"def test_{k}():\n    {call}\n\n" for k, call in names.items())
    fns = _by_name(_measure(tmp_path, {"tests/test_a.py": src}))
    free = {k for k in names if not fns[f"test_{k}"].asserts}
    assert free == {"future", "checkout", "expected", "checker"}


def test_long_helper_chains_and_deep_nesting_stay_fast(tmp_path):
    """A hostile file costs about linear time: an 8,000-helper chain defined in reverse
    order, and functions nested thousands deep."""
    _need("python", "javascript")
    n = 8000
    chain = (f"def test_a():\n    h{n - 1}()\n\n"
             + "".join(f"def h{i}():\n    h{i - 1}()\n\n" for i in range(n - 1, 0, -1))
             + "def h0():\n    assert 1\n")
    d = 4000
    nested = ('it("deep", () => {' + "f(() => {" * d + "g();" + "});" * d + "});\n"
              + 'it("named", () => {' + "const a = () => {" * 300 + "expect(1);"
              + "};" * 300 + "});\n")
    start = time.perf_counter()
    m = _measure(tmp_path, {"tests/test_a.py": chain, "test/a.test.js": nested})
    elapsed = time.perf_counter() - start
    fns = _by_name(m)
    assert fns["test_a"].asserts and not fns["deep"].asserts and fns["named"].asserts
    assert elapsed < 2, elapsed


# --- JavaScript and TypeScript ----------------------------------------------------------

JS_TESTS = '''\
const check = (v) => expect(v).toBeTruthy();
function verifyAll(v) { check(v); }

describe("suite", () => {
  beforeEach(() => { setup(); });
  it("expects", () => { expect(add(1, 2)).toBe(3); });
  it("asserts", () => { assert.equal(1, 1); });
  test("should", () => { x.should.equal(1); });
  it("chai", () => { chai.expect(1).to.equal(1); });
  it("nothing", async () => {
    await render();
    // expect(1).toBe(1)
  });
  it("helper", () => { verifyAll(1); });
  it.each([1, 2])("param %s", (n) => { run(n); });
  xit("xed", () => {});
  it.skip("skipped", () => {});
  it.todo("later");
  test.step;
});

describe.skip("off", () => {
  it("inside a skipped describe", () => {});
});
xdescribe("off too", () => {
  test("inside xdescribe", () => {});
});
'''


@pytest.mark.parametrize("ext,language", [("js", "javascript"), ("ts", "typescript"),
                                          ("tsx", "tsx")])
def test_javascript_family(tmp_path, ext, language):
    _need(language)
    m = _measure(tmp_path, {f"src/a.test.{ext}": JS_TESTS})
    fns = _by_name(m)
    assert set(fns) == {"expects", "asserts", "should", "chai", "nothing", "helper",
                        "param %s", "xed", "skipped", "later", "inside a skipped describe",
                        "inside xdescribe"}
    for name in ("expects", "asserts", "should", "chai", "helper"):
        assert fns[name].asserts, name
    assert sorted(f.name for f in m.assertion_free) == ["nothing", "param %s"]
    assert m.skipped == 5
    assert m.measured == [language]


def test_ava_and_tap_assertions_on_t_count(tmp_path):
    _need("javascript")
    m = _measure(tmp_path, {"test/a.test.js": (
        'test("is", t => { t.is(add(1, 2), 3); });\n'
        'test("deep", async (t) => { t.deepEqual(await get(), {}); });\n'
        'test("plan only", t => { t.plan(1); run(); });\n'
        'test("translate", () => { t("key"); });\n')})
    fns = _by_name(m)
    assert fns["is"].asserts and fns["deep"].asserts
    assert not fns["plan only"].asserts and not fns["translate"].asserts


# --- Go -------------------------------------------------------------------------------

GO_TESTS = '''\
package calc

import "testing"

func check(t *testing.T, v int) {
	if v != 1 {
		t.Errorf("got %d", v)
	}
}

func TestAdd(t *testing.T) {
	if Add(1, 2) != 3 {
		t.Fatal("bad")
	}
}

func TestNothing(t *testing.T) {
	err := run()
	_ = err.Error()
}

func TestSub(t *testing.T) {
	t.Run("case", func(t *testing.T) {
		assert.Equal(t, 1, Sub(2, 1))
	})
}

func TestHelper(t *testing.T) { check(t, 1) }

func TestRequire(tt *testing.T) { require.NoError(tt, run()) }

func TestGomega(t *testing.T) { g := NewWithT(t); g.Expect(1).To(Equal(1)) }

func TestSkip(t *testing.T) { t.Skip("slow") }

func TestMain(m *testing.M) { m.Run() }

func Testify(t *testing.T) {}
'''


def test_go_tests(tmp_path):
    _need("go")
    m = _measure(tmp_path, {"calc_test.go": GO_TESTS, "calc.go": "package calc\n"
                            "func TestLike(t *testing.T) {}\n"})
    fns = _by_name(m)
    assert set(fns) == {"TestAdd", "TestNothing", "TestSub", "TestHelper", "TestRequire",
                        "TestGomega", "TestSkip"}
    assert [f.name for f in m.assertion_free] == ["TestNothing"]
    assert fns["TestSkip"].skipped and m.skipped == 1


# --- Java -------------------------------------------------------------------------------

JAVA_TESTS = '''\
import org.junit.Test;

public class CalcTest {
  @Test public void adds() { assertEquals(3, Calc.add(1, 2)); }
  @Test public void nothing() { Calc.add(1, 2); }
  @Test(expected = IllegalStateException.class) public void throwsIt() { Calc.boom(); }
  @org.junit.jupiter.params.ParameterizedTest public void param(int n) { verify(mock).run(n); }
  @Test public void viaHelper() { checkIt(); }
  @Test @Ignore public void ignored() {}
  @Test public void plainAssert() { assert Calc.ok(); }
  private void checkIt() { Assertions.assertThat(1).isEqualTo(1); }
  public void notATest() {}
}
'''

JAVA_JUNIT3 = '''\
@Disabled
public class OldTest extends TestCase {
  public void testOne() { fail("x"); }
  public void helper() {}
}
'''


def test_java_tests(tmp_path):
    _need("java")
    m = _measure(tmp_path, {"src/test/java/CalcTest.java": JAVA_TESTS,
                            "src/test/java/OldTest.java": JAVA_JUNIT3})
    fns = _by_name(m)
    assert set(fns) == {"adds", "nothing", "throwsIt", "param", "viaHelper", "ignored",
                        "plainAssert", "testOne"}
    assert [f.name for f in m.assertion_free] == ["nothing"]
    assert fns["ignored"].skipped and fns["testOne"].skipped  # @Disabled on the class
    assert m.skipped == 2


def test_java_mockmvc_and_rest_assured_assert(tmp_path):
    _need("java")
    m = _measure(tmp_path, {"src/test/java/ApiTest.java": """\
public class ApiTest {
  @Test public void mvc() throws Exception {
    mvc.perform(get("/x")).andExpect(status().isOk());
  }
  @Test public void rest() { given().when().get("/x").then().statusCode(200); }
  @Test public void restBody() { when().get("/x").then().body("a", equalTo(1)); }
  @Test public void noThen() { client.body("x"); request.statusCode(); }
}
"""})
    fns = _by_name(m)
    assert fns["mvc"].asserts and fns["rest"].asserts and fns["restBody"].asserts
    assert [f.name for f in m.assertion_free] == ["noThen"]


def test_deeply_nested_classes_stay_fast(tmp_path):
    """Each enclosing class is looked at once, not once per method inside it."""
    _need("java", "c_sharp")
    d = 4000
    java = "@Disabled\n" + "".join(f"class C{i} {{ @Test void m{i}() {{ f(); }}\n"
                                     for i in range(d)) + "}\n" * d
    cs = "[Ignore]\n" + "".join(f"class C{i} {{ [Fact] void M{i}() {{ F(); }}\n"
                                  for i in range(d)) + "}\n" * d
    start = time.perf_counter()
    m = _measure(tmp_path, {"src/test/java/ATest.java": java, "Tests/ATests.cs": cs})
    elapsed = time.perf_counter() - start
    assert len(m.functions) == 2 * d and m.skipped == 2 * d
    assert elapsed < 2, elapsed


def test_methods_nested_without_a_class_between_stay_fast(tmp_path):
    """Java anonymous classes and C# local functions nest methods with no class_declaration
    between them; finding the enclosing class must not re-scan every ancestor (QC, UNVAR-180)."""
    _need("java", "c_sharp")
    d = 8000
    java = ("class ATest { @Test void m() { " + "new Object() { void m() { " * d + "foo();"
            + " } };" * d + " } }\n")
    cs = ("class ATests { [Fact] public void M() { " + "void L() { " * d + "Foo();"
          + " }" * d + " } }\n")
    start = time.perf_counter()
    m = _measure(tmp_path, {"src/test/java/ATest.java": java, "Tests/ATests.cs": cs})
    elapsed = time.perf_counter() - start
    assert len(m.functions) == 2
    assert elapsed < 2, elapsed


# --- C# -------------------------------------------------------------------------------

CS_TESTS = '''\
public class CalcTests {
  [Fact] public void Adds() { Assert.Equal(3, Calc.Add(1, 2)); }
  [Fact] public void Nothing() { Calc.Add(1, 2); }
  [Theory][InlineData(1)] public void Fluent(int n) { n.Should().Be(1); }
  [TestCase(1)][TestCase(2)] public void Cases(int n) { mock.Verify(m => m.Run(n)); }
  [Test, ExpectedException(typeof(System.Exception))] public void Throws() { Calc.Boom(); }
  [Fact(Skip = "slow")] public void Slow() {}
  [TestMethod] public void Helper() { CheckIt(); }
  [Xunit.Fact] public void Collection() { CollectionAssert.AreEqual(a, b); }
  private void CheckIt() { StringAssert.Contains("a", "b"); }
}

[Ignore]
public class OffTests {
  [Test] public void Off() {}
}
'''


def test_csharp_tests(tmp_path):
    _need("c_sharp")
    m = _measure(tmp_path, {"CalcTests.cs": CS_TESTS})
    fns = _by_name(m)
    assert set(fns) == {"Adds", "Nothing", "Fluent", "Cases", "Throws", "Slow", "Helper",
                        "Collection", "Off"}
    assert [f.name for f in m.assertion_free] == ["Nothing"]
    assert fns["Slow"].skipped and fns["Off"].skipped and m.skipped == 2


# --- Rust (UNVAR-227) -------------------------------------------------------------------
# No `_need("rust")`: these fail, never skip, where the grammar is missing.

RUST_LIB = """\
pub fn add(a: i32, b: i32) -> i32 { a + b }

#[cfg(test)]
fn check_sum(n: i32) { assert_eq!(n, 3); }

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adds() {
        assert_eq!(add(1, 2), 3);
        assert_ne!(add(1, 2), 4);
        assert!(add(0, 0) == 0);
    }

    #[test]
    fn nothing() {
        add(1, 2);
        let v = Some(1).expect("present");
        let _ = v;
    }

    /// Panics on purpose: the attribute is the check.
    #[test]
    #[should_panic(expected = "overflow")]
    fn panics() { add(i32::MAX, 1); }

    #[test]
    #[ignore = "slow"]
    fn ignored() {}

    #[test]
    #[cfg_attr(not(feature = "slow"), ignore)]
    fn configured() {}

    #[tokio::test]
    async fn tokio_helper() { check_sum(add(1, 2)); }

    #[test]
    fn debug_and_closure() { let f = || debug_assert!(true); f(); }

    #[test]
    fn mocked() { let mut m = MockStore::new(); m.expect_get().times(1); }

    #[cfg(test)]
    fn helper_only() {}
}
"""

RUST_INTEGRATION = """\
use calc::add;

#[test]
fn integration_adds() { pretty_assertions::assert_eq!(add(2, 2), 4); }

#[test]
fn integration_nothing() { add(2, 2); }
"""


def test_rust_tests_inline_and_integration(tmp_path):
    m = _measure(tmp_path, {"src/lib.rs": RUST_LIB, "tests/integration.rs": RUST_INTEGRATION,
                            "src/main.rs": "fn main() { assert!(true); }\n"})
    fns = _by_name(m)
    assert set(fns) == {"adds", "nothing", "panics", "ignored", "configured", "tokio_helper",
                        "debug_and_closure", "mocked", "integration_adds",
                        "integration_nothing"}
    assert sorted(f.name for f in m.assertion_free) == ["configured", "integration_nothing",
                                                         "nothing"]
    assert fns["panics"].asserts and not fns["panics"].skipped
    assert fns["tokio_helper"].asserts  # through the same-file helper check_sum
    assert fns["ignored"].skipped and m.skipped == 1  # cfg_attr(..., ignore) is no #[ignore]
    assert fns["adds"].path == "src/lib.rs" and fns["adds"].language == "rust"
    assert fns["integration_adds"].path == "tests/integration.rs"
    assert m.measured == ["rust"] and m.not_measured == []


def test_rust_attributes_are_matched_by_path_not_arguments(tmp_path):
    """`#[cfg(test)]` names `test` only in its arguments: a helper or module so marked is no
    test, and `#[cfg_attr(..., ignore)]` does not skip one."""
    m = _measure(tmp_path, {"src/lib.rs": """\
#[cfg(test)]
fn helper() {}

#[cfg(test)]
mod tests {
    #[cfg(test)]
    fn inner() { assert!(true); }

    #[test]
    #[cfg_attr(windows, ignore)]
    fn runs() {}

    #[my_crate::test]
    fn custom_runner() {}

    #[derive_test(ignore)]
    fn not_a_test() {}
}
"""})
    fns = _by_name(m)
    assert set(fns) == {"runs", "custom_runner"}
    assert not fns["runs"].skipped and m.skipped == 0
    assert sorted(f.name for f in m.assertion_free) == ["custom_runner", "runs"]


def test_rust_source_without_test_attributes_is_not_parsed(tmp_path, monkeypatch):
    asked: list[str] = []
    real = testquality.get_parser
    monkeypatch.setattr(testquality, "get_parser",
                        lambda language: asked.append(language) or real(language))
    m = _measure(tmp_path, {"src/lib.rs": "#[cfg(test)]\nfn t() { assert!(true); }\n",
                            "src/main.rs": "#[derive(Debug)]\nstruct A;\nfn main() {}\n"})
    assert m.functions == [] and m.measured == [] and m.not_measured == []
    assert asked == []


def test_rust_missing_grammar_is_named_for_inline_tests_too(tmp_path, monkeypatch):
    monkeypatch.setattr(testquality, "grammar_cached", lambda language: language != "rust")
    m = _measure(tmp_path, {"src/lib.rs": RUST_LIB})
    assert m.functions == [] and m.not_measured == ["rust (grammar not installed)"]
    m = _measure(tmp_path / "b", {"src/lib.rs": "fn plain() {}\n"})
    assert m.not_measured == []


def test_rust_many_tests_and_deep_modules_stay_fast(tmp_path):
    n, d = 4000, 2000
    flat = "".join(f"#[test]\nfn t{i}() {{ h{i}(); }}\nfn h{i}() {{ assert!(true); }}\n"
                   for i in range(n))
    deep = "mod m { " * d + "#[test] fn deep() { }" + " }" * d + "\n"
    start = time.perf_counter()
    m = _measure(tmp_path, {"src/lib.rs": flat, "src/deep.rs": deep})
    elapsed = time.perf_counter() - start
    assert len(m.functions) == n + 1
    assert [f.name for f in m.assertion_free] == ["deep"]
    assert elapsed < 2, elapsed


# --- languages not measured ---------------------------------------------------------------

def test_other_languages_are_named_not_measured(tmp_path):
    m = _measure(tmp_path, {"tests/CalcTest.kt": "@Test\nfun t() {}\n",
                            "spec/calc_spec.rb": "it 'x' do\nend\n",
                            "tests/fixtures/data.json": '{"a": 1}\n',
                            "tests/README.md": "# tests\n"})
    assert m.functions == []
    assert m.not_measured == ["kotlin", "ruby"]


def test_missing_grammar_is_not_measured_grammar_not_installed(tmp_path, monkeypatch):
    monkeypatch.setattr(testquality, "grammar_cached", lambda language: language != "python")
    asked: list[str] = []
    real = testquality.get_parser
    monkeypatch.setattr(testquality, "get_parser",
                        lambda language: asked.append(language) or real(language))
    m = _measure(tmp_path, {"tests/test_a.py": "def test_a():\n    pass\n",
                            "tests/CalcTest.kt": "fun t() {}\n"})
    assert m.functions == [] and "python" not in asked
    assert m.not_measured == ["kotlin", "python (grammar not installed)"]


# --- test lines ---------------------------------------------------------------------------

def test_count_test_lines_leaves_out_fixture_data_and_docs(tmp_path):
    root = _write(tmp_path / "src", {
        "tests/test_a.py": "def test_a():\n    assert 1\n",
        "tests/fixtures/big.json": '{\n"a": 1\n}\n',
        "tests/fixtures/conf.yaml": "a: 1\nb: 2\n",
        "tests/README.md": "# notes\n\nmore\n",
        "app.py": "x = 1\n",
    })
    census = _census(root)
    assert count_test_lines(census) == (1, 2)
    # an excluded test file does not count either
    census.files = [r.model_copy(update={"excluded": True}) if r.path == "tests/test_a.py"
                    else r for r in census.files]
    assert count_test_lines(census) == (0, 0)


# --- runners ----------------------------------------------------------------------------

def _runners(tmp_path: Path, files: dict[str, str], extra: list[FileRecord] = ()):
    root = _write(tmp_path / "src", files)
    return find_test_runners(_census(root, extra), root)


@pytest.mark.parametrize("files,runner", [
    ({".github/workflows/ci.yml": "jobs:\n  t:\n    steps:\n      - run: pytest -q\n"},
     ".github/workflows/ci.yml"),
    ({".gitlab-ci.yml": "test:\n  script:\n    - go test ./...\n"}, ".gitlab-ci.yml"),
    ({"Jenkinsfile": "sh 'mvn -B clean verify'\n"}, "Jenkinsfile"),
    ({"package.json": '{"scripts": {"test": "vitest run"}}'}, "package.json"),
    ({"Makefile": "check:\n\tpython -m pytest\n"}, "Makefile"),
    ({"tox.ini": "[testenv]\ncommands = pytest {posargs}\n"}, "tox.ini"),
    ({"noxfile.py": "def tests(session):\n    session.run('pytest')\n"}, "noxfile.py"),
    ({"pyproject.toml": "[tool.poe.tasks]\ntest = 'pytest -q'\n"}, "pyproject.toml"),
    ({"composer.json": '{"scripts": {"test": ["phpunit"]}}'}, "composer.json"),
    ({"justfile": "test:\n    cargo test\n"}, "justfile"),
    ({"Taskfile.yml": "tasks:\n  test:\n    cmds:\n      - dotnet test\n"}, "Taskfile.yml"),
    ({"web/package.json": '{"scripts": {"test": "jest"}}'}, "web/package.json"),
    # a CI step that runs a script named for tests
    ({".github/workflows/ci.yml": "steps:\n  - run: ./scripts/run_tests.sh\n"},
     ".github/workflows/ci.yml"),
    ({".circleci/config.yml": "steps:\n  - run: bash test.sh --fast\n"},
     ".circleci/config.yml"),
    # an install in the same step does not hide the run that follows it
    ({".github/workflows/ci.yml": "steps:\n  - run: pip install pytest && pytest -q\n"},
     ".github/workflows/ci.yml"),
    ({".travis.yml": "install:\n  - npm install jest\nscript:\n  - npx jest\n"},
     ".travis.yml"),
    ({"tox.ini": "[testenv]\ndeps =\n    pytest\ncommands =\n    coverage run -m pytest\n"},
     "tox.ini"),
])

def test_runner_found(tmp_path, files, runner):
    r = _runners(tmp_path, files)
    assert r.runners == [runner]


@pytest.mark.parametrize("command", [
    "python manage.py test", "./manage.py test", "bin/rails test", "php artisan test",
    "ng test --watch=false", "pnpm -r test", "pnpm --filter app test", "npx turbo run test",
    "npx nx test app", "lerna run test", "yarn workspaces foreach run test", "node --test",
    "just test", "task test", "hatch test", "hatch run test", "sbt test", "bazel test //...",
    "flutter test", "xcodebuild -scheme App test", "gotestsum ./...", "cargo nextest run",
    "vendor/bin/pest", "python -m coverage run -m unittest discover",
    "cd api && python manage.py test", "CI=1 bin/rails test",
])
def test_common_test_commands_are_runners(tmp_path, command):
    r = _runners(tmp_path, {".github/workflows/ci.yml": f"steps:\n  - run: {command}\n"})
    assert r.runners == [".github/workflows/ci.yml"], command


@pytest.mark.parametrize("text", [
    "steps:\n  - run: docker build -t test .\n",
    "steps:\n  - run: cat test.py\n",
    "steps:\n  - run: test -f x && echo ok\n",
    "steps:\n  - run: if test -f x; then echo ok; fi\n",
    "steps:\n  - run: '[ -d test ] || mkdir -p test'\n",
    "steps:\n  - run: echo test\n  - run: cd test\n  - run: git checkout test\n",
    "steps:\n  - run: pip install test && pipenv install pytest\n",
    "stages:\n  - build\n  - test\nunit:\n  stage: test\n  variables:\n"
    "    NODE_ENV: test\n  script:\n    - npm ci\n",
    "on:\n  push:\n    branches:\n      - test\njobs:\n  test:\n    needs: [test]\n",
])
def test_test_words_that_run_nothing(tmp_path, text):
    assert _runners(tmp_path, {".github/workflows/ci.yml": text}).runners == []


def test_ci_through_self_referencing_scripts_stays_fast(tmp_path):
    n = 2000
    script = " && ".join(["npm run a"] * n)
    files = {"package.json": '{"scripts": {"a": "' + script + '", "b": "make b"}}',
             "Makefile": "b:\n\t" + " ".join(["$(MAKE) b"] * 50) + "\n",
             ".github/workflows/ci.yml": "steps:\n" + "  - run: npm run a\n" * n
             + "  - run: make b\n" * n}
    start = time.perf_counter()
    r = _runners(tmp_path, files)
    assert r.runners == [] and time.perf_counter() - start < 2


@pytest.mark.parametrize("files", [
    {".github/workflows/lint.yml": "steps:\n  - run: ruff check .\n  - run: ls tests/\n"},
    {"package.json": '{"scripts": {"test": "echo \\"Error: no test specified\\" && exit 1"},'
                     ' "devDependencies": {"jest": "^29"}}'},
    {".github/workflows/ci.yml": "steps:\n  # - run: pytest\n  - run: echo hi  # pytest\n"},
    {"package.json": "{not json"},
    {"pom.xml": "<project><build>test</build></project>\n"},
    {"pyproject.toml": "[project]\nname = 'x'\n[tool.pytest.ini_options]\naddopts = '-q'\n"},
    {"tox.ini": "[flake8]\nmax-line-length = 100\n"},
    # a fixture app under tests/ is not the tool's own pipeline
    {"tests/fixtures/app/package.json": '{"scripts": {"test": "jest"}}'},
    # installing a runner, or naming one, does not run it
    {".github/workflows/ci.yml": "steps:\n  - name: Install pytest\n"
                                 "    run: python -m pip install -U pytest tox\n"},
    {".github/workflows/ci.yml": "steps:\n  - run: npm install --save-dev jest\n"
                                 "  - run: yarn add -D vitest; pnpm add mocha\n"
                                 "  - run: uv add --dev pytest && pipx install tox\n"
                                 "  - run: gem install rspec | composer require phpunit\n"},
    {"package.json": '{"scripts": {"setup": "npm i -D jest", "build": "tsc"}}'},
    {"tox.ini": "[testenv]\ndeps =\n    pytest\n    pytest-cov\ncommands = python app.py\n"},
    {"Taskfile.yml": "tasks:\n  lint:\n    desc: lint before pytest\n    cmds:\n      - ruff\n"},
])
def test_no_runner(tmp_path, files):
    assert _runners(tmp_path, files).runners == []


def test_ci_resolves_npm_run_and_make_through_scripts(tmp_path):
    r = _runners(tmp_path, {
        ".github/workflows/ci.yml": "steps:\n  - run: npm run ci\n",
        "package.json": '{"scripts": {"ci": "npm run lint && npm run unit",'
                        ' "unit": "node build.js", "lint": "eslint ."}}',
    })
    assert r.runners == []  # no script runs a test
    r = _runners(tmp_path / "b", {
        ".github/workflows/ci.yml": "steps:\n  - run: npm run ci\n",
        "package.json": '{"scripts": {"ci": "npm run lint && npm run unit",'
                        ' "unit": "mocha", "lint": "eslint ."}}',
    })
    assert r.runners == [".github/workflows/ci.yml", "package.json"]
    r = _runners(tmp_path / "c", {
        ".github/workflows/ci.yml": "steps:\n  - run: make ci\n",
        "Makefile": "ci: lint\n\t$(MAKE) unit\nunit:\n\tgo test ./...\n",
    })
    assert ".github/workflows/ci.yml" in r.runners


def test_files_read_are_listed_ci_first(tmp_path):
    r = _runners(tmp_path, {"package.json": '{"scripts": {}}',
                            ".github/workflows/lint.yml": "steps:\n  - run: ruff check\n",
                            "a/Makefile": "all:\n\techo\n"})
    assert r.read == [".github/workflows/lint.yml", "a/Makefile", "package.json"]
    assert r.runners == [] and not r.capped and r.skipped == []


def test_oversized_file_is_skipped_and_named(tmp_path, monkeypatch):
    monkeypatch.setattr(testquality, "MAX_RUNNER_FILE_BYTES", 100)
    r = _runners(tmp_path, {".github/workflows/ci.yml": "# pad\n" * 30 + "run: pytest\n"})
    assert r.runners == [] and r.skipped == [".github/workflows/ci.yml"]


def test_file_cap_is_reported(tmp_path, monkeypatch):
    monkeypatch.setattr(testquality, "MAX_RUNNER_FILES", 2)
    r = _runners(tmp_path, {f"p{i}/package.json": "{}" for i in range(4)})
    assert r.capped and len(r.read) == 2


def _record(path: str, language: str | None = "yaml") -> FileRecord:
    return FileRecord(path=path, bytes=10, lines=1, language=language,
                      classification=Classification.config, excluded=False,
                      exclusion_reason=None)


def test_symlinks_pointing_outside_the_tool_are_not_read(tmp_path):
    outside = _write(tmp_path / "outside", {
        "workflows/ci.yml": "steps:\n  - run: pytest\n",
        "package.json": '{"scripts": {"test": "jest"}}',
    })
    root = tmp_path / "src"
    (root / ".github").mkdir(parents=True)
    os.symlink(outside / "workflows", root / ".github" / "workflows")
    os.symlink(outside / "package.json", root / "package.json")
    # the census never lists a symlink; even when a record names one, it is not read
    census = _census(root, [_record(".github/workflows/ci.yml"),
                            _record("package.json", "json")])
    r = find_test_runners(census, root)
    assert r.runners == [] and r.read == []


def test_excluded_records_are_not_read(tmp_path):
    root = _write(tmp_path / "src", {"node_modules/x/package.json":
                                     '{"scripts": {"test": "jest"}}'})
    census = _census(root)
    assert all(r.excluded for r in census.files)  # node_modules is census-excluded
    assert find_test_runners(census, root).runners == []


# --- the hygiene scanner ------------------------------------------------------------------

def _ctx(root: Path, census: Census | None = None, **options) -> ScanContext:
    return ScanContext(tool="t", source_root=root, census=census or _census(root),
                       metrics=Metrics(tool="t", files=[]),
                       git=GitStats(tool="t", available=False),
                       dependencies=Dependencies(tool="t", dependencies=[]),
                       options=options)


def _hygiene(tmp_path: Path, files: dict[str, str], **options):
    root = _write(tmp_path / "src", {"README.md": "# x\n", "LICENSE": "MIT\n",
                                     "ruff.toml": "\n", **files})
    scanner = HygieneScanner()
    findings = scanner.run(_ctx(root, **options))
    return scanner, {f.title: f for f in findings}


def test_assertion_free_finding(tmp_path):
    _need("python")
    scanner, found = _hygiene(tmp_path, {
        ".github/workflows/ci.yml": "steps:\n  - run: pytest\n",
        "tests/test_a.py": "def test_ok():\n    assert 1\n\n\ndef test_b():\n    pass\n\n\n"
                           "def test_a():\n    pass\n",
        "tests/CalcTest.kt": "fun t() {}\n",
        "app.py": "x = 1\n" * 9,
    })
    f = found["Tests that assert nothing"]
    assert f.severity == "low" and f.effort == "S"
    assert f.tags == ["group:assertion_free", "count:2"]
    assert [(e.path, e.line_start, e.line_end, e.note) for e in f.evidence] == [
        ("tests/test_a.py", 5, 6, "`test_b` has no assertion"),
        ("tests/test_a.py", 9, 10, "`test_a` has no assertion")]
    assert "kotlin" in f.summary
    assert "Tests not run by any pipeline or script" not in found
    q = scanner.test_quality
    assert (q.test_files, q.test_lines, q.functions, q.assertion_free, q.skipped) == (
        2, 11, 3, 2, 0)
    assert q.measured_languages == ["python"] and q.not_measured == ["kotlin"]
    assert q.runners == [".github/workflows/ci.yml"]


def test_assertion_free_evidence_is_capped_and_names_are_cut(tmp_path):
    _need("python")
    long = "test_" + "x" * 120
    body = "".join(f"def test_{i:02d}():\n    pass\n\n" for i in range(5))
    _, found = _hygiene(tmp_path, {".github/workflows/ci.yml": "run: pytest\n",
                                   "tests/test_a.py": body + f"def {long}():\n    pass\n"},
                        max_evidence=3)
    f = found["Tests that assert nothing"]
    assert len(f.evidence) == 3 and f.tags[1] == "count:6"
    _, found = _hygiene(tmp_path / "b", {".github/workflows/ci.yml": "run: pytest\n",
                                         "tests/test_a.py": f"def {long}():\n    pass\n"})
    note = found["Tests that assert nothing"].evidence[0].note
    assert note == f"`{long[:80]}` has no assertion"



def test_an_unnamed_test_is_cited_as_unnamed(tmp_path):
    _need("javascript")
    _, found = _hygiene(tmp_path, {".github/workflows/ci.yml": "run: npx jest\n",
                                   "test/a.test.js": 'it("", () => { run(); });\n'})
    note = found["Tests that assert nothing"].evidence[0].note
    assert note == "`<unnamed>` has no assertion"


def test_max_evidence_must_be_positive(tmp_path):
    with pytest.raises(ValueError, match="max_evidence"):
        _hygiene(tmp_path, {}, max_evidence=0)


def test_tests_not_run_finding(tmp_path):
    _need("python")
    _, found = _hygiene(tmp_path, {
        ".github/workflows/lint.yml": "steps:\n  - run: ruff check .\n",
        "tests/test_a.py": "def test_a():\n    assert 1\n",
    })
    f = found["Tests not run by any pipeline or script"]
    assert f.severity == "medium" and f.effort == "S"
    assert "No CI file or package script was found that runs them" in f.summary
    assert "`.github/workflows/lint.yml`" in f.summary
    assert "No continuous integration configuration" not in found


def test_no_ci_and_no_script_fire_both(tmp_path):
    _need("python")
    _, found = _hygiene(tmp_path, {"tests/test_a.py": "def test_a():\n    assert 1\n"})
    assert "No continuous integration configuration" in found
    assert "Tests not run by any pipeline or script" in found


def test_new_rules_are_silent_when_there_are_no_tests(tmp_path):
    scanner, found = _hygiene(tmp_path, {"app.py": "x = 1\n"})
    assert "No automated tests" in found
    assert "Tests that assert nothing" not in found
    assert "Tests not run by any pipeline or script" not in found
    assert scanner.test_quality is not None and scanner.test_quality.test_lines == 0


def test_test_quality_failure_leaves_the_other_findings(tmp_path, monkeypatch):
    def boom(*a, **k):
        raise RuntimeError("broken")

    monkeypatch.setattr("unvarnish.scanners.hygiene.measure_test_functions", boom)
    scanner, found = _hygiene(tmp_path, {"tests/test_a.py": "def test_a():\n    pass\n"})
    assert "No continuous integration configuration" in found
    assert "Tests that assert nothing" not in found
    assert scanner.test_quality is None


def test_inline_only_rust_crate_has_tests(tmp_path):
    """A crate whose only tests are `#[cfg(test)]` modules in `src/` has tests: no "No
    automated tests" finding, its empty test is listed, and the documents count it."""
    from unvarnish.render.findings import suite_numbers

    scanner, found = _hygiene(tmp_path, {"src/lib.rs": RUST_LIB})
    assert "No automated tests" not in found
    f = found["Tests that assert nothing"]
    assert [(e.path, e.note) for e in f.evidence] == [
        ("src/lib.rs", "`nothing` has no assertion"),
        ("src/lib.rs", "`configured` has no assertion")]
    q = scanner.test_quality
    assert (q.test_files, q.test_lines, q.functions, q.assertion_free, q.skipped) == (
        0, 0, 8, 2, 1)
    census = _census(tmp_path / "src")
    scan = ScannerFindings(tool="t", test_quality=q)
    assert suite_numbers(census, scan)["functions"] == "8; 2 with no assertion; 1 skipped"


def test_inline_only_crate_falls_back_when_the_measure_fails(tmp_path, monkeypatch):
    """The early measure failing leaves today's behaviour: the file-only `no_tests` decides,
    test_quality is None and the other hygiene findings stand."""
    def boom(*a, **k):
        raise RuntimeError("broken")

    monkeypatch.setattr("unvarnish.scanners.hygiene.measure_test_functions", boom)
    scanner, found = _hygiene(tmp_path, {"src/lib.rs": RUST_LIB})
    assert "No automated tests" in found
    assert "No continuous integration configuration" in found
    assert "Tests that assert nothing" not in found
    assert scanner.test_quality is None


def test_the_measure_runs_once_per_scan(tmp_path, monkeypatch):
    calls: list[str] = []
    real = measure_test_functions
    monkeypatch.setattr("unvarnish.scanners.hygiene.measure_test_functions",
                        lambda census, root: calls.append("x") or real(census, root))
    _hygiene(tmp_path, {"src/lib.rs": RUST_LIB, "tests/it.rs": RUST_INTEGRATION})
    assert calls == ["x"]


def test_test_quality_resets_between_runs(tmp_path, monkeypatch):
    scanner, _ = _hygiene(tmp_path, {"tests/test_a.py": "def test_a():\n    pass\n"})
    assert scanner.test_quality is not None
    monkeypatch.setattr("unvarnish.scanners.hygiene.find_test_runners",
                        lambda *a: (_ for _ in ()).throw(RuntimeError("x")))
    root = tmp_path / "src"
    scanner.run(_ctx(root))
    assert scanner.test_quality is None


def test_nothing_is_executed_and_no_model_is_asked(tmp_path, monkeypatch):
    """Criterion 7: no test runs, no process starts, no model is called, no grammar is
    downloaded."""
    _need("python", "javascript")

    def refuse(*a, **k):
        raise AssertionError("must not be called")

    monkeypatch.setattr(subprocess, "run", refuse)
    monkeypatch.setattr(subprocess, "Popen", refuse)
    monkeypatch.setattr(os, "system", refuse)
    import tree_sitter_language_pack as pack

    for name in ("download", "download_all", "download_group", "prefetch"):
        assert hasattr(pack.Pack, name), f"the pack's download API moved: guard {name} anew"
        monkeypatch.setattr(pack.Pack, name, refuse)
    from unvarnish.model.anthropic_backend import AnthropicBackend
    from unvarnish.model.openai_backend import OpenAICompatibleBackend

    for backend in (AnthropicBackend, OpenAICompatibleBackend):
        monkeypatch.setattr(backend, "complete", refuse)
        monkeypatch.setattr(backend, "__init__", refuse)
    scanner, found = _hygiene(tmp_path, {
        "package.json": '{"scripts": {"test": "jest"}}',
        "tests/test_a.py": "import subprocess\n\ndef test_a():\n    subprocess.run(['x'])\n",
        "web/a.test.js": "it('x', () => { run(); });\n",
    })
    assert scanner.test_quality.functions == 2
    assert "Tests that assert nothing" in found


def test_old_scanner_findings_without_test_quality_still_load():
    raw = {"tool": "t", "findings": [], "scanners_run": ["hygiene"]}
    out = ScannerFindings.model_validate(raw)
    assert out.test_quality is None
    assert "test_quality" not in out.model_dump()


# --- the documents and the comparison -------------------------------------------------------

def _quality(**kw):
    from unvarnish.schemas.scan import SuiteQuality

    return SuiteQuality(**{"test_files": 2, "test_lines": 1200, "functions": 20,
                           "assertion_free": 3, "skipped": 1, **kw})


def test_lines_ratio_text():
    from unvarnish.analysis.testquality import lines_ratio

    assert lines_ratio(1200, 2850) == "0.42"
    assert lines_ratio(0, 2850) == "0.00"
    assert lines_ratio(1200, 0) == "—"


def _census_with(tmp_path, files):
    root = _write(tmp_path / "src", files)
    return _census(root)


def test_findings_numbers_rows(tmp_path):
    from unvarnish.render.findings import suite_numbers

    census = _census_with(tmp_path, {"app.py": "x = 1\n" * 4,
                                     "tests/test_a.py": "def test_a():\n    pass\n"})
    scan = ScannerFindings(tool="t", test_quality=_quality(not_measured=["rust"]))
    n = suite_numbers(census, scan)
    assert n["lines"] == "2 / 4 (0.50)"
    assert n["functions"] == "20; 3 with no assertion; 1 skipped; not measured: rust"
    assert suite_numbers(census, ScannerFindings(tool="t"))["functions"] == "not checked"
    bare = _census_with(tmp_path / "b", {"app.py": "x = 1\n" * 4})
    n = suite_numbers(bare, ScannerFindings(tool="t", test_quality=_quality(functions=0)))
    assert n == {"lines": "0 / 4", "functions": "none"}
    assert suite_numbers(bare, ScannerFindings(tool="t"))["functions"] == "none"
    # inline tests (Rust's `#[cfg(test)]` modules) without test lines are still counted
    n = suite_numbers(bare, ScannerFindings(tool="t", test_quality=_quality()))
    assert n == {"lines": "0 / 4", "functions": "20; 3 with no assertion; 1 skipped"}


def test_findings_numbers_without_test_lines_stay_none_for_other_languages(tmp_path):
    """Only an inline language's unmeasured tests turn "none" into a count (UNVAR-227): an
    empty test file of another language reads "none", as before."""
    from unvarnish.render.findings import suite_numbers

    census = _census_with(tmp_path, {"app.py": "x = 1\n" * 4, "tests/CalcTest.kt": "",
                                     "tests/test_a.py": ""})
    for not_measured in (["kotlin"], ["python (grammar not installed)"]):
        q = _quality(test_files=2, test_lines=0, functions=0, assertion_free=0, skipped=0,
                     not_measured=not_measured)
        n = suite_numbers(census, ScannerFindings(tool="t", test_quality=q))
        assert n == {"lines": "0 / 4", "functions": "none"}
    q = _quality(test_lines=0, functions=0, assertion_free=0, skipped=0,
                 not_measured=["rust (grammar not installed)"])
    n = suite_numbers(census, ScannerFindings(tool="t", test_quality=q))
    assert n["functions"] == ("0; 0 with no assertion; 0 skipped; "
                              "not measured: rust (grammar not installed)")


def _row(tmp_path, quality):
    from unvarnish.analysis.comparison import risk_row

    census = _census_with(tmp_path, {"app.py": "x = 1\n" * 4,
                                     "tests/test_a.py": "def test_a():\n    pass\n"})
    return risk_row("t", census, Metrics(tool="t", files=[]), GitStats(tool="t", available=False),
                    ScannerFindings(tool="t", test_quality=quality), None,
                    Dependencies(tool="t", dependencies=[]))


def test_risk_row_and_comparison_rows(tmp_path):
    from types import SimpleNamespace

    from unvarnish.render.comparison import _risk_measures

    row = _row(tmp_path, _quality())
    assert (row.test_lines, row.test_functions, row.assertion_free_tests,
            row.skipped_tests) == (2, 20, 3, 1)
    unchecked = _row(tmp_path / "b", None)
    assert unchecked.test_lines == 2 and unchecked.test_functions is None
    old = row.model_copy(update={"test_lines": None, "test_functions": None,
                                 "assertion_free_tests": None, "skipped_tests": None})
    bare = row.model_copy(update={"test_lines": 0, "test_functions": 0})
    inline = row.model_copy(update={"test_lines": 0})
    measures = _risk_measures(SimpleNamespace(risk_table=[row, unchecked, old, bare, inline]))
    labels = [m["label"] for m in measures]
    at = labels.index("Automated tests")
    assert labels[at + 1:at + 3] == ["Test lines per source line",
                                     "Test functions (no assertion / skipped)"]
    assert measures[at + 1]["cells"] == ["0.50", "0.50", "—", "0.00", "0.00"]
    assert measures[at + 2]["cells"] == ["20 (3 / 1)", "not checked", "—", "none",
                                         "20 (3 / 1)"]


def test_risk_row_counts_inline_tests_as_present(tmp_path):
    from unvarnish.analysis.comparison import risk_row

    root = _write(tmp_path / "src", {"src/lib.rs": RUST_LIB})
    row = risk_row("t", _census(root), Metrics(tool="t", files=[]),
                   GitStats(tool="t", available=False),
                   ScannerFindings(tool="t", test_quality=_quality(test_files=0, test_lines=0,
                                                                   functions=8)),
                   None, Dependencies(tool="t", dependencies=[]))
    assert row.tests_present and row.test_lines == 0 and row.test_functions == 8
    bare = risk_row("t", _census(root), Metrics(tool="t", files=[]),
                    GitStats(tool="t", available=False), ScannerFindings(tool="t"), None,
                    Dependencies(tool="t", dependencies=[]))
    assert not bare.tests_present


def test_verdict_cites_the_tests_without_changing_the_verdict():
    from unvarnish.analysis.verdict import VerdictInputs, tool_verdicts

    def inp(**kw):
        return VerdictInputs(tool="a", model_analysed=True, model_findings=True,
                             by_severity={}, critical_large=0, kev=0, eol_past=0, bus_factor=2,
                             **kw)

    plain = tool_verdicts([inp()], [], None, normalised=True)[0]
    cited = tool_verdicts([inp(source_lines=2850, test_lines=1200, test_functions=20,
                               assertion_free_tests=3)], [], None, normalised=True)[0]
    assert (cited.verdict, cited.rule, cited.why) == (plain.verdict, plain.rule, plain.why)
    # a comma, not a semicolon: documents join the facts with "; "
    assert cited.facts == [*plain.facts, "tests: 0.42 test lines per source line, 3 of 20 "
                                         "test functions assert nothing"]
    lines_only = tool_verdicts([inp(source_lines=0, test_lines=50)], [], None,
                               normalised=True)[0]
    assert lines_only.facts[-1] == "tests: 50 test lines and no source lines"
    none = tool_verdicts([inp(source_lines=10, test_lines=0, test_functions=0,
                              assertion_free_tests=0)], [], None, normalised=True)[0]
    assert none.facts[-1] == "tests: no test code"
    inline = tool_verdicts([inp(source_lines=10, test_lines=0, test_functions=8,
                                assertion_free_tests=2)], [], None, normalised=True)[0]
    assert inline.facts[-1] == ("tests: in source files only, 2 of 8 test functions "
                                "assert nothing")
