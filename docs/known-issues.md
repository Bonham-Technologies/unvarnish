# Known issues

Every gap accepted at a slice's final review was addressed in the known-issues burn-down (October 2026): fixed, or decided to be correct and recorded in [decisions.md](decisions.md) with the reason. New gaps found by later work are added here; the slice or run that found each is in brackets, and `[rc]` marks the release-candidate validation runs.

## Open

- [UNVAR-245] Git ingest: with `add --from-dir --link`, the folder's git data is checked only
  when it is added; a `.git` swapped afterwards is read in place by later runs. The copy's
  recheck narrows the window for a copied folder but cannot close it: a swap made during the
  copy and undone before the recheck (a `.git` file, or the folder itself for a symlink) is
  not seen. Git before 2.44
  ignores `GIT_NO_LAZY_FETCH`, so a partial clone added with `--repo` still fetches missing
  objects there (the warning says so).
- [UNVAR-286] Passwords in keyword connection strings are read one line at a time, in a string
  that also holds a database key (`Server`, `Host`, `User Id`, `DSN` ...) or URL. Not read: a
  password in a literal of its own without a `;` (`"PWD=..."`) or beside keys that name no
  database (`";PWD=...;Encrypt=True"`), an `<add>` split over lines, a setting written as `<setting><value>`, the comma form (`host:6380,password=...`) of a Redis
  client, `trustStorePassword`, Oracle's `user/pass@host`, a URL-encoded string
  (`odbc_connect=...PWD%3D...`), and, outside quotes or in backticks in source code with no key
  that holds a blank (`User Id=`), a password under 4 characters, one shaped like a dotted name,
  or one with a blank beside its `=`, because `host = a; password = b;` is then two assignments.
  Read as a template field and not reported: a value in ODBC braces that is one plain name
  (`PWD={Secret1}`), or one wrapped in `%`, `__`, `[`, `#`, or, in capitals, `!`. Still reported
  though no password: rarer template fields (`{pw!}`, `{(int)pin}`, `%08x`) and words in a message
  other than `yes`, `no`, `required` and the like. An `<add key="..." value="...">` value under 8
  characters, with a space, or a dotted name is not reported, nor one that repeats its key. A
  password with a blank in it is read only to the blank where it ends a URL's query, and in a
  `host=... password=...` string that does not quote it, so the rest of it still shows. An
  unquoted `...;Password=...` in prose is read to the next `;` or the end of the line, so words
  after it count as part of the value; a `;` in a password in a URL's query ends it, so what
  follows still shows. In documentation and configuration, outside quotes, a `password=` after a
  comma or after prose is read as a call's argument or as text, not reported. Weak values that
  read as stand-ins are neither reported nor masked, as for the other rules, even where they are
  the real password: `secret`, `password` or `pass`, one of two or fewer distinct characters
  (`sa`), one that starts with `$`, `<`, `test` (`test123`), `fake`, `mock`, `dummy` or `sample`,
  one that ends in `>`, and one that holds `example`. Nothing else left unreported here is masked
  in the code sent to the model either. A `.config` file is read as configuration only when it is
  XML. A line whose length times its number of secrets passes 50 million shows `[line redacted]`
  as its excerpt.
- [UNVAR-280] Languages without a grammar: about 50 kinds of file (batch, VBScript, VB.NET,
  Razor, COBOL, server templates and others) are read in fixed windows, so a function can be
  cut in two, no function length is measured, and the scanners that need a grammar or know a
  language's calls (routes, sinks, imports, duplication by tokens) see little in them. Still
  not read by any phase, and listed under "Not analysed": a text file with no suffix, name or
  shebang the census or a scanner knows (`LICENSE`), template formats such as `.haml`, `.slim`, `.pug`,
  `.liquid`, `.mustache` and `.njk`, any suffix missing from `NAMED_BY_EXTENSION`, and the
  rows of data files. `.cls`, `.pl` and `.pq` are taken as VBA, Perl and Power Query whatever
  they hold. A data file saved with a code suffix is sent to the model as code. An excerpt
  hides a password given by position only in the forms `positional_mask.py` lists (`net use`,
  `net user`, `/pass` and `/rp` switches, `MapNetworkDrive`, `NetworkCredential`,
  `SetCredentials`, `ConnectServer`, `OpenDSObject`, `open` and `connect` calls), on one line,
  and only as a literal; one that looks like a variable (`$ecret1`, `!pass!`) is shown.
- [UNVAR-281] Firebase Security Rules: only a condition written out in the rule is judged. A
  helper function that always returns true, a comparison that is always true (`1 == 1`), a
  condition open *after* a date, and a check any account passes other than
  `request.auth != null` are missed. Rules of a Bolt file, of tests, and rules deployed from
  the console are not read, and a rules file under another name counts only when a
  `firebase.json` names it ("Not analysed" still lists such a `.rules` file as unread). A
  nested Firestore or Realtime Database rule is judged on its own, not with the rules above
  it. A signed-in check alone is reported on a wildcard path only, not on a named Realtime
  Database node (`"users": {".read": "auth != null"}`), though it covers all that is under it.
  A rules file over 1 MB is named under "Not analysed", not read. A rule on a line of over
  2,000 characters has no excerpt.
- [UNVAR-231] Data files: a semicolon-delimited CSV (common in European locales) and a
  header with non-ASCII names (`Straße`, `Teléfono`) fall to "no header row recognised", so
  their names are not matched. The headers of files only in git history are not read. A
  single-word value with no digit that matches a term (`MySecret`, `Email`) in a header-less
  first row can still be stored as a column name. A table still in a SQLite `-wal` file is
  not read. A data file under `tests/` gives no finding unless `include_tests` is set.
- [UNVAR-234] The review trail reads history alone. Reviews on a hosting platform that
  leave no merge commit, `(#n)` subject or review trailer are invisible; a teammate who
  rebased or amended a branch counts as a second person (the committer); HEAD is taken as the
  default branch, so a checkout of another branch measures that branch; Azure DevOps'
  `Merged PR 123:` squash subjects and GitHub's rebase merges (no `(#n)` on the rebased
  commits) are not read as pull request landings; and a back-merge
  (`git pull` without rebase) counts as one landing, so the commits it brings in from others
  are not landings of their own.
- [UNVAR-235] The typed and env-fallback credential rules read one line and these shapes
  only: a type annotation, `:=`, Go's `name string =`, `=>` after a quoted key, VBA's
  `As String =`, and literal fallbacks of `getenv`, `environ.get`, `env.get`, `ENV.fetch`,
  `env(...)`, `process.env.X`, `ENV["X"]` and Rust's `unwrap_or(`. Not read: `=>` after a
  bare name (Perl, a Ruby `:symbol`; in JavaScript it is an arrow function), a type longer
  than 64 characters or holding a comma, a wrapped value (`SecretStr("...")`,
  `[]byte("...")`), `unwrap_or_else(|_| "...")`, a Ruby `ENV.fetch("X") { "..." }` block,
  Java's `getOrDefault`, a shell `${X:-...}` default outside the deployment files
  `deployment_exposure` reads, an all-letters value with no digit in any script, which
  these rules read as a name, a value with a `|` or `:` made of lower-case rule names and
  their arguments, read as a Laravel validation list (`admin:Xy9...` included), a value
  holding a Thai, kana, CJK, Hangul or fullwidth character, read as a translated message,
  and an env default that starts with `/` or holds `://`, read as a path or URL. A rule list
  with a capitalised rule name (`Required|String|Min:8`) and a short label ending in
  punctuation (`'password' => 'Incorrect!'`) are still reported. Since UNVAR-243 the generic
  rule reads `SECRET_KEY` too and, in a mapping entry (the key followed by `:`, or quoted),
  skips a message in a script written without spaces, a name with a letter outside ASCII
  (`"password": "Contraseña"`) and a rule list with a `|` (`password:
  'required|string|min:8'`), but still reports an ASCII word (`"password": "Passwort"`,
  `password: 'required'`), a single rule with no `|` (`password: 'unique:users'`, shaped
  like `admin:Xy9...`) and an unquoted rule list in a YAML file (`password:
  required|string|min:8`, the config rule's). It still misses a key read by subscript
  (`app.config["SECRET_KEY"] = "..."`) and `SECRET_KEY_BASE = "..."`. The other way, in a
  mapping entry it now also misses an all-letters password with a letter outside ASCII
  (`"Geheimnisäpfel"`), one with a CJK, Thai or fullwidth character (`"密码abc123!"`), and
  any value the rule-list check reads: one that starts with a lower-case word, holds a `|`,
  and whose every `|` segment is a lower-case word optionally followed by `:` and anything
  (`"hunter|two:Zx9!"`, `"abc|def:XYZ99!"`, `"sk|live|abcdefgh"`). A plain `password =
  "..."` assignment still reports them, and a translated message after a plain `=` is still
  reported. A value skipped this way is still masked in another scanner's excerpt and before
  a model call. On a reported line, the type after a secret-named key is masked as a value
  (`password: …[redacted] = "…[redacted 19 chars]"`), since the excerpt masker reads the
  first word after `key:` as its value.
- [UNVAR-233] `run --no-model` on a tool that already had its model review re-renders its
  documents without model-written prose (its model findings stay); a plain `run` afterwards
  re-renders them with the prose from the response cache. The run warns, naming those tools.
- [UNVAR-233] `compare --no-model` over a comparison a model already wrote rewrites
  `comparison.json` without the capability grouping and consolidation proposal, and
  `comparison.md` and `brief.md` without prose; a plain `compare` restores them from the
  response cache. It warns first (UNVAR-242).
- [UNVAR-253] A masked command ("Running it") can still show a credential that nothing marks and
  that is under eight characters or reads as words: an attached value of a program not on the list
  (`./db.sh -phunter2`), a bare argument (`./deploy.sh hunter2`), a value after a flag that does
  not name one (`--code hunter2`, `-a hunter2`), a `name:hunter2` pair no flag marks as a login,
  or a piece of a URL's path. An unmarked word of eight characters or more is shown only when it
  plainly reads as words, numbers, a path, a module, an image or a version, which also hides
  some harmless ones (a commit's short id, `MyApp-iOS`). A generated value can read as words by
  chance. Of random values of both cases with digits or symbols, up to one in eight of eight
  characters, one in thirty of twelve and one in a hundred of sixteen did. Of lower-case letters
  with digits it was about one in four, one in fifteen and one in fifty; of letters of both cases
  alone, about one in nine, one in seven and one in fifteen; and of lower-case letters alone, about
  one in two, one in three and one in five. What stands before a `=` in a value also shows when it
  reads as a name. A password holding an unquoted `;`, `&` or `|`
  is read as two commands, as a shell would. Read the commands before you share a report.
  Programs that take credentials on their command line are a closed list (`CREDENTIAL_PROGRAMS`
  in `scanners/command_mask.py`).
- [UNVAR-253] Environment variables are read in Python, JavaScript, TypeScript, Go, Ruby, PHP,
  C# and Rust only, one pattern per way of asking. Not read: Java, Kotlin and shell scripts,
  notebooks, macro workbooks and n8n exports; names asked for through a wrapper (`settings.X`,
  pydantic `BaseSettings`, `decouple.config("X")`, django-environ's `env("X")`), an alias
  (`e = os.environ`) or a Cloudflare Workers `env`. A read written inside a string of the
  program (generated code, an error message) is counted as one.
- [UNVAR-253] Commands and schedules: npm lifecycle order, Makefile prerequisites, included
  makefiles and Taskfile, justfile and shell scripts are not read; nor are schedules kept in
  Terraform, `vercel.json`, a database or a cloud console, GitLab CI schedules, systemd timers,
  plain intervals (`every 5 minutes` in APScheduler or Celery), expressions held in a variable,
  or Helm templates, which are not plain YAML.
- [UNVAR-253] "No error tracking or logging configuration" looks for known SDK names, known
  logging libraries and the standard library's set-up calls; a home-made logger, or logging set
  up by the platform, is not seen. It is raised only for a tool with code in the languages
  above.
- [UNVAR-256] "Text addressed to automated reviewers" matches known English phrasings. A
  paraphrase, another language, words split by zero-width characters (those characters are
  their own finding), a notice with no colon or dash after it, or a sentence broken up by code
  is missed, and a bare "ignore previous
  instructions" with no verdict to give is left out on purpose, because AI tools hold that
  sentence in their own guards. Test files are read only with `include_tests`; AI rule files,
  whose job is to instruct an assistant, are never read for it. The note in the prompt makes a
  model less likely to obey such text and proves nothing: a clean result for that code still
  needs a person.
- [UNVAR-230] `hidden_text`'s agent setup pass reads only the documented project files:
  Claude Code `.claude/settings.json` and `settings.local.json`, skills in a `skills/` folder,
  MCP configs, Cursor `.cursor/cli.json` and `.cursor/hooks.json`, and Codex
  `.codex/config.toml`. Not read:
  Claude Code subagents (`.claude/agents/*.md` `tools:`) and slash commands
  (`.claude/commands/*.md` `allowed-tools`), plugin manifests and their hooks
  (`.claude-plugin/`, `hooks/hooks.json`; plugins and marketplaces a settings file enables are
  listed by name only), Cursor background-agent `environment.json`, and user-level files
  outside the repository. A skill's scripts are the files with a script extension or under a
  `scripts/` folder beside its `SKILL.md`. Line numbers are the first matching key or value
  after its section, so a value repeated in one file cites its first occurrence. Codex MCP
  servers are not checked for unpinned packages (`hidden_text` reads JSON configs only), and
  the Codex config is read whether or not Codex would trust the project.
- [UNVAR-228] `init` writes `models.default`, `budget.max_tokens` and `budget.prices` as
  null in `engagement.yaml`, and a null there shadows the same key in the user config
  (`UNVARNISH_CONFIG_DIR`), so a model, cap or price set only in the user config is ignored
  for an engagement made by `init`. Set them in `engagement.yaml`, or the model and cap with
  `UNVARNISH_MODEL` and `UNVARNISH_MAX_TOKENS` (docs/operations.md).

- [UNVAR-228] `.unvarnish/last-run.json` records only `run`: a `compare` or `ask` stopped at
  the cap exits 3 but leaves no outcome, so `cost --json` cannot say so. The one-repo
  sequence runs no `compare`.

- [UNVAR-228] A `run` refused because another `run` holds the engagement lock still deletes
  `last-run.json` as it starts; the holder writes its own when it ends, and until then
  `cost --json` shows `last_run: null`.

- [UNVAR-182] A `build/` folder under a source root is not condemned by a file over 8 KB
  whose last line is an inline `data:` source map that starts more than 1 KB before the
  file's end: the census reads only a file's last 1 KB, or the whole file when it is at most
  8 KB, and finding the start of a longer last line means reading back an unbounded way.
  A folder of such bundles with no other marker is analysed as source, at model cost.

- [UNVAR-194] Comments and docstrings are found line by line from the file's extension, not
  parsed: a `#` line comment counts only at the start of a line or after a blank, a
  Rust lifetime (`'a`) or an apostrophe in YAML text opens a "string" to the end of the
  line, and Ruby `=begin` blocks, Lua `--[[ ]]` blocks, notebooks and the text of a heredoc
  (unless a line comment marker comes before the URL, below) are not read as comments; in
  each case a placeholder-host URL there is still reported. A history hunk
  is read from its own first line, so a commit that edits a line inside an existing
  docstring, or adds a docstring to a function whose `def` line it does not change, reads it
  as code and keeps the value reported. A Python docstring is told from a string argument by
  the line before it only: a bare string statement after a complete statement reads as a
  docstring, and a docstring after a line ending in a quote or `,` reads as code. A
  real-looking password on `localhost` or `example.com` in a comment, a
  docstring or a Markdown file is not reported (it is still masked before a model call), and
  `user:pass` style URLs are neither reported nor masked in any file.

  The same tokenizer errs the other way too: a comment marker inside a multi-line string
  literal it does not know (a Java or Kotlin text block, a C# verbatim string, a Rust raw
  string, a TOML `"""` string, a SQL string over several lines, a C string continued with a
  backslash, a heredoc line with a `#` before the URL), an INI or `.properties` value with
  ` ; ` before the URL, and similar misreads mark a real-looking password on a placeholder
  host as a doc example, so it is not reported. It is still masked before any model call.
  So does a database URL whose password itself holds `@` and a placeholder host before the
  real one (`admin:secret@localhost@db.corp`) in a comment or prose file: the password is cut
  at the first `@`, and the URL reads as a `localhost` example.
- [UNVAR-184] A model finding is capped at low for resting on documentation only when every
  cited file is documentation: a rollup finding that cites a plan and any one code file keeps
  its severity, and a medium one is never verified. Design documents outside the docs-like
  folders and names (`architecture/overview.md`, `src/auth/plan.md`) are not documentation,
  so their findings are not capped. A documentation finding folded into a code finding loses
  its id, so a triage entry on it becomes a stale-id warning. A model finding about a live
  credential or a hostile instruction found only in documentation is capped at low and
  unverified like any other (the secrets scanner still reports the credential). A finding
  about drift between a document and the code is verified against its code lines only.
  Against a baseline written before this change, a documentation finding now folded into a
  code finding is reported in the delta as resolved, though the source did not change.
- [UNVAR-185] Root-cause grouping matches titles by shared words, so two findings that word
  one root cause differently (no shared CWE, few shared words) stay separate, and one design
  choice in two source files stays two findings (code findings merge only with a cited file
  in common). A grouped member's summary, impact, remediation, verification status and effort
  are dropped; a test or document member with a shared CWE joins whatever its title, and two
  findings in one source file merge on a similar title or a shared CWE. A reviewer cannot
  split a group: triage acts on the primary's id only, and an entry on a member's id is
  warned about and ignored; a `baseline.accepted` id that is now a member no longer applies
  (the delta notes name the primary). A group's severity is its primary's, so a more severe
  member in a test or document is listed under "Also seen at" without raising it.
- [UNVAR-180] Test quality is read per file: a helper or fixture in another file (a
  `conftest.py` helper, a Go assertion helper in another `_test.go` file, a shared JavaScript
  `expectOk`) does not make a test assert, so such a test is listed as asserting nothing.
  Tests built at run time (a loop that registers `it` calls, `pytest_generate_tests`
  factories) count once or not at all. Fixture programs under a test folder count as test
  lines. Runner detection does not follow CI includes, reusable workflows or actions, Jenkins
  shared libraries or jobs defined only on the CI server, so a suite run that way is reported
  as not run. A runner named in a line that is no command (a Jenkins `stage('pytest')`, a
  linter's `--plugin jest`) counts as running it, and so does any command given a bare `test`
  word for another reason: a script argument (`./deploy.sh test`), a database, stage, mode or
  branch named `test` (`createdb test`, `psql -d test`, `--stage test`, `--mode test`,
  `when { branch 'test' }`). Each silences `tests_not_run`; none raises a false finding.
  Assertions are matched by name, so a
  helper named `check_*` or `verify_*` that checks nothing makes its test count as asserting.
  Test files over 5 MB are not parsed.
- [UNVAR-227] Rust test quality: a test whose only check is `?`, `.unwrap()` or a bare
  `.expect("...")` is listed as asserting nothing (those unwrap a value; only the `assert*!`
  macros, `#[should_panic]`, same-file helpers and calls named like an assertion, such as
  mockall's `expect_get()`, count). In a source file, any function holding an `assert*!` or `debug_assert!`
  macro is a helper by its bare name, so a test that only calls `Vec::new()` beside a `fn new`
  that asserts counts as asserting. Tests written inside a macro (`proptest! { ... }`,
  `quickcheck!`) and assertion macros nested in another macro's arguments
  (`println!("{}", assert!(x))`) are not seen, because tree-sitter reads a macro's arguments
  as tokens. A crate whose only tests are `#[cfg(test)]` modules in its source files shows 0
  test lines (those lines count as source), so the check for tests that no CI file or script
  runs does not fire for it. A test attribute is matched by its path alone, so
  `#[cfg_attr(..., ignore)]` does not mark a test skipped, and a custom runner attribute whose
  last segment is not `test`, `rstest`, `test_case` or `wasm_bindgen_test` is not a test.
- [UNVAR-264] A `hardcoded_infra`, `sast`, `hygiene` or imported SARIF (`external`) excerpt
  hides what the secret rules recognise, a bearer token, the value after a secret-named key or
  flag, and what a command on the line carries. All four show the same shapes still:
  - what a masked command shows in "Running it" (UNVAR-253, above): a short or word-like value
    with nothing to mark it (`./db.sh -phunter2`, `./deploy.sh hunter2`);
  - arguments with no flag whose program is on another line or named by code
    (`sh.npm("config", "set", "_authToken", "x...")`, `<arg line="..."/>`);
  - a value alone on a continued line or as a list item on its own line, when the flag that names it is on the line before;
  - a command with no flag, no program on the credential list and no `NAME=value` in capitals
    before it, which reads as ordinary text (`net use \\files.corp.internal\x hunter2`);
  - a short or word-like value of a program on the list that has no flag and stands past other
    words (`docker exec db rabbitmqctl add_user u hunter2`): there only a value that looks
    generated is known from prose;
  - a short or word-like value of a `NAME=value` with no program after it
    (`export DB_PASS=hunter2`), and any value of a name in small letters (`db_pass=...`) or
    written as a key (`DB_PASS: ...`), unless the name says it is a secret (`password`, `token`);
  - what follows an unescaped quote of the same kind inside a quoted command, when a comma, a
    semicolon, a `+` or a closing bracket stands right after it (`'tool --token ',x...'`, which
    most languages would not read either);
  - a value in code that nothing names (`connect("db.corp.internal", "app", "hunter2")`), or
    one joined to its flag by an expression (`"-a" + "hunter2"`);
  - an unquoted word of a YAML list whose flag is quoted (`["redis-cli", "-a", hunter2]`);
  - what a flag that names no credential takes, when the program stands against other text
    (`login->redis-cli -a hunter2`);
  - a credential only gitleaks recognises.
  An imported or Opengrep result's message is not read as a command: only the secret rules, a
  bearer token and secret-named values are masked in it.
  The other way, a line that only looks like a command loses text: an operator written against
  its operand (`a -b`), a CSS custom property, an `echo` with a message (PHP's
  `echo $_GET['name'];` included), a shell `case` arm (`*) echo ...` can show as `…` alone),
  what follows a listed program's name anywhere on the line when a later word is not plain, for
  which an apostrophe or a bracket is enough (`# the http client's retries ...`), and a
  `NAME=value` in capitals whose value is not plain, in any language (`PORT=${PORT:-8080}`,
  SQL's `ID=5 AND NAME='x'`). The file, line and the value reported stay. Evidence in an agent's
  settings, hooks, MCP or Codex config has no excerpt from any scanner but the agent setup pass, so a secret found there is cited by its
  line and note alone; a URL hardcoded in one is still named in the finding, as in any file.
- [UNVAR-198] In free text
  (model output, a quoted line), a private key is masked from its header through the text
  before its `-----END` line only when the built-in rule reports the header: one whose first
  body line reads as a placeholder (`MIIE...`, fewer than 40 base64 characters) is not
  reported, and its later body lines are masked only as a headerless run (UNVAR-201, below). A
  reported header with no END after it masks every line to the end of the text, prose
  included, and the rest of the header's own line is masked whether or not it is key material.
  Any `-----END` line closes the block, so a body line after a mismatched END (`-----END
  CERTIFICATE-----`) shows.
- [UNVAR-201] Key body lines with no header beside them are masked in free text only as a run:
  three or more lines of 40 or more base64 characters, each with upper and lower case letters,
  with a digit, `+` or `/` among them, plus the body's shorter last line; a line is read past
  quote marks (`> `), a bullet (`- `, `* `), a line number (`12: `, `12 | `) and list
  brackets, and no other prefix. Two body lines with no header or old mask above them, lines
  narrower than 40 characters, and a headerless body joined into one string with `\n`
  (`"MIIE...\nAB..."`) stay in clear. The run rule also masks text that is not a key: a
  certificate body, a wrapped base64 image or other blob, or three or more extensionless
  paths or long camelCase identifiers with a digit, one per line, show as `…[redacted]`. A
  stored `…[redacted N chars]` header mask from before UNVAR-198 is read as a key header only
  for the lengths the rule's headers had then; one cut from a longer marker is not. A
  one-line key is read by its own body when its lines are joined with nothing, spaces, `\n`
  or `\r\n` (either escaped once or twice); another separator (a lone `\r`, `|`, `<br>`)
  leaves it judged by the next line, so it can stay in clear. The secrets scanner itself
  still reports a key by its header only: a body committed without one is no finding.
- [UNVAR-202] TODO and swallowed-error excerpts (`hygiene`) mask a token after `Bearer `
  (any case, 8 or more of `A-Za-z0-9._~+/=-`) as `Bearer …[redacted]`; a letters-only word
  under 20 characters after it, less any full stops that end it ("bearer authentication."),
  is read as prose and kept, so a short letters-only token shows. A token split from `Bearer` by a quote or concatenation
  (`"Bearer " + "..."`) is not masked by this rule. Elsewhere in free text (model output, other
  scanners' excerpts) a bearer token is masked only where another rule reaches it. A TODO
  marker is looked for only outside private keys: from any `-----BEGIN ... PRIVATE KEY-----`
  header, reported or not, through its `-----END` line, or to the end of the file when no END
  follows, so a real TODO below a header with no END is not counted.

- [UNVAR-179] Reasoning models: only a think block at the start of a reply is split off; a
  template-opened block (a bare `</think>`) before a prose reply (render prose, `ask`) stays
  in the text, so start vLLM with `--reasoning-parser` or set `reasoning: off` for such
  models. The reasoning itself is not kept anywhere. `unvarnish cost` shows reasoning only
  where the server reports its count, and at 80 columns its numbers are cut short like the
  other columns'; the total line always carries it.

- [UNVAR-188] "Credential-like values" still count low-rated matches (a gitleaks hit listed in
  `.gitleaksignore`, a documented example, a test credential) as present until the reviewer
  dismisses them in `triage`.

- [UNVAR-177] Churn hotspots follow renames newest first across every branch at once
  (`git log --all --date-order`), so a path renamed on one branch and reused on another can
  lend changes to the wrong file. A file tied in changes with the last file of the top decile is left out
  of the "Oversized files that change often" finding by name order. Configuration,
  documentation and data files are never ranked, however often they change.
- [UNVAR-95] CWE ids: a model may choose only from the closed list (the 2024 CWE Top 25,
  the ids the scanner rules use, and ids added by ruling, such as CWE-346 in UNVAR-186), so a model finding whose right id is outside it carries
  none. sast reads only the first matched result's rule metadata, the same block for every
  result of one rule. Findings the reviewer adds in `triage` carry no CWE, and the comparison
  and brief do not show CWE ids. Rerunning an engagement analysed before UNVAR-95
  re-extracts every unit once (the extract and rollup prompt versions changed).
- [UNVAR-136] The `duplication` scanner finds exact token clones only: a copy with renamed
  variables or reordered statements is not reported. HTML markup and styles are not
  compared, only inline scripts. The cross-tool shared-code table is an estimate from
  winnowed fingerprints: it counts identical runs from 69 tokens (at `min_tokens` 100),
  shorter than the within-tool threshold, and may miss up to a window (32 tokens) at each end
  of a shared run. A language compared by normalised lines in one tool and by tokens in
  another (a grammar missing on one machine) shares nothing across them. Overlapping groups
  (a run shared by two places, a shorter part of it by a third) are listed separately, and a
  pair is checked against the eight nearest earlier matches only, so heavily nested repeats
  can add an overlapping group.
  The re-audit delta compares the number of clone groups, not the duplicated share.
- [UNVAR-135] Business context: `unvarnish ask` reads the findings artifacts and the tool
  model, not `context` in `engagement.yaml`, so it does not know a tool's owner, users or
  criticality and does not list the "No named owner recorded" finding. That finding is not
  compared by `run --baseline` (no run stores it), so it never shows as new or resolved. The
  per-tool documents (findings, architecture, requirements) do not show the context beyond
  that finding, and the highest-severity table in the brief keeps its order (only the action
  plan is ordered by criticality).
- [UNVAR-134] Dependency trust: Gemfile, Gemfile.lock, composer.json, composer.lock, go.mod
  and go.sum are not read for sources or integrity hashes, and yarn berry records no install
  scripts, so neither does the scanner. A requirements file's `--index-url` makes every
  package in it come from that index, but each is still looked up on the public registry:
  list private names under `internal_packages`. A git dependency pinned to a commit is
  counted as an entry without an integrity hash. The registry check stops at the first
  failed request and keeps nothing from it, so one transient error leaves the whole check
  "not checked" until the inventory is rerun with `--force`; it looks up at most 500
  declared packages, one at a time. A name's line is found by searching the manifest for it
  as a word, so a name that also appears earlier (in a comment, say) cites that line. An
  `.npmrc` `registry=` (not a scope) or `.yarnrc.yml` `npmScopes` does not keep names from
  the lookup. A token in a URL's path that does not look like one (low entropy) is shown.
  A URL password of one to five digits followed by a raw "/" (`https://u:123/x@host/`)
  reads as a port and a path, as every URL mask reads it (UNVAR-127), so it is shown, and
  a git ref holding an "@" is hidden from the spec's prefix up to that "@". An scp-style
  spec without a password (`token@host:path`) keeps its user, as `git@host:path` does.
- [UNVAR-133] Notebooks: the `ai_usage`, `client_exposure`, `hidden_text`, `sast`,
  `end_of_life` and `deployment_exposure` scanners still read a notebook's JSON, so their
  evidence cites lines of the `.ipynb` file, without an excerpt, and a notebook unit gets
  none of their extract notes; gitleaks results too. A secret or hardcoded value in a stored
  output is cited by cell, without a line or excerpt; a hardcoded URL, host, IP or path
  found only in an output is still named in its finding, which `ask` can read. Git-history
  secret excerpts of a notebook are dropped while the notebook still parses in the tree;
  for a deleted or unparseable notebook they are lines of its JSON (redacted), as before,
  and may be an output's. SARIF gives a
  cell location no region. nbformat 3 notebooks, and notebooks over 64 MB, are read as text
  (listed under "Not analysed"). Column headers are read from HTML table outputs only, not
  from plain-text tables. Inline installs from URLs, wheels or requirement files, and
  `%conda install`, are not listed. Markdown cells are scanned but not shown to the model.
  A gitleaks result in a notebook hides every view line equal to a line of the strings on
  its JSON line, so a minified notebook with one kept has its whole view masked before a
  model call. A gitleaks result on a one-line JSON line that also holds a built-in match is
  dropped as a duplicate, and a second secret on it is then neither reported nor masked, as
  before notebooks were read by cell; a hand-made notebook that splits one source line
  across two JSON strings has a line only gitleaks found sent unmasked (Jupyter and VS Code
  split sources at newlines).
- [UNVAR-132] `unvarnish ask` reads the findings artifacts, not `triage` in
  `engagement.yaml`: it can describe a finding the reviewer dismissed as open, at its
  original severity, and does not know the reviewer's added findings. The architecture
  document's hardcoded-configuration table and deployment-exposure paragraph also list what
  the scanners matched, dismissed or not. Unknown triage ids are warned about by `run` and
  `compare`, not by `export`. A reviewer finding with only a note is located at `.`, the tool
  as a whole, which SARIF consumers show against the repository root.
- [UNVAR-100] The `sensitive_data` scanner reads field names only, so a column whose name
  says nothing (`notes`, `payload`, `data`) is not classified, and a short or common word is
  not in the bundled set (`name`, `token`, `children`, `location`, `age`). It reads SQL
  `CREATE TABLE` and `ALTER TABLE ... ADD`, Python model and typed classes, Django and
  Alembic migrations, Prisma, TypeScript interfaces and object types, TypeORM entities,
  Mongoose, Zod and Drizzle schemas, and Rust structs and enums; Sequelize, Rails and other
  migration DSLs, GraphQL, OpenAPI and JSON Schema, schemas and migrations kept in
  configuration files (Liquibase or Hasura YAML), Go, Java, C# and other languages' types
  are not read (SQL in their strings is). [UNVAR-226] Rust is read with its tree-sitter
  grammar only when the grammar is already on disk; without it (no `unvarnish grammars
  fetch`) Rust files are reported as not read, as before. Of a Rust enum, the fields of
  struct variants and the names of tuple variants are read (a tuple variant names the value
  it holds), but not unit variants, which hold none; a tuple struct (`struct Email(String)`)
  names no field and is not read, so the two tuple forms are treated differently. The name
  in `#[serde(rename = "...")]` is not read, only the field's own name; Diesel `table!`
  macros (and other macro-declared schemas) are not read; every Rust struct and enum counts
  as data in memory or in transit, never as persistent, whatever it derives. A Python class counts when its base or decorator is recognised in the same
  file (a model whose base class is imported from another module counts only with a
  `__tablename__`). A TypeScript body is followed by counting brackets outside strings, so
  a bracket in a regular expression inside a type body can end it early. The destinations
  table joins stores to destinations by file and by the tool model's data-flow names, not
  by tracing the code. One file's table and type bodies are followed for at most four times
  the file's length in all (bodies that never close), and a declaration's name and its
  opening brace may be at most 300 characters apart (generics, `extends`), so a file built
  to defeat the parser is read in part without saying so. A decorator over 100 characters or
  a property name over 201 hides that property. In a `.sql` file where the standard and the
  backslash-escaped reading of string literals both close every string but disagree (mixed
  `\'` and `'...\'` strings), the text either reading puts in a string is blanked, so a
  `CREATE TABLE` after such strings can be missed; a value is never recorded instead.
- [UNVAR-98] `deployment_exposure` judges files one at a time: a Compose port bound through
  an `.env` file (`${BIND_ADDR}:5432:5432` with no default) is treated as unknown and not
  reported, a Compose `extends` or override file is not merged with its base, a Dockerfile
  whose final stage starts from an image (not a stage) that already runs as non-root is
  reported as root unless the image name or tag says `nonroot` or `rootless`, and a
  Kubernetes LimitRange anywhere in the tool silences every missing-limits result. Terraform
  is read by line scanning, not an HCL parser: modules, variables and `for_each` values are
  not resolved, so an ingress from a variable CIDR is missed and a port set by a variable
  counts as all ports; `.tf.json`, AWS network ACLs, `publicly_accessible` databases and
  CloudFormation or Pulumi files are not read. A literal password in a Compose file named
  `*.example.yml` is still reported. Kubernetes manifests in `.json` files are not read
  (JSON inside a `.yaml` file is). A credential the scanner does not itself report (a
  Kubernetes env value in block style, a non-secret name) that shares a line with a finding
  is masked only when the secrets redactor, a secret-named key or flag recognises it. A URL
  password containing an unencoded `/` is neither reported nor masked.
  PyYAML parses about 0.5 MB a second, so a multi-megabyte manifest with `apiVersion` and
  `kind` costs seconds per file.
- [UNVAR-137] The CI pipeline rules read only GitHub Actions workflows and `.gitlab-ci.yml`:
  Jenkinsfiles, CircleCI, Azure Pipelines, Bitbucket Pipelines, Travis and Cloud Build files
  are not read, nor composite actions (`action.yml`), GitLab `include:` files from other
  projects or templates, or a `.gitlab-ci.yml` under another name set in the project's
  settings. Script injection is checked in `run:` only (not `actions/github-script`'s
  `script:`), `curl | sh` in GitLab scripts only, and a deploy step is recognised only by a
  known command or action name. Only `pull_request_target` and `workflow_run` count as
  privileged: an `issue_comment` workflow that checks out the pull request
  (`gh pr checkout`) is not reported, and `inputs.*`, `steps.*.outputs` and `env.*` are
  not traced back to an untrusted source. A workflow that is not valid YAML is listed as
  not parsed, and architecture.md then says no pipeline files were found among those read.
  Each script line is judged alone: a `curl ... \` continued onto a `| sh` line is not
  reported, nor a pipe into `sudo` with an option that takes an argument
  (`| sudo -u root bash`) or into `sudo env A=1 bash`, nor `|& bash`. The checkout rule
  matches the dotted form only (`github.event.pull_request.head.sha`, not
  `github['event']['pull_request']['head']['sha']`), and a ref passed through `env:`
  (`ref: ${{ env.PR_SHA }}`) is not traced back to the pull request. Script-line excerpts
  show only what matched (`curl https://host/… | sh`, `${{ github.event.issue.title }}`,
  `npm publish`, `gh pr checkout …`), so the reader opens the file for the rest of the line;
  a download URL's host is hidden (`https://…`) whenever its word holds an `@` or its host
  ends in anything but `/`, `?`, `#`, a space or tab, or its closing quote, or whenever an
  `@` follows anywhere on the line (UNVAR-168), so `sh -c "$(curl https://host)"` and
  `curl https://host/i | sh -s -- me@example.com` show no host. A URL whose quote is still open at the end of its line (`sh -c "$(curl https://host` with `)"` on the next line) shows no host either. An `@` that only a variable supplies (`curl https://u:12 $REST | sh`) is not seen, so `u:12` shows as a host and port. A file named `*.gitlab-ci.yml` is read as a Kubernetes manifest only when
  `apiVersion:` and `kind:` are top-level YAML keys (UNVAR-168): a JSON manifest under that
  name, or one indented as a whole, is still read as GitLab CI.


- [UNVAR-109] Prompts mask what the secrets scanner finds, nothing else: a credential no
  built-in rule or gitleaks recognises (a password passed to a function with no
  secret-named key, a value split across string fragments) still reaches the model, and so
  does a value of under 8 characters where no rule matched it. A model can repeat such a
  value: its quote of a line that holds a masked value has the line's other secret-named
  values masked (UNVAR-190), but the value named in prose, or a quote of the line without
  the masked part, is not. A multi-line gitleaks match
  is masked from its StartLine to its EndLine, at most 200 lines; a private key
  is masked from its header to its END line (at most 200 lines below it) only when the
  built-in rule reports it. Scanner findings in prompts (prose facts, `ask` results) keep
  the four-character key prefix their stored excerpts already show (`sk-p…`).
- [UNVAR-127] Model text masks a URL's user and password only in a scheme URL (`://`) whose
  password has no whitespace or quote; a credential written another way, such as
  `user:password@host` with no scheme, passes through the redactor unless a secrets rule
  knows its shape. So does a user name with a raw "?" or "#" and no password, and a password
  of one to five digits followed by a raw "/", which reads as a host and port. The
  comparison's model text is not run through the redactor: it is built from tool models that
  already are. The mask also over-reaches on a few shapes that hold no password: an image
  digest such as `docker://nginx:1.25@sha256:...` reads `docker://***@sha256:...`, a path
  with a later "@" (`https://u:pa/ss@host/x@v1`) keeps only `***@v1`, and
  `http://localhost:3000;a@b.com` loses its host. Excerpts clipped to a length are masked on
  a window 512 characters past the cut, so a URL whose user and password run longer than
  that can still leave a fragment.
- [UNVAR-103] `unvarnish model selftest` scores one small Python file, so a model that
  passes can still do badly on another language or a large codebase, and a verifier that
  rejects every claim passes the verification dimension. A weak or unfit result is noted in
  each matching tool's findings document only; the architecture and requirements documents
  and the leadership brief do not mention it. Only the latest result is kept: testing a
  second model replaces the first one's record, and its note disappears from the documents
  on their next render.
- [UNVAR-91] The `ai_usage` checks follow data within one file, by assignment: request input
  passed through a function parameter, or a prompt built in one file and sent from another,
  is missed (a FastAPI or Gradio handler's parameters are not request input to it). A value
  ends at an unconditional reassignment or, in Python, at the end of its function; a value
  bound at module level reaches functions defined below it, so a later function whose
  parameter has the same name can give a false high. In JavaScript and TypeScript a value
  is not bounded by its function, and a `const` redeclared in another function does not end
  it, so a name reused in another function can give a false high; a value reassigned in a
  branch still counts.
  Statements are found by counting brackets outside string literals, approximately: a
  bracket in a JavaScript regular expression can join lines until the next top-level
  `function`, `const` or similar. The verify phase re-checks model findings only, so these
  scanner findings are not re-checked against the code: read the cited line. Finding
  excerpts redact the credential shapes listed in docs/decisions.md, not every credential:
  a short or letters-only value with no secret-like name beside it can still show. Imports
  are read for Python and JavaScript/TypeScript only; other languages are recorded through
  endpoints and model ids, and a provider host in a docstring counts. A local
  OpenAI-compatible server is recognised by Ollama's port, LM Studio's
  `localhost:1234/v1`, or a loopback URL beside an SDK import or an OpenAI-compatible
  client, or with an OpenAI-style path, not by other ports, hosts or by Anthropic's or
  Ollama's paths alone.
- [UNVAR-34] After a `touch`, `git checkout` or re-clone that leaves content unchanged, `run
  --dry-run` still lists every phase from the inventory on: it cannot know the census will
  come out the same without rebuilding it. The real run reruns only the inventory. The
  inventory now reads every file in full to digest it, binaries and excluded files included
  (the scan reads excluded files), so a tree with large binaries inventories more slowly. An
  edit to any file, even one excluded from analysis, still reruns every phase after the
  inventory; the unit, module and response caches answer the model calls.
- [UNVAR-6] Across kernels that don't share file locks (a process on the macOS host and one in
  a Docker Desktop container on the same folder, or two machines on a network share), the
  engagement lock relies on the lock file's contents and heartbeat: two commands that start
  in the same instant can both run, a holder that dies blocks others for
  `pipeline.lock_stale_minutes`, and a holder paused longer than that (a stopped container) is
  taken over while still alive.
- [UNVAR-6] `add` and `cache clear` don't take the engagement lock. `add` during a run edits
  `engagement.yaml`, which the run read at start; `cache clear` during a run deletes responses
  the run may write again.

- [UNVAR-41] SARIF locations are relative to the tool's root. For a tool added from a
  subdirectory of a repository, GitHub resolves them from the repository root and the alerts
  don't line up with the files; there is no option to add a path prefix. Repository-level
  findings (bus factor, repository hygiene) point at `.`, which has no file to show.
- [UNVAR-41] The SARIF export does not check GitHub's 10 MB (gzip) upload limit; a tool
  near 25,000 findings with long excerpts can exceed it.
- [UNVAR-41] Azure DevOps' CSV import expects `Title` and `Work Item Type` columns: rename
  `Summary` and add the type before importing there.
- [UNVAR-95] An `info` finding carries no `security-severity` in SARIF, security or
  dependency alike (an advisory without a score, for one), so GitHub lists it by its level
  (note) rather than as a security alert of some severity.

- [UNVAR-43] Rails is in the end-of-life bundle, but no manifest the inventory reads names
  it (the end-of-life scanner reads only the Gemfile's `ruby` line, and nothing parses its
  gems or Gemfile.lock), so Rails versions are not checked; nor are
  Java versions set in `pom.xml` or Gradle (only Docker `openjdk`/`eclipse-temurin` tags), a
  `python:3.9-slim-buster` image's Debian release, docker-compose `image:` lines, or a
  `FROM` whose tag comes from an `ARG`. Spring Boot is checked only where a `<dependency>`
  block names an `org.springframework.boot` artifact with a `<version>`; the usual
  `spring-boot-starter-parent` `<parent>`, which sets the version for versionless starters,
  is not read.
- [UNVAR-43] A finding's title says "near" or "past" end of life, and the title is part of
  the finding id, so a re-audit run after a near cycle has ended shows the near finding as
  resolved and the past one as new, rather than one finding whose severity rose.
- [UNVAR-43] A version that names no cycle in the data is skipped silently: a floating tag
  (`python:3`, `node:lts`, `mysql:8`), a cycle newer than the bundle, or a range with no
  lower bound (`<4`). Since UNVAR-59 a bundle older than `max_data_age_days` (default 90)
  is flagged under "Not analysed" and on the end-of-life row, so the likeliest cause of a
  missing newer cycle is visible; a skipped version itself is still not listed.
- [UNVAR-52] An `.nvmrc` of `lts/*` or `lts/-1`, and a `.tool-versions` `lts`, `latest` or
  `system`, float like `node:lts` and are skipped silently. An `lts/<codename>` (or
  `.tool-versions` `lts-<codename>`) resolves only through the scanner's table of Node.js LTS
  codenames (Argon, Node.js 4, to Lithium, 26; endoflife.date carries none), so a newer
  codename is skipped silently until it is added.
- [UNVAR-52] `setup.py` is never run: only a literal `python_requires="…"` (or `'…'`) on one
  line is read, so a value from a variable, an f-string, a `**kwargs` dict or a
  `python_requires` split across lines is missed. Only the first `python_requires` is read.
- [UNVAR-52] `.tool-versions` is read for `python`, `nodejs` (or `node`) and `ruby`, and only
  each line's first version, the default; fallback versions after it and other tools
  (`golang`, `java`, `php`) are not checked. The Gemfile's `ruby` is read only from literal
  string arguments at the start of a line (`ruby RUBY_VERSION` is not), and a `ruby` line
  that names an `engine` (JRuby, TruffleRuby) is skipped, as `.ruby-version`'s `jruby-` is;
  `gems.rb`,
  `Pipfile.lock`, `.node-version` and Poetry's `[tool.poetry.group.*]` are not read.
- [UNVAR-101] The image's exploit data bundle is as old as the image, like its end-of-life
  bundle (UNVAR-44, below), and at the 30-day default limit it reads as old a month after the
  build: `unvarnish doctor` shows its age, and the site kit is rebuilt before each engagement.
  A mount over `/opt/eol` replaces both bundles at once, so a folder holding only a refreshed
  `endoflife.json` leaves runs with no exploit data; `doctor` shows it absent.
- [UNVAR-101] `unvarnish doctor` counts the offline OSV databases present when any ecosystem
  has one; it does not check that the engagement's own ecosystems are among them (the run's
  "<ecosystem> not checked" note does). It looks under `osv-scalibr/` and `osv-scanner/` in
  the database folder; an osv-scanner release that moves its cache elsewhere shows as absent.
  Without a `DATE` file (written only by the image build) a database's date is its file time.
- [UNVAR-101] `doctor`'s "needed" follows the engagement's configuration, not its code: every
  grammar is needed whatever languages the tools use, and pandoc, Graphviz and weasyprint are
  needed because the default `export` writes DOCX, HTML and PDF.
- [UNVAR-90] An advisory without a CVE alias (some GHSA-only or ecosystem advisories) cannot
  be matched to KEV or EPSS and shows "no EPSS score". As with end-of-life data, today's date
  is not in the scan's inputs hash, so a bundle that passes `max_data_age_days` between two
  runs with nothing else changed is noted only after the scan reruns.
- [UNVAR-44] The image's end-of-life bundle is as old as the image. A rebuild that changes
  nothing before the bundle's step reuses the cached layer and its older bundle (the
  site-kit check prints the date; `docker build --no-cache` refetches). The offline OSV
  databases have the same behaviour.
- [UNVAR-43] A private or registry image is judged by its last path component, so
  `team/python:3.9` is reported as Python 3.9 even when it is a team's own image built on
  something else, and any image under a `dotnet/` path component is judged as .NET.
- [UNVAR-43] Today's date is not in the scan's inputs hash, so a cached scan keeps its near
  and past verdicts until the scan reruns (a changed source, scanner options or a refreshed
  bundle); a cycle that ends between two runs with nothing else changed stays "near" until
  `--force --phase scan`. The old-data note (UNVAR-59) works the same way: a bundle that
  passes `max_data_age_days` between two runs with nothing else changed is noted only after
  the scan reruns.
- [UNVAR-42] A scanner band is fixed per rule, so a grouped finding (twelve oversized
  files, forty hardcoded URLs) carries the band of one fix, and the engineer-day range
  undercounts it. The count is in the finding's summary; raise the rule's band with
  `scanners.<name>.effort.<rule>` where it matters.
- [UNVAR-42] The SARIF and CSV exports, and `ask`'s finding view, do not carry the effort
  band; it is in `findings.json` and the documents.
- [UNVAR-42] The executive summary prose does not mention the remediation outlook.

- [UNVAR-93] An offline SBOM has exact versions and transitive packages only where a lockfile
  Unvarnish reads sits beside the manifest (UNVAR-104). Without one (requirements.txt with
  ranges, pom.xml, Pipfile.lock, pdm.lock, bun.lockb, a Gradle lockfile) a declared
  range shows as a constraint, without a version, unless online resolution found exactly one
  version for it. Licences remain "not checked" offline.
- [UNVAR-288] `bun.lock` (Bun 1.2 on) is read; the older binary `bun.lockb` counts as a
  lockfile but is not, so its versions are missing. Bun does not record which packages run an
  install script or come in only with a dev dependency, so neither is reported for them.
  Packages a workspace names through a Bun catalog resolve by name; the catalog's own range is
  not shown.
- [UNVAR-288] A credential in a `bun.lock`, `npm-shrinkwrap.json` or `packages.lock.json` is
  looked for in git history only, as in every lockfile, where the working tree's copy was read
  before.
- [UNVAR-289] NuGet packages declared in these forms are not read: Paket
  (`paket.dependencies`, `paket.references`), `packages.<project>.lock.json` (it counts as a
  lockfile, without its versions), `PackageReference` or `PackageVersion` in any `.props`,
  `.targets` or `.*proj` file but the ones `docs/operations.md` names, a package id that holds a
  property, SDK packages (`msbuild-sdks` in `global.json`), `#:package` in a `.cs` file and
  `#r "nuget:"` in a script. "Not analysed" in the findings document names the files. It says
  nothing of `Sdk="Name/version"`, `.config/dotnet-tools.json`, `#r "nuget:"` in a notebook, a
  `.nuspec` or a lockfile moved with `NuGetLockFilePath`.
- [UNVAR-289] MSBuild is not run. Every conditional item is listed, a `Remove` item takes
  nothing away, a conditional `PackageVersion` in a project hides the central one, a property is filled in only
  where the nearest file that sets it gives it one literal value, and a project file saved as
  UTF-16 is a note. A shared file in a folder the census leaves out, such as `build/`, is not
  used, so its central versions are missing.
- [UNVAR-289] NuGet packages are in no online registry check, and the source and hash checks of
  the dependency trust findings do not read `nuget.config` or `packages.lock.json`.
- [UNVAR-289] A package that `Directory.Build.props` gives every project, and a project's own
  lockfile resolves, is listed twice: as declared, without the lockfile's version, and as the
  lockfile's.
- [UNVAR-104] A root lockfile resolves a workspace member only where it says which folder
  declares what (package-lock v2/v3, pnpm, bun, yarn berry, uv): a Cargo or yarn classic workspace
  member keeps its declared constraint without a version, though its packages are listed from
  the root lockfile as transitive.
- [UNVAR-104] A direct dependency only the lockfile records, beside a manifest that does not
  declare it, is listed as transitive, so the declared records stay the manifests' own: uv's
  `[dependency-groups]`, package-lock and pnpm peer and optional dependencies, and a package
  the manifest parser misses.
- [UNVAR-104] A declared package the lockfile resolves to more than one version, none of them
  marked direct, keeps its constraint; both versions are listed as transitive.
- [UNVAR-104] Transitive packages carry a dev flag only where the lockfile records one
  (package-lock, pnpm v5 and v6, poetry.lock, composer.lock); elsewhere a dev-only transitive
  package is listed as required.
- [UNVAR-104] go.mod's `// indirect` requirements are listed as direct, since go.mod declares
  them; telling them apart would lower a Go tool's declared count and narrow its SBOM's
  `dependsOn`, so it waits for its own ticket.
- [UNVAR-104] A truncated YAML or Gemfile.lock that still parses is read as far as it goes;
  only a file that fails to parse, or an entry without a version, falls back with a note.
- [UNVAR-167] A value that starts with a git or scp spec is masked up to its last `@`, as
  before UNVAR-167, so two specs there show as one (`github:***@o/s`) and lose the first
  one's repository; so do a git spec with no `@` before a word with one, and two git specs
  joined by a bare `||`. A pnpm git spec with a peer suffix of two `file:` specs
  (`github:org/repo(b@file:../b)(c@file:../c)`) still shows a garbled version. All stay
  masked, since a password may hold a space, `||` or `(` (docs/decisions.md).
- [UNVAR-93] Licence findings cover dev-only packages from a lockfile too, which are not
  distributed with the tool; the finding lists them by name for the consultant to judge.
- [UNVAR-93] Licence identifiers match exactly (case aside): an allowlist with `GPL-3.0-only`
  does not accept a package deps.dev reports as `GPL-3.0`, and `GPL-2.0+` needs listing as is.
- [UNVAR-93] An online inventory from before this change reruns once (osv-scanner, with the
  network); with more than one tool, `compare` then reruns and calls the model.

- [UNVAR-16] Ctrl-C in a terminal also sends SIGINT to gitleaks, osv-scanner and git if one is
  running. The scanners turn a killed child into a "failed" note, so the scan phase can write
  its artifact fresh and the next run keeps the note instead of rescanning; run with `--force
  --phase scan` after an interrupt during scanning. A follow-up should treat a negative return
  code as interrupted or start the scanners in their own session.
- [UNVAR-29] `verify` still records its full inputs hash when a verification call fails, so
  those findings stay "verification failed" on a plain rerun until the model findings change;
  `unvarnish run --phase verify --force` retries them.
- [UNVAR-31] A linked folder that is still there but empty, such as the mount point of a
  network share that is not mounted, passes the missing-source check and is analysed as an
  empty tool, so render rewrites its documents with "0 / 0" files. Mount the share before
  running; a follow-up could refuse an empty tree when the last census had files.
- [UNVAR-28] A `--link` to a subdirectory of a repo (no `.git` of its own) doesn't read the
  index, so a file there that is tracked but matches a `.gitignore` rule is still excluded as
  `gitignore`. Git history is skipped for such a link too ("no .git directory"). Nor are a
  parent directory's `.gitignore` rules applied to it.
- [UNVAR-22] Tagged PDFs are PDF/UA-1 as weasyprint writes them: the tests check the
  structure tree, `/MarkInfo`, `/Lang` and that links stay visible, but no veraPDF or PAC run
  checks full conformance, so a strict checker may still report errors (in the diagrams, for
  example, or in a branded stylesheet's page boxes).
- [UNVAR-22] The weasyprint in `docker/weasyprint.txt` is outside Dependabot's view: it and
  its dependencies (Pillow, fonttools, cffi and others) move only when someone regenerates
  the file.
- [UNVAR-22] CI puts the image's pinned weasyprint (`docker/weasyprint.txt`) first on PATH,
  so it runs the tagged test, which reads the link annotations; the real-PDF test of the
  untagged fallback runs only where an older weasyprint is on PATH (the fallback logic
  itself is unit-tested with mocked versions).
- [UNVAR-24] Documentation links in code, such as an install hint in an error message
  (`https://pandoc.org/installing`), still count as hardcoded URLs. Only package-manifest
  metadata keys and `.github/ISSUE_TEMPLATE/` are skipped; a link on a comment line already
  was.
- gitleaks' working-tree results in any file the census excludes are dropped, including a
  gitignored `.env`, which Unvarnish's own secret rules do scan. A secret only gitleaks
  recognises in such a file is not reported. [UNVAR-18]
- [UNVAR-39] `client_exposure` route detection is a heuristic: a handler protected by a
  router-level guard, a wrapper defined elsewhere, or Next.js `middleware.ts` is still listed,
  and one whose neighbouring lines mention a session or a logged-in check (`loggedIn`) is
  not. An Express-style file whose handlers use other parameter names and that imports the
  framework indirectly is not searched. Only the first
  `max_evidence` handlers are listed, and only those reach extraction as notes.
- [UNVAR-39] A dry run doesn't foresee `extract` rerunning when a scan finds different
  unprotected routes: extract hashes the route hints by content, so it is not a declared
  dependent of `scan`. The real run still sees the change and re-extracts the affected units.
- [UNVAR-39] Row level security set outside the repository's SQL files (in the Supabase
  dashboard, or by an ORM's own migration format) is invisible to `client_exposure`, so those
  tables read as open.
- [UNVAR-39] A credential passed as a positional `args` entry in an MCP config is not
  detected, and on a minified line it can appear unredacted beside a detected key/value
  credential unless the secrets redactor recognises its shape.
- Two private-key headers on one line (minified JSON) are both judged by the body after the first, so a placeholder key followed by a real one on the same line reports neither. [UNVAR-3]
- [UNVAR-36] `site/README.md` ("On launch day") still says
  `test_no_github_link_until_the_repository_is_public` skips itself once `LICENSE` no longer
  says proprietary. It now always runs and the launch thread deletes it; the README line is
  left for an owner-merged site change.
- [UNVAR-36] Git history still holds the whole-token test fixtures that the working tree now
  builds from fragments. The launch ticket decides how history is published.
- [UNVAR-36] `.github/dco.yml` does nothing until the owner installs the DCO GitHub App. Once
  it is installed, every commit needs a `Signed-off-by` line, and neither the CLAUDE.md commit
  conventions nor the autopilot builder use `git commit -s` yet, so every autopilot PR would
  fail the DCO check. Add sign-off to both before installing the app.
- [openrouter-sim] A placeholder credential on a line with other quoted values (a
  `Content-Type` header beside `Bearer REPLACE_ME`) still goes to the verifier, which may
  confirm it. The deterministic check only rejects when every value is a placeholder.
- [openrouter-sim] Small models fill a capability's object with a restatement of its action,
  so comparison matrix cells read "User can View the home page Home page content". Cosmetic;
  the cell template joins actor, action, and object as given.
- [UNVAR-45] The `split` phase loads grammars too, and only the inventory notes a missing
  one: if a grammar arrives or vanishes between the inventory and the split (a resumed run on
  another machine), the split's units can differ from what the note says. The split still
  logs its own warning.
- [UNVAR-45] The Docker build fetches grammars after the source is copied, so every source
  change downloads them again (about 22 MB). Fetching before `COPY src` would need the
  grammar list outside the package.
- [UNVAR-219] A truncated grammar file whose `.sha256` was rewritten to match it kills the
  process that loads it (`grammars status`, `doctor`, `grammars fetch`, a run). Damage after
  the download never matches the digest, so this needs a hand-edited cache; delete the pack's
  version folder and run `grammars fetch`.
- [UNVAR-40] Model findings are not deterministic between runs: one reworded or moved more
  than `baseline.line_drift` lines shows in the delta as one resolved and one new. Scanner
  findings match by id, title and path, or fingerprint; a grouped scanner finding (oversized
  files and functions, hardcoded values of one kind, TODO density, swallowed errors) matches
  by scanner and rule whatever its count or first path (UNVAR-49).
- [UNVAR-49] Other scanner findings that list several places (dependency or build
  directories, large binaries, unpinned dependencies, suppression files, bulk commits,
  client-exposure groups) still match by title and first path: when the first listed place
  changes, they show as one resolved and one new.
- [UNVAR-49] A group's "changed" reflects its count and severity only: the same number of
  members with one swapped for another reads as persistent. Swallowed errors count at most 20
  (the evidence cap), so a change above 20 is not seen.
- [UNVAR-49] A TODO-density or swallowed-errors finding in a baseline written before UNVAR-49
  has no count, so a change in its count is not shown until the baseline is a newer review.
- [UNVAR-40] A tool renamed between reviews has no delta: a baseline is resolved by tool
  name, in a findings artifact too (its `tool` field), and the run warns "not in the
  baseline".
- [UNVAR-40] The executive summary prose does not mention the delta (it would cost a model
  call on every baseline change); the section above it carries the comparison.
- [UNVAR-60] A consultant named `true`, `false`, or a capitalised spelling of either (`True`,
  `FALSE`) gets no author in HTML and PDF exports: pandoc reads a command-line metadata value
  in those spellings as a YAML boolean. Word exports are unaffected.

- [UNVAR-64] A custom `report.branding.html_css` written before 0.1.1 has no `tbody th`
  rule, so the row headers in an HTML export's summary tables take its header styling (wash
  background, bold) until the rule is copied from the bundled `report.css`. PDF and Word are
  unaffected.
- [UNVAR-89] A credential only gitleaks recognises can appear in an Opengrep excerpt
  (UNVAR-264, above, says what else can).
  `--x-ignore-semgrepignore-files` is marked internal upstream and may disappear, which
  turns the scan into a "not checked" note rather than wrong results. Two rules of a
  consultant's whose ids end in the same word get the same title (the full rule id is in the
  summary and the evidence notes).
- [UNVAR-254] The bundled `sast` rules miss, by design or by Opengrep's limits:
  - input that reaches the flaw through more than three calls (Opengrep 2.2.0's fixed depth;
    its warning about it is not repeated), or through a cache, a queue or a database;
  - input that is not read from a request (a file, a message, the command line, a function's
    argument), and request input read through a framework the rules do not name. They know
    Flask, Django, FastAPI and Starlette; Express, Next.js and Koa; `net/http`, gin, echo,
    fiber, chi and gorilla/mux; the Servlet API, Spring and JAX-RS; ASP.NET Core; PHP's
    superglobals, Laravel and Symfony;
  - other languages, and code run by a Go interpreter package (Go's standard library has none).
- [UNVAR-254] They can report a place that is safe:
  - TLS verification off in a test, or behind a debug setting: the rule reads one call, not when
    it runs;
  - MD5 or SHA-1 named as a password hash for another purpose, such as asking a
    breached-password service for a SHA-1 prefix;
  - a method that shares a database call's name (`->query(...)` on a PHP repository class);
  - a check of the input in a helper of your own, such as one that validates a path or a host.
    Checks the rules know (a parameterised query, `shlex.quote`, a base name, a number, an
    allow-list or prefix test in the same function) stop the match.
  Dismiss these in triage.
- [UNVAR-254] A symbolic link to `/` in a repository with JavaScript makes Opengrep 2.2.0's
  cross-file run walk the whole machine's folders until its 15 minutes are up. Nothing outside
  the source is reported; the rules then run within each file, and a note says so.
- [UNVAR-254] With `scanners.sast.rules` set, Opengrep runs twice, once per rule set.
- [UNVAR-287] Input is not followed into or out of a file over 1 MB: it is read on its own, after
  the cross-file run. A file over 5 MB is not read, nor is a `.min.js`, which Opengrep always
  leaves out, and "Not analysed" names both. With an older Opengrep, or after a failed cross-file
  run, many slow files of 1 to 5 MB can use up the one run's 30 minutes, and then no result of that
  rule set is kept; a note says so. A rule that needs more than about 5 seconds on one file is
  dropped for that file, which one line of a megabyte of code can cause; "Not analysed" names those
  files too. An Opengrep that does not list the files it skipped leaves files over 1 MB unread
  without a note.
- [UNVAR-260] Opengrep runs in a process group of its own, so only Unvarnish stops it. If
  Unvarnish itself is killed (`kill`, or its terminal window closed) during a scan, Opengrep
  runs on until it finishes, and its temporary folder stays; `pkill opengrep` ends it. The
  folder (`unvarnish-opengrep-*`) also stays, with no note, if it cannot be removed after a
  scan; Opengrep 1.x's log in it quotes the source.
- [UNVAR-269] `config check` knows the models that need 30-day data retention from a fixed list,
  so it says nothing of one released later, or of a model named differently behind a gateway.
  The API's own refusal is still shown.
- [UNVAR-274] The Opengrep source in the site kit is its repository with the submodules. What its
  build downloads and links into the binary is not in it: the OCaml libraries that its
  `opam/*.opam` files name, and the tree-sitter C runtime that
  `libs/ocaml-tree-sitter-core/scripts/download-tree-sitter` fetches. The archive was made and
  checked on Linux only, not on a Mac.
- [UNVAR-274] That source still holds rules marked "Commons Clause" that Opengrep's own repository
  carries, though `tests/semgrep-rules` is left out for that licence: most are in
  `tests/precommit_dogfooding/` (`python.yml`, `bandit.yml`), with single ones elsewhere under
  `tests/` and `perf/`.

- [UNVAR-92] An engagement extracted before the hidden-text escaping keeps those extractions:
  the extract phase reruns only when its units, model or prompt change, so a unit with hidden
  characters is asked again with escaped text only on such a rerun or `run --force`. The scan
  reruns once and reports the characters either way.
- [UNVAR-92] Hidden characters are reported in source, config and rule files only, not in
  Markdown or other documentation outside the rule-file list, generated or minified files, or
  (by default) tests. Runs of variation selectors or private-use characters shorter than
  `long_run` (32) are escaped in excerpts and prompts but not reported. A single variation
  selector after a visible character is treated as legitimate, so a payload spread one
  selector per character is neither reported nor escaped. A tag-character payload is shown
  as escapes, not decoded to the text it spells.
- [UNVAR-92] Right-to-left locale files are recognised by a language code (`ar`, `he`, `fa`,
  `ur` and others) in the path of a translation-shaped file (`.json`, `.po`, `.xliff`,
  `.properties`, ...; `.js` and `.ts` only inside a locale folder); one elsewhere reports its
  isolates, and so does a locale line with no right-to-left letter. A bidi mark on a line
  with a right-to-left letter is not reported in any file, and an override on such a line of
  a locale file is not either, so an attacker who adds such a letter hides a mark anywhere,
  or an override only in a translation file. Other invisible characters (U+00AD soft hyphen,
  U+034F, U+115F/U+1160/U+3164 Hangul fillers, U+180E) are neither reported nor escaped, and
  a path or file name with a hidden character is escaped in documents and exports but kept
  raw in the JSON artifacts, which need it to open the file.
- [UNVAR-156] `deployment_exposure` withholds the whole line (`[line redacted]`) of every
  Dockerfile `ENV` or `ARG` hit whose parse is ambiguous: a bare word after `KEY=value` in
  an `ENV` (which Docker refuses; the words after the first bare key are read as its value,
  and a secret-named or URL-password `K=V` among them is reported too),
  a word after a bare secret-named `ARG` name or an empty `X=`, or a plain word after
  `X=value` in an `ARG` (Docker reads it as another name, but it may be the value meant, or
  the rest of it, UNVAR-171; after a secret-named `X=value` that is itself reported, such
  words are read as its value, so a build arg named there is not reported on its own; after
  an empty or switch value they are read as names. After a pair reported for a URL password
  (`ARG DB_URL=postgres://u:pw@h/db <word>`), whatever its name, the words are read as its
  value too (UNVAR-215). A word shaped like a secret name that may be a value, as in
  `ARG DB_PASSWORD <word>_TOKEN` or `ARG A=1 <word>_TOKEN B`, is still reported as a build
  arg, but when the line is withheld no note names any build arg after the instruction's
  first word (UNVAR-215), real names such as the `DB_PASSWORD` in `ARG A=1 B DB_PASSWORD`
  included: the reader opens the file for them),
  a word, quoted value or legacy-form value that runs across a continued line (an escaped
  space or tab, NBSP, `\v` or `\f` at the line break joins the words), and an
  instruction with a quote or backslash that is read without shlex (over 64 KB, or an
  unclosed quote). The whole
  instruction is withheld, so a hit on a continued instruction whose secret is on another
  line loses its excerpt too, and the reader opens the file for the line. Continued lines are
  joined as Docker joins them (no space added), so a fingerprint of a value continued across
  lines differs from earlier scans. An empty line inside a continuation still ends the
  instruction, where Docker skips it. A `# escape=` parser directive is not read, so a
  Dockerfile continued with a backtick is split at each line and a secret on a continuation
  line is not reported (never shown).
- [UNVAR-215] A no-break space or other Unicode space in a URL password is read as part of
  it only by `deployment_exposure` (Compose, Dockerfile, GitHub Actions `env:` and GitLab
  `variables:` values, and every excerpt it shows). The secrets scanner's URL rules and the
  shared `mask_userinfo` mask still end a password at any Unicode space, so such a password
  in source code or another config file is not reported, and a model prompt or a model's
  text is masked only up to the space (a password with a no-break space is not one any
  client sends unescaped, so this is left open). In a Dockerfile, a build arg reported
  from a withheld `ARG` or mixed `ENV` after its first word is named in no note, a real
  secret name included.
- [UNVAR-155] The quoted secret rule (`password = "..."`) reads a backslash as escaping the
  next character in every quoted value, as JSON, YAML double quotes and most languages do,
  and a doubled opening quote (`'it''s'`) as part of the value. A YAML or shell
  single-quoted value with a backslash before a quote that is not the last character on the
  line (`'C:\dir\' # note`) is therefore read past its real end and reported, and redacted,
  to the end of the line, so its fingerprint differs from the value's. A value with
  whitespace is reported only when an escaped quote comes before the whitespace (it is then
  reported to its closing quote); otherwise it is not reported, and when another secret on
  the line is reported it is shown as `…[redacted]` (UNVAR-190). Python's implicit
  concatenation across a space (`'abc' 'def'`) is reported as its first part only.
- [UNVAR-142] The unquoted secret rule reads YAML, INI, `.cfg`, `.conf`, `.properties`,
  `.env*`, `.npmrc`, `.pypirc` and `.yarnrc` files only, never source code, Dockerfiles
  (`ENV DB_PASSWORD=...`) or shell scripts, so such a value is not reported on its own;
  on a line with a reported secret, in any file, every other value after a secret-named key
  (`KEY=value`, `key: value`, `--password value`, quoted or not) is shown as `…[redacted]`:
  one shell word (outside a config file, the later words of an unquoted value with spaces
  still show), or the rest of the line after an upper-case name and a space (Docker's
  `ENV KEY value`) (UNVAR-190). A lower-case word and a space (`the token is ...`) is read
  as prose, so a value after one still shows. Its key must end in a secret word (`password`,
  `token`, `api_key`, `secret_key`, ...), so `SECRET_KEY_BASE` or a key ending in `_KEY`
  alone is missed, and a non-secret key ending in one (`num_token: 12345678`) is reported.
  The value must be one unquoted token running to the end of the line or a ` #` comment
  (in a YAML flow mapping, to the next `,` or `}`), 8 to 1024 characters long; anything
  else (a value with spaces, `S3cret more words`, or a properties `\ ` escape) is not
  reported, so a match never leaves part of a value in the excerpt. Text after ` #` is read
  as a comment in every format, though an INI parser without inline comments reads it as
  part of the value, so it is not shown. On a
  config-file line with any finding, everything after the first secret-named key or
  Kubernetes `value:` is shown as `…[redacted]` unless it is the one redacted value, so a
  value the rule declines (spaces, a bare CR) never shows beside one it reports. A key with
  more than 64 characters before its secret word is neither reported nor masked. A
  Kubernetes `env` entry is read in the flow form and in the block form with `name` before
  `value` and nothing between them; its quoted values may hold spaces. A URL password is
  reported in any file, Markdown included, unless it is a placeholder; one longer than 256
  characters, with a raw `/`, `#` or `?`, or in a lockfile on the working tree (lockfiles
  are read in history only) is not; when another URL on the same line is reported, the
  start of that long one shows in the excerpt.
  Two rules matching the same value on one line make one match, so a value repeated on one
  line counts once in the "more occurrences" note.
- [UNVAR-157] The unquoted secret rules skip translation files by path only: a YAML, JSON
  or properties file whose parent or grandparent directory is `locales`, `locale`, `i18n`,
  `l10n` or `lang`, or whose directory holds a `.po` file in the working tree, and whose
  name, last `.`, `_` or `-` part or folder is a locale tag (an ISO 639-1 language with
  known region or script subtags) or a bundle name (`messages`, `translations`,
  `translation`, `strings`),
  or a `messages_*.properties` bundle; deployment and application config (`docker-compose*`,
  `application*`, `values*.yaml`, `deployment*`, `Chart.yaml`, anything under `k8s/`,
  `helm/`, `charts/` or `deploy/`) never counts. A real secret in such a file is reported
  only by the other rules (quoted values, known key shapes, gitleaks), and a translation
  file anywhere else, or three or more levels under a locale directory, or with any other
  name (`locales/common.yml`, `i18n/errors.json`), is still read, so its labels are noise.
  Three-letter languages (`locales/fil.yml`) and variant tags (`de-DE-1996`) are read as
  config too. The other way, a config file in such a directory counts as a translation when
  it is named with a language code (`i18n/it.yml`), ends in one (`config.de.yml`,
  `config-eu.yml`, `tls-ca.yml`), is a language and region pair made of config words
  (`i18n/my_pg.yml` reads as Burmese in Papua New Guinea, `lang/is_ci.yml` as Icelandic in
  Côte d'Ivoire), or sits in a folder named like one, which includes a
  `lang/` tree of programming languages (`lang/cs/config.yml`, `lang/pl/secrets.yml`);
  its unquoted secrets are then missed (UNVAR-171 kept this: a lowercase `en_us.json` is a
  real translation, so case cannot tell them apart). In
  a YAML file only, a camelCase key
  ending in `Secret` (`clientSecret` included) or a dotted or bare `secret` key whose value
  reads as a Kubernetes object name (lowercase words joined by `-` or `.`, none a run of 8
  or more characters mixing letters and digits) is not reported, so a passphrase such as
  `correct-horse-battery` under such a key is missed; `JWT_SECRET` and `client_secret` are
  read as before. A key holding a `public_names` entry
  (`ANON_KEY`, `PUBLISHABLE`, `FIREBASE_API_KEY`, ...) is never reported by these rules,
  unless its value starts `sk.` (UNVAR-171): the prefix of a Mapbox secret token, checked
  under every public name, not only Mapbox's (UNVAR-215), so `FIREBASE_API_KEY=sk.<...>` is
  reported too. Another vendor's secret without that prefix filed under a public name is
  missed;
  the list is `client_exposure`'s default, and a list set in `engagement.yaml` does not
  change it. The two-line Kubernetes `env` form is reported only in a list whose parent
  key holds `env` (`env`, `extraEnv`, `environment`) or whose parent is not known, so a
  literal password in a helmfile `set:`, an Azure Pipelines `variables:` or an Argo
  `parameters:` list is missed, and a list under a key the tracker cannot read (quoted
  with spaces, templated) is read as an env list; the one-line flow form is read wherever
  it is. A URL password on a reserved example host (`example.com`, `.example`, `.test`,
  `.invalid`; not `localhost`, the reader's own machine, since UNVAR-171) in a `docs/`,
  `doc/` or `documentation/` directory is low
  severity, unless the same value is also found outside one, in the working tree or in git
  history; in a README or a Markdown, reStructuredText or AsciiDoc file it is not reported
  (UNVAR-194, below). Every file in such a directory, at any depth, counts as
  documentation, config included (`docs/.env`, `src/doc/settings.yaml`): a credential there
  on an example host that a real service accepts (an internal `.test` domain) is rated low
  (UNVAR-171 left this open: which file kinds are documentation is a choice to make).
- [UNVAR-117] File names are checked from the census, so a directory is seen only through
  the files in it: an empty directory with a hidden character in its name is not reported.
  Gitignored files and tool caches are not checked, and runs of variation selectors or
  private-use characters in a name are escaped but not reported. The name findings' evidence
  paths are the escaped names, so a SARIF location points at a path that does not exist as
  written; other findings on such a file keep the raw path in the JSON artifacts.
- [UNVAR-92] The MCP check reads JSON configs (`.mcp.json`, `claude_desktop_config.json`,
  `.cursor/mcp.json`, `.vscode/mcp.json` with comments, and the Windsurf, Roo, Gemini, Kiro
  and Amazon Q names): `npx`, `bunx`, `pnpm dlx`, `yarn dlx`, `npm exec`, `uvx`, `uv tool run`,
  `pipx run` and `curl | sh`, also behind `cmd /c`, `sh -c` or `powershell -Command`. A
  Docker image tag, a TOML or YAML agent config and a remote server given by `url` are not
  checked.
- [UNVAR-94] Batch mode covers only verify and the render prose calls (option B). Batching
  every phase (option A: extract in waves that respect the neighbourhood order, the rollups
  after it) is a follow-up. In batch mode a request the batch could not answer, a structured
  reply that needs a retry or repair, a cut-off or miscounted prose block, and a refusal's
  retry and fallback are ordinary calls at the full price, so a refused request reaches the
  primary model once more than in a synchronous run. A batched phase waits for its whole
  batch (usually under an hour, at most 24 hours) before writing anything. The `compare` and
  `ask` calls are never batched.
- [UNVAR-94] A rerun whose prompts changed since a batch was stored (new inputs, another
  effort, a new prompt version) first waits for that old batch to end and caches its replies,
  which the new prompts never use, then submits a new batch and waits again.
- [UNVAR-94] A stored batch submitted for another backend or model than the phase now uses is
  dropped without being collected, although it was paid for.
- [UNVAR-94] Batch mode ran once against the live Message Batches API (UNVAR-199, 2026-12-12,
  model `claude-sonnet-5-5`, a small two-file Flask tool, main at 69638043). The verify batch
  (5 requests) and the render-prose batch (5 requests) each ended with every request
  succeeded, none errored or expired and none fell back to ordinary calls, in about 2m02s per
  batch. All 5 high or critical findings were confirmed in `findings.json`, all five prose
  blocks rendered with no fallback text and `failures.json` was empty. The run used 48,562
  tokens at a cost of at most USD 0.12, with the batch lines priced at 50%. The verify batch
  showed 4,896 cache-read tokens, so `cache_control` inside a batch request's params does hit
  the cache. That run needed `uv run --with keyring` because of UNVAR-183. Still open: only
  one model and one small tool were tried, so larger runs, other models, structured-output
  retries and repairs, refusals and expired batches are checked only against fakes built from
  the SDK's own types. The opt-in live batch smoke (UNVAR-159,
  `scripts/smoke.sh --batch-only`) repeats that check on demand on one small tool; CI never
  runs it, so a change that breaks batch mode against the live API shows only when someone
  runs it.
- [UNVAR-178] Imported SARIF text is escaped as inline Markdown before it is stored, so the
  SARIF and CSV exports (and `ask`) show its backslashes: a message `a [b](c)` exports as
  `a \[b\](c)`. The documents render it as written.
- [UNVAR-236] Imported SARIF text still shows these values. In messages, rule descriptions
  and names, and suppression justifications, a value is masked only when a secret rule
  recognises it, it follows "bearer" (and is at least 8 of the characters `A-Za-z0-9._~+/=-`,
  not a letters-only word under 20 characters), or it follows a secret-named key (one
  ending in `api_key`, `secret`, `password`, `passwd`, `pwd`, `auth_token`, `access_token`,
  `token`, `access_key` or `secret_key`) and `=`, `:`, `=>`, `==` or `:=`, or, for an
  upper-case key or a `--flag`, a space. So a value after another name
  (`credential=`, `pass=`, `private_key=`, `Authorization: Basic ...`), a short or
  letters-only bearer token (`Bearer abc123`, `Bearer abcdefghij`), after a lower-case key
  and a space (`password hunter2`), or past the first word of an unquoted value with spaces
  (`password=two words` keeps `words`) still shows. So does a quoted value with an
  apostrophe and a space in it (`'it's me'` keeps `me'`), a key wrapped in Markdown
  (`` `password`: value ``, `**password**: value`), `bearer:` or a quoted bearer token, the
  part of a bearer token after a character outside its set, and a key with a hidden
  character before its separator (hidden characters are escaped first). The other way, prose
  is sometimes masked: after an upper-case secret word and a space the rest of the line goes
  (`The SECRET_KEY setting must not be hardcoded` keeps `The SECRET_KEY`), after a
  secret word and a colon one word goes (`JWT token: missing expiry check`), and
  `PWD=/home/user/app` is masked. The rule id, file, line and excerpt still say what the
  finding is. Rule ids, tool names and versions are
  redacted only by the secret rules before they are cut to their character sets, so a rule id
  `password:hunter2` shows whole and `password=hunter2` shows as `password_hunter2`. The
  source line beside an imported result is read from the tool's own copy and redacted as
  `sast` excerpts are (UNVAR-264, above).
- [UNVAR-178] The scan's inputs hash reads at most 256 MiB of SARIF per tool; past that, a
  file counts by its name, size and modification time, so an edit that keeps both is missed
  until `run --phase scan --force`. The config mirror itself always compares the bytes.
- [UNVAR-178] A SARIF path that is not a census path is matched by the longest census path
  it ends with, so a result for another repository's `src/app.py` lands on this tool's
  `src/app.py` when the client's file names the wrong tool.
- [UNVAR-192] Repository text in scanner findings is set as code spans or escaped before it
  is stored, so the SARIF and CSV exports (and `ask`) show the backticks around package
  names and versions, and the backslashes in an escaped git author name or commit message
  (`jane\_doe`). "Known vulnerabilities in", "Known malicious package:" and "Dependency
  licence outside the allowlist:" keep their finding ids (and so their `triage` entries and
  baseline pairs), but the SARIF export's rule id for each hashes the new title, so GitHub
  code scanning closes those alerts once and opens them again under the new rule, and a
  dismissal made in GitHub (not in `triage`) does not carry over.

- [UNVAR-205] unvarnish.tech's share image (`og-image.png`) still draws the older
  stripped-layers motif, not the mark the favicons and header now use; the ticket left the
  Open Graph image out of scope. At 16 px the two fading bars are soft (each is about two
  pixels tall), and the graphite tile has little contrast on a dark browser tab strip; the
  drawing is the owner's, so neither is changed here.
- [UNVAR-232] n8n exports: only the five `n8n` rules look at nodes. Form Trigger, Chat
  Trigger and other public trigger nodes are not reported as unauthenticated endpoints; only
  Webhook nodes are. Opengrep reads the export's JSON, so its rules never see Code-node code
  (the model and the other scanners do). A file of several workflows (`n8n
  export:workflow --all`) is not read node by node: export each workflow on its own with
  `--separate`. An export that cannot be read node by node is analysed as plain JSON, as on
  main, so values the secrets rules do not recognise (a weak password, a Bearer token in a
  header) stay visible in it to `ask`; it is never split into units, so no model reads it.
  An export stores a Code node's code as one JSON line, so a gitleaks finding there masks
  every line of that node's code in the prompts, not only the flagged one; a gitleaks line
  elsewhere in an export masks each view line holding one of its values. An expression
  holding any literal under a secret name, a node reference `$('Name')` included, is masked
  whole, and so is one with a `/` inside `{{ }}` (a division as much as a comment). Values
  under names neither the secret names nor the four auth headers match (`key`, `passphrase`,
  `X-Auth`), and a secret written into plain text (`password: ...` in a note,
  `export API_KEY=...` in a command) where no secrets rule recognises it, stay visible.
- [UNVAR-181] Macro workbooks are read for their VBA source only. Not analysed: Excel 4.0
  (XLM) macro sheets, formulas and cell contents (so a secret typed into a cell is not
  reported by the built-in scanners), p-code of a project whose source was removed or
  differs from it ("VBA stomping": the source is what is analysed), UserForm layouts
  (`.frx`), loose exported `.bas`/`.cls`/`.frm` files (not recognised as VBA), and add-ins and templates (`.xlam`, `.xltm`, `.dotm`), PowerPoint
  (`.pptm`) and legacy `.doc`/`.xla` files. A text-format file saved as `.xls` (HTML or CSV
  that Excel opens) is read as nothing and listed under "Not analysed" (UNVAR-216); a
  workbook without a VBA project is read as nothing and not listed. gitleaks, opengrep,
  external SARIF and history findings in a workbook keep only the file name. There are no
  macro-specific rules yet (auto-run procedures, `Shell`, `CreateObject`, downloads); the
  model reads the code as any other. A reviewer's `triage.added` evidence in a workbook
  cannot name a module and is checked against the census's line count of all modules
  together.
- [UNVAR-216] A secret in a workbook's VBA can be reported twice: once by the built-in rules,
  with its module and line, and once by gitleaks, which reads the raw file and so names the
  file only. With gitleaks 8.30.1 this is rare: its default rules skip every `.xls` by name,
  and it does not look inside a zip package, so it takes a legacy workbook saved under
  `.xlsm`, `.xlsb` or `.docm`, whose compiled macros can hold strings in clear. gitleaks
  redacts the value, and a raw line can hold cells beside macro text, so Unvarnish cannot tell
  the same secret from a second one in a cell, and keeps both. When both appear for one
  workbook, check the module line first, then search the workbook for another value.
- [UNVAR-216] The VBA part of a package is found by its usual name, not by following the
  package's relationships. A crafted workbook with a harmless `vbaProject.bin` at the usual
  place, whose relationships name a part called something else as its VBA project, is read at
  the usual place, with no note.
- [UNVAR-216] A secret that git history shows in a workbook or misnamed file whose text is not
  read is noted as "removed from the working tree", although the file may still hold it.

## Fixed

Fixed in the known-issues burn-down (see the CHANGELOG for details):

- `git log` failure reported as "no commits": the reason now quotes git's error; an empty repository still says "no commits".
- Renames in `--numstat` not parsed: parse `a/{old => new}` and `old => new` to the new path.
- Only the root `.gitignore` honoured: excluder loads every `.gitignore` and applies it below its directory.
- git subprocesses decode with the locale: `encoding="utf-8"` on every git call.
- `hygiene` uses `splitlines()`: split on `\n` only.
- All private keys share one fingerprint: fingerprint header plus the first body line.
- "Removed from the working tree" wrong for skipped files: say "removed" only when the path is absent from the census.
- No prefilter before history regexes: per-rule literal prefilter on each line.
- AI-tooling pattern matches Devin/Cline; misses email-only Anthropic trailers: bot names need a bot-like email; match `noreply@anthropic.com`.
- Extension map case-sensitive; `.ipynb` unmapped; `bin` over-excludes: case-insensitive suffix lookup; `.ipynb` maps to `jupyter`; drop `bin` from build dirs.
- History findings identified by title suffix: `history` tag.
- gitleaks note only in the log: scanner notes rendered under "Not analysed".
- Disable switches treat `0` as disable: only `1/true/yes/on` disable.
- Inventory freshness ignores osv-scanner and dependency options: both in the inventory inputs hash.
- Hostname pattern backtracks quadratically: find TLD occurrences, walk back over host characters (linear).
- gitleaks repeats one history secret at different lines: history results deduplicated by rule, path, and commit.
- "Files too large" paragraph wording: one listing, accurate about what is skipped, mentions the line cut-off.
- `generated_bulk` counts deletions: added lines only.
- Vulnerabilities not by severity: "9 (2 high, 7 medium)".
- Test files under `build/` treated as build output: not when a test directory contains the build directory.
- Doc links in comments reported as hardcoded URLs: skip URLs on comment-only lines.
- Token redaction hides commit SHAs and file names: keep hex SHAs and names with an extension.
- Unknown keys silently ignored: `config check` and every load warn with the dotted key.
- `report.templates_dir` resolves against the cwd: against the engagement root.
- `status`/`cost` crash on a corrupt artifact: shown as unreadable.
- Freshness re-reads whole artifacts: read only the `meta` object from the file's tail.
- Anthropic default `context_window` 200,000: 1,000,000 for `anthropic` backends unless set.
- Dry-run counts stale units; "≤ USD" label: count against the current index; label "≈ USD".
- HTML windows not flagged in the prompt: unit message says "window N of M" for windowed units.
- `max_completion_tokens` for newer OpenAI/Azure: capability `max_tokens_param`; switch automatically on the 400 that names it.
- `render` skipped after a budget stop: render runs after a budget stop; documents show what is complete.
- Verify dedupe merges distinct problems; missing confidence becomes 0.0: key includes overlapping lines; merged count kept; `None` stays `None`.
- `verify`/estimate read stale artifacts: read only ids in the current index.
- Store/system module lists unfiltered: filtered against known paths.
- Two chunks can share a prefix label: labels made unique.
- Prose tag accepts only double quotes: single quotes too.
- Truncated prose accepted: `max_tokens` stop retried once with twice the limit, else recorded.
- Module rollup prompts not trimmed to the window: units trimmed to fit, with an omitted count.
- Model lists uncapped in documents: caps with "(+N more)".
- `call_structured` records a fatal config error per item: re-raised.
- Empty module map renders an empty Mermaid: diagram omitted with a sentence.
- "Used by" matching is substring-based: whole-name matching.
- Prose fallback persists until `--force`: render stays stale while any fallback text is present.
- Model summaries not redacted: summaries, descriptions, purposes redacted at write time.
- `config check` cannot see a server context limit: `config check --probe-context` sends a long prompt with a marker at the start.
- "Serves" column unescaped: `cell` filter.
- `recommended_tool` not validated: unknown names marked "(not a reviewed tool)".
- Unmapped footnote wording without normalisation: says normalisation did not run.
- A crash in `compare` leaves `failures.json` empty: the crash is recorded.
- A failed consolidation is fresh: stays stale so `compare` retries.
- Exit-2 detection matches message text: a typed error.
- No caps on normalisation input or matrix rows: caps with a note.
- Call with no tool spends the forced-answer turn: treated as an invalid call, turn not spent.
- Unknown-tool branch unreachable: removed.
- Empty line ends a session; Ctrl-C prints nothing: `exit`/`quit` end it; Ctrl-C prints the saved line.
- Schema sent twice on non-native backends: once.
- BM25 rebuilt per query: built once per session.
- `grep_source` on unbounded lines: lines cut at 2,000 characters.
- `grep_source` hung on a catastrophic regex: bounded by `ask.grep_timeout_s` (UNVAR-9).
- Question unredacted; second-resolution names; log named `run-`: redacted; millisecond names; `ask-<ts>.log`.
- No tests for truncation or `get_module` by path: tests added.
- Second export in one second overwrites: suffix `-2`, `-3`.
- Export table truncates paths: paths fold instead of truncating.
- `--template` treats any non-`.docx` as CSS: only `.css`; anything else is an error.
- [UNVAR-206] Code-review bake-off: a failed or capped run's row has a blank `score`,
  which the shared ledger's test (bonham-ops `tests/test_model_results.py`) rejects today;
  such rows stay in `bench/code-review/results/` until that test accepts a blank score
  when `notes` starts `failed:` or `capped:` (BORG-362). A row's cost is the list price given times the
  real token counts, not what the provider charged, so it can differ from earlier ledger
  rows taken from OpenRouter's bill. A real problem the answer key does not list counts as
  a false finding unless it sits near a key entry or hits one of its patterns.
- Exporting one tool exports the comparison: only when no tools are named or `--doc comparison`.
- Dependencies reinstall on every source change; `VOLUME` hides a missing `-v`: dependency layer before source; no `VOLUME`; warn when `/engagement` is not a mount.
- The image and site kit had no exploit data bundle, so their runs said "exploit data: not checked" (UNVAR-90): the image now fetches it beside the end-of-life bundle (`EXPLOIT_DATA=skip` builds without it), and the site-kit check prints its date (UNVAR-101).
- Windows paths in osv output: backslashes normalised before relativising.

Fixed earlier:

- The comparison risk table rendered as one line (a block tag ate each row's newline). [4 → fixed in 7]
- `GIT_TERMINAL_PROMPT=0` was not set, so a private URL could stall an unattended run. [1 → fixed in 7]
- Files over 5 MB were skipped without being listed under "Not analysed". [1 → fixed in 7]
- Text I/O did not declare UTF-8. [1 → fixed in 7]
- Model prompts other than ask lacked the "data, not instructions" line. [3, 4 → fixed in 7]
- A backtick in an excerpt broke the Markdown code span. [1 → fixed in 3]
- The run log file was missing. [1 → fixed in 2]
- `report.branding` paths resolved against the current directory. [1 → fixed in 6]
