"""`mask_command`: a command line in a report shows what runs, never a credential
(UNVAR-253)."""

from __future__ import annotations

import random
import string
import time

import pytest

from unvarnish.scanners.command_mask import MAX_COMMAND, mask_command, mask_label

PW = "hunterValue"  # reads as a word: only the reading of the command hides it
TOKEN = "k3" + "ZmPq9sLx2Vn7Rt4Wy8Bd"

LEAKS = [
    f"mysql -uroot -p{PW} app",
    f"mysql -u root -p {PW}",
    f"mysql --password={PW}",
    f"mysql --password {PW}",
    f"mysqldump -h db -uroot -p'{PW}' app > dump.sql",
    f"/usr/bin/mysql -p{PW}",
    f"docker exec db mysql -uroot -p{PW}",
    f"curl -u admin:{PW} https://api.example.org/v1",
    f"curl -uadmin:{PW} https://api.example.org/v1",
    f"curl --user=admin:{PW} https://api.example.org/v1",
    f"curl -H 'Authorization: Bearer {TOKEN}' https://api.example.org",
    f'curl -H "X-Api-Key: {PW}" https://api.example.org',
    f"curl -d '{{\"password\": \"{PW}\"}}' https://api.example.org",
    f"curl https://api.example.org/?key={PW}",
    f"wget --http-password={PW} https://x.example.org",
    f"sshpass -p {PW} ssh deploy@host",
    f"sshpass -p{PW} ssh deploy@host",
    f"redis-cli -a {PW} ping",
    f"redis-cli -a{PW} ping",
    f"docker login -u me -p {PW} registry.example.org",
    f"docker login -p{PW} registry.example.org",
    f"echo {PW} | docker login --password-stdin",
    f"npm publish --otp={PW}",
    f"twine upload -u __token__ -p {PW} dist/*",
    f"PGPASSWORD={PW} psql -h db app",
    f"psql postgres://app:{PW}@db/app",
    f"openssl enc -aes-256-cbc -k {PW}",
    f"openssl enc -pass pass:{PW}",
    f"rabbitmqctl add_user app {PW}",
    f"htpasswd -cb .htpasswd admin {PW}",
    f"aws configure set aws_secret_access_key {PW}",
    f"kinit <<< {PW}",
    f"@mysql -p{PW}",
    f"$(MYSQL) -p{PW}",
    f"${{MYSQL}} -p{PW}",
    f"zip -P {PW} a.zip dist",
    # programs that are not on the list
    f"./serve --pwd={PW}",
    f"./serve --pwd {PW}",
    f"./serve --db-password={PW}",
    f"./serve --api-key {PW}",
    f"./serve --auth={PW}",
    f"./serve --user admin:{PW}",
    f"./serve -u admin:{PW}",
    f"./serve -uadmin:{PW}",
    f"./serve -p {PW}",
    f"./serve -p={PW}",
    f"./serve -u=admin:{PW}",
    f"./serve /password:{PW}",
    f"./serve -H 'X-Token: {PW}'",
    f"./serve --header 'X-Token: {PW}'",
    f"./serve -HX-Token:{PW}",
    f"./serve Bearer {PW}",
    f"./serve --from admin:{PW}@host/db",
    f"./serve --url=postgres://app:{PW}@db/app",
    f"./serve amqp://app:{PW}@mq",
    f"./serve {TOKEN}",
    f"./serve --opt {TOKEN}",
    f"./serve /srv/{TOKEN}/x",
    f"./serve password {PW}",
    f"./serve '-x {PW}'",
    f"./serve password:{PW}",
    f"./serve --password{PW}9",
    f"./serve '{{\"a\": \"{PW}\"}}'",
    f"./serve ${{DB_PW:-{PW}}}",
    f"./serve '${{X:-{PW}}}'",
    f"./serve $(cat {PW})",
    f"./serve `cat {PW}`",
    f"./serve <<EOF\n{PW}\nEOF",
    f"./serve <<< {PW}",
    f"./serve # {PW}",
    f"{'API_' + 'KEY'}={PW} ./serve",
    f"X={PW} ./serve",
    f"X='a b {PW}' ./serve",
    f"env X={PW} ./serve",
    f"cross-env NODE_ENV=production X={PW} node app.js",
    f"docker run -e X={PW} image",
    f"docker run -eX={PW} image",
    f"docker run --env X={PW} image",
    f"docker run --env=X={PW} image",
    f"kubectl create secret generic db --from-literal=v={PW}",
    f"npm config set //registry.example.org/:_authToken {PW}",
    f"npm config set //registry.example.org/:_authToken={PW}",
    f"git config http.extraheader 'AUTHORIZATION: basic {PW}'",
    # through shells, runners and interpreters
    f"sh -c 'mysql -p{PW}'",
    f"bash -lc \"redis-cli -a {PW}\"",
    f"sh -c \"sh -c 'mysql -p{PW}'\"",
    f"ssh deploy@host 'mysql -p{PW}'",
    f"concurrently 'X={PW} vite' 'mysql -p{PW}'",
    f"nodemon --exec 'X={PW} node app.js'",
    f"python -c 'connect(\"{PW}\")'",
    f"python -cconnect({PW})" .replace("(", "\\(").replace(")", "\\)"),
    f"node -e {PW}",
    f"php -r {PW}",
    # after an operator, and where a shell could not read the text
    f"npm run build && mysql -p{PW}",
    f"npm run build; mysql -p{PW}",
    f"npm run build || mysql -p{PW}",
    f"cat x | mysql -p{PW}",
    f"(mysql -p{PW})",
    f"npm start\nmysql -p{PW}",
    f"mysql \\\n  -p{PW}",
    f"./serve 'open {PW}",
    f"./serve \"open {PW}",
    f"./serve $(open {PW}",
    f"./serve ${{open {PW}",
    f"./serve `open {PW}",
    f"X={PW} 'open",
    f"./serve {PW} " + "x " * MAX_COMMAND,
]


@pytest.mark.parametrize("command", LEAKS)
def test_no_credential_survives(command):
    shown = mask_command(command)
    assert PW not in shown and TOKEN not in shown
    assert "…" in shown or command.startswith("./serve # ")  # a comment is dropped


# Marked by a rule of their own (review of UNVAR-253).
MARKED = [
    f"java -Dfoo={PW} -jar app.jar",
    f"gradle publish -PnexusLogin={PW}",
    f"C:\\tools\\mysql.exe -p{PW}",
    f'"C:\\Program Files\\MySQL\\mysql.exe" -p{PW}',
    f"mysql5.7 -p{PW}",
    f"redis-cli6 -a {PW}",
    f"mysqlslap -p{PW}",
    f"expdp scott/{PW}@db",
    f"./load scott/{PW}@db",
    f"./mount -U me%{PW} host",
    f"mosquitto_pub -u a -P {PW} -t x",
    f"perl -i -pe {PW} f",
    f"node -pe {PW}",
    f"python -u -c {PW}",
    f"sed -i s/DB_PASSWORD/{PW}/ app.ini",
    f'[ "$ADMIN" = "{PW}" ] && ./serve',
    f'[[ $ADMIN == {PW} ]] && ./serve',
    f"./serve password = {PW}",
    f"./serve password is {PW}",
    f"./serve --password -- {PW}",
    f"./serve secret {PW}",
    f"./serve pass {PW}",
    f"./serve --jwt {PW}",
    f"./serve --bearer={PW}",
    f"./serve --otp {PW}",
    f"./serve --login admin:{PW}",
    f"./serve a=={PW}",
    "./serve aHVudGVyVmFsdWU==".replace("aHVudGVyVmFsdWU", PW),
]


@pytest.mark.parametrize("command", MARKED)
def test_no_marked_value_survives(command):
    shown = mask_command(command)
    assert PW not in shown and "…" in shown


MIXED = "Hunter2pw"  # what a password nothing marks looks like


@pytest.mark.parametrize("command", [
    f"./db.sh -p{MIXED}", f"./db.sh -P {MIXED}", f"./db.sh {MIXED}", f"./db.sh --code {MIXED}",
    f"./db.sh me:{MIXED}", f"./db.sh https://hooks.example.org/T0/{MIXED}", f"./db.sh /p:{MIXED}",
    f"for i in {MIXED}; do ./x $i; done", f"./db.sh 'pa${MIXED}'", f"composer config a.b {MIXED}",
])
def test_a_run_of_letters_and_digits_that_is_no_word_goes(command):
    assert MIXED not in mask_command(command)
    assert MIXED not in mask_command(command.split())


@pytest.mark.parametrize("command", [
    "java -Xmx2048m -XX:+UseG1GC -jar target/app-1.0.0-SNAPSHOT.jar",
    "./s3backup.sh --keep 7", "python -m pkg.worker --queue high",
    "uvicorn app:app --port 8000", "npx acme/tool@v4", "pip install torch==2.1.0+cu118",
    "gunicorn app:app --access-logfile - --timeout 120", "jest --maxWorkers=50%",
    "C:\\Python311\\python.exe D:\\jobs\\import.py",
])
def test_ordinary_commands_stay_as_they_are(command):
    assert mask_command(command) == command


@pytest.mark.parametrize("command", [
    "next dev --turbopack", "eslint . --ext .ts,.tsx --max-warnings 0", "tsc -p tsconfig.json",
    "prettier --write src/components/**/*.tsx", "jest --coverage --runInBand",
    "webpack --config webpack.production.config.js", "npm install -g @angular/cli@17",
    "docker run --rm -p 8080:80 -v ./data:/var/lib/postgresql/data acme/reporter:latest",
    "docker build -t ghcr.io/acme/myapp:1.4.2-alpine3.19 .", "kubectl apply -f k8s/overlays",
    "gunicorn -w 4 -b 0.0.0.0:8000 -k uvicorn.workers.UvicornWorker config.wsgi:application",
    "java -cp lib/* com.example.reporting.MainApplicationKt", "./gradlew assembleRelease",
    "python manage.py migrate --noinput", "mvn clean install -DskipTests -Pproduction",
    "dotnet run --project src/MyCompany.WebApi/MyCompany.WebApi.csproj", "set -euo pipefail",
    "openapi-generator generate -i openapi.yaml -g typescript-fetch", "launchctl list",
    "/opt/scripts/nightly_etl.sh >> /var/log/nightly_etl.log", "rimraf dist node_modules/.cache",
    "rsync -avz --delete build/ deploy@web01.example.com:/var/www/html/", "go run ./cmd/server",
])
def test_what_people_need_to_read_stays(command):
    assert mask_command(command) == command


ALNUM = string.ascii_letters + string.digits
FORMS = {
    "argument": lambda v: ["./x.sh", v], "quoted": lambda v: f"./x.sh '{v}'",
    "flag and value": lambda v: ["./x.sh", "-a", v], "attached": lambda v: ["./x.sh", f"-a{v}"],
    "long flag": lambda v: ["./x.sh", "--code", v], "with =": lambda v: ["./x.sh", f"--code={v}"],
    "pair": lambda v: ["./x.sh", f"name:{v}"], "in a path": lambda v: ["./x.sh", f"/opt/{v}"],
    "in a URL": lambda v: ["./x.sh", f"https://h.example.org/a/{v}"],
    "redirection": lambda v: f"./x.sh > '{v}'",
}


@pytest.mark.parametrize("form", FORMS)
@pytest.mark.parametrize("symbols", ["", "+/", "#!^*?_-.,:~+", "!@#$%^&*="])
def test_generated_values_go_whole_or_in_part(form, symbols):
    """docs/known-issues.md: a few read as words by chance, whatever the rule."""
    rng = random.Random(253)
    values = ["".join(rng.choices(ALNUM + symbols, k=16)) for _ in range(400)]
    shown = [v for v in values if any(v[i:i + 6] in mask_command(FORMS[form](v))
                                      for i in range(11))]
    assert len(shown) <= (24 if form == "in a URL" else 12), shown


@pytest.mark.parametrize("value", ["Xk9#mQ2!vL7pR4z", "kQzRtVbNmWpL", "8ZKpQFLc9:RMwOFl",
                                   "Xk9$QZRTVBNMK2", "kQ!z#Rw=tVbNmW", "GZhB8LU02=Z(BI2~",
                                   "ssVq7Rp@Rp8$LOlSEYr", "SBOh1@&LliyD$sG"])
def test_a_generated_value_goes_wherever_it_stands(value):
    for form in FORMS.values():
        shown = mask_command(form(value))
        assert value[:6] not in shown and value[-6:] not in shown


def test_a_credential_word_inside_a_generated_value_keeps_nothing_before_it():
    """`-k<value>`: random letters hold `pw`, `key` or `auth` now and then."""
    rng = random.Random(254)
    for word in ("PW", "key", "Auth", "tok", "pass"):
        for _ in range(200):
            head, tail = ("".join(rng.choices(ALNUM, k=12)) for _ in range(2))
            value = f"{head}7{word}{tail}9"
            for flag in ("-k", "--"):
                assert head[:6] not in mask_command(["./backup.sh", flag + value]), value
    assert mask_command("./db.sh -passhunter2") == "./db.sh -pass…"


@pytest.mark.parametrize(("command", "expected"), [
    ("vercel env add STRIPE_KEY hunter production", "vercel env add STRIPE_KEY … production"),
    ("setx FOO hunter", "setx FOO …"), ("launchctl setenv FOO hunter", "launchctl setenv FOO …"),
    ("set -x TOKENS hunter", "set -x TOKENS …"),
    ("setx /M FOO hunter", "setx /M FOO …"), ("setx FOO hunter /M", "setx FOO … /M"),
    ("kv put stripe_key hunter", "kv put stripe_key …"),
])
def test_a_value_after_a_variable_s_name_goes(command, expected):
    assert mask_command(command) == expected


@pytest.mark.parametrize(("command", "expected"), [
    (["./x.sh", "=hunter"], "./x.sh =…"), ("./x.sh CXXFLAGS=-O2", "./x.sh CXXFLAGS=…"),
    ('./x.sh "$HOME/reports:$DB_BACKUP_DIR"', "./x.sh $HOME/reports:$DB_BACKUP_DIR"),
    ("pip install flask==3.0.1", "pip install flask==3.0.1"),
])
def test_a_name_is_shown_and_its_value_is_not(command, expected):
    assert mask_command(command) == expected


def test_half_a_character_cannot_reach_a_file():
    mask_command("node \ud800x").encode("utf-8")
    mask_label("\ud800").encode("utf-8")
    mask_command(["node", "\ud800"]).encode("utf-8")


LISTS = [
    ["mysql", "-uroot", f"-p{PW}"],
    ["mysql", "--password", PW],
    ["curl", "-u", f"admin:{PW}", "https://api.example.org"],
    ["curl", "-H", f"Authorization: Bearer {TOKEN}"],
    ["sshpass", "-p", PW, "ssh", "host"],
    ["redis-cli", "-a", PW],
    ["docker", "login", "-p", PW],
    ["./serve", f"--pwd={PW}"],
    ["./serve", "--pwd", PW],
    ["./serve", "--opt", f"${{OPT:-{PW}}}"],
    ["./serve", f"${{open {PW}"],
    ["./serve", f"a b {PW}"],
    ["env", f"X={PW}", "./serve"],
    ["sh", "-c", f"X={PW} mysql -p{PW}"],
    ["/bin/bash", "-ec", f"exec ./serve --token {PW}"],
    ["./serve", PW, *["x"] * MAX_COMMAND],
]


@pytest.mark.parametrize("command", LISTS)
def test_no_credential_survives_in_list_form(command):
    shown = mask_command(command)
    assert PW not in shown and TOKEN not in shown
    assert "…" in shown


SHOWN = {
    "./serve --password=hunter2": "./serve --password=…",
    f"mysql -uroot -p{PW} app": "mysql -u… -p… …",
    f"curl -u admin:{PW} https://x.example.org": "curl -u …",
    f"docker login -u me -p {PW} host": "docker login -u … -p …",
    f"aws s3 cp --acl private a s3://{PW}": "aws s3 cp --acl …",
    f"mysql --password={PW} --batch": "mysql --password=… --batch",
    f"X={PW} node server.js": "X=… node server.js",
    f"docker run -e X={PW} -p 8080:80 web:1.2": "docker run -e X=… -p 8080:80 web:1.2",
    f"./serve --url=postgres://app:{PW}@db:5432/app": "./serve --url=postgres://…@db:5432/app",
    f"./serve https://h.example.org/a?t={PW}": "./serve https://h.example.org/a?…",
    f"./serve ${{PORT:-{PW}}}": "./serve ${PORT:-…}",
    "./serve ${PORT} $HOST $(PORT) $(date)": "./serve ${PORT} $HOST $(PORT) $(date)",
    f"sh -c 'mysql -p{PW} && ./serve'": 'sh -c "mysql -p… && ./serve"',
    f"npm run a && mysql -p{PW} > out.sql 2>&1": "npm run a && mysql -p… > out.sql 2>&1",
    "./serve 'open": "./serve …",
    "'open": "…",
    # what runs stays readable
    "gunicorn app.main:app --bind 0.0.0.0:8000 --workers 4":
        "gunicorn app.main:app --bind 0.0.0.0:8000 --workers 4",
    "python -m celery -A proj.worker worker -B -l info":
        "python -m celery -A proj.worker worker -B -l info",
    "node -r dotenv/config dist/server.js -p 3000": "node -r dotenv/config dist/server.js -p 3000",
    "next build && next start -p ${PORT}": "next build && next start -p ${PORT}",
    "mkdir -p dist && tsc -p tsconfig.json": "mkdir -p dist && tsc -p tsconfig.json",
    "docker run --user 1000:1000 ghcr.io/acme/platform-api:v1.12.3":
        "docker run --user 1000:1000 ghcr.io/acme/platform-api:v1.12.3",
    "pip install -r requirements/production.txt": "pip install -r requirements/production.txt",
    "pytest -q ; ruff check . | tee out.txt &": "pytest -q ; ruff check . | tee out.txt &",
    "": "",
}


@pytest.mark.parametrize("command", SHOWN)
def test_what_is_shown(command):
    assert mask_command(command) == SHOWN[command]


def test_a_digest_is_an_image_reference():
    image = "acme/web:1.2@sha256:" + "0a" * 32
    assert mask_command(f"docker run {image}") == f"docker run {image}"


def test_a_value_a_secrets_rule_knows_goes_wherever_it_stands():
    key = "gh" + "p_" + "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5"
    for command in (f"./serve {key}", f"echo {key}", f"./serve --opt=x{key}", ["./serve", key]):
        assert key[4:] not in mask_command(command)


def test_the_result_is_short():
    shown = mask_command("./serve " + "word " * 150)
    assert len(shown) <= 200 and shown.endswith("…")
    assert len(mask_command("./serve " + " ".join(["a"] * 900))) <= 200


def test_the_known_gap():
    """docs/known-issues.md: nothing marks this value, and the program is not on the list."""
    assert mask_command("./db.sh -phunter2") == "./db.sh -phunter2"


def test_a_label_goes_through_the_same_masker():
    assert mask_label("Nightly  report") == "Nightly report"
    assert PW not in mask_label(f"job --password={PW}")
    assert mask_label("Don't stop") == "… stop"


@pytest.mark.parametrize("command", [
    "$(" * 1000, "${a:-" * 400, "`" * 1999, "'" * 1999, '"' * 1999, "\\" * 1999, ":" * 1999,
    "a@" * 999, "=" * 1999, "--a" * 660, "a://" * 499, "sh -c '" * 285, "a.b-" * 499, "- " * 999,
    "aA1" * 666, "x\n" * 999, "a=b " * 499, "sh -c \"" * 200 + '"' * 200, "a" * 5_000_000,
])
def test_hostile_text_is_masked_in_bounded_time(command):
    started = time.perf_counter()
    assert len(mask_command(command)) <= 200
    assert time.perf_counter() - started < 3
