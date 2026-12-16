"""The deployment_exposure scanner (UNVAR-98): Compose, Dockerfile, Kubernetes and Terraform
files that decide whether a tool ends up reachable from the internet, running as root, with
a published database port and a literal password. Offline, no external binary."""

import base64
import csv
import hashlib
import io
import json
import re
import shutil
import socket
import subprocess
import urllib.request
from pathlib import Path

import pytest
from typer.testing import CliRunner

from unvarnish.artifacts import read_artifact
from unvarnish.config import DEFAULT_SCANNER_OPTIONS, EngagementConfig
from unvarnish.phases.base import PhaseRunner, PhaseStatus, build_context
from unvarnish.phases.inventory import census_files
from unvarnish.scanners import builtin_scanners
from unvarnish.scanners.base import ScanContext
from unvarnish.scanners.deployment_exposure import (
    NAME,
    RULES,
    DeploymentExposureScanner,
    deployment_files,
)
from unvarnish.scanners.effort import EFFORT_RULES
from unvarnish.schemas.finding import Category, Effort, Severity
from unvarnish.schemas.git import GitStats
from unvarnish.schemas.inventory import Census, CensusTotals, Dependencies, Metrics
from unvarnish.schemas.scan import ScannerFindings


def _rand(seed: str, n: int = 20) -> str:
    """A credential-shaped value built at run time, so no literal sits in the source."""
    return "Zq" + hashlib.sha256(seed.encode()).hexdigest()[:n]


PG_PASSWORD = _rand("pg")
REDIS_DEFAULT = _rand("redis")
API_KEY = _rand("api-key")
LEGACY_TOKEN = _rand("legacy")
K8S_SECRET = _rand("k8s-secret")
K8S_SECRET_B64 = base64.b64encode(_rand("k8s-data").encode()).decode()
SECRET_VALUES = [PG_PASSWORD, REDIS_DEFAULT, API_KEY, LEGACY_TOKEN, K8S_SECRET, K8S_SECRET_B64]

COMPOSE = f"""\
x-common: &common
  privileged: true
services:
  web:
    image: nginx:1.27
    ports:
      - "8080:80"
      - "127.0.0.1:9090:90"
      - target: 81
        host_ip: 127.0.0.1
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock:ro
  db:
    image: postgres:16
    ports:
      - "5432:5432"
    environment:
      POSTGRES_PASSWORD: {PG_PASSWORD}
      POSTGRES_PASSWORD_FILE: /run/secrets/db
  cache:
    image: redis:7
    network_mode: host
    <<: *common
    environment:
      - REDIS_PASSWORD=${{REDIS_PASSWORD:-{REDIS_DEFAULT}}}
  internal:
    image: postgres:16
    ports:
      - "127.0.0.1:5433:5432"
      - "${{BIND_ADDR:-127.0.0.1}}:5434:5432"
    expose:
      - "5432"
    environment:
      POSTGRES_PASSWORD: ${{PG_PASSWORD}}
"""

DOCKERFILE = f"""\
FROM node:20 AS build
USER node
ARG NPM_TOKEN
RUN npm ci
FROM node:20-slim
ADD https://downloads.example.test/tool.tar.gz /opt/
ADD --checksum=sha256:0123456789abcdef https://downloads.example.test/x.tgz /opt/
ENV API_KEY={API_KEY}
ENV DB_PASSWORD_FILE=/run/secrets/db
ENV SECRET_TOKEN {LEGACY_TOKEN}
ENV MYSQL_ALLOW_EMPTY_PASSWORD=yes
COPY --from=build /app /app
CMD ["node", "app.js"]
"""

DOCKERFILES_NON_ROOT = {
    # USER root in an earlier stage does not carry into the final one.
    "api/Dockerfile": "FROM python:3.13 AS base\nUSER root\nFROM base\nUSER app\n",
    # The final stage starts from an earlier stage and inherits its user.
    "jobs/Dockerfile": "FROM python:3.13 AS base\nUSER app\nFROM base\nRUN echo hi\n",
    "img/Containerfile": "FROM gcr.io/distroless/static:nonroot\nCOPY app /app\n",
    "uid/Dockerfile": "FROM alpine:3.20\nUSER ${APP_UID}\n",
}

DOCKERFILE_ROOT_AGAIN = "FROM python:3.13\nUSER app\nRUN make\nUSER 0:0\n"

K8S = """\
apiVersion: apps/v1
kind: Deployment
metadata:
  name: app
spec:
  template:
    spec:
      hostNetwork: true
      containers:
        - name: app
          image: registry.example.test/app:latest
          securityContext:
            privileged: true
        - name: sidecar
          image: registry.example.test/side:1.2.3
          resources:
            limits:
              cpu: 100m
              memory: 64Mi
---
apiVersion: v1
kind: Service
metadata:
  name: app
spec:
  ports:
    - port: 80
---
apiVersion: batch/v1
kind: CronJob
metadata:
  name: nightly
spec:
  schedule: "0 1 * * *"
  jobTemplate:
    spec:
      template:
        spec:
          containers:
            - name: job
              image: busybox
              resources:
                limits:
                  memory: 32Mi
"""

# UNVAR-144: Services exposed outside the cluster, host namespaces and paths, added
# capabilities and a Secret with literal values.
K8S_EXPOSURE = f"""\
apiVersion: v1
kind: Service
metadata:
  name: db
spec:
  type: LoadBalancer
  ports:
    - port: 5432
---
apiVersion: v1
kind: Service
metadata:
  name: web
spec:
  type: NodePort
  ports:
    - port: 8080
      targetPort: http
      nodePort: 30080
---
apiVersion: v1
kind: Service
metadata:
  name: legacy
spec:
  type: NodePort
  ports:
    - port: 80
      targetPort: 3306
---
apiVersion: v1
kind: Service
metadata:
  name: internal
spec:
  type: ClusterIP
  ports:
    - port: 3306
---
apiVersion: apps/v1
kind: DaemonSet
metadata:
  name: agent
spec:
  template:
    spec:
      hostPID: true
      hostIPC: true
      volumes:
        - name: node-root
          hostPath:
            path: /
        - name: cache
          emptyDir: {{}}
      initContainers:
        - name: setup
          image: registry.example.test/setup:1.0
          securityContext:
            capabilities:
              add: ["ALL"]
          resources: {{limits: {{memory: 32Mi}}}}
      containers:
        - name: agent
          image: registry.example.test/agent:1.0
          securityContext:
            capabilities:
              add:
                - NET_BIND_SERVICE
                - SYS_ADMIN
          resources: {{limits: {{memory: 32Mi}}}}
---
apiVersion: v1
kind: Secret
metadata:
  name: db-credentials
type: Opaque
stringData:
  password: {K8S_SECRET}
  placeholder: ${{DB_PASSWORD}}
data:
  api-token: {K8S_SECRET_B64}
  empty: ""
"""

TERRAFORM = """\
resource "aws_security_group" "web" {
  name = "web"
  # cidr_blocks = ["0.0.0.0/0"]
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
  tags = { Name = "web-${var.env}" }
}

resource "aws_security_group_rule" "db" {
  type              = "ingress"
  from_port         = 5432
  to_port           = 5432
  protocol          = "tcp"
  ipv6_cidr_blocks  = ["::/0"]
  security_group_id = aws_security_group.web.id
}

resource "aws_s3_bucket_acl" "assets" {
  bucket = aws_s3_bucket.assets.id
  acl    = "public-read"
}

resource "aws_s3_bucket_public_access_block" "assets" {
  bucket              = aws_s3_bucket.assets.id
  block_public_acls   = false
  block_public_policy = true
}

resource "aws_iam_policy" "p" {
  policy = <<EOF
{ "Statement": [{ "Effect": "Allow", "Resource": "*",
  "Condition": { "IpAddress": { "aws:SourceIp": "0.0.0.0/0" } } }] }
EOF
}

resource "aws_iam_policy" "q" {
  policy = jsonencode({
    Statement = [{
      Effect    = "Allow"
      Condition = { IpAddress = { "aws:SourceIp" = "0.0.0.0/0" } }
    }]
  })
}

resource "google_storage_bucket_iam_member" "pub" {
  bucket = "reports"
  role   = "roles/storage.objectViewer"
  member = "allUsers"
}

resource "google_compute_firewall" "ssh" {
  name          = "ssh"
  source_ranges = ["0.0.0.0/0"]
  allow {
    protocol = "tcp"
    ports    = ["22"]
  }
}

resource "azurerm_storage_container" "c" {
  name                  = "public"
  container_access_type = "blob"
}
"""

FILES: dict[str, str] = {
    "docker-compose.yml": COMPOSE,
    "Dockerfile": DOCKERFILE,
    "worker/Dockerfile": DOCKERFILE_ROOT_AGAIN,
    **DOCKERFILES_NON_ROOT,
    "deploy/k8s/app.yaml": K8S,
    "deploy/k8s/exposure.yaml": K8S_EXPOSURE,
    "infra/main.tf": TERRAFORM,
    ".github/workflows/ci.yml": "on: push\njobs:\n  t:\n    runs-on: ubuntu-latest\n",
    "app.py": "print('hello')\n",
}


def _write(root: Path, files: dict[str, str]) -> Path:
    for rel, body in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(body, encoding="utf-8")
    return root


def _ctx(root: Path, **options) -> ScanContext:
    census = Census(tool="t", files=census_files(root), totals=CensusTotals())
    return ScanContext(tool="t", source_root=root, census=census,
                       metrics=Metrics(tool="t", files=[]),
                       git=GitStats(tool="t", available=False),
                       dependencies=Dependencies(tool="t", dependencies=[]),
                       options={**DEFAULT_SCANNER_OPTIONS[NAME], **options})


def _scan(root: Path, files: dict[str, str], **options):
    scanner = DeploymentExposureScanner()
    findings = scanner.run(_ctx(_write(root, files), **options))
    return findings, scanner.notes


def _rule(f) -> str:
    return next(t.split(":", 1)[1] for t in f.tags if t.startswith("group:"))


def _by_rule(findings) -> dict:
    return {_rule(f): f for f in findings}


def _where(finding) -> set[tuple[str, int | None]]:
    return {(e.path, e.line_start) for e in finding.evidence}


def _line(text: str, needle: str, nth: int = 1) -> int:
    hits = [n for n, line in enumerate(text.split("\n"), start=1) if needle in line]
    return hits[nth - 1]


def _no_secret(blob: str) -> bool:
    return not any(v in blob for v in SECRET_VALUES)


# --- criterion 1: one test per rule family ----------------------------------------------------

def test_compose_rules_find_each_exposure_and_skip_loopback(tmp_path: Path):
    findings, _ = _scan(tmp_path, {"docker-compose.yml": COMPOSE})
    rules = _by_rule(findings)
    f = "docker-compose.yml"
    assert set(rules) == {"compose_public_port", "compose_database_port", "compose_privileged",
                          "compose_host_network", "compose_docker_socket",
                          "compose_literal_password", "compose_password_default"}
    assert _where(rules["compose_public_port"]) == {(f, _line(COMPOSE, '"8080:80"'))}
    assert _where(rules["compose_database_port"]) == {(f, _line(COMPOSE, '"5432:5432"'))}
    assert _where(rules["compose_privileged"]) == {(f, _line(COMPOSE, "privileged: true"))}
    assert "cache" in rules["compose_privileged"].evidence[0].note
    assert _where(rules["compose_host_network"]) == {(f, _line(COMPOSE, "network_mode"))}
    assert _where(rules["compose_docker_socket"]) == {(f, _line(COMPOSE, "docker.sock"))}
    assert _where(rules["compose_literal_password"]) == {
        (f, _line(COMPOSE, "POSTGRES_PASSWORD:"))}
    assert _where(rules["compose_password_default"]) == {(f, _line(COMPOSE, "REDIS_PASSWORD="))}
    assert rules["compose_database_port"].severity == Severity.high
    assert "db" in rules["compose_database_port"].evidence[0].note
    secret = rules["compose_literal_password"].evidence[0]
    assert secret.excerpt.startswith("POSTGRES_PASSWORD:") and "redacted" in secret.excerpt
    assert secret.fingerprint
    blob = json.dumps([x.model_dump(mode="json") for x in findings])
    assert _no_secret(blob)


def test_dockerfile_rules_judge_the_final_stage(tmp_path: Path):
    files = {"Dockerfile": DOCKERFILE, "worker/Dockerfile": DOCKERFILE_ROOT_AGAIN,
             **DOCKERFILES_NON_ROOT}
    findings, _ = _scan(tmp_path, files)
    rules = _by_rule(findings)
    assert set(rules) == {"dockerfile_root_user", "dockerfile_add_url",
                          "dockerfile_secret_literal", "dockerfile_secret_build_arg"}
    assert _where(rules["dockerfile_root_user"]) == {
        ("Dockerfile", _line(DOCKERFILE, "FROM node:20-slim")),
        ("worker/Dockerfile", 4)}
    assert _where(rules["dockerfile_add_url"]) == {("Dockerfile", 6)}
    assert _where(rules["dockerfile_secret_literal"]) == {
        ("Dockerfile", _line(DOCKERFILE, "ENV API_KEY")),
        ("Dockerfile", _line(DOCKERFILE, "ENV SECRET_TOKEN"))}
    assert _where(rules["dockerfile_secret_build_arg"]) == {
        ("Dockerfile", _line(DOCKERFILE, "ARG NPM_TOKEN"))}
    excerpts = [e.excerpt for e in rules["dockerfile_secret_literal"].evidence]
    assert all("redacted" in x for x in excerpts), excerpts
    assert _no_secret(json.dumps([x.model_dump(mode="json") for x in findings]))


def test_kubernetes_rules_read_every_workload_document(tmp_path: Path):
    findings, _ = _scan(tmp_path, {"deploy/k8s/app.yaml": K8S})
    rules = _by_rule(findings)
    f = "deploy/k8s/app.yaml"
    assert set(rules) == {"k8s_host_network", "k8s_privileged", "k8s_no_limits",
                          "k8s_latest_image"}
    assert _where(rules["k8s_host_network"]) == {(f, _line(K8S, "hostNetwork"))}
    assert _where(rules["k8s_privileged"]) == {(f, _line(K8S, "privileged: true"))}
    assert _where(rules["k8s_no_limits"]) == {(f, _line(K8S, "- name: app"))}
    assert _where(rules["k8s_latest_image"]) == {(f, _line(K8S, "app:latest")),
                                                 (f, _line(K8S, "image: busybox"))}
    assert rules["k8s_no_limits"].category == Category.reliability


def test_kubernetes_services_host_access_capabilities_and_secrets(tmp_path: Path):
    """UNVAR-144: a LoadBalancer or NodePort Service, hostPID, hostIPC, hostPath, added
    SYS_ADMIN or ALL capabilities and a Secret with literal values are each one finding."""
    findings, notes = _scan(tmp_path, {"deploy/k8s/exposure.yaml": K8S_EXPOSURE})
    rules = _by_rule(findings)
    f, text = "deploy/k8s/exposure.yaml", K8S_EXPOSURE
    assert set(rules) == {"k8s_database_service", "k8s_public_service", "k8s_host_pid",
                          "k8s_host_ipc", "k8s_host_path", "k8s_added_capabilities",
                          "k8s_secret_literal"}
    assert len(findings) == len(rules)
    # A database port by `port`, or by a numeric `targetPort`; a named targetPort is not one.
    assert _where(rules["k8s_database_service"]) == {(f, _line(text, "- port: 5432")),
                                                     (f, _line(text, "targetPort: 3306") - 1)}
    assert rules["k8s_database_service"].severity == Severity.high
    notes_db = " ".join(e.note for e in rules["k8s_database_service"].evidence)
    assert "Service db" in notes_db and "LoadBalancer" in notes_db and "3306" in notes_db
    assert _where(rules["k8s_public_service"]) == {(f, _line(text, "- port: 8080"))}
    assert rules["k8s_public_service"].severity == Severity.medium
    assert "NodePort" in rules["k8s_public_service"].evidence[0].note
    assert _where(rules["k8s_host_pid"]) == {(f, _line(text, "hostPID"))}
    assert _where(rules["k8s_host_ipc"]) == {(f, _line(text, "hostIPC"))}
    assert _where(rules["k8s_host_path"]) == {(f, _line(text, "path: /"))}
    assert "node-root" in rules["k8s_host_path"].evidence[0].note
    assert _where(rules["k8s_added_capabilities"]) == {(f, _line(text, '["ALL"]')),
                                                       (f, _line(text, "- SYS_ADMIN"))}
    for rid in ("k8s_host_pid", "k8s_host_ipc"):
        assert rules[rid].severity == RULES["k8s_host_network"].severity
    for rid in ("k8s_host_path", "k8s_added_capabilities", "k8s_secret_literal"):
        assert rules[rid].severity == RULES["k8s_privileged"].severity == Severity.high
    # Each literal value is one place, redacted; a placeholder and an empty value are not.
    secret = rules["k8s_secret_literal"]
    assert _where(secret) == {(f, _line(text, "password:")), (f, _line(text, "api-token:"))}
    assert all("redacted" in e.excerpt and e.fingerprint for e in secret.evidence)
    blob = json.dumps([x.model_dump(mode="json") for x in findings]) + "\n".join(notes)
    assert K8S_SECRET not in blob and K8S_SECRET_B64 not in blob


def test_cluster_ip_and_untyped_services_are_not_reported(tmp_path: Path):
    manifest = (
        "apiVersion: v1\nkind: Service\nmetadata: {name: a}\n"
        "spec: {type: ClusterIP, ports: [{port: 5432}]}\n"
        "---\n"
        "apiVersion: v1\nkind: Service\nmetadata: {name: b}\n"
        "spec:\n  ports:\n    - port: 3306\n      targetPort: 3306\n"
        "---\n"
        "apiVersion: v1\nkind: Secret\nmetadata: {name: c}\ndata: {}\n")
    findings, _ = _scan(tmp_path, {"svc.yaml": manifest})
    assert findings == []


def test_secret_template_placeholders_and_switches_are_not_literals(tmp_path: Path):
    """UNVAR-144 review: a Helm chart's quoted `{{ .Values.x }}` parses as YAML but is a
    placeholder, and a switch (`enabled: "true"`) is not a credential."""
    manifest = (
        "apiVersion: v1\nkind: Secret\nmetadata: {name: chart}\nstringData:\n"
        '  password: "{{ .Values.password }}"\n'
        "  token: '{{ required \"set it\" .Values.token | quote }}'\n"
        '  enabled: "true"\n'
        "data:\n"
        '  api-key: "{{ .Values.apiKey | b64enc }}"\n')
    findings, _ = _scan(tmp_path, {"chart/templates/secret.yaml": manifest})
    assert findings == []


def test_a_value_on_the_next_line_never_shows_in_part(tmp_path: Path):
    """UNVAR-144 review: a value written on the line after its key, holding the key's name,
    must not be cut at that name and shown up to it (Secrets and Compose alike)."""
    value = f"{K8S_SECRET}-token-{K8S_SECRET}"
    env = f"{K8S_SECRET}-API_TOKEN-{K8S_SECRET}"
    files = {
        "k8s/secret.yaml": ("apiVersion: v1\nkind: Secret\nmetadata: {name: s}\n"
                            f"stringData:\n  token:\n    {value}\n"),
        "docker-compose.yml": ("services:\n  app:\n    image: app:1\n    environment:\n"
                               f"      API_TOKEN:\n        {env}\n"),
    }
    findings, notes = _scan(tmp_path, files)
    rules = _by_rule(findings)
    assert {"k8s_secret_literal", "compose_literal_password"} <= set(rules)
    blob = json.dumps([x.model_dump(mode="json") for x in findings]) + "\n".join(notes)
    assert K8S_SECRET not in blob


# Two halves of one value, upper-cased so no 4-character window looks like YAML text.
HALF_A, HALF_B = _rand("half-a", 11).upper(), _rand("half-b", 11).upper()
SECRET_HDR = "apiVersion: v1\nkind: Secret\nmetadata: {name: s}\n"
COMPOSE_HDR = "services:\n  app:\n    image: app:1\n    environment:\n"


@pytest.mark.parametrize(("path", "text", "rule"), [
    ("k8s/s.yaml", SECRET_HDR + f"stringData:\n  token:\n    {HALF_A} token {HALF_B}\n",
     "k8s_secret_literal"),
    ("k8s/s.yaml", SECRET_HDR + "stringData:\n  password:\n"
     f"    '{{\"user\":\"{HALF_A}\",\"password\":\"{HALF_B}\"}}'\n", "k8s_secret_literal"),
    ("k8s/s.yaml", SECRET_HDR + f"stringData:\n  dsn:\n    user={HALF_A};dsn={HALF_B}\n",
     "k8s_secret_literal"),
    ("k8s/s.yaml", SECRET_HDR + f"data:\n  key:\n    {HALF_A}/key/{HALF_B}\n",
     "k8s_secret_literal"),
    ("k8s/s.yaml", SECRET_HDR + f'stringData: {{a: "{HALF_A} token {HALF_B}", '
     "token: abcdefghijk}\n", "k8s_secret_literal"),
    ("k8s/s.yaml", SECRET_HDR + f'stringData: {{a: "${{PW:-{HALF_A}{HALF_B}}}", '
     "token: abcdefghijk}\n", "k8s_secret_literal"),
    ("docker-compose.yml", COMPOSE_HDR + f"      API_TOKEN:\n        {HALF_A},API_TOKEN="
     f"{HALF_B}\n", "compose_literal_password"),
    ("docker-compose.yml", COMPOSE_HDR + f"      API_TOKEN:\n        {HALF_A} API_TOKEN "
     f"{HALF_B}\n", "compose_literal_password"),
    ("docker-compose.yml", "services:\n  app:\n    image: app:1\n    environment: "
     f'{{DB_PASSWORD: "{HALF_A} API_TOKEN {HALF_B}", API_TOKEN: abcdefghijk}}\n',
     "compose_literal_password"),
    ("Dockerfile", f'FROM alpine:3\nENV DB_PASSWORD="{HALF_A} API_TOKEN {HALF_B}" '
     "API_TOKEN=abcdefghijk\nUSER app\n", "dockerfile_secret_literal"),
    # A sibling whose source text differs from its parsed value (escapes, wrapping) is never
    # matched as a known value, so nothing left of the key may be shown at all.
    ("k8s/s.yaml", SECRET_HDR + f"stringData: {{a: 'it''s {HALF_A}', token: {HALF_B}xx}}\n",
     "k8s_secret_literal"),
    ("k8s/s.yaml", SECRET_HDR + f'stringData: {{a: "q\\"{HALF_A}", token: {HALF_B}xx}}\n',
     "k8s_secret_literal"),
    ("k8s/s.yaml", SECRET_HDR + f'stringData: {{a: "{HALF_A}\\u0041", token: abcdefghijk}}\n',
     "k8s_secret_literal"),
    ("k8s/s.yaml", SECRET_HDR + f'stringData: {{a: "{HALF_A}\n    {HALF_B}", '
     "token: abcdefghijk}\n", "k8s_secret_literal"),
    ("k8s/s.yaml", SECRET_HDR + f"stringData: {{a: {HALF_A}\n    {HALF_B}, "
     "token: abcdefghijk}\n", "k8s_secret_literal"),
    ("k8s/s.yaml", SECRET_HDR + f'stringData:\n  "pass\\u0077ord": "{HALF_A} password '
     f'{HALF_B}\n    more"\n', "k8s_secret_literal"),
    ("k8s/s.yaml", SECRET_HDR + f'stringData: {{\n"pass\\u0077ord": "{HALF_A} password '
     f'{HALF_B}\n  more"}}\n', "k8s_secret_literal"),
], ids=["space", "json-quoted", "equals", "slash", "flow", "flow-fallback", "compose-equals",
        "compose-space", "compose-flow", "dockerfile", "flow-single-quote-escape",
        "flow-double-quote-escape", "flow-unicode-escape", "flow-wrapped-quoted",
        "flow-wrapped-plain", "escaped-key", "escaped-key-column-0"])
def test_no_fragment_of_a_value_survives_a_cut(tmp_path: Path, path: str, text: str,
                                               rule: str):
    """UNVAR-144 QC: the key's name inside a value (after a space, `=`, `/`, a quote or a
    comma) is never where the line is cut, so no part of the value is shown."""
    findings, notes = _scan(tmp_path, {path: text})
    assert rule in _by_rule(findings)
    blob = json.dumps([x.model_dump(mode="json") for x in findings]) + "\n".join(notes)
    shown = "\n".join(f"{e.excerpt}\n{e.note}" for f in findings for e in f.evidence)
    for half in (HALF_A, HALF_B):
        assert half not in blob
        assert not [half[i:i + 4] for i in range(len(half) - 3) if half[i:i + 4] in shown], shown


def test_terraform_rules_find_open_ingress_and_public_storage(tmp_path: Path):
    findings, _ = _scan(tmp_path, {"infra/main.tf": TERRAFORM})
    rules = _by_rule(findings)
    f = "infra/main.tf"
    assert set(rules) == {"tf_open_ingress", "tf_public_storage"}
    assert _where(rules["tf_open_ingress"]) == {
        (f, _line(TERRAFORM, 'cidr_blocks = ["0.0.0.0/0"]', 2)),  # the first is a comment
        (f, _line(TERRAFORM, '["::/0"]')),
        (f, _line(TERRAFORM, "source_ranges"))}
    assert _where(rules["tf_public_storage"]) == {
        (f, _line(TERRAFORM, '"public-read"')),
        (f, _line(TERRAFORM, "block_public_acls")),
        (f, _line(TERRAFORM, '"allUsers"')),
        (f, _line(TERRAFORM, "container_access_type"))}
    assert rules["tf_open_ingress"].severity == Severity.high


# --- grouping, redaction, effort ----------------------------------------------------------------

def test_one_finding_per_rule_with_count_effort_and_category(tmp_path: Path):
    findings, _ = _scan(tmp_path, FILES)
    assert len({_rule(f) for f in findings}) == len(findings)
    for f in findings:
        rule = RULES[_rule(f)]
        assert f.scanner == NAME and f.category == rule.category
        assert f.severity == rule.severity
        assert f.effort == EFFORT_RULES[NAME][rule.id][0]
        assert f"{NAME}.{rule.id}" in f.effort_note
        assert f"count:{len(f.evidence)}" in f.tags
        assert f"deployment:{rule.family}" in f.tags
        assert all(e.excerpt for e in f.evidence)


def test_evidence_is_capped_and_counted(tmp_path: Path):
    ports = "".join(f'      - "{8000 + n}:80"\n' for n in range(6))
    compose = f"services:\n  web:\n    image: nginx\n    ports:\n{ports}"
    findings, _ = _scan(tmp_path, {"compose.yaml": compose}, max_evidence=2)
    (f,) = findings
    assert len(f.evidence) == 2 and "count:6" in f.tags
    assert "Showing the first 2 of 6" in f.summary


def test_no_literal_secret_reaches_any_finding_field(tmp_path: Path):
    url_secret = _rand("url")
    files = {**FILES, "compose.prod.yml": (
        "services:\n  app:\n    image: app:1\n    environment:\n"
        f"      DATABASE_URL: postgres://app:{url_secret}@db/app\n"
        f'      JWT_SECRET: "{_rand("jwt")}"\n'
        "    ports:\n"
        f'      - "80:80" # admin password {_rand("comment")}\n')}
    findings, notes = _scan(tmp_path, files)
    blob = json.dumps([f.model_dump(mode="json") for f in findings]) + "\n".join(notes)
    for raw in [*SECRET_VALUES, url_secret, _rand("jwt"), _rand("comment")]:
        assert raw not in blob


def test_every_rule_has_an_effort_band_and_a_title():
    assert set(EFFORT_RULES[NAME]) == set(RULES)
    for rid, rule in RULES.items():
        assert rule.id == rid and rule.family in {"compose", "dockerfile", "kubernetes",
                                                  "terraform", "github_actions", "gitlab_ci"}
        assert rule.title and rule.impact and rule.remediation
        assert isinstance(rule.severity, Severity) and isinstance(rule.category, Category)


# --- criterion 2: table-driven severity, listed, toggles in engagement.yaml ----------------------

def test_scanners_list_shows_the_rule_table(tmp_path: Path, monkeypatch):
    from unvarnish.cli import app

    monkeypatch.chdir(tmp_path)
    r = CliRunner().invoke(app, ["scanners", "list"], env={"COLUMNS": "400"})
    assert r.exit_code == 0, r.output
    line = next(ln for ln in r.output.splitlines() if f" {NAME} " in ln)
    assert "compose=True" in line and "terraform=True" in line
    for rule in RULES.values():
        row = next(ln for ln in r.output.splitlines() if f" {rule.id} " in ln)
        assert rule.severity.value in row and rule.family in row


def test_toggles_turn_families_and_rules_off(tmp_path: Path):
    findings, notes = _scan(tmp_path, FILES, terraform=False, kubernetes=False,
                            ignore_rules=["dockerfile_add_url"])
    families = {RULES[_rule(f)].family for f in findings}
    assert families == {"compose", "dockerfile"}
    assert "dockerfile_add_url" not in {_rule(f) for f in findings}
    assert any("kubernetes, terraform" in n and "scanners.deployment_exposure" in n
               for n in notes), notes


def test_an_unknown_rule_name_fails_the_scanner(tmp_path: Path):
    with pytest.raises(ValueError, match="ignore_rules"):
        _scan(tmp_path, FILES, ignore_rules=["no_such_rule"])


def test_registered_with_default_options():
    assert NAME in [s.name for s in builtin_scanners()]
    opts = EngagementConfig().scanners[NAME]
    assert opts["compose"] is True and opts["max_evidence"] == 25
    assert opts["ignore_rules"] == [] and opts["include_tests"] is False


# --- criterion 3: offline, no external binary -----------------------------------------------------

def test_scanner_makes_no_network_call_and_runs_no_binary(tmp_path: Path, monkeypatch):
    root = _write(tmp_path, FILES)
    ctx = _ctx(root)
    attempts: list[str] = []

    def refuse(*args, **kwargs):
        attempts.append(repr(args)[:200])
        raise AssertionError("network or process access")

    for target, attr in [(socket.socket, "connect"), (socket.socket, "connect_ex"),
                         (socket, "create_connection"), (socket, "getaddrinfo"),
                         (urllib.request, "urlopen"), (subprocess, "run"),
                         (subprocess, "Popen"), (shutil, "which")]:
        monkeypatch.setattr(target, attr, refuse)
    findings = DeploymentExposureScanner().run(ctx)
    assert attempts == [] and len(findings) >= 10


# --- criterion 5: no deployment files, unparsable files, the inputs hash -------------------------

def test_a_tool_without_deployment_files_gets_one_note_and_no_findings(tmp_path: Path):
    # A workflow is a deployment file since UNVAR-137: a CI config that is not one stands in.
    findings, notes = _scan(tmp_path, {"app.py": "print(1)\n",
                                       ".circleci/config.yml": "version: 2.1\n"})
    assert findings == []
    assert len(notes) == 1 and notes[0].startswith(f"{NAME}: not checked")


def test_unparsable_yaml_is_noted_not_fatal(tmp_path: Path):
    helm = "apiVersion: v1\nkind: Pod\nmetadata:\n  name: {{ .Values.name }}\n  x: [\n"
    findings, notes = _scan(tmp_path, {"chart/templates/pod.yaml": helm,
                                       "docker-compose.yml": "services: [\n"})
    assert findings == []
    (note,) = notes
    assert "could not be parsed" in note and "chart/templates/pod.yaml" in note


def test_unparsable_file_names_in_the_note_are_code_spans(tmp_path: Path):
    """A file name in the note is a code span (UNVAR-131): ``na[me](x)`` opens no link in
    the Scanner notes, and its backtick cannot pair with another one."""
    _, notes = _scan(tmp_path, {"we`ird|na[me](x)/docker-compose.yml": "services: [\n"})
    (note,) = notes
    assert "`we'ird|na[me](x)/docker-compose.yml`" in note


def test_deployment_files_by_family(tmp_path: Path):
    root = _write(tmp_path, FILES)
    census = Census(tool="t", files=census_files(root), totals=CensusTotals())
    found = deployment_files(census, DEFAULT_SCANNER_OPTIONS[NAME])
    assert found["compose"] == ["docker-compose.yml"]
    assert "Dockerfile" in found["dockerfile"] and "img/Containerfile" in found["dockerfile"]
    assert found["terraform"] == ["infra/main.tf"]
    # Kubernetes is judged by content: every .yaml/.yml file may hold a manifest.
    assert "deploy/k8s/app.yaml" in found["kubernetes"]


def test_tests_are_skipped_unless_included(tmp_path: Path):
    files = {"tests/fixtures/docker-compose.yml": COMPOSE}
    findings, _ = _scan(tmp_path, files)
    assert findings == []
    findings, _ = _scan(tmp_path, files, include_tests=True)
    assert findings


def _engagement_run(engagement, name, files, phases):
    from unvarnish.phases.ingest import ingest_tool

    src = _write(engagement.root.parent / f"{name}-src", files)
    ingest_tool(engagement, name, str(src), "files")
    ctx = build_context(engagement, name)
    results = PhaseRunner(phases).run(ctx)
    assert all(r.status == PhaseStatus.ok for r in results), [r.model_dump() for r in results]
    return ctx


def _scan_phases(**kw):
    from unvarnish.phases.git import GitPhase
    from unvarnish.phases.inventory import InventoryPhase
    from unvarnish.phases.scan import ScanPhase

    return [InventoryPhase(), GitPhase(), ScanPhase(**kw)]


def test_scan_inputs_hash_covers_the_options(engagement):
    from unvarnish.phases.scan import ScanPhase

    ctx = _engagement_run(engagement, "dep", {"Dockerfile": "FROM alpine\n"}, _scan_phases())
    before = ScanPhase().inputs_hash(ctx)
    ctx.config.scanners[NAME]["terraform"] = False
    assert ScanPhase().inputs_hash(ctx) != before
    ctx.config.scanners[NAME]["terraform"] = True
    ctx.config.scanners[NAME]["ignore_rules"] = ["k8s_latest_image"]
    assert ScanPhase().inputs_hash(ctx) != before


# --- criterion 4: findings.md, CSV and SARIF; architecture.md's paragraph -----------------------

def test_findings_reach_the_documents_and_the_exports(engagement):
    from tests.test_scanner_ai_usage import _write_tool_model
    from unvarnish.export.findings_data import csv_text, load_findings, sarif_documents
    from unvarnish.phases.render import RenderPhase

    ctx = _engagement_run(engagement, "dep", FILES, _scan_phases())
    scan = read_artifact(ctx.paths.scanner_findings, ScannerFindings).data
    ours = [f for f in scan.findings if f.scanner == NAME]
    assert NAME in scan.scanners_run and not scan.skipped and ours
    _write_tool_model(ctx)
    assert PhaseRunner([RenderPhase()]).run(ctx)[0].status == PhaseStatus.ok
    doc = ctx.paths.findings_doc.read_text(encoding="utf-8")
    for f in ours:
        assert f.title in doc
    assert "effort: " in doc and _no_secret(doc)

    exported = load_findings(ctx.paths)
    rows = list(csv.DictReader(io.StringIO(csv_text(exported))))
    titles = {r["Summary"] for r in rows}
    assert {f.title for f in ours} <= titles
    db = next(r for r in rows if r["Summary"] == RULES["compose_database_port"].title)
    assert db["Category"] == "security" and db["Path"] == "docker-compose.yml"
    (sarif,) = sarif_documents("dep", exported)
    results = sarif["runs"][0]["results"]
    assert {f.id for f in ours} <= {r["partialFingerprints"]["unvarnishFindingId"]
                                    for r in results}
    text = csv_text(exported) + json.dumps(sarif)
    assert _no_secret(text)

    arch = ctx.paths.architecture_doc.read_text(encoding="utf-8")
    section = arch.split("## 6. Deployment and runtime assumptions", 1)[1].split("\n## ", 1)[0]
    para = next(p for p in section.split("\n\n") if p.startswith("**Deployment exposure.**"))
    assert "1 Compose file" in para and "Terraform" in para
    assert f"{len(ours)} rules matched (" in para and ours[0].title in para
    assert f"and {len(ours) - 3} more" in para  # short: the three most severe by name
    assert _no_secret(arch)


def test_architecture_says_not_analysed_without_deployment_files(engagement):
    from tests.test_scanner_ai_usage import _write_tool_model
    from unvarnish.phases.render import RenderPhase

    ctx = _engagement_run(engagement, "plain", {"app.py": "print(1)\n"}, _scan_phases())
    _write_tool_model(ctx)
    PhaseRunner([RenderPhase()]).run(ctx)
    arch = ctx.paths.architecture_doc.read_text(encoding="utf-8")
    assert ("**Deployment exposure.** No deployment files (Compose, Dockerfile, Kubernetes "
            "manifests, Terraform) were found") in arch
    doc = ctx.paths.findings_doc.read_text(encoding="utf-8")
    not_analysed = doc.split("## Not analysed", 1)[1]
    assert sum(1 for line in not_analysed.splitlines() if line.startswith(f"- {NAME}:")) == 1


def test_architecture_says_not_checked_without_the_scanner(engagement):
    from tests.test_scanner_ai_usage import _write_tool_model
    from unvarnish.phases.render import RenderPhase

    ctx = _engagement_run(engagement, "old", {"Dockerfile": "FROM alpine\n"},
                          _scan_phases(scanners=[]))
    _write_tool_model(ctx)
    PhaseRunner([RenderPhase()]).run(ctx)
    arch = ctx.paths.architecture_doc.read_text(encoding="utf-8")
    assert "**Deployment exposure.** Not checked: the deployment_exposure scanner" in arch


def test_effort_override_applies(tmp_path: Path):
    findings, _ = _scan(tmp_path, {"Dockerfile": "FROM alpine\n"},
                        effort={"dockerfile_root_user": "L"})
    (f,) = findings
    assert f.effort == Effort.L and "scanners.deployment_exposure.effort" in f.effort_note


# --- false positives and the rarer shapes ------------------------------------------------------

def test_compose_port_addresses(tmp_path: Path):
    compose = (
        "services:\n"
        "  a:\n"
        "    image: app:1\n"
        "    ports:\n"
        '      - "[::1]:8080:80"\n'          # loopback, IPv6
        '      - "10.0.0.5:8081:80"\n'       # one interface, not all
        '      - "${HOST_IP}:8082:80"\n'     # set at deploy time: cannot tell
        '      - "0.0.0.0:8083:80/tcp"\n'    # all interfaces
        '      - "${WEB_PORT:-8084}:80"\n'   # no address: all interfaces
        "      - 9000\n"                     # a random host port, all interfaces
        "      - target: 3306\n"             # long syntax with no host_ip: all interfaces
        "        published: 3306\n"
        "      - [1, 2]\n"                   # not a port: ignored
        "    volumes:\n"
        "      - type: bind\n"
        "        source: /run/podman/podman.sock\n"
        "        target: /var/run/docker.sock\n"
        "      - ./data:/data\n")
    findings, _ = _scan(tmp_path, {"compose.yaml": compose})
    rules = _by_rule(findings)
    assert {line for _, line in _where(rules["compose_public_port"])} == {
        _line(compose, "0.0.0.0:8083"), _line(compose, "WEB_PORT"), _line(compose, "- 9000")}
    assert _where(rules["compose_database_port"]) == {("compose.yaml",
                                                       _line(compose, "target: 3306"))}
    assert _where(rules["compose_docker_socket"]) == {("compose.yaml",
                                                       _line(compose, "type: bind"))}


def test_compose_files_without_services_and_odd_environments(tmp_path: Path):
    compose = (
        "version: '3'\n"
        "services:\n"
        "  a:\n"
        "    image: app:1\n"
        "    environment:\n"
        "      DB_PASSWORD:\n"                # passed through from the host
        "      SESSION_SECRET: 'true'\n"      # a switch, not a value
        "      API_TOKEN_URL: https://auth.example.test/token\n"
        "      DATABASE_URL: postgres://app:${DB_PW}@db/app\n"
        "  b: just-a-string\n")
    findings, notes = _scan(tmp_path, {"docker-compose.override.yml": compose,
                                       "compose-empty.yml": "x: 1\n"})
    assert findings == [] and notes == []


def test_kubernetes_limit_range_lists_and_templated_images(tmp_path: Path):
    manifest = (
        "apiVersion: v1\n"
        "kind: List\n"
        "items:\n"
        "  - apiVersion: v1\n"
        "    kind: Pod\n"
        "    metadata: {name: p}\n"
        "    spec:\n"
        "      containers:\n"
        "        - name: c\n"
        "          image: registry.example.test/app@sha256:" + "a" * 64 + "\n"
        "        - name: d\n"
        "          image: localhost:5000/tool\n"
        "---\n"
        "apiVersion: v1\n"
        "kind: LimitRange\n"
        "metadata: {name: defaults}\n")
    findings, _ = _scan(tmp_path, {"k8s/pod.yml": manifest})
    rules = _by_rule(findings)
    assert set(rules) == {"k8s_latest_image"}  # the LimitRange gives containers limits
    assert _where(rules["k8s_latest_image"]) == {("k8s/pod.yml", 12)}
    assert "no tag" in rules["k8s_latest_image"].evidence[0].note


def test_dockerfile_shapes(tmp_path: Path):
    dockerfile = (
        "# syntax=docker/dockerfile:1\n"
        "FROM --platform=$BUILDPLATFORM golang:1.23 AS build\n"
        "RUN <<EOF\n"
        "ENV FAKE_PASSWORD=" + _rand("heredoc") + "\n"
        "EOF\n"
        "ARG GITHUB_TOKEN=" + _rand("arg-default") + "\n"
        "ENV A=1 \\\n"
        "    # a comment inside a continuation\n"
        "    SIGNING_KEY=${SIGNING_KEY} B=2\n"
        'ADD ["https://downloads.example.test/a.tgz", "/opt/"]\n'
        "ADD ./local.tgz /opt/\n"
        "ENV CONN=postgres://svc:" + _rand("conn") + "@db:5432/app\n"
        "ENV TOKEN_TTL=3600 EMPTY_SECRET=\n"
        "FROM build\n"
        "USER root\n")
    findings, _ = _scan(tmp_path, {"build/app.dockerfile": dockerfile,
                                   "Dockerfile.dockerignore": "*.md\n"})
    rules = _by_rule(findings)
    f = "build/app.dockerfile"
    assert _where(rules["dockerfile_secret_literal"]) == {(f, 6), (f, 12)}
    assert _where(rules["dockerfile_secret_build_arg"]) == {(f, 9)}
    assert _where(rules["dockerfile_add_url"]) == {(f, 10)}
    assert _where(rules["dockerfile_root_user"]) == {(f, 15)}
    blob = json.dumps([x.model_dump(mode="json") for x in findings])
    for raw in (_rand("heredoc"), _rand("arg-default"), _rand("conn")):
        assert raw not in blob


def test_dockerfile_inheriting_root_from_an_earlier_stage(tmp_path: Path):
    findings, _ = _scan(tmp_path, {"Dockerfile": "FROM alpine AS base\nUSER root\n"
                                                 "FROM base\nRUN true\n"})
    (f,) = findings
    assert _where(f) == {("Dockerfile", 3)} and "inherits" in f.evidence[0].note


TERRAFORM_MORE = """\
resource "aws_security_group" "dyn" {
  dynamic "ingress" {
    for_each = var.ports
    content {
      from_port   = ingress.value
      to_port     = ingress.value
      cidr_blocks = ["0.0.0.0/0"]
    }
  }
  ingress = [{
    cidr_blocks = ["0.0.0.0/0"]
  }]
}

resource "aws_vpc_security_group_ingress_rule" "web" {
  cidr_ipv4   = "0.0.0.0/0"
  from_port   = 443
  to_port     = 443
}

resource "aws_vpc_security_group_ingress_rule" "rdp" {
  cidr_ipv4   = "0.0.0.0/0"
  from_port   = 3389
  to_port     = 3389
}

resource "aws_security_group_rule" "out" {
  type        = "egress"
  cidr_blocks = ["0.0.0.0/0"]
}

resource "google_compute_firewall" "out" {
  direction          = "EGRESS"
  destination_ranges = ["0.0.0.0/0"]
}

resource "aws_route" "default" {
  destination_cidr_block = "0.0.0.0/0"
}

resource "azurerm_network_security_group" "nsg" {
  security_rule {
    name                       = "ssh"
    direction                  = "Inbound"
    access                     = "Allow"
    destination_port_range     = "22"
    source_address_prefix      = "*"
  }
  security_rule {
    name                       = "https"
    direction                  = "Inbound"
    access                     = "Allow"
    destination_port_range     = "443"
    source_address_prefix      = "Internet"
  }
}

/* resource "aws_s3_bucket_acl" "old" {
  acl = "public-read"
} */

resource "aws_s3_bucket_policy" "pub" {
  policy = <<POLICY
{"Statement": [{"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject"}]}
POLICY
}

resource "aws_s3_bucket_policy" "vpce" {
  policy = jsonencode({
    Statement = [{ Principal = "*", Condition = { StringEquals = { "aws:SourceVpce" = "x" } } }]
  })
}

resource "azurerm_storage_account" "sa" {
  allow_nested_items_to_be_public = true # "0.0.0.0/0" in a comment
}

resource "google_storage_bucket_acl" "acl" {
  predefined_acl = "publicRead"
}
"""


def test_terraform_shapes(tmp_path: Path):
    findings, _ = _scan(tmp_path, {"infra/more.tf": TERRAFORM_MORE})
    rules = _by_rule(findings)
    f = "infra/more.tf"
    assert _where(rules["tf_open_ingress"]) == {
        (f, 7), (f, 11), (f, _line(TERRAFORM_MORE, "cidr_ipv4", 2)),
        (f, _line(TERRAFORM_MORE, 'source_address_prefix      = "*"'))}
    assert _where(rules["tf_public_storage"]) == {
        (f, _line(TERRAFORM_MORE, '"Principal": "*"')),
        (f, _line(TERRAFORM_MORE, "allow_nested_items_to_be_public")),
        (f, _line(TERRAFORM_MORE, "predefined_acl"))}


def test_unreadable_files_are_skipped(tmp_path: Path):
    root = _write(tmp_path, {"Dockerfile": "FROM alpine\n"})
    ctx = _ctx(root)
    (root / "Dockerfile").unlink()
    scanner = DeploymentExposureScanner()
    assert scanner.run(ctx) == []
    assert scanner.coverage["dockerfile"] == 0


def test_many_unparsable_files_are_counted_in_one_note(tmp_path: Path):
    bad = "apiVersion: v1\nkind: Pod\nx: [\n"
    _, notes = _scan(tmp_path, {f"t/{n}.yaml": bad for n in range(7)})
    (note,) = notes
    assert "7 files could not be parsed" in note and "and 2 more" in note


def test_malformed_lines_never_raise(tmp_path: Path):
    files = {
        "Dockerfile": ('ADD ["https://downloads.example.test/a.tgz", \n'
                       "ARG\n"
                       "ENV QUOTE_SECRET=\"unterminated\n"
                       "ENV\n"),
        "net.tf": ('resource "azurerm_network_security_rule" "r" {\n'
                   '  direction             = "Inbound"\n'
                   '  access                = "Allow"\n'
                   '  description           = "say \\"hi\\" // not a comment"\n'
                   '  source_address_prefix = "0.0.0.0/0"\n'
                   "}\n"
                   'resource "aws_security_group" "x" {\n'
                   "  ingress {\n"
                   "    from_port   = 8000 // inclusive\n"
                   "    to_port     = 9999\n"
                   '    cidr_blocks = ["0.0.0.0/0"]\n'
                   "  }\n"
                   "}\n"
                   'ingress_note = "0.0.0.0/0"\n'),
    }
    findings, _ = _scan(tmp_path, files)
    rules = _by_rule(findings)
    assert _where(rules["tf_open_ingress"]) == {("net.tf", 5), ("net.tf", 11)}
    assert set(rules) == {"tf_open_ingress", "dockerfile_secret_literal"}  # no FROM: no stage


def test_architecture_says_what_was_checked_when_nothing_matched(engagement):
    from tests.test_scanner_ai_usage import _write_tool_model
    from unvarnish.phases.render import RenderPhase

    ctx = _engagement_run(engagement, "clean", DOCKERFILES_NON_ROOT, _scan_phases())
    _write_tool_model(ctx)
    PhaseRunner([RenderPhase()]).run(ctx)
    arch = ctx.paths.architecture_doc.read_text(encoding="utf-8")
    assert ("**Deployment exposure.** The deployment files (4 Dockerfiles) were checked "
            "offline: no port published on all interfaces") in arch
    # UNVAR-144: the Kubernetes checks are named among what was checked.
    for checked in ("LoadBalancer or NodePort Service", "host PID, IPC or path",
                    "SYS_ADMIN or ALL capability", "Secret value"):
        assert checked in arch


# --- review fixes: redaction across one line, and hostile input -------------------------------

def test_no_secret_leaks_from_a_line_holding_several(tmp_path: Path):
    a, b, c, d, e, g = (_rand(s) for s in ("a", "b", "c", "d", "e", "g"))
    files = {
        # Flow style: two credentials and a published port on one line.
        "docker-compose.yml": (
            "services:\n"
            f"  db: {{image: postgres, ports: ['5432:5432'], "
            f"environment: {{DB_PASS: {a}, API_TOKEN: {b}}}}}\n"),
        # Two ENV pairs on one line; a secret name the generic pattern misses, with a `$`.
        "Dockerfile": (f"FROM alpine\nUSER app\nENV DB_PASS={c} API_TOKEN={d}\n"
                       f"ENV AUTH_KEY=${{AUTH_KEY:-{e}}}\n"
                       f"ADD https://{g}@github.com/o/r/archive/x.tgz /opt/\n"),
        # A one-line container with a secret env value next to a flagged image.
        "k.yaml": ("apiVersion: v1\nkind: Pod\nmetadata: {name: p}\nspec:\n"
                   f"  containers: [{{name: a, image: x:latest, "
                   f"env: [{{name: DB_PASSWORD, value: {_rand('k')}}}]}}]\n"),
    }
    findings, notes = _scan(tmp_path, files)
    rules = _by_rule(findings)
    assert {"compose_database_port", "compose_literal_password", "dockerfile_secret_literal",
            "dockerfile_secret_build_arg", "dockerfile_add_url",
            "k8s_latest_image"} <= set(rules)
    blob = json.dumps([f.model_dump(mode="json") for f in findings]) + "\n".join(notes)
    for raw in (a, b, c, d, e, g, _rand("k")):
        assert raw not in blob


def test_alias_and_merge_key_bombs_finish_quickly(tmp_path: Path):
    import time

    bomb = ["x-l0: &l0 {privileged: true}"]
    for i in range(1, 8):
        bomb.append(f"x-l{i}: &l{i}\n  <<: [" + ", ".join([f"*l{i - 1}"] * 9) + "]")
    bomb.append("services:\n  a:\n    <<: *l7\n    image: x\n")
    big = "x-big: &big\n" + "".join(f"  k{i}: v\n" for i in range(3000))
    many = big + "services:\n" + "".join(f"  s{i}:\n    <<: *big\n" for i in range(3000))
    start = time.monotonic()
    findings, notes = _scan(tmp_path, {"docker-compose.yml": "\n".join(bomb) + "\n",
                                       "compose.yaml": many})
    assert time.monotonic() - start < 10
    assert "compose_privileged" in _by_rule(findings)  # each anchor is read once
    assert any("could not be parsed" in n and "compose.yaml" in n for n in notes)


def test_long_lines_and_blank_runs_stay_fast(tmp_path: Path):
    import time

    token = _rand("long")
    files = {
        "notes.yaml": "\n" * 200_000 + "a: 1\n",  # no apiVersion: never parsed
        "Dockerfile": f"FROM a\nUSER b\nENV X_TOKEN={token}{'a' * 300_000}\n",
        "compose.yaml": "services:\n  a: {ports: ['80:80'], x: " + "a" * 300_000 + "}\n",
    }
    start = time.monotonic()
    findings, _ = _scan(tmp_path, files)
    assert time.monotonic() - start < 10
    rules = _by_rule(findings)
    assert {"dockerfile_secret_literal", "compose_public_port"} <= set(rules)
    assert all(len(e.excerpt or "") <= 200 for f in findings for e in f.evidence)
    assert token not in json.dumps([f.model_dump(mode="json") for f in findings])


def test_counts_and_sizes_are_not_secrets(tmp_path: Path):
    findings, _ = _scan(tmp_path, {"Dockerfile": (
        "FROM a\nUSER b\nENV TOKEN_LIMIT=1000 PASSWORD_HASH_ROUNDS=12 SECRET_SIZE=32\n")})
    assert "dockerfile_secret_literal" not in _by_rule(findings)


def test_architecture_says_not_checked_when_every_family_is_off():
    from types import SimpleNamespace

    from unvarnish.render.architecture import deployment_exposure

    scan = ScannerFindings(tool="t", scanners_run=[NAME], coverage={NAME: {}})
    assert deployment_exposure(SimpleNamespace(scan=scan)).startswith(
        "Not checked: every file family is turned off")


# --- QC fixes: more redaction shapes, linear time on hostile input -----------------------------

def _blob(findings, notes) -> str:
    return json.dumps([f.model_dump(mode="json") for f in findings]) + "\n".join(notes)


def test_legacy_env_with_a_dollar_or_a_tab_is_redacted(tmp_path: Path):
    s, t, u, v, w = (_rand(x) for x in ("s", "t", "u", "v", "w"))
    findings, notes = _scan(tmp_path, {"Dockerfile": (
        "FROM a\nUSER\tapp\n"
        f"ENV DB_PASSWORD Pa$${s}!\n"
        f"ENV MYSQL_ROOT_PASSWORD {t}$\n"
        f'ENV DB_PASSWORD "{u} $x"\n'
        f"env api_key {v}$\n"
        f"ENV\tSECRET_TOKEN={w}\n")})
    rules = _by_rule(findings)
    assert "dockerfile_root_user" not in rules  # `USER<tab>app` is a user
    assert "dockerfile_secret_literal" in rules  # `ENV<tab>KEY=value` is an ENV
    assert len(rules["dockerfile_secret_build_arg"].evidence) == 4
    assert all("redacted" in e.excerpt for e in rules["dockerfile_secret_build_arg"].evidence)
    blob = _blob(findings, notes)
    for raw in (s, t, u, v, w):
        assert raw not in blob


def test_urls_with_an_empty_user_or_an_at_in_the_password(tmp_path: Path):
    s, t, g = _rand("redis"), _rand("other"), _rand("git")
    at_tail = _rand("tail")
    files = {
        "Dockerfile": f"FROM a\nUSER b\nENV REDIS_URL=redis://:{s}@redis:6379/0 SECRET_KEY={t}\n",
        "compose.yaml": (
            "services:\n"
            f"  a:\n    environment: [\"REDIS_URL=redis://:{s}@redis\", \"SECRET_KEY={t}\"]\n"
            f"  b: {{ports: ['80:80'], environment: {{K: 'redis://:{s}@h', "
            f"G: 'https://{g}@github.com/o/r.git'}}}}\n"
            "  c:\n    environment:\n"
            f"      CELERY_BROKER_URL: redis://:{s}@redis:6379/1\n"
            f"      DATABASE_URL: postgres://u:P@{at_tail}@h/db\n"),
    }
    findings, notes = _scan(tmp_path, files)
    rules = _by_rule(findings)
    where = {e.line_start for e in rules["compose_literal_password"].evidence}
    assert {_line(files["compose.yaml"], "CELERY"), _line(files["compose.yaml"], "P@")} <= where
    blob = _blob(findings, notes)
    for raw in (s, t, g, at_tail):
        assert raw not in blob
    assert "[line redacted]" not in blob


def test_other_credentials_on_a_flagged_line_are_masked(tmp_path: Path):
    s, t, u, v = (_rand(x) for x in ("rev", "flag", "block", "hash"))
    files = {
        "p.yaml": ("apiVersion: v1\nkind: Pod\nmetadata: {name: p}\nspec:\n  containers:\n"
                   f"    - {{name: a, image: x, env: [{{value: {s}, name: DB_PASSWORD}}]}}\n"
                   f"    - {{name: b, image: y, args: ['--password', '{t}']}}\n"),
        "m.tf": ('resource "aws_security_group_rule" "r" {\n type = "ingress"\n'
                 f' cidr_blocks = ["0.0.0.0/0"] /* {u} */\n}}\n'),
        "compose.yaml": f'services:\n  a:\n    ports:\n      - "80:80"# {v}\n',
    }
    findings, notes = _scan(tmp_path, files)
    assert {"k8s_latest_image", "tf_open_ingress", "compose_public_port"} <= set(
        _by_rule(findings))
    blob = _blob(findings, notes)
    for raw in (s, t, u, v):
        assert raw not in blob


def test_short_values_do_not_blank_names_or_whole_lines(tmp_path: Path):
    compose = ("services:\n  postgres:\n    image: postgres:16\n    ports:\n"
               '      - "5432:5432"\n    environment:\n'
               "      POSTGRES_USER: postgres\n      POSTGRES_PASSWORD: postgres\n"
               "      REDIS_PASSWORD: ${REDIS_PASSWORD:-a}\n")
    findings, notes = _scan(tmp_path, {"compose.yaml": compose})
    rules = _by_rule(findings)
    assert rules["compose_database_port"].evidence[0].note == (
        "service `postgres` publishes port 5432 on all interfaces")
    (secret,) = rules["compose_literal_password"].evidence
    assert secret.excerpt.startswith("POSTGRES_PASSWORD: …[redacted")
    assert "service `postgres`, `POSTGRES_PASSWORD`" in secret.note
    (fallback,) = rules["compose_password_default"].evidence
    assert fallback.excerpt.startswith("REDIS_PASSWORD: ") and "redacted" in fallback.excerpt
    assert "[line redacted]" not in _blob(findings, notes)


def test_json_kubernetes_manifests_are_read(tmp_path: Path):
    s = _rand("json")
    manifest = ('{"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "p"}, "spec": '
                '{"hostNetwork": true, "containers": [{"name": "a", "image": "x:1", "env": '
                f'[{{"name": "DB_PASSWORD", "value": "{s}"}}]}}]}}}}\n')
    findings, notes = _scan(tmp_path, {"deploy/pod.yaml": manifest})
    assert "k8s_host_network" in _by_rule(findings)
    assert s not in _blob(findings, notes)


def test_huge_port_numbers_do_not_fail_the_scanner(tmp_path: Path):
    findings, _ = _scan(tmp_path, {
        "compose.yaml": "services:\n  a:\n    ports: ['" + "9" * 5000 + "']\n",
        "m.tf": ('resource "aws_security_group" "a" {\n ingress {\n  from_port = '
                 + "9" * 5000 + '\n  cidr_blocks = ["0.0.0.0/0"]\n }\n}\n')})
    assert {"compose_public_port", "tf_open_ingress"} <= set(_by_rule(findings))


def test_unclosed_blocks_and_long_dockerfiles_stay_linear(tmp_path: Path):
    import time

    files = {
        "a.tf": 'resource "google_storage_bucket" "a" {\n' * 4000,
        "b.tf": 'resource "aws_s3_bucket_policy" "a" {\n' * 4000,
        "Dockerfile": "FROM a\n" * 20000,
        "env/Dockerfile": ("FROM a\nUSER b\nENV " + " ".join(f"K{i}=v" for i in range(40000))
                           + "\n"),
        "cont/Dockerfile": ("FROM a\nUSER b\nENV "
                            + " \\\n ".join(f"K{i}=v" for i in range(20000)) + "\n"),
        # Bare continuation lines join into an empty instruction.
        "bare/Dockerfile": "FROM a\nUSER b\n" + "\\\n" * 20000,
    }
    start = time.monotonic()
    findings, _ = _scan(tmp_path, files)
    assert time.monotonic() - start < 5
    assert "dockerfile_root_user" in _by_rule(findings)


def test_a_token_in_the_url_user_part_is_masked(tmp_path: Path):
    t, u = _rand("oauth"), _rand("blankpw")
    findings, notes = _scan(tmp_path, {"Dockerfile": (
        "FROM a\nUSER b\n"
        f"ADD https://{t}:x-oauth-basic@github.com/o/r/archive/x.tgz /opt/\n"
        f"ADD https://{u}:@host.test/x.tgz /opt/\n")})
    (add,) = findings
    assert len(add.evidence) == 2
    # The shared URL mask (UNVAR-127) now hides the whole user part before this scanner sees it.
    assert all("://***@" in e.excerpt for e in add.evidence)
    blob = _blob(findings, notes)
    assert t not in blob and u not in blob and "x-oauth-basic" not in blob


def test_many_secrets_on_one_line_stay_linear(tmp_path: Path):
    import time

    n = 40000
    values = [_rand(f"many{i}", 12) for i in range(n)]
    env = ", ".join(f"K{i}_TOKEN: {v}" for i, v in enumerate(values))
    compose = "services:\n  a: {ports: ['80:80'], environment: {" + env + "}}\n"
    start = time.monotonic()
    findings, notes = _scan(tmp_path, {"compose.yaml": compose})
    assert time.monotonic() - start < 15
    rules = _by_rule(findings)
    assert "count:40000" in rules["compose_literal_password"].tags
    blob = _blob(findings, notes)
    assert not any(v in blob for v in values[:50])


# --- UNVAR-146: names read from file content are inert in notes ---------------------------

EVIL = "open [x](https://evil.example) **bold**"
TICKED = "tick`ed [y](https://evil.example)"


def _all_notes(findings) -> list[str]:
    return [e.note for f in findings for e in f.evidence if e.note]


def _assert_inert(findings, *names: str) -> None:
    from unvarnish.render.markdown import code_span

    notes = _all_notes(findings)
    assert notes
    for note in notes:
        stripped = re.sub(r"`[^`]*`", "", note)  # what is left outside every code span
        assert "](" not in stripped and "**" not in stripped, note
    joined = "\n".join(notes)
    for name in names:
        assert code_span(name) in joined, (name, joined)


def test_terraform_resource_names_are_code_spans(tmp_path):
    tf = (f'resource "aws_security_group" "{EVIL}" {{\n'
          '  ingress {\n    cidr_blocks = ["0.0.0.0/0"]\n  }\n}\n')
    findings, _ = _scan(tmp_path, {"main.tf": tf})
    assert findings
    _assert_inert(findings, f"aws_security_group {EVIL}")
    ticked = tf.replace(EVIL, TICKED)
    findings, _ = _scan(tmp_path / "b", {"main.tf": ticked})
    _assert_inert(findings, f"aws_security_group {TICKED}")
    assert "`aws_security_group tick'ed [y](https://evil.example)`" in _all_notes(findings)[0]


def test_compose_service_and_env_names_are_code_spans(tmp_path):
    compose = (f'services:\n  "{EVIL}":\n    image: nginx\n    privileged: true\n'
               '    ports:\n      - "8080:80"\n    environment:\n'
               '      "DB_PASSWORD[z](https://evil.example)": hunter2hunter2xyz\n')
    findings, _ = _scan(tmp_path, {"docker-compose.yml": compose})
    assert {"compose_privileged", "compose_public_port"} <= set(_by_rule(findings))
    _assert_inert(findings, EVIL)


def test_kubernetes_names_are_code_spans(tmp_path):
    manifest = f"""apiVersion: apps/v1
kind: Deployment
metadata:
  name: "{EVIL}"
spec:
  template:
    spec:
      hostNetwork: true
      volumes:
        - name: "vol [v](https://evil.example)"
          hostPath:
            path: "/etc/[p](https://evil.example)"
      containers:
        - name: "c [c](https://evil.example)"
          image: nginx
          securityContext:
            privileged: true
---
apiVersion: v1
kind: Secret
metadata:
  name: "{TICKED}"
stringData:
  "key[k](https://evil.example)": {_rand("k8s")}
"""
    findings, _ = _scan(tmp_path, {"k8s/app.yaml": manifest})
    rules = set(_by_rule(findings))
    assert {"k8s_host_network", "k8s_host_path", "k8s_privileged",
            "k8s_secret_literal"} <= rules
    _assert_inert(findings, f"Deployment {EVIL}", "vol [v](https://evil.example)",
                  "c [c](https://evil.example)", "/etc/[p](https://evil.example)")


def test_dockerfile_arg_names_are_code_spans(tmp_path):
    findings, _ = _scan(tmp_path, {"Dockerfile": "FROM alpine\nUSER app\n"
                                   "ARG API_TOKEN=${X}\n"})
    assert any("ARG `API_TOKEN`" in n for n in _all_notes(findings))


def test_names_do_not_change_finding_ids(tmp_path):
    """The id hashes tool, category, title, path, line and fingerprint, never the note."""
    tf = ('resource "aws_security_group" "web" {\n  ingress {\n'
          '    cidr_blocks = ["0.0.0.0/0"]\n  }\n}\n')
    plain, _ = _scan(tmp_path / "a", {"main.tf": tf})
    evil, _ = _scan(tmp_path / "b", {"main.tf": tf.replace("web", EVIL)})
    assert [f.id for f in plain] == [f.id for f in evil] and plain[0].id


def test_note_renders_without_a_link(tmp_path):
    from unvarnish.render.markdown import one_line

    tf = (f'resource "aws_security_group" "{EVIL}" {{\n'
          '  ingress {\n    cidr_blocks = ["0.0.0.0/0"]\n  }\n}\n')
    findings, _ = _scan(tmp_path, {"main.tf": tf})
    note = findings[0].evidence[0].note
    md = f"- `main.tf:3` ({one_line(note)})\n"
    assert "](" not in re.sub(r"`[^`]*`", "", md)
    if shutil.which("pandoc") is None:
        pytest.skip("pandoc needed for the HTML check")
    html = subprocess.run(["pandoc", "-f", "markdown", "-t", "html"], input=md, text=True,
                          capture_output=True, check=True).stdout
    assert "<a " not in html and "<strong>" not in html


def test_redaction_never_cuts_a_name_out_of_its_code_span(tmp_path):
    """Notes pass the pattern redactor; a comment, a masked value or the length cap inside a
    name must not take the span's closing backtick with it and leave the name's link live."""
    names = ["x [a](https://evil.example) # y", "x [a](https://evil.example) // y",
             "[a](https://evil.example) password=hunter2xyz",
             "a" * 150 + " [a](https://evil.example) " + "b" * 100]
    for i, name in enumerate(names):
        tf = (f'resource "aws_security_group" "{name}" {{\n'
              '  ingress {\n    cidr_blocks = ["0.0.0.0/0"]\n  }\n}\n')
        findings, _ = _scan(tmp_path / str(i), {"main.tf": tf})
        (note,) = _all_notes(findings)
        assert note.count("`") % 2 == 0, note
        assert "](" not in re.sub(r"`[^`]*`", "", note), note
        assert "hunter2xyz" not in note, note


# --- UNVAR-156: mixed-form, multi-pair and continued ENV and ARG lines ------------------------

def _odd(seed: str, n: int = 16) -> str:
    """A value with no hex digit, vowel or `s`, so none of its 4-character windows can turn up
    in a fingerprint or in the scanner's own wording."""
    alphabet = "GHJKMNPQRTVWXYZghjkmnpqrtvwxyz"
    return "".join(alphabet[b % len(alphabet)] for b in hashlib.sha256(seed.encode()).digest()[:n])


O1, O2, O3, O_SHORT = _odd("o1"), _odd("o2"), _odd("o3"), _odd("short", 6)


@pytest.mark.parametrize("text, secrets, rule, line, withheld", [
    # Docker refuses a bare word after `KEY=value`; read from it on as the legacy form.
    (f"ENV API_TOKEN={O1} DB_PASSWORD {O2}\n", (O1, O2), "dockerfile_secret_literal", 3, True),
    (f"ENV A=x DB_PASSWORD {O1} {O2}\n", (O1, O2), "dockerfile_secret_literal", 3, True),
    # A value word that looks like a secret-named key is not reported as a key.
    (f"ENV A=x DB_PASSWORD {O1}_TOKEN\n", (O1,), "dockerfile_secret_literal", 3, True),
    (f'ENV A=1 PASSWORD={O_SHORT} TOKEN="{O1} {O2}"\n', (O_SHORT, O1, O2),
     "dockerfile_secret_literal", 3, False),
    (f"ENV DB_PASSWORD {O1} {O2}  {O3}\n", (O1, O2, O3), "dockerfile_secret_literal", 3,
     False),
    # Continued lines: a value split over two lines, quoted, glued or in the legacy form.
    (f'ENV A=1 \\\n    DB_PASSWORD={O1} \\\n    API_TOKEN="{O2} \\\n    {O3}"\n',
     (O1, O2, O3), "dockerfile_secret_literal", 5, True),
    (f"ENV API_TOKEN={O1}\\\n{O2} B=2\n", (O1, O2), "dockerfile_secret_literal", 3, True),
    (f"ENV DB_PASSWORD {O1} \\\n    {O2}\n", (O1, O2), "dockerfile_secret_literal", 3, True),
    (f"ARG X=1 \\\n    NPM_TOKEN={O1}\\\n{O2}\n", (O1, O2), "dockerfile_secret_literal", 4,
     True),
    (f'ARG NPM_TOKEN="{O1} \\\n  {O2}" B=1\n', (O1, O2), "dockerfile_secret_literal", 3,
     True),
    (f"ARG X=1 \\\n    NPM_TOKEN=$X{O1}\\\n{O2}_TOKEN\n", (O1, O2),
     "dockerfile_secret_build_arg", 4, True),
    # ARG has no legacy form: a word after a bare secret name, or after an empty `X=`, is
    # read by Docker as another name, but may be the value its writer meant.
    (f"ARG DB_PASSWORD {O1}\n", (O1,), "dockerfile_secret_build_arg", 3, True),
    (f"ARG NPM_TOKEN {O1} API_TOKEN={O2}\n", (O1, O2), "dockerfile_secret_literal", 3, True),
    (f"ARG X= {O1} NPM_TOKEN\n", (O1,), "dockerfile_secret_build_arg", 3, True),
    # A word shlex runs across a line start: an escaped space or tab, or a character that is
    # whitespace to Python but not to shlex (NBSP, \v, \f), is no word break.
    (f"ENV API_TOKEN={O1}\\ \\\n{O3} DB_PASSWORD={O2}\n", (O1, O2, O3),
     "dockerfile_secret_literal", 4, True),
    (f"ENV API_TOKEN={O1}\\\t\\\n{O3} DB_PASSWORD={O2}\n", (O1, O2, O3),
     "dockerfile_secret_literal", 4, True),
    (f"ARG API_TOKEN={O1}\\ \\\n{O3} DB_PASSWORD={O2}\n", (O1, O2, O3),
     "dockerfile_secret_literal", 4, True),
    (f"ENV API_TOKEN={O1}\\\n\xa0{O3} DB_PASSWORD={O2}\n", (O1, O2, O3),
     "dockerfile_secret_literal", 4, True),
    (f"ENV API_TOKEN={O1}\x0b\\\n{O3} DB_PASSWORD={O2}\n", (O1, O2, O3),
     "dockerfile_secret_literal", 4, True),
    (f"ENV API_TOKEN={O1}\x0c\\\n{O3} DB_PASSWORD={O2}\n", (O1, O2, O3),
     "dockerfile_secret_literal", 4, True),
    # A plain bare word after `KEY=value` does not hide the secret-named pairs after it.
    (f"ENV A=x B DB_PASSWORD={O1}\n", (O1,), "dockerfile_secret_literal", 3, True),
    (f"ENV A=x NOTE hello API_TOKEN={O2}\n", (O2,), "dockerfile_secret_literal", 3, True),
    (f"ENV A=x \\\n  B \\\n  DB_PASSWORD={O1}\n", (O1,), "dockerfile_secret_literal", 5,
     True),
    (f"ENV A=x NOTE DB_URL=postgres://u:{O1}@h/db\n", (O1,), "dockerfile_secret_literal", 3,
     True),
    # ...nor a bare secret name after it, the value word it may carry included.
    (f"ENV A=x B DB_PASSWORD {O1}\n", (O1,), "dockerfile_secret_build_arg", 3, True),
    (f'ENV A=x B DB_PASSWORD "{O1}"\n', (O1,), "dockerfile_secret_build_arg", 3, True),
    (f"ENV A=x B \\\n  DB_PASSWORD {O1}\n", (O1,), "dockerfile_secret_build_arg", 4, True),
    (f"ENV A=x NOTE hello API_TOKEN {O1}\n", (O1,), "dockerfile_secret_build_arg", 3, True),
    (f"ENV A=x B C=1 API_TOKEN {O1} DB_PASSWORD={O2}\n", (O1, O2),
     "dockerfile_secret_build_arg", 3, True),
    # A legacy secret value holding a URL: the words before the URL are the secret too.
    (f"ENV DB_PASSWORD {O1} postgres://u:{O2}@h/db\n", (O1, O2),
     "dockerfile_secret_literal", 3, False),
], ids=["mixed", "mixed-plain-first", "mixed-value-like-a-key", "multi-pair", "legacy-spaces",
        "env-continued-quoted", "env-glued", "legacy-continued", "arg-glued",
        "arg-continued-quoted", "arg-glued-dollar", "arg-bare-then-word", "arg-bare-then-pair",
        "arg-empty-then-word", "escaped-space-cut", "escaped-tab-cut", "arg-escaped-space-cut",
        "nbsp-cut", "vt-cut", "ff-cut", "bare-word-then-pair", "bare-words-then-pair",
        "bare-word-continued-then-pair", "bare-word-then-url", "bare-word-then-bare-name",
        "bare-word-then-bare-name-quoted", "bare-word-continued-then-bare-name",
        "bare-words-then-bare-name", "bare-word-then-bare-name-and-pair",
        "legacy-url-after-words"])
def test_no_fragment_of_a_dockerfile_env_value_survives(tmp_path: Path, text: str,
                                                        secrets: tuple[str, ...], rule: str,
                                                        line: int, withheld: bool):
    """UNVAR-156: the value Docker reads and the span redacted agree, and where the parse is
    ambiguous (mixed forms, a value crossing a continued line) the line is withheld."""
    findings, notes = _scan(tmp_path, {"Dockerfile": "FROM a\nUSER b\n" + text})
    rules = _by_rule(findings)
    assert rule in rules, rules
    hits = [e for e in rules[rule].evidence if e.line_start == line]
    assert hits, [(e.line_start, e.excerpt) for e in rules[rule].evidence]
    if withheld:
        secret_rules = [f for f in findings if _rule(f).startswith("dockerfile_secret")]
        assert all(e.excerpt == "[line redacted]" for f in secret_rules for e in f.evidence), \
            [e.excerpt for f in secret_rules for e in f.evidence]
    else:
        assert all("redacted" in e.excerpt and e.excerpt != "[line redacted]" for e in hits)
    shown = "\n".join([f.summary for f in findings] + notes + [
        f"{e.excerpt}\n{e.note}" for f in findings for e in f.evidence])
    blob = _blob(findings, notes)
    for secret in secrets:
        windows = [secret[i:i + 4] for i in range(len(secret) - 3)]
        assert not [w for w in windows if w in shown], shown
        assert not [w for w in windows if w in blob]


def test_a_bare_word_after_a_pair_keeps_every_secret_found(tmp_path: Path):
    """A stray bare word after `KEY=value` hides neither the secret-named pairs nor the bare
    secret names after it: each is still reported, as on a plain parse (UNVAR-156)."""
    findings, _ = _scan(tmp_path, {"Dockerfile": (
        f"FROM a\nUSER b\nENV A=x B C=1 API_TOKEN {O1} DB_PASSWORD={O2}\n")})
    rules = _by_rule(findings)
    assert "dockerfile_secret_build_arg" in rules and "dockerfile_secret_literal" in rules


def test_a_secret_named_value_word_is_not_a_key(tmp_path: Path):
    findings, _ = _scan(tmp_path, {"Dockerfile": (
        f"FROM a\nUSER b\nENV API_TOKEN=x DB_PASSWORD {O1}_TOKEN\n")})
    assert "dockerfile_secret_build_arg" not in _by_rule(findings)
    assert all(O1 not in n for n in _all_notes(findings))


def test_continued_lines_still_show_a_clean_excerpt(tmp_path: Path):
    """Pairs that each sit on their own line are not ambiguous: each keeps its excerpt."""
    findings, _ = _scan(tmp_path, {"Dockerfile": (
        f"FROM a\nUSER b\nENV A=1 \\\n    DB_PASSWORD={O1} \\\n    B=2\n")})
    (e,) = _by_rule(findings)["dockerfile_secret_literal"].evidence
    assert e.line_start == 4 and e.excerpt.startswith("DB_PASSWORD=…[redacted")


def test_long_mixed_and_continued_env_lines_stay_linear(tmp_path: Path):
    import time

    pad = "a" * 200_000
    files = {
        "mixed/Dockerfile": f"FROM a\nUSER b\nENV API_TOKEN=x DB_PASSWORD {O1} {pad}\n",
        "quotes/Dockerfile": 'FROM a\nUSER b\nENV DB_PASSWORD="' + '\\" ' * 70_000 + '"\n',
        "arg/Dockerfile": f'FROM a\nUSER b\nARG NPM_TOKEN="{O1} {pad}" B\n',
        "cont/Dockerfile": (f'FROM a\nUSER b\nENV DB_PASSWORD="{O1} {pad} \\\n'
                            + "".join(f"  {pad[:40]} \\\n" for _ in range(5000)) + '  x"\n'),
        "glued/Dockerfile": "FROM a\nUSER b\nENV " + "\\\n".join("K_TOKEN=v" for _ in range(20_000))
                            + "\n",
    }
    start = time.monotonic()
    findings, notes = _scan(tmp_path, files)
    assert time.monotonic() - start < 10  # about 0.2 s here; quadratic would take minutes
    rules = _by_rule(findings)
    assert {e.path for e in rules["dockerfile_secret_literal"].evidence} >= {
        "mixed/Dockerfile", "arg/Dockerfile", "cont/Dockerfile"}
    assert O1[:8] not in _blob(findings, notes)


# --- UNVAR-171: residual gaps left by UNVAR-156 -----------------------------------------------

def _shows_none(findings, notes, *secrets: str) -> bool:
    """No 4-character window of any secret appears in what a reader sees or in the artifact."""
    shown = "\n".join([f.summary for f in findings] + notes + [
        f"{e.excerpt}\n{e.note}" for f in findings for e in f.evidence])
    blob = _blob(findings, notes)
    return not any(s[i:i + 4] in text for s in secrets for i in range(len(s) - 3)
                   for text in (shown, blob))


@pytest.mark.parametrize("environment", [
    # a secret-named key whose value holds a URL: the words before the URL are its value too
    f'      "DB_PASS\\u0057ORD": "{O1} postgres://u:{O2}@h/db"\n',
    f'      - "DB_TOK\\x45N={O1} postgres://u:{O2}@h/db"\n',
    f'      "DB_PASS\\u0057ORD": "postgres://{O1}:{O2}@h/db"\n',
], ids=["escaped-name", "escaped-list-name", "escaped-name-user"])
def test_a_compose_url_password_under_a_secret_named_key_is_cut_at_the_key(
        tmp_path: Path, environment: str):
    """UNVAR-171 (1): a URL hit under a secret-named key carries the key, so its excerpt is
    cut after the key (or withheld when the key is written with escapes), never the line."""
    compose = f"services:\n  a:\n    image: x\n    environment:\n{environment}"
    findings, notes = _scan(tmp_path, {"docker-compose.yml": compose})
    (e,) = _by_rule(findings)["compose_literal_password"].evidence
    assert e.excerpt == "[line redacted]", e.excerpt
    assert _shows_none(findings, notes, O1, O2)


def test_a_compose_url_password_under_a_plain_secret_key_keeps_its_excerpt(tmp_path: Path):
    compose = (f"services:\n  a:\n    image: x\n    environment:\n"
               f"      DB_PASSWORD: {O1} postgres://u:{O2}@h/db\n"
               f"      LINK: postgres://u:{O3}@h/db\n")
    findings, notes = _scan(tmp_path, {"docker-compose.yml": compose})
    excerpts = {e.line_start: e.excerpt
                for e in _by_rule(findings)["compose_literal_password"].evidence}
    assert excerpts[5].startswith("DB_PASSWORD: …[redacted"), excerpts
    # a key that names no secret still shows the URL, its password masked
    assert excerpts[6].startswith("LINK: postgres://u:…[redacted"), excerpts
    assert _shows_none(findings, notes, O1, O2, O3)


@pytest.mark.parametrize("instruction", [
    f'ENV "DB_PASSWORD" {O1}\n',
    f"ENV 'DB_PASSWORD' {O1} {O2}\n",
    f'ENV "API_TOKEN" {O1}\n',
], ids=["double-quoted", "single-quoted-spaces", "token"])
def test_a_quoted_legacy_env_key_is_read_as_a_secret_name(tmp_path: Path, instruction: str):
    """UNVAR-171 (2): Docker unquotes the key of a legacy `ENV "KEY" value`, so a quoted
    secret name is reported, cut after the key."""
    findings, notes = _scan(tmp_path, {"Dockerfile": "FROM a\nUSER b\n" + instruction})
    (e,) = _by_rule(findings)["dockerfile_secret_literal"].evidence
    assert e.line_start == 3
    assert "…[redacted" in e.excerpt and e.excerpt != "[line redacted]", e.excerpt
    assert _shows_none(findings, notes, O1, O2)


@pytest.mark.parametrize("instruction", [
    f'ENV DB_"PASSWORD" {O1}\n',
    f"ENV 'DB'_PASSWORD {O1} {O2}\n",
    f'ENV "API"_"TOKEN" {O1}\n',
], ids=["inner-quotes", "leading-quotes", "two-quoted-parts"])
def test_a_partly_quoted_legacy_env_key_is_read_as_a_secret_name(tmp_path: Path,
                                                                  instruction: str):
    """UNVAR-171 (2): Docker removes quotes anywhere in a legacy key, not only around it, so
    `DB_"PASSWORD"` names a secret too. Where the name read is not on the line as written,
    the line is withheld rather than cut."""
    findings, notes = _scan(tmp_path, {"Dockerfile": "FROM a\nUSER b\n" + instruction})
    (e,) = _by_rule(findings)["dockerfile_secret_literal"].evidence
    assert e.line_start == 3
    assert e.excerpt == "[line redacted]" or e.excerpt.endswith("chars]"), e.excerpt
    assert _shows_none(findings, notes, O1, O2)


@pytest.mark.parametrize("instruction, rule", [
    (f"ARG A=1 {O1} DB_PASSWORD\n", "dockerfile_secret_build_arg"),
    # after a secret-named pair, its words (a secret name too) are read as its value
    (f"ARG API_TOKEN={O2} {O1} DB_PASSWORD\n", "dockerfile_secret_literal"),
    (f"ARG A=1 {O1} B DB_PASSWORD\n", "dockerfile_secret_build_arg"),
    # even a word shaped like a secret name may be the rest of a secret-named value
    (f"ARG DB_PASS={O1} {O2}_TOKEN\n", "dockerfile_secret_literal"),
], ids=["pair-word-name", "secret-pair-word-name", "pair-words-name",
        "secret-pair-secret-word"])
def test_an_arg_word_after_a_pair_withholds_the_line(tmp_path: Path, instruction: str,
                                                     rule: str):
    """UNVAR-171 (3): a bare word after `KEY=value` in an `ARG` is a name to Docker, but may be
    the rest of that value, so the bare secret name after it shows no excerpt."""
    findings, notes = _scan(tmp_path, {"Dockerfile": "FROM a\nUSER b\n" + instruction})
    assert rule in _by_rule(findings)
    secret = [e for f in findings if _rule(f).startswith("dockerfile_secret")
              for e in f.evidence]
    assert secret and all(e.excerpt == "[line redacted]" for e in secret), \
        [e.excerpt for e in secret]
    assert _shows_none(findings, notes, O1, O2)


@pytest.mark.parametrize("instruction, name", [
    ("ARG DB_PASSWORD= GITHUB_TOKEN\n", "GITHUB_TOKEN"),
    ("ARG DEBUG_TOKEN=false NPM_TOKEN\n", "NPM_TOKEN"),
], ids=["empty-pair", "switch-pair"])
def test_a_secret_name_after_a_secret_pair_with_no_value_is_still_reported(
        tmp_path: Path, instruction: str, name: str):
    """A secret-named pair whose value is empty or a switch reports nothing itself, so the
    words after it are not withheld as its value: the build arg after it is still reported,
    as it was before UNVAR-171. It may still be the value meant, so its note does not name
    it (UNVAR-215)."""
    findings, _ = _scan(tmp_path, {"Dockerfile": "FROM a\nUSER b\n" + instruction})
    (e,) = _by_rule(findings)["dockerfile_secret_build_arg"].evidence
    assert e.line_start == 3 and e.excerpt == "[line redacted]"
    assert e.note and "may be a value" in e.note and name not in e.note, e.note


def test_plain_arg_names_keep_their_excerpt(tmp_path: Path):
    """Names alone, or a secret name straight after a pair, are not ambiguous."""
    findings, _ = _scan(tmp_path, {"Dockerfile": (
        "FROM a\nUSER b\nARG A B DB_PASSWORD\nARG VERSION=1 NPM_TOKEN\n")})
    excerpts = {e.line_start: e.excerpt
                for e in _by_rule(findings)["dockerfile_secret_build_arg"].evidence}
    assert excerpts == {3: "ARG A B DB_PASSWORD", 4: "ARG VERSION=1 NPM_TOKEN"}


# --- UNVAR-215: a no-break space in a URL password; secret-shaped words in build-arg notes ----

NBSP = "\u00a0"


@pytest.mark.parametrize("files, rule, line", [
    ({"docker-compose.yml": ("services:\n  a:\n    image: x\n    environment:\n"
                             f"      LINK: postgres://u:{O1}{NBSP}{O2}@h/db\n")},
     "compose_literal_password", 5),
    ({"docker-compose.yml": ("services:\n  a:\n    image: x\n    environment:\n"
                             f"      - LINK=redis://:{O1}{NBSP}{O2}@h:6379\n")},
     "compose_literal_password", 5),
    ({"Dockerfile": f"FROM a\nUSER b\nENV LINK=postgres://u:{O1}{NBSP}{O2}@h/db\n"},
     "dockerfile_secret_literal", 3),
    ({".gitlab-ci.yml": (f"variables:\n  LINK: postgres://u:{O1}{NBSP}{O2}@h/db\n"
                         "j:\n  script:\n    - echo\n")},
     "gitlab_secret_literal", 2),
    ({".github/workflows/ci.yml": ("on: push\njobs:\n  t:\n    runs-on: ubuntu-latest\n"
                                   f"    env:\n      LINK: postgres://u:{O1}{NBSP}{O2}@h/db\n"
                                   "    steps:\n      - run: echo\n")},
     "gha_secret_literal", 6),
], ids=["compose-map", "compose-list", "dockerfile-env", "gitlab-variable", "actions-env"])
def test_a_url_password_with_a_no_break_space_is_reported_and_masked(
        tmp_path: Path, files: dict[str, str], rule: str, line: int):
    """UNVAR-215 (1): a no-break space is part of a URL's word, as UNVAR-168 ruled for script
    lines, so a password holding one is found and masked whole, never shown in part."""
    findings, notes = _scan(tmp_path, files)
    rules = _by_rule(findings)
    assert rule in rules, sorted(rules)
    assert _where(rules[rule]) == {(next(iter(files)), line)}
    assert _shows_none(findings, notes, O1, O2)


def test_url_passwords_read_a_no_break_space_as_part_of_the_password():
    from unvarnish.scanners.deployment_exposure import redact_excerpt, url_passwords

    assert list(url_passwords(f"postgres://u:{O1}{NBSP}{O2}@h/db")) == [f"{O1}{NBSP}{O2}"]
    assert list(url_passwords(f"https://{O1}{NBSP}x:{O2}@h")) == [O2]
    # an ASCII space or tab still ends the URL's word, as before
    assert list(url_passwords(f"postgres://u:{O1} {O2}@h/db")) == []
    assert list(url_passwords(f"postgres://u:{O1}\t{O2}@h/db")) == []
    shown = redact_excerpt(f"LINK=postgres://u:{O1}{NBSP}{O2}@h/db")
    assert shown.startswith("LINK=postgres://") and shown.endswith("@h/db"), shown
    assert O1[:4] not in shown and O2[:4] not in shown, shown


def test_url_auth_stays_linear_on_long_unicode_space_runs(tmp_path: Path):
    import time

    from unvarnish.scanners.deployment_exposure import redact_excerpt, url_passwords

    runs = [f"postgres://u:{NBSP * 200_000}x", ("a://" + NBSP * 50) * 4_000,
            "x " + ("b://u:" + "\u2003" * 100 + " ") * 2_000]
    start = time.monotonic()
    for text in runs:
        assert list(url_passwords(text)) == []
        redact_excerpt(text)
    assert time.monotonic() - start < 5  # milliseconds here; quadratic would take minutes


@pytest.mark.parametrize("instruction, rule", [
    # documented by UNVAR-171: the word may be the value meant for the bare name before it
    (f"ARG DB_PASSWORD {O1}_TOKEN\n", "dockerfile_secret_build_arg"),
    # the word may be the rest of `A`'s value; the name after it is withheld
    (f"ARG A=1 {O1}_TOKEN DB_PASSWORD\n", "dockerfile_secret_build_arg"),
    # after a pair reported for its URL password, the words are that value's too
    (f"ARG DB_URL=postgres://u:{O2}@h/db {O1}_TOKEN\n", "dockerfile_secret_literal"),
    # after an empty or switch value: a word that may be the value meant
    (f"ARG DB_PASSWORD= {O1}_TOKEN\n", "dockerfile_secret_build_arg"),
    (f"ARG DEBUG_TOKEN=false {O1}_TOKEN\n", "dockerfile_secret_build_arg"),
    # the mixed ENV form: the words after a bare key are its value
    (f"ENV A=x B {O1}_TOKEN\n", "dockerfile_secret_build_arg"),
], ids=["bare-name-then-word", "pair-then-word-then-name", "url-pair-then-word",
        "empty-pair-then-word", "switch-pair-then-word", "env-mixed-word"])
def test_a_secret_shaped_word_that_may_be_a_value_never_reaches_a_note(
        tmp_path: Path, instruction: str, rule: str):
    """UNVAR-215 (2): a word Docker reads as a build-arg name, but that may be a value, is
    never shown: not in the excerpt (withheld) and not in any note, though secret-shaped."""
    findings, notes = _scan(tmp_path, {"Dockerfile": "FROM a\nUSER b\n" + instruction})
    rules = _by_rule(findings)
    assert rule in rules, sorted(rules)
    secret = [e for f in findings if _rule(f).startswith("dockerfile_secret")
              for e in f.evidence]
    assert secret and all(e.excerpt == "[line redacted]" for e in secret), \
        [e.excerpt for e in secret]
    text = _blob(findings, notes) + "\n".join(
        [f.summary for f in findings] + [f"{e.excerpt}\n{e.note}" for e in secret])
    assert f"{O1}_TOKEN" not in text, text
    assert _shows_none(findings, notes, O1, O2)
