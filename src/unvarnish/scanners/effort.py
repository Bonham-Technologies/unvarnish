"""Fixed remediation-effort bands for scanner findings (UNVAR-42).

Each rule a scanner reports has one band, whatever the finding's size: the band says what kind
of work the fix is, and the consultant adjusts it. `scanners.<scanner>.effort.<rule>` in
engagement.yaml replaces a band. The table is documented in docs/decisions.md.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from unvarnish.scanners.cwe import rule_cwe
from unvarnish.schemas.finding import Effort, coerce_effort

if TYPE_CHECKING:
    from unvarnish.scanners.base import ScanContext

S, M, L, XL = Effort.S, Effort.M, Effort.L, Effort.XL

EFFORT_RULES: dict[str, dict[str, tuple[Effort, str]]] = {
    "secrets": {
        "credential": (S, "rotate one credential and move it to configuration"),
        "credential_history": (M, "rotate the credential, then rewrite history every clone "
                                  "must take"),
        "suppression": (S, "review each suppression entry"),
    },
    "oversized_files": {
        "inline_script": (M, "move inline scripts into their own files under a build step"),
        "file": (L, "split each file by responsibility"),
        "function": (M, "extract cohesive steps into tested functions"),
        "very_large_function": (L, "restructure a function far beyond any reviewable size"),
        # Which files to split first: the split itself is the "file" rule's work (UNVAR-177).
        "hotspot": (S, "order the file splits, starting with these files"),
    },
    "duplication": {
        "clones": (M, "extract each clone group into one shared function or module"),
    },
    "hygiene": {
        "no_tests": (XL, "add a test suite and cover the main paths"),
        "no_ci": (M, "add a pipeline that runs tests and linting"),
        "no_readme": (S, "write a README"),
        "no_license": (S, "add an ownership or licence notice"),
        "no_linter": (S, "adopt the language's standard linter"),
        "todo_density": (M, "triage the markers into tracked issues"),
        "swallowed_errors": (M, "handle or surface each swallowed error"),
        # What the tests check (UNVAR-180).
        "assertion_free": (S, "add an assertion to each test or delete it"),
        "tests_not_run": (S, "run the test suite in the pipeline or a package script"),
    },
    "bus_factor": {
        "single_author": (L, "pair a second maintainer and document the design"),
        "low_bus_factor": (M, "spread ownership through reviews"),
        # Landings with no trace of review in the history (UNVAR-234).
        "unreviewed_history": (M, "require a reviewed pull request for every change to the "
                                  "default branch"),
    },
    "dependencies": {
        "advisories": (S, "upgrade the package; more across a major version"),
        "malicious": (M, "remove the package, rebuild the hosts that installed it and rotate "
                         "every credential they held"),
        "unpinned": (S, "commit a lockfile or pin versions"),
        "licences": (M, "clear the licence with legal, or replace the package"),
        "notebook_installs": (S, "declare the packages in the manifest"),
        "sources": (M, "move each package to a registry release, or confirm the registry is "
                       "the company's own"),
        "install_scripts": (S, "review each script and allow scripts only where needed"),
        "integrity": (S, "regenerate the lockfile with a current package manager"),
        "registry": (S, "remove or correct each name, or list it as internal"),
    },
    "hardcoded_infra": {
        "url": (M, "move the values into configuration per environment"),
        "host": (M, "move the values into configuration per environment"),
        "ip": (M, "move the values into configuration per environment"),
        "path": (M, "move the values into configuration per environment"),
        "email": (S, "move the addresses into configuration"),
    },
    "vendored_bulk": {
        "vendored_directories": (M, "restore dependencies from the manifest at build time"),
        "interpreter_caches": (S, "delete the caches and list them in .gitignore"),
        "binaries": (S, "move binaries to an artifact store or Git LFS"),
    },
    "generated_bulk": {
        "bulk_commits": (L, "review the largest unreviewed commits"),
    },
    "client_exposure": {
        "firebase_config": (S, "review the Security Rules and restrict the key"),
        "credentials_file": (S, "rotate the credentials and commit only an example file"),
        "policy_readable": (M, "scope the policy to the row's owner"),
        "policy_open": (M, "scope the policy to the row's owner"),
        "policy_without_check": (S, "add a with check expression"),
        "cors_any_origin": (S, "list the allowed origins"),
        "service_role_key": (M, "rotate the key and move privileged calls to the server"),
        "public_secret_var": (M, "rotate the value and read it only on the server"),
        "table_without_rls": (M, "enable row level security and write owner policies"),
        "rls_disabled": (M, "enable row level security and write owner policies"),
        "anon_key_open_tables": (L, "enable row level security with policies on every open "
                                    "table"),
        "unauthenticated_routes": (L, "confirm and add authentication across the handlers"),
        # Firebase Security Rules (UNVAR-281).
        "firestore_rules_open": (M, "write rules scoped to each document's owner"),
        "database_rules_open": (M, "write rules scoped to each path's owner"),
        "storage_rules_open": (M, "write rules scoped to each file's owner"),
        "firebase_rules_dated": (M, "replace the date with rules scoped to the owner"),
        "firebase_rules_public_path": (S, "confirm the path is public or require the owner"),
        "firebase_rules_signed_in": (S, "review who can sign in and scope the rule"),
        "firebase_rules_expired": (S, "remove the dated rule"),
    },
    "ai_usage": {
        "prompt_injection": (M, "keep user input out of the instructions and limit what the "
                                "answer can do"),
        "output_sink": (M, "parse the output into allowed actions instead of executing it"),
        "unbounded_calls": (S, "set a token limit and a timeout on each call"),
        "agent_tools": (M, "narrow each tool's permissions and confirm destructive actions"),
    },
    # Otherwise an inventory of field names that suggest sensitive data (UNVAR-100).
    "sensitive_data": {
        "notebook_outputs": (S, "clear the outputs and keep them out of commits"),
        # Data and model files committed with the code (UNVAR-231).
        "data_file_columns": (M, "remove the data from the repository and its history, and "
                                 "load it at run time"),
        "unsafe_model_files": (M, "move the model to a format that holds no code, or check it "
                                  "before loading"),
    },
    "end_of_life": {
        "past": (L, "move to a supported release, retest and update every place it is pinned"),
        "near": (L, "plan the move to a supported release before support ends"),
    },
    # n8n workflow exports, node by node (UNVAR-232).
    "n8n": {
        "webhook_no_auth": (S, "set the webhook's authentication to a credential"),
        "command_execution": (M, "replace the command, or pass only checked arguments"),
        "literal_secret": (S, "rotate the secret and move it into an n8n credential"),
        "external_http": (S, "list the service and the data it receives"),
        "agent_tools": (M, "narrow the agent's tools and confirm destructive actions"),
    },
    "hidden_text": {
        "rule_file": (S, "remove the characters and review what the file steered"),
        "bidi": (S, "remove the characters and add a CI check"),
        "tag": (S, "remove the characters and add a CI check"),
        "encoded_run": (M, "remove the payload and find how it got in"),
        "invisible": (S, "remove the characters"),
        "path_bidi": (S, "rename the files and add a CI check"),
        "path_zero_width": (S, "rename the files"),
        "reviewer_text": (S, "remove the text and review the code it covers by hand"),
        "mcp_unpinned": (S, "pin each server to an exact version"),
        # Agent setup files (UNVAR-230).
        "permissions_allow": (S, "narrow each allow rule to the exact commands needed"),
        "permissions_bypass": (S, "remove the mode from the shared settings"),
        "hook_command": (S, "review each command and keep only reviewed scripts"),
        "endpoint_override": (S, "remove the override or document the company endpoint"),
        "mcp_auto_approve": (S, "remove the approval so each server is approved by hand"),
    },
    "sast": {
        "rule": (M, "fix each flagged place and add a test that exercises it"),
        "suppression": (S, "review each suppression entry"),
    },
    "deployment_exposure": {
        "compose_database_port": (S, "drop the port mapping or bind it to localhost"),
        "compose_public_port": (S, "bind the port to localhost behind a proxy"),
        "compose_privileged": (M, "grant only the capabilities the service needs"),
        "compose_host_network": (M, "move the service to a bridge network"),
        "compose_docker_socket": (M, "remove the mount or put a socket proxy in front"),
        "compose_literal_password": (S, "rotate the credential and read it from a secret"),
        "compose_password_default": (S, "remove the fallback so a missing value stops the "
                                         "start"),
        "dockerfile_root_user": (S, "add an unprivileged user to the final stage"),
        "dockerfile_add_url": (S, "pin the download with a checksum"),
        "dockerfile_secret_literal": (S, "rotate the secret and pass it at run time"),
        "dockerfile_secret_build_arg": (M, "move the secret to a build secret mount"),
        "k8s_host_network": (M, "expose the pod through a Service instead"),
        "k8s_privileged": (M, "grant only the capabilities the container needs"),
        "k8s_no_limits": (S, "set memory and CPU limits per container"),
        "k8s_latest_image": (S, "pin each image to a version or digest"),
        "k8s_database_service": (S, "switch the Service to ClusterIP"),
        "k8s_public_service": (S, "switch the Service to ClusterIP behind an ingress"),
        "k8s_host_pid": (S, "remove hostPID from the pod spec"),
        "k8s_host_ipc": (S, "remove hostIPC from the pod spec"),
        "k8s_host_path": (M, "replace the host path with a volume the pod owns"),
        "k8s_added_capabilities": (M, "grant only the capabilities the container needs"),
        "k8s_secret_literal": (S, "rotate the credential and keep it out of the repository"),
        "tf_open_ingress": (M, "restrict the source ranges to known networks"),
        "tf_public_storage": (M, "make the storage private and serve files through signed "
                                 "URLs"),
        "gha_unpinned_action": (S, "pin each action to a full commit SHA"),
        "gha_untrusted_checkout": (M, "check out the base, or build pull requests in a "
                                      "pull_request workflow"),
        "gha_script_injection": (S, "pass the value through an environment variable"),
        "gha_token_permissions": (S, "declare least-privilege permissions per job"),
        "gha_secret_literal": (S, "rotate the credential and store it as an Actions secret"),
        "gitlab_unpinned_image": (S, "pin each image to a version or digest"),
        "gitlab_secret_literal": (S, "rotate the credential and store it as a CI/CD variable"),
        "gitlab_curl_pipe_shell": (S, "download, verify a checksum, then run"),
    },
    # What it takes to run the tool (UNVAR-253).
    "runtime": {
        "undocumented_env": (S, "list the variables in an env template"),
        "no_error_tracking": (S, "add an error-tracking SDK or configure logging"),
    },
}


def rule_effort(ctx: ScanContext, scanner: str, rule: str) -> dict[str, Any]:
    """The `effort` and `effort_note` fields for a finding of `scanner`'s `rule`, and its
    `cwe` when the rule has one (UNVAR-95; a finding without one dumps as it did before)."""
    band, why = EFFORT_RULES[scanner][rule]
    override = (ctx.options.get("effort") or {}).get(rule)
    if override:
        band = Effort(override)
        why = f"{why}; band set by scanners.{scanner}.effort.{rule}"
    fields: dict[str, Any] = {"effort": band,
                              "effort_note": f"{why} (scanner rule {scanner}.{rule})"}
    if cwe := rule_cwe(scanner, rule):
        fields["cwe"] = cwe
    return fields


def validate_effort_overrides(scanners: dict[str, dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """Check and normalise every `scanners.<name>.effort` mapping: a typo must fail the
    configuration, not a scanner. Rules are checked for built-in scanners only."""
    for name, options in scanners.items():
        overrides = options.get("effort") if isinstance(options, dict) else None
        if overrides is None:
            continue
        if not isinstance(overrides, dict):
            raise ValueError(f"scanners.{name}.effort must map rule names to bands")
        clean: dict[str, str] = {}
        for rule, band in overrides.items():
            known = EFFORT_RULES.get(name)
            if known is not None and rule not in known:
                raise ValueError(f"scanners.{name}.effort: unknown rule {rule!r}; rules: "
                                 + ", ".join(known))
            value = coerce_effort(band)
            if value not in {e.value for e in Effort}:
                raise ValueError(f"scanners.{name}.effort.{rule}: {band!r} is not a band "
                                 "(S, M, L, XL)")
            clean[str(rule)] = str(value)
        options["effort"] = clean
    return scanners
