"""CWE ids per built-in scanner rule (UNVAR-95).

Keys match `effort.EFFORT_RULES`. Every rule of a security, data_handling or dependency
scanner has ids here or a reason in `NO_CWE`; tests/test_cwe.py fails when a new rule has
neither. Rules of other scanners have none unless pinned here (hardcoded_infra's email). A
rule's ids reach its findings through `effort.rule_effort`. The ruling is in
docs/decisions.md.
"""

from __future__ import annotations

C798 = ("CWE-798",)  # hard-coded credentials
C829 = ("CWE-829",)  # inclusion of functionality from an untrusted control sphere
C250 = ("CWE-250",)  # execution with unnecessary privileges
C668 = ("CWE-668",)  # exposure of a resource to the wrong sphere
C494 = ("CWE-494",)  # download of code without an integrity check
C506 = ("CWE-506",)  # embedded malicious code

CWE_RULES: dict[str, dict[str, tuple[str, ...]]] = {
    "secrets": {"credential": C798, "credential_history": C798},
    "dependencies": {
        "advisories": ("CWE-1395",), "malicious": C506,
        "unpinned": C829, "sources": C829, "notebook_installs": C829, "install_scripts": C829,
        "registry": C829,
        "integrity": C494,
    },
    "end_of_life": {"past": ("CWE-1104",), "near": ("CWE-1104",)},
    "client_exposure": {
        "credentials_file": C798, "service_role_key": C798,
        "cors_any_origin": ("CWE-942",),
        "table_without_rls": ("CWE-862",), "rls_disabled": ("CWE-862",),
        "anon_key_open_tables": ("CWE-862",),
        "policy_readable": ("CWE-863",), "policy_open": ("CWE-863",),
        "policy_without_check": ("CWE-863",),
        "unauthenticated_routes": ("CWE-306",),
        "public_secret_var": ("CWE-200",), "firebase_config": ("CWE-200",),
        # Firebase Security Rules (UNVAR-281): no check of who asks, or one too weak.
        "firestore_rules_open": ("CWE-862",), "database_rules_open": ("CWE-862",),
        "storage_rules_open": ("CWE-862",), "firebase_rules_dated": ("CWE-862",),
        "firebase_rules_public_path": ("CWE-862",), "firebase_rules_expired": ("CWE-862",),
        "firebase_rules_signed_in": ("CWE-863",),
    },
    "ai_usage": {
        "prompt_injection": ("CWE-1427",),
        "output_sink": ("CWE-1426",),
        "agent_tools": C250,
    },
    "sensitive_data": {"notebook_outputs": ("CWE-212",), "data_file_columns": ("CWE-212",),
                       "unsafe_model_files": ("CWE-502",)},
    "hardcoded_infra": {"email": ("CWE-200",)},
    "deployment_exposure": {
        "compose_literal_password": C798, "dockerfile_secret_literal": C798,
        "k8s_secret_literal": C798, "gha_secret_literal": C798, "gitlab_secret_literal": C798,
        "compose_password_default": ("CWE-1392",),
        "compose_privileged": C250, "k8s_privileged": C250, "compose_docker_socket": C250,
        "dockerfile_root_user": C250, "k8s_added_capabilities": C250,
        "gha_token_permissions": C250,
        "compose_database_port": C668, "compose_public_port": C668,
        "compose_host_network": C668, "k8s_host_network": C668, "k8s_database_service": C668,
        "k8s_public_service": C668, "k8s_host_pid": C668, "k8s_host_ipc": C668,
        "k8s_host_path": C668,
        "k8s_no_limits": ("CWE-770",),
        "dockerfile_add_url": C494, "gitlab_curl_pipe_shell": C494,
        "gha_unpinned_action": C829, "gha_untrusted_checkout": C829,
        "k8s_latest_image": C829, "gitlab_unpinned_image": C829,
        "gha_script_injection": ("CWE-94",),
        "tf_open_ingress": ("CWE-284",),
        "tf_public_storage": ("CWE-732",),
        "dockerfile_secret_build_arg": ("CWE-538",),
    },
    "n8n": {  # UNVAR-232
        "webhook_no_auth": ("CWE-306",), "command_execution": ("CWE-78",),
        "literal_secret": C798, "agent_tools": C250,
    },
    "hidden_text": {
        "bidi": ("CWE-94",), "path_bidi": ("CWE-94",),
        "tag": C506, "invisible": C506, "rule_file": C506, "encoded_run": C506,
        "path_zero_width": ("CWE-1007",),
        "mcp_unpinned": C829,
        # Agent setup files (UNVAR-230).
        "permissions_allow": C250, "permissions_bypass": C250,
        "hook_command": C829, "mcp_auto_approve": C829,
        "endpoint_override": C668,
    },
}

# Rules of the weakness scanners that deliberately carry no CWE, with the reason.
NO_CWE: dict[tuple[str, str], str] = {
    ("secrets", "suppression"): "reports a suppression, not a weakness",
    ("sast", "suppression"): "reports a suppression, not a weakness",
    ("sast", "rule"): "CWE comes from each opengrep rule's metadata",
    ("dependencies", "licences"): "a licence obligation is a legal matter, not a weakness",
    ("ai_usage", "unbounded_calls"): "a missing cost and time limit on a model call; no CWE "
                                     "names it without overstating it",
    ("n8n", "external_http"): "lists where data goes; not a weakness by itself",
    ("runtime", "undocumented_env"): "missing documentation, not a weakness in the code",
    ("runtime", "no_error_tracking"): "CWE-778 names missing security logging; this is about "
                                      "failures nobody sees",
    ("hidden_text", "reviewer_text"): "text meant to sway a review; no CWE names it without "
                                      "overstating it",
    ("bus_factor", "unreviewed_history"): "a gap in how changes land, not a weakness in the "
                                          "code",
}


def rule_cwe(scanner: str, rule: str) -> list[str]:
    """The rule's CWE ids; empty for a rule with none."""
    return list(CWE_RULES.get(scanner, {}).get(rule, ()))
