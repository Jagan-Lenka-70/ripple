"""Rule catalogue: one entry per rule family.

Each entry fixes the CWE, the OWASP Top 10:2025 category, an indicative
compliance mapping, the CVSS 3.1 impact defaults used by contextual scoring,
the rule's prior confidence, and the remediation guidance. Context decides the
final severity; the catalogue only supplies defaults.
"""

from __future__ import annotations

from dataclasses import dataclass

CODE_CONTROLS = ["PCI-DSS-4.0 6.2.4", "NIST-SSDF PW.7"]
CONFIG_CONTROLS = ["PCI-DSS-4.0 2.2", "NIST-SSDF PO.5"]
SUPPLY_CONTROLS = ["PCI-DSS-4.0 6.3.2", "NIST-SSDF PW.4"]
LOG_CONTROLS = ["PCI-DSS-4.0 10.2", "NIST-SSDF PW.7"]


@dataclass(frozen=True)
class RuleMeta:
    family: str
    vuln_type: str
    cwe: str | None
    owasp_2025: str | None
    prior: float  # rule prior confidence
    # CVSS 3.1 defaults: AC, UI, C, I, A, and the AV/PR used when no route context exists
    ac: str
    ui: str
    c: str
    i: str
    a: str
    default_av: str
    default_pr: str
    remediation: str
    standard_topic: str
    compliance: tuple[str, ...] = tuple(CODE_CONTROLS)


CATALOG: dict[str, RuleMeta] = {
    "sqli": RuleMeta("sqli", "SQL Injection", "CWE-89", "A05:2025 Injection", 0.6, "L", "N", "H", "H", "N", "N", "L",
                     "Bind every value with a named parameter (e.g. text('... = :id').bindparams(...) or the ORM). "
                     "Select identifiers and ORDER BY columns from a fixed allow-list.", "input_binding"),
    "cmdi": RuleMeta("cmdi", "OS Command Injection", "CWE-78", "A05:2025 Injection", 0.6, "L", "N", "H", "H", "H", "N", "L",
                     "Pass an argument list to subprocess.run without shell=True and allow-list the command.", "input_binding"),
    "code_injection": RuleMeta("code_injection", "Code Injection", "CWE-95", "A05:2025 Injection", 0.6, "L", "N", "H", "H", "H", "N", "L",
                               "Remove eval/exec on runtime data; use a parser such as ast.literal_eval or json.", "input_binding"),
    "deserialization": RuleMeta("deserialization", "Insecure Deserialization", "CWE-502", "A08:2025 Software or Data Integrity Failures", 0.5,
                                "L", "N", "H", "H", "H", "N", "L", "Use json or yaml.safe_load; never unpickle untrusted data.", "input_binding"),
    "xss": RuleMeta("xss", "Cross-Site Scripting", "CWE-79", "A05:2025 Injection", 0.55, "L", "R", "L", "L", "N", "N", "L",
                    "Let the template engine escape the value; never wrap request data in mark_safe()/Markup().", "input_binding"),
    "path_traversal": RuleMeta("path_traversal", "Path Traversal", "CWE-22", "A01:2025 Broken Access Control", 0.55, "L", "N", "H", "N", "N", "N", "L",
                               "Resolve the candidate path and reject it unless it stays under the configured root "
                               "(Path.resolve() + relative_to/is_relative_to).", "file_paths"),
    "ssrf": RuleMeta("ssrf", "Server-Side Request Forgery / unrestricted outbound destination", "CWE-918", "A01:2025 Broken Access Control", 0.5,
                     "L", "N", "L", "L", "N", "N", "L", "Apply an approved-destination (host allow-list) policy before any outbound call.", "outbound"),
    "sensitive_logging": RuleMeta("sensitive_logging", "Sensitive Data in Logs", "CWE-532", "A09:2025 Security Logging and Alerting Failures", 0.6,
                                  "L", "N", "H", "N", "N", "L", "L",
                                  "Log a small allow-list of operational fields; never credentials, session values or whole header sets.",
                                  "logging", tuple(LOG_CONTROLS)),
    "error_echo": RuleMeta("error_echo", "Rejected Input Echoed to Logs and Clients", "CWE-532", "A09:2025 Security Logging and Alerting Failures", 0.5,
                           "L", "N", "L", "N", "N", "L", "L",
                           "Log and return validation error locations and types only; drop the rejected 'input' values.",
                           "errors", tuple(LOG_CONTROLS)),
    "hardcoded_secret": RuleMeta("hardcoded_secret", "Hard-coded Credential", "CWE-798", "A07:2025 Authentication Failures", 0.6,
                                 "L", "N", "H", "N", "N", "L", "L",
                                 "Load the credential from managed configuration (environment / secret manager) and rotate it.",
                                 "credentials"),
    "missing_auth": RuleMeta("missing_auth", "Missing Authentication for Business Route", "CWE-306", "A07:2025 Authentication Failures", 0.6,
                             "L", "N", "H", "N", "N", "N", "N",
                             "Add the same authentication dependency the sibling routes use, and a test that an anonymous call gets 401.",
                             "authentication"),
    "missing_authz": RuleMeta("missing_authz", "Missing Authorization (access check skipped)", "CWE-862", "A01:2025 Broken Access Control", 0.4,
                              "L", "N", "H", "L", "N", "N", "L",
                              "Reuse the policy helper the adjacent handlers call, before the record is fetched, and add a regression "
                              "test in which a caller from another tenant is refused.",
                              "authorization"),
    "probe_exposure": RuleMeta("probe_exposure", "Unauthenticated Operational Probe", "CWE-306", "A02:2025 Security Misconfiguration", 0.4,
                               "H", "N", "L", "N", "N", "N", "N",  # AC:H: exposure needs the gateway to route the probe publicly
                               "Confirm the gateway owns probe exposure; otherwise restrict the probe to the internal network.",
                               "probes", tuple(CONFIG_CONTROLS)),
    "weak_hash": RuleMeta("weak_hash", "Weak Hash Algorithm", "CWE-328", "A04:2025 Cryptographic Failures", 0.5, "H", "N", "L", "L", "N", "N", "L",
                          "Use SHA-256+ for integrity and a password KDF (bcrypt/argon2/scrypt) for passwords.", "crypto"),
    "tls_verify_off": RuleMeta("tls_verify_off", "TLS Certificate Verification Disabled", "CWE-295", "A04:2025 Cryptographic Failures", 0.6,
                               "H", "N", "H", "H", "N", "N", "N", "Remove verify=False; trust the corporate CA bundle instead.", "crypto"),
    "signature_check_off": RuleMeta("signature_check_off", "Token Signature Verification Disabled", "CWE-347", "A04:2025 Cryptographic Failures", 0.6,
                                    "L", "N", "H", "H", "N", "N", "N",
                                    "Verify the token's signature with the expected key and algorithm; never decode with verification off.", "crypto"),
    "debug_enabled": RuleMeta("debug_enabled", "Debug Mode Enabled", "CWE-489", "A02:2025 Security Misconfiguration", 0.5, "L", "N", "L", "N", "N", "N", "N",
                              "Drive debug from configuration and default it to off.", "config", tuple(CONFIG_CONTROLS)),
    "iac_wildcard_policy": RuleMeta("iac_wildcard_policy", "Over-permissive Access Policy (wildcard)", "CWE-732", "A02:2025 Security Misconfiguration", 0.6,
                                    "H", "N", "L", "L", "N", "L", "H",
                                    "Replace '*' actions/resources with the specific actions and resources the workload needs.",
                                    "least_privilege", tuple(CONFIG_CONTROLS)),
    "iac_open_ingress": RuleMeta("iac_open_ingress", "Ingress Open to the Internet", "CWE-284", "A02:2025 Security Misconfiguration", 0.6,
                                 "L", "N", "L", "L", "L", "N", "N", "Restrict the CIDR to the gateway / corporate ranges.", "least_privilege", tuple(CONFIG_CONTROLS)),
    "container_root": RuleMeta("container_root", "Container Runs as Root", "CWE-250", "A02:2025 Security Misconfiguration", 0.6,
                               "H", "N", "L", "L", "L", "L", "H", "Add a non-root USER to the image.", "least_privilege", tuple(CONFIG_CONTROLS)),
    "container_no_healthcheck": RuleMeta("container_no_healthcheck", "Container Without HEALTHCHECK", None, "A02:2025 Security Misconfiguration", 0.4,
                                         "H", "N", "N", "N", "L", "L", "H", "Add a HEALTHCHECK so the orchestrator can detect a failed process.",
                                         "probes", tuple(CONFIG_CONTROLS)),
    "container_build_break": RuleMeta("container_build_break", "Build Observation: COPY Source Missing", None, None, 0.9,
                                      "H", "N", "N", "N", "N", "L", "H", "Commit the copied path or remove the COPY line.", "build", tuple(CONFIG_CONTROLS)),
    "compose_all_interfaces": RuleMeta("compose_all_interfaces", "Port Published on All Interfaces", "CWE-1327", "A02:2025 Security Misconfiguration", 0.5,
                                       "H", "N", "L", "N", "N", "A", "N", "Bind to 127.0.0.1 (\"127.0.0.1:8080:8080\") or leave publishing to the gateway.",
                                       "least_privilege", tuple(CONFIG_CONTROLS)),
    "vulnerable_dependency": RuleMeta("vulnerable_dependency", "Dependency With Published Advisory", "CWE-1395", "A03:2025 Software Supply Chain Failures", 0.7,
                                      "L", "N", "L", "L", "L", "N", "N", "Upgrade to the first fixed version and regenerate the lock file.",
                                      "dependencies", tuple(SUPPLY_CONTROLS)),
    "dependency_not_installed": RuleMeta("dependency_not_installed", "Package Named but Not Installed", None, "A03:2025 Software Supply Chain Failures", 0.8,
                                         "H", "N", "N", "N", "N", "L", "H", "No change: the package is not in the resolved environment inventory.",
                                         "dependencies", tuple(SUPPLY_CONTROLS)),
    "external": RuleMeta("external", "External Scanner Result", None, None, 0.4, "L", "N", "L", "L", "N", "N", "L",
                         "Review the scanner's guidance for this rule.", "general"),
}

BANDIT_FAMILY = {
    "B608": "sqli", "B602": "cmdi", "B605": "cmdi", "B604": "cmdi", "B307": "code_injection", "B102": "code_injection",
    "B301": "deserialization", "B506": "deserialization", "B105": "hardcoded_secret", "B106": "hardcoded_secret",
    "B107": "hardcoded_secret", "B303": "weak_hash", "B324": "weak_hash", "B501": "tls_verify_off", "B201": "debug_enabled",
}

CWE_FAMILY = {
    "CWE-89": "sqli", "CWE-78": "cmdi", "CWE-95": "code_injection", "CWE-94": "code_injection", "CWE-502": "deserialization",
    "CWE-22": "path_traversal", "CWE-918": "ssrf", "CWE-532": "sensitive_logging", "CWE-798": "hardcoded_secret",
    "CWE-259": "hardcoded_secret", "CWE-306": "missing_auth", "CWE-862": "missing_authz", "CWE-639": "missing_authz", "CWE-327": "weak_hash", "CWE-328": "weak_hash",
    "CWE-295": "tls_verify_off", "CWE-347": "signature_check_off", "CWE-489": "debug_enabled", "CWE-732": "iac_wildcard_policy",
}

# What a caller gains. "{who}" is filled from the finding's reachability (see impact_for).
IMPACT: dict[str, str] = {
    "sqli": "{who} could read or change rows the statement was never meant to touch.",
    "cmdi": "{who} could run operating-system commands as the service account.",
    "code_injection": "{who} could run code inside the service process.",
    "deserialization": "{who} could run code in the service by sending crafted serialised data.",
    "xss": "{who} could run script in another user's browser session on this site.",
    "path_traversal": "{who} could read files outside the storage root.",
    "ssrf": "{who} could make the service call a destination they choose, including internal addresses.",
    "sensitive_logging": "Credentials or session values reach the logs, where anyone with log access can reuse them.",
    "error_echo": "Rejected input, which can include a secret a caller mistyped, is copied to logs and responses.",
    "hardcoded_secret": "Anyone who can read the source or the image holds a working credential, and it cannot be rotated without a release.",
    "missing_auth": "An anonymous caller could use this business operation and see the data it returns.",
    "missing_authz": "{who} could read or change a record that belongs to someone else by sending its identifier.",
    "probe_exposure": "If the gateway routes this probe publicly, an anonymous caller learns service and dependency state.",
    "weak_hash": "Values protected by this hash can be forged or recovered with modest effort.",
    "tls_verify_off": "A party on the network path could read or alter this connection without detection.",
    "signature_check_off": "{who} could present a token they wrote themselves and be treated as any user.",
    "debug_enabled": "Debug output can disclose stack traces and settings to callers.",
    "iac_wildcard_policy": "A compromised workload could act on every resource the wildcard covers.",
    "iac_open_ingress": "The service is reachable from any internet address, not only from the gateway.",
    "container_root": "A flaw in the service gives the attacker root inside the container.",
    "container_no_healthcheck": "The orchestrator cannot tell that the process has failed.",
    "container_build_break": "The image cannot be built as written.",
    "compose_all_interfaces": "The port is reachable from every network the host is attached to.",
    "vulnerable_dependency": "The deployed image keeps a component with a published advisory until the version changes.",
    "dependency_not_installed": "None: the package is named but is not in the resolved environment.",
    "external": "See the reporting tool's description of this rule.",
}

# The outcome that shows the fix worked (the organisers' report checklist asks for an outcome-oriented step).
VERIFY: dict[str, str] = {
    "sqli": "A request carrying a quote or an OR clause in this value returns the same result as a harmless value, and the statement holds only bound parameters.",
    "cmdi": "Input containing shell metacharacters is passed as one literal argument and no extra command runs.",
    "code_injection": "Input containing an expression is treated as data and is not evaluated.",
    "deserialization": "A crafted serialised payload is rejected and no object is built from it.",
    "xss": "A value containing <script> is shown as text, not executed.",
    "path_traversal": "A name containing ../ is rejected, and nothing outside the storage root is read.",
    "ssrf": "A destination outside the approved list is refused before any connection is made.",
    "sensitive_logging": "A request with an Authorization header produces a log entry without the header value.",
    "error_echo": "A rejected request's response and log entry name the field and the error type, not the submitted value.",
    "hardcoded_secret": "The value is absent from the source and the image, the service starts from managed configuration, and the old value is rotated.",
    "missing_auth": "An anonymous request to the route receives 401.",
    "missing_authz": "A test with two tenants: a signed-in caller asking for the other tenant's record receives 403 from this route.",
    "probe_exposure": "The probe does not answer from outside the internal network, or the gateway owner confirms it is not routed.",
    "weak_hash": "The code path uses SHA-256 or stronger (a password KDF for passwords), and stored values are migrated.",
    "tls_verify_off": "A connection to a host with an untrusted certificate fails.",
    "signature_check_off": "A token whose payload or signature was altered is rejected.",
    "debug_enabled": "With default configuration the service starts with debug off.",
    "iac_wildcard_policy": "The policy lists specific actions and resources, and the workload's tests still pass.",
    "iac_open_ingress": "A connection from outside the allowed ranges is refused.",
    "container_root": "The running container reports a non-root user id.",
    "container_no_healthcheck": "The orchestrator reports the container healthy, and restarts it when the process stops.",
    "container_build_break": "The image builds from a clean checkout.",
    "compose_all_interfaces": "The port answers on 127.0.0.1 only.",
    "vulnerable_dependency": "The rebuilt image's inventory shows the fixed version and the test suite passes.",
    "dependency_not_installed": "The resolved environment inventory does not list the package.",
    "external": "The reporting tool no longer reports the result.",
}


def impact_for(family: str, reachable: bool | None, authenticated: bool | None) -> str:
    who = ("An unauthenticated caller" if reachable and authenticated is False
           else "An authenticated caller" if reachable else "A caller who reaches this code")
    return IMPACT.get(family, IMPACT["external"]).format(who=who)
