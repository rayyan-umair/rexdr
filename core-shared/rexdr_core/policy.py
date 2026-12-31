"""
rexdr - Shared Core Library
policy.py - Route-level authorization policy

Author  : Rayyan Umair
Date    : 2026-12-08
Updated : 2026-12-31 - Moved here from the gateway, so the detection engines
          judge a session by the same rules (ServiceAuthMiddleware).
Updated : 2026-12-14 - Hosted organisations reach only the services that
          separate organisations' data (tenant_may_reach).
Updated : 2026-12-14 - The policy judges the path the way nginx routes it
          (normalise_path). Before, it judged the raw request line, so a
          path like /api/gateway/auth/../../dns/... was judged as a sign-in
          route and delivered to another service.
Updated : 2026-12-13 - /api/setup/ is administrator-only.
Purpose : Decides, for every request nginx forwards, whether the caller's
          role may use that method on that path. The detection engines
          apply it again themselves, because three of them listen on the
          server's own network, past nginx. Services that have their own role checks
          (assurance, vault, response) apply them again: defence in depth.
          Rules are evaluated top to bottom; the first matching rule wins,
          and anything unmatched is denied.
Contact : rayyanxumair@gmail.com
GitHub  : github.com/rayyan-umair/rexdr

"Deny by default. Allow by name."

--- Part of the REXDR v2 platform. ---
"""

# -- Standard Library --------------------------------------------------------
import re
from dataclasses import dataclass
from urllib.parse import unquote

# -- Internal ----------------------------------------------------------------
from rexdr_core.security import DEFAULT_TENANT, Role

# ============================================================================

READ = {"GET", "HEAD", "OPTIONS"}
ALL = READ | {"POST", "PUT", "PATCH", "DELETE"}

A, R, AN, G, AU, V = Role.ADMIN, Role.RESPONDER, Role.ANALYST, Role.GRC, Role.AUDITOR, Role.VIEWER
EVERYONE = {A, R, AN, G, AU, V}
STAFF = {A, R, AN, G, V}          # everyone except external auditors


@dataclass(frozen=True)
class Rule:
    pattern: str
    methods: frozenset
    roles: frozenset

    def matches(self, method: str, path: str) -> bool:
        return method in self.methods and re.match(self.pattern, path) is not None


def rule(pattern: str, methods: set[str], roles: set[Role]) -> Rule:
    return Rule(pattern, frozenset(methods), frozenset(roles))


# Order matters: specific rules before general ones.
POLICY: list[Rule] = [
    # -- Gateway: own account is always reachable; administration is admin-only
    rule(r"^/api/gateway/auth/", ALL, EVERYONE),
    rule(r"^/api/gateway/(users|tenants|auditors|audit-log)", ALL, {A}),
    rule(r"^/api/gateway/fleet", READ, STAFF),
    rule(r"^/api/gateway/", READ, EVERYONE),

    # -- Evidence vault: everyone reads; checkpoints by GRC/responders
    rule(r"^/api/vault/checkpoints$", {"POST"}, {A, G, R}),
    rule(r"^/api/vault/", READ | {"POST"}, EVERYONE),

    # -- Assurance: auditors read; GRC writes
    rule(r"^/api/assurance/attestations/[^/]+/submit", {"POST"}, {A, G, R, AN}),
    rule(r"^/api/assurance/", READ, EVERYONE),
    rule(r"^/api/assurance/reports/", {"POST"}, {A, G, AU}),
    rule(r"^/api/assurance/", ALL, {A, G}),

    # -- Response: responders approve; analysts request and work cases
    rule(r"^/api/response/approvals/[^/]+/(approve|reject)$", {"POST"}, {A, R}),
    rule(r"^/api/response/actions/[^/]+/rollback$", {"POST"}, {A, R}),
    rule(r"^/api/response/", READ, STAFF),
    rule(r"^/api/response/", ALL, {A, R, AN}),

    # -- Validation runner: lab emulation is a responder/admin decision
    rule(r"^/api/validation/runs$", {"POST"}, {A, R}),
    rule(r"^/api/validation/", READ, STAFF | {AU}),

    # -- AI gateway: read-only assistance for staff and auditors (simulator)
    rule(r"^/api/ai/", ALL, {A, R, AN, G, AU}),

    # -- Setup wizard: administrators only (the service also requires the provider organisation)
    rule(r"^/api/setup/", ALL, {A}),

    # -- Integrations: configuration is admin-only
    rule(r"^/api/integrations/", READ, {A, G}),
    rule(r"^/api/integrations/", ALL, {A}),

    # -- Threat intel and cloud sources
    rule(r"^/api/(intel|cloud-sources)/", READ, STAFF),
    rule(r"^/api/(intel|cloud-sources)/", ALL, {A, R, AN}),

    # -- v1 detection engines: staff read; analysts triage (PATCH detections)
    rule(r"^/api/(windows-event|network-flow|dns|identity|asset-discovery|vulnerability)/detections/",
         {"PATCH"}, {A, R, AN}),
    rule(r"^/api/identity/lockdown/", ALL, set()),   # only the response engine, internally
    rule(r"^/api/siem/(rules/reload|replay)", {"POST"}, {A, AN}),
    rule(r"^/api/siem/ai/", ALL, {A, R, AN}),
    rule(r"^/api/(windows-event|network-flow|siem|dns|identity|asset-discovery|vulnerability)/", READ, STAFF),

    # -- WebSockets (GET upgrade)
    rule(r"^/ws-api/", READ, STAFF),
]


def normalise_path(path: str) -> str | None:
    """
    The path as nginx routes it: query dropped, percent-escapes decoded,
    repeated slashes merged, "." and ".." segments resolved. The policy
    always judges this form, so a path cannot be judged as one route and
    delivered to another (/api/gateway/auth/../../dns/... is /api/dns/...).
    None for a path that climbs above the root.
    """
    path = unquote(path.split("?", 1)[0])
    if not path.startswith("/"):
        return None
    out: list[str] = []
    for segment in path.split("/")[1:]:
        if segment in ("", "."):
            continue
        if segment == "..":
            if not out:
                return None
            out.pop()
            continue
        out.append(segment)
    trailing = "/" if path.endswith("/") and out else ""
    return "/" + "/".join(out) + trailing


# Hosted organisations (any tenant but the provider's) see only the services
# that keep each organisation's data apart. Detection, response, intel and
# the AI assistant hold the provider's own operations data, in one space.
HOSTED_ALLOWED = re.compile(
    r"^/api/(gateway|vault|assurance|integrations)/|^/api/ai/(status|auditor-simulator)$")


def tenant_may_reach(tenant_id: str, path: str) -> bool:
    """True when this organisation's users may reach the (normalised) path at all."""
    return tenant_id == DEFAULT_TENANT or HOSTED_ALLOWED.match(path) is not None


def authorize(role: Role, method: str, path: str) -> bool:
    """True when the first rule matching (method, path) admits the role."""
    path = normalise_path(path)
    if path is None:
        return False
    for r in POLICY:
        if r.matches(method.upper(), path):
            return role in r.roles
    return False
