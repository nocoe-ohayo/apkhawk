from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

SEVERITIES = ("info", "low", "medium", "high", "critical")
SEVERITY_RANK = {name: i for i, name in enumerate(SEVERITIES)}
SEVERITY_SCORE = {"critical": 25, "high": 15, "medium": 8, "low": 3, "info": 0}


@dataclass
class ElementNode:
    """A tiny XML tree node, shared by the plain-XML and binary-AXML parsers."""

    name: str
    attrs: dict[str, Any] = field(default_factory=dict)
    children: list["ElementNode"] = field(default_factory=list)
    text: str = ""

    def find_all(self, name: str) -> list["ElementNode"]:
        return [c for c in self.children if c.name == name]

    def first(self, name: str) -> "ElementNode | None":
        for child in self.children:
            if child.name == name:
                return child
        return None

    def walk(self):
        # Iterative: AXML depth cap is 512, recursive yield-from
        # would spend a stack frame per level for no reason.
        stack = [self]
        while stack:
            node = stack.pop()
            yield node
            stack.extend(reversed(node.children))


@dataclass
class Finding:
    rule_id: str
    severity: str
    title: str
    detail: str
    evidence: str = ""
    remediation: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Component:
    kind: str  # activity / activity-alias / service / receiver / provider
    name: str
    attrs: dict[str, Any] = field(default_factory=dict)
    actions: list[str] = field(default_factory=list)
    categories: list[str] = field(default_factory=list)
    has_intent_filter: bool = False
    # <data android:scheme=...> values from intent-filters; a LAUNCHER
    # activity that also answers deep links is not just a launcher.
    data_schemes: list[str] = field(default_factory=list)
    # Per-filter view: {actions, categories, schemes, hosts,
    # auto_verify}. The flat lists above mix filters together, and
    # deep-link checks need to know which VIEW/BROWSABLE/scheme/host
    # actually shared one <intent-filter> (and whether THAT filter
    # had autoVerify), not just that each appeared somewhere.
    intent_filters: list[dict[str, Any]] = field(default_factory=list)
    # android:name of every <property> child (e.g. the specialUse
    # foreground-service subtype declaration AH035 looks for).
    properties: list[str] = field(default_factory=list)
    # Provider children (AH129): <grant-uri-permission> path rules
    # and <path-permission> per-path guards, attrs verbatim. The
    # provider-level exported/permission view can't see either —
    # a signature-guarded provider with a weak path-permission is
    # guarded everywhere except the one path that matters.
    grant_uri_paths: list[dict[str, Any]] = field(default_factory=list)
    path_permissions: list[dict[str, Any]] = field(default_factory=list)

    @property
    def exported_attr(self) -> bool | None:
        return as_bool(self.attrs.get("exported"))

    @property
    def permission(self) -> str:
        return str(self.attrs.get("permission") or "")


@dataclass
class Manifest:
    package: str = ""
    version_code: str = ""
    version_name: str = ""
    # <manifest android:sharedUserId> + its phase-out cap (AH008).
    # Root attrs, not application attrs, so they need their own home.
    shared_user_id: str = ""
    shared_user_max_sdk: int | None = None
    # <manifest android:installLocation> raw value (AH157):
    # "preferExternal" in plain XML, enum int 1 in AXML.
    install_location: Any = None
    min_sdk: int | None = None
    target_sdk: int | None = None
    max_sdk: int | None = None
    application: dict[str, Any] = field(default_factory=dict)
    permissions: list[str] = field(default_factory=list)
    permission_details: list[dict[str, Any]] = field(default_factory=list)
    defined_permissions: list[dict[str, Any]] = field(default_factory=list)
    features: list[str] = field(default_factory=list)
    components: list[Component] = field(default_factory=list)
    # android:name of every <meta-data> (application + component level);
    # SDK fingerprints key off these names.
    meta_data: list[str] = field(default_factory=list)
    # name + string value of every <meta-data> that carries one.
    # Kept out of to_dict(): values can be credentials, and reports
    # must only ever show them redacted (see scanner AH050-AH055).
    meta_data_entries: list[dict[str, str]] = field(default_factory=list)
    # Every distinct networkSecurityConfig reference across
    # <application> copies; the merged application dict can only
    # hold one, and the second copy's config is still a config.
    network_security_configs: list[str] = field(default_factory=list)
    # (kind, reference) for fullBackupContent / dataExtractionRules
    # across <application> copies, same reason as above: the merged
    # dict holds one value, the other copy's rules file still exists
    # and still gets parsed by the scanner (AH076/AH079).
    backup_rule_refs: list[tuple[str, str]] = field(default_factory=list)
    # <profileable> children of <application> (AH121) and root
    # <instrumentation> elements (AH122): neither is a component,
    # so both used to fall out of the parse entirely.
    profileable_entries: list[dict[str, Any]] = field(default_factory=list)
    instrumentations: list[dict[str, Any]] = field(default_factory=list)
    # android:resource refs from FILE_PROVIDER_PATHS meta-data
    # (AH120); the paths file itself is opened by the scanner.
    file_provider_refs: list[str] = field(default_factory=list)
    # <permission-tree> root elements (AH166): a declared tree
    # lets the app add permissions dynamically under that prefix.
    permission_trees: list[dict[str, Any]] = field(default_factory=list)
    # <queries><intent> signatures (AH190): actions/categories/
    # schemes/hosts per intent. <package>/<provider> queries name
    # one target and stay quiet, so only intents are kept.
    queries_intents: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "package": self.package,
            "version_code": self.version_code,
            "version_name": self.version_name,
            "min_sdk": self.min_sdk,
            "target_sdk": self.target_sdk,
            "max_sdk": self.max_sdk,
            "application": {k: str(v) for k, v in self.application.items()},
            "permissions": list(self.permissions),
            "defined_permissions": self.defined_permissions,
            "features": list(self.features),
            "components": [
                {
                    "kind": c.kind,
                    "name": c.name,
                    "exported": c.exported_attr,
                    "permission": c.permission,
                    "actions": c.actions,
                    "has_intent_filter": c.has_intent_filter,
                }
                for c in self.components
            ],
        }


@dataclass
class ScanResult:
    target: str
    manifest: Manifest
    findings: list[Finding] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)
    # Display filter only (--min-severity). Score, counts and --fail-on
    # always use the full findings list, otherwise hiding low findings
    # would inflate the score and let CI pass on hidden highs.
    display_floor: str = "info"
    # Populated only with --sdks (cn-sdk-atlas fingerprints).
    sdks: list[dict[str, Any]] = field(default_factory=list)
    sdk_source: str = ""
    # Populated only with --endpoints: URL/host/IP inventory extracted
    # from dex/assets/config strings. Inventory, not findings — it
    # never affects the score or --fail-on. Credential-shaped parts
    # of URLs (userinfo passwords, sensitive query values, bot/webhook
    # tokens in the path) are redacted before they land here.
    endpoints: list[dict[str, Any]] = field(default_factory=list)
    endpoints_truncated: bool = False
    endpoints_requested: bool = False
    # Findings suppressed by a baseline file. They are removed from
    # `findings` (so score / --fail-on reflect only new stuff) but kept
    # here so reports can say how many were waved through.
    suppressed: list[Finding] = field(default_factory=list)
    # --only-rule/--exclude-rule: findings removed before score /
    # --fail-on / baseline, kept as a count so reports can say
    # the filter was on. Unlike display_floor this one really
    # does change the score -- that is the point of asking for
    # a subset gate, and the report must not hide it.
    rule_only: list[str] = field(default_factory=list)
    rule_exclude: list[str] = field(default_factory=list)
    rule_filtered_out: int = 0

    @property
    def visible_findings(self) -> list[Finding]:
        floor = SEVERITY_RANK[self.display_floor]
        return [f for f in self.findings if SEVERITY_RANK[f.severity] >= floor]

    @property
    def hidden_count(self) -> int:
        return len(self.findings) - len(self.visible_findings)

    @property
    def score(self) -> int:
        return max(0, 100 - sum(SEVERITY_SCORE[f.severity] for f in self.findings))

    @property
    def grade(self) -> str:
        s = self.score
        return "A" if s >= 90 else "B" if s >= 75 else "C" if s >= 60 else "D" if s >= 40 else "F"

    def counts(self) -> dict[str, int]:
        out = {name: 0 for name in SEVERITIES}
        for f in self.findings:
            out[f.severity] += 1
        return out

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool": "apkhawk",
            "target": self.target,
            "score": self.score,
            "grade": self.grade,
            "summary": self.counts(),
            "manifest": self.manifest.to_dict(),
            "metadata": self.metadata,
            "findings": [f.to_dict() for f in self.visible_findings],
            "hidden_findings": self.hidden_count,
            "baseline_suppressed": len(self.suppressed),
            "rule_filter": (
                {"only": list(self.rule_only),
                 "exclude": list(self.rule_exclude),
                 "filtered_out": self.rule_filtered_out}
                if self.rule_only or self.rule_exclude else None),
            "sdks": list(self.sdks),
            "sdk_source": self.sdk_source,
            "endpoints": list(self.endpoints),
            "endpoints_truncated": self.endpoints_truncated,
        }


def as_bool(value: Any) -> bool | None:
    if value is None:
        return None
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    text = str(value).strip().lower()
    if text in ("true", "1", "yes"):
        return True
    if text in ("false", "0", "no"):
        return False
    return None


def as_int(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    try:
        return int(str(value).strip(), 0)
    except (ValueError, TypeError):
        return None
