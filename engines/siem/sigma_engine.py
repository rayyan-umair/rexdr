"""
rexdr - SIEM Correlation Engine
sigma_engine.py - Sigma rule loading, compilation and matching engine

Author  : Rayyan Umair
Date    : 2026-06-15
Updated : 2026-12-08 - Rewritten for REXDR v2. The v1 matcher evaluated a
          single `selection` block with three modifiers and ignored the
          rule's `condition`, so most community Sigma rules either never
          fired or fired on the wrong events. This version compiles every
          rule once into a small expression tree and implements the Sigma
          specification's detection logic: named search identifiers (maps
          are AND, lists of maps are OR), keyword lists, full boolean
          conditions with parentheses, `1 of` / `all of` with wildcards and
          `them`, value wildcards, null checks and the modifiers contains,
          startswith, endswith, all, re (with i/m/s flags), cidr, base64,
          base64offset, windash, exists, lt/lte/gt/gte and cased. Rules this
          engine cannot evaluate faithfully (aggregation pipes and Sigma
          correlation rules) are reported as unsupported with a reason
          instead of being half-applied.
Purpose : Loads Sigma YAML rules from the configured rules directory,
          matches incoming normalized events against the active rule set,
          and supports hot-reload on a configurable interval without a
          restart. Nothing outside this module touches Sigma rule files.
Contact : rayyanxumair@gmail.com
GitHub  : github.com/rayyan-umair/rexdr

"Context is the only defense."

--- Part of the REXDR platform. ---
"""

# -- Standard Library --------------------------------------------------------
import base64
import fnmatch
import hashlib
import ipaddress
import json
import logging
import re
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

# -- Third Party -------------------------------------------------------------
import yaml

# -- Internal ----------------------------------------------------------------
from rexdr_core.schemas import AlertSeverity

# ============================================================================

logger = logging.getLogger(__name__)

SIGMA_SEVERITY_MAP: dict[str, AlertSeverity] = {
    "informational": AlertSeverity.INFO,
    "low":           AlertSeverity.LOW,
    "medium":        AlertSeverity.MEDIUM,
    "high":          AlertSeverity.HIGH,
    "critical":      AlertSeverity.CRITICAL,
}

Predicate = Callable[[dict], bool]


class SigmaCompileError(ValueError):
    """Raised when a rule uses syntax this engine does not evaluate faithfully."""


# ============================================================================
# Value matching
# ============================================================================

def _wildcard_regex(pattern: str, cased: bool, any_before: bool = False, any_after: bool = False) -> re.Pattern:
    """
    Sigma wildcards: * and ? with backslash escapes; everything else literal.
    Position modifiers add their wildcard here, as regex, never by string
    concatenation - a value ending in a backslash (common in Windows paths)
    would otherwise turn the appended * into an escaped literal asterisk.
    """
    out, i = [], 0
    while i < len(pattern):
        ch = pattern[i]
        if ch == "\\" and i + 1 < len(pattern) and pattern[i + 1] in "*?\\":
            out.append(re.escape(pattern[i + 1]))
            i += 2
            continue
        out.append(".*" if ch == "*" else "." if ch == "?" else re.escape(ch))
        i += 1
    body = (".*" if any_before else "") + "".join(out) + (".*" if any_after else "")
    return re.compile("^" + body + "$", 0 if cased else re.IGNORECASE | re.DOTALL)


def _base64_offsets(value: str) -> list[str]:
    """The three base64 encodings of a value at byte offsets 0, 1 and 2 (Sigma base64offset)."""
    raw = value.encode()
    variants = []
    for offset in range(3):
        encoded = base64.b64encode(b"\x00" * offset + raw).decode()
        start = (0, 2, 3)[offset]
        end_trim = (0, -3, -2)[(len(raw) + offset) % 3]
        variants.append(encoded[start:len(encoded) + end_trim] if end_trim else encoded[start:])
    return variants


def _windash(value: str) -> list[str]:
    """Windows command-line dash variants: -, /, en dash, em dash, horizontal bar."""
    dashes = ["-", "/", "–", "—", "―"]
    if not any(d in value for d in ("-", "/")):
        return [value]
    return sorted({re.sub(r"(?<!\w)[-/]", d, value) for d in dashes})


def _to_number(value: Any) -> float | None:
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


@dataclass
class FieldTest:
    """One `field|modifiers: values` entry compiled to a predicate."""

    field: str
    predicate: Callable[[Any], bool]

    def __call__(self, event: dict) -> bool:
        return self.predicate(resolve_field(event, self.field))


def compile_field(key: str, values: Any) -> FieldTest:
    parts = key.split("|")
    name, modifiers = parts[0], [m.lower() for m in parts[1:]]
    values_list = values if isinstance(values, list) else [values]
    match_all = "all" in modifiers
    cased = "cased" in modifiers
    known = {"contains", "startswith", "endswith", "all", "re", "i", "m", "s", "cidr", "base64", "base64offset",
             "windash", "exists", "lt", "lte", "gt", "gte", "cased", "wide", "utf16le", "utf16be", "utf16"}
    unknown = [m for m in modifiers if m not in known]
    if unknown:
        raise SigmaCompileError(f"unsupported modifier(s): {', '.join(unknown)}")
    if any(m in modifiers for m in ("wide", "utf16le", "utf16be", "utf16")):
        raise SigmaCompileError("UTF-16 encoding modifiers need raw bytes; events here are decoded text")

    if "exists" in modifiers:
        wanted = bool(values_list[0]) if values_list else True
        return FieldTest(name, lambda actual: (actual is not None) == wanted)

    comparisons = {"lt": lambda a, b: a < b, "lte": lambda a, b: a <= b,
                   "gt": lambda a, b: a > b, "gte": lambda a, b: a >= b}
    for op, fn in comparisons.items():
        if op in modifiers:
            limits = [float(v) for v in values_list]

            def numeric(actual, _fn=fn, _limits=limits) -> bool:
                num = _to_number(actual)
                return num is not None and any(_fn(num, lim) for lim in _limits)
            return FieldTest(name, numeric)

    if "cidr" in modifiers:
        networks = [ipaddress.ip_network(str(v), strict=False) for v in values_list]

        def in_cidr(actual) -> bool:
            try:
                ip = ipaddress.ip_address(str(actual))
            except ValueError:
                return False
            return any(ip in net for net in networks)
        return FieldTest(name, in_cidr)

    if "re" in modifiers:
        flags = (re.IGNORECASE if "i" in modifiers else 0) | (re.MULTILINE if "m" in modifiers else 0) \
            | (re.DOTALL if "s" in modifiers else 0)
        patterns = [re.compile(str(v), flags) for v in values_list]

        def regex(actual) -> bool:
            if actual is None:
                return False
            results = [bool(p.search(str(actual))) for p in patterns]
            return all(results) if match_all else any(results)
        return FieldTest(name, regex)

    # Expand transformations into plain strings, then apply position modifiers.
    expanded: list[list[str]] = []
    for v in values_list:
        if v is None:
            expanded.append([None])  # type: ignore[list-item]
            continue
        text = str(v)
        variants = [text]
        if "windash" in modifiers:
            variants = [w for t in variants for w in _windash(t)]
        if "base64offset" in modifiers:
            variants = [b for t in variants for b in _base64_offsets(t)]
        elif "base64" in modifiers:
            variants = [base64.b64encode(t.encode()).decode() for t in variants]
        expanded.append(variants)

    position = "contains" if "contains" in modifiers else "startswith" if "startswith" in modifiers \
        else "endswith" if "endswith" in modifiers else "exact"
    if "base64" in modifiers or "base64offset" in modifiers:
        position = position if position != "exact" else ("contains" if "base64offset" in modifiers else "exact")

    def make_matcher(text: str | None) -> Callable[[Any], bool]:
        if text is None:
            return lambda actual: actual is None or actual == ""
        rx = _wildcard_regex(text, cased, any_before=position in ("contains", "endswith"),
                             any_after=position in ("contains", "startswith"))

        def matcher(actual) -> bool:
            if actual is None:
                return False
            if isinstance(actual, list):
                return any(rx.match(str(a)) for a in actual)
            if isinstance(actual, bool):
                actual = str(actual).lower()
            return bool(rx.match(str(actual)))
        return matcher

    groups = [[make_matcher(t) for t in variants] for variants in expanded]

    def value_test(actual) -> bool:
        results = [any(m(actual) for m in group) for group in groups]
        return all(results) if match_all else any(results)
    return FieldTest(name, value_test)


def resolve_field(event: dict, name: str) -> Any:
    """Field lookup: top level, then raw_data, then dotted paths, case-insensitively as a fallback."""
    if name in event:
        return event[name]
    raw = event.get("raw_data") or {}
    if isinstance(raw, dict) and name in raw:
        return raw[name]
    node: Any = event
    for part in name.split("."):
        if isinstance(node, dict) and part in node:
            node = node[part]
        else:
            node = None
            break
    if node is not None:
        return node
    lowered = name.lower()
    for source in (event, raw if isinstance(raw, dict) else {}):
        for k, v in source.items():
            if k.lower() == lowered:
                return v
    return None


def _all_values(event: dict) -> list[str]:
    out: list[str] = []

    def walk(node):
        if isinstance(node, dict):
            for v in node.values():
                walk(v)
        elif isinstance(node, list):
            for v in node:
                walk(v)
        elif node is not None:
            out.append(str(node))
    walk(event)
    return out


def compile_search(definition: Any) -> Predicate:
    """A search identifier: map (AND of fields), list of maps (OR), or list of keywords."""
    if isinstance(definition, dict):
        tests = [compile_field(k, v) for k, v in definition.items()]
        return lambda event: all(t(event) for t in tests)
    if isinstance(definition, list):
        if all(isinstance(item, dict) for item in definition):
            alternatives = [compile_search(item) for item in definition]
            return lambda event: any(a(event) for a in alternatives)
        keywords = [_wildcard_regex(str(k), False, True, True) for k in definition if not isinstance(k, dict)]
        return lambda event: any(rx.match(v) for v in _all_values(event) for rx in keywords)
    if isinstance(definition, str):
        rx = _wildcard_regex(definition, False, True, True)
        return lambda event: any(rx.match(v) for v in _all_values(event))
    raise SigmaCompileError(f"unsupported search definition type {type(definition).__name__}")


# ============================================================================
# Condition parsing
# ============================================================================

TOKEN_RX = re.compile(r"\s*(\(|\)|\band\b|\bor\b|\bnot\b|\b1 of\b|\ball of\b|[A-Za-z0-9_*]+)\s*", re.IGNORECASE)


class ConditionParser:
    """Recursive-descent parser: or_expr := and_expr ('or' and_expr)*; precedence not > and > or."""

    def __init__(self, condition: str, searches: dict[str, Predicate]) -> None:
        if "|" in condition:
            raise SigmaCompileError("aggregation pipes are deprecated in Sigma and not evaluated per event")
        self.tokens = [t.strip().lower() if t.strip().lower() in ("and", "or", "not", "(", ")", "1 of", "all of")
                       else t.strip() for t in TOKEN_RX.findall(condition) if t.strip()]
        if "".join(TOKEN_RX.findall(condition)).replace(" ", "") != condition.replace(" ", ""):
            raise SigmaCompileError(f"could not tokenise condition: {condition}")
        self.pos = 0
        self.searches = searches

    def parse(self) -> Predicate:
        expr = self._or()
        if self.pos != len(self.tokens):
            raise SigmaCompileError(f"unexpected token '{self.tokens[self.pos]}'")
        return expr

    def _peek(self) -> str | None:
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def _take(self) -> str:
        token = self._peek()
        if token is None:
            raise SigmaCompileError("condition ended unexpectedly")
        self.pos += 1
        return token

    def _or(self) -> Predicate:
        left = self._and()
        while self._peek() == "or":
            self._take()
            right = self._and()
            left = (lambda a, b: lambda e: a(e) or b(e))(left, right)
        return left

    def _and(self) -> Predicate:
        left = self._not()
        while self._peek() == "and":
            self._take()
            right = self._not()
            left = (lambda a, b: lambda e: a(e) and b(e))(left, right)
        return left

    def _not(self) -> Predicate:
        if self._peek() == "not":
            self._take()
            inner = self._not()
            return lambda e: not inner(e)
        return self._atom()

    def _atom(self) -> Predicate:
        token = self._take()
        if token == "(":
            expr = self._or()
            if self._take() != ")":
                raise SigmaCompileError("missing closing parenthesis")
            return expr
        if token in ("1 of", "all of"):
            target = self._take()
            names = list(self.searches) if target == "them" else \
                [n for n in self.searches if fnmatch.fnmatchcase(n, target)]
            if target == "them":
                names = [n for n in names if not n.startswith("_")]
            if not names:
                raise SigmaCompileError(f"'{token} {target}' matches no search identifier")
            preds = [self.searches[n] for n in names]
            if token == "1 of":
                return lambda e: any(p(e) for p in preds)
            return lambda e: all(p(e) for p in preds)
        if token not in self.searches:
            raise SigmaCompileError(f"condition references undefined search '{token}'")
        return self.searches[token]


# ============================================================================
# Rules and engine
# ============================================================================

@dataclass
class SigmaRule:
    """A loaded and compiled Sigma rule ready for matching."""

    rule_id: str
    title: str
    severity: AlertSeverity
    detection: dict
    logsource: dict
    path: str = ""
    tags: list[str] = field(default_factory=list)
    status: str = "experimental"
    predicate: Predicate | None = None
    referenced_fields: list[str] = field(default_factory=list)

    @classmethod
    def compile(cls, data: dict, path: str = "") -> "SigmaRule":
        detection = data.get("detection") or {}
        condition = detection.get("condition")
        if not condition:
            raise SigmaCompileError("rule has no detection condition")
        if isinstance(condition, list):
            condition = " or ".join(f"({c})" for c in condition)
        searches = {name: compile_search(body) for name, body in detection.items()
                    if name not in ("condition", "timeframe")}
        predicate = ConditionParser(str(condition), searches).parse()
        fields = sorted({k.split("|")[0] for body in detection.values() if isinstance(body, dict) for k in body}
                        | {k.split("|")[0] for body in detection.values() if isinstance(body, list)
                           for item in body if isinstance(item, dict) for k in item})
        return cls(
            rule_id=str(data.get("id") or uuid.uuid4()),
            title=str(data.get("title") or Path(path).stem),
            severity=SIGMA_SEVERITY_MAP.get(str(data.get("level", "medium")).lower(), AlertSeverity.MEDIUM),
            detection=detection, logsource=data.get("logsource") or {}, path=path,
            tags=list(data.get("tags") or []), status=str(data.get("status", "experimental")),
            predicate=predicate, referenced_fields=fields,
        )

    @property
    def fingerprint(self) -> str:
        """
        SHA-256 over what decides whether the rule fires: its detection block,
        logsource and level. The validation service compares fingerprints to
        re-test a rule whenever its logic is edited, not only when it is added
        or removed.
        """
        body = json.dumps({"detection": self.detection, "logsource": self.logsource,
                           "severity": self.severity.value}, sort_keys=True, default=str)
        return hashlib.sha256(body.encode("utf-8")).hexdigest()

    def matches(self, event: dict) -> dict | None:
        """Return the referenced fields and their values when the rule fires, else None."""
        try:
            if self.predicate and self.predicate(event):
                return {f: resolve_field(event, f) for f in self.referenced_fields
                        if resolve_field(event, f) is not None}
        except Exception as e:  # a single malformed event must never stop matching
            logger.debug("Rule evaluation error - rule=%s error=%s", self.rule_id, str(e))
        return None

    @property
    def techniques(self) -> list[str]:
        return [t.split(".", 1)[1].upper() for t in self.tags if t.lower().startswith("attack.t")]


class SigmaEngine:
    """Loads and manages Sigma rules. Matches normalized events against the active rule set. Supports hot-reload."""

    def __init__(self, rules_path: Path | None = None, hot_reload_seconds: int | None = None) -> None:
        if rules_path is None or hot_reload_seconds is None:
            from siem.config import settings  # imported lazily so the engine is testable on its own
            rules_path = rules_path or settings.sigma_rules_path
            hot_reload_seconds = hot_reload_seconds or settings.sigma_hot_reload_seconds
        self.rules_path = Path(rules_path)
        self.hot_reload_seconds = hot_reload_seconds
        self.rules: list[SigmaRule] = []
        self.unsupported: list[dict] = []
        self.last_loaded: datetime | None = None
        self.load_rules()

    def load_rules(self) -> None:
        """
        Load and compile every Sigma YAML file under the rules directory.
        Multi-document files contribute their first document, consistent
        with yaml.safe_load(). Rules that cannot be evaluated faithfully
        are listed in self.unsupported with the reason.
        """
        if not self.rules_path.exists():
            logger.warning("Sigma rules directory not found - path=%s", self.rules_path)
            self.rules, self.unsupported = [], []
            return
        loaded, unsupported = [], []
        files = sorted(list(self.rules_path.rglob("*.yml")) + list(self.rules_path.rglob("*.yaml")))
        for path in files:
            if path.name.endswith(".tests.yml") or "/tests/" in path.as_posix():
                continue
            try:
                with open(path, "r", encoding="utf-8") as f:
                    data = next(yaml.safe_load_all(f), None)
                if not isinstance(data, dict):
                    continue
                if "correlation" in data:
                    raise SigmaCompileError("Sigma correlation rules are evaluated by the chain builder, not per event")
                loaded.append(SigmaRule.compile(data, str(path)))
            except (SigmaCompileError, re.error, ValueError, yaml.YAMLError) as e:
                unsupported.append({"path": str(path), "reason": str(e)})
        self.rules, self.unsupported = loaded, unsupported
        self.last_loaded = datetime.now(timezone.utc)
        logger.info("Sigma rules loaded - compiled=%d unsupported=%d", len(loaded), len(unsupported))

    def maybe_reload(self) -> None:
        """Reload rules once hot_reload_seconds has elapsed since the last load."""
        if self.last_loaded is None:
            self.load_rules()
            return
        if (datetime.now(timezone.utc) - self.last_loaded).total_seconds() >= self.hot_reload_seconds:
            self.load_rules()

    def match_event(self, event: dict) -> list[dict]:
        """Match a normalized event against all loaded rules. Returns one match dict per rule that fired."""
        matches = []
        for rule in self.rules:
            matched_fields = rule.matches(event)
            if matched_fields is not None:
                matches.append({
                    "match_id":        str(uuid.uuid4()),
                    "rule_id":         rule.rule_id,
                    "rule_title":      rule.title,
                    "source_engine":   event.get("engine_id"),
                    "source_event_id": event.get("event_id"),
                    "severity":        rule.severity.value,
                    "entity_id":       (event.get("source_ip") or event.get("username")
                                        or event.get("destination_host") or "unknown"),
                    "timestamp":       event.get("timestamp", datetime.now(timezone.utc)),
                    "matched_fields":  matched_fields,
                    "techniques":      rule.techniques,
                })
        return matches

    def rule_count(self) -> int:
        """Return the number of currently loaded rules."""
        return len(self.rules)
