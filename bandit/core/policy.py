#
# Copyright 2026 Bandit contributors
#
# SPDX-License-Identifier: Apache-2.0
"""Team severity policies for Bandit rules.

Bandit plugins ship with their own severity ratings (``LOW`` / ``MEDIUM`` /
``HIGH``), which do not always match the severity a team wants to enforce in
its delivery gate.  A :class:`SeverityPolicy` declares an explicit mapping
from Bandit rule IDs (``B101``, ``B602``, ...) -- or rule/test names -- to
the policy severity that should drive the gate.

The mapping is fail-closed: whenever a scanned rule produces an issue that
has no explicit mapping, :class:`MissingSeverityMapping` is raised.  Bandit
never silently falls back to the plugin's built-in severity for a policy
run.  Policy files also support a custom baseline mapping, and
:func:`build_impact_report` / :func:`diff_mappings` power the mapping-change
impact preview.
"""
from __future__ import annotations

import ast
import inspect
import json
import logging
import os
import re
import sys
from dataclasses import dataclass
from dataclasses import field
from typing import Any
from typing import Sequence

import yaml

from bandit.core import constants
from bandit.core import extension_loader

LOG = logging.getLogger(__name__)

#: Severity levels a policy may assign to an individual rule.
POLICY_LEVELS: tuple[str, ...] = ("LOW", "MEDIUM", "HIGH")

#: Accepted gate thresholds.  ``ALL`` (and ``UNDEFINED``) means every mapped
#: finding is at or above the threshold, mirroring ``bandit --severity-level
#: all``.
GATE_LEVELS: tuple[str, ...] = ("ALL", "LOW", "MEDIUM", "HIGH")

_GATE_TO_RANK = {
    "ALL": constants.RANKING.index("UNDEFINED"),
    "UNDEFINED": constants.RANKING.index("UNDEFINED"),
    "LOW": constants.RANKING.index("LOW"),
    "MEDIUM": constants.RANKING.index("MEDIUM"),
    "HIGH": constants.RANKING.index("HIGH"),
}

_RULE_ID_RE = re.compile(r"^[Bb](\d+)$")


class PolicyError(Exception):
    """Base class for severity policy configuration problems."""


class InvalidPolicyError(PolicyError):
    """Raised when a policy file or inline policy is malformed."""


class MissingSeverityMapping(PolicyError):
    """Raised when a finding comes from a rule without a policy mapping.

    The error carries the missing rule IDs together with representative
    locations so callers can report exactly which mappings must be added.
    """

    def __init__(
        self,
        policy: SeverityPolicy,
        missing: dict[str, list[Any]],
    ):
        self.policy = policy
        self.missing = missing
        label = policy.name or policy.source or "<inline policy>"
        lines = [
            f"Severity policy '{label}' is missing a mapping for "
            f"{len(missing)} rule(s) that produced findings. A missing "
            f"mapping is an error; Bandit will not use the plugin default "
            f"severity. Add the following rule(s) to the policy mapping:"
        ]
        for rule_id in sorted(missing):
            occurrences = missing[rule_id]
            name = rule_display_name(rule_id)
            locations = _format_locations(occurrences)
            lines.append(f"  - {rule_id} ({name}): {locations}")
        super().__init__("\n".join(lines))


def normalize_level(value: Any, *, what: str = "severity") -> str:
    """Normalize a user-supplied severity to a Bandit ranking name.

    :raises InvalidPolicyError: if the value is not one of the accepted
        severity levels.
    """
    if not isinstance(value, str) or not value.strip():
        raise InvalidPolicyError(
            f"Invalid {what} {value!r}: expected one of "
            f"{', '.join(POLICY_LEVELS)} (case-insensitive)."
        )
    level = value.strip().upper().replace("-", "_")
    if level not in constants.RANKING_VALUES or level == "UNDEFINED":
        raise InvalidPolicyError(
            f"Invalid {what} {value!r}: expected one of "
            f"{', '.join(POLICY_LEVELS)} (case-insensitive)."
        )
    return level


def normalize_gate_level(value: Any) -> str:
    """Normalize a gate threshold to a ``constants.RANKING`` name."""
    if value is None:
        return "LOW"
    if not isinstance(value, str) or not value.strip():
        raise InvalidPolicyError(
            f"Invalid gate severity {value!r}: expected one of "
            f"{', '.join(GATE_LEVELS)} (case-insensitive)."
        )
    level = value.strip().upper().replace("-", "_")
    if level == "UNDEFINED":
        return "UNDEFINED"
    if level == "ALL":
        return "UNDEFINED"
    if level not in POLICY_LEVELS:
        raise InvalidPolicyError(
            f"Invalid gate severity {value!r}: expected one of "
            f"{', '.join(GATE_LEVELS)} (case-insensitive)."
        )
    return level


def gate_rank(gate_severity: str) -> int:
    """Return the :data:`constants.RANKING` index of a gate threshold."""
    normalized = normalize_gate_level(gate_severity)
    return constants.RANKING.index(normalized)


def severity_meets_gate(severity: str, gate_severity: str) -> bool:
    """Whether an issue severity reaches (or exceeds) the gate threshold."""
    return constants.RANKING.index(severity) >= gate_rank(gate_severity)


def rule_display_name(rule_id: str, extman=None) -> str:
    """Return the human-readable plugin/blacklist name for a rule ID."""
    manager = extman or extension_loader.MANAGER
    plugin = manager.plugins_by_id.get(rule_id)
    if plugin is not None:
        return plugin.name
    blacklist = manager.blacklist_by_id.get(rule_id)
    if blacklist is not None:
        return blacklist.get("name", rule_id)
    if rule_id in manager.builtin:
        return "blacklist"
    return "unknown rule"


def canonicalize_rule_key(key: Any, extman=None) -> str:
    """Resolve a mapping key to a canonical Bandit rule ID.

    Keys may be rule IDs (``B602``), plugin test names
    (``subprocess_popen_with_shell_equals_true``) or blacklist names
    (``import_subprocess``).  Unknown keys are rejected instead of being
    silently ignored.
    """
    if not isinstance(key, str) or not key.strip():
        raise InvalidPolicyError(
            f"Rule mapping key must be a non-empty string, got {key!r}."
        )
    raw = key.strip()
    manager = extman or extension_loader.MANAGER

    id_candidate = raw.upper() if _RULE_ID_RE.match(raw) else raw
    if manager.check_id(id_candidate):
        return id_candidate

    resolved = manager.get_test_id(raw)
    if resolved:
        return resolved

    raise InvalidPolicyError(
        f"Unknown rule {raw!r} in severity mapping: use a Bandit rule ID "
        f"such as 'B602' or a registered test name such as "
        f"'subprocess_popen_with_shell_equals_true'."
    )


def _format_locations(occurrences: Sequence[Any], limit: int = 3) -> str:
    locations: list[str] = []
    for item in occurrences[:limit]:
        filename = getattr(item, "fname", None) or getattr(
            item, "filename", "?"
        )
        lineno = getattr(item, "lineno", None)
        locations.append(f"{filename}:{lineno}")
    if len(occurrences) > limit:
        locations.append(f"+{len(occurrences) - limit} more")
    return ", ".join(locations) or "unknown location"


@dataclass
class SeverityPolicy:
    """An explicit rule-ID -> policy-severity mapping and gate threshold."""

    name: str = ""
    source: str | None = None
    gate_severity: str = "LOW"
    mapping: dict[str, str] = field(default_factory=dict)
    description: str = ""

    def mapped_severity(self, rule_id: str) -> str | None:
        """Return the mapped severity, or ``None`` when the rule is absent."""
        return self.mapping.get(rule_id)

    def blocks(self, severity: str) -> bool:
        """Whether the given (policy) severity crosses this policy's gate."""
        return severity_meets_gate(severity, self.gate_severity)

    def coverage(self, rule_ids: Sequence[str]) -> tuple[list[str], list[str]]:
        """Split rule IDs into ``(mapped, missing)`` lists."""
        mapped = [rule_id for rule_id in rule_ids if rule_id in self.mapping]
        missing = [
            rule_id for rule_id in rule_ids if rule_id not in self.mapping
        ]
        return mapped, missing

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "gate_severity": self.gate_severity,
            "description": self.description,
            "mapping": dict(sorted(self.mapping.items())),
        }


def _coerce_mapping_value(value: Any, key: str) -> str:
    if isinstance(value, str):
        return normalize_level(value, what=f"severity for rule {key}")
    if isinstance(value, dict):
        for field_name in ("severity", "level"):
            if field_name in value:
                return normalize_level(
                    value[field_name],
                    what=f"severity for rule {key}",
                )
    raise InvalidPolicyError(
        f"Invalid mapping entry for rule {key!r}: {value!r}. Expected a "
        f"severity string ('LOW', 'MEDIUM' or 'HIGH') or a mapping with a "
        f"'severity' key."
    )


def policy_from_dict(
    data: Any,
    *,
    source: str | None = None,
) -> SeverityPolicy:
    """Build a :class:`SeverityPolicy` from a parsed YAML/JSON dictionary.

    Accepted shapes are a flat policy document
    (``name``/``gate_severity``/``mapping``) or a document nested under a
    ``policy`` key.  ``severity_map`` and ``rules`` are accepted as aliases
    for ``mapping``.
    """
    if not isinstance(data, dict):
        raise InvalidPolicyError(
            f"Policy document{(' from ' + source) if source else ''} must "
            f"be a YAML/JSON mapping, got {type(data).__name__}."
        )

    document = data
    nested = data.get("policy")
    if isinstance(nested, dict):
        document = nested

    raw_mapping = (
        document.get("mapping")
        or document.get("severity_map")
        or document.get("severity_mapping")
        or document.get("rules")
    )
    if raw_mapping is None:
        # Tolerate a bare rule->severity mapping document, e.g.
        # ``{"B101": "LOW", "B602": "HIGH"}`` or a top-level
        # ``severity_map`` config value that is itself the mapping.
        try:
            raw_mapping = {
                key: value
                for key, value in document.items()
                if key
                not in (
                    "name",
                    "description",
                    "gate_severity",
                    "gate",
                    "fail_on",
                    "policy",
                )
            }
            if not raw_mapping:
                raise InvalidPolicyError("empty")
            for raw_key in raw_mapping:
                canonicalize_rule_key(raw_key)
        except InvalidPolicyError:
            raise InvalidPolicyError(
                "Policy document is missing a 'mapping' section listing "
                "rule IDs and their policy severity levels."
            ) from None
    if not isinstance(raw_mapping, dict):
        raise InvalidPolicyError(
            "Policy 'mapping' must be a mapping of rule ID to severity, "
            f"got {type(raw_mapping).__name__}."
        )

    mapping: dict[str, str] = {}
    for raw_key, raw_value in raw_mapping.items():
        rule_id = canonicalize_rule_key(raw_key)
        level = _coerce_mapping_value(raw_value, rule_id)
        if rule_id in mapping and mapping[rule_id] != level:
            raise InvalidPolicyError(
                f"Rule {rule_id} is mapped to both {mapping[rule_id]} and "
                f"{level} (via key {raw_key!r}); remove the duplicate."
            )
        mapping[rule_id] = level

    gate = normalize_gate_level(
        document.get(
            "gate_severity",
            document.get("gate", document.get("fail_on", "LOW")),
        )
    )

    name = document.get("name") or document.get("policy_name") or ""
    if name is not None and not isinstance(name, str):
        raise InvalidPolicyError("Policy 'name' must be a string.")
    description = document.get("description") or ""
    if not isinstance(description, str):
        raise InvalidPolicyError("Policy 'description' must be a string.")

    return SeverityPolicy(
        name=name or "",
        source=source,
        gate_severity=gate,
        mapping=mapping,
        description=description,
    )


def _parse_policy_bytes(content: bytes, path: str) -> dict[str, Any]:
    suffix = os.path.splitext(path)[1].lower()
    if suffix == ".json":
        try:
            return json.loads(content.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise InvalidPolicyError(
                f"Error parsing JSON policy {path}: {exc}"
            )
    if suffix == ".toml":
        try:
            if sys.version_info >= (3, 11):
                import tomllib
            else:  # pragma: no cover
                import tomli as tomllib  # type: ignore
        except ImportError as exc:  # pragma: no cover
            raise InvalidPolicyError(
                "TOML policy support requires Python 3.11+ or the 'tomli' "
                "package."
            ) from exc
        try:
            parsed = tomllib.loads(content.decode("utf-8"))
        except Exception as exc:  # tomllib.TOMLDecodeError
            raise InvalidPolicyError(
                f"Error parsing TOML policy {path}: {exc}"
            )
        if isinstance(parsed.get("policy"), dict):
            return parsed["policy"]
        return parsed

    try:
        parsed = yaml.safe_load(content)
    except yaml.YAMLError as exc:
        raise InvalidPolicyError(f"Error parsing YAML policy {path}: {exc}")
    if parsed is None:
        raise InvalidPolicyError(f"Policy file {path} is empty.")
    return parsed


def load_policy_file(path: os.PathLike | str) -> SeverityPolicy:
    """Load and validate a policy mapping from a YAML/JSON/TOML file."""
    policy_path = os.fspath(path)
    try:
        with open(policy_path, "rb") as handle:
            content = handle.read()
    except OSError as exc:
        raise InvalidPolicyError(
            "Could not read severity policy file "
            f"{policy_path}: {exc.strerror or exc}"
        ) from exc
    data = _parse_policy_bytes(content, policy_path)
    return policy_from_dict(data, source=policy_path)


def resolve_policy_path(path: str, base_dir: str | None = None) -> str:
    """Resolve a policy path, relative to ``base_dir`` when not absolute."""
    if os.path.isabs(path) or base_dir is None:
        return path
    return os.path.normpath(os.path.join(base_dir, path))


def policy_from_bandit_config(config: Any) -> SeverityPolicy | None:
    """Extract a :class:`SeverityPolicy` from a loaded Bandit config.

    Supports an inline ``severity_policy`` mapping (or the ``severity_map``
    / ``policy`` aliases) and a ``severity_policy_file`` reference.  Returns
    ``None`` when no policy is configured, preserving the legacy behaviour.
    """
    raw_config = getattr(config, "config", config)
    if not isinstance(raw_config, dict):
        return None
    config_file = getattr(config, "config_file", None)
    base_dir = (
        os.path.dirname(os.path.abspath(config_file)) if config_file else None
    )

    file_ref = raw_config.get("severity_policy_file") or raw_config.get(
        "policy_file"
    )
    if file_ref:
        policy_path = resolve_policy_path(str(file_ref), base_dir)
        return load_policy_file(policy_path)

    inline = (
        raw_config.get("severity_policy")
        or raw_config.get("severity_map")
        or raw_config.get("severity_mapping")
        or raw_config.get("policy")
    )
    if inline:
        source = config_file or "<bandit-config>"
        return policy_from_dict(inline, source=source)

    return None


def find_missing_mappings(
    policy: SeverityPolicy, results: Sequence[Any]
) -> dict[str, list[Any]]:
    """Group results by rule ID for every rule absent from the mapping."""
    missing: dict[str, list[Any]] = {}
    for result in results:
        if result.test_id not in policy.mapping:
            missing.setdefault(result.test_id, []).append(result)
    return missing


def apply_policy_to_results(
    policy: SeverityPolicy, results: list[Any]
) -> list[Any]:
    """Overwrite each result's severity with its mapped policy severity.

    All missing mappings are reported in a single
    :class:`MissingSeverityMapping` before any result is modified, so a
    failed policy run never produces partially remapped output.
    """
    missing = find_missing_mappings(policy, results)
    if missing:
        raise MissingSeverityMapping(policy, missing)

    for result in results:
        result.severity = policy.mapping[result.test_id]
    return results


@dataclass
class MappingChange:
    """A single rule's mapping difference between two policies."""

    rule_id: str
    rule_name: str
    old_severity: str | None
    new_severity: str | None

    @property
    def kind(self) -> str:
        if self.old_severity is None:
            return "added"
        if self.new_severity is None:
            return "removed"
        if self.old_severity == self.new_severity:
            return "unchanged"
        return "changed"

    def as_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "rule_name": self.rule_name,
            "old_severity": self.old_severity,
            "new_severity": self.new_severity,
            "change": self.kind,
        }


def diff_mappings(
    old_policy: SeverityPolicy, new_policy: SeverityPolicy
) -> list[MappingChange]:
    """Compare two policy mappings keyed by canonical rule ID."""
    rule_ids = sorted(set(old_policy.mapping) | set(new_policy.mapping))
    return [
        MappingChange(
            rule_id=rule_id,
            rule_name=rule_display_name(rule_id),
            old_severity=old_policy.mapping.get(rule_id),
            new_severity=new_policy.mapping.get(rule_id),
        )
        for rule_id in rule_ids
    ]


@dataclass
class FindingImpact:
    """Gate impact of a mapping change for one concrete finding."""

    test_id: str
    rule_name: str
    filename: str
    lineno: int
    text: str
    old_severity: str | None
    new_severity: str | None
    old_blocks: bool
    new_blocks: bool

    def as_dict(self) -> dict[str, Any]:
        return {
            "test_id": self.test_id,
            "rule_name": self.rule_name,
            "filename": self.filename,
            "line_number": self.lineno,
            "issue_text": self.text,
            "old_severity": self.old_severity,
            "new_severity": self.new_severity,
            "old_blocks": self.old_blocks,
            "new_blocks": self.new_blocks,
        }


@dataclass
class ImpactReport:
    """Result of evaluating a mapping change against a scanned result set."""

    candidate: SeverityPolicy
    baseline: SeverityPolicy | None
    changes: list[MappingChange]
    findings: list[FindingImpact]
    missing_candidate: dict[str, list[str]] = field(default_factory=dict)
    missing_baseline: dict[str, list[str]] = field(default_factory=dict)

    @property
    def baseline_blocked_count(self) -> int:
        return sum(1 for finding in self.findings if finding.old_blocks)

    @property
    def candidate_blocked_count(self) -> int:
        return sum(1 for finding in self.findings if finding.new_blocks)

    @property
    def has_missing_mappings(self) -> bool:
        return bool(self.missing_candidate or self.missing_baseline)

    def as_dict(self) -> dict[str, Any]:
        return {
            "baseline_policy": (
                self.baseline.name
                if self.baseline
                else "built-in plugin severities"
            ),
            "candidate_policy": self.candidate.name or self.candidate.source,
            "baseline_gate_severity": (
                self.baseline.gate_severity if self.baseline else None
            ),
            "candidate_gate_severity": self.candidate.gate_severity,
            "mapping_changes": [change.as_dict() for change in self.changes],
            "findings": [finding.as_dict() for finding in self.findings],
            "baseline_blocked_count": self.baseline_blocked_count,
            "candidate_blocked_count": self.candidate_blocked_count,
            "missing_candidate_mappings": self.missing_candidate,
            "missing_baseline_mappings": self.missing_baseline,
        }

    def render_text(self) -> str:
        return render_impact_text(self)


def build_impact_report(
    results: Sequence[Any],
    candidate: SeverityPolicy,
    baseline: SeverityPolicy | None = None,
) -> ImpactReport:
    """Evaluate how applying ``candidate`` changes gate outcomes.

    When ``baseline`` is a policy, the old side uses its mapping and gate.
    When ``baseline`` is ``None``, the old side uses each finding's native
    plugin severity and the candidate gate threshold.
    """
    changes = diff_mappings(baseline, candidate) if baseline else []
    findings: list[FindingImpact] = []
    missing_candidate: dict[str, list[str]] = {}
    missing_baseline: dict[str, list[str]] = {}

    ordered = sorted(
        results,
        key=lambda item: (
            getattr(item, "fname", "") or "",
            getattr(item, "lineno", 0) or 0,
            getattr(item, "test_id", ""),
        ),
    )

    for result in ordered:
        rule_id = result.test_id
        location = (
            f"{getattr(result, 'fname', '?')}:"
            f"{getattr(result, 'lineno', '?')}"
        )

        new_severity = candidate.mapping.get(rule_id)
        if new_severity is None:
            missing_candidate.setdefault(rule_id, []).append(location)
            new_blocks = False
        else:
            new_blocks = candidate.blocks(new_severity)

        if baseline is not None:
            old_severity = baseline.mapping.get(rule_id)
            if old_severity is None:
                missing_baseline.setdefault(rule_id, []).append(location)
                old_blocks = False
            else:
                old_blocks = baseline.blocks(old_severity)
        else:
            old_severity = result.severity
            old_blocks = severity_meets_gate(
                old_severity, candidate.gate_severity
            )

        findings.append(
            FindingImpact(
                test_id=rule_id,
                rule_name=rule_display_name(rule_id),
                filename=getattr(result, "fname", ""),
                lineno=getattr(result, "lineno", 0) or 0,
                text=getattr(result, "text", ""),
                old_severity=old_severity,
                new_severity=new_severity,
                old_blocks=old_blocks,
                new_blocks=new_blocks,
            )
        )

    return ImpactReport(
        candidate=candidate,
        baseline=baseline,
        changes=changes,
        findings=findings,
        missing_candidate=missing_candidate,
        missing_baseline=missing_baseline,
    )


def _transition_label(finding: FindingImpact) -> str:
    if finding.old_blocks and not finding.new_blocks:
        return "UNBLOCKED"
    if not finding.old_blocks and finding.new_blocks:
        return "NEWLY BLOCKING"
    if finding.new_blocks:
        return "blocked (both)"
    return "not blocking"


def render_impact_text(report: ImpactReport) -> str:
    """Render a human-readable impact preview report."""
    candidate_label = (
        report.candidate.name or report.candidate.source or "<policy>"
    )
    baseline_label = (
        report.baseline.name or report.baseline.source
        if report.baseline is not None
        else "built-in plugin severity"
    )
    lines: list[str] = []
    lines.append("Bandit severity-policy impact preview")
    lines.append("=" * 42)
    lines.append(f"Baseline mapping : {baseline_label}")
    lines.append(
        f"Baseline gate    : {report.baseline.gate_severity}"
        if report.baseline is not None
        else f"Baseline ratings : plugin defaults "
        f"(gate {report.candidate.gate_severity})"
    )
    lines.append(f"Candidate mapping: {candidate_label}")
    lines.append(f"Candidate gate   : {report.candidate.gate_severity}")
    lines.append("")

    if report.changes:
        changed = [c for c in report.changes if c.kind != "unchanged"]
        lines.append(
            f"Mapping changes ({len(changed)} changed of "
            f"{len(report.changes)} rules):"
        )
        if not changed:
            lines.append("  (no mapping values changed)")
        for change in changed:
            old = change.old_severity or "-"
            new = change.new_severity or "-"
            lines.append(
                f"  {change.rule_id:<6} {change.rule_name:<45} "
                f"{old:<7} -> {new:<7} [{change.kind}]"
            )
        lines.append("")

    lines.append(f"Findings ({len(report.findings)}):")
    if not report.findings:
        lines.append("  (no findings in the scanned targets)")
    for finding in report.findings:
        old = finding.old_severity or "MISSING"
        new = finding.new_severity or "MISSING"
        location = f"{finding.filename}:{finding.lineno}"
        lines.append(
            f"  [{_transition_label(finding):<15}] {finding.test_id} "
            f"{location}  {old} -> {new}"
        )
        if finding.text:
            lines.append(f"      {finding.text[:100]}")
    lines.append("")

    lines.append(
        f"Gate outcome: baseline {report.baseline_blocked_count} "
        f"blocking finding(s) -> candidate "
        f"{report.candidate_blocked_count} blocking finding(s)"
    )
    newly = sum(
        1 for f in report.findings if not f.old_blocks and f.new_blocks
    )
    unblocked = sum(
        1 for f in report.findings if f.old_blocks and not f.new_blocks
    )
    lines.append(
        f"Net effect: {newly} newly blocking, {unblocked} no longer blocking."
    )

    if report.has_missing_mappings:
        lines.append("")
        lines.append(
            "ERROR: mapping coverage gaps (missing mapping is fatal):"
        )
        for rule_id, locations in sorted(report.missing_candidate.items()):
            lines.append(
                f"  candidate missing {rule_id} "
                f"({rule_display_name(rule_id)}): {', '.join(locations[:5])}"
            )
        for rule_id, locations in sorted(report.missing_baseline.items()):
            lines.append(
                f"  baseline missing {rule_id} "
                f"({rule_display_name(rule_id)}): {', '.join(locations[:5])}"
            )
    return "\n".join(lines)


def catalog_default_severities(extman=None) -> dict[str, str]:
    """Best-effort built-in severity for every registered rule ID.

    Used by ``bandit-policy snapshot`` to seed a complete custom baseline so
    teams never start with missing mappings.  Blacklist levels come from the
    blacklist data; plugin severities are extracted deterministically from
    the plugin source AST (including severity literals in helper functions
    the test calls).  Dynamically rated rules get their highest built-in
    rating as a conservative seed; teams are expected to adjust the file.
    """
    manager = extman or extension_loader.MANAGER
    catalog: dict[str, str] = {}

    for rule_id, check in manager.blacklist_by_id.items():
        catalog[rule_id] = normalize_level(
            check.get("level", "MEDIUM"), what=f"blacklist level for {rule_id}"
        )

    for rule_id, extension in manager.plugins_by_id.items():
        plugin = extension.plugin
        catalog[rule_id] = _plugin_default_severity(plugin)

    catalog.setdefault("B001", "MEDIUM")
    return dict(sorted(catalog.items()))


def _severity_literals_in_node(node: ast.AST) -> list[str]:
    """Collect LOW/MEDIUM/HIGH literals passed as a ``severity=`` keyword."""
    levels: list[str] = []
    for child in ast.walk(node):
        if not isinstance(child, ast.keyword) or child.arg != "severity":
            continue
        value = child.value
        if isinstance(value, ast.Attribute) and value.attr in POLICY_LEVELS:
            levels.append(value.attr)
        elif isinstance(value, ast.Constant) and isinstance(value.value, str):
            upper = value.value.strip().upper()
            if upper in POLICY_LEVELS:
                levels.append(upper)
    return levels


def _plugin_default_severity(plugin: Any) -> str:
    """Deterministic best-effort built-in severity for one plugin."""
    try:
        source_file = inspect.getsourcefile(plugin)
        if not source_file:
            return "MEDIUM"
        with open(source_file, encoding="utf-8") as handle:
            tree = ast.parse(handle.read())
    except (OSError, SyntaxError, TypeError):
        return "MEDIUM"

    functions: dict[str, ast.FunctionDef] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef):
            functions[node.name] = node

    test_node = functions.get(plugin.__name__)
    collected: list[str] = []
    if test_node is not None:
        collected.extend(_severity_literals_in_node(test_node))
        called_names = set()
        for call in ast.walk(test_node):
            if isinstance(call, ast.Call):
                func = call.func
                if isinstance(func, ast.Name):
                    called_names.add(func.id)
                elif isinstance(func, ast.Attribute):
                    called_names.add(func.attr)
        for name in sorted(called_names):
            helper = functions.get(name)
            if helper is not None and helper is not test_node:
                collected.extend(_severity_literals_in_node(helper))

    if not collected:
        return "MEDIUM"
    return max(collected, key=lambda level: constants.RANKING.index(level))


def render_policy_yaml(policy: SeverityPolicy) -> str:
    """Render a policy as commented-free YAML suitable for a baseline file."""
    payload = policy.to_dict()
    return yaml.safe_dump(
        payload,
        sort_keys=False,
        default_flow_style=False,
        allow_unicode=True,
    )


def render_catalog_yaml(
    catalog: dict[str, str], name: str, gate_severity: str = "MEDIUM"
) -> str:
    """Render a full rule catalog mapping as a policy YAML document."""
    policy = SeverityPolicy(
        name=name,
        gate_severity=normalize_gate_level(gate_severity),
        mapping=dict(catalog),
        description=(
            "Auto-generated custom severity baseline seeded from Bandit's "
            "built-in rule ratings. Adjust levels for your team's gate."
        ),
    )
    header = (
        "# Bandit severity policy baseline\n"
        "# Maps every registered rule ID to a policy severity "
        "(LOW/MEDIUM/HIGH).\n"
        "# 'gate_severity' is the threshold at/above which findings "
        "block the gate.\n"
        "# Run 'bandit --policy <this file> <target>' to enforce it; "
        "any rule\n"
        "# that fires but is absent from 'mapping' is a hard error.\n"
        "# Note: severities for dynamically-rated rules are a static "
        "best-effort seed.\n"
    )
    return header + render_policy_yaml(policy)
