#
# Copyright 2026 Bandit contributors
#
# SPDX-License-Identifier: Apache-2.0
import json
import os
import tempfile

import testtools

from bandit.core import constants
from bandit.core import policy as bp


FIXTURE_RULES = {
    "B101": "LOW",
    "B105": "MEDIUM",
    "B301": "HIGH",
    "B307": "HIGH",
    "B324": "HIGH",
    "B403": "MEDIUM",
    "B404": "LOW",
    "B506": "HIGH",
    "B602": "HIGH",
}


class _FakeIssue:
    def __init__(
        self,
        test_id,
        severity="MEDIUM",
        fname="sample.py",
        lineno=1,
        text="finding",
    ):
        self.test_id = test_id
        self.severity = severity
        self.fname = fname
        self.lineno = lineno
        self.text = text


class NormalizeLevelTests(testtools.TestCase):
    def test_accepts_known_levels_case_insensitive(self):
        for level in ("low", "Medium", "HIGH"):
            self.assertEqual(level.upper(), bp.normalize_level(level))

    def test_rejects_undefined_and_unknown(self):
        for bad in ("UNDEFINED", "CRITICAL", "BLOCK", "", None, 1):
            self.assertRaises(bp.InvalidPolicyError, bp.normalize_level, bad)

    def test_gate_accepts_all_alias(self):
        self.assertEqual("UNDEFINED", bp.normalize_gate_level("all"))
        self.assertEqual("MEDIUM", bp.normalize_gate_level("medium"))
        self.assertEqual("LOW", bp.normalize_gate_level(None))

    def test_gate_rank_ordering(self):
        self.assertEqual(0, bp.gate_rank("ALL"))
        self.assertEqual(constants.RANKING.index("HIGH"), bp.gate_rank("HIGH"))
        self.assertTrue(bp.severity_meets_gate("HIGH", "MEDIUM"))
        self.assertFalse(bp.severity_meets_gate("LOW", "MEDIUM"))


class CanonicalizeRuleKeyTests(testtools.TestCase):
    def test_accepts_rule_ids(self):
        self.assertEqual("B602", bp.canonicalize_rule_key("B602"))
        self.assertEqual("B602", bp.canonicalize_rule_key("b602"))

    def test_resolves_plugin_test_name(self):
        self.assertEqual(
            "B602",
            bp.canonicalize_rule_key(
                "subprocess_popen_with_shell_equals_true"
            ),
        )
        self.assertEqual("B101", bp.canonicalize_rule_key("assert_used"))

    def test_resolves_blacklist_name(self):
        self.assertEqual("B403", bp.canonicalize_rule_key("import_pickle"))

    def test_unknown_key_raises(self):
        self.assertRaises(
            bp.InvalidPolicyError, bp.canonicalize_rule_key, "B999"
        )
        self.assertRaises(
            bp.InvalidPolicyError,
            bp.canonicalize_rule_key,
            "definitely_not_a_rule",
        )


class PolicyFromDictTests(testtools.TestCase):
    def test_flat_mapping(self):
        policy = bp.policy_from_dict(
            {
                "name": "team",
                "gate_severity": "high",
                "mapping": {"B101": "low", "B602": "HIGH"},
            },
            source="test.yaml",
        )
        self.assertEqual("team", policy.name)
        self.assertEqual("HIGH", policy.gate_severity)
        self.assertEqual({"B101": "LOW", "B602": "HIGH"}, policy.mapping)
        self.assertEqual("test.yaml", policy.source)

    def test_nested_policy_and_aliases(self):
        policy = bp.policy_from_dict(
            {
                "policy": {
                    "name": "nested",
                    "gate": "medium",
                    "severity_map": {"assert_used": "MEDIUM"},
                }
            }
        )
        self.assertEqual("nested", policy.name)
        self.assertEqual("MEDIUM", policy.gate_severity)
        self.assertEqual({"B101": "MEDIUM"}, policy.mapping)

    def test_dict_value_with_severity_key(self):
        policy = bp.policy_from_dict(
            {"mapping": {"B101": {"severity": "high", "reason": "x"}}}
        )
        self.assertEqual("HIGH", policy.mapping["B101"])

    def test_default_gate_is_low(self):
        policy = bp.policy_from_dict({"mapping": {"B101": "LOW"}})
        self.assertEqual("LOW", policy.gate_severity)

    def test_invalid_severity_raises(self):
        self.assertRaises(
            bp.InvalidPolicyError,
            bp.policy_from_dict,
            {"mapping": {"B101": "CRITICAL"}},
        )

    def test_unknown_rule_key_raises(self):
        self.assertRaises(
            bp.InvalidPolicyError,
            bp.policy_from_dict,
            {"mapping": {"B999": "LOW"}},
        )

    def test_missing_mapping_section_raises(self):
        self.assertRaises(
            bp.InvalidPolicyError, bp.policy_from_dict, {"name": "x"}
        )

    def test_non_dict_document_raises(self):
        self.assertRaises(bp.InvalidPolicyError, bp.policy_from_dict, [1, 2])

    def test_conflicting_duplicate_mapping_raises(self):
        self.assertRaises(
            bp.InvalidPolicyError,
            bp.policy_from_dict,
            {"mapping": {"B101": "LOW", "assert_used": "HIGH"}},
        )

    def test_bare_mapping_document_is_accepted(self):
        policy = bp.policy_from_dict({"B101": "LOW", "B602": "HIGH"})
        self.assertEqual({"B101": "LOW", "B602": "HIGH"}, policy.mapping)
        self.assertEqual("LOW", policy.gate_severity)

    def test_bare_mapping_with_meta_keys(self):
        policy = bp.policy_from_dict({"gate_severity": "HIGH", "B101": "LOW"})
        self.assertEqual("HIGH", policy.gate_severity)
        self.assertEqual({"B101": "LOW"}, policy.mapping)

    def test_document_without_mapping_or_rules_raises(self):
        self.assertRaises(
            bp.InvalidPolicyError,
            bp.policy_from_dict,
            {"name": "empty", "gate_severity": "MEDIUM"},
        )


class PolicyFileTests(testtools.TestCase):
    def _write(self, name, content):
        directory = tempfile.mkdtemp()
        path = os.path.join(directory, name)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(content)
        return path

    def test_load_yaml_file(self):
        path = self._write(
            "policy.yaml",
            "name: from-file\ngate_severity: MEDIUM\nmapping:\n  B101: LOW\n",
        )
        policy = bp.load_policy_file(path)
        self.assertEqual("from-file", policy.name)
        self.assertEqual({"B101": "LOW"}, policy.mapping)

    def test_load_json_file(self):
        path = self._write(
            "policy.json",
            json.dumps({"gate_severity": "HIGH", "mapping": {"B602": "HIGH"}}),
        )
        policy = bp.load_policy_file(path)
        self.assertEqual("HIGH", policy.gate_severity)
        self.assertEqual({"B602": "HIGH"}, policy.mapping)

    def test_missing_file_raises(self):
        self.assertRaises(
            bp.InvalidPolicyError,
            bp.load_policy_file,
            "/nonexistent/path/policy.yaml",
        )

    def test_bad_yaml_raises(self):
        path = self._write("bad.yaml", "mapping: [unclosed\n")
        self.assertRaises(bp.InvalidPolicyError, bp.load_policy_file, path)

    def test_rendered_catalog_round_trips(self):
        catalog = bp.catalog_default_severities()
        rendered = bp.render_catalog_yaml(catalog, "roundtrip")
        path = self._write("catalog.yaml", rendered)
        policy = bp.load_policy_file(path)
        self.assertEqual(catalog, policy.mapping)
        for rule_id in FIXTURE_RULES:
            self.assertIn(rule_id, policy.mapping)


class ConfigIntegrationTests(testtools.TestCase):
    def test_no_policy_returns_none(self):
        from bandit.core import config as b_config

        conf = b_config.BanditConfig()
        self.assertIsNone(bp.policy_from_bandit_config(conf))

    def test_inline_policy_from_yaml_config(self):
        from bandit.core import config as b_config

        directory = tempfile.mkdtemp()
        config_path = os.path.join(directory, "bandit.yaml")
        with open(config_path, "w", encoding="utf-8") as handle:
            handle.write(
                "severity_policy:\n"
                "  name: inline\n"
                "  gate_severity: HIGH\n"
                "  mapping:\n"
                "    B101: LOW\n"
            )
        conf = b_config.BanditConfig(config_file=config_path)
        policy = bp.policy_from_bandit_config(conf)
        self.assertIsNotNone(policy)
        self.assertEqual("inline", policy.name)
        self.assertEqual("HIGH", policy.gate_severity)
        self.assertEqual({"B101": "LOW"}, policy.mapping)

    def test_policy_file_reference_relative_to_config(self):
        from bandit.core import config as b_config

        directory = tempfile.mkdtemp()
        policy_path = os.path.join(directory, "team.yaml")
        with open(policy_path, "w", encoding="utf-8") as handle:
            handle.write("mapping:\n  B602: HIGH\n")
        config_path = os.path.join(directory, "bandit.yaml")
        with open(config_path, "w", encoding="utf-8") as handle:
            handle.write("severity_policy_file: team.yaml\n")
        conf = b_config.BanditConfig(config_file=config_path)
        policy = bp.policy_from_bandit_config(conf)
        self.assertEqual({"B602": "HIGH"}, policy.mapping)
        self.assertEqual(os.path.abspath(policy_path), policy.source)


class ApplyPolicyTests(testtools.TestCase):
    def setUp(self):
        super().setUp()
        self.policy = bp.SeverityPolicy(
            name="test",
            gate_severity="MEDIUM",
            mapping=dict(FIXTURE_RULES),
        )

    def test_remaps_result_severities(self):
        results = [
            _FakeIssue("B101", severity="LOW"),
            _FakeIssue("B602", severity="HIGH"),
        ]
        bp.apply_policy_to_results(self.policy, results)
        self.assertEqual("LOW", results[0].severity)
        self.assertEqual("HIGH", results[1].severity)
        self.assertTrue(self.policy.blocks(results[1].severity))
        self.assertFalse(self.policy.blocks(results[0].severity))

    def test_missing_mapping_raises_and_does_not_mutate(self):
        policy = bp.SeverityPolicy(
            name="partial", gate_severity="MEDIUM", mapping={"B101": "LOW"}
        )
        results = [
            _FakeIssue("B101", severity="LOW"),
            _FakeIssue(
                "B602", severity="HIGH", fname="gate_sample.py", lineno=12
            ),
        ]
        error = self.assertRaises(
            bp.MissingSeverityMapping,
            bp.apply_policy_to_results,
            policy,
            results,
        )
        self.assertIn("B602", str(error))
        self.assertIn("gate_sample.py:12", str(error))
        self.assertEqual("HIGH", results[1].severity)
        self.assertEqual("LOW", results[0].severity)

    def test_missing_error_lists_all_unmapped_rules(self):
        policy = bp.SeverityPolicy(mapping={})
        results = [_FakeIssue("B101"), _FakeIssue("B602")]
        error = self.assertRaises(
            bp.MissingSeverityMapping,
            bp.apply_policy_to_results,
            policy,
            results,
        )
        self.assertEqual({"B101", "B602"}, set(error.missing))


class DiffAndImpactTests(testtools.TestCase):
    def setUp(self):
        super().setUp()
        self.baseline = bp.SeverityPolicy(
            name="baseline",
            gate_severity="MEDIUM",
            mapping={
                "B101": "LOW",
                "B105": "LOW",
                "B403": "LOW",
                "B602": "HIGH",
            },
        )
        self.candidate = bp.SeverityPolicy(
            name="candidate",
            gate_severity="MEDIUM",
            mapping={
                "B101": "LOW",
                "B105": "MEDIUM",
                "B403": "MEDIUM",
                "B602": "HIGH",
            },
        )
        self.results = [
            _FakeIssue("B101", severity="LOW", lineno=1),
            _FakeIssue("B105", severity="LOW", lineno=2),
            _FakeIssue("B403", severity="LOW", lineno=3),
            _FakeIssue("B602", severity="HIGH", lineno=4),
        ]

    def test_diff_kinds(self):
        changes = bp.diff_mappings(self.baseline, self.candidate)
        by_id = {change.rule_id: change for change in changes}
        self.assertEqual("unchanged", by_id["B101"].kind)
        self.assertEqual("changed", by_id["B105"].kind)
        self.assertEqual(
            ("LOW", "MEDIUM"),
            (by_id["B105"].old_severity, by_id["B105"].new_severity),
        )

    def test_impact_vs_baseline_policy(self):
        report = bp.build_impact_report(
            self.results, self.candidate, self.baseline
        )
        self.assertEqual(1, report.baseline_blocked_count)
        self.assertEqual(3, report.candidate_blocked_count)
        transitions = {f.test_id: f for f in report.findings}
        self.assertFalse(transitions["B105"].old_blocks)
        self.assertTrue(transitions["B105"].new_blocks)
        self.assertTrue(transitions["B403"].new_blocks)
        self.assertFalse(transitions["B101"].new_blocks)
        text = report.render_text()
        self.assertIn("baseline 1 blocking finding(s) -> candidate 3", text)
        self.assertIn("NEWLY BLOCKING", text)
        self.assertFalse(report.has_missing_mappings)
        data = report.as_dict()
        self.assertEqual(3, data["candidate_blocked_count"])

    def test_impact_vs_native_severities(self):
        candidate = bp.SeverityPolicy(
            gate_severity="HIGH",
            mapping={
                "B101": "LOW",
                "B105": "LOW",
                "B403": "LOW",
                "B602": "LOW",
            },
        )
        report = bp.build_impact_report(self.results, candidate)
        self.assertIsNone(report.baseline)
        self.assertEqual(1, report.baseline_blocked_count)
        self.assertEqual(0, report.candidate_blocked_count)

    def test_impact_collects_missing_mappings(self):
        candidate = bp.SeverityPolicy(
            gate_severity="MEDIUM", mapping={"B101": "LOW"}
        )
        partial_baseline = bp.SeverityPolicy(
            name="partial-baseline",
            gate_severity="MEDIUM",
            mapping={"B101": "LOW", "B602": "HIGH"},
        )
        report = bp.build_impact_report(
            self.results, candidate, partial_baseline
        )
        self.assertTrue(report.has_missing_mappings)
        self.assertIn("B105", report.missing_candidate)
        self.assertIn("B403", report.missing_candidate)
        self.assertIn("B105", report.missing_baseline)
        self.assertIn("coverage gaps", report.render_text())


class CatalogTests(testtools.TestCase):
    def test_catalog_covers_registered_rules(self):
        catalog = bp.catalog_default_severities()
        self.assertGreaterEqual(len(catalog), 75)
        for rule_id, level in catalog.items():
            self.assertIn(level, bp.POLICY_LEVELS)
        self.assertEqual("LOW", catalog["B101"])
        self.assertEqual("LOW", catalog["B105"])
        self.assertEqual("HIGH", catalog["B602"])
        self.assertEqual("HIGH", catalog["B324"])
        self.assertEqual("MEDIUM", catalog["B301"])
