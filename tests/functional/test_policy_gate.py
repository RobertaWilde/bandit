#
# Copyright 2026 Bandit contributors
#
# SPDX-License-Identifier: Apache-2.0
"""End-to-end acceptance for the rule -> policy severity mapping feature.

These tests drive the ``bandit`` CLI as a subprocess against the shipped
three policy sets in ``examples/policies/`` and the deterministic fixture
``examples/policy_demo/gate_sample.py``.  They encode the acceptance
contract:

* three policy sets produce the expected gate outcomes (exit codes and the
  exact sets of findings that cross each policy's gate);
* a mapping that does not cover a rule which fires is a fatal error
  (exit code 2) and never falls back to a default severity;
* the mapping-change impact preview reports the baseline/candidate gate
  counts and the newly blocking rules;
* config-file policy and the legacy no-policy behaviour both work.
"""
import json
import os
import subprocess
import sys
import tempfile

import testtools

from bandit.core import policy as b_policy

REPO_ROOT = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "..", "..")
)
POLICY_DIR = os.path.join(REPO_ROOT, "examples", "policies")
FIXTURE = os.path.join(REPO_ROOT, "examples", "policy_demo", "gate_sample.py")

# Expected mapped severity per rule for each shipped policy set.
STRICT_MAP = {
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
BALANCED_MAP = dict(STRICT_MAP)
PERMISSIVE_MAP = {rule: "LOW" for rule in STRICT_MAP}


class PolicyGateAcceptanceTests(testtools.TestCase):
    def setUp(self):
        super().setUp()
        self.tmpdir = tempfile.mkdtemp()
        self.env = os.environ.copy()
        self.env["PYTHONPATH"] = (
            REPO_ROOT + os.pathsep + self.env.get("PYTHONPATH", "")
        )

    def _run_bandit(self, *args):
        command = [sys.executable, "-m", "bandit", *args]
        return subprocess.run(
            command,
            cwd=REPO_ROOT,
            env=self.env,
            capture_output=True,
            text=True,
        )

    def _run_policy_cli(self, *args):
        command = [sys.executable, "-m", "bandit.cli.policy", *args]
        return subprocess.run(
            command,
            cwd=REPO_ROOT,
            env=self.env,
            capture_output=True,
            text=True,
        )

    def _json_report(self, policy_name):
        report_path = os.path.join(self.tmpdir, f"{policy_name}.json")
        policy_path = os.path.join(POLICY_DIR, f"policy-{policy_name}.yaml")
        result = self._run_bandit(
            "--policy",
            policy_path,
            "-f",
            "json",
            "-o",
            report_path,
            FIXTURE,
        )
        with open(report_path, encoding="utf-8") as handle:
            report = json.load(handle)
        policy = b_policy.load_policy_file(policy_path)
        return result, report, policy

    def _blocked_ids(self, report, policy):
        return {
            item["test_id"]
            for item in report["results"]
            if policy.blocks(item["issue_severity"])
        }

    def test_strict_policy_blocks_all_nine_findings(self):
        result, report, policy = self._json_report("strict")
        self.assertEqual(1, result.returncode, result.stderr)
        self.assertEqual("LOW", policy.gate_severity)
        severities = {
            item["test_id"]: item["issue_severity"]
            for item in report["results"]
        }
        self.assertEqual(STRICT_MAP, severities)
        self.assertEqual(set(STRICT_MAP), self._blocked_ids(report, policy))

    def test_balanced_policy_blocks_seven_medium_plus(self):
        result, report, policy = self._json_report("balanced")
        self.assertEqual(1, result.returncode, result.stderr)
        self.assertEqual("MEDIUM", policy.gate_severity)
        severities = {
            item["test_id"]: item["issue_severity"]
            for item in report["results"]
        }
        self.assertEqual(BALANCED_MAP, severities)
        expected_blocked = {
            rule_id
            for rule_id, severity in BALANCED_MAP.items()
            if b_policy.severity_meets_gate(severity, "MEDIUM")
        }
        self.assertEqual(
            {"B105", "B301", "B307", "B324", "B403", "B506", "B602"},
            expected_blocked,
        )
        self.assertEqual(expected_blocked, self._blocked_ids(report, policy))
        # Advisory LOW findings stay in the report but do not block.
        reported = {item["test_id"] for item in report["results"]}
        self.assertEqual(set(STRICT_MAP), reported)
        self.assertNotIn("B101", self._blocked_ids(report, policy))
        self.assertNotIn("B404", self._blocked_ids(report, policy))

    def test_permissive_policy_reports_but_does_not_block(self):
        result, report, policy = self._json_report("permissive")
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertEqual("HIGH", policy.gate_severity)
        severities = {
            item["test_id"]: item["issue_severity"]
            for item in report["results"]
        }
        self.assertEqual(PERMISSIVE_MAP, severities)
        self.assertEqual(set(), self._blocked_ids(report, policy))

    def test_missing_mapping_is_fatal_not_default(self):
        policy_path = os.path.join(POLICY_DIR, "policy-missing.yaml")
        result = self._run_bandit("--policy", policy_path, FIXTURE)
        self.assertEqual(2, result.returncode)
        self.assertIn("missing a mapping", result.stderr)
        for rule_id in ("B101", "B105", "B403", "B404"):
            self.assertIn(rule_id, result.stderr)
        self.assertIn(
            "will not use the plugin default severity", result.stderr
        )

    def test_preview_shows_mapping_change_impact(self):
        baseline = os.path.join(POLICY_DIR, "team-baseline.yaml")
        candidate = os.path.join(POLICY_DIR, "policy-balanced.yaml")
        result = self._run_bandit(
            "--policy",
            candidate,
            "--policy-baseline",
            baseline,
            "--preview-policy",
            FIXTURE,
        )
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertIn("impact preview", result.stdout)
        self.assertIn(
            "baseline 5 blocking finding(s) -> candidate 7", result.stdout
        )
        self.assertIn("2 newly blocking", result.stdout)
        self.assertIn("B105", result.stdout)
        self.assertIn("B403", result.stdout)
        self.assertIn("NEWLY BLOCKING", result.stdout)

    def test_preview_json_is_machine_readable(self):
        baseline = os.path.join(POLICY_DIR, "team-baseline.yaml")
        candidate = os.path.join(POLICY_DIR, "policy-balanced.yaml")
        result = self._run_bandit(
            "--policy",
            candidate,
            "--policy-baseline",
            baseline,
            "--preview-policy",
            "-f",
            "json",
            FIXTURE,
        )
        self.assertEqual(0, result.returncode, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(5, report["baseline_blocked_count"])
        self.assertEqual(7, report["candidate_blocked_count"])
        self.assertEqual(9, len(report["findings"]))
        self.assertEqual({}, report["missing_candidate_mappings"])
        self.assertEqual({}, report["missing_baseline_mappings"])

    def test_inline_policy_in_bandit_config(self):
        config_path = os.path.join(self.tmpdir, "bandit-policy.yaml")
        report_path = os.path.join(self.tmpdir, "inline.json")
        with open(config_path, "w", encoding="utf-8") as handle:
            handle.write(
                "severity_policy:\n"
                "  name: inline-acceptance\n"
                "  gate_severity: HIGH\n"
                "  mapping:\n"
                + "".join(f"    {rule}: LOW\n" for rule in STRICT_MAP)
            )
        result = self._run_bandit(
            "-c", config_path, "-f", "json", "-o", report_path, FIXTURE
        )
        self.assertEqual(0, result.returncode, result.stderr)
        with open(report_path, encoding="utf-8") as handle:
            report = json.load(handle)
        self.assertEqual(9, len(report["results"]))
        self.assertTrue(
            all(item["issue_severity"] == "LOW" for item in report["results"])
        )

    def test_legacy_run_without_policy_keeps_native_ratings(self):
        report_path = os.path.join(self.tmpdir, "legacy.json")
        result = self._run_bandit("-f", "json", "-o", report_path, FIXTURE)
        self.assertEqual(1, result.returncode)
        with open(report_path, encoding="utf-8") as handle:
            report = json.load(handle)
        severities = {
            item["test_id"]: item["issue_severity"]
            for item in report["results"]
        }
        # Native plugin ratings are untouched when no policy is configured.
        self.assertEqual("LOW", severities["B101"])
        self.assertEqual("HIGH", severities["B602"])
        self.assertEqual("MEDIUM", severities["B506"])
        self.assertNotIn("severity policy", result.stderr)

    def test_bandit_policy_diff_cli(self):
        baseline = os.path.join(POLICY_DIR, "team-baseline.yaml")
        candidate = os.path.join(POLICY_DIR, "policy-balanced.yaml")
        result = self._run_policy_cli("diff", baseline, candidate)
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertIn("5 changed", result.stdout)
        self.assertIn("B105", result.stdout)
        self.assertIn("LOW     -> MEDIUM", result.stdout)

    def test_bandit_policy_check_cli_reports_gate_decision(self):
        policy_path = os.path.join(POLICY_DIR, "policy-balanced.yaml")
        result = self._run_policy_cli("check", policy_path, FIXTURE)
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertIn("9 finding(s)", result.stdout)
        self.assertIn("7 would block", result.stdout)

    def test_bandit_policy_check_missing_mapping_exits_2(self):
        policy_path = os.path.join(POLICY_DIR, "policy-missing.yaml")
        result = self._run_policy_cli("check", policy_path, FIXTURE)
        self.assertEqual(2, result.returncode)
        self.assertIn("B101", result.stderr)
