#
# Copyright 2026 Bandit contributors
#
# SPDX-License-Identifier: Apache-2.0
"""``bandit-policy``: inspect, validate and preview severity policies.

This companion CLI supports the rule-to-policy severity mapping feature:

* ``snapshot``  - seed a complete custom baseline mapping from the rules
  Bandit currently ships with (so no mapping can be missing by accident);
* ``diff``      - compare two policy mappings at the rule level;
* ``check``     - validate a policy file and optionally scan targets to
  verify every fired rule is mapped and report the gate decision;
* ``preview``   - scan targets and show the gate impact of a candidate
  policy versus a baseline policy (or the built-in ratings).

The enforcement path itself is part of the main ``bandit`` CLI via
``--policy`` (and ``--preview-policy``).
"""
from __future__ import annotations

import argparse
import json
import logging
import sys

from bandit.core import config as b_config
from bandit.core import constants
from bandit.core import manager as b_manager
from bandit.core import policy as b_policy
from bandit.core import utils

LOG = logging.getLogger(__name__)


def _init_logger() -> None:
    logging.basicConfig(
        level=logging.INFO,
        format="[%(levelname)5s]: %(message)s",
        stream=sys.stderr,
    )


def _scan_targets(
    targets: list[str],
    *,
    recursive: bool,
    config_file: str | None,
    excluded_paths: str | None,
):
    """Run a Bandit scan and return ``(config, manager)``."""
    conf = b_config.BanditConfig(config_file=config_file)
    manager = b_manager.BanditManager(conf, "file")
    excludes = excluded_paths or ",".join(constants.EXCLUDE)
    manager.discover_files(targets, recursive, excludes)
    if not manager.b_ts.tests:
        raise utils.ConfigError(
            "No tests would be run, check the profile.",
            config_file or "<bandit-config>",
        )
    manager.run_tests()
    return conf, manager


def _cmd_snapshot(args: argparse.Namespace) -> int:
    catalog = b_policy.catalog_default_severities()
    if args.format == "json":
        document = {
            "name": args.name,
            "gate_severity": args.gate,
            "description": (
                "Auto-generated custom severity baseline seeded from "
                "Bandit's built-in rule ratings."
            ),
            "mapping": catalog,
        }
        print(json.dumps(document, indent=2, sort_keys=False))
    else:
        print(
            b_policy.render_catalog_yaml(
                catalog, args.name, gate_severity=args.gate
            )
        )
    LOG.info("snapshot contains %d rule mappings", len(catalog))
    return 0


def _cmd_diff(args: argparse.Namespace) -> int:
    old_policy = b_policy.load_policy_file(args.old_policy)
    new_policy = b_policy.load_policy_file(args.new_policy)
    changes = b_policy.diff_mappings(old_policy, new_policy)

    if args.format == "json":
        print(json.dumps([change.as_dict() for change in changes], indent=2))
        return 0

    print(
        f"Diff: {old_policy.name or old_policy.source} -> "
        f"{new_policy.name or new_policy.source}"
    )
    differing = [change for change in changes if change.kind != "unchanged"]
    if not differing:
        print("No mapping differences.")
    for change in changes if args.verbose else differing:
        old = change.old_severity or "-"
        new = change.new_severity or "-"
        print(
            f"  {change.rule_id:<6} {change.rule_name:<45} "
            f"{old:<7} -> {new:<7} [{change.kind}]"
        )
    print(
        f"{len(differing)} changed, {len(changes) - len(differing)} "
        f"unchanged rule mapping(s)."
    )
    return 0


def _cmd_check(args: argparse.Namespace) -> int:
    policy = b_policy.load_policy_file(args.policy)
    print(
        f"Policy '{policy.name or policy.source}': "
        f"{len(policy.mapping)} rule mapping(s), gate_severity="
        f"{policy.gate_severity}."
    )

    if not args.targets:
        catalog = b_policy.catalog_default_severities()
        uncovered = sorted(set(catalog) - set(policy.mapping))
        if uncovered and args.full_catalog:
            print(
                f"{len(uncovered)} registered rule(s) are not mapped "
                f"(allowed for targeted scans, fatal if they fire):"
            )
            for rule_id in uncovered:
                print(f"  {rule_id} {b_policy.rule_display_name(rule_id)}")
        else:
            print("Policy file is valid (all mapping keys resolve).")
        return 0

    _, manager = _scan_targets(
        args.targets,
        recursive=args.recursive,
        config_file=args.configfile,
        excluded_paths=args.exclude,
    )
    missing = b_policy.find_missing_mappings(policy, manager.results)
    if missing:
        error = b_policy.MissingSeverityMapping(policy, missing)
        print(str(error), file=sys.stderr)
        return 2

    blocked = sum(
        1
        for issue in manager.results
        if policy.blocks(policy.mapping[issue.test_id])
    )
    print(
        f"Scan complete: {len(manager.results)} finding(s), "
        f"{blocked} would block the gate at {policy.gate_severity}."
    )
    return 0


def _cmd_preview(args: argparse.Namespace) -> int:
    candidate = b_policy.load_policy_file(args.policy)
    baseline = (
        b_policy.load_policy_file(args.baseline) if args.baseline else None
    )
    _, manager = _scan_targets(
        args.targets,
        recursive=args.recursive,
        config_file=args.configfile,
        excluded_paths=args.exclude,
    )
    report = b_policy.build_impact_report(manager.results, candidate, baseline)
    if args.format == "json":
        print(json.dumps(report.as_dict(), indent=2, ensure_ascii=False))
    else:
        print(report.render_text())
    return 2 if report.has_missing_mappings else 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="bandit-policy",
        description=(
            "Manage Bandit rule-to-policy severity mappings, custom "
            "baselines and mapping-change impact previews."
        ),
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    snapshot = subparsers.add_parser(
        "snapshot",
        help="write a complete baseline mapping seeded from built-in rules",
    )
    snapshot.add_argument(
        "-o", "--output", default=None, help="output file (default: stdout)"
    )
    snapshot.add_argument(
        "--name", default="team-baseline", help="policy name"
    )
    snapshot.add_argument(
        "--gate",
        default="MEDIUM",
        choices=list(b_policy.GATE_LEVELS),
        help="default gate threshold",
    )
    snapshot.add_argument(
        "-f", "--format", choices=["yaml", "json"], default="yaml"
    )
    snapshot.set_defaults(func=_cmd_snapshot)

    diff = subparsers.add_parser(
        "diff", help="show rule-level differences between two policy files"
    )
    diff.add_argument("old_policy", help="baseline policy file")
    diff.add_argument("new_policy", help="candidate policy file")
    diff.add_argument(
        "-f", "--format", choices=["text", "json"], default="text"
    )
    diff.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="also print unchanged mappings",
    )
    diff.set_defaults(func=_cmd_diff)

    check = subparsers.add_parser(
        "check", help="validate a policy and optionally scan targets"
    )
    check.add_argument("policy", help="policy file to validate")
    check.add_argument("targets", nargs="*", help="files/dirs to scan")
    check.add_argument("-r", "--recursive", action="store_true")
    check.add_argument(
        "-c",
        "--configfile",
        default=None,
        help="Bandit config file (for excludes/plugins)",
    )
    check.add_argument(
        "-x", "--exclude", default=None, help="comma-separated exclusion globs"
    )
    check.add_argument(
        "--full-catalog",
        action="store_true",
        help="list registered rules not covered by the policy",
    )
    check.set_defaults(func=_cmd_check)

    preview = subparsers.add_parser(
        "preview", help="preview gate impact of a mapping change"
    )
    preview.add_argument(
        "--policy", required=True, help="candidate policy file"
    )
    preview.add_argument(
        "--baseline",
        default=None,
        help="custom baseline policy file (default: "
        "built-in plugin severities)",
    )
    preview.add_argument("targets", nargs="+", help="files/dirs to scan")
    preview.add_argument("-r", "--recursive", action="store_true")
    preview.add_argument("-c", "--configfile", default=None)
    preview.add_argument("-x", "--exclude", default=None)
    preview.add_argument(
        "-f", "--format", choices=["text", "json"], default="text"
    )
    preview.set_defaults(func=_cmd_preview)

    return parser


def main(argv: list[str] | None = None) -> int:
    _init_logger()
    parser = build_parser()
    args = parser.parse_args(argv)

    if getattr(args, "output", None):
        # Snapshot only: redirect stdout to the requested file.
        try:
            with open(args.output, "w", encoding="utf-8") as handle:
                old_stdout = sys.stdout
                sys.stdout = handle
                try:
                    return args.func(args)
                finally:
                    sys.stdout = old_stdout
        except OSError as exc:
            print(f"ERROR: cannot write {args.output}: {exc}", file=sys.stderr)
            return 2

    try:
        return args.func(args)
    except b_policy.PolicyError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    except utils.ConfigError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
