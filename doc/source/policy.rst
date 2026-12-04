==================
Severity Policies
==================

Bandit plugins assign a built-in severity (``LOW``, ``MEDIUM`` or ``HIGH``)
to every finding.  That rating reflects the plugin author's assessment,
which does not always match the severity your team wants to enforce in the
delivery gate: a rule that is ``HIGH`` upstream may be advisory for your
service, while a noisy ``LOW`` rule may be mandatory for your compliance
program.

A *severity policy* is an explicit mapping from Bandit rule IDs (``B101``,
``B602``, ...) -- or registered test/blacklist names -- to the policy
severity that should drive your gate.  When a policy is active, every
finding is re-rated with its mapped severity before reporting and gating.

.. note::

   The mapping is **fail-closed**.  If a rule that produces a finding is
   absent from the mapping, Bandit exits with code ``2`` and lists the
   missing rule IDs and locations.  Bandit never silently falls back to the
   plugin's built-in severity for a policy run.  Policies without a mapping
   configured behave exactly as before.

Policy File Format
==================

Policies are YAML, JSON or TOML files.  The recommended shape is:

.. code-block:: yaml

    # team-policy.yaml
    name: team-gate
    description: Team severity mapping for the CI gate
    # Findings mapped to MEDIUM or HIGH fail the gate.
    gate_severity: MEDIUM
    mapping:
      B101: LOW          # assert_used
      B105: MEDIUM      # hardcoded_password_string
      B301: HIGH         # pickle blacklist call
      B307: HIGH         # eval blacklist call
      B324: HIGH         # insecure MD5/SHA1
      B403: MEDIUM       # import pickle
      B404: LOW          # import subprocess
      B506: HIGH         # unsafe yaml.load
      B602: HIGH         # subprocess with shell=True

``gate_severity`` is the threshold at or above which a finding blocks the
run (exit code ``1``): ``LOW`` blocks every mapped finding, ``MEDIUM``
blocks ``MEDIUM``/``HIGH``, ``HIGH`` blocks only ``HIGH``, and ``all``
(or ``UNDEFINED``) blocks everything.  It defaults to ``LOW``.

Mapping keys may be rule IDs (case-insensitive for the ``B`` prefix),
plugin test names (``subprocess_popen_with_shell_equals_true``) or
blacklist names (``import_pickle``).  Unknown keys are rejected while the
policy is loaded, so typos cannot silently disable a rule.  Mapping values
are case-insensitive ``LOW``/``MEDIUM``/``HIGH``; a mapping entry may also
be written as ``{severity: HIGH}``.

The same document may be nested under a ``policy:`` key, and the section may
be named ``severity_map``, ``severity_mapping`` or ``rules`` instead of
``mapping``.

Enforcing a Policy
==================

Pass the policy with ``--policy`` (aliases ``--severity-policy`` and
``--severity-map``):

.. code-block:: console

    bandit --policy team-policy.yaml -r src/

The mapped severities appear in every formatter (for example
``issue_severity`` in the JSON report).  The exit code is determined by the
policy gate:

* a blocking finding exists and ``--exit-zero`` was not given -> exit ``1``;
* no finding crosses the gate -> exit ``0``;
* the policy file is invalid or a fired rule lacks a mapping -> exit ``2``.

The report itself shows all findings (with their policy severities); the
policy gate threshold is not used as a report filter unless you also pass
``-l``/``--level``/``--severity-level``.  An explicit severity option always
overrides the policy gate for both filtering and the exit code.

Policies can also be embedded in the regular Bandit config file
(``-c bandit.yaml`` or ``[tool.bandit]`` in ``pyproject.toml``):

.. code-block:: yaml

    severity_policy:
      name: team-gate
      gate_severity: MEDIUM
      mapping:
        B602: HIGH
        B101: LOW

Or reference a separate policy file relative to the config file:

.. code-block:: yaml

    severity_policy_file: policies/team-policy.yaml

The INI-style ``.bandit`` file accepts ``policy = path/to/policy.yaml`` and
``policy-baseline = path/to/baseline.yaml`` as well.

Custom Baselines and Change Previews
====================================

A *custom baseline* is simply a saved policy mapping representing the
currently agreed team rating (for example the mapping seeded from Bandit's
built-in ratings).  Snapshot the complete catalog of registered rules to
seed one:

.. code-block:: console

    bandit-policy snapshot --name team-baseline --gate MEDIUM \
        -o policies/team-baseline.yaml

To review a mapping change before rolling it out, scan the target code with
the candidate policy and compare it against the baseline policy:

.. code-block:: console

    bandit --policy policies/team-balanced.yaml \
           --policy-baseline policies/team-baseline.yaml \
           --preview-policy -r src/

The preview lists every mapping value that changed and, for each concrete
finding, whether the gate decision flips (``NEWLY BLOCKING`` /
``UNBLOCKED``), ending with the baseline and candidate blocking counts.
Add ``-f json`` for a machine-readable impact report.  Without
``--policy-baseline`` the comparison uses each finding's native plugin
severity.  A preview that discovers coverage gaps exits with code ``2``.

The companion ``bandit-policy`` command provides the same workflow as
standalone subcommands:

.. code-block:: console

    bandit-policy diff policies/team-baseline.yaml policies/team-balanced.yaml
    bandit-policy preview --policy policies/team-balanced.yaml \
        --baseline policies/team-baseline.yaml -r src/ -f json
    bandit-policy check policies/team-balanced.yaml src/

``bandit-policy check`` validates that every mapping key resolves to a known
rule and, when targets are given, scans them and verifies every fired rule
is mapped and reports how many findings would block.

Worked Acceptance Matrix
========================

The repository ships a deterministic fixture and three policy sets under
``examples/policy_demo/`` and ``examples/policies/``:

* ``policy-strict.yaml`` -- gate ``LOW``: all nine fixture findings block
  (exit ``1``);
* ``policy-balanced.yaml`` -- gate ``MEDIUM``: seven findings block
  (``B105``, ``B301``, ``B307``, ``B324``, ``B403``, ``B506``, ``B602``),
  while ``B101`` and ``B404`` stay advisory;
* ``policy-permissive.yaml`` -- gate ``HIGH`` with every rule mapped to
  ``LOW``: all nine findings are reported but none blocks (exit ``0``);
* ``policy-missing.yaml`` -- an incomplete map: the run fails with exit
  ``2`` and names the unmapped rules.

The mapping-change preview from ``team-baseline.yaml`` to
``policy-balanced.yaml`` reports ``5 -> 7`` blocking findings with
``B105`` and ``B403`` newly blocking.

Run the full matrix with:

.. code-block:: console

    bash scripts/verify_policy_gate.sh

The same contract is covered by the automated tests in
``tests/unit/core/test_policy.py`` and
``tests/functional/test_policy_gate.py``.

Compatibility
=============

* No ``--policy`` flag and no ``severity_policy``/``severity_policy_file``
  config -> Bandit behaves exactly as before; all existing config keys,
  profiles, formatters and the JSON-report baseline (``-b``) keep working.
* The existing ``-l``/``--severity-level`` and ``-i``/
  ``--confidence-level`` options retain their meaning; an explicit severity
  threshold takes precedence over the policy gate.
* Policy remapping changes the ``issue_severity`` value emitted by
  formatters; generate a JSON baseline report (``bandit -b`` input) with the
  same policy if you combine policy runs with the finding-baseline feature.

.. _YAML: https://yaml.org/
