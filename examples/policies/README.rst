Severity policy examples
========================

This directory ships the three policy sets used by the acceptance matrix
for the rule-to-policy severity mapping feature, plus the custom baseline
they are compared against.

The target fixture is ``../policy_demo/gate_sample.py``; it deterministically
triggers nine rules:

========  ===========================================  ======================
Rule ID   What triggers it                             Built-in severity
========  ===========================================  ======================
B101      ``assert value``                             LOW
B105      hard-coded ``PASSWORD = "..."``              LOW
B301      ``pickle.loads(...)``                        MEDIUM
B307      ``eval(...)``                                MEDIUM
B324      ``hashlib.md5(...)``                         HIGH
B403      ``import pickle``                            LOW
B404      ``import subprocess``                        LOW
B506      ``yaml.load(...)`` without SafeLoader        MEDIUM
B602      ``subprocess.Popen(cmd, shell=True)``        HIGH
========  ===========================================  ======================

Policy sets and expected gate results
-------------------------------------

``policy-strict.yaml``
  ``gate_severity: LOW``; every rule is explicitly mapped. All nine findings
  reach the gate -> ``bandit`` exits ``1``.

``policy-balanced.yaml``
  ``gate_severity: MEDIUM``. Seven findings block
  (``B105, B301, B307, B324, B403, B506, B602``); ``B101`` and ``B404`` are
  mapped to ``LOW`` and remain visible in the report without failing the
  gate -> exit ``1``.

``policy-permissive.yaml``
  ``gate_severity: HIGH`` and every rule mapped to ``LOW``. All nine findings
  are reported with policy severity ``LOW`` but none crosses the gate ->
  exit ``0``.

``policy-missing.yaml``
  Intentionally incomplete (only the five HIGH rules are mapped). Scanning
  the fixture also fires ``B101, B105, B403, B404``; Bandit exits ``2`` and
  lists the missing rule IDs instead of using default severities.

``team-baseline.yaml``
  The custom baseline mapping aligned with Bandit's built-in ratings
  (``gate_severity: MEDIUM``; five findings block). The impact preview from
  this baseline to ``policy-balanced.yaml`` reports ``5 -> 7`` blocking
  findings, with ``B105`` and ``B403`` newly blocking.

``catalog-baseline.yaml``
  A complete mapping of all 76 registered rule IDs, generated with
  ``bandit-policy snapshot`` as a starting point for a team-owned baseline.

Reproduce the acceptance matrix
-------------------------------

.. code-block:: console

    bash ../../scripts/verify_policy_gate.sh

Or run the commands individually:

.. code-block:: console

    bandit --policy policy-strict.yaml     -f json ../policy_demo/gate_sample.py
    bandit --policy policy-balanced.yaml   -f json ../policy_demo/gate_sample.py
    bandit --policy policy-permissive.yaml -f json ../policy_demo/gate_sample.py
    bandit --policy policy-missing.yaml    ../policy_demo/gate_sample.py   # exit 2
    bandit --policy policy-balanced.yaml \
           --policy-baseline team-baseline.yaml \
           --preview-policy ../policy_demo/gate_sample.py

See ``doc/source/policy.rst`` for the full configuration reference and the
``bandit-policy`` companion CLI.
