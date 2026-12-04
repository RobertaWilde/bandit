#
# SPDX-License-Identifier: Apache-2.0
"""Deterministic fixture for the severity-policy gate acceptance matrix.

Every construct below triggers a stable, distinct Bandit rule ID:

* B403 - import pickle (blacklist)
* B404 - import subprocess (blacklist)
* B105 - hard-coded password string
* B101 - assert statement
* B602 - subprocess.Popen with shell=True
* B506 - unsafe yaml.load
* B301 - pickle.loads (blacklist call)
* B324 - insecure MD5 hash
* B307 - eval (blacklist call)

The policy files in ``examples/policies/`` remap these nine rules so the
gate outcomes differ predictably across the three team policy sets.
"""

import hashlib
import pickle
import subprocess

import yaml

PASSWORD = "hunter2"


def check_assertion(value):
    assert value is True


def run_shell_command(command):
    return subprocess.Popen(command, shell=True)


def load_data(stream):
    return yaml.load(stream)


def deserialize(data):
    return pickle.loads(data)


def weak_hash(data):
    return hashlib.md5(data).hexdigest()


def evaluate(expr):
    return eval(expr)
