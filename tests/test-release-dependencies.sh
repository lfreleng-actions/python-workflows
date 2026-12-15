#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation
#
# Usage: bash tests/test-release-dependencies.sh [<workflows-dir>]
# Requires python3 with PyYAML, as do the other workflow wiring tests.

set -euo pipefail

script_dir="$(cd "$(dirname "$0")" && pwd)"
workflows="${1:-${script_dir}/../.github/workflows}"

python3 -IB - "${workflows}" <<'PYEOF'
import pathlib
import sys
import unittest

import yaml

ROOT = pathlib.Path(sys.argv.pop())
OPEN = "$" + "{{ "
CLOSE = " }}"
BUILD = "needs.python-build.result == 'success'"
SIGN = "needs.attest-sign.result == 'success'"
AUDIT = (
    "(needs.python-audit.result == 'success' || "
    "(needs.python-audit.result == 'skipped' && !inputs.audit_enabled))"
)
SBOM = (
    "(needs.sbom.result == 'success' || "
    "(needs.sbom.result == 'skipped' && !inputs.sbom_enabled))"
)
GRYPE = (
    "(needs.grype.result == 'success' || "
    "(needs.grype.result == 'skipped' && "
    "(!inputs.grype_enabled || !inputs.sbom_enabled)))"
)


def expression(*terms):
    return OPEN + " && ".join(terms) + CLOSE


def needs(job):
    value = job.get("needs", [])
    return {value} if isinstance(value, str) else set(value)


class ReleaseDependencies(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.workflows = {}
        for variant in ("", "-multiarch"):
            path = ROOT / f"build-test-release{variant}.yaml"
            cls.workflows[variant] = yaml.safe_load(path.read_text())["jobs"]

    def assert_condition(self, job, expected):
        self.assertEqual(" ".join(job["if"].split()), expected)

    @unittest.expectedFailure
    def test_single_arch_tests_start_after_build(self):
        job = self.workflows[""]["python-tests"]
        self.assertEqual(needs(job), {"python-metadata", "python-build"})
        self.assert_condition(
            job, expression("!cancelled()", BUILD, "inputs.tests_enabled")
        )
        self.assertIs(job["strategy"]["fail-fast"], False)

    @unittest.expectedFailure
    def test_multiarch_tests_wait_only_for_build_and_signing(self):
        job = self.workflows["-multiarch"]["python-tests"]
        self.assertEqual(
            needs(job), {"python-metadata", "python-build", "attest-sign"}
        )
        self.assert_condition(
            job, expression("!cancelled()", BUILD, SIGN, "inputs.tests_enabled")
        )
        self.assertIs(job["strategy"]["fail-fast"], False)

    def test_audits_still_wait_for_signed_artefacts(self):
        for variant, jobs in self.workflows.items():
            with self.subTest(variant=variant):
                job = jobs["python-audit"]
                self.assertIn("attest-sign", needs(job))
                self.assert_condition(
                    job,
                    expression("!cancelled()", BUILD, SIGN, "inputs.audit_enabled"),
                )
        self.assertIn("attest-sign", needs(self.workflows["-multiarch"]["sbom"]))
        self.assertIn(SIGN, self.workflows["-multiarch"]["sbom"]["if"])
        self.assertIn("sbom", needs(self.workflows[""]["grype"]))

    def test_release_gate_preserves_every_required_check(self):
        for variant, jobs in self.workflows.items():
            with self.subTest(variant=variant):
                required = {
                    "tag-validate",
                    "python-build",
                    "attest-sign",
                    "python-tests",
                    "python-audit",
                    "sbom",
                }
                conditions = [
                    "!cancelled()",
                    BUILD,
                    SIGN,
                    'contains(fromJSON(\'["success", "skipped"]\'), '
                    "needs.python-tests.result)",
                    AUDIT,
                    SBOM,
                ]
                if not variant:
                    required.add("grype")
                    conditions.append(GRYPE)
                self.assertEqual(needs(jobs["attach-artefacts"]), required)
                self.assert_condition(
                    jobs["attach-artefacts"], expression(*conditions)
                )
                self.assertEqual(
                    needs(jobs["promote-release"]),
                    {"attach-artefacts", "tag-validate"},
                )

    def test_cbom_remains_informational(self):
        for variant, jobs in self.workflows.items():
            with self.subTest(variant=variant):
                self.assertIs(jobs["cbom"]["continue-on-error"], True)
                self.assertIn("python-build", needs(jobs["cbom"]))
                for name, job in jobs.items():
                    self.assertNotIn("cbom", needs(job), name)


unittest.main()
PYEOF
