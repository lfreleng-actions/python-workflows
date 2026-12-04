#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation
#
# Contract check for the Python version source of all four workflows.
#
# Each workflow resolves the Python versions a project supports in one
# python-metadata job, through one pinned build-metadata-action call,
# and every job that picks an interpreter takes it from that job: the
# matrixed jobs expand its matrix, python-build-action and the SBOM
# receive its build version (or, in the multi-arch build legs, the
# matrix's). Nothing reads a matrix or a build version from
# python-build, whose embedded copy of build-metadata-action can
# disagree with the pinned one. This script holds that: one
# python-metadata job, needing the job it should; the metadata step
# with the same pin, version comment, id and with: block in all four;
# the job's build_version output; the requires-python fallback warning,
# and in the standard workflows the matrix check; and every consumer
# wired to the job. It then mutates a copy of each workflow in each way
# the check must catch and expects each mutant to fail, so a check that
# silently passes everything fails here too.
#
# python-audit-action embeds a copy of build-metadata-action too, and
# runs it to name the artefact it downloads unless it is given the
# name. The script holds every call to passing artefact_name: in the
# standard workflows the output of the job whose upload the audit
# reads, in the multi-arch workflows a name a build leg uploads under.
#
# python-build-action embeds a copy as well, and runs it unless it is
# given the project's metadata. The script holds python-metadata to
# publishing the name, version, versioning type and dynamic provider,
# every python-build-action call to passing them on, and the action's
# pin to a release that takes them.
#
# testing.yaml runs the same step on tests/fixtures/mixed-markers, a
# Python project beside a package.json. The script holds that step to
# the workflows' pin, version comment and with: block, bar
# path_prefix, so the copy cannot drift, and mutates it the same way.
#
# Usage: bash tests/test-python-metadata.sh [<workflows-dir>]
#
# Needs python3 with PyYAML.

set -euo pipefail

script_dir="$(cd "$(dirname "$0")" && pwd)"
repo_root="$(cd "${script_dir}/.." && pwd)"
workflows="${1:-${repo_root}/.github/workflows}"

if [ ! -d "${workflows}" ]; then
  echo "ERROR: workflows directory not found: ${workflows}" >&2
  exit 1
fi

if ! python3 -c 'import yaml' 2>/dev/null; then
  echo "ERROR: python3 cannot import yaml; install PyYAML" >&2
  exit 1
fi

# '-I' keeps the working directory off sys.path.
python3 -IB - "${workflows}" "${script_dir}" <<'PYEOF'
import copy
import pathlib
import re
import sys
from functools import partial

import yaml

sys.path.insert(0, sys.argv[2])
from action_pins import check_pins, pin_self_tests

compose = partial(yaml.compose, Loader=getattr(yaml, "CSafeLoader", yaml.SafeLoader))

METADATA = "lfreleng-actions/build-metadata-action"
# This release resolves the Python matrix from live release data.
METADATA_FLOOR = (0, 13, 2)
BUILD = "lfreleng-actions/python-build-action"
# From this release the action holds a pushed tag to the version it is
# handed; an older one reads the project again for that, with two
# further actions.
BUILD_FLOOR = (2, 2, 1)
SBOM = "lfreleng-actions/sbom-action"
AUDIT = "lfreleng-actions/python-audit-action"
# Split so a workflow running this script leaves the expressions
# unexpanded
OPEN = "$" + "{{ "
CLOSE = " }" + "}"

JOB = "python-metadata"
STEP_ID = "metadata"
METADATA_WITH = {
    "path_prefix": OPEN + "inputs.path_prefix" + CLOSE,
    "project_type": "python",
    "output_format": "summary",
    "include_environment": True,
    # The declared version alone: python-build-action holds a pushed tag
    # to it, and a detected version would be that tag
    "use_version_extract": False,
    "verbose": True,
}
BUILD_VERSION = OPEN + f"needs.{JOB}.outputs.build_version" + CLOSE
BUILD_VERSION_OUTPUT = (OPEN + f"steps.{STEP_ID}.outputs.python_build_version"
                        + CLOSE)
MATRIX_SOURCE = OPEN + f"steps.{STEP_ID}.outputs.python_matrix_json" + CLOSE
FALLBACK = OPEN + f"steps.{STEP_ID}.outputs.python_requires_python_fallback" + CLOSE
LEG_VERSION = OPEN + "matrix.python-version" + CLOSE
# python-build-action input -> (the python-metadata output that carries
# it, the build-metadata-action output that output publishes)
BUILD_METADATA = {
    "project_name": ("project_name", "project_name"),
    "project_version": ("project_version", "project_version"),
    "python_versioning_type": ("versioning_type", "python_versioning_type"),
    "python_dynamic_provider": ("dynamic_provider",
                                "python_dynamic_provider"),
}
# Read from python-build, these would bypass the pinned metadata
RETIRED = re.compile(
    r"needs\s*\.\s*python-build\s*\.\s*outputs\s*\.\s*"
    r"(matrix_json|build_python_version)\b")

# name -> (the job python-metadata needs, its matrix output, the
# expression a matrixed job expands)
WORKFLOWS = {
    "build-test.yaml": (
        "gerrit-validate", "matrix_json",
        OPEN + f"fromJson(needs.{JOB}.outputs.matrix_json)" + CLOSE),
    "build-test-release.yaml": (
        "tag-validate", "matrix_json",
        OPEN + f"fromJson(needs.{JOB}.outputs.matrix_json)" + CLOSE),
    "build-test-multiarch.yaml": (
        "gerrit-validate", "versions_json",
        OPEN + f"fromJson(needs.{JOB}.outputs.versions_json)" + CLOSE),
    "build-test-release-multiarch.yaml": (
        "tag-validate", "versions_json",
        OPEN + f"fromJson(needs.{JOB}.outputs.versions_json)" + CLOSE),
}
STANDARD = ("build-test.yaml", "build-test-release.yaml")
# The job whose artefact_name output names the upload the audit reads:
# python-build, or in the release variant attest-sign, which replaces
# that upload under the same name once signed.
ARTEFACT_JOB = {
    "build-test.yaml": "python-build",
    "build-test-release.yaml": "attest-sign",
}
TESTING = "testing.yaml"
FIXTURE_WITH = {**METADATA_WITH,
                "path_prefix": "tests/fixtures/mixed-markers"}


def needs_of(job):
    needs = job.get("needs") or []
    return [needs] if isinstance(needs, str) else list(needs)


def uses_name(step):
    return str((step or {}).get("uses", "")).split("@", 1)[0]


def steps_using(job, action):
    return [s for s in job.get("steps") or [] if uses_name(s) == action]


def strings(node):
    if isinstance(node, dict):
        for key, value in node.items():
            yield from strings(key)
            yield from strings(value)
    elif isinstance(node, list):
        for value in node:
            yield from strings(value)
    elif isinstance(node, str):
        yield node


def env_reads(step, expression):
    return expression in (step.get("env") or {}).values()


def check_metadata_job(name, doc, problems):
    needed, matrix_output, _ = WORKFLOWS[name]
    jobs = doc.get("jobs") or {}
    callers = [j for j, job in jobs.items() if steps_using(job, METADATA)]
    if callers != [JOB]:
        problems.append(f"{METADATA} is called from {callers}, "
                        f"expected only from jobs.{JOB}")
    job = jobs.get(JOB)
    if job is None:
        problems.append(f"no jobs.{JOB}")
        return
    where = f"jobs.{JOB}"
    if needs_of(job) != [needed]:
        problems.append(f"{where} needs {needs_of(job)}, expected "
                        f"[{needed!r}]")
    steps = steps_using(job, METADATA)
    if len(steps) != 1:
        problems.append(f"{where} has {len(steps)} {METADATA} steps, "
                        "expected 1")
        return
    step = steps[0]
    if step.get("id") != STEP_ID:
        problems.append(f"{where} metadata step id is {step.get('id')!r}, "
                        f"expected {STEP_ID!r}")
    if step.get("with") != METADATA_WITH:
        problems.append(f"{where} metadata step with: is "
                        f"{step.get('with')!r}, expected {METADATA_WITH!r}")
    outputs = job.get("outputs") or {}
    if outputs.get("build_version") != BUILD_VERSION_OUTPUT:
        problems.append(f"{where} output build_version is "
                        f"{outputs.get('build_version')!r}, expected "
                        f"{BUILD_VERSION_OUTPUT!r}")
    if matrix_output not in outputs:
        problems.append(f"{where} has no {matrix_output} output")
    for output, source in BUILD_METADATA.values():
        expected = OPEN + f"steps.{STEP_ID}.outputs.{source}" + CLOSE
        if outputs.get(output) != expected:
            problems.append(f"{where} output {output} is "
                            f"{outputs.get(output)!r}, expected {expected!r}")
    later = job["steps"][job["steps"].index(step) + 1:]
    warns = [s for s in later if env_reads(s, FALLBACK)
             and "::warning::" in str(s.get("run", ""))]
    if len(warns) != 1:
        problems.append(f"{where} has no step warning on the "
                        "requires-python fallback")
    if name in STANDARD:
        if outputs.get(matrix_output) != MATRIX_SOURCE:
            problems.append(f"{where} output {matrix_output} is "
                            f"{outputs.get(matrix_output)!r}, expected "
                            f"{MATRIX_SOURCE!r}")
        checks = [s for s in later if env_reads(s, MATRIX_SOURCE)
                  and s.get("if") is None
                  and "::error::" in str(s.get("run", ""))
                  and "exit 1" in str(s.get("run", ""))]
        if len(checks) != 1:
            problems.append(f"{where} has no step failing on an unusable "
                            "matrix")


def matrix_source(job):
    """The expression giving the job's Python versions, or None."""
    matrix = (job.get("strategy") or {}).get("matrix")
    if isinstance(matrix, dict):
        return matrix.get("python-version")
    return matrix


def check_consumers(name, doc, problems):
    _, _, matrix_expr = WORKFLOWS[name]
    jobs = doc.get("jobs") or {}
    for text in strings(doc):
        if RETIRED.search(text):
            problems.append(f"an expression reads python-build's matrix "
                            f"or build version: {text!r}")
    for job_id, job in jobs.items():
        where = f"jobs.{job_id}"
        source = matrix_source(job)
        if source is not None and source != matrix_expr:
            problems.append(f"{where} Python matrix is {source!r}, "
                            f"expected {matrix_expr!r}")
        reads_metadata = any(f"needs.{JOB}." in text
                             for text in strings(job))
        if reads_metadata and JOB not in needs_of(job):
            problems.append(f"{where} reads {JOB} but does not need it")
        for action in (BUILD, SBOM):
            for step in steps_using(job, action):
                version = (step.get("with") or {}).get("python_version")
                allowed = {BUILD_VERSION}
                if source == matrix_expr:
                    allowed.add(LEG_VERSION)
                if version not in allowed:
                    problems.append(f"{where} passes {action} python_version "
                                    f"{version!r}, expected one of "
                                    f"{sorted(allowed)}")
        for step in steps_using(job, BUILD):
            passed = step.get("with") or {}
            for key, (output, _) in BUILD_METADATA.items():
                expected = OPEN + f"needs.{JOB}.outputs.{output}" + CLOSE
                if passed.get(key) != expected:
                    problems.append(f"{where} passes {BUILD} {key} "
                                    f"{passed.get(key)!r}, expected "
                                    f"{expected!r}")
    builds = [j for j, job in jobs.items() if steps_using(job, BUILD)]
    if not builds:
        problems.append(f"no job calls {BUILD}")


def audit_steps(doc):
    return [(job_id, step) for job_id, job in (doc.get("jobs") or {}).items()
            for step in steps_using(job, AUDIT)]


def check_audit(name, doc, problems):
    jobs = doc.get("jobs") or {}
    calls = audit_steps(doc)
    if not calls:
        problems.append(f"no job calls {AUDIT}")
    source = ARTEFACT_JOB.get(name)
    uploads = {(step.get("with") or {}).get("artefact_name")
               for job in jobs.values() for step in steps_using(job, BUILD)}
    for job_id, step in calls:
        where = f"jobs.{job_id}"
        passed = (step.get("with") or {}).get("artefact_name")
        if not passed:
            problems.append(f"{where} passes {AUDIT} no artefact_name, so "
                            f"the action runs its own copy of {METADATA}")
        elif source is None:
            if passed not in uploads:
                problems.append(f"{where} passes {AUDIT} artefact_name "
                                f"{passed!r}, a name no {BUILD} step is "
                                "passed")
        else:
            expected = OPEN + f"needs.{source}.outputs.artefact_name" + CLOSE
            if passed != expected:
                problems.append(f"{where} passes {AUDIT} artefact_name "
                                f"{passed!r}, expected {expected!r}")
            elif source not in needs_of(jobs[job_id]):
                problems.append(f"{where} reads {source} but does not "
                                "need it")


def check(name, doc):
    """Return the list of problems in one workflow."""
    problems = []
    check_metadata_job(name, doc, problems)
    check_consumers(name, doc, problems)
    check_audit(name, doc, problems)
    return problems


def check_testing(doc):
    """Return the problems in testing.yaml's copy of the step."""
    problems = []
    steps = [s for job in (doc.get("jobs") or {}).values()
             for s in steps_using(job, METADATA)]
    if len(steps) != 1:
        problems.append(f"{len(steps)} {METADATA} steps, expected 1")
        return problems
    step = steps[0]
    if step.get("with") != FIXTURE_WITH:
        problems.append(f"{METADATA} step with: is {step.get('with')!r}, "
                        f"expected {FIXTURE_WITH!r}")
    return problems


def testing_mutants(doc):
    """Yield (label, mutated doc) for testing.yaml."""
    def step(d):
        return [s for job in d["jobs"].values()
                for s in steps_using(job, METADATA)][0]

    def doc_only(label, mutate):
        d = copy.deepcopy(doc)
        mutate(d)
        return label, d

    def drop_project_type(d):
        del step(d)["with"]["project_type"]
    yield doc_only("with: project_type dropped", drop_project_type)

    def change_input(d):
        step(d)["with"]["verbose"] = False
    yield doc_only("with: input changed", change_input)

    def detect_version(d):
        step(d)["with"]["use_version_extract"] = True
    yield doc_only("with: version detection on", detect_version)

    def add_input(d):
        step(d)["with"]["python_version"] = "3.12"
    yield doc_only("with: input added", add_input)


def metadata_step(doc):
    return steps_using(doc["jobs"][JOB], METADATA)[0]


def build_job(doc):
    return [job for job in doc["jobs"].values() if steps_using(job, BUILD)][0]


def build_step(doc):
    return steps_using(build_job(doc), BUILD)[0]


def sbom_step(doc):
    return steps_using(doc["jobs"]["sbom"], SBOM)[0]


def mutants(name, doc):
    """Yield (label, mutated doc) for one workflow."""
    _, matrix_output, _ = WORKFLOWS[name]

    def doc_only(label, mutate):
        d = copy.deepcopy(doc)
        mutate(d)
        return label, d

    def drop_job(d):
        del d["jobs"][JOB]
    yield doc_only("python-metadata job dropped", drop_job)

    def rename_job(d):
        d["jobs"]["project-metadata"] = d["jobs"].pop(JOB)
    yield doc_only("python-metadata job renamed", rename_job)

    def wrong_needs(d):
        d["jobs"][JOB]["needs"] = "repository-metadata"
    yield doc_only("python-metadata needs another job", wrong_needs)

    def rename_step(d):
        metadata_step(d)["id"] = "meta"
    yield doc_only("metadata step id changed", rename_step)

    def drop_input(d):
        del metadata_step(d)["with"]["use_version_extract"]
    yield doc_only("with: input dropped", drop_input)

    def detect_version(d):
        metadata_step(d)["with"]["use_version_extract"] = True
    yield doc_only("with: version detection on", detect_version)

    def drop_project_type(d):
        del metadata_step(d)["with"]["project_type"]
    yield doc_only("with: project_type dropped", drop_project_type)

    def change_input(d):
        metadata_step(d)["with"]["path_prefix"] = "."
    yield doc_only("with: input changed", change_input)

    def add_input(d):
        metadata_step(d)["with"]["python_version"] = "3.12"
    yield doc_only("with: input added", add_input)

    def second_call(d):
        d["jobs"]["python-build"]["steps"].insert(
            0, copy.deepcopy(metadata_step(d)))
    yield doc_only("second metadata call", second_call)

    def wrong_build_output(d):
        d["jobs"][JOB]["outputs"]["build_version"] = (
            OPEN + f"steps.{STEP_ID}.outputs.python_version" + CLOSE)
    yield doc_only("build_version output rebound", wrong_build_output)

    def drop_matrix_output(d):
        del d["jobs"][JOB]["outputs"][matrix_output]
    yield doc_only("matrix output dropped", drop_matrix_output)

    def drop_warning(d):
        steps = d["jobs"][JOB]["steps"]
        for s in steps:
            (s.get("env") or {}).pop("REQUIRES_PYTHON_FALLBACK", None)
    yield doc_only("fallback warning dropped", drop_warning)

    def build_version_dropped(d):
        del build_step(d)["with"]["python_version"]
    yield doc_only("python-build-action python_version dropped",
                   build_version_dropped)

    def build_version_literal(d):
        build_step(d)["with"]["python_version"] = "3.12"
    yield doc_only("python-build-action python_version literal",
                   build_version_literal)

    def sbom_from_build(d):
        sbom_step(d)["with"]["python_version"] = (
            OPEN + "needs.python-build.outputs.build_python_version" + CLOSE)
    yield doc_only("sbom reads python-build", sbom_from_build)

    def sbom_needs_dropped(d):
        d["jobs"]["sbom"]["needs"] = [
            n for n in needs_of(d["jobs"]["sbom"]) if n != JOB]
    yield doc_only("sbom does not need python-metadata", sbom_needs_dropped)

    def tests_from_build(d):
        d["jobs"]["python-tests"]["strategy"]["matrix"] = (
            OPEN + "fromJson(needs.python-build.outputs.matrix_json)" + CLOSE)
    yield doc_only("tests matrix reads python-build", tests_from_build)

    def audit_literal(d):
        d["jobs"]["python-audit"]["strategy"]["matrix"] = {
            "python-version": ["3.12"]}
    yield doc_only("audit matrix literal", audit_literal)

    def tests_needs_dropped(d):
        d["jobs"]["python-tests"]["needs"] = [
            n for n in needs_of(d["jobs"]["python-tests"]) if n != JOB]
    yield doc_only("tests do not need python-metadata", tests_needs_dropped)

    def stray_output(d):
        d["jobs"]["cbom"].setdefault("env", {})["PY"] = (
            OPEN + "needs.python-build.outputs.build_python_version" + CLOSE)
    yield doc_only("stray read of python-build's build version",
                   stray_output)

    for key, (output, _) in BUILD_METADATA.items():
        def output_dropped(d, output=output):
            del d["jobs"][JOB]["outputs"][output]
        yield doc_only(f"{output} output dropped", output_dropped)

        def input_dropped(d, key=key):
            del build_step(d)["with"][key]
        yield doc_only(f"python-build-action {key} dropped", input_dropped)

    def output_rebound(d):
        d["jobs"][JOB]["outputs"]["project_name"] = (
            OPEN + f"steps.{STEP_ID}.outputs.python_package_name" + CLOSE)
    yield doc_only("project_name output rebound", output_rebound)

    def input_literal(d):
        build_step(d)["with"]["python_versioning_type"] = "static"
    yield doc_only("python-build-action python_versioning_type literal",
                   input_literal)

    def audit_call_dropped(d):
        for job_id, step in audit_steps(d):
            d["jobs"][job_id]["steps"].remove(step)
    yield doc_only("python-audit-action call dropped", audit_call_dropped)

    def audit_name_dropped(d):
        for _, step in audit_steps(d):
            del step["with"]["artefact_name"]
    yield doc_only("audit artefact_name dropped", audit_name_dropped)

    def audit_name_empty(d):
        for _, step in audit_steps(d):
            step["with"]["artefact_name"] = ""
    yield doc_only("audit artefact_name empty", audit_name_empty)

    def audit_name_from_metadata(d):
        for _, step in audit_steps(d):
            step["with"]["artefact_name"] = (
                OPEN + f"needs.{JOB}.outputs.project_name" + CLOSE)
    yield doc_only("audit artefact_name read from python-metadata",
                   audit_name_from_metadata)

    if name in ARTEFACT_JOB:
        def audit_needs_dropped(d):
            for job_id, _ in audit_steps(d):
                job = d["jobs"][job_id]
                job["needs"] = [n for n in needs_of(job)
                                if n != ARTEFACT_JOB[name]]
        yield doc_only("audit does not need the job that names its artefact",
                       audit_needs_dropped)

    if name in STANDARD:
        def drop_check(d):
            steps = d["jobs"][JOB]["steps"]
            d["jobs"][JOB]["steps"] = [
                s for s in steps if not env_reads(s, MATRIX_SOURCE)]
        yield doc_only("matrix check dropped", drop_check)

        def soften_check(d):
            for s in d["jobs"][JOB]["steps"]:
                if env_reads(s, MATRIX_SOURCE):
                    s["run"] = s["run"].replace("exit 1", "exit 0")
        yield doc_only("matrix check does not fail", soften_check)
    else:
        def build_leg_literal(d):
            build_job(d)["strategy"]["matrix"]["python-version"] = ["3.12"]
        yield doc_only("build legs use a literal matrix", build_leg_literal)


root = pathlib.Path(sys.argv[1])
failures = 0
loaded = {}
sources = {}
for name in WORKFLOWS:
    path = root / name
    if not path.is_file():
        print(f"::error::{path} is missing")
        failures += 1
        continue
    sources[name] = path.read_text(encoding="utf-8")
    doc = yaml.safe_load(sources[name])
    loaded[name] = doc
    problems = check(name, doc)
    for problem in problems:
        print(f"::error file=.github/workflows/{name}::{problem}")
    failures += len(problems)

for name, doc in loaded.items():
    if check(name, doc):
        continue
    caught = total = 0
    for label, mutant_doc in mutants(name, doc):
        total += 1
        if check(name, mutant_doc):
            caught += 1
        else:
            print(f"::error::mutant of {name} not caught: {label}")
    print(f"Mutants of {name} caught: {caught}/{total}")
    failures += total - caught

testing_path = root / TESTING
if not testing_path.is_file():
    print(f"::error::{testing_path} is missing")
    failures += 1
else:
    sources[TESTING] = testing_path.read_text(encoding="utf-8")
    doc = yaml.safe_load(sources[TESTING])
    problems = check_testing(doc)
    for problem in problems:
        print(f"::error file=.github/workflows/{TESTING}::{problem}")
    failures += len(problems)
    if not problems:
        caught = total = 0
        for label, mutant_doc in testing_mutants(doc):
            total += 1
            if check_testing(mutant_doc):
                caught += 1
            else:
                print(f"::error::mutant of {TESTING} not caught: {label}")
        print(f"Mutants of {TESTING} caught: {caught}/{total}")
        failures += total - caught

for action, floor in ((METADATA, METADATA_FLOOR), (BUILD, BUILD_FLOOR)):
    pin_problems = check_pins(sources, action, floor, compose)
    if not pin_problems and not failures:
        pin_problems = pin_self_tests(sources, action, floor, compose)
        if not pin_problems:
            print(f"{action} pin self-tests passed")
    for problem in pin_problems:
        print(f"::error::{problem}")
    failures += len(pin_problems)
if failures:
    print(f"{failures} problem(s) in the Python metadata contract ❌")
    sys.exit(1)
print(f"{len(loaded)} workflow(s) take their Python versions from "
      f"{JOB} ✅")
PYEOF
