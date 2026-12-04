#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation
#
# Contract check for APT over HTTPS ahead of the setup_script hook.
#
# The multi-arch workflows run a consumer's setup_script, where native
# packages get installed. On a GitHub-hosted Linux runner every job
# that runs it first switches APT to HTTPS with
# apt-https-enforce-action. This script holds, in both multi-arch
# workflows, that every job with a 'Run setup script' step has exactly
# one call to the action, placed before the script is validated or
# run; that the call carries the expected condition, compared without
# regard to whitespace, and passes the organisation's fallback switch
# and nothing else; that no job without the script calls the action;
# and that every call shares one pinned commit with a version comment.
# It then mutates a copy of each workflow in each way the check must
# catch and expects each mutant to fail, so a check that silently
# passes everything fails here too.
#
# Usage: bash tests/test-setup-script-apt.sh [<workflows-dir>]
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

APT = "lfreleng-actions/apt-https-enforce-action"
# The first release, which takes http_fallback_override.
APT_FLOOR = (0, 0, 1)
WORKFLOWS = ("build-test-multiarch.yaml", "build-test-release-multiarch.yaml")
RUN = "Run setup script"
VALIDATE = "Validate setup script path"
CONDITION = ("inputs.setup_script != '' && runner.os == 'Linux' "
             "&& runner.environment == 'github-hosted'")
# Split so a workflow running this script leaves the expressions
# unexpanded
OPEN = "$" + "{{ "
CLOSE = " }" + "}"
# The emergency switch alone: http_fallback would allow HTTP on every
# run, not only when the organisation turns the switch on.
APT_WITH = {"http_fallback_override": OPEN + "vars.APT_HTTP_FALLBACK" + CLOSE}


def squash(text):
    return re.sub(r"\s+", "", str(text))


def uses_name(step):
    return str((step or {}).get("uses", "")).split("@", 1)[0]


def indexes(steps, test):
    return [i for i, step in enumerate(steps) if test(step)]


def check(doc):
    """Return the list of problems in one workflow."""
    problems = []
    runners = 0
    for job_id, job in (doc.get("jobs") or {}).items():
        where = f"jobs.{job_id}"
        steps = job.get("steps") or []
        runs = indexes(steps, lambda s: s.get("name") == RUN)
        calls = indexes(steps, lambda s: uses_name(s) == APT)
        if not runs:
            if calls:
                problems.append(f"{where} calls {APT} but runs no setup "
                                "script")
            continue
        runners += 1
        if len(calls) != 1:
            problems.append(f"{where} has {len(calls)} {APT} steps, "
                            "expected 1")
            continue
        index = calls[0]
        step = steps[index]
        first = min(runs + indexes(steps,
                                   lambda s: s.get("name") == VALIDATE))
        if index > first:
            problems.append(f"{where} calls {APT} after "
                            f"{steps[first].get('name')!r}")
        if squash(step.get("if")) != squash(CONDITION):
            problems.append(f"{where} {APT} if: is {step.get('if')!r}, "
                            f"expected {CONDITION!r}")
        if step.get("with") != APT_WITH:
            problems.append(f"{where} {APT} with: is {step.get('with')!r}, "
                            f"expected {APT_WITH!r}")
    if not runners:
        problems.append(f"no job has a {RUN!r} step")
    return problems


def apt_step(doc, job_id):
    return [s for s in doc["jobs"][job_id]["steps"] if uses_name(s) == APT][0]


def mutants(doc):
    """Yield (label, mutated doc) for one workflow."""
    jobs = doc["jobs"]
    runners = [j for j, job in jobs.items()
               if any(s.get("name") == RUN for s in job.get("steps") or [])]
    others = [j for j in jobs if j not in runners]

    def doc_only(label, mutate):
        d = copy.deepcopy(doc)
        mutate(d)
        return label, d

    for job_id in runners:
        def drop(d, job_id=job_id):
            d["jobs"][job_id]["steps"].remove(apt_step(d, job_id))
        yield doc_only(f"step taken out of {job_id}", drop)

    job_id = runners[0]

    def after_validate(d):
        steps = d["jobs"][job_id]["steps"]
        step = apt_step(d, job_id)
        steps.remove(step)
        names = [s.get("name") for s in steps]
        steps.insert(names.index(VALIDATE) + 1, step)
    yield doc_only("step after the setup script check", after_validate)

    def after_run(d):
        steps = d["jobs"][job_id]["steps"]
        step = apt_step(d, job_id)
        steps.remove(step)
        names = [s.get("name") for s in steps]
        steps.insert(names.index(RUN) + 1, step)
    yield doc_only("step after the setup script", after_run)

    def duplicate(d):
        steps = d["jobs"][job_id]["steps"]
        steps.insert(0, copy.deepcopy(apt_step(d, job_id)))
    yield doc_only("step called twice", duplicate)

    def unconditional(d):
        del apt_step(d, job_id)["if"]
    yield doc_only("condition dropped", unconditional)

    for clause in ("inputs.setup_script != '' && ",
                   " && runner.os == 'Linux'",
                   " && runner.environment == 'github-hosted'"):
        def narrow(d, clause=clause):
            apt_step(d, job_id)["if"] = CONDITION.replace(clause, "", 1)
        yield doc_only(f"condition loses {clause.strip(' &')!r}", narrow)

    def self_hosted(d):
        apt_step(d, job_id)["if"] = CONDITION.replace("github-hosted",
                                                      "self-hosted")
    yield doc_only("condition names self-hosted runners", self_hosted)

    def no_with(d):
        del apt_step(d, job_id)["with"]
    yield doc_only("with: dropped", no_with)

    def literal_override(d):
        apt_step(d, job_id)["with"]["http_fallback_override"] = "true"
    yield doc_only("fallback override literal", literal_override)

    def fallback_on(d):
        apt_step(d, job_id)["with"]["http_fallback"] = "true"
    yield doc_only("HTTP fallback always on", fallback_on)

    if others:
        def stray(d):
            d["jobs"][others[0]].setdefault("steps", []).insert(
                0, copy.deepcopy(apt_step(d, job_id)))
        yield doc_only(f"step added to {others[0]}", stray)

    def no_script(d):
        for j in runners:
            d["jobs"][j]["steps"] = [s for s in d["jobs"][j]["steps"]
                                     if s.get("name") != RUN]
    yield doc_only("no job runs a setup script", no_script)


def accepted(doc):
    """Yield (label, doc) variants the check must accept."""
    d = copy.deepcopy(doc)
    for job in d["jobs"].values():
        for step in job.get("steps") or []:
            if uses_name(step) == APT:
                step["if"] = "  " + CONDITION.replace(" && ", "\n  &&  ")
    yield "condition rewrapped", d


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
    problems = check(doc)
    for problem in problems:
        print(f"::error file=.github/workflows/{name}::{problem}")
    failures += len(problems)

for name, doc in loaded.items():
    if check(doc):
        continue
    caught = total = 0
    for label, mutant_doc in mutants(doc):
        total += 1
        if check(mutant_doc):
            caught += 1
        else:
            print(f"::error::mutant of {name} not caught: {label}")
    print(f"Mutants of {name} caught: {caught}/{total}")
    failures += total - caught
    for label, variant in accepted(doc):
        if found := check(variant):
            print(f"::error::{name} {label} rejected: {found}")
            failures += 1

pin_problems = check_pins(sources, APT, APT_FLOOR, compose)
if not pin_problems and not failures:
    pin_problems = pin_self_tests(sources, APT, APT_FLOOR, compose)
    if not pin_problems:
        print(f"{APT} pin self-tests passed")
for problem in pin_problems:
    print(f"::error::{problem}")
failures += len(pin_problems)
if failures:
    print(f"{failures} problem(s) in the setup script APT contract ❌")
    sys.exit(1)
print(f"{len(loaded)} workflow(s) switch APT to HTTPS before the setup "
      "script ✅")
PYEOF
