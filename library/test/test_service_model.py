"""Bundled service model tests: is it in the package, and can a shell point at it.

The package bundles the Assurance service model the SDK needs, and
AWS_DATA_PATH must point at it before Python starts. An editable install
resolves back to the source tree, so the model is found whether or not it is
declared as package data. A missing declaration shows only in an installed
wheel, on the first command.
"""

from __future__ import annotations

import ast
import json
import os
import re
import subprocess
import sys
from pathlib import Path

from assurance import service_model

_SRC = Path(__file__).resolve().parent.parent / "assurance"


def test_model_ships_where_botocore_looks_for_it():
    """The layout botocore requires: <data path>/<service>/<version>/service-2.json."""
    path = service_model.model_path()
    service_2 = path / service_model.SERVICE_NAME / service_model.API_VERSION / "service-2.json"
    assert service_2.is_file()
    # and it is a service model, not an arbitrary file that happens to be there
    doc = json.loads(service_2.read_text())
    assert doc["metadata"]["apiVersion"] == service_model.API_VERSION


def test_model_path_is_independent_of_the_working_directory(tmp_path, monkeypatch):
    """Resolved from the package, not $PWD. A $PWD-relative AWS_DATA_PATH
    works only from a checkout root and fails from a wheel or any other
    directory.
    """
    before = service_model.model_path()
    monkeypatch.chdir(tmp_path)
    assert service_model.model_path() == before


def test_missing_model_is_named_rather_than_implied(monkeypatch, tmp_path):
    monkeypatch.setattr(service_model, "_DATA_DIR", tmp_path / "absent")
    try:
        service_model.model_path()
    except service_model.ModelNotFound as e:
        assert "no Assurance service model" in str(e)
    else:  # pragma: no cover - the point of the test
        raise AssertionError("a missing model must not be reported as success")


def test_is_on_data_path_recognises_our_directory():
    ours = str(service_model.model_path())
    assert service_model.is_on_data_path({"AWS_DATA_PATH": ours})
    # among several entries, and spelled non-canonically
    crowded = os.pathsep.join(["/tmp/other", ours + "/.", "/tmp/more"])
    assert service_model.is_on_data_path({"AWS_DATA_PATH": crowded})


def test_is_on_data_path_is_false_when_unset_or_elsewhere():
    assert not service_model.is_on_data_path({})
    assert not service_model.is_on_data_path({"AWS_DATA_PATH": ""})
    assert not service_model.is_on_data_path({"AWS_DATA_PATH": "/tmp/somewhere-else"})


def test_a_symlinked_model_directory_still_matches(monkeypatch, tmp_path):
    """Both sides of the comparison must be canonical, not just the env
    entry. `_DATA_DIR` resolves `__file__` and then appends `aws_models`, so
    the final component is not canonicalised; reached through a symlink, a
    correctly exported AWS_DATA_PATH would not match and `remedy` would tell
    the operator to export a variable they had already exported.
    """
    real = tmp_path / "real"
    # A real model file, so `remedy` reaches the is_on_data_path branch
    # rather than "model not found", which also lacks the export text and
    # would make the last assertion pass for the wrong reason.
    service_2 = real / service_model.SERVICE_NAME / service_model.API_VERSION / "service-2.json"
    service_2.parent.mkdir(parents=True)
    service_2.write_text("{}")
    link = tmp_path / "linked"
    link.symlink_to(real)

    monkeypatch.setattr(service_model, "_DATA_DIR", link)
    assert service_model.is_on_data_path({"AWS_DATA_PATH": str(real)})
    assert service_model.is_on_data_path({"AWS_DATA_PATH": str(link)})

    # and the remedy text does not tell them to export what is already exported
    monkeypatch.setenv("AWS_DATA_PATH", str(real))
    remedy = service_model.remedy()
    assert "export AWS_DATA_PATH=" not in remedy
    assert "once, at import" in remedy, f"wrong branch: {remedy}"


def test_a_garbage_data_path_does_not_raise(monkeypatch):
    """These run while reporting someone else's error; raising would hide it."""
    junk = ("\x00bad", "~nosuchuser/x", ":::", "relative/thing", os.pathsep * 4)
    for value in junk:
        assert service_model.is_on_data_path({"AWS_DATA_PATH": value}) is False

    # remedy() reads the real environment, and os.environ itself refuses a
    # null byte, so that one is unreachable there and only checked above.
    for value in (v for v in junk if "\x00" not in v):
        monkeypatch.setenv("AWS_DATA_PATH", value)
        assert isinstance(service_model.remedy(), str)


def test_remedy_distinguishes_the_two_causes(monkeypatch):
    """One error, two opposite fixes. Saying the wrong one sends them backwards."""
    monkeypatch.delenv("AWS_DATA_PATH", raising=False)
    unset = service_model.remedy()
    assert "export AWS_DATA_PATH=" in unset

    monkeypatch.setenv("AWS_DATA_PATH", str(service_model.model_path()))
    already = service_model.remedy()
    assert "export AWS_DATA_PATH=" not in already
    assert "once, at import" in already


#: Every Assurance operation the library is allowed to invoke, and why.
#: Nothing here removes or overwrites customer records: two writes that add,
#: one that starts an assessment, four reads.
PERMITTED_CALLS = {
    "list_control_groups",   # read  - resolve a control group to its controls
    "list_controls",         # read  - resolve --all-controls
    "list_comments",         # read  - per-control comment summaries
    "batch_get_comment",     # read  - comment bodies
    "put_evidence",          # write - adds an evidence record
    "update_evidence",       # write - re-states the control link after an
                             #         upload. Idempotent for an already-linked
                             #         control; no version bump.
    "get_evidence",          # read  - existence + control linkage of an
                             #         evidence id. What lets a repeated link
                             #         cost one read instead of a fetch, a
                             #         render, an upload and an assessment.
    "start_assessment",      # write - starts an assessment
}


def test_library_calls_only_permitted_operations():
    """The library calls only operations in PERMITTED_CALLS. The model also
    describes `CreateComment` (used by the live tests) and `GetAssessment`
    (troubleshooting), which the library never calls.
    """
    called = set()
    for py in _SRC.rglob("*.py"):
        for node in ast.walk(ast.parse(py.read_text())):
            # self._api.list_controls -> Attribute(attr='list_controls',
            #                                      value=Attribute(attr='_api'))
            if (isinstance(node, ast.Attribute)
                    and isinstance(node.value, ast.Attribute)
                    and node.value.attr == "_api"):
                called.add(node.attr)

    assert called, "found no service calls at all - the pattern stopped matching"
    unexpected = called - PERMITTED_CALLS
    assert not unexpected, (
        f"new Assurance operation(s) called: {sorted(unexpected)}. If intended, "
        f"add them to PERMITTED_CALLS with a note on what they do; destructive "
        f"operations need a deliberate decision, not a passing test."
    )


def test_only_one_module_constructs_an_assurance_client():
    """Closes the gap in the test above: it matches `_api.<operation>`, so a
    second client built anywhere else would carry the same operations and
    match nothing. Constrain where a client may be constructed as well.
    """
    def builds_a_client(source: str) -> bool:
        for node in ast.walk(ast.parse(source)):
            if not isinstance(node, ast.Call) or not node.args:
                continue
            fn = node.func
            name = fn.attr if isinstance(fn, ast.Attribute) else getattr(fn, "id", None)
            first = node.args[0]
            if (name == "client" and isinstance(first, ast.Constant)
                    and first.value == "assurance"):
                return True
        return False

    # Parsed rather than grepped: a docstring that mentions
    # boto3.client("assurance") while explaining the bundled model is prose,
    # not a construction, and a textual match cannot tell the difference.
    constructors = {
        py.relative_to(_SRC).as_posix()
        for py in _SRC.rglob("*.py")
        if builds_a_client(py.read_text())
    }
    assert constructors == {"assurance.py"}, (
        f"an Assurance client is constructed in {sorted(constructors)}; "
        f"PERMITTED_CALLS only constrains calls made through assurance.py"
    )


def test_model_covers_every_operation_the_library_calls():
    """Every operation the library calls is described by the bundled model;
    a call the model does not describe fails only at runtime.
    """
    path = service_model.model_path()
    doc = json.loads(
        (path / service_model.SERVICE_NAME / service_model.API_VERSION / "service-2.json").read_text()
    )
    described = {
        # botocore maps PascalCase operation names to snake_case methods
        re.sub(r"(?<!^)(?=[A-Z])", "_", name).lower()
        for name in doc["operations"]
    }
    missing = PERMITTED_CALLS - described
    assert not missing, f"library calls operations absent from the model: {sorted(missing)}"


def _printed_model_path(argv: list[str]) -> str:
    return subprocess.run(
        argv, capture_output=True, text=True, check=True
    ).stdout.strip()


def _assert_usable(printed: str) -> None:
    """A printed path is correct if it works, not if it matches this process.

    Not compared against `service_model.model_path()`: under pytest `src/` is
    on sys.path, so an in-process import and a subprocess can resolve the
    package from different places (source tree vs site-packages), and they
    diverge in a non-editable install, which is what a customer has.

    What the docs promise is that
    `export AWS_DATA_PATH="$(assurance-evidence-import-model-path)"` gives botocore
    something it can load, so that is asserted directly by constructing a
    real client in a clean subprocess. No credentials needed; constructing a
    client is offline.
    """
    assert printed, "printed nothing"
    root = Path(printed)
    assert root.is_dir(), f"not a directory: {printed}"
    assert (root / service_model.SERVICE_NAME / service_model.API_VERSION / "service-2.json").is_file(), \
        f"no service model under {printed}"

    proof = subprocess.run(
        [sys.executable, "-c",
         "import boto3;"
         "c = boto3.client('assurance', region_name='us-east-1',"
         " endpoint_url='https://assurance.us-east-1.api.aws');"
         "print(len(c.meta.service_model.operation_names))"],
        env={**os.environ, "AWS_DATA_PATH": printed},
        capture_output=True, text=True,
    )
    assert proof.returncode == 0, (
        f"botocore could not load the model this command printed:\n{proof.stderr}")
    assert int(proof.stdout.strip()) > 0


def test_model_path_module_prints_a_usable_path():
    """`python -m assurance.service_model`, for anyone not using the console script."""
    _assert_usable(_printed_model_path([sys.executable, "-m", "assurance.service_model"]))


def test_model_path_console_script_prints_a_usable_path():
    """The exact command the README tells an operator to run.

    Skipped rather than failed when the package is on sys.path without having been
    installed -- then the console script legitimately does not exist yet.
    """
    script = Path(sys.executable).with_name("assurance-evidence-import-model-path")
    if not script.exists():  # pragma: no cover - depends how the suite was invoked
        import pytest
        pytest.skip("package not pip-installed in this environment")
    _assert_usable(_printed_model_path([str(script)]))
