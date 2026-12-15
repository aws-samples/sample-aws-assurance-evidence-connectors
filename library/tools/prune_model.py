#!/usr/bin/env python3
"""Reduce the bundled Assurance model to the operations this library calls.

The model is sideloaded into a wheel that installs from public PyPI, so every
operation it describes is an operation shipped to every customer. Assurance is
not generally available: describing its full surface would publish the shapes of
an unreleased service, and would hand a customer a client able to make
destructive calls this library never makes.

So the model carries exactly the operations in ``PERMITTED_CALLS`` and the
shapes those operations reach transitively. Two existing tests keep that honest
from both directions: ``test_library_calls_only_permitted_operations`` fails if
the library calls something not on the list, and
``test_model_covers_every_operation_the_library_calls`` fails if the model stops
describing something the library calls.

Run from the package root:

    python3 tools/prune_model.py --check     report, change nothing
    python3 tools/prune_model.py --write     rewrite the model in place
"""

from __future__ import annotations

import argparse
import json
import pathlib
import re
import sys

PACKAGE_ROOT = pathlib.Path(__file__).resolve().parent.parent
MODEL = PACKAGE_ROOT / "assurance" / "aws_models" / "assurance" / "2022-07-26" / "service-2.json"

#: Operations the library calls, as PascalCase model names. Mirrors
#: PERMITTED_CALLS in test/test_service_model.py, which is the pinned source of truth
#: and is checked against this set on every run.
LIBRARY_CALLS = {
    "BatchGetComment",
    "GetEvidence",
    "ListComments",
    "ListControlGroups",
    "ListControls",
    "StartAssessment",
    "UpdateEvidence",
    "PutEvidence",
}

#: Operations no library code path calls, kept because a test does.
#:
#: The live end-to-end tests seed a comment to assess against, and CreateComment
#: is the only way to do that -- the CLI can read control comments but cannot
#: write one. Dropping it would leave the full loop (comment -> fetch -> upload
#: -> assess) unverifiable against a real environment, which is the only place
#: the model/deployment skew this package works around actually shows up.
#:
#: Deliberately not added to PERMITTED_CALLS: that list constrains what the
#: *library* may call, and the library must never create a comment. Widening it
#: would retire a guard to satisfy a test.
#:
#: GetAssessment is here for a different reason: no library path calls it either
#: -- the bridge starts an assessment and records the id, and never polls the
#: outcome -- but it is retained so an operator debugging a run can call it
#: through the sideloaded model, which is the only way to reach the service
#: without a generally-available SDK. Kept by an explicit decision rather than by
#: accident; the method that used to call it was dead and has been removed.
TEST_ONLY_CALLS = {"CreateComment", "GetAssessment"}

KEEP = LIBRARY_CALLS | TEST_ONLY_CALLS


def permitted_calls_from_tests() -> set[str]:
    """Read PERMITTED_CALLS from the test module and convert to model names.

    Parsed rather than imported: importing the test module pulls pytest and the
    package, and this script must run before the package is necessarily
    installed.
    """
    text = (PACKAGE_ROOT / "test" / "test_service_model.py").read_text()
    block = re.search(r"PERMITTED_CALLS\s*=\s*\{(.*?)\}", text, re.S)
    if not block:
        raise SystemExit("could not find PERMITTED_CALLS in test/test_service_model.py")
    snake = set(re.findall(r'"([a-z_]+)"', block.group(1)))
    return {"".join(p.title() for p in name.split("_")) for name in snake}


def referenced_shapes(doc: dict, operations: set[str]) -> set[str]:
    """Every shape reachable from the kept operations, transitively.

    A missing shape is not a soft failure: botocore raises while building the
    client, so the closure has to be complete rather than approximately right.
    """
    shapes = doc["shapes"]
    seen: set[str] = set()
    queue: list[str] = []

    for name in operations:
        op = doc["operations"][name]
        for key in ("input", "output"):
            if key in op:
                queue.append(op[key]["shape"])
        for err in op.get("errors", []):
            queue.append(err["shape"])

    while queue:
        name = queue.pop()
        if name in seen:
            continue
        seen.add(name)
        shape = shapes.get(name)
        if shape is None:
            raise SystemExit(f"model references undefined shape: {name}")
        for member in shape.get("members", {}).values():
            queue.append(member["shape"])
        for key in ("member", "key", "value"):
            if key in shape:
                queue.append(shape[key]["shape"])
    return seen


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--check", action="store_true", help="report, change nothing")
    group.add_argument("--write", action="store_true", help="rewrite the model in place")
    args = parser.parse_args()

    doc = json.loads(MODEL.read_text())

    expected = permitted_calls_from_tests()
    if expected != LIBRARY_CALLS:
        raise SystemExit(
            "LIBRARY_CALLS disagrees with PERMITTED_CALLS in test/test_service_model.py.\n"
            f"  only in LIBRARY_CALLS:   {sorted(LIBRARY_CALLS - expected)}\n"
            f"  only in PERMITTED_CALLS: {sorted(expected - LIBRARY_CALLS)}\n"
            "Reconcile them: the test is the source of truth."
        )

    absent = KEEP - set(doc["operations"])
    if absent:
        raise SystemExit(f"model does not describe required operations: {sorted(absent)}")

    keep_shapes = referenced_shapes(doc, KEEP)
    dropped_ops = sorted(set(doc["operations"]) - KEEP)
    dropped_shapes = sorted(set(doc["shapes"]) - keep_shapes)

    print(f"operations {len(doc['operations'])} -> {len(KEEP)}  (dropping {len(dropped_ops)})")
    print(f"shapes     {len(doc['shapes'])} -> {len(keep_shapes)}  (dropping {len(dropped_shapes)})")
    print(f"\ndropped operations:\n  {', '.join(dropped_ops)}")

    if args.check:
        return 0

    doc["operations"] = {k: v for k, v in doc["operations"].items() if k in KEEP}
    doc["shapes"] = {k: v for k, v in doc["shapes"].items() if k in keep_shapes}
    MODEL.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n")
    print(f"\nwrote {MODEL.relative_to(PACKAGE_ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
