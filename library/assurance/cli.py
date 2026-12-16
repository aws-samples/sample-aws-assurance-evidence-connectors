"""Command-line interface for the Assurance evidence import."""

from __future__ import annotations

import argparse
import json
import logging
import sys

from . import service_model
from .bridge import RunReport, run
from .config import (
    Config,
    ConfigError,
    RunOptions,
    Selection,
    Target,
    load_connectors,
    load_sources,
    load_sources_from_ssm,
    merge_sources,
)


def parse_args(argv: list[str]) -> tuple[Config, str]:
    p = argparse.ArgumentParser(
        prog="assurance-evidence-import",
        description="Assurance evidence import: collects documents from "
        "source links and from Assurance control comments, and uploads them "
        "as evidence.",
    )
    p.add_argument("--environment-arn", required=True)
    p.add_argument("--project", required=True)
    p.add_argument("--framework",
                   help="required with a control selection")
    p.add_argument("--framework-version",
                   help="required with a control selection")
    p.add_argument("--endpoint-url", help="override the Assurance endpoint")

    src = p.add_argument_group(
        "source links (each document is uploaded with linkMode=AUTO, so AWS "
        "Assurance links it to controls; the options add up)")
    src.add_argument("--source", action="append", default=[], metavar="LINK",
                     help="repeatable; a document, folder, site or organization link")
    src.add_argument("--sources", metavar="FILE",
                     help="text file: one link per line, # for comments")
    src.add_argument("--sources-path", metavar="PATH",
                     help="SSM Parameter Store path; every String parameter "
                     "directly under it holds links, one per line")

    scope = p.add_argument_group(
        "control selection for comments (at most one; needs --framework and "
        "--framework-version)")
    scope.add_argument("--control-id", action="append", default=[],
                       help="repeatable; a single control per flag")
    scope.add_argument("--control-group", action="append", default=[])
    scope.add_argument("--all-controls", action="store_true")

    p.add_argument("--connectors", metavar="FILE",
                   help="JSON file: {\"connectors\": {\"confluence\": {...}}}")
    p.add_argument("--no-assess", action="store_true",
                   help="upload evidence but do not start assessments")
    p.add_argument("--dry-run", action="store_true",
                   help="fetch and gate documents; write nothing to Assurance")
    p.add_argument("--max-workers", type=int, default=8)
    p.add_argument("--output", choices=("table", "json"), default="table")
    p.add_argument("-v", "--verbose", action="store_true")

    a = p.parse_args(argv)
    logging.basicConfig(
        level=logging.DEBUG if a.verbose else logging.INFO,
        format="%(asctime)s %(name)s %(levelname)s %(message)s",
        stream=sys.stderr,
    )
    has_selection = bool(a.control_id or a.control_group or a.all_controls)
    selection = (
        Selection.build(
            control_ids=tuple(a.control_id),
            control_groups=tuple(a.control_group),
            all_controls=a.all_controls,
        )
        if has_selection
        else None
    )
    if selection is not None and not (a.framework and a.framework_version):
        raise ConfigError(
            "a control selection needs --framework and --framework-version")
    sources = merge_sources(
        a.source,
        load_sources(a.sources),
        load_sources_from_ssm(a.sources_path) if a.sources_path else (),
    )
    # The check is on the options given, not on the links found. A list that
    # is named and holds no link yet is the state of a new deployment: the run
    # starts and collects nothing, as it does in the function.
    if selection is None and not (a.source or a.sources or a.sources_path):
        raise ConfigError(
            "nothing to collect: give source links (--source / --sources / "
            "--sources-path) or a control selection (--control-id / "
            "--control-group / --all-controls)")
    config = Config(
        target=Target.build(
            a.environment_arn, a.project, a.framework or "", a.framework_version or "",
            endpoint_url=a.endpoint_url,
        ),
        selection=selection,
        options=RunOptions(
            max_workers=a.max_workers, assess=not a.no_assess, dry_run=a.dry_run
        ),
        connectors=load_connectors(a.connectors),
        sources=sources,
    )
    return config, a.output


def _result_text(i) -> str:
    if i.uploaded:
        return f"uploaded {i.evidence_id} v{i.evidence_version}"
    if i.dry_run and i.evidence_id:
        return f"would upload {i.evidence_id}"
    if i.error:
        return f"ERROR {i.error}"
    if i.skip:
        return f"skipped — {i.skip.value}"
    return "-"


def _row_label(i) -> str:
    """Type then document name; the name carries the source identity that
    tells a connector's generic evidence types apart."""
    return " ".join(p for p in (i.evidence_type, i.document) if p)


def format_table(report: RunReport) -> str:
    """Format a run report as a table. The DOCUMENT column shows the
    connector's evidence type when it has one."""
    lines: list[str] = []
    header = f"{'CONTROL':10} {'DOCUMENT':22} {'RESULT'}"
    lines.append(header)
    lines.append("-" * len(header))
    for i in report.items:
        result = _result_text(i)
        if i.skip and i.skip_note:
            # the note is more specific than the category, so it replaces it
            result = f"skipped — {i.skip_note}"
        # pad short labels but never truncate; the label carries identity
        document = _row_label(i) or i.url or "-"
        # source-list items carry no control; AWS Assurance links them (AUTO)
        cid = i.control.control_id if i.control else "(auto)"
        lines.append(f"{cid:10} {document:22} {result}")
    lines.append("")
    lines.append(
        f"uploaded={report.uploaded} would-upload={report.would_upload} "
        f"skipped={report.skipped}"
        if report.would_upload
        else f"uploaded={report.uploaded} skipped={report.skipped}"
    )
    for control_id, assessment_id in report.assessments.items():
        lines.append(f"assessment {control_id}: {assessment_id}")
    for e in report.errors:
        lines.append(f"ERROR: {e}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    try:
        config, output = parse_args(argv if argv is not None else sys.argv[1:])
        report = run(config)
    except ConfigError as e:
        # also covers connector construction inside run() (unknown connector
        # id, bad connector settings), not just argument parsing
        print(f"error: {e}", file=sys.stderr)
        return 2
    except Exception as e:
        # AWS client construction / credential / endpoint failures are not
        # ConfigErrors but still deserve a clean error over a raw traceback
        print(f"error: {type(e).__name__}: {e}", file=sys.stderr)
        # This package bundles the Assurance service model, and AWS_DATA_PATH
        # must point at it before Python starts. UnknownServiceError almost
        # always means AWS_DATA_PATH does not point at the bundled model, and
        # botocore's own message does not say how to fix that. Matched by name
        # so an unimportable botocore does not shadow the real error.
        if type(e).__name__ == "UnknownServiceError":
            print(service_model.remedy(), file=sys.stderr)
        return 2
    if output == "json":
        print(json.dumps(report.as_dict(), indent=2))
    else:
        print(format_table(report))
    return 1 if report.errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
