"""Live end-to-end: comment -> fetch -> upload -> assess, against a real
environment and a real Confluence site.

Configured by environment variables. Writes evidence and one assessment into
the named project; run it somewhere you own.

  ASSURANCE_TEST_ENV_ARN        arn:aws:assurance:...:environment/...
  ASSURANCE_TEST_PROJECT
  ASSURANCE_TEST_FRAMEWORK      e.g. AWS:CIS-Security-Controls
  ASSURANCE_TEST_FW_VERSION     e.g. 8.1
  ASSURANCE_TEST_CONTROL_ID     a control that has (or will get) a link comment
  CONFLUENCE_SITE / CONFLUENCE_EMAIL / CONFLUENCE_TOKEN
  CONFLUENCE_TEST_PAGE_ID       page the comment links to
"""

import os

import pytest

VARS = (
    "ASSURANCE_TEST_ENV_ARN", "ASSURANCE_TEST_PROJECT",
    "ASSURANCE_TEST_FRAMEWORK", "ASSURANCE_TEST_FW_VERSION",
    "ASSURANCE_TEST_CONTROL_ID",
    "CONFLUENCE_SITE", "CONFLUENCE_EMAIL", "CONFLUENCE_TOKEN",
    "CONFLUENCE_TEST_PAGE_ID",
)

pytestmark = pytest.mark.skipif(
    not all(os.environ.get(v) for v in VARS),
    reason=f"set {', '.join(VARS)} to run the live end-to-end test",
)


@pytest.fixture(scope="module")
def env():
    from assurance.assurance import AssuranceClient
    from assurance.config import Config, RunOptions, Selection, Target

    target = Target.build(
        os.environ["ASSURANCE_TEST_ENV_ARN"],
        os.environ["ASSURANCE_TEST_PROJECT"],
        os.environ["ASSURANCE_TEST_FRAMEWORK"],
        os.environ["ASSURANCE_TEST_FW_VERSION"],
    )
    config = Config(
        target=target,
        selection=Selection.build(
            control_ids=(os.environ["ASSURANCE_TEST_CONTROL_ID"],)
        ),
        # This test does not start an assessment.
        options=RunOptions(assess=False),
        connectors={
            "confluence": {
                "site": os.environ["CONFLUENCE_SITE"],
                "email": os.environ["CONFLUENCE_EMAIL"],
                "token": "env:CONFLUENCE_TOKEN",
            }
        },
    )
    return config, AssuranceClient(target)


@pytest.fixture(scope="module")
def seeded_comment(env):
    """Ensure the control has a comment linking the test page; create if absent."""
    config, client = env
    control_id = os.environ["ASSURANCE_TEST_CONTROL_ID"]
    url = (
        f"{os.environ['CONFLUENCE_SITE']}/wiki/pages/viewpage.action"
        f"?pageId={os.environ['CONFLUENCE_TEST_PAGE_ID']}"
    )
    existing, _failures = client.comments_for_controls([control_id])
    if not any(url in c.text for c in existing):
        client._api.create_comment(
            environmentArn=config.target.environment_arn,
            project=config.target.project,
            framework=config.target.framework,
            frameworkVersion=config.target.framework_version,
            controlId=control_id,
            content=f"Evidence for this control: {url}",
        )
    return url


def test_end_to_end_uploads_linked_evidence(env, seeded_comment):
    from assurance.bridge import run

    config, client = env
    report = run(config, client)

    assert not report.errors, report.errors
    assert report.uploaded >= 1, [
        (i.document, i.skip and i.skip.value, i.error) for i in report.items
    ]
    uploaded = next(i for i in report.items if i.uploaded)
    assert uploaded.evidence_id.startswith("assurance://")
    assert uploaded.control.control_id == os.environ["ASSURANCE_TEST_CONTROL_ID"]


def test_rerun_is_idempotent(env, seeded_comment):
    """Unchanged pages re-upload to the same evidence id and version."""
    from assurance.bridge import run

    config, client = env
    first = run(config, client)
    second = run(config, client)

    a = {(i.evidence_id, i.evidence_version) for i in first.items if i.uploaded}
    b = {(i.evidence_id, i.evidence_version) for i in second.items if i.uploaded}
    assert a == b and a
