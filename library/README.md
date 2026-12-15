# Assurance evidence import: Python library

Collects documents from the tools your compliance team already uses and
uploads them to AWS Assurance as evidence.

You choose the documents in one of two ways, or both.

- **Source links.** You give a list of links: a document, or a folder, site,
  page tree, repository or organization that is collected as a whole. Each
  document is uploaded with `linkMode=AUTO`, and AWS Assurance links it to the
  controls it is relevant to. The account needs auto-linking.
- **Comments.** Someone on your compliance team replies to an evidence request
  on an Assurance control with a link to a document. This library reads that
  comment, fetches the document, attaches it as evidence to that control, and
  starts an assessment.

Comment mode gives commenters the reach of the connector identities.
Anyone who can comment on a control can make the function import any
document that a connector identity can read. Give each connector identity
access only to the folders, sites, spaces and repositories that hold
evidence, and limit who can comment on controls in the environment.

There are two ways to run it:

- **As a command**, on a laptop, a server, or a cron. See Install and Run
  below.
- **As a Lambda function.** The companion deployment package deploys the
  function, its triggers, IAM, and secrets, and builds the deployment zip
  from this repository.

## Connectors

| id | Sources | Output |
|---|---|---|
| `confluence` | Pages and their descendants, up to 25 pages per link | PDF + attachments |
| `jira` | Issues | PDF + attachments |
| `gdrive` | Docs, Sheets, Slides, Drawings, files, and one level of a folder | Exported or downloaded files |
| `terraform` | HCP Terraform and Terraform Enterprise workspaces, organizations | Workspace settings, policy results, run history, policy sets |

A `localdrive` connector also ships, for offline testing only.

## Install

Requires Python 3.10 or later.

```bash
pip install .
```

The package bundles the Assurance service model the AWS SDK needs. Point
`AWS_DATA_PATH` at it before running; the SDK reads this variable once, at
import, so it must be set before Python starts:

```bash
export AWS_DATA_PATH="$(assurance-evidence-import-model-path)"
```

Jira and Confluence documents are rendered to PDF with the DejaVu fonts. If
they are not in `/usr/share/fonts/dejavu`, point `ASSURANCE_FONT_DIR` at the
directory that holds `DejaVuSans.ttf`, or those documents are skipped.
Chinese, Japanese and Korean text renders blank, because DejaVu has no CJK
glyphs. The offline test suite (`make test`) renders too, so on a machine
without the DejaVu fonts installed, set `ASSURANCE_FONT_DIR` the same way
before you run it, or its Jira and Confluence rendering tests fail.

## Run

```bash
export ATLASSIAN_TOKEN=...
export GOOGLE_SA_KEY="$(cat /path/to/service-account-key.json)"
export TFC_TOKEN=...

# Source links: AWS Assurance picks the controls.
assurance-evidence-import \
  --environment-arn arn:aws:assurance:{region}:{account}:environment/{uuid} \
  --project <project> \
  --source https://drive.google.com/drive/folders/<folder id> \
  --connectors connectors.json

# Comments: each document goes to the control whose comment links it.
assurance-evidence-import \
  --environment-arn arn:aws:assurance:{region}:{account}:environment/{uuid} \
  --project <project> \
  --framework AWS:CIS-Security-Controls --framework-version 8.1 \
  --control-id 5.1 \
  --connectors connectors.json
```

Source links come from three options, which add up:

- `--source LINK`, repeatable
- `--sources FILE`, a text file with one link per line; lines that start with
  `#` are ignored
- `--sources-path PATH`, an SSM Parameter Store path; every String parameter
  directly under it holds links, one per line. It is how the Lambda function
  reads its list, so this runs the list of a deployment from a laptop.

A control selection is at most one of `--control-id` (repeatable),
`--control-group` (repeatable), or `--all-controls`, and needs `--framework`
and `--framework-version`. A run needs source links, a control selection, or
both. With both, a document that a comment links is handled once, on the
comment path. A document that two source links reach, such as a file and the
folder it is in, is also handled once. A list that is named and holds no link
yet is not an error: the run collects nothing. Useful flags:

- `--dry-run` fetches but writes nothing
- `--no-assess` uploads evidence without starting an assessment
- `--output json` for machine-readable reports
- `--endpoint-url` to override the Assurance endpoint

### AWS credentials

The CLI calls AWS Assurance with your ambient AWS credentials, resolved the
normal boto3 way (environment variables, shared config, or an assumed role).
The deployed Lambda uses its own execution role and needs nothing extra.

One caveat for local runs: if your credentials resolve through AWS IAM Identity
Center (the newer AWS single sign-on login), install the AWS CRT alongside
botocore in the same environment:

```bash
pip install 'botocore[crt]'
```

Without it, creating the Assurance client can fail on that credential path. It
is not needed when your credentials come from static keys or an assumed role.

## Configuration

Copy `connectors.example.json` to `connectors.json` and keep only the
connectors you use:

```json
{
  "connectors": {
    "confluence": {"site": "https://<site>.atlassian.net", "email": "<email>", "token": "env:ATLASSIAN_TOKEN"},
    "jira":       {"site": "https://<site>.atlassian.net", "email": "<email>", "token": "env:ATLASSIAN_TOKEN"},
    "gdrive":     {"key": "env:GOOGLE_SA_KEY"},
    "terraform":  {"token": "env:TFC_TOKEN"}
  }
}
```

Secrets must be references, `env:NAME` or `secretsmanager:ARN`, never
literal values. The loader refuses a pasted token, so this file is safe to
commit.

### Google Drive

`key` references a Google service-account JSON key. In your own Google Cloud
project, enable the Drive API, create a service account with no roles, and
create a JSON key for it. Share the Drive folders holding your documents with
the service account's email address, with view access. The connector
requests only the `drive.readonly` scope, so it cannot change anything.

### Terraform

Reads HCP Terraform (HashiCorp's hosted Terraform service, formerly Terraform
Cloud) and Terraform Enterprise through their API, with `GET` requests only.
It never reads state, state outputs or variables.

Which token to use:

- Where the organization can create teams, use a team token for a team with
  the Read role on the workspaces that hold evidence. It reaches only those
  workspaces and is not tied to a person. The Read role can also read state
  and variables; this connector never requests them.
- On HCP Terraform Free, where the only team is owners, use an organization
  token. It is not tied to a person, but it can change most of the
  organization, so keep it only in the secret the connector reads.

Reading an organization's policy sets needs the Manage policies organization
permission, which HCP Terraform requires even to list them. An organization
token has it; workspace links do not need it.

Defaults to HCP Terraform. For Terraform Enterprise, set `host`; `api_base`
defaults to `https://<host>/api/v2`:

```json
{"token": "env:TFC_TOKEN", "host": "tfe.example.com"}
```

To check a token and a link before anything is uploaded, run the import with
`--dry-run` on the control that carries the link: it fetches and reports each
document, or the reason it was skipped, and writes nothing. For the
step-by-step setup of a deployed import, see `CONNECTOR-SETUP.md` in the
deployment packages.

Paste the address-bar URL of a workspace or an organization:

- A workspace (`https://app.terraform.io/app/<org>/workspaces/<name>`) yields
  three documents:
  - its settings: execution mode, auto-apply, VCS connection, drift
    detection, Terraform version;
  - its policy results, from the most recent of the last 20 runs that has a
    recorded result, read from both Sentinel policy checks and policy
    evaluations (OPA, and Sentinel run by HCP Terraform agents). A newer run
    that went on to apply with neither is shown instead, as a run on which
    no policy set was enforced. If no run qualifies, the document says so
    and names the latest run's status;
  - its 20 most recent runs: who queued each, its trigger and configuration
    source, how it ended, when it was confirmed and applied, and the plan's
    resource additions, changes and destructions. For the 5 most recent
    manually confirmed runs, the confirming user is shown when HCP Terraform
    reports one.
- An organization (`https://app.terraform.io/app/<org>`) yields its policy
  sets, with each set's kind, whether it is global, and its policy count.

Each part can be switched off with `include_workspace_settings`,
`include_policy_checks` or `include_run_history`.

A transient failure (a rate limit, an unreachable host, or a server error
that outlasts three attempts) fails the whole link: nothing from it is
uploaded, and the import reads the link again on its next run. A failure that
would recur on every run, such as a missing permission, is reported on the
document it affects, and the rest of the link still uploads. Every skip names
the HTTP status or network error.

If `api_base` is set, its host must equal `host`. A rejected token (HTTP 401)
is reported as such on every link, not as "not found or not visible".

The run history's Outcome column reads:

| Outcome | Meaning |
|---|---|
| manually confirmed | Applied after someone confirmed the plan |
| auto-applied (no confirmation gate) | Applied with no one confirming the plan |
| no changes to apply | The plan found nothing to change |
| plan only (no apply) | A speculative or plan-only run |
| discarded, errored or canceled (not applied) | Ended before applying |
| errored during apply (may be partly applied) | The apply started and failed |
| in progress (status) | Not finished when the link was read |

A run is auto-applied when its own auto-apply is set. That includes
`terraform apply -auto-approve`, even on a workspace set to manual apply.
Whether an auto-applied change is acceptable depends on the control and the
workspace: an assessor may accept it where the policy results show a
mandatory gate, or ask for the review step elsewhere. This evidence shows
what happened to infrastructure changes; change-management controls also ask
for the written procedure, so link that document from the same control
comment.

## Lambda

Handler: `assurance.awslambda.handler`. The deployment package sets all
of this up; the contract, if you deploy it yourself:

| Variable | Required | Meaning |
|---|---|---|
| `ASSURANCE_ENVIRONMENT_ARN` | yes | `arn:aws:assurance:{region}:{account}:environment/{uuid}` |
| `ASSURANCE_PROJECT` | yes | project name |
| `ASSURANCE_SOURCES_PATH` | no | SSM Parameter Store path of the source links. Every String parameter directly under it holds links, one per line. The role needs `ssm:GetParametersByPath` on it |
| `ASSURANCE_COMMENTS` | no | `on` (default) or `off`. `off` reads no control comments on a sweep, and then needs `ASSURANCE_SOURCES_PATH` |
| `ASSURANCE_FRAMEWORK` | with comments on | framework name, e.g. `AWS:CIS-Security-Controls` |
| `ASSURANCE_FRAMEWORK_VERSION` | with comments on | framework version, e.g. `8.1` |
| `ASSURANCE_CONNECTORS` | yes | inline JSON, same shape as the `--connectors` file |
| `AWS_DATA_PATH` | yes | the bundled service model directory. Set on the function definition, never from handler code; botocore reads it once, at import. |
| `ASSURANCE_CONTROL_IDS` | no | comma-separated controls; absent means every control |
| `ASSURANCE_CONTROL_GROUPS` | no | comma-separated control groups; cannot be combined with `ASSURANCE_CONTROL_IDS` |
| `ASSURANCE_MAX_WORKERS` | no | parallel workers (default 8) |
| `ASSURANCE_LOG_LEVEL` | no | default INFO; an unknown value falls back to INFO |
| `ASSURANCE_FONT_DIR` | no | directory holding the DejaVu fonts the PDF renderer needs; a Lambda container has no system fonts, so the deployment build bundles them and points this at them |
| `ASSURANCE_ENDPOINT_URL` | no | endpoint override |
| `ASSURANCE_EVENT_BUS` | no | bus the kickstart puts its request on (default `default`) |

`ASSURANCE_STATE_PREFIX` from earlier releases is ignored. The function keeps
no state of its own.

### Triggers

The event decides what a run does.

| Event | Run |
|---|---|
| CloudWatch Logs subscription batch (CloudTrail `CreateComment` / `UpdateComment`) | Reads only the comments the batch names, refreshes the documents they link, and assesses those controls. It does not collect the source links |
| `{"mode": "sweep"}` or `{}` | Checks every source link and, with comments on, every document a comment links. Assesses only controls whose evidence changed or was newly linked |
| EventBridge event, source `aws.ssm`, detail-type `Parameter Store Change`, for a parameter under `ASSURANCE_SOURCES_PATH` | Collects the source links. It reads no comments. A parameter outside the path is refused |
| EventBridge event, source `assurance.evidence-import`, detail-type `EvidenceImportRequest` | `{"mode": "full-refresh", "controls": [...] \| "all", "assess": "changed" \| "all"}`. `"all"` runs as a sweep; a list of controls refreshes only the documents their comments link. `"assess": "all"` starts one framework-level assessment and needs `"controls": "all"` |
| CloudFormation custom resource, or `{"mode": "kickstart"}` | Puts one full-refresh request on the bus and returns. The custom resource always answers SUCCESS, so a failed kickstart never rolls back a deployment |

A source list that cannot be read fails only the source links of that run.
The comments are still collected, and the run reports the error. When AWS
Assurance refuses an upload with `linkMode=AUTO`, because auto-linking is not
available for the account, the run stops collecting source links and reports
one error.

### How a document stays current

Each document has one evidence item for its whole life. Its evidence id is
`assurance://doc-<digest>.<ext>`, where the digest comes from the source's own
identity (a Drive file id, a Confluence page id), so a
renamed document keeps its item and only the title changes. The first field
of the description is `marker=<source version>`. A run reads the marker from
the source, from metadata where the connector can, and uploads a new version
only when it differs. Assurance keeps every control link on the new version,
and every linked control is assessed. A new document from the source links
starts no assessment: its links do not exist until AWS Assurance has analyzed
it. Once Assurance accepts a
StartAssessment, its Evaluator Invoker queues and retries the run. A start
that Assurance rejects, after botocore's own retries, is reported in the run's
errors and is not retried by a later run.

## Extending with your own connector

To pull documents from a source this package does not cover, write a
connector in your own Python package and advertise it as an entry point:

```toml
[project.entry-points."assurance.connectors"]
servicenow = "my_package.servicenow:ServiceNowConnector"
```

Install your package alongside this one and `servicenow` becomes a valid id
in `connectors.json`. An entry point cannot replace a built-in connector id,
so installing a third-party package can never change how the built-in
connectors behave.

