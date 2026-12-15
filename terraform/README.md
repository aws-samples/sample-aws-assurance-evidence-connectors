# Assurance evidence import (Terraform)

Terraform configuration for the Assurance evidence import: a Lambda function
that collects documents from Jira, Confluence, Google Drive and HCP Terraform,
uploads them to AWS Assurance as evidence, and keeps that evidence current when
the documents change.

You choose the documents in one of two ways, or both.

- **Source links.** You set `source_links` to a list of links: a document, or
  a folder, site, page tree, repository or organization that is collected as a
  whole. The function uploads each document with `linkMode=AUTO`, and AWS
  Assurance links it to the controls it is relevant to. This is the default.
- **Comment mode.** A compliance engineer pastes a link into a comment on a
  control. The function attaches the document to that control as evidence and
  re-runs the assessment. Comment mode is off unless you turn it on with
  `comment_trigger`.

A scheduled sweep picks up changes to the documents themselves.

No file in this repository contains a credential. See
[Credential handling](#credential-handling).

## Repository layout

```
main.tf providers.tf variables.tf     the root deployment: apply this
.terraform.lock.hcl                   the tested AWS provider version and its checksums
terraform.tfvars                      your configuration (gitignored)
modules/assurance-evidence-import/    the module: function, triggers, IAM, secrets
scripts/build.sh                      builds the Lambda deployment package
requirements.in, requirements.lock     the package's dependencies, pinned by hash
requirements.extra-hashes              other accepted builds of a pinned version
../CONNECTOR-SETUP.md                 how to create each connector's credential (repository root)
THIRD-PARTY-LICENSES.txt              attribution for the open-source software in the zip
scripts/attribution.py                generates and checks THIRD-PARTY-LICENSES.txt
scripts/third-party/                  license data the zip's metadata cannot supply
../LICENSE                            the license (repository root)
build/assurance-evidence-import.zip   created by `make build` from the library at ../library
```

The deployment package bundles open-source packages. Their licenses and
copyright notices are in `THIRD-PARTY-LICENSES.txt`, at the root of this
repository and of the zip.

The module under `modules/` contains everything. The repository root is a small,
working deployment of it. There are two ways to use this repository:

**You do not manage infrastructure with Terraform yet.** Run Terraform at the
repository root. It configures the provider and passes your values to the
module. `terraform.tfvars` is the only file you edit.

**You already manage infrastructure with Terraform.** Call the module from your
own root, with your own backend, provider, and tags. Use this repository's root
as a working example:

```hcl
module "assurance_evidence_import" {
  source = "<this repository>//modules/assurance-evidence-import?ref=<version>"

  environment_arn = "arn:aws:assurance:us-west-2:111122223333:environment/..."
  project         = "my-project"

  # The documents to collect.
  source_links = [
    "https://drive.google.com/drive/folders/your-folder-id",
  ]

  # Optional. These are the defaults.
  sweep_enabled        = true
  sweep_interval_hours = 24

  # Optional: comment mode. "sweep", "create-trail", or "existing-log-group"
  # with existing_comment_log_group_name. It needs the framework.
  # comment_trigger   = "create-trail"
  # framework         = "AWS:CIS-Security-Controls"
  # framework_version = "8.1"

  atlassian = {
    site  = "https://example.atlassian.net"
    email = "compliance@example.com"
  }
  gdrive_enabled = true

  # HCP Terraform. Use {} for app.terraform.io, or set host for Terraform
  # Enterprise. Omit it, or set null, to deploy without the connector.
  terraform = { host = "tfe.example.com" }

  package_zip = "${path.root}/../build/assurance-evidence-import.zip"
}
```

Pin `ref` to a release tag. The module does not configure a provider and does
not take a region. It reads the account, partition, and region from the provider
your root supplies, so the two cannot disagree.

The module is not split into `lambda`, `iam`, and `monitoring` sub-modules:
its resources only make sense as a set, and none is useful alone.

## Architecture

```
  compliance engineer
          │  comment mode only: paste a document link into a control comment
          ▼
  ┌─────────────────────┐
  │    AWS Assurance    │◀────────── evidence + assessment ──────────┐
  └─────────────────────┘                                            │
          │ comment events (CloudTrail data events)                  │
  your account                                                       │
  ┌───────┼─────────────────────────────────────────────────┐        │
  │       ▼                                                 │        │
  │  CloudTrail trail ──▶ comment log group (kept 1 day)    │        │
  │  (comment mode only)    │ subscription filter           │        │
  │                         ▼                               │        │
  │  Scheduler ──sweep──▶ Lambda "live" alias ──────────────┼────────┘
  │                         ▲             │                 │
  │  default event bus ─────┘             │                 │
  │  (requests, kickstart,                │                 │
  │   source links changed)               │                 │
  │                                       │                 │
  │  Parameter Store (source links)       │                 │
  │  Secrets Manager (connector tokens)   │                 │
  │  CloudWatch Logs (function log)       │                 │
  └───────────────────────────────────────┼─────────────────┘
                                          │ fetch document
                                          ▼
  Jira · Confluence · Google Drive · HCP Terraform
```

Every trigger invokes the function's `live` alias. The trail and the comment
log group exist only with `comment_trigger = "create-trail"`. The module then
also creates the S3 bucket CloudTrail requires as the trail's destination. The
function never reads it.

The function keeps no state of its own and the module creates no state bucket.
The version marker of each document lives in its evidence item's description
in Assurance. Once an assessment is started, the Assurance Evaluator Invoker
queues and retries it.

### Source links

`source_links` is the list of links to collect:

```hcl
source_links = [
  "https://drive.google.com/drive/folders/your-folder-id",
]
```

A link is a document, or a container that is collected as a whole: a Drive
folder, a Confluence page with its child pages, an HCP Terraform workspace or
organization. The function finds the connector from the link, so the list
needs no grouping. Link the container when you can; the list then stays short
and new documents in it are picked up by the sweep.

Each document is uploaded with `linkMode=AUTO`. AWS Assurance analyzes it and
links it to the controls it is relevant to. A link means that the document is
relevant to the control, not that the control is met; an assessment decides
that. The account needs auto-linking: without it, the first upload is
refused, the run stops collecting source links, and the run reports one
error.

Terraform stores the list in one Parameter Store parameter,
`/<function_name>/sources/links`, one link per line. To change the list,
change `source_links` and apply. The change starts a run at once. Terraform
owns the parameter's value: an edit made in the Parameter Store console is
written back from `source_links` on the next apply.

Limits:

- A parameter holds 4 KB, about 40 links. The function reads every String
  parameter directly under `/<function_name>/sources`, so a longer list
  continues in a second parameter that you create beside the first, outside
  this module, for example `/<function_name>/sources/more`.
- A SecureString parameter under the path is refused. The list holds links,
  not secrets.

### Comment mode

`comment_trigger` turns comment mode on and sets how a new comment reaches the
function. In comment mode, set `framework` and `framework_version` to the
framework whose control comments are read, for example
`AWS:CIS-Security-Controls` and `8.1`. They have no default, and the
plan is refused without them.

- `none`, the default, turns comment mode off. No comment is read, and no
  trail is created.
- `sweep` reads the comments on the scheduled sweep only. A new comment waits
  for the next sweep.
- `create-trail` also runs at once on a new comment. It creates a
  single-region trail that records only `CreateComment` and `UpdateComment`
  data events for this environment. The trail delivers them to a CloudWatch
  log group that keeps events for one day. CloudTrail hides comment text, so
  the log holds control and comment ids, not content.
- `existing-log-group` does the same through the log group of a trail you
  already have, such as an organization trail. Set
  `existing_comment_log_group_name`. The trail must log Assurance data events
  for `AWS::Assurance::Environment`.
- `off` is the name `sweep` had before release 2.0.0. It still works.

Comment mode gives commenters the reach of the connector identities.
Anyone who can comment on a control can make the function import any
document that a connector identity can read. Give each connector identity
access only to the folders, sites, spaces and repositories that hold
evidence, and limit who can comment on controls in the environment.

A document that is both in the source links and linked from a comment has one
evidence item. A sweep handles it on the comment path, with the control the
comment names.

### Triggers

Five things start a run.

**A change to the source links.** A new or changed parameter under
`/<function_name>/sources` starts a run that collects the source links. It
reads no comments.

**New comments.** In comment mode with `create-trail` or
`existing-log-group`, a new comment starts a run for the documents that
comment links. It does not collect the source links.

In both trail modes, a subscription filter passes only comments people write
in this project. Comments the Assurance evaluator writes carry
`userIdentity.invokedBy`, and the filter drops them, so they never invoke the
function. A new comment is processed within a few minutes, which is the time
CloudTrail takes to deliver the event.

**Sweep.** With `sweep_enabled = true`, the default, EventBridge Scheduler
runs a sweep every `sweep_interval_hours` hours. The default is 24, and the
allowed values are 1, 2, 4, 6, 12, 24, 48, 72 and 168. The sweep checks every
source link and, in comment mode, every document a comment links. It reads
each document's version from the source's metadata and uploads a new version
of the same evidence item only when the document changed. A changed document
can stay stale for up to one interval.

**Operator request.** A request on the default event bus runs a full refresh.
It has source `assurance.evidence-import` and detail-type
`EvidenceImportRequest`:

```bash
aws events put-events --entries '[{
  "Source": "assurance.evidence-import",
  "DetailType": "EvidenceImportRequest",
  "Detail": "{\"mode\":\"full-refresh\",\"controls\":\"all\",\"assess\":\"changed\"}"
}]'
```

`controls` is `"all"` or a list of control ids. `"all"` runs as a sweep: the
source links, and in comment mode every comment. A list of control ids
refreshes only the documents their comments link, and needs comment mode.
`assess` is `"changed"`, the default, or `"all"`. `"assess": "all"` starts one
framework-level assessment and needs `"controls": "all"` and comment mode. To
send a request to one deployment only, add
`"project"` to the detail. A request without a project goes to every
deployment in the account and region.

**Kickstart after apply.** An `aws_lambda_invocation` resource invokes the
function once after the first apply. The function puts one full-refresh
request on the bus and returns. The resource's `triggers` hold `project`,
`comment_trigger`, `framework`, `framework_version`, `control_ids`,
`control_groups` and the
connector settings, so the kickstart runs again when one of them changes. A
code-only change does not repeat it. The invocation is synchronous. If a run
is in progress, Lambda can throttle it and the apply fails. Run
`terraform apply` again to retry.

### Assessments

In comment mode, the function starts an assessment of a control when a
document is linked to it, and of every control an evidence item is linked to
when that document changes. This holds for a changed document from the source
links too, when its evidence item already has links in the framework.

Without comment mode the function is given no framework. It uploads documents
and starts no assessment.

### How a document stays current

Each document has one evidence item for its whole life. The evidence id comes
from the source's stable identity, such as a Drive file id or a Confluence page
id. A renamed document keeps its item, and only the title changes.

A run uploads a document only when its version differs from the marker on the
evidence item. An unchanged document is never uploaded again. A new version
keeps every control link the item had.

Evidence created before release 1.5.0 used names with the version in the
title. The first run that sees such a document migrates it once: it creates
the new item and moves the old item's control links to it. This happens only
when the document is unchanged since that import. Otherwise the old item stays
linked beside the new one, and you can unlink it by hand.

## Deployment

```bash
# 1. Build the deployment package. `make build` builds it from the library at
#    ../library in this repository and writes build/assurance-evidence-import.zip
#    (see "Building the package" below).
make build

# 2. Configure. Put the links to collect in source_links.
cp terraform.tfvars.example terraform.tfvars && $EDITOR terraform.tfvars

# 3. Deploy.
terraform init
terraform plan
terraform apply

# 4. Put your credentials into the secrets Terraform created. Terraform never
#    sees these values. This step is required. Run only the commands for the
#    connectors you enabled; CONNECTOR-SETUP.md explains how to create each
#    credential.
aws secretsmanager put-secret-value \
  --secret-id "$(terraform output -raw atlassian_secret_name)" \
  --secret-string 'your-atlassian-api-token'

# With gdrive_enabled = true, the secret takes a Google service-account
# JSON key. The service account needs Viewer on the Drive folders that hold
# your documents.
aws secretsmanager put-secret-value \
  --secret-id "$(terraform output -raw gdrive_secret_name)" \
  --secret-string file:///path/to/service-account-key.json

# With terraform_enabled = true, the secret takes an HCP Terraform team token,
# or on HCP Terraform Free an organization token. See CONNECTOR-SETUP.md.
aws secretsmanager put-secret-value \
  --secret-id "$(terraform output -raw terraform_secret_name)" \
  --secret-string 'your-hcp-terraform-token'

# 5. Run a sweep to verify. A successful apply alone does not prove the
#    function works.
aws lambda invoke --function-name "$(terraform output -raw function_name):live" /dev/stdout
aws logs tail "$(terraform output -raw log_group)" --since 5m
```

The kickstart runs a full refresh during the first apply. That is before
step 4, so its fetches fail on the empty secrets. Step 5 runs a sweep after the
credentials are in place. The sweep collects every source link, and the log
shows one `uploaded` line per document. A run that returns `{"ok": true, ...}`
with zero uploads is normal when there is no source link and no comment links
a document yet. `{"ok": false}` carries the reason in `error` or `errors`.
Before step 4, that reason is the empty secret.

In AWS Assurance, each collected document is an evidence item named after the
document. Its link mode is `AUTO`, and its controls appear once the analysis
finishes, usually within a few minutes. A document that matches no control of
the project's frameworks stays without a link.

### Updating from a release before 2.0.0

- The default of `comment_trigger` is now `none`. A deployment that relied on
  the earlier default, `create-trail`, must now set it:
  `comment_trigger = "create-trail"`. Without it, the next apply removes the
  trail and the function stops reading comments.
- `off` now means `sweep`, which is what it did before.
- `framework` and `framework_version` no longer have a default. A deployment
  in comment mode that relied on the earlier default must now set both. Set
  them to a framework that AWS Assurance offers and that the project uses.
- To collect source links as well, set `source_links`. Comment mode stays as
  it is.
- The function's role gains read access to `/<function_name>/sources` in
  Parameter Store, and the module creates one parameter and one EventBridge
  rule.

### Building the package

`make build` builds the deployment package from the library at `../library` in
this repository and writes `build/assurance-evidence-import.zip`:

```bash
make build
```

The build host needs Python 3, the DejaVu fonts, and network access to PyPI.
The script finds the fonts on Amazon Linux, Debian, Ubuntu, and macOS, and
prints the install command for your platform if they are missing.

`requirements.lock` pins every dependency, direct and transitive, by version
and sha256. To change a dependency, edit `requirements.in` and run `make lock`.

The build is byte-for-byte reproducible: the same library source, lock file,
font files and dependency builds always produce the same zip. The resulting
checksum depends on your build host in two ways:

- The fonts come from the build host, so the zip matches only on a host with
  the same DejaVu font files.
- `cryptography` can be built against AWS-LC or, from public PyPI, against
  OpenSSL. Both work. `requirements.lock` accepts both, and
  `requirements.extra-hashes` lists the second one.

### Prerequisites

- Terraform 1.9 or later and AWS provider 6.0 or later. The 1.9 floor applies to
  this root, which uses cross-variable validation. The module itself needs only
  1.6, so calling it from an older root works. Each release is tested on
  Terraform 1.16, 1.9 and (for the module) 1.6, and on AWS provider 6.0.0 and
  the version in `.terraform.lock.hcl`.
- No state bucket. The function keeps no state of its own. `state_bucket` and
  `state_prefix` from earlier releases are deprecated and ignored, so an old
  `terraform.tfvars` still plans. The module also keeps `schedule_expression`,
  `schedule_interval_seconds` and `timeout_seconds` as deprecated, ignored
  inputs, so existing module calls still plan. Terraform never managed the old
  state bucket, so the bucket and its `watermark.json` stay until you delete
  them.

### The provider lock file

`.terraform.lock.hcl` pins the AWS provider to the version this release was
tested with, and records its checksums for Linux, macOS and Windows on x86 and
ARM. `terraform init` installs exactly that version and refuses a download that
does not match. To move to a newer provider, run `terraform init -upgrade`;
Terraform updates the lock file, which you then keep with your configuration.

### Third-party attribution

`THIRD-PARTY-LICENSES.txt` lists every open-source component in the deployment
zip, with its version, source, copyright notices and full license text. It is
generated from the built zip, so it lists exactly what ships, and a copy is
inside the zip. `make build` fails when the committed file no longer matches
the build. After a change that alters the zip's contents (`requirements.in`,
`requirements.lock`, the fonts, or the library version), regenerate it:

```bash
make attribution         # rebuilds the zip and rewrites the file
make attribution-check   # checks a built zip against the file
```

Code compiled into a binary has no package metadata of its own: the crypto
library and Rust crates inside `cryptography`, and libffi inside `cffi`, are
described in `scripts/third-party/manifest.json`. `cryptography` can be built
against AWS-LC or against OpenSSL on public PyPI. The file documents both, so
it is the same on every build host, and the check fails if a binary contains a
library or Rust crate the manifest does not describe.

`scripts/attribution.py --policy POLICY.json` also checks each license against
a policy you supply; see the script's help.

## Encryption

With `kms_key_arn` null, the secrets and the log groups use AWS managed keys,
and the comment trail and its bucket use SSE-S3. To use your own key, set
`kms_key_arn` to its full ARN. The deployment then uses it for the secrets,
the log groups and, with `comment_trigger = "create-trail"`, the comment
trail and its bucket. The module takes the key for each of these in its own
variable (`secret_kms_key_id`, `log_kms_key_id`, `trail_kms_key_id`).

The key policy must allow `logs.<region>.amazonaws.com` to use the key, or
the log groups cannot be created. With `create-trail`, it must also allow
CloudTrail to use the key for this trail, or the trail cannot be created.
Replace `REGION`, `ACCOUNT` and `FUNCTION` (the `function_name` variable):

```json
{
  "Sid": "CloudTrailEncryptCommentTrail",
  "Effect": "Allow",
  "Principal": {"Service": "cloudtrail.amazonaws.com"},
  "Action": "kms:GenerateDataKey*",
  "Resource": "*",
  "Condition": {
    "StringEquals": {"aws:SourceArn": "arn:aws:cloudtrail:REGION:ACCOUNT:trail/FUNCTION-comments"},
    "StringLike": {"kms:EncryptionContext:aws:cloudtrail:arn": "arn:aws:cloudtrail:*:ACCOUNT:trail/*"}
  }
},
{
  "Sid": "CloudTrailDescribeKey",
  "Effect": "Allow",
  "Principal": {"Service": "cloudtrail.amazonaws.com"},
  "Action": "kms:DescribeKey",
  "Resource": "*",
  "Condition": {
    "StringEquals": {"aws:SourceArn": "arn:aws:cloudtrail:REGION:ACCOUNT:trail/FUNCTION-comments"}
  }
}
```

## Credential handling

Terraform creates one empty Secrets Manager secret per connector and grants the
function permission to read it. Terraform never writes a secret value.

A token passed to Terraform as a variable would end up in `terraform.tfstate`
as plain text. Instead, you write the token once with `put-secret-value`, and
Terraform never reads it, stores it, or shows it in a diff. To rotate a token,
run `put-secret-value` again. No apply is needed and no drift appears.

Jira and Confluence share one Atlassian token, so they share one secret.

## Connector setup

[CONNECTOR-SETUP.md](../CONNECTOR-SETUP.md) has step-by-step instructions for
each connector: which account or app to create, the narrowest permissions it
needs, and which secret its credential goes into.

## Atomic deploys

The function publishes an immutable version on every change, and every trigger
invokes a `live` alias instead of the function directly.

A Lambda update is two API calls: code first, then configuration. If a trigger
fires between them, the new code runs with the old configuration. A published
version freezes code and configuration together, and moving the alias is one
operation, so there is no gap to protect and no trigger to pause.
`terraform apply` is the whole deploy.

`terraform output function_version` shows which version is live.

## Monitoring

The log group is the only monitoring surface. The per-link skip and error
reasons exist nowhere else:

```bash
aws logs tail "$(terraform output -raw log_group)" --since 1h
```

Every run ends with a `run` summary line that names its trigger
(`sources-changed`, `comment`, `sweep` or `request`) and counts uploads, new
versions, unchanged documents,
skips, assessments and errors. A failed run logs `run failed`,
`event rejected` or `configuration rejected` and returns `{"ok": false}`. A
run that finishes with errors logs a `run-error` line for each. The handler
catches its own errors, so the Lambda `Errors` metric only reflects crashes,
not failed runs.

There are no CloudWatch alarms. If the sweep stops running, because the
schedule is disabled or the function is deleted, nothing raises an error and
nothing notifies you. Checking the log group is the only way to notice. With
the sweep on, the function runs at least once per interval. Add alarms on the
Lambda `Invocations` and `Errors` metrics if you depend on this import.

## Operational notes

**`AWS_DATA_PATH` must be set on the function.** The library bundles the
Assurance service model, and this variable points the AWS SDK at it.
The SDK reads the variable once, at import; setting it inside the handler has
no effect. If you see `UnknownServiceError` after a clean deploy, check this
first. A test pins the value.

**Only one run at a time.** `reserved_concurrent_executions = 1`, so two runs
never upload the same new version of a document. Events that arrive during a
run wait in Lambda's asynchronous queue and run after it. Tests assert the
limit. Do not raise it.

**A run near its timeout stops early.** The function timeout is 900 seconds,
Lambda's maximum. A run stops taking new links about a minute before that and
leaves the rest for the next run. Assessments that have not started yet are
recorded in the evidence item's description, so the next run starts them.

**Each trigger collects only what it is about.** A run started by a comment
event reads only the comments the event names, and leaves the source links
alone. A run started by a change to the source links reads no comments. A
sweep and a full-refresh request for all controls do both: they collect the
source links and, in comment mode, list every watched control and read its
comments, because the comments API requires a control id. These calls share a
per-account rate limit with your own Assurance console. To reduce rate-limit
pressure, lower `max_workers`.

**A source list that cannot be read stops only the source links.** The
comments of that run are still collected, and the run reports the error.

**Cost.** Lambda runs only for the sweep, a change to the source links,
comment events, and requests. Source links add no other charge: the parameter
is a standard Parameter Store parameter. With
`comment_trigger = "create-trail"`, the comment trail adds CloudTrail data
event charges, $0.10 per 100,000 events, plus CloudWatch Logs ingestion for
those events. Both are small at the volume of comments people write. With
`existing-log-group`, your existing trail already carries these charges. With
`none` or `sweep`, there is no trail.

**Leave `control_ids` empty except when debugging.** It applies to comment
mode only. The default watches every
control. With a fixed list, a control someone forgot to add looks exactly like
a broken import, and nothing reports the difference.

**`terraform destroy` removes the trail, its bucket and both log groups.** The
trail bucket has `force_destroy = true`, so Terraform empties it instead of
failing on a non-empty bucket.

**Destroying and rebuilding within 30 days fails on the secret name.** Secrets
Manager schedules deletion rather than deleting immediately. Set
`secret_recovery_window_in_days = 0` if you need to tear down and rebuild
freely. The default of 30 days is the safe choice for a credential.

**The zip does not include boto3.** The Lambda runtime provides it. The bundled
service model, not the boto3 version, is what makes the Assurance client work.

**Google Drive needs a package built with `google-auth`.** With
`gdrive_enabled = true`, the function reads a Google service-account JSON key
from its secret and calls the Drive REST API read-only. `scripts/build.sh`
bundles `google-auth` and `requests`. If you deploy a zip built without them, the run does not fail: every Drive link is skipped as
`fetch_failed`, and the underlying cause, a missing Python module, is recorded
on the item but not in the log line. Rebuild the package first.

## Development

```bash
make build      # build the deployment package from the library at ../library
make lock       # re-resolve requirements.in into requirements.lock
make validate   # fmt check, then init and validate the module and the root
make check-tfvars # fail if terraform.tfvars sets a variable the root ignores
make test       # both plan-only test suites
make lint       # tflint, checkov, pre-commit
make docs       # regenerate the module's inputs and outputs tables
make check      # validate, check-tfvars, test, verify-reproducible
```

`make validate` works offline. `make test` and `make check-tfvars` run
Terraform in plan mode only: they create nothing, but they need AWS
credentials, and `make test` needs a built package to plan against.

## Known limitations

- **Connector tokens do not rotate automatically.** Automatic rotation would
  require a function that can mint a new token through the Atlassian admin API,
  which this repository does not ship. To rotate, run
  `put-secret-value`; the next run picks up the new value with no redeploy.
- A link that always fails is retried on every sweep, indefinitely. There is
  no retry cap.
- A changed document can stay stale for up to one `sweep_interval_hours`
  interval. To refresh sooner, send a full-refresh request.
- With `comment_trigger = "sweep"`, a new comment waits for the next sweep.
- A folder, site or organization link is collected as one unit. The function
  checks its time limit between links, not inside one, so a first import of a
  very large container can take more than one run.
- The function does not start an assessment for a document that AWS Assurance
  linked automatically, unless comment mode is on and the document later
  changes.
