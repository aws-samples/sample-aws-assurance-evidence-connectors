# Assurance evidence import (CloudFormation)

A CloudFormation stack for the Assurance evidence import: a Lambda function
that collects documents from Jira, Confluence, Google Drive and HCP
Terraform, uploads them to AWS Assurance as evidence, and keeps that evidence
current when the documents change.

You choose the documents in one of two ways, or both.

- **Source links.** You give the stack a list of links: a document, or a
  folder, site, page tree, repository or organization that is collected as a
  whole. The function uploads each document with `linkMode=AUTO`, and AWS
  Assurance links it to the controls it is relevant to. This is the default.
- **Comment mode.** A compliance engineer pastes a link into a comment on a
  control. The function attaches the document to that control as evidence and
  re-runs the assessment. Comment mode is off unless you turn it on with
  `CommentTrigger`.

A scheduled sweep picks up changes to the documents themselves.

No file in this repository contains a credential. See
[Credential handling](#credential-handling).

## Files

```
template.yaml                    the stack
parameters.example.env           copy to parameters.env and fill in
Makefile                         build, package, deploy, delete (make help lists all targets)
scripts/build.sh                 builds the Lambda deployment zip
requirements.in, requirements.lock
                                 the zip's dependencies; the lock pins every one by hash
requirements.extra-hashes        other accepted builds of a pinned version
scripts/lock.sh                  regenerates requirements.lock (make lock)
scripts/verify-reproducible.sh   checks the zip builds identically (make verify-reproducible)
THIRD-PARTY-LICENSES.txt         attribution for the open-source software in the zip
scripts/attribution.py           generates and checks THIRD-PARTY-LICENSES.txt
scripts/third-party/             license data the zip's metadata cannot supply
tests/                           offline checks on the template (make test, make lint)
../CONNECTOR-SETUP.md            how to create each connector's credential (repository root)
../LICENSE                       the license (repository root)
build/assurance-evidence-import.zip   created by `make build` from the library at ../library
```

The deployment zip bundles open-source packages. Their licenses and copyright
notices are in `THIRD-PARTY-LICENSES.txt`, at the root of this package and of
the zip.

## What the stack creates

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

The stack creates the function and its `live` alias, the sweep schedule, the
Parameter Store parameter that holds the source links, the EventBridge rules
for requests and for a change to the source links, the deploy kickstart, the
function's log group, and one empty secret per connector you enable. With
`CommentTrigger` set to `create-trail`, it also creates the comment trail, the
S3 bucket CloudTrail requires as the trail's destination, the comment log
group, and the subscription filter. Every trigger invokes the `live` alias.

The function keeps no state of its own and the stack creates no state bucket.
The version marker of each document lives in its evidence item's description
in Assurance. Once an assessment is started, the Assurance Evaluator Invoker
queues and retries it.

## Source links

`SourceLinks` is the list of links to collect, separated by commas:

```
SourceLinks=https://drive.google.com/drive/folders/<id>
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

The stack stores the list in one Parameter Store parameter,
`/<FunctionName>/sources/links`, one link per line. There are two ways to
change the list.

- Change `SourceLinks` and deploy again. This keeps the list in your
  parameter file.
- Edit the parameter in the Parameter Store console or with
  `aws ssm put-parameter --overwrite`. Lines that start with `#` are ignored.
  The edit stays until `SourceLinks` changes in a later deploy, which writes
  the list again.

Either change starts a run at once.

Limits:

- A parameter holds 4 KB, about 40 links. The function reads every String
  parameter directly under `/<FunctionName>/sources`, so a longer list
  continues in a second parameter that you create beside the first, for
  example `/<FunctionName>/sources/more`.
- `parameters.env` values cannot contain spaces, and a comma separates two
  links. Write a space inside a link as `%20` and a comma as `%2C`.
- A SecureString parameter under the path is refused. The list holds links,
  not secrets.

## Comment mode

`CommentTrigger` turns comment mode on and sets how a new comment reaches the
function. In comment mode, set `Framework` and `FrameworkVersion` to the
framework whose control comments are read, for example
`AWS:CIS-Security-Controls` and `8.1`. They have no default, and the
deploy is refused without them. When the refused deploy is the first one,
CloudFormation leaves the stack in `ROLLBACK_COMPLETE` with no resources.
Delete that stack before you deploy again.

- `none`, the default, turns comment mode off. No comment is read, and the
  stack creates no trail.
- `sweep` reads the comments on the scheduled sweep only. A new comment waits
  for the next sweep.
- `create-trail` also runs at once on a new comment. It creates a
  single-region trail that records only `CreateComment` and `UpdateComment`
  data events for this environment. The trail delivers them to a CloudWatch
  log group that keeps events for one day. CloudTrail hides comment text, so
  the log holds control and comment ids, not content.
- `existing-log-group` does the same through the log group of a trail you
  already have, such as an organization trail. Set
  `ExistingCommentLogGroupName`. The trail must log Assurance data events for
  `AWS::Assurance::Environment`.
- `off` is the name `sweep` had before release 2.0.0. It still works, so a
  stack that uses it does not change.

Comment mode gives commenters the reach of the connector identities.
Anyone who can comment on a control can make the function import any
document that a connector identity can read. Give each connector identity
access only to the folders, sites, spaces and repositories that hold
evidence, and limit who can comment on controls in the environment.

A document that is both in the source links and linked from a comment has one
evidence item. A sweep handles it on the comment path, with the control the
comment names.

## Triggers

Five things start a run.

**A change to the source links.** A new or changed parameter under
`/<FunctionName>/sources` starts a run that collects the source links. It
reads no comments.

**New comments.** In comment mode with `create-trail` or
`existing-log-group`, a new comment starts a run for the documents that
comment links. It does not collect the source links.

In both trail modes, a subscription filter passes only comments people write
in this project. Comments the Assurance evaluator writes carry
`userIdentity.invokedBy`, and the filter drops them, so they never invoke the
function. A new comment is processed within a few minutes, which is the time
CloudTrail takes to deliver the event.

**Sweep.** With `SweepEnabled` set to `true`, the default, EventBridge
Scheduler runs a sweep every `SweepIntervalHours` hours. The default is 24,
and the allowed values are 1, 2, 4, 6, 12, 24, 48, 72 and 168. The sweep
checks every source link and, in comment mode, every document a comment
links. It reads each document's version from the source's metadata and
uploads a new version of the same evidence item only when the document
changed. A changed document can stay stale for up to one interval.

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

**Kickstart after deploy.** A custom resource invokes the function once after
the stack is created. The function puts one full-refresh request on the bus
and answers. It always answers SUCCESS, so a failed kickstart never rolls back
a deployment. The kickstart runs again when `Project`, `CommentTrigger`,
`Framework`, `FrameworkVersion`, `ControlIds` or the connector settings
change. A code-only update does not repeat it.

## Assessments

In comment mode, the function starts an assessment of a control when a
document is linked to it, and of every control an evidence item is linked to
when that document changes. This holds for a changed document from the source
links too, when its evidence item already has links in the framework.

Without comment mode the function is given no framework. It uploads documents
and starts no assessment.

## How a document stays current

Each document has one evidence item for its whole life. The evidence id comes
from the source's stable identity, such as a Drive file id or a Confluence
page id. A renamed document keeps its item, and only the title changes.

A run uploads a document only when its version differs from the marker on the
evidence item. An unchanged document is never uploaded again. A new version
keeps every control link the item had.

Evidence created before release 1.5.0 used names with the version in the
title. The first run that sees such a document migrates it once: it creates
the new item and moves the old item's control links to it. This happens only
when the document is unchanged since that import. Otherwise the old item stays
linked beside the new one, and you can unlink it by hand.

## Requirements

- The AWS CLI v2, with credentials for the account that holds your Assurance
  environment.
- An S3 bucket for the deployment package. The function needs no state
  bucket.
- To build the deployment zip: Python 3, `zip`, the DejaVu fonts, and network
  access to PyPI. The build is reproducible from the pinned `requirements.lock`
  and the fonts on your build host.

## Deploy

```bash
# 1. Build the deployment zip. `make build` builds it from the library at
#    ../library in this repository and writes build/assurance-evidence-import.zip,
#    where the template expects it.
make build

# 2. Configure. Put the links to collect in SourceLinks.
cp parameters.example.env parameters.env && $EDITOR parameters.env

# 3. Upload the zip and deploy the stack.
make deploy ARTIFACT_BUCKET=my-deployment-bucket

# 4. Put your tokens into the secrets the stack created.
make outputs
aws secretsmanager put-secret-value \
  --secret-id assurance-evidence-import/atlassian \
  --secret-string 'your-atlassian-api-token'
aws secretsmanager put-secret-value \
  --secret-id assurance-evidence-import/gdrive \
  --secret-string file:///path/to/service-account-key.json
aws secretsmanager put-secret-value \
  --secret-id assurance-evidence-import/terraform \
  --secret-string 'your-hcp-terraform-token'

# 5. Run a sweep and check that it works.
aws lambda invoke --function-name assurance-evidence-import:live /dev/stdout
aws logs tail /aws/lambda/assurance-evidence-import --since 5m
```

Run only the `put-secret-value` commands for the connectors you enabled. The
secret names use your `FunctionName`; `make outputs` shows them.

The kickstart runs a full refresh as soon as the stack is created. That is
before step 4, so its fetches fail on the empty secrets. Step 5 runs a sweep
after the tokens are in place. The sweep collects every source link, and the
log shows one `uploaded` line per document. In comment mode it also reads
every existing comment on the watched controls: if some already contain
document links, it uploads them and starts an assessment on each control
whose link resolves to evidence. With no source links and no link comments
yet, `{"ok": true, ...}` and zero uploads is normal. `{"ok": false}` carries
the reason in `error` or `errors`. Before step 4, the reason is an empty
secret.

To see what a run did:

```bash
aws logs filter-log-events --log-group-name /aws/lambda/assurance-evidence-import \
  --start-time $(($(date +%s) - 900))000 \
  --filter-pattern '?uploaded ?"new-version" ?skip ?error ?"run-error" ?"run "' \
  --query 'events[].message' --output text
```

In AWS Assurance, each collected document is an evidence item named after the
document. Its link mode is `AUTO`, and its controls appear once the analysis
finishes, usually within a few minutes. A document that matches no control of
the project's frameworks stays without a link.

`make deploy` tags every resource with `Application` and `ManagedBy`. To use
your own tags, pass `TAGS`:

```bash
make deploy ARTIFACT_BUCKET=my-deployment-bucket \
  TAGS="Application=assurance-evidence-import cost-center=my-team"
```

To deploy with the AWS console instead, run `make package
ARTIFACT_BUCKET=...` and upload `build/packaged.yaml`. Acknowledge the IAM
and transform capabilities when prompted.

## Connector setup

[CONNECTOR-SETUP.md](../CONNECTOR-SETUP.md) has step-by-step instructions for
each connector. In short:

- **Jira and Confluence** share one Atlassian API token. The token's account
  must be able to see every page and issue that people link.
- **Google Drive** uses a service-account JSON key. Share the Drive folders
  that hold your documents with the service account's email address, with
  view access. The connector requests read-only access.
- **HCP Terraform** uses a team token for a team with the Read role on the
  workspaces that people link, or on HCP Terraform Free an organization
  token. Organization links, which import policy sets, need the Manage
  policies permission. For Terraform Enterprise, set `TerraformHost`.

## Updating

Change `parameters.env` or the deployment zip, then run `make deploy` again.
To turn a connector off, set its value to empty or `false`. Do not delete the
line: a parameter you leave out keeps its previous value.

A deploy that changes the code, or a parameter the function uses, publishes a
new function version. Every trigger invokes the `live` alias. The alias moves
to the new version in one step, so a run never sees new code with old
configuration. `make outputs` shows the live version.

### Updating from a release before 2.0.0

- A stack keeps the parameter values it has. A stack with `CommentTrigger` set
  to `create-trail` or `existing-log-group` stays in comment mode. `off` now
  means `sweep`, which is what it did before.
- The default of `CommentTrigger` is now `none`. If `parameters.env` has no
  `CommentTrigger` line and you create a new stack from it, add the line to
  keep comment mode.
- To collect source links as well, add `SourceLinks`. Comment mode stays as it
  is.
- The function's role gains read access to `/<FunctionName>/sources` in
  Parameter Store, and the stack creates one parameter and one EventBridge
  rule.
- `Framework` and `FrameworkVersion` no longer have a default. A stack keeps
  the values it has. Check that its framework is still one that AWS Assurance
  offers and that the project uses; if not, set another. A new stack in
  comment mode must name both.
- A parameter change now takes effect with the deploy that makes it. In
  earlier releases a deploy that changed only parameters updated the function
  but left the `live` alias on the old configuration until the next code
  change. The template now also uses the `AWS::LanguageExtensions` transform
  for this. `make deploy` already passes the capability it needs.

`StateBucket`, `StatePrefix` and `ScheduleRateMinutes` are deprecated and
ignored. They remain only so that existing stacks and parameter files still
update. You can remove them from `parameters.env`. The stack never managed
the old state bucket, so the bucket and its `watermark.json` stay until you
delete them.

## Third-party attribution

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

With `KmsKeyArn` empty, the secrets and the log groups use AWS managed keys,
and the comment trail and its bucket use SSE-S3. To use your own key, set
`KmsKeyArn` to its full ARN. The stack then uses it for the secrets, the log
groups and, with `CommentTrigger` set to `create-trail`, the comment trail and
its bucket.

The key policy must allow `logs.<region>.amazonaws.com` to use the key, or
the log groups cannot be created. With `create-trail`, it must also allow
CloudTrail to use the key for this trail, or the trail cannot be created.
Replace `REGION`, `ACCOUNT` and `FUNCTION` (the `FunctionName` parameter):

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

The stack creates one empty Secrets Manager secret per connector and grants
the function permission to read it. The token never appears in the
template, the parameters, or the stack events. You write it once with
`put-secret-value`. To rotate a token, run `put-secret-value` again; the next
run uses the new value without a redeploy.

## Monitoring

The log group is the only monitoring surface. At the default `INFO` log
level, every skipped link is logged with its skip reason, and every run ends
with a `run` summary line that names its trigger (`sources-changed`,
`comment`, `sweep` or `request`) and counts uploads, new versions, unchanged
documents, skips, assessments and errors:

```bash
aws logs tail /aws/lambda/assurance-evidence-import --since 1h
```

A run that fails returns `{"ok": false}` with the reason in `error` or
`errors`. The function catches its own errors, so the Lambda `Errors` metric
counts only crashes.

The stack creates no alarms. If you depend on the import, add:

- an alarm on the Lambda `Invocations` metric, to catch a sweep that stops.
  With the sweep on, the function runs at least once per interval.
- log metric filters for runs that fail without a Lambda error:
  `?"configuration rejected" ?"event rejected" ?"run failed"` for runs that
  stop early, and `"run-error"` for runs that finish with errors.
- a log metric filter for `"document could not be retrieved"`, to catch
  fetches that keep failing, such as an expired token. These are logged as
  skips and retried on the next sweep.

## Operational notes

**Only one run at a time.** The function has a reserved concurrency of 1, so
two runs never upload the same new version of a document. Events that arrive
during a run wait in Lambda's asynchronous queue and run after it. Do not
raise the concurrency limit.

**Each trigger collects only what it is about.** A run started by a comment
event reads only the comments the event names, and leaves the source links
alone. A run started by a change to the source links reads no comments. A
sweep and a full-refresh request for all controls do both: they collect the
source links and, in comment mode, list every watched control and read its
comments. `MaxWorkers` sets how many `ListComments` calls run in parallel.
Lower it if those calls are throttled.

**A source list that cannot be read stops only the source links.** The
comments of that run are still collected, and the run reports the error.

**Leave `ControlIds` empty except when debugging.** It applies to comment mode
only. With a fixed list, a control that someone forgot to add looks like a
broken import.

**A full refresh does not upload unchanged documents.** A full-refresh
request reads every comment again and checks every linked document. It
uploads only documents whose version changed, and with `"assess": "changed"`
it assesses only the controls whose evidence changed or was newly linked.

**A run near its timeout stops early.** The function timeout is 900 seconds.
A run stops taking new links about a minute before that and leaves the rest
for the next run. Assessments that have not started yet are recorded in the
evidence item's description, so the next run starts them.

**Use a separate `FunctionName` per deployment.** Two deployments in one
account must not share a function name. The roles, log groups, schedule,
event rule, trail and secrets are named after it.

## Cost

Lambda runs only for the sweep, a change to the source links, comment events,
and requests. Source links add no other charge: the parameter is a standard
Parameter Store parameter. With `CommentTrigger` set to `create-trail`, the
comment trail adds CloudTrail data event charges, $0.10 per 100,000 events,
plus CloudWatch Logs ingestion for those events. Both are small at the volume
of comments people write. With `existing-log-group`, your existing trail
already carries these charges. With `none` or `sweep`, there is no trail.

## Removing the stack

```bash
make delete
```

This deletes the function, the schedule, the event rules, the roles, both log
groups, the trail, the source links parameter with the list in it, and the
secrets, including the tokens in them. Your deployment bucket stays, and so
does a parameter you created beside the stack's own. If you recreate the
stack, put the tokens in again (step 4).

With `CommentTrigger` set to `create-trail`, the stack keeps the trail bucket
(`DeletionPolicy: Retain`). CloudTrail can still deliver a file while the trail
is being removed, and CloudFormation cannot delete a bucket that holds
objects. Once the trail is gone, the bucket's 7-day expiry empties it. Delete
it after that, or empty and delete it at once:

```bash
BUCKET=$(aws cloudformation describe-stack-resource \
  --stack-name assurance-evidence-import \
  --logical-resource-id CommentTrailBucket \
  --query StackResourceDetail.PhysicalResourceId --output text)   # before make delete
make delete
aws s3 rb "s3://$BUCKET" --force
```

## Known limitations

- Connector tokens do not rotate automatically. To rotate, run
  `put-secret-value`.
- A link that produced no evidence because its fetch failed, or because its
  document is missing or not shared with the connector's account, is retried
  on every sweep until it works. There is no retry cap.
- A changed document can stay stale for up to one `SweepIntervalHours`
  interval. To refresh sooner, send a full-refresh request.
- With `CommentTrigger` set to `sweep`, a new comment waits for the next sweep.
- A folder, site or organization link is collected as one unit. The function
  checks its time limit between links, not inside one, so a first import of a
  very large container can take more than one run.
- The function does not start an assessment for a document that AWS Assurance
  linked automatically, unless comment mode is on and the document later
  changes.
- Jira and Confluence documents are rendered to PDF with the DejaVu fonts,
  which have no Chinese, Japanese or Korean glyphs. That text renders blank.
