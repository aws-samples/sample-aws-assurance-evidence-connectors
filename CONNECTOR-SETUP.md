# Connector setup

The evidence import collects evidence from four sources. What a link can point
at differs by connector, from an issue or a page to a file or a whole
workspace, as the table shows. Set up only the ones you use; each section is
independent. Every connector only reads, and each
credential goes into an AWS Secrets Manager secret that the deployment
creates empty.

To deploy the solution that uses these credentials, follow the Quickstart
in [cloudformation/README.md](cloudformation/README.md) or
[terraform/README.md](terraform/README.md). It builds the package, deploys,
and then has you store each credential below in the secret it created.

| Connector | What a link can point at | Credential |
|---|---|---|
| Jira | An issue | Atlassian API token |
| Confluence | A page and its child pages, up to 25 pages per link | The same Atlassian API token |
| Google Drive | A file, a Google Doc, Sheet, Slide or Drawing, or a folder | Google service-account JSON key |
| HCP Terraform | A workspace or an organization, in HCP Terraform or Terraform Enterprise | HCP Terraform team or organization API token |

## Where each credential goes

The deployment creates one empty secret per connector you turn on. With the
default function name, the secrets are:

| Connector | Secret |
|---|---|
| Jira and Confluence | `assurance-evidence-import/atlassian` |
| Google Drive | `assurance-evidence-import/gdrive` |
| HCP Terraform | `assurance-evidence-import/terraform` |

If you changed the function name, the secrets use it instead. CloudFormation
lists them with `make outputs`; Terraform with `terraform output`.

Store a value with:

```bash
aws secretsmanager put-secret-value \
  --secret-id assurance-evidence-import/<connector> \
  --secret-string '<value>'
```

To replace a credential later, run the same command again. The next run uses
the new value, with no redeploy.

## Jira and Confluence

Jira and Confluence share one Atlassian site, account and API token.

1. Choose the Atlassian account the import reads as. A dedicated account is
   best. It must be able to see every issue and page that people link; a
   document it cannot see is reported as "document not found, or not visible
   to the connector's account". It needs:
   - Jira: the Browse projects permission on every project that holds
     evidence. An issue security level hides an issue from accounts outside
     it.
   - Confluence: View permission on every space that holds evidence. A page
     restriction hides a page, and its child pages, from accounts it does not
     name.

   Attachments are visible to anyone who can see their issue or page. The
   account needs no write or administration permission.
2. Signed in as that account, create an API token at the
   [Atlassian API tokens page](https://id.atlassian.com/manage-profile/security/api-tokens).
   Use Create API token, not Create API token with scopes: a scoped token does
   not work
   against the site URL the import calls. Atlassian API tokens expire, at most
   a year after creation. Before yours expires, create a new one and store it
   in the secret.
3. Set the site URL (for example `https://example.atlassian.net`) and the
   account's email address in the deployment parameters.
4. Store the API token in the `atlassian` secret.

Issues and pages are rendered to PDF, and their attachments are uploaded as
separate evidence.

## Google Drive

The import reads Drive as a Google Cloud service account, with read-only
access.

1. In a Google Cloud project you own, enable the Google Drive API.
2. Create a service account with no roles, and create a JSON key for it.
3. In Google Drive, share each folder that holds evidence with the service
   account's email address, as Viewer. For a shared drive, add the service
   account as a member with the Viewer role. The service account can read only
   what is shared with it.
4. Turn Google Drive on in the deployment parameters and store the whole JSON
   key in the `gdrive` secret:

   ```bash
   aws secretsmanager put-secret-value \
     --secret-id assurance-evidence-import/gdrive \
     --secret-string file:///path/to/service-account-key.json
   ```

A service account's address ends in `gserviceaccount.com`, so Google
Workspace treats it as outside your organization. Two Workspace settings can
block it:

- External sharing. If your admin limits sharing to your own domain, the
  folder cannot be shared with the service account. The admin must allow
  sharing with it, for example for the organizational unit that owns the
  evidence. For shared drives, the setting that lets people outside your
  organization access shared drive files must also allow it. See
  [Manage external sharing for your organization](https://support.google.com/a/answer/60781).
- Download restrictions. A file whose owner turned off downloading for
  viewers, or a data loss prevention rule, leaves the file visible but
  refuses the download. The import reports it as visible but not
  downloadable. See
  [Share files from Google Drive](https://support.google.com/drive/answer/2494822).

Google Docs are exported as HTML, Sheets as CSV, and Slides and Drawings as
PDF. Other files are downloaded as they are. A folder link imports the files
directly in that folder, one level deep.

## HCP Terraform

The import reads HCP Terraform (HashiCorp's hosted Terraform service,
formerly Terraform Cloud) or Terraform Enterprise through its API, with
read-only requests. It never reads state or variables.

1. Choose the token. The import needs read access to the runs of every
   workspace that people link; for workspace links, that is all it needs.
   - If your organization can create teams, create a team for the import and
     give it the Read role on those workspaces, under the workspace's
     Settings > Team Access, or on their project. Then create a team token
     under Organization settings > API tokens > Team tokens. It reaches only
     those workspaces and is not tied to a person. The Read role can also
     read state and variables; the import never requests them.
   - On HCP Terraform Free, the only team is owners, so create an
     organization token under Organization settings > API tokens >
     Organization tokens. An organization has one organization token at a
     time, and creating a new one replaces the old one, so check first that
     nothing else uses it. It is not tied to a person, but it can change most
     of the organization, so keep it only in the secret.
2. For organization links, which import the organization's policy sets, the
   token also needs the Manage policies organization permission. HCP
   Terraform requires it even to list policy sets. An organization token has
   it. Workspace links do not need it.
3. Turn HCP Terraform on in the deployment parameters. For Terraform
   Enterprise, also set the Terraform host, for example `tfe.example.com`.
4. Store the token in the `terraform` secret.

HCP Terraform team and organization tokens carry an expiry date. You set it
when you create the token; if you leave it unset, the token expires two years
after creation. Before yours expires, create a new one and store it in the
secret.

### Links

Use the address-bar URL of a workspace or an organization:

```
https://app.terraform.io/app/<organization>/workspaces/<workspace>
https://app.terraform.io/app/<organization>
```

On Terraform Enterprise, use your own host in place of `app.terraform.io`.

A page inside a workspace, such as its runs or settings, counts as the
workspace. A workspace link imports three documents: the workspace's
settings, its most recent policy results (Sentinel and OPA), and its 20 most
recent runs with who queued each, how it ended and, for applied runs, whether
someone confirmed the plan. An organization link imports its policy sets.

The function runs outside a VPC and calls `app.terraform.io`, or your
Terraform Enterprise host, over HTTPS. A Terraform Enterprise host that is
not reachable from the internet cannot be read. If your HCP Terraform
organization restricts API access by IP address, allow the function's
outbound addresses.

## Checking a connector

After you store a credential, add a link the connector serves to the
solution's source-links list, or in comment mode paste it into a comment on a
control.

You set the source-links list through your deployment parameter: `SourceLinks`
for CloudFormation, `source_links` for Terraform. Either one writes the list to
an AWS Systems Manager Parameter Store parameter named
`/<function-name>/sources/links` (one link per line), so with the default
function name the parameter is `/assurance-evidence-import/sources/links`. You
can also edit that parameter directly, for example:

```bash
aws ssm put-parameter \
  --name /assurance-evidence-import/sources/links \
  --type String --overwrite \
  --value 'https://example.atlassian.net/wiki/spaces/SEC/pages/123'
```

A later deploy rewrites the parameter from the deployment parameter, so for a
lasting change set `SourceLinks` or `source_links` there. Either way, changing
the list starts a run at once. Your deployment README covers this in full, in
its Source links section.

Within a few minutes, the document appears in AWS Assurance as evidence. In
comment mode it appears on the control, and an assessment starts. If it does
not, the function's log group has a line for the link with the reason it was
skipped:

```bash
aws logs tail /aws/lambda/assurance-evidence-import --since 1h
```

The most common cause is a document the connector's account cannot see. It
is reported as "document not found, or not visible to the connector's
account". For HCP Terraform, it usually means the token's team has no access
to the workspace.
