# assurance-evidence-import

Deploys the Assurance evidence import: a Lambda function that collects the
documents behind a list of source links, uploads them to AWS Assurance as
evidence with `linkMode=AUTO`, and keeps that evidence current when the
documents change. In comment mode it also collects the documents that control
comments link, links each to that control, and re-assesses the control.

Four triggers invoke the function's `live` alias:

- **A change to the source links** (`source_links`). The list is one Parameter
  Store parameter, `/<function_name>/sources/links`. An EventBridge rule on the
  default bus, `<function_name>-sources`, runs the function when a parameter
  under `/<function_name>/sources` is created or updated.
- **New comments** (`comment_trigger`). `none`, the default, turns comment mode
  off. `sweep` reads comments on the schedule only. `create-trail` creates a
  CloudTrail trail that records only `CreateComment` and `UpdateComment` data
  events for this environment, a log group for them, and a subscription filter
  on it. `existing-log-group` puts only the subscription on
  `existing_comment_log_group_name`. Comment mode needs `framework` and
  `framework_version`.
- **The sweep** (`sweep_enabled`, `sweep_interval_hours`). An EventBridge
  Scheduler schedule that checks every collected document and refreshes the
  ones that changed.
- **Operator requests**. An EventBridge rule on the default bus,
  `<function_name>-requests`, for events with source `assurance.evidence-import`
  and detail-type `EvidenceImportRequest`. After a deploy that changes a setting
  a run depends on, Terraform invokes the function once with
  `{"mode":"kickstart"}`, and the function puts one full-refresh request there.

The function keeps no state of its own. `state_bucket`, `state_prefix`,
`schedule_expression`, `schedule_interval_seconds` and `timeout_seconds` are
deprecated and ignored.

This is one module because its resources only work as a set: the function, its
triggers, its IAM roles, and its secrets are not useful on their own.

The module does not configure a provider and does not take a region. It reads
the account, partition, and region from the caller's provider, so they cannot
disagree. See `data.tf`.

## Usage

```hcl
module "assurance_evidence_import" {
  source = "./modules/assurance-evidence-import"

  environment_arn = "arn:aws:assurance:us-west-2:111122223333:environment/..."
  project         = "my-project"

  source_links = [
    "https://drive.google.com/drive/folders/your-folder-id",
  ]

  atlassian = {
    site  = "https://example.atlassian.net"
    email = "compliance@example.com"
  }
  gdrive_enabled = true

  # HCP Terraform. Use {} for app.terraform.io, or set host for Terraform
  # Enterprise. Omit it, or set null, to deploy without the connector.
  terraform = { host = "tfe.example.com" }

  package_zip = "${path.root}/build/assurance-evidence-import.zip"
}
```

## Tests

```bash
cd modules/assurance-evidence-import && terraform test
```

The tests run in plan mode only. They create nothing and read no AWS resource.
A built `package_zip` must exist for the plan to work.

<!-- BEGIN_TF_DOCS -->
## Requirements

| Name | Version |
|------|---------|
| <a name="requirement_terraform"></a> [terraform](#requirement\_terraform) | >= 1.6 |
| <a name="requirement_aws"></a> [aws](#requirement\_aws) | >= 6.0 |

## Providers

| Name | Version |
|------|---------|
| <a name="provider_aws"></a> [aws](#provider\_aws) | 6.75.0 |

## Resources

| Name | Type |
|------|------|
| [aws_cloudtrail.comments](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/cloudtrail) | resource |
| [aws_cloudwatch_event_rule.requests](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/cloudwatch_event_rule) | resource |
| [aws_cloudwatch_event_rule.sources](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/cloudwatch_event_rule) | resource |
| [aws_cloudwatch_event_target.requests](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/cloudwatch_event_target) | resource |
| [aws_cloudwatch_event_target.sources](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/cloudwatch_event_target) | resource |
| [aws_cloudwatch_log_group.comments](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/cloudwatch_log_group) | resource |
| [aws_cloudwatch_log_group.poll](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/cloudwatch_log_group) | resource |
| [aws_cloudwatch_log_subscription_filter.comments](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/cloudwatch_log_subscription_filter) | resource |
| [aws_iam_role.comment_trail](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/iam_role) | resource |
| [aws_iam_role.poll](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/iam_role) | resource |
| [aws_iam_role.scheduler](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/iam_role) | resource |
| [aws_iam_role_policy.comment_trail](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/iam_role_policy) | resource |
| [aws_iam_role_policy.poll](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/iam_role_policy) | resource |
| [aws_iam_role_policy.scheduler](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/iam_role_policy) | resource |
| [aws_lambda_alias.live](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/lambda_alias) | resource |
| [aws_lambda_function.poll](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/lambda_function) | resource |
| [aws_lambda_invocation.kickstart](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/lambda_invocation) | resource |
| [aws_lambda_permission.comments](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/lambda_permission) | resource |
| [aws_lambda_permission.requests](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/lambda_permission) | resource |
| [aws_lambda_permission.sources](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/lambda_permission) | resource |
| [aws_s3_bucket.comment_trail](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/s3_bucket) | resource |
| [aws_s3_bucket_lifecycle_configuration.comment_trail](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/s3_bucket_lifecycle_configuration) | resource |
| [aws_s3_bucket_ownership_controls.comment_trail](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/s3_bucket_ownership_controls) | resource |
| [aws_s3_bucket_policy.comment_trail](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/s3_bucket_policy) | resource |
| [aws_s3_bucket_public_access_block.comment_trail](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/s3_bucket_public_access_block) | resource |
| [aws_s3_bucket_server_side_encryption_configuration.comment_trail](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/s3_bucket_server_side_encryption_configuration) | resource |
| [aws_scheduler_schedule.poll](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/scheduler_schedule) | resource |
| [aws_secretsmanager_secret.atlassian](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/secretsmanager_secret) | resource |
| [aws_secretsmanager_secret.gdrive](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/secretsmanager_secret) | resource |
| [aws_secretsmanager_secret.terraform](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/secretsmanager_secret) | resource |
| [aws_ssm_parameter.source_links](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/ssm_parameter) | resource |
| [aws_caller_identity.current](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/data-sources/caller_identity) | data source |
| [aws_iam_policy_document.comment_trail_assume](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/data-sources/iam_policy_document) | data source |
| [aws_iam_policy_document.comment_trail_bucket](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/data-sources/iam_policy_document) | data source |
| [aws_iam_policy_document.comment_trail_logs](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/data-sources/iam_policy_document) | data source |
| [aws_iam_policy_document.poll](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/data-sources/iam_policy_document) | data source |
| [aws_iam_policy_document.poll_assume](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/data-sources/iam_policy_document) | data source |
| [aws_iam_policy_document.scheduler](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/data-sources/iam_policy_document) | data source |
| [aws_iam_policy_document.scheduler_assume](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/data-sources/iam_policy_document) | data source |
| [aws_partition.current](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/data-sources/partition) | data source |
| [aws_region.current](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/data-sources/region) | data source |

## Inputs

| Name | Description | Type | Default | Required |
|------|-------------|------|---------|:--------:|
| <a name="input_environment_arn"></a> [environment\_arn](#input\_environment\_arn) | ARN of the Assurance environment to watch, as arn:aws:assurance:REGION:ACCOUNT:environment/UUID. | `string` | n/a | yes |
| <a name="input_package_zip"></a> [package\_zip](#input\_package\_zip) | Path to the deployment package built by scripts/build.sh. Required because a relative default would resolve against the calling root, not this module, and silently point at nothing. | `string` | n/a | yes |
| <a name="input_project"></a> [project](#input\_project) | Name of the Assurance project within the environment. | `string` | n/a | yes |
| <a name="input_atlassian"></a> [atlassian](#input\_atlassian) | Jira and Confluence settings, or null for neither. One Atlassian token serves both, so one secret is created. | <pre>object({<br/>    site       = string<br/>    email      = string<br/>    confluence = optional(bool, true)<br/>  })</pre> | `null` | no |
| <a name="input_comment_trigger"></a> [comment\_trigger](#input\_comment\_trigger) | Comment mode: also collect the documents that comments on controls link, and link each to that control. none turns comment mode off. sweep reads the comments on the schedule only. create-trail also runs at once on a new comment, through a CloudTrail trail that records only Assurance comment events for this environment. existing-log-group does the same through a log group an existing trail already writes those events to. off is the earlier name of sweep and is kept for deployments that set it. | `string` | `"none"` | no |
| <a name="input_control_groups"></a> [control\_groups](#input\_control\_groups) | Optional subset of control groups to watch. Empty, the default, watches every control in the framework. | `list(string)` | `[]` | no |
| <a name="input_control_ids"></a> [control\_ids](#input\_control\_ids) | Comment mode only. Controls to watch. Empty, the default, watches every control in the framework. | `list(string)` | `[]` | no |
| <a name="input_enable_xray_tracing"></a> [enable\_xray\_tracing](#input\_enable\_xray\_tracing) | Whether to enable AWS X-Ray active tracing on the function. | `bool` | `false` | no |
| <a name="input_existing_comment_log_group_name"></a> [existing\_comment\_log\_group\_name](#input\_existing\_comment\_log\_group\_name) | Log group to subscribe to when comment\_trigger is existing-log-group. Ignored otherwise. | `string` | `""` | no |
| <a name="input_framework"></a> [framework](#input\_framework) | Comment mode only, and required there. Name of the framework, enabled in the project, whose control comments are read. For example AWS:CIS-Security-Controls. | `string` | `""` | no |
| <a name="input_framework_version"></a> [framework\_version](#input\_framework\_version) | Comment mode only, and required there. Version of that framework. For example 8.1. | `string` | `""` | no |
| <a name="input_function_name"></a> [function\_name](#input\_function\_name) | Name of the poll function. The IAM roles, log groups, schedule, event rule and trail derive their names from it. | `string` | `"assurance-evidence-import"` | no |
| <a name="input_gdrive_enabled"></a> [gdrive\_enabled](#input\_gdrive\_enabled) | Whether to configure the Google Drive connector and create a secret for its service-account JSON key. The deployment package must include the Google client libraries; scripts/build.sh bundles them. | `bool` | `false` | no |
| <a name="input_localdrive_root"></a> [localdrive\_root](#input\_localdrive\_root) | Path to a fixtures directory inside the deployment package for the credential-free demo connector, or null to omit it. | `string` | `null` | no |
| <a name="input_log_kms_key_id"></a> [log\_kms\_key\_id](#input\_log\_kms\_key\_id) | ARN of a KMS key to encrypt the log group, or null to use the default CloudWatch Logs encryption. | `string` | `null` | no |
| <a name="input_log_level"></a> [log\_level](#input\_log\_level) | Value of ASSURANCE\_LOG\_LEVEL. The handler treats an unknown value as INFO instead of failing. | `string` | `"INFO"` | no |
| <a name="input_log_retention_days"></a> [log\_retention\_days](#input\_log\_retention\_days) | Days to keep the function's logs. The per-link skip and error reasons exist nowhere else. | `number` | `30` | no |
| <a name="input_max_workers"></a> [max\_workers](#input\_max\_workers) | How many parallel workers call the connectors and the API. This, not the sweep interval, sets how hard each run hits the rate limits. | `number` | `2` | no |
| <a name="input_memory_mb"></a> [memory\_mb](#input\_memory\_mb) | Function memory in MiB. Measured at 512: a quiet run uses about 0.25 GB-seconds, a run that fetches and renders about 2. | `number` | `512` | no |
| <a name="input_schedule_expression"></a> [schedule\_expression](#input\_schedule\_expression) | Deprecated and ignored. Use sweep\_interval\_hours. | `string` | `null` | no |
| <a name="input_schedule_interval_seconds"></a> [schedule\_interval\_seconds](#input\_schedule\_interval\_seconds) | Deprecated and ignored. Use sweep\_interval\_hours. | `number` | `null` | no |
| <a name="input_secret_kms_key_id"></a> [secret\_kms\_key\_id](#input\_secret\_kms\_key\_id) | Full ARN of a customer managed KMS key for the connector secrets, or null to use the AWS managed key. Must be a key ARN, not a key id and not an alias: this value is also the Resource of the function's kms:Decrypt grant, and IAM matches a KMS Resource only by key ARN. | `string` | `null` | no |
| <a name="input_secret_name_prefix"></a> [secret\_name\_prefix](#input\_secret\_name\_prefix) | Name prefix for the created secrets, for example PREFIX/atlassian. Defaults to function\_name, so two deployments in one account do not collide on a shared secret name. | `string` | `null` | no |
| <a name="input_secret_recovery_window_in_days"></a> [secret\_recovery\_window\_in\_days](#input\_secret\_recovery\_window\_in\_days) | Days Secrets Manager keeps a deleted secret before it is gone. Set 0 in throwaway environments; otherwise recreating a secret with the same name fails until the window ends. | `number` | `30` | no |
| <a name="input_source_links"></a> [source\_links](#input\_source\_links) | Links to the documents to collect. A link is a document, or a folder, site, page tree, repository or organization that is collected as a whole. Each document is uploaded with linkMode=AUTO, so AWS Assurance links it to the controls it is relevant to; the account needs auto-linking. The module stores the list in the Parameter Store parameter /<function\_name>/sources/links, one link per line. | `list(string)` | `[]` | no |
| <a name="input_state_bucket"></a> [state\_bucket](#input\_state\_bucket) | Deprecated and ignored. The function keeps no state of its own. | `string` | `null` | no |
| <a name="input_state_prefix"></a> [state\_prefix](#input\_state\_prefix) | Deprecated and ignored. | `string` | `null` | no |
| <a name="input_sweep_enabled"></a> [sweep\_enabled](#input\_sweep\_enabled) | Check every collected document on a schedule and refresh the ones that changed. Each check is one metadata call to the document's source. false keeps the schedule but disables it. | `bool` | `true` | no |
| <a name="input_sweep_interval_hours"></a> [sweep\_interval\_hours](#input\_sweep\_interval\_hours) | Hours between sweeps. A changed document can stay stale for up to one interval. | `number` | `24` | no |
| <a name="input_terraform"></a> [terraform](#input\_terraform) | HCP Terraform or Terraform Enterprise connector, or null to omit it. host is the Terraform Enterprise host name (for example tfe.example.com), or null for HCP Terraform (app.terraform.io). The API token is not an input: a secret is created and populated outside Terraform. | <pre>object({<br/>    host = optional(string)<br/>  })</pre> | `null` | no |
| <a name="input_timeout_seconds"></a> [timeout\_seconds](#input\_timeout\_seconds) | Deprecated and ignored. The timeout is fixed at 900 seconds, Lambda's maximum. | `number` | `null` | no |
| <a name="input_trail_kms_key_id"></a> [trail\_kms\_key\_id](#input\_trail\_kms\_key\_id) | Full ARN of a KMS key for the comment trail and its bucket (comment\_trigger = create-trail), or null to use SSE-S3. The key policy must allow the CloudTrail service principal to use it. | `string` | `null` | no |

## Outputs

| Name | Description |
|------|-------------|
| <a name="output_alias_arn"></a> [alias\_arn](#output\_alias\_arn) | ARN of the live alias, which every trigger invokes and the only target the scheduler role may call. |
| <a name="output_atlassian_secret_name"></a> [atlassian\_secret\_name](#output\_atlassian\_secret\_name) | Name of the empty Atlassian token secret to populate with put-secret-value, or null if the connector is not configured. |
| <a name="output_comment_log_group_name"></a> [comment\_log\_group\_name](#output\_comment\_log\_group\_name) | Log group whose comment events invoke the function, or null when no trail or log group delivers them. |
| <a name="output_connector_ids"></a> [connector\_ids](#output\_connector\_ids) | Connector ids the deployed function is configured to route links to. |
| <a name="output_connector_settings"></a> [connector\_settings](#output\_connector\_settings) | Setting names sent to each connector, without their values. Names only, so it is safe to print and is what tests assert on: the token values are secret ARNs and unknown until apply, but a setting appearing or disappearing is a behaviour change. |
| <a name="output_function_arn"></a> [function\_arn](#output\_function\_arn) | Unqualified ARN of the poll function. |
| <a name="output_function_name"></a> [function\_name](#output\_function\_name) | Name of the poll function, for aws lambda invoke when verifying a deploy. |
| <a name="output_function_version"></a> [function\_version](#output\_function\_version) | Published version the live alias currently points at. This changes on every code or configuration change. |
| <a name="output_gdrive_secret_name"></a> [gdrive\_secret\_name](#output\_gdrive\_secret\_name) | Name of the empty Google service-account key secret to populate with put-secret-value, or null if the connector is not configured. |
| <a name="output_handler_environment"></a> [handler\_environment](#output\_handler\_environment) | Environment the handler will read, excluding ASSURANCE\_CONNECTORS. That one key is excluded for two reasons: it carries Secrets Manager ARNs, and because it does, it is unknown until apply, which would make the whole map unknown and untestable at plan time. |
| <a name="output_log_group"></a> [log\_group](#output\_log\_group) | Log group carrying the per-item skip, relink and error reasons, which are recorded nowhere else. |
| <a name="output_request_rule_name"></a> [request\_rule\_name](#output\_request\_rule\_name) | EventBridge rule on the default bus that runs operator requests (source assurance.evidence-import, detail-type EvidenceImportRequest). |
| <a name="output_role_arn"></a> [role\_arn](#output\_role\_arn) | ARN of the function's execution role. |
| <a name="output_schedule_name"></a> [schedule\_name](#output\_schedule\_name) | Name of the EventBridge Scheduler schedule that runs the sweep. |
| <a name="output_source_links_parameter_name"></a> [source\_links\_parameter\_name](#output\_source\_links\_parameter\_name) | Parameter Store parameter that holds the links to collect, one per line. |
| <a name="output_terraform_secret_name"></a> [terraform\_secret\_name](#output\_terraform\_secret\_name) | Name of the empty HCP Terraform API token secret to populate with put-secret-value, or null if the connector is not configured. |
<!-- END_TF_DOCS -->
