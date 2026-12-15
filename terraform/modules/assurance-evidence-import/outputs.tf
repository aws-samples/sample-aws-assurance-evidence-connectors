output "function_name" {
  description = "Name of the poll function, for aws lambda invoke when verifying a deploy."
  value       = aws_lambda_function.poll.function_name
}

output "function_arn" {
  description = "Unqualified ARN of the poll function."
  value       = aws_lambda_function.poll.arn
}

output "alias_arn" {
  description = "ARN of the live alias, which every trigger invokes and the only target the scheduler role may call."
  value       = aws_lambda_alias.live.arn
}

output "function_version" {
  description = "Published version the live alias currently points at. This changes on every code or configuration change."
  value       = aws_lambda_alias.live.function_version
}

output "role_arn" {
  description = "ARN of the function's execution role."
  value       = aws_iam_role.poll.arn
}

output "log_group" {
  description = "Log group carrying the per-item skip, relink and error reasons, which are recorded nowhere else."
  value       = aws_cloudwatch_log_group.poll.name
}

output "schedule_name" {
  description = "Name of the EventBridge Scheduler schedule that runs the sweep."
  value       = aws_scheduler_schedule.poll.name
}

output "request_rule_name" {
  description = "EventBridge rule on the default bus that runs operator requests (source assurance.evidence-import, detail-type EvidenceImportRequest)."
  value       = aws_cloudwatch_event_rule.requests.name
}

output "source_links_parameter_name" {
  description = "Parameter Store parameter that holds the links to collect, one per line."
  value       = aws_ssm_parameter.source_links.name
}

output "comment_log_group_name" {
  description = "Log group whose comment events invoke the function, or null when no trail or log group delivers them."
  value       = local.comment_log_group_name
}

output "atlassian_secret_name" {
  description = "Name of the empty Atlassian token secret to populate with put-secret-value, or null if the connector is not configured."
  value       = one(aws_secretsmanager_secret.atlassian[*].name)
}

output "gdrive_secret_name" {
  description = "Name of the empty Google service-account key secret to populate with put-secret-value, or null if the connector is not configured."
  value       = one(aws_secretsmanager_secret.gdrive[*].name)
}

output "terraform_secret_name" {
  description = "Name of the empty HCP Terraform API token secret to populate with put-secret-value, or null if the connector is not configured."
  value       = one(aws_secretsmanager_secret.terraform[*].name)
}

output "connector_ids" {
  description = "Connector ids the deployed function is configured to route links to."
  value       = sort(keys(local.connectors))
}

output "connector_settings" {
  description = "Setting names sent to each connector, without their values. Names only, so it is safe to print and is what tests assert on: the token values are secret ARNs and unknown until apply, but a setting appearing or disappearing is a behaviour change."
  value       = { for id, settings in local.connectors : id => sort(keys(settings)) }
}

output "handler_environment" {
  description = "Environment the handler will read, excluding ASSURANCE_CONNECTORS. That one key is excluded for two reasons: it carries Secrets Manager ARNs, and because it does, it is unknown until apply — which would make the whole map unknown and untestable at plan time."
  value       = { for k, v in local.environment : k => v if k != "ASSURANCE_CONNECTORS" }
}
