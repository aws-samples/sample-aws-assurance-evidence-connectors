output "function_name" {
  description = "Name of the poll function, for aws lambda invoke when verifying a deploy."
  value       = module.bridge.function_name
}

output "function_version" {
  description = "Published version the live alias points at. This changes on every code or configuration change."
  value       = module.bridge.function_version
}

output "log_group" {
  description = "Log group carrying the per-item skip, relink and error reasons, which are recorded nowhere else."
  value       = module.bridge.log_group
}

output "atlassian_secret_name" {
  description = "Name of the empty Atlassian token secret to populate with put-secret-value."
  value       = module.bridge.atlassian_secret_name
}

output "gdrive_secret_name" {
  description = "Name of the empty Google service-account key secret to populate with put-secret-value."
  value       = module.bridge.gdrive_secret_name
}

output "terraform_secret_name" {
  description = "Name of the empty HCP Terraform API token secret to populate with put-secret-value."
  value       = module.bridge.terraform_secret_name
}

output "request_rule_name" {
  description = "EventBridge rule on the default bus that runs operator requests (source assurance.evidence-import, detail-type EvidenceImportRequest)."
  value       = module.bridge.request_rule_name
}

output "source_links_parameter_name" {
  description = "Parameter Store parameter that holds the links to collect, one per line."
  value       = module.bridge.source_links_parameter_name
}

output "comment_log_group_name" {
  description = "Log group whose comment events invoke the function, or null when no trail or log group delivers them."
  value       = module.bridge.comment_log_group_name
}

output "connector_ids" {
  description = "Connector ids the deployed function routes links to."
  value       = module.bridge.connector_ids
}
