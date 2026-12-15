module "bridge" {
  source = "./modules/assurance-evidence-import"

  function_name = var.function_name

  # Where the evidence goes, and the documents to collect
  environment_arn = var.environment_arn
  project         = var.project
  source_links    = var.source_links

  # Comment mode only
  framework         = var.framework
  framework_version = var.framework_version

  control_ids = var.control_ids

  # What invokes the function, besides operator requests on the default bus.
  # var.state_bucket and var.state_prefix are deprecated and not passed on.
  comment_trigger                 = var.comment_trigger
  existing_comment_log_group_name = var.existing_comment_log_group_name
  sweep_enabled                   = var.sweep_enabled
  sweep_interval_hours            = var.sweep_interval_hours

  # Connectors. No token appears here: the module creates one empty secret per
  # connector and it is populated once, outside Terraform. The module treats
  # null as "no Jira, no Confluence", so a deployment with only one of the
  # other connectors works.
  atlassian = var.atlassian_site == null ? null : {
    site  = var.atlassian_site
    email = var.atlassian_email
  }
  gdrive_enabled = var.gdrive_enabled
  terraform      = var.terraform_enabled ? { host = var.terraform_host } : null

  # Built by scripts/build.sh. Anchored to path.root so the zip is found no
  # matter which directory terraform is invoked from.
  package_zip = "${path.root}/build/assurance-evidence-import.zip"

  max_workers        = 2
  log_level          = "INFO"
  log_retention_days = 90

  secret_kms_key_id              = var.kms_key_arn
  log_kms_key_id                 = var.kms_key_arn
  trail_kms_key_id               = var.kms_key_arn
  secret_recovery_window_in_days = var.secret_recovery_window_in_days
}
