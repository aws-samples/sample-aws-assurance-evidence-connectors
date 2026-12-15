# Connector credentials.
#
# Terraform creates each secret but never its value. An
# aws_secretsmanager_secret_version here would put the token into
# terraform.tfstate as plain text. So the module creates an empty, named,
# access-controlled place for each token, and you fill it once:
#
#   aws secretsmanager put-secret-value \
#     --secret-id "$(terraform output -raw atlassian_secret_name)" \
#     --secret-string 'the-token'
#
# Until then, each run returns ok=false and names the empty secret. Rotating a
# token is another put-secret-value, not an apply, and never shows as drift.

resource "aws_secretsmanager_secret" "atlassian" {
  count = var.atlassian == null ? 0 : 1

  name        = "${local.secret_name_prefix}/atlassian"
  description = "Atlassian API token for the Assurance evidence import. Jira and Confluence share it. Value is set outside Terraform."

  kms_key_id = var.secret_kms_key_id

  # Deleting a secret schedules it; it is not gone at once. Recreating this
  # module inside that window fails on the secret name unless this is 0. 30
  # days is the safe default for a credential.
  recovery_window_in_days = var.secret_recovery_window_in_days
}

resource "aws_secretsmanager_secret" "gdrive" {
  count = var.gdrive_enabled ? 1 : 0

  name        = "${local.secret_name_prefix}/gdrive"
  description = "Google service-account JSON key for the Assurance evidence import. Value is set outside Terraform."

  kms_key_id = var.secret_kms_key_id

  recovery_window_in_days = var.secret_recovery_window_in_days
}

resource "aws_secretsmanager_secret" "terraform" {
  count = var.terraform == null ? 0 : 1

  name        = "${local.secret_name_prefix}/terraform"
  description = "HCP Terraform or Terraform Enterprise API token for the Assurance evidence import. Value is set outside Terraform."

  kms_key_id = var.secret_kms_key_id

  recovery_window_in_days = var.secret_recovery_window_in_days
}
