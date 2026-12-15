# Declared here instead of letting Lambda create it, so that retention
# applies. A log group Lambda creates for itself keeps logs forever.
resource "aws_cloudwatch_log_group" "poll" {
  #checkov:skip=CKV_AWS_338:Retention is operator-configurable via var.log_retention_days so deployers set the value their own compliance policy requires; the module does not hardcode a sub-year retention.
  name              = "/aws/lambda/${var.function_name}"
  retention_in_days = var.log_retention_days
  kms_key_id        = var.log_kms_key_id
}
