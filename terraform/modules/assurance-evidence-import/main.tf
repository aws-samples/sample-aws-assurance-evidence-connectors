# ---------------------------------------------------------------------------
# The poll function
# ---------------------------------------------------------------------------

resource "aws_lambda_function" "poll" {
  function_name = var.function_name
  description   = "Imports documents linked in Assurance control comments as evidence, keeps them current, and re-assesses the controls."
  role          = aws_iam_role.poll.arn

  filename         = var.package_zip
  source_code_hash = filebase64sha256(var.package_zip)

  runtime       = "python3.12"
  handler       = "assurance.awslambda.handler"
  architectures = ["x86_64"]
  memory_size   = var.memory_mb

  # A sweep of a large framework reads every control's comments. Each run
  # stops taking new links a minute before the limit.
  timeout = 900

  # A published version freezes the zip and the environment together, so no
  # trigger can ever run new code with the old environment. Without it, the
  # provider updates code and configuration in two API calls, and a run landing
  # between them gets a mismatched function.
  publish = true

  # One run at a time, so two runs never upload the same new version. Events
  # that arrive meanwhile wait in Lambda's own async queue. This is a
  # correctness requirement, not tuning.
  reserved_concurrent_executions = 1

  environment {
    variables = local.environment
  }

  logging_config {
    log_format = "Text"
    log_group  = aws_cloudwatch_log_group.poll.name
  }

  dynamic "tracing_config" {
    for_each = var.enable_xray_tracing ? [1] : []
    content {
      mode = "Active"
    }
  }

  # The role's policy must exist before the first invocation, and the log group
  # before the function claims it implicitly.
  depends_on = [
    aws_iam_role_policy.poll,
    aws_cloudwatch_log_group.poll,
  ]

  lifecycle {
    precondition {
      condition     = length(local.connectors) > 0
      error_message = "No connector is configured, so every comment would be skipped as UNSUPPORTED_LINK. Set atlassian, gdrive_enabled, terraform or localdrive_root."
    }

    # A validation on existing_comment_log_group_name would need Terraform 1.9
    # to read comment_trigger, and this module supports 1.6.
    precondition {
      condition     = var.comment_trigger != "existing-log-group" || var.existing_comment_log_group_name != ""
      error_message = "existing_comment_log_group_name is required when comment_trigger is existing-log-group."
    }

    precondition {
      condition     = var.comment_trigger == "none" || (var.framework != "" && var.framework_version != "")
      error_message = "framework and framework_version are required in comment mode (comment_trigger other than none)."
    }
  }
}

# Every trigger invokes this alias, never the function directly. Terraform moves
# the alias only after the new version fully exists, so the switch is one atomic
# step.
resource "aws_lambda_alias" "live" {
  name             = "live"
  description      = "The version every trigger invokes. Moving this is the deploy."
  function_name    = aws_lambda_function.poll.function_name
  function_version = aws_lambda_function.poll.version
}

# ---------------------------------------------------------------------------
# Sweep
# ---------------------------------------------------------------------------

resource "aws_scheduler_schedule" "poll" {
  #checkov:skip=CKV_AWS_297:The schedule payload is a static poll trigger ({ mode = "sweep" }) carrying no customer or sensitive data, so the AWS-owned key is sufficient and no CMK dependency is added to the module.
  name        = var.function_name
  group_name  = local.schedule_group_name
  description = "Sweeps every linked document and refreshes the ones that changed."

  schedule_expression          = local.sweep_expression
  schedule_expression_timezone = "UTC"
  state                        = var.sweep_enabled ? "ENABLED" : "DISABLED"

  flexible_time_window {
    mode = "OFF"
  }

  target {
    arn      = aws_lambda_alias.live.arn
    role_arn = aws_iam_role.scheduler.arn
    input    = jsonencode({ mode = "sweep" })

    retry_policy {
      # The next sweep is the retry. Scheduler's default of 185 attempts over
      # 24 hours would pile retries on top of the runs that follow, against the
      # same rate limits.
      maximum_retry_attempts = 0
    }
  }
}
