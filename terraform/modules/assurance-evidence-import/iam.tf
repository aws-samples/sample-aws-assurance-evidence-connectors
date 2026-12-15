# ---------------------------------------------------------------------------
# Function role
# ---------------------------------------------------------------------------

data "aws_iam_policy_document" "poll_assume" {
  statement {
    sid     = "LambdaAssume"
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "poll" {
  name               = "${var.function_name}-role"
  description        = "Execution role for the Assurance evidence import."
  assume_role_policy = data.aws_iam_policy_document.poll_assume.json
}

data "aws_iam_policy_document" "poll" {
  # The function's entire Assurance surface: five reads, PutEvidence to add
  # evidence or a new version of it, UpdateEvidence to link evidence to
  # controls and keep its title and description current, and StartAssessment.
  # None deletes anything.
  statement {
    sid = "AssuranceBridgeOperations"

    actions = [
      "assurance:ListControlGroups",
      "assurance:ListControls",
      "assurance:ListComments",
      # A batch read authorizes as BatchGetComment itself, not per key as
      # GetComment, so GetComment is not granted.
      "assurance:BatchGetComment",
      "assurance:GetEvidence",
      "assurance:PutEvidence",
      "assurance:UpdateEvidence",
      "assurance:StartAssessment",
    ]

    # Scoped to the one Assurance environment this function serves.
    resources = [var.environment_arn]
  }

  # The deploy kickstart puts one request on the default bus, which the
  # request rule routes back to the function.
  statement {
    sid       = "KickstartRequest"
    actions   = ["events:PutEvents"]
    resources = [local.default_event_bus_arn]
  }

  # logs:CreateLogGroup is left out on purpose: the group is declared in
  # monitoring.tf so retention applies, and a function that can create its own
  # group can create one that never expires.
  # Read the source links under the function's sources path.
  # GetParametersByPath only; the function never writes them.
  statement {
    sid       = "SourceLinksRead"
    actions   = ["ssm:GetParametersByPath"]
    resources = [local.sources_path_arn, "${local.sources_path_arn}/*"]
  }

  statement {
    sid       = "Logs"
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.poll.arn}:*"]
  }

  dynamic "statement" {
    for_each = length(local.secret_arns) == 0 ? [] : [1]

    content {
      sid       = "ConnectorTokens"
      actions   = ["secretsmanager:GetSecretValue"]
      resources = local.secret_arns
    }
  }

  # Only present when you supply a CMK for the secrets. With the default
  # AWS-managed key, Secrets Manager authorizes the decrypt itself.
  dynamic "statement" {
    for_each = var.secret_kms_key_id == null || length(local.secret_arns) == 0 ? [] : [1]

    content {
      sid       = "ConnectorTokenDecrypt"
      actions   = ["kms:Decrypt"]
      resources = [var.secret_kms_key_id]

      condition {
        test     = "StringEquals"
        variable = "kms:ViaService"
        values   = ["secretsmanager.${data.aws_region.current.region}.amazonaws.com"]
      }
    }
  }

  dynamic "statement" {
    for_each = var.enable_xray_tracing ? [1] : []

    content {
      sid       = "Tracing"
      actions   = ["xray:PutTraceSegments", "xray:PutTelemetryRecords"]
      resources = ["*"]
    }
  }
}

resource "aws_iam_role_policy" "poll" {
  name   = "run"
  role   = aws_iam_role.poll.id
  policy = data.aws_iam_policy_document.poll.json
}

# ---------------------------------------------------------------------------
# Scheduler role
# ---------------------------------------------------------------------------

data "aws_iam_policy_document" "scheduler_assume" {
  statement {
    sid     = "SchedulerAssume"
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["scheduler.amazonaws.com"]
    }

    # SourceAccount bounds the role to this account; SourceArn bounds it to
    # this schedule group. A group is the narrowest scope Scheduler supports
    # here — it passes the group ARN, not the schedule ARN, as aws:SourceArn.
    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [data.aws_caller_identity.current.account_id]
    }

    condition {
      test     = "StringEquals"
      variable = "aws:SourceArn"
      values   = [local.schedule_group_arn]
    }
  }
}

resource "aws_iam_role" "scheduler" {
  name               = "${var.function_name}-sched"
  description        = "Lets EventBridge Scheduler invoke the Assurance evidence import."
  assume_role_policy = data.aws_iam_policy_document.scheduler_assume.json
}

data "aws_iam_policy_document" "scheduler" {
  statement {
    sid     = "InvokeLiveAlias"
    actions = ["lambda:InvokeFunction"]

    # The alias only: it is the one invocable target.
    resources = [aws_lambda_alias.live.arn]
  }
}

resource "aws_iam_role_policy" "scheduler" {
  name   = "invoke"
  role   = aws_iam_role.scheduler.id
  policy = data.aws_iam_policy_document.scheduler.json
}
