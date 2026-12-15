# ---------------------------------------------------------------------------
# New comments
#
# With comment_trigger = "create-trail", a trail records only CreateComment and
# UpdateComment data events for this environment and delivers them to a log
# group. CloudTrail hides comment text, so the log holds control and comment
# ids, not content. With "existing-log-group", the subscription below goes on a
# log group an existing trail already writes to. With "off", nothing here is
# created and the sweep picks new comments up.
# ---------------------------------------------------------------------------

# CloudTrail requires an S3 destination even when it also delivers to
# CloudWatch Logs. The function never reads it.
resource "aws_s3_bucket" "comment_trail" {
  # The bucket holds CloudTrail's own delivery copies of comment events, which
  # carry ids but no comment text, expire after 7 days, and are never read: the
  # function reads the log group. Hence no versioning, replication, access
  # log, event notification or customer managed key.
  #checkov:skip=CKV_AWS_21:Delivery copies that expire after 7 days and are never read; versioning would only keep them longer.
  #checkov:skip=CKV_AWS_144:Never-read delivery copies; replicating them protects nothing.
  #checkov:skip=CKV_AWS_18:Only CloudTrail may write here (bucket policy) and nothing reads the objects, so an access log would record only CloudTrail deliveries.
  #checkov:skip=CKV2_AWS_62:Nothing consumes objects from this bucket; the function is fed from the log group.
  #checkov:skip=CKV_AWS_145:SSE-S3 (AES256), matching the CloudFormation template. The objects hold ids, not comment text.
  count = local.create_trail ? 1 : 0

  # function_name may hold upper case and underscores, which bucket names
  # reject, so the prefix is normalised. bucket_prefix allows 37 characters.
  bucket_prefix = "${substr(lower(replace(var.function_name, "_", "-")), 0, 28)}-trail-"

  # The bucket holds only trail delivery copies that expire after 7 days, so
  # destroying the module empties it instead of failing on a non-empty bucket.
  force_destroy = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "comment_trail" {
  count = local.create_trail ? 1 : 0

  bucket = aws_s3_bucket.comment_trail[0].id

  # SSE-KMS with the trail's key when one is given, otherwise SSE-S3. No S3
  # Bucket Key: with one, S3 uses the bucket ARN as the encryption context, the
  # CloudTrail key-policy condition does not match, and the trail delivers
  # nothing to the bucket, without an error.
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = var.trail_kms_key_id == null ? "AES256" : "aws:kms"
      kms_master_key_id = var.trail_kms_key_id
    }
    bucket_key_enabled = false
  }
}

resource "aws_s3_bucket_public_access_block" "comment_trail" {
  count = local.create_trail ? 1 : 0

  bucket                  = aws_s3_bucket.comment_trail[0].id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_ownership_controls" "comment_trail" {
  count = local.create_trail ? 1 : 0

  bucket = aws_s3_bucket.comment_trail[0].id

  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "comment_trail" {
  count = local.create_trail ? 1 : 0

  bucket = aws_s3_bucket.comment_trail[0].id

  rule {
    id     = "expire"
    status = "Enabled"

    filter {}

    expiration {
      days = 7
    }

    abort_incomplete_multipart_upload {
      days_after_initiation = 1
    }
  }
}

data "aws_iam_policy_document" "comment_trail_bucket" {
  count = local.create_trail ? 1 : 0

  statement {
    sid       = "TrailAclCheck"
    actions   = ["s3:GetBucketAcl"]
    resources = [aws_s3_bucket.comment_trail[0].arn]

    principals {
      type        = "Service"
      identifiers = ["cloudtrail.amazonaws.com"]
    }

    condition {
      test     = "StringEquals"
      variable = "aws:SourceArn"
      values   = [local.comment_trail_arn]
    }
  }

  statement {
    sid       = "TrailWrite"
    actions   = ["s3:PutObject"]
    resources = ["${aws_s3_bucket.comment_trail[0].arn}/AWSLogs/${local.account_id}/*"]

    principals {
      type        = "Service"
      identifiers = ["cloudtrail.amazonaws.com"]
    }

    condition {
      test     = "StringEquals"
      variable = "aws:SourceArn"
      values   = [local.comment_trail_arn]
    }
  }

  statement {
    sid     = "TlsOnly"
    effect  = "Deny"
    actions = ["s3:*"]
    resources = [
      aws_s3_bucket.comment_trail[0].arn,
      "${aws_s3_bucket.comment_trail[0].arn}/*",
    ]

    principals {
      type        = "*"
      identifiers = ["*"]
    }

    condition {
      test     = "Bool"
      variable = "aws:SecureTransport"
      values   = ["false"]
    }
  }
}

resource "aws_s3_bucket_policy" "comment_trail" {
  count = local.create_trail ? 1 : 0

  bucket = aws_s3_bucket.comment_trail[0].id
  policy = data.aws_iam_policy_document.comment_trail_bucket[0].json

  # S3 refuses concurrent configuration changes to one bucket, so the policy
  # waits for the public access block.
  depends_on = [aws_s3_bucket_public_access_block.comment_trail]
}

# The function reads these events once, through the subscription, so one day is
# enough.
resource "aws_cloudwatch_log_group" "comments" {
  #checkov:skip=CKV_AWS_338:Comment events are read once through the subscription within a day; this group is a transient feed for the function, not retained audit evidence, so 1-day retention is intentional.
  count = local.create_trail ? 1 : 0

  name              = local.comment_log_group_name
  retention_in_days = 1
  kms_key_id        = var.log_kms_key_id
}

data "aws_iam_policy_document" "comment_trail_assume" {
  count = local.create_trail ? 1 : 0

  statement {
    sid     = "CloudTrailAssume"
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["cloudtrail.amazonaws.com"]
    }

    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [local.account_id]
    }
  }
}

resource "aws_iam_role" "comment_trail" {
  count = local.create_trail ? 1 : 0

  name               = "${var.function_name}-trail"
  description        = "Lets CloudTrail write Assurance comment events to the log group."
  assume_role_policy = data.aws_iam_policy_document.comment_trail_assume[0].json
}

data "aws_iam_policy_document" "comment_trail_logs" {
  count = local.create_trail ? 1 : 0

  statement {
    sid       = "WriteCommentEvents"
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.comments[0].arn}:*"]
  }
}

resource "aws_iam_role_policy" "comment_trail" {
  count = local.create_trail ? 1 : 0

  name   = "logs"
  role   = aws_iam_role.comment_trail[0].id
  policy = data.aws_iam_policy_document.comment_trail_logs[0].json
}

resource "aws_cloudtrail" "comments" {
  # This trail exists only to feed the function. It is not the account's audit
  # trail, so the audit-trail checks below do not apply to it.
  #checkov:skip=CKV_AWS_67:Assurance comment events for one environment occur only in that environment's region.
  #checkov:skip=CKV_AWS_35:The trail uses trail_kms_key_id when the operator gives a key (the root passes kms_key_arn); without one it uses SSE-S3. The events carry ids, not comment text.
  #checkov:skip=CKV_AWS_252:The function is notified through the log group subscription; an SNS topic per log file would have no consumer.
  count = local.create_trail ? 1 : 0

  name                          = local.comment_trail_name
  enable_logging                = true
  is_multi_region_trail         = false
  include_global_service_events = false
  enable_log_file_validation    = true
  kms_key_id                    = var.trail_kms_key_id
  s3_bucket_name                = aws_s3_bucket.comment_trail[0].id

  # CloudTrail wants the log-stream wildcard on the log group ARN.
  cloud_watch_logs_group_arn = "${aws_cloudwatch_log_group.comments[0].arn}:*"
  cloud_watch_logs_role_arn  = aws_iam_role.comment_trail[0].arn

  advanced_event_selector {
    name = "Assurance comment writes"

    field_selector {
      field  = "eventCategory"
      equals = ["Data"]
    }

    field_selector {
      field  = "resources.type"
      equals = ["AWS::Assurance::Environment"]
    }

    field_selector {
      field  = "resources.ARN"
      equals = [var.environment_arn]
    }

    field_selector {
      field  = "eventName"
      equals = ["CreateComment", "UpdateComment"]
    }
  }

  # CreateTrail checks that it can write to the bucket and the log group, so
  # both grants must exist first.
  depends_on = [
    aws_s3_bucket_policy.comment_trail,
    aws_iam_role_policy.comment_trail,
  ]
}

resource "aws_lambda_permission" "comments" {
  count = local.has_comment_trigger ? 1 : 0

  statement_id   = "CloudWatchLogsComments"
  action         = "lambda:InvokeFunction"
  function_name  = aws_lambda_function.poll.function_name
  qualifier      = aws_lambda_alias.live.name
  principal      = "logs.amazonaws.com"
  source_account = local.account_id
  source_arn     = "${local.comment_log_group_arn}:*"
}

resource "aws_cloudwatch_log_subscription_filter" "comments" {
  count = local.has_comment_trigger ? 1 : 0

  name            = "${var.function_name}-comments"
  log_group_name  = local.create_trail ? aws_cloudwatch_log_group.comments[0].name : var.existing_comment_log_group_name
  destination_arn = aws_lambda_alias.live.arn
  filter_pattern  = local.comment_filter_pattern

  # PutSubscriptionFilter tests that CloudWatch Logs may invoke the destination.
  depends_on = [aws_lambda_permission.comments]
}
