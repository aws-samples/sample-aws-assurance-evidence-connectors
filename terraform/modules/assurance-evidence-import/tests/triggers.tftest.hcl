# What invokes the function: the sweep schedule, the comment trail and its
# subscription, operator requests on the default bus, and the deploy kickstart.
# Plan-only.

# The module under test configures no provider, so the test supplies one. Region
# is arbitrary: every run below is plan-only and contacts nothing.
provider "aws" {
  region = "us-west-2"
}

variables {
  package_zip = "../../build/assurance-evidence-import.zip"

  environment_arn   = "arn:aws:assurance:us-west-2:111122223333:environment/1e1a4d3c-0000-4000-8000-abcdefabcdef"
  project           = "test-project"
  framework         = "AWS:CIS-Security-Controls"
  framework_version = "8.1"
  gdrive_enabled    = true

  comment_trigger                 = "create-trail"
  existing_comment_log_group_name = ""
  sweep_enabled                   = true
  sweep_interval_hours            = 24
}

# ---------------------------------------------------------------------------
# Sweep
# ---------------------------------------------------------------------------

run "the_sweep_runs_daily_by_default" {
  command = plan

  assert {
    condition     = aws_scheduler_schedule.poll.schedule_expression == "rate(24 hours)"
    error_message = "The default sweep interval is 24 hours. Got: ${aws_scheduler_schedule.poll.schedule_expression}"
  }

  assert {
    condition     = aws_scheduler_schedule.poll.state == "ENABLED"
    error_message = "The sweep is on by default."
  }

  assert {
    condition     = jsondecode(aws_scheduler_schedule.poll.target[0].input) == { mode = "sweep" }
    error_message = "The schedule must ask for a sweep. Got: ${aws_scheduler_schedule.poll.target[0].input}"
  }

  # The next sweep is the retry.
  assert {
    condition     = aws_scheduler_schedule.poll.target[0].retry_policy[0].maximum_retry_attempts == 0
    error_message = "A failed sweep must not be retried; the next one is the retry."
  }
}

run "the_sweep_can_be_switched_off" {
  command = plan

  variables {
    sweep_enabled = false
  }

  assert {
    condition     = aws_scheduler_schedule.poll.state == "DISABLED"
    error_message = "sweep_enabled = false must disable the schedule."
  }
}

# Scheduler rejects rate(1 hours).
run "a_one_hour_sweep_uses_the_singular_unit" {
  command = plan

  variables {
    sweep_interval_hours = 1
  }

  assert {
    condition     = aws_scheduler_schedule.poll.schedule_expression == "rate(1 hour)"
    error_message = "A 1 hour interval must be rate(1 hour). Got: ${aws_scheduler_schedule.poll.schedule_expression}"
  }
}

run "an_unsupported_sweep_interval_is_refused" {
  command = plan

  variables {
    sweep_interval_hours = 3
  }

  expect_failures = [var.sweep_interval_hours]
}

# ---------------------------------------------------------------------------
# New comments
# ---------------------------------------------------------------------------

run "the_trail_records_only_comment_writes_for_this_environment" {
  command = plan

  assert {
    condition     = length(aws_cloudtrail.comments) == 1
    error_message = "comment_trigger = create-trail must create one trail."
  }

  assert {
    condition = {
      for f in aws_cloudtrail.comments[0].advanced_event_selector[0].field_selector : f.field => tolist(f.equals)
      } == {
      "eventCategory"  = tolist(["Data"])
      "resources.type" = tolist(["AWS::Assurance::Environment"])
      "resources.ARN"  = tolist([var.environment_arn])
      "eventName"      = tolist(["CreateComment", "UpdateComment"])
    }
    error_message = "The trail must select only CreateComment and UpdateComment data events on this environment."
  }

  assert {
    condition     = !aws_cloudtrail.comments[0].is_multi_region_trail && !aws_cloudtrail.comments[0].include_global_service_events
    error_message = "The trail must stay single region with no global service events."
  }

  assert {
    condition     = aws_cloudtrail.comments[0].enable_log_file_validation
    error_message = "Log file validation must be on."
  }

  assert {
    condition     = aws_cloudtrail.comments[0].name == "assurance-evidence-import-comments"
    error_message = "The trail name must follow function_name. Got: ${aws_cloudtrail.comments[0].name}"
  }
}

run "the_comment_log_group_keeps_events_one_day" {
  command = plan

  assert {
    condition     = aws_cloudwatch_log_group.comments[0].name == "/aws/cloudtrail/assurance-evidence-import-comments"
    error_message = "Unexpected comment log group name: ${aws_cloudwatch_log_group.comments[0].name}"
  }

  assert {
    condition     = aws_cloudwatch_log_group.comments[0].retention_in_days == 1
    error_message = "The comment log group must keep events for one day."
  }

  assert {
    condition     = output.comment_log_group_name == "/aws/cloudtrail/assurance-evidence-import-comments"
    error_message = "comment_log_group_name must name the created log group."
  }
}

run "the_trail_bucket_is_private_and_expires_its_objects" {
  command = plan

  assert {
    condition = alltrue([
      aws_s3_bucket_public_access_block.comment_trail[0].block_public_acls,
      aws_s3_bucket_public_access_block.comment_trail[0].block_public_policy,
      aws_s3_bucket_public_access_block.comment_trail[0].ignore_public_acls,
      aws_s3_bucket_public_access_block.comment_trail[0].restrict_public_buckets,
    ])
    error_message = "Every public access block setting must be true on the trail bucket."
  }

  assert {
    condition     = aws_s3_bucket_ownership_controls.comment_trail[0].rule[0].object_ownership == "BucketOwnerEnforced"
    error_message = "The trail bucket must disable ACLs."
  }

  assert {
    condition     = aws_s3_bucket_lifecycle_configuration.comment_trail[0].rule[0].expiration[0].days == 7
    error_message = "Trail objects must expire after 7 days."
  }

  assert {
    condition = anytrue([
      for s in data.aws_iam_policy_document.comment_trail_bucket[0].statement :
      s.effect == "Deny" && anytrue([for c in s.condition : c.variable == "aws:SecureTransport" && tolist(c.values) == tolist(["false"])])
    ])
    error_message = "The trail bucket policy must deny requests without TLS."
  }
}

# Comments the Assurance evaluator writes carry userIdentity.invokedBy. Letting
# them through would make the function re-run on its own assessment comments.
run "the_subscription_drops_service_written_comments" {
  command = plan

  assert {
    condition     = strcontains(aws_cloudwatch_log_subscription_filter.comments[0].filter_pattern, "($.userIdentity.invokedBy NOT EXISTS)")
    error_message = "The filter must drop comments written by a service. Got: ${aws_cloudwatch_log_subscription_filter.comments[0].filter_pattern}"
  }

  assert {
    condition     = aws_cloudwatch_log_subscription_filter.comments[0].filter_pattern == "{ ($.eventSource = \"assurance.amazonaws.com\") && (($.eventName = \"CreateComment\") || ($.eventName = \"UpdateComment\")) && ($.requestParameters.project = \"test-project\") && ($.userIdentity.invokedBy NOT EXISTS) }"
    error_message = "The filter pattern changed. Got: ${aws_cloudwatch_log_subscription_filter.comments[0].filter_pattern}"
  }

  assert {
    condition     = aws_cloudwatch_log_subscription_filter.comments[0].log_group_name == "/aws/cloudtrail/assurance-evidence-import-comments"
    error_message = "The subscription must be on the created log group."
  }
}

run "only_the_comment_log_group_may_invoke_through_logs" {
  command = plan

  assert {
    condition     = aws_lambda_permission.comments[0].principal == "logs.amazonaws.com"
    error_message = "The comment permission must be for CloudWatch Logs."
  }

  assert {
    condition     = endswith(aws_lambda_permission.comments[0].source_arn, ":log-group:/aws/cloudtrail/assurance-evidence-import-comments:*")
    error_message = "The comment permission must be scoped to the comment log group. Got: ${aws_lambda_permission.comments[0].source_arn}"
  }

  assert {
    condition     = aws_lambda_permission.comments[0].qualifier == "live"
    error_message = "The permission must be on the live alias, which the subscription invokes."
  }
}

run "an_existing_log_group_is_subscribed_without_a_trail" {
  command = plan

  variables {
    comment_trigger                 = "existing-log-group"
    existing_comment_log_group_name = "/aws/cloudtrail/org-trail"
  }

  assert {
    condition     = length(aws_cloudtrail.comments) == 0 && length(aws_s3_bucket.comment_trail) == 0 && length(aws_cloudwatch_log_group.comments) == 0
    error_message = "existing-log-group must not create a trail, bucket or log group."
  }

  assert {
    condition     = aws_cloudwatch_log_subscription_filter.comments[0].log_group_name == "/aws/cloudtrail/org-trail"
    error_message = "The subscription must be on the existing log group. Got: ${aws_cloudwatch_log_subscription_filter.comments[0].log_group_name}"
  }

  assert {
    condition     = endswith(aws_lambda_permission.comments[0].source_arn, ":log-group:/aws/cloudtrail/org-trail:*")
    error_message = "The permission must be scoped to the existing log group. Got: ${aws_lambda_permission.comments[0].source_arn}"
  }

  assert {
    condition     = output.comment_log_group_name == "/aws/cloudtrail/org-trail"
    error_message = "comment_log_group_name must name the existing log group."
  }
}

run "existing_log_group_requires_its_name" {
  command = plan

  variables {
    comment_trigger                 = "existing-log-group"
    existing_comment_log_group_name = ""
  }

  expect_failures = [aws_lambda_function.poll]
}

run "comment_trigger_off_creates_no_trail_or_subscription" {
  command = plan

  variables {
    comment_trigger = "off"
  }

  assert {
    condition = (
      length(aws_cloudtrail.comments) == 0 &&
      length(aws_s3_bucket.comment_trail) == 0 &&
      length(aws_cloudwatch_log_group.comments) == 0 &&
      length(aws_iam_role.comment_trail) == 0 &&
      length(aws_cloudwatch_log_subscription_filter.comments) == 0 &&
      length(aws_lambda_permission.comments) == 0
    )
    error_message = "comment_trigger = off must create no trail, bucket, log group, role, subscription or permission."
  }

  assert {
    condition     = output.comment_log_group_name == null
    error_message = "comment_log_group_name must be null when comment_trigger is off."
  }

  # off is the name sweep had before 2.0.0. A deployment that set it must keep
  # reading comments on the schedule.
  assert {
    condition     = output.handler_environment["ASSURANCE_COMMENTS"] == "on"
    error_message = "comment_trigger = off must keep the comment sweep."
  }
}

run "an_unknown_comment_trigger_is_refused" {
  command = plan

  variables {
    comment_trigger = "poll"
  }

  expect_failures = [var.comment_trigger]
}

# ---------------------------------------------------------------------------
# Operator requests and the kickstart
# ---------------------------------------------------------------------------

run "the_request_rule_runs_only_requests_for_this_project" {
  command = plan

  assert {
    condition = jsondecode(aws_cloudwatch_event_rule.requests.event_pattern) == {
      source        = ["assurance.evidence-import"]
      "detail-type" = ["EvidenceImportRequest"]
      detail        = { project = ["test-project", { exists = false }] }
    }
    error_message = "Unexpected request pattern: ${aws_cloudwatch_event_rule.requests.event_pattern}"
  }

  assert {
    condition     = aws_cloudwatch_event_rule.requests.name == "assurance-evidence-import-requests" && aws_cloudwatch_event_rule.requests.event_bus_name == "default"
    error_message = "The request rule must be <function_name>-requests on the default bus."
  }

  assert {
    condition     = aws_cloudwatch_event_target.requests.retry_policy[0].maximum_retry_attempts == 2
    error_message = "A request is retried twice."
  }
  assert {
    condition     = aws_cloudwatch_event_target.requests.retry_policy[0].maximum_event_age_in_seconds >= 60
    error_message = "EventBridge rejects a retry policy whose event age is under 60 seconds."
  }

  assert {
    condition     = aws_lambda_permission.requests.principal == "events.amazonaws.com" && aws_lambda_permission.requests.qualifier == "live"
    error_message = "EventBridge may invoke only the live alias."
  }

  assert {
    condition     = output.request_rule_name == "assurance-evidence-import-requests"
    error_message = "request_rule_name must name the rule."
  }
}

# The role's whole surface no longer includes S3, and PutEvents reaches only
# the default bus, where the request rule listens.
#
# Only the credential-free localdrive connector is configured here. A connector
# with a secret makes the secret statements depend on ARNs that are unknown
# until apply, and with them the whole statement list.
run "the_role_has_no_state_bucket_access_and_puts_only_on_the_default_bus" {
  command = plan

  variables {
    state_bucket    = "legacy-state-bucket"
    state_prefix    = "state"
    gdrive_enabled  = false
    localdrive_root = "fixtures"
  }

  assert {
    condition = alltrue(flatten([
      for s in data.aws_iam_policy_document.poll.statement : [for a in s.actions : !startswith(a, "s3:")]
    ]))
    error_message = "The function role must not grant any S3 action."
  }

  assert {
    condition = alltrue([
      for s in data.aws_iam_policy_document.poll.statement :
      tolist(s.actions) == tolist(["events:PutEvents"]) && length(s.resources) == 1 && endswith(one(s.resources), ":event-bus/default")
      if s.sid == "KickstartRequest"
    ]) && length([for s in data.aws_iam_policy_document.poll.statement : s if s.sid == "KickstartRequest"]) == 1
    error_message = "KickstartRequest must grant only events:PutEvents on the default bus."
  }
}

run "the_kickstart_ignores_code_only_changes" {
  command = plan

  assert {
    condition     = jsondecode(aws_lambda_invocation.kickstart.input) == { mode = "kickstart" }
    error_message = "The kickstart must invoke with mode kickstart. Got: ${aws_lambda_invocation.kickstart.input}"
  }

  assert {
    condition     = aws_lambda_invocation.kickstart.qualifier == "live"
    error_message = "The kickstart must invoke the live alias."
  }

  assert {
    condition     = aws_lambda_invocation.kickstart.lifecycle_scope == "CREATE_ONLY"
    error_message = "CRUD would also invoke on destroy."
  }

  # The settings only. A code hash here would re-run the kickstart on every
  # code-only deploy.
  assert {
    condition     = sort(keys(aws_lambda_invocation.kickstart.triggers)) == sort(["comment_trigger", "connectors", "control_groups", "control_ids", "framework", "framework_version", "project"])
    error_message = "Unexpected kickstart triggers: ${join(", ", keys(aws_lambda_invocation.kickstart.triggers))}"
  }

  assert {
    condition     = aws_lambda_invocation.kickstart.triggers["connectors"] == "gdrive"
    error_message = "Connector triggers carry ids and their site, tenant or host. Got: ${aws_lambda_invocation.kickstart.triggers["connectors"]}"
  }
}

run "kickstart_triggers_carry_connector_sites_not_secrets" {
  command = plan

  variables {
    atlassian = {
      site  = "https://example.atlassian.net"
      email = "compliance@example.com"
    }
    terraform = { host = "tfe.example.com" }
  }

  assert {
    condition     = aws_lambda_invocation.kickstart.triggers["connectors"] == "confluence:https://example.atlassian.net,gdrive,jira:https://example.atlassian.net,terraform:tfe.example.com"
    error_message = "Unexpected connector trigger: ${aws_lambda_invocation.kickstart.triggers["connectors"]}"
  }
}

# ---------------------------------------------------------------------------
# Comment trail encryption
# ---------------------------------------------------------------------------

run "the_trail_and_its_bucket_use_sse_s3_without_a_key" {
  command = plan

  assert {
    condition     = aws_cloudtrail.comments[0].kms_key_id == null
    error_message = "Without trail_kms_key_id the trail uses no KMS key."
  }

  assert {
    condition     = one(one(aws_s3_bucket_server_side_encryption_configuration.comment_trail[0].rule).apply_server_side_encryption_by_default).sse_algorithm == "AES256"
    error_message = "Without trail_kms_key_id the bucket uses SSE-S3."
  }
}

run "the_kms_key_encrypts_the_trail_and_its_bucket" {
  command = plan

  variables {
    trail_kms_key_id = "arn:aws:kms:us-west-2:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab"
  }

  assert {
    condition     = aws_cloudtrail.comments[0].kms_key_id == var.trail_kms_key_id
    error_message = "The trail must use trail_kms_key_id."
  }

  assert {
    condition = (
      one(one(aws_s3_bucket_server_side_encryption_configuration.comment_trail[0].rule).apply_server_side_encryption_by_default).sse_algorithm == "aws:kms" &&
      one(one(aws_s3_bucket_server_side_encryption_configuration.comment_trail[0].rule).apply_server_side_encryption_by_default).kms_master_key_id == var.trail_kms_key_id &&
      one(aws_s3_bucket_server_side_encryption_configuration.comment_trail[0].rule).bucket_key_enabled == false
    )
    error_message = "The bucket must use SSE-KMS with trail_kms_key_id and no S3 Bucket Key, which would break the CloudTrail key-policy condition."
  }
}

run "a_bare_trail_kms_key_id_is_refused" {
  command = plan

  variables {
    trail_kms_key_id = "1234abcd-12ab-34cd-56ef-1234567890ab"
  }

  expect_failures = [var.trail_kms_key_id]
}
