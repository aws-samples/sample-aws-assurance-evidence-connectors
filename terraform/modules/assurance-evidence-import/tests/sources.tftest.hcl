# Source links and comment mode: what the module creates by default, where the
# list of links is kept, what a change to it invokes, and what each
# comment_trigger value turns on. Plan-only.

# The module under test configures no provider, so the test supplies one. Region
# is arbitrary: every run below is plan-only and contacts nothing.
provider "aws" {
  region = "us-west-2"
}

# No framework and no comment_trigger: the defaults are a source-links-only
# deployment.
variables {
  package_zip = "../../build/assurance-evidence-import.zip"

  environment_arn = "arn:aws:assurance:us-west-2:111122223333:environment/1e1a4d3c-0000-4000-8000-abcdefabcdef"
  project         = "test-project"
  gdrive_enabled  = true
}

# ---------------------------------------------------------------------------
# The list of links
# ---------------------------------------------------------------------------

run "the_list_is_stored_one_link_per_line" {
  command = plan

  variables {
    source_links = [
      "https://drive.google.com/drive/folders/abc",
      " https://docs.example.com/library/Shared%20Documents ",
    ]
  }

  assert {
    condition     = aws_ssm_parameter.source_links.name == "/assurance-evidence-import/sources/links"
    error_message = "The list must be under the path the function reads. Got: ${aws_ssm_parameter.source_links.name}"
  }

  assert {
    condition     = aws_ssm_parameter.source_links.type == "String"
    error_message = "The function refuses a SecureString source list."
  }

  assert {
    condition     = aws_ssm_parameter.source_links.insecure_value == "https://drive.google.com/drive/folders/abc\nhttps://docs.example.com/library/Shared%20Documents"
    error_message = "One trimmed link per line. Got: ${aws_ssm_parameter.source_links.insecure_value}"
  }

  assert {
    condition     = output.source_links_parameter_name == "/assurance-evidence-import/sources/links"
    error_message = "The parameter name must be an output."
  }
}

run "an_empty_list_is_stored_as_a_comment_line" {
  command = plan

  # Parameter Store refuses an empty value, and the function ignores lines
  # that start with #.
  assert {
    condition     = startswith(aws_ssm_parameter.source_links.insecure_value, "#") && !strcontains(aws_ssm_parameter.source_links.insecure_value, "\n")
    error_message = "An empty list must be one comment line. Got: ${aws_ssm_parameter.source_links.insecure_value}"
  }
}

run "a_blank_link_is_refused" {
  command = plan

  variables {
    source_links = ["https://drive.google.com/drive/folders/abc", "  "]
  }

  expect_failures = [var.source_links]
}

run "the_function_knows_its_sources_path" {
  command = plan

  variables {
    function_name = "second-import"
  }

  assert {
    condition     = output.handler_environment["ASSURANCE_SOURCES_PATH"] == "/second-import/sources"
    error_message = "The path follows function_name, so two deployments do not share a list."
  }

  assert {
    condition     = aws_ssm_parameter.source_links.name == "/second-import/sources/links"
    error_message = "The parameter follows function_name. Got: ${aws_ssm_parameter.source_links.name}"
  }
}

# A connector with no secret keeps the policy known at plan time: a secret
# makes the secret statements depend on ARNs that are unknown until apply, and
# with them the whole statement list.
run "the_role_reads_the_source_links_by_path_only" {
  command = plan

  variables {
    gdrive_enabled  = false
    localdrive_root = "fixtures"
  }

  assert {
    condition = join(" ", flatten([
      for s in data.aws_iam_policy_document.poll.statement : sort(s.resources) if s.sid == "SourceLinksRead"
      ])) == join(" ", [
      "arn:aws:ssm:us-west-2:${data.aws_caller_identity.current.account_id}:parameter/assurance-evidence-import/sources",
      "arn:aws:ssm:us-west-2:${data.aws_caller_identity.current.account_id}:parameter/assurance-evidence-import/sources/*",
    ])
    error_message = "The role must read exactly its own sources path."
  }

  # Read-only, and nothing else in Parameter Store.
  assert {
    condition = join(" ", flatten([
      for s in data.aws_iam_policy_document.poll.statement : [for a in s.actions : a if startswith(a, "ssm:")]
    ])) == "ssm:GetParametersByPath"
    error_message = "The only Parameter Store action is ssm:GetParametersByPath."
  }
}

run "only_a_create_or_update_under_the_path_invokes_the_function" {
  command = plan

  assert {
    condition = jsondecode(aws_cloudwatch_event_rule.sources.event_pattern) == {
      source        = ["aws.ssm"]
      "detail-type" = ["Parameter Store Change"]
      detail = {
        name      = [{ prefix = "/assurance-evidence-import/sources/" }]
        operation = ["Create", "Update"]
      }
    }
    error_message = "Unexpected pattern: ${aws_cloudwatch_event_rule.sources.event_pattern}"
  }

  assert {
    condition     = aws_cloudwatch_event_rule.sources.event_bus_name == "default"
    error_message = "Parameter Store sends its events to the default bus."
  }

  assert {
    condition     = aws_cloudwatch_event_target.sources.retry_policy[0].maximum_event_age_in_seconds == 3600
    error_message = "EventBridge rejects a retry policy without an event age."
  }

  assert {
    condition     = aws_lambda_permission.sources.qualifier == "live" && aws_lambda_permission.sources.principal == "events.amazonaws.com"
    error_message = "EventBridge must be allowed to invoke the live alias."
  }
}

# ---------------------------------------------------------------------------
# Comment mode
# ---------------------------------------------------------------------------

run "comment_mode_is_off_by_default" {
  command = plan

  assert {
    condition     = output.handler_environment["ASSURANCE_COMMENTS"] == "off"
    error_message = "Comment mode is off unless comment_trigger turns it on."
  }

  # Without comment mode the function names no control and starts no
  # assessment, so it is given no framework.
  assert {
    condition     = !contains(keys(output.handler_environment), "ASSURANCE_FRAMEWORK") && !contains(keys(output.handler_environment), "ASSURANCE_FRAMEWORK_VERSION")
    error_message = "The framework must not reach the function without comment mode."
  }

  assert {
    condition = (
      length(aws_cloudtrail.comments) == 0 &&
      length(aws_s3_bucket.comment_trail) == 0 &&
      length(aws_cloudwatch_log_group.comments) == 0 &&
      length(aws_cloudwatch_log_subscription_filter.comments) == 0 &&
      length(aws_lambda_permission.comments) == 0
    )
    error_message = "The default must create no trail, bucket, log group, subscription or permission."
  }
}

run "sweep_reads_comments_without_a_trail" {
  command = plan

  variables {
    comment_trigger   = "sweep"
    framework         = "AWS:CIS-Security-Controls"
    framework_version = "8.1"
  }

  assert {
    condition     = output.handler_environment["ASSURANCE_COMMENTS"] == "on"
    error_message = "comment_trigger = sweep must turn comment mode on."
  }

  assert {
    condition     = output.handler_environment["ASSURANCE_FRAMEWORK"] == "AWS:CIS-Security-Controls" && output.handler_environment["ASSURANCE_FRAMEWORK_VERSION"] == "8.1"
    error_message = "Comment mode needs the framework."
  }

  assert {
    condition     = length(aws_cloudtrail.comments) == 0 && length(aws_cloudwatch_log_subscription_filter.comments) == 0
    error_message = "comment_trigger = sweep must create no trail and no subscription."
  }

  assert {
    condition     = aws_lambda_invocation.kickstart.triggers["comment_trigger"] == "sweep"
    error_message = "Turning comment mode on must repeat the kickstart."
  }
}

run "comment_mode_needs_a_framework" {
  command = plan

  variables {
    comment_trigger = "sweep"
  }

  expect_failures = [aws_lambda_function.poll]
}
