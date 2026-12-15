# The invariants that keep two runs from racing each other, and the environment
# contract the handler reads. Plan-only.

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
}

run "runs_cannot_overlap" {
  command = plan

  # Two runs at once could upload the same new version of a document twice.
  # Events that arrive meanwhile wait in Lambda's async queue.
  assert {
    condition     = aws_lambda_function.poll.reserved_concurrent_executions == 1
    error_message = "reserved_concurrent_executions must be 1, so two runs never upload the same new version."
  }

  # A sweep of a large framework reads every control's comments.
  assert {
    condition     = aws_lambda_function.poll.timeout == 900
    error_message = "The timeout must be Lambda's maximum, 900 seconds. Got: ${aws_lambda_function.poll.timeout}"
  }
}

# Earlier releases took these. They must still be accepted, and change nothing.
run "deprecated_inputs_are_accepted_and_ignored" {
  command = plan

  variables {
    state_bucket              = "test-state-bucket"
    state_prefix              = "state"
    schedule_expression       = "rate(2 minutes)"
    schedule_interval_seconds = 120
    timeout_seconds           = 110
  }

  assert {
    condition     = aws_lambda_function.poll.timeout == 900
    error_message = "timeout_seconds is deprecated and must not change the timeout."
  }

  assert {
    condition     = aws_scheduler_schedule.poll.schedule_expression == "rate(24 hours)"
    error_message = "schedule_expression is deprecated and must not change the sweep. Got: ${aws_scheduler_schedule.poll.schedule_expression}"
  }

  assert {
    condition     = !contains(keys(output.handler_environment), "ASSURANCE_STATE_PREFIX")
    error_message = "state_bucket is deprecated and must not reach the handler."
  }
}

run "deploys_are_atomic" {
  command = plan

  # A published version snapshots code and environment together, and the alias
  # moves to it in one operation. Without publishing, the provider updates code
  # and configuration in two API calls and a run landing between them runs new
  # code against the old environment.
  assert {
    condition     = aws_lambda_function.poll.publish
    error_message = "publish must stay true, or a deploy is no longer atomic and the schedule has to be disabled around it by hand."
  }
}

run "handler_environment_contract" {
  command = plan

  # botocore caches its service loader at import, so this cannot be set from
  # inside the handler. The client reads the Assurance model from this path,
  # so a wrong value here means UnknownServiceError on every call.
  assert {
    condition     = output.handler_environment["AWS_DATA_PATH"] == "/var/task/assurance/aws_models"
    error_message = "AWS_DATA_PATH must point at the bundled Assurance model inside the deployment package."
  }

  # A Lambda container has no /usr/share/fonts, which is what the library falls
  # back to. Without this, every HTML document skips with a render error.
  assert {
    condition     = output.handler_environment["ASSURANCE_FONT_DIR"] == "/var/task/fonts"
    error_message = "ASSURANCE_FONT_DIR must point at the DejaVu faces the build script bundles."
  }

  # The function keeps no state of its own.
  assert {
    condition     = !contains(keys(output.handler_environment), "ASSURANCE_STATE_PREFIX")
    error_message = "ASSURANCE_STATE_PREFIX must not be set: the function keeps no state."
  }

  assert {
    condition     = aws_lambda_function.poll.handler == "assurance.awslambda.handler"
    error_message = "The handler path must match the entrypoint the library ships."
  }
}

run "every_control_is_watched_by_default" {
  command = plan

  # An allowlist makes a forgotten control indistinguishable from a broken
  # bridge, and the failure is silent.
  assert {
    condition     = !contains(keys(output.handler_environment), "ASSURANCE_CONTROL_IDS")
    error_message = "ASSURANCE_CONTROL_IDS must be absent unless control_ids was set, since the library treats absence as every control."
  }
}

run "a_narrowed_scope_is_passed_through" {
  command = plan

  variables {
    control_ids = ["5.10", "5.29"]
  }

  assert {
    condition     = output.handler_environment["ASSURANCE_CONTROL_IDS"] == "5.10,5.29"
    error_message = "control_ids must reach the handler as a comma-separated list."
  }
}

run "a_malformed_environment_arn_is_refused" {
  command = plan

  variables {
    environment_arn = "arn:aws:assurance:us-west-2:111122223333:environment/not-a-uuid"
  }

  expect_failures = [var.environment_arn]
}

# The scheduler trust policy conditions on a composed schedule-group ARN,
# because Scheduler passes the group — not the schedule — as aws:SourceArn.
# The composition hardcodes the group name, so this guards it against the real
# resource drifting away.
run "composed_schedule_group_arn_still_matches_the_schedule" {
  command = plan

  assert {
    condition     = aws_scheduler_schedule.poll.group_name == "default"
    error_message = "The schedule group changed, so the composed local.schedule_group_arn in the scheduler trust policy no longer matches. Update it."
  }
}

