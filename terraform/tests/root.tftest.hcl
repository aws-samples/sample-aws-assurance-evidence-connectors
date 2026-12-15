# The root's own input contract. Plan-only: nothing is created and no AWS
# resource is read, but a built package must exist for the plan to resolve.
#
# Every run sets each value it depends on explicitly, including the ones it
# needs to be null. `terraform test` also loads terraform.tfvars, so a run that
# relied on a variable being merely absent would pass on a clean checkout and
# fail as soon as an operator created their own tfvars.

variables {
  environment_arn = "arn:aws:assurance:us-west-2:111122223333:environment/1e1a4d3c-0000-4000-8000-abcdefabcdef"
  project         = "test-project"
  state_bucket    = null
  state_prefix    = null
  control_ids     = []
  tags            = {}

  comment_trigger                 = "create-trail"
  existing_comment_log_group_name = ""
  framework                       = "AWS:CIS-Security-Controls"
  framework_version               = "8.1"
  sweep_enabled                   = true
  sweep_interval_hours            = 24

  gdrive_enabled    = false
  terraform_enabled = false
  terraform_host    = null
}

run "a_site_without_an_email_is_refused_at_the_root" {
  command = plan

  variables {
    atlassian_site  = "https://example.atlassian.net"
    atlassian_email = null
  }

  # Without the validation this reaches the module as a null email and fails as a
  # type error naming a module attribute, not the variable actually missing.
  expect_failures = [var.atlassian_email]
}

run "gdrive_only_needs_no_atlassian_input" {
  command = plan

  variables {
    atlassian_site  = null
    atlassian_email = null
    gdrive_enabled  = true
  }

  assert {
    condition     = tolist(module.bridge.connector_ids) == tolist(["gdrive"])
    error_message = "With atlassian_site unset and gdrive_enabled = true, Google Drive should be the only connector. Got: ${join(", ", module.bridge.connector_ids)}"
  }
}

# The "no connector configured" case is asserted by the module's own suite:
# expect_failures cannot target a resource inside a child module, only checkable
# objects in this configuration.

# A second deployment must be able to sit beside the first without sharing its
# rule, trail or secret names.
run "a_second_deployment_is_isolated_from_the_first" {
  command = plan

  variables {
    atlassian_site  = null
    atlassian_email = null
    gdrive_enabled  = true
    function_name   = "second-deployment"
  }

  assert {
    condition     = output.request_rule_name == "second-deployment-requests"
    error_message = "The request rule name must follow function_name. Got: ${output.request_rule_name}"
  }

  assert {
    condition     = output.comment_log_group_name == "/aws/cloudtrail/second-deployment-comments"
    error_message = "The comment log group name must follow function_name. Got: ${coalesce(output.comment_log_group_name, "null")}"
  }

  assert {
    condition     = module.bridge.gdrive_secret_name == "second-deployment/gdrive"
    error_message = "Secret names must follow function_name. Got: ${module.bridge.gdrive_secret_name}"
  }
}

# A terraform.tfvars from an earlier release still sets these. It must still
# plan, and the values must change nothing.
run "deprecated_state_inputs_are_accepted_and_ignored" {
  command = plan

  variables {
    atlassian_site  = null
    atlassian_email = null
    gdrive_enabled  = true
    state_bucket    = "test-state-bucket"
    state_prefix    = "state"
  }

  assert {
    condition     = !contains(keys(module.bridge.handler_environment), "ASSURANCE_STATE_PREFIX")
    error_message = "state_bucket is deprecated and must not reach the handler."
  }
}

run "trigger_inputs_reach_the_module" {
  command = plan

  variables {
    atlassian_site                  = null
    atlassian_email                 = null
    gdrive_enabled                  = true
    comment_trigger                 = "existing-log-group"
    existing_comment_log_group_name = "/aws/cloudtrail/org-trail"
    sweep_enabled                   = false
    sweep_interval_hours            = 1
  }

  assert {
    condition     = output.comment_log_group_name == "/aws/cloudtrail/org-trail"
    error_message = "existing_comment_log_group_name must reach the module. Got: ${coalesce(output.comment_log_group_name, "null")}"
  }

  assert {
    condition     = module.bridge.schedule_name == "assurance-evidence-import"
    error_message = "The sweep schedule must still exist when disabled."
  }
}

run "source_links_reach_the_module" {
  command = plan

  variables {
    atlassian_site  = null
    atlassian_email = null
    gdrive_enabled  = true
    comment_trigger = "none"
    source_links    = ["https://drive.google.com/drive/folders/abc", "https://github.com/example/repo"]
  }

  assert {
    condition     = output.source_links_parameter_name == "/assurance-evidence-import/sources/links"
    error_message = "source_links_parameter_name must be an output of the root."
  }

  assert {
    condition     = module.bridge.handler_environment["ASSURANCE_COMMENTS"] == "off"
    error_message = "comment_trigger = none must reach the module."
  }

  # A framework that is set must not reach the function without comment
  # mode.
  assert {
    condition     = !contains(keys(module.bridge.handler_environment), "ASSURANCE_FRAMEWORK")
    error_message = "The framework must not reach the function without comment mode."
  }
}

run "comment_trigger_off_has_no_comment_log_group" {
  command = plan

  variables {
    atlassian_site  = null
    atlassian_email = null
    gdrive_enabled  = true
    comment_trigger = "off"
  }

  assert {
    condition     = output.comment_log_group_name == null
    error_message = "comment_log_group_name must be null when comment_trigger is off."
  }
}

# The root assumes no framework. Comment mode without one is refused against
# the variables, not by the module's precondition on the function.
run "comment_mode_without_a_framework_is_refused_at_the_root" {
  command = plan

  variables {
    atlassian_site    = null
    atlassian_email   = null
    gdrive_enabled    = true
    comment_trigger   = "sweep"
    framework         = ""
    framework_version = ""
  }

  expect_failures = [var.framework, var.framework_version]
}

# Without comment mode no framework is needed.
run "source_links_alone_need_no_framework" {
  command = plan

  variables {
    atlassian_site    = null
    atlassian_email   = null
    gdrive_enabled    = true
    comment_trigger   = "none"
    framework         = ""
    framework_version = ""
    source_links      = ["https://github.com/example/repo"]
  }

  assert {
    condition     = module.bridge.handler_environment["ASSURANCE_COMMENTS"] == "off"
    error_message = "A deployment without comment mode must plan without a framework."
  }
}

# Without the root validation, the missing name is reported by a precondition
# on the module's function rather than against the variable you missed.
run "existing_log_group_without_a_name_is_refused_at_the_root" {
  command = plan

  variables {
    atlassian_site                  = null
    atlassian_email                 = null
    gdrive_enabled                  = true
    comment_trigger                 = "existing-log-group"
    existing_comment_log_group_name = ""
  }

  expect_failures = [var.existing_comment_log_group_name]
}

run "an_unsupported_sweep_interval_is_refused_at_the_root" {
  command = plan

  variables {
    atlassian_site       = null
    atlassian_email      = null
    gdrive_enabled       = true
    sweep_interval_hours = 5
  }

  expect_failures = [var.sweep_interval_hours]
}

run "terraform_inputs_reach_the_module" {
  command = plan

  variables {
    atlassian_site    = null
    atlassian_email   = null
    terraform_enabled = true
    terraform_host    = "tfe.example.com"
  }

  assert {
    condition     = tolist(module.bridge.connector_ids) == tolist(["terraform"])
    error_message = "With only terraform_enabled set, HCP Terraform should be the only connector. Got: ${join(", ", module.bridge.connector_ids)}"
  }

  assert {
    condition     = tolist(module.bridge.connector_settings["terraform"]) == tolist(["host", "token"])
    error_message = "terraform_host must reach the connector. Got: ${join(", ", module.bridge.connector_settings["terraform"])}"
  }

  assert {
    condition     = output.terraform_secret_name == "assurance-evidence-import/terraform"
    error_message = "The root must expose the Terraform secret name. Got: ${coalesce(output.terraform_secret_name, "null")}"
  }
}

run "a_terraform_host_without_the_connector_is_refused" {
  command = plan

  variables {
    atlassian_site    = null
    atlassian_email   = null
    gdrive_enabled    = true
    terraform_enabled = false
    terraform_host    = "tfe.example.com"
  }

  expect_failures = [var.terraform_host]
}
