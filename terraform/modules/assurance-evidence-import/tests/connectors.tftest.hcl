# Plan-only. Nothing here creates or reads AWS resources, so it is safe to run
# against any credentials, but it does need a built package_zip to plan against.
#
#   ../../scripts/build.sh && terraform test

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

  atlassian = {
    site  = "https://example.atlassian.net"
    email = "compliance@example.com"
  }
  gdrive_enabled = true
}

run "atlassian_serves_both_jira_and_confluence" {
  command = plan

  assert {
    condition     = tolist(output.connector_ids) == tolist(["confluence", "gdrive", "jira"])
    error_message = "One Atlassian input should configure both Jira and Confluence, plus Google Drive separately. Got: ${join(", ", output.connector_ids)}"
  }
}

run "one_atlassian_secret_serves_both_connectors" {
  command = plan

  assert {
    condition     = length(aws_secretsmanager_secret.atlassian) == 1
    error_message = "Jira and Confluence share one Atlassian token, so exactly one secret should be created for them."
  }

  assert {
    condition     = length(aws_secretsmanager_secret.gdrive) == 1
    error_message = "gdrive_enabled should create exactly one secret."
  }
}

# The guard that matters most. Every connector setting must be a string, because
# HCL unifies this collection into map(string) and a bool would silently reach
# the connector as "true" or "false" — both truthy in Python, which turns an
# opt-out setting into a no-op. Asserting on the setting NAMES, not the rendered
# values: the token values are Secrets Manager ARNs and therefore unknown at plan
# time, but the key set is known, and the key set is what regresses.
run "connectors_carry_no_boolean_or_numeric_settings" {
  command = plan

  assert {
    condition     = tolist(output.connector_settings["jira"]) == tolist(["email", "site", "token"])
    error_message = "Jira settings changed. If a bool or number was added, jsonencode it per connector instead of adding it to local.connectors. Got: ${join(", ", output.connector_settings["jira"])}"
  }

  assert {
    condition     = tolist(output.connector_settings["confluence"]) == tolist(["email", "site", "token"])
    error_message = "Confluence settings changed. Got: ${join(", ", output.connector_settings["confluence"])}"
  }

  assert {
    condition     = tolist(output.connector_settings["gdrive"]) == tolist(["key"])
    error_message = "Google Drive settings changed. Got: ${join(", ", output.connector_settings["gdrive"])}"
  }
}

run "gdrive_creates_a_secret_and_routes_links" {
  command = plan

  variables {
    gdrive_enabled = true
  }

  assert {
    condition     = contains(output.connector_ids, "gdrive")
    error_message = "gdrive_enabled should configure the Google Drive connector. Got: ${join(", ", output.connector_ids)}"
  }

  assert {
    condition     = length(aws_secretsmanager_secret.gdrive) == 1
    error_message = "gdrive_enabled should create exactly one secret for the service-account key."
  }

  assert {
    condition     = tolist(output.connector_settings["gdrive"]) == tolist(["key"])
    error_message = "The Drive connector takes only key. Got: ${join(", ", output.connector_settings["gdrive"])}"
  }
}

run "localdrive_is_omitted_unless_a_root_is_given" {
  command = plan

  assert {
    condition     = !contains(output.connector_ids, "localdrive")
    error_message = "localdrive must stay off by default: the built package bundles no fixtures directory for it to read."
  }
}

run "no_connector_configured_is_refused" {
  command = plan

  variables {
    atlassian       = null
    gdrive_enabled  = false
    localdrive_root = null
  }

  # Without this precondition the module deploys a bridge that skips every
  # comment as UNSUPPORTED_LINK and reports clean runs while doing nothing.
  expect_failures = [aws_lambda_function.poll]
}

# A single-connector deployment must be expressible. The module supports it; a
# root that always passes a non-null atlassian object silently cannot.
run "gdrive_only_is_a_valid_deployment" {
  command = plan

  variables {
    atlassian      = null
    gdrive_enabled = true
  }

  assert {
    condition     = tolist(output.connector_ids) == tolist(["gdrive"])
    error_message = "With atlassian = null and gdrive_enabled = true, Google Drive should be the only connector. Got: ${join(", ", output.connector_ids)}"
  }

  assert {
    condition     = length(aws_secretsmanager_secret.atlassian) == 0
    error_message = "No Atlassian secret should be created when the connector is not configured."
  }
}

# A bare key id satisfies Secrets Manager but not IAM: a KMS Resource matches
# only by key ARN, so the kms:Decrypt grant would cover no key and the first
# secret read would fail with AccessDenied.
run "a_bare_kms_key_id_is_refused" {
  command = plan

  variables {
    secret_kms_key_id = "1234abcd-12ab-34cd-56ef-1234567890ab"
  }

  expect_failures = [var.secret_kms_key_id]
}

# Secret names follow function_name like every other derived name, so two
# deployments in one account do not collide on a shared secret.
run "secret_names_follow_the_function_name" {
  command = plan

  variables {
    function_name = "second-deployment"
  }

  assert {
    condition     = aws_secretsmanager_secret.atlassian[0].name == "second-deployment/atlassian"
    error_message = "The Atlassian secret name must derive from function_name, or a second deployment in the same account collides on it. Got: ${aws_secretsmanager_secret.atlassian[0].name}"
  }

  assert {
    condition     = aws_secretsmanager_secret.gdrive[0].name == "second-deployment/gdrive"
    error_message = "The Google Drive secret name must derive from function_name. Got: ${aws_secretsmanager_secret.gdrive[0].name}"
  }
}

# An empty email satisfies the type and then fails basic auth at fetch time,
# which surfaces as a permission error on the document rather than a config fault.
run "a_blank_atlassian_email_is_refused" {
  command = plan

  variables {
    atlassian = {
      site  = "https://example.atlassian.net"
      email = "   "
    }
  }

  expect_failures = [var.atlassian]
}

run "terraform_creates_a_secret_and_routes_links" {
  command = plan

  variables {
    terraform = {}
  }

  assert {
    condition     = contains(output.connector_ids, "terraform")
    error_message = "Setting terraform should configure the HCP Terraform connector. Got: ${join(", ", output.connector_ids)}"
  }

  assert {
    condition     = length(aws_secretsmanager_secret.terraform) == 1
    error_message = "Setting terraform should create exactly one secret for the API token."
  }

  # HCP Terraform needs only the token; the connector defaults the host.
  assert {
    condition     = tolist(output.connector_settings["terraform"]) == tolist(["token"])
    error_message = "With no host, the Terraform connector should get only token. Got: ${join(", ", output.connector_settings["terraform"])}"
  }
}

run "terraform_enterprise_host_reaches_the_connector" {
  command = plan

  variables {
    terraform = { host = "TFE.example.com" }
  }

  # Extends the string-only guard to the Terraform connector's settings.
  assert {
    condition     = tolist(output.connector_settings["terraform"]) == tolist(["host", "token"])
    error_message = "Terraform settings changed. If a bool or number was added, jsonencode it per connector instead of adding it to local.connectors. Got: ${join(", ", output.connector_settings["terraform"])}"
  }
}

run "terraform_is_omitted_unless_configured" {
  command = plan

  assert {
    condition     = !contains(output.connector_ids, "terraform") && length(aws_secretsmanager_secret.terraform) == 0
    error_message = "With terraform unset, no Terraform connector or secret should be created."
  }
}

run "terraform_only_is_a_valid_deployment" {
  command = plan

  variables {
    atlassian      = null
    gdrive_enabled = false
    terraform      = {}
    function_name  = "tf-only"
  }

  assert {
    condition     = tolist(output.connector_ids) == tolist(["terraform"])
    error_message = "With only terraform set, it should be the only connector. Got: ${join(", ", output.connector_ids)}"
  }

  assert {
    condition     = aws_secretsmanager_secret.terraform[0].name == "tf-only/terraform"
    error_message = "The Terraform secret name must derive from function_name. Got: ${aws_secretsmanager_secret.terraform[0].name}"
  }
}

run "a_terraform_host_with_a_scheme_is_refused" {
  command = plan

  variables {
    terraform = { host = "https://tfe.example.com" }
  }

  expect_failures = [var.terraform]
}
