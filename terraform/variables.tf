variable "region" {
  description = "Region holding the Assurance environment. The bridge is deployed here."
  type        = string
  default     = "us-west-2"
}

variable "tags" {
  description = "Extra tags applied to every resource that supports them, merged over this deployment's own. Use it for requirements such as a cost-allocation tag."
  type        = map(string)
  default     = {}
}

variable "function_name" {
  description = "Name of the poll function. Every derived name (roles, log groups, schedule, event rule, trail, secrets) follows it, so changing it lets a second deployment live in the same account."
  type        = string
  default     = "assurance-evidence-import"
}

variable "environment_arn" {
  description = "ARN of the Assurance environment to watch."
  type        = string
}

variable "project" {
  description = "Name of the Assurance project within the environment."
  type        = string
}

variable "source_links" {
  description = "Links to the documents to collect. A link is a document, or a folder, page tree or organization that is collected as a whole. Each document is uploaded with linkMode=AUTO, so AWS Assurance links it to the controls it is relevant to; the account needs auto-linking."
  type        = list(string)
  default     = []
}

variable "framework" {
  description = "Comment mode only, and required there. Name of the framework, enabled in the project, whose control comments are read. For example AWS:CIS-Security-Controls."
  type        = string
  default     = ""

  # Without this, the module's own precondition reports the missing name
  # against the function rather than the variable you missed.
  validation {
    condition     = var.comment_trigger == "none" || var.framework != ""
    error_message = "framework is required in comment mode (comment_trigger other than none)."
  }
}

variable "framework_version" {
  description = "Comment mode only, and required there. Version of that framework. For example 8.1."
  type        = string
  default     = ""

  validation {
    condition     = var.comment_trigger == "none" || var.framework_version != ""
    error_message = "framework_version is required in comment mode (comment_trigger other than none)."
  }
}

variable "comment_trigger" {
  description = "Comment mode: also collect the documents that comments on controls link, and link each to that control. none turns comment mode off. sweep reads the comments on the schedule only. create-trail also runs at once on a new comment, through a CloudTrail trail that records only Assurance comment events for this environment. existing-log-group does the same through a log group an existing trail already writes those events to. off is the earlier name of sweep and is kept for deployments that set it."
  type        = string
  default     = "none"

  validation {
    condition     = contains(["none", "sweep", "create-trail", "existing-log-group", "off"], var.comment_trigger)
    error_message = "comment_trigger must be one of none, sweep, create-trail, existing-log-group or off."
  }
}

variable "existing_comment_log_group_name" {
  description = "Log group to subscribe to when comment_trigger is existing-log-group. Ignored otherwise."
  type        = string
  default     = ""

  # Without this, the module's own precondition reports the missing name
  # against the function rather than the variable you missed.
  validation {
    condition     = var.comment_trigger != "existing-log-group" || var.existing_comment_log_group_name != ""
    error_message = "existing_comment_log_group_name is required when comment_trigger is existing-log-group."
  }
}

variable "sweep_enabled" {
  description = "Check every collected document on a schedule and refresh the ones that changed. Each check is one metadata call to the document's source."
  type        = bool
  default     = true
}

variable "sweep_interval_hours" {
  description = "Hours between sweeps. A changed document can stay stale for up to one interval."
  type        = number
  default     = 24

  validation {
    condition     = contains([1, 2, 4, 6, 12, 24, 48, 72, 168], var.sweep_interval_hours)
    error_message = "sweep_interval_hours must be one of 1, 2, 4, 6, 12, 24, 48, 72 or 168."
  }
}

# Kept only so that existing terraform.tfvars files still plan without an
# undeclared-variable warning. Neither is passed to the module.

# tflint-ignore: terraform_unused_declarations
variable "state_bucket" {
  description = "Deprecated and ignored. The function keeps no state of its own."
  type        = string
  default     = null
}

# tflint-ignore: terraform_unused_declarations
variable "state_prefix" {
  description = "Deprecated and ignored."
  type        = string
  default     = null
}

variable "control_ids" {
  description = "Controls to watch. Empty, the default, watches every control in the framework. Narrow it only to debug: with a fixed list, a control nobody added looks exactly like a broken import."
  type        = list(string)
  default     = []
}

variable "secret_recovery_window_in_days" {
  description = "Days Secrets Manager keeps a deleted secret. Set 0 in a throwaway deployment, or destroying and rebuilding it the same day fails on the secret name."
  type        = number
  default     = 30
}

variable "atlassian_site" {
  description = "Atlassian site URL, for example https://example.atlassian.net. Leave null to deploy without Jira and Confluence."
  type        = string
  default     = null
}

variable "atlassian_email" {
  description = "Atlassian account that the API token belongs to. Required when atlassian_site is set."
  type        = string
  default     = null

  # Without this, setting the site and forgetting the email fails as a type
  # error naming a module attribute rather than the variable you missed.
  validation {
    condition     = var.atlassian_site == null || var.atlassian_email != null
    error_message = "atlassian_email is required when atlassian_site is set."
  }
}

variable "gdrive_enabled" {
  description = "Whether to configure the Google Drive connector and create a secret for its service-account JSON key."
  type        = bool
  default     = false
}

variable "kms_key_arn" {
  description = "Customer managed KMS key for the connector secrets, the log groups and, with comment_trigger = create-trail, the comment trail and its bucket. Null uses AWS managed keys."
  type        = string
  default     = null
}

variable "terraform_enabled" {
  description = "Whether to configure the HCP Terraform connector and create a secret for its API token."
  type        = bool
  default     = false
}

variable "terraform_host" {
  description = "Terraform Enterprise host name, for example tfe.example.com, or null for HCP Terraform (app.terraform.io). Used only when terraform_enabled is true."
  type        = string
  default     = null

  # Without this, a host set with the connector off is silently ignored.
  validation {
    condition     = var.terraform_host == null || var.terraform_enabled
    error_message = "terraform_host is set but terraform_enabled is false."
  }
}
