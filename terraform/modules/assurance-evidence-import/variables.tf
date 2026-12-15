# ---------------------------------------------------------------------------
# Placement
# ---------------------------------------------------------------------------

variable "function_name" {
  description = "Name of the poll function. The IAM roles, log groups, schedule, event rule and trail derive their names from it."
  type        = string
  default     = "assurance-evidence-import"

  validation {
    condition     = can(regex("^[a-zA-Z0-9-_]{1,52}$", var.function_name))
    error_message = "Must be 1-52 characters of letters, digits, hyphens or underscores; the derived role names add a suffix to it."
  }
}

# ---------------------------------------------------------------------------
# What the bridge watches
# ---------------------------------------------------------------------------

variable "environment_arn" {
  description = "ARN of the Assurance environment to watch, as arn:aws:assurance:REGION:ACCOUNT:environment/UUID."
  type        = string
  nullable    = false

  validation {
    condition     = can(regex("^arn:[a-z0-9-]+:assurance:[a-z0-9-]+:[0-9]{12}:environment/[0-9a-fA-F-]{36}$", var.environment_arn))
    error_message = "Must be a full Assurance environment ARN. The library rejects anything else at the first tick rather than at apply time."
  }
}

variable "project" {
  description = "Name of the Assurance project within the environment."
  type        = string
  nullable    = false
}

variable "source_links" {
  description = "Links to the documents to collect. A link is a document, or a folder, page tree or organization that is collected as a whole. Each document is uploaded with linkMode=AUTO, so AWS Assurance links it to the controls it is relevant to; the account needs auto-linking. The module stores the list in the Parameter Store parameter /<function_name>/sources/links, one link per line."
  type        = list(string)
  default     = []
  nullable    = false

  validation {
    condition     = alltrue([for link in var.source_links : trimspace(link) != "" && !can(regex("[\\r\\n]", link))])
    error_message = "Each source link must be one non-empty line."
  }
}

variable "framework" {
  description = "Comment mode only, and required there. Name of the framework, enabled in the project, whose control comments are read. For example AWS:CIS-Security-Controls."
  type        = string
  default     = ""
  nullable    = false
}

variable "framework_version" {
  description = "Comment mode only, and required there. Version of that framework. For example 8.1."
  type        = string
  default     = ""
  nullable    = false
}

variable "control_ids" {
  description = "Comment mode only. Controls to watch. Empty, the default, watches every control in the framework."
  type        = list(string)
  default     = []
}

variable "control_groups" {
  description = "Optional subset of control groups to watch. Empty, the default, watches every control in the framework."
  type        = list(string)
  default     = []
}

# ---------------------------------------------------------------------------
# Triggers
#
# Four things invoke the function, all through the live alias: a scheduled
# sweep, a change to the source links, a request on the default event bus and,
# in comment mode, a comment event from CloudTrail.
# ---------------------------------------------------------------------------

variable "comment_trigger" {
  description = "Comment mode: also collect the documents that comments on controls link, and link each to that control. none turns comment mode off. sweep reads the comments on the schedule only. create-trail also runs at once on a new comment, through a CloudTrail trail that records only Assurance comment events for this environment. existing-log-group does the same through a log group an existing trail already writes those events to. off is the earlier name of sweep and is kept for deployments that set it."
  type        = string
  default     = "none"
  nullable    = false

  validation {
    condition     = contains(["none", "sweep", "create-trail", "existing-log-group", "off"], var.comment_trigger)
    error_message = "Must be one of none, sweep, create-trail, existing-log-group or off."
  }
}

variable "existing_comment_log_group_name" {
  description = "Log group to subscribe to when comment_trigger is existing-log-group. Ignored otherwise."
  type        = string
  default     = ""
  nullable    = false

  # Required when comment_trigger is existing-log-group. That check is a
  # precondition on the function, not a validation here: a validation that
  # names another variable needs Terraform 1.9, and this module supports 1.6.
  validation {
    condition     = can(regex("^[A-Za-z0-9_./#-]*$", var.existing_comment_log_group_name))
    error_message = "Must be a CloudWatch Logs log group name: letters, digits, and _ . / # -."
  }
}

variable "sweep_enabled" {
  description = "Check every collected document on a schedule and refresh the ones that changed. Each check is one metadata call to the document's source. false keeps the schedule but disables it."
  type        = bool
  default     = true
  nullable    = false
}

variable "sweep_interval_hours" {
  description = "Hours between sweeps. A changed document can stay stale for up to one interval."
  type        = number
  default     = 24
  nullable    = false

  validation {
    condition     = contains([1, 2, 4, 6, 12, 24, 48, 72, 168], var.sweep_interval_hours)
    error_message = "Must be one of 1, 2, 4, 6, 12, 24, 48, 72 or 168."
  }
}

# ---------------------------------------------------------------------------
# Run behaviour
# ---------------------------------------------------------------------------

variable "max_workers" {
  description = "How many parallel workers call the connectors and the API. This, not the sweep interval, sets how hard each run hits the rate limits."
  type        = number
  default     = 2

  validation {
    condition     = var.max_workers >= 1 && var.max_workers <= 16
    error_message = "Must be between 1 and 16. ListComments is throttled per account per operation and that budget is shared with your own Assurance console."
  }
}

variable "memory_mb" {
  description = "Function memory in MiB. Measured at 512: a quiet run uses about 0.25 GB-seconds, a run that fetches and renders about 2."
  type        = number
  default     = 512
}

variable "log_level" {
  description = "Value of ASSURANCE_LOG_LEVEL. The handler treats an unknown value as INFO instead of failing."
  type        = string
  default     = "INFO"

  validation {
    condition     = contains(["CRITICAL", "ERROR", "WARNING", "INFO", "DEBUG"], var.log_level)
    error_message = "Must be one of CRITICAL, ERROR, WARNING, INFO or DEBUG."
  }
}

variable "enable_xray_tracing" {
  description = "Whether to enable AWS X-Ray active tracing on the function."
  type        = bool
  default     = false
}

# ---------------------------------------------------------------------------
# Deprecated
#
# Kept only so that existing callers still plan. None of them is used: the
# function keeps no state of its own, runs with Lambda's maximum timeout, and
# sweeps on sweep_interval_hours.
# ---------------------------------------------------------------------------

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

# tflint-ignore: terraform_unused_declarations
variable "schedule_expression" {
  description = "Deprecated and ignored. Use sweep_interval_hours."
  type        = string
  default     = null
}

# tflint-ignore: terraform_unused_declarations
variable "schedule_interval_seconds" {
  description = "Deprecated and ignored. Use sweep_interval_hours."
  type        = number
  default     = null
}

# tflint-ignore: terraform_unused_declarations
variable "timeout_seconds" {
  description = "Deprecated and ignored. The timeout is fixed at 900 seconds, Lambda's maximum."
  type        = number
  default     = null
}

# ---------------------------------------------------------------------------
# Connectors
#
# A token is never an input. This module creates an empty Secrets Manager secret
# per connector and grants the function permission to read it; the operator
# populates the value once, outside Terraform, so it never enters the state file.
# ---------------------------------------------------------------------------

variable "atlassian" {
  description = "Jira and Confluence settings, or null for neither. One Atlassian token serves both, so one secret is created."
  type = object({
    site       = string
    email      = string
    confluence = optional(bool, true)
  })
  default = null

  validation {
    condition     = var.atlassian == null || can(regex("^https://", var.atlassian.site))
    error_message = "atlassian.site must be an https URL, for example https://example.atlassian.net."
  }

  validation {
    condition     = var.atlassian == null || try(length(trimspace(var.atlassian.email)) > 0, false)
    error_message = "atlassian.email must be set. An empty string satisfies the type but fails Atlassian basic auth at the first fetch, which reports as a permission error on the document."
  }
}

variable "gdrive_enabled" {
  description = "Whether to configure the Google Drive connector and create a secret for its service-account JSON key. The deployment package must include the Google client libraries; scripts/build.sh bundles them."
  type        = bool
  default     = false
}

variable "terraform" {
  description = "HCP Terraform or Terraform Enterprise connector, or null to omit it. host is the Terraform Enterprise host name (for example tfe.example.com), or null for HCP Terraform (app.terraform.io). The API token is not an input: a secret is created and populated outside Terraform."
  type = object({
    host = optional(string)
  })
  default = null

  # The host becomes https://<host>/api/v2 and is matched against pasted
  # links. A scheme, path or quote would build a wrong URL or broken JSON.
  validation {
    condition = (
      var.terraform == null ? true :
      var.terraform.host == null ? true :
      can(regex("^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)+(:[0-9]{1,5})?$", var.terraform.host))
    )
    error_message = "terraform.host must be a host name such as tfe.example.com, without https:// or a path."
  }
}

variable "localdrive_root" {
  description = "Path to a fixtures directory inside the deployment package for the credential-free demo connector, or null to omit it."
  type        = string
  default     = null
}

variable "secret_name_prefix" {
  description = "Name prefix for the created secrets, for example PREFIX/atlassian. Defaults to function_name, so two deployments in one account do not collide on a shared secret name."
  type        = string
  default     = null
}

variable "secret_kms_key_id" {
  description = "Full ARN of a customer managed KMS key for the connector secrets, or null to use the AWS managed key. Must be a key ARN, not a key id and not an alias: this value is also the Resource of the function's kms:Decrypt grant, and IAM matches a KMS Resource only by key ARN."
  type        = string
  default     = null

  validation {
    condition     = var.secret_kms_key_id == null || can(regex("^arn:[a-z0-9-]+:kms:[a-z0-9-]+:[0-9]{12}:key/", var.secret_kms_key_id))
    error_message = "Must be a full KMS key ARN (arn:PARTITION:kms:REGION:ACCOUNT:key/KEY-ID). Secrets Manager accepts a bare id or an alias, but the kms:Decrypt grant built from this value would then match no key and the first secret read would fail with AccessDenied."
  }
}

variable "secret_recovery_window_in_days" {
  description = "Days Secrets Manager keeps a deleted secret before it is gone. Set 0 in throwaway environments; otherwise recreating a secret with the same name fails until the window ends."
  type        = number
  default     = 30

  validation {
    condition     = var.secret_recovery_window_in_days == 0 || (var.secret_recovery_window_in_days >= 7 && var.secret_recovery_window_in_days <= 30)
    error_message = "Must be 0, or between 7 and 30."
  }
}

# ---------------------------------------------------------------------------
# Packaging
# ---------------------------------------------------------------------------

variable "package_zip" {
  description = "Path to the deployment package built by scripts/build.sh. Required because a relative default would resolve against the calling root, not this module, and silently point at nothing."
  type        = string
  nullable    = false
}

# ---------------------------------------------------------------------------
# Observability
# ---------------------------------------------------------------------------

variable "log_retention_days" {
  description = "Days to keep the function's logs. The per-link skip and error reasons exist nowhere else."
  type        = number
  default     = 30
}

variable "log_kms_key_id" {
  description = "ARN of a KMS key to encrypt the log group, or null to use the default CloudWatch Logs encryption."
  type        = string
  default     = null
}

variable "trail_kms_key_id" {
  description = "Full ARN of a KMS key for the comment trail and its bucket (comment_trigger = create-trail), or null to use SSE-S3. The key policy must allow the CloudTrail service principal to use it."
  type        = string
  default     = null

  validation {
    condition     = var.trail_kms_key_id == null || can(regex("^arn:[a-z0-9-]+:kms:[a-z0-9-]+:[0-9]{12}:key/", var.trail_kms_key_id))
    error_message = "Must be a full KMS key ARN (arn:PARTITION:kms:REGION:ACCOUNT:key/KEY-ID)."
  }
}
