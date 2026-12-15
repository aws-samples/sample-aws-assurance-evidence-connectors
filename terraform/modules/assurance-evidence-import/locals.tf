locals {
  # Follows function_name, like the roles, log group and schedule do, so two
  # deployments in one account do not collide on a shared secret name.
  secret_name_prefix = coalesce(var.secret_name_prefix, var.function_name)

  # The scheduler role's trust policy conditions on this. It must be the
  # schedule GROUP ARN, not the schedule's own ARN: Scheduler passes the group
  # as aws:SourceArn when it assumes the role, and CreateSchedule rejects a
  # role whose trust policy names anything narrower.
  schedule_group_name = "default"
  schedule_group_arn = join("", [
    "arn:", data.aws_partition.current.partition,
    ":scheduler:", data.aws_region.current.region,
    ":", data.aws_caller_identity.current.account_id,
    ":schedule-group/", local.schedule_group_name,
  ])

  # one() returns the single element of a count-gated resource, or null when
  # the count is 0.
  atlassian_secret_arn = one(aws_secretsmanager_secret.atlassian[*].arn)
  gdrive_secret_arn    = one(aws_secretsmanager_secret.gdrive[*].arn)
  terraform_secret_arn = one(aws_secretsmanager_secret.terraform[*].arn)

  # One place defines both the connectors JSON and the secret ARNs the role may
  # read, so the two cannot drift apart.
  #
  # Every value here must be a string. HCL turns this collection into
  # map(string), so a bool would reach the connector as "true" or "false" — and
  # both are truthy in Python, so turning a setting off would silently do
  # nothing. If a setting ever needs a bool or a number, jsonencode it per
  # connector and join the pieces; do not add it here.
  connectors = merge(
    var.atlassian == null ? {} : merge(
      {
        jira = {
          site  = var.atlassian.site
          email = var.atlassian.email
          token = "secretsmanager:${local.atlassian_secret_arn}"
        }
      },
      var.atlassian.confluence ? {
        confluence = {
          site  = var.atlassian.site
          email = var.atlassian.email
          token = "secretsmanager:${local.atlassian_secret_arn}"
        }
      } : {},
    ),
    var.gdrive_enabled ? {
      gdrive = {
        key = "secretsmanager:${local.gdrive_secret_arn}"
      }
    } : {},
    # host is added only when set, so an HCP Terraform deployment sends just the
    # token and the connector applies its own default.
    var.terraform == null ? {} : {
      terraform = merge(
        { token = "secretsmanager:${local.terraform_secret_arn}" },
        var.terraform.host == null ? {} : { host = lower(var.terraform.host) },
      )
    },
    var.localdrive_root == null ? {} : {
      localdrive = {
        root = var.localdrive_root
      }
    },
  )

  secret_arns = compact([
    local.atlassian_secret_arn,
    local.gdrive_secret_arn,
    local.terraform_secret_arn,
  ])

  environment = merge(
    {
      ASSURANCE_ENVIRONMENT_ARN = var.environment_arn
      ASSURANCE_PROJECT         = var.project
      ASSURANCE_CONNECTORS      = jsonencode({ connectors = local.connectors })
      ASSURANCE_MAX_WORKERS     = tostring(var.max_workers)
      ASSURANCE_LOG_LEVEL       = var.log_level

      # Every String parameter directly under this path holds source links.
      ASSURANCE_SOURCES_PATH = local.sources_path
      ASSURANCE_COMMENTS     = local.comments_on ? "on" : "off"

      # The PDF library's built-in fonts only cover latin-1, and a Lambda
      # container has no /usr/share/fonts, the library's fallback. The build
      # script puts the DejaVu fonts here.
      ASSURANCE_FONT_DIR = "/var/task/fonts"

      # boto3 ships no service model for Assurance, so the library bundles one.
      # botocore caches its service loader at import, so this must be set on
      # the function: setting it inside the handler does nothing.
      AWS_DATA_PATH = "/var/task/assurance/aws_models"
    },
    # The framework is what comments are read from and assessed in. Without
    # comment mode the function names no control at all.
    local.comments_on ? {
      ASSURANCE_FRAMEWORK         = var.framework
      ASSURANCE_FRAMEWORK_VERSION = var.framework_version
    } : {},
    length(var.control_ids) == 0 ? {} : { ASSURANCE_CONTROL_IDS = join(",", var.control_ids) },
    length(var.control_groups) == 0 ? {} : { ASSURANCE_CONTROL_GROUPS = join(",", var.control_groups) },
  )

  # -- triggers ---------------------------------------------------------------

  account_id = data.aws_caller_identity.current.account_id
  partition  = data.aws_partition.current.partition
  region     = data.aws_region.current.region

  # Scheduler wants the singular unit for 1.
  sweep_expression = var.sweep_interval_hours == 1 ? "rate(1 hour)" : "rate(${var.sweep_interval_hours} hours)"

  # A trail or a log group delivers comment events. sweep, and off from earlier
  # releases, read comments on the schedule only. none reads no comments.
  create_trail        = var.comment_trigger == "create-trail"
  has_comment_trigger = contains(["create-trail", "existing-log-group"], var.comment_trigger)
  comments_on         = var.comment_trigger != "none"

  # -- source links -----------------------------------------------------------

  sources_path                = "/${var.function_name}/sources"
  sources_path_arn            = "arn:${local.partition}:ssm:${local.region}:${local.account_id}:parameter${local.sources_path}"
  source_links_parameter_name = "${local.sources_path}/links"

  comment_trail_name = "${var.function_name}-comments"
  comment_trail_arn  = "arn:${local.partition}:cloudtrail:${local.region}:${local.account_id}:trail/${local.comment_trail_name}"

  # Built from the name in both cases, so it is known at plan time.
  comment_log_group_name = (
    local.create_trail ? "/aws/cloudtrail/${var.function_name}-comments" :
    local.has_comment_trigger ? var.existing_comment_log_group_name :
    null
  )
  comment_log_group_arn = (
    local.has_comment_trigger
    ? "arn:${local.partition}:logs:${local.region}:${local.account_id}:log-group:${local.comment_log_group_name}"
    : null
  )

  # Passes only comments people write in this project. Comments the Assurance
  # evaluator writes carry userIdentity.invokedBy and are dropped here, so they
  # never invoke the function.
  comment_filter_pattern = "{ ($.eventSource = \"assurance.amazonaws.com\") && (($.eventName = \"CreateComment\") || ($.eventName = \"UpdateComment\")) && ($.requestParameters.project = \"${var.project}\") && ($.userIdentity.invokedBy NOT EXISTS) }"

  default_event_bus_arn = "arn:${local.partition}:events:${local.region}:${local.account_id}:event-bus/default"

  # The settings a run depends on. The kickstart repeats when one of them
  # changes, and not on a code-only change. Connector entries carry the site,
  # tenant or host, never a secret reference.
  kickstart_triggers = {
    project           = var.project
    comment_trigger   = var.comment_trigger
    framework         = var.framework
    framework_version = var.framework_version
    control_ids       = join(",", var.control_ids)
    control_groups    = join(",", var.control_groups)
    connectors = join(",", [
      for id in sort(keys(local.connectors)) : join(":", compact([
        id,
        try(local.connectors[id].site, ""),
        try(local.connectors[id].tenant_id, ""),
        try(local.connectors[id].host, ""),
      ]))
    ])
  }
}
