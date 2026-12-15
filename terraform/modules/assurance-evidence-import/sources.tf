# ---------------------------------------------------------------------------
# Source links
#
# The list of links to collect, one per line, in one Parameter Store String
# under /<function_name>/sources. The function reads every String parameter
# directly under that path, so a list that outgrows this parameter (4 KB)
# continues in a second one beside it, created outside this module.
#
# Terraform owns this parameter's value: a value edited outside Terraform is
# written back from var.source_links on the next apply.
# ---------------------------------------------------------------------------

resource "aws_ssm_parameter" "source_links" {
  name        = local.source_links_parameter_name
  description = "Links the Assurance evidence import collects, one per line."
  type        = "String"

  # insecure_value, not value: the list holds links, not secrets, and a plan
  # should show what changes. Parameter Store refuses an empty value, and the
  # function ignores lines that start with #.
  insecure_value = (
    length(var.source_links) == 0
    ? "# One link per line. Lines that start with # are ignored."
    : join("\n", [for link in var.source_links : trimspace(link)])
  )
}

# A change to the source links invokes the function at once. Parameter Store
# sends these events to the default bus; no CloudTrail trail is needed.
resource "aws_cloudwatch_event_rule" "sources" {
  name           = "${var.function_name}-sources"
  description    = "A change to the source links starts the Assurance evidence import."
  event_bus_name = "default"
  state          = "ENABLED"

  # A delete or a label change is not a new list.
  event_pattern = jsonencode({
    source        = ["aws.ssm"]
    "detail-type" = ["Parameter Store Change"]
    detail = {
      name      = [{ prefix = "${local.sources_path}/" }]
      operation = ["Create", "Update"]
    }
  })
}

resource "aws_cloudwatch_event_target" "sources" {
  rule           = aws_cloudwatch_event_rule.sources.name
  event_bus_name = aws_cloudwatch_event_rule.sources.event_bus_name
  target_id      = "live"
  arn            = aws_lambda_alias.live.arn

  # EventBridge rejects a retry policy without an event age, and the
  # provider sends 0 when it is omitted. One hour matches the default.
  retry_policy {
    maximum_retry_attempts       = 2
    maximum_event_age_in_seconds = 3600
  }
}

resource "aws_lambda_permission" "sources" {
  statement_id  = "EventBridgeSources"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.poll.function_name
  qualifier     = aws_lambda_alias.live.name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.sources.arn
}
