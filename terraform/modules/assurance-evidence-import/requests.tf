# ---------------------------------------------------------------------------
# Operator requests
#
#   aws events put-events --entries '[{"Source":"assurance.evidence-import",
#     "DetailType":"EvidenceImportRequest","Detail":"{\"mode\":\"full-refresh\",
#     \"controls\":\"all\"}"}]'
# ---------------------------------------------------------------------------

resource "aws_cloudwatch_event_rule" "requests" {
  name           = "${var.function_name}-requests"
  description    = "Operator and kickstart requests for the Assurance evidence import."
  event_bus_name = "default"
  state          = "ENABLED"

  # A request without a project is for every deployment on the bus; one that
  # names another project is not for this one.
  event_pattern = jsonencode({
    source        = ["assurance.evidence-import"]
    "detail-type" = ["EvidenceImportRequest"]
    detail = {
      project = [var.project, { exists = false }]
    }
  })
}

resource "aws_cloudwatch_event_target" "requests" {
  rule           = aws_cloudwatch_event_rule.requests.name
  event_bus_name = aws_cloudwatch_event_rule.requests.event_bus_name
  target_id      = "live"
  arn            = aws_lambda_alias.live.arn

  # EventBridge rejects a retry policy without an event age, and the
  # provider sends 0 when it is omitted. One hour matches the default.
  retry_policy {
    maximum_retry_attempts       = 2
    maximum_event_age_in_seconds = 3600
  }
}

resource "aws_lambda_permission" "requests" {
  statement_id  = "EventBridgeRequests"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.poll.function_name
  qualifier     = aws_lambda_alias.live.name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.requests.arn
}

# ---------------------------------------------------------------------------
# First run after deploy
#
# Terraform invokes the function, which puts one full-refresh request on the
# bus and answers at once. triggers holds the settings a run depends on, so the
# kickstart repeats when one of them changes and not on a code-only change.
#
# lifecycle_scope stays CREATE_ONLY, the default: a change to triggers replaces
# this resource, and creating it is what invokes the function. CRUD would also
# invoke on destroy, and add a "tf" key to the input on every call.
# ---------------------------------------------------------------------------

resource "aws_lambda_invocation" "kickstart" {
  function_name   = aws_lambda_alias.live.function_name
  qualifier       = aws_lambda_alias.live.name
  input           = jsonencode({ mode = "kickstart" })
  lifecycle_scope = "CREATE_ONLY"

  triggers = local.kickstart_triggers

  # The request the kickstart puts on the bus must find the rule, its target
  # and the permission to invoke the alias already in place.
  # The source links must exist too, so the first run collects them.
  depends_on = [
    aws_cloudwatch_event_target.requests,
    aws_lambda_permission.requests,
    aws_ssm_parameter.source_links,
  ]
}
