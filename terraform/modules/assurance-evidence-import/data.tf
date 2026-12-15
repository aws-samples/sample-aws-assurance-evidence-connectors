# Account, partition and region are read from the caller's provider, never from
# a variable.
#
# A region variable can disagree with the provider — for example when AWS_REGION
# is set to something else at apply time. An IAM condition built from the wrong
# region produces a kms:ViaService value that never matches, so the function
# cannot decrypt its own secret, and the AccessDenied looks like a code bug.
# Reading the region from the provider cannot go wrong that way.

data "aws_caller_identity" "current" {}

data "aws_partition" "current" {}

data "aws_region" "current" {}
