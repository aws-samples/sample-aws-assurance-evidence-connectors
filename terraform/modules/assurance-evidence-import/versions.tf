terraform {
  # 1.6 for `terraform test`, which tests/ depends on.
  required_version = ">= 1.6"

  # A child module declares the providers it needs and configures none of them.
  # There is no provider block and no region variable here: region, credentials
  # and default_tags all come from the calling root. See data.tf for why the
  # region is read rather than passed.
  required_providers {
    aws = {
      source = "hashicorp/aws"
      # 6.0 for data.aws_region's `region` attribute; `name` is deprecated
      # there. The exact version is pinned by the calling root's lock file.
      version = ">= 6.0"
    }
  }
}
