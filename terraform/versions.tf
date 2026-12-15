terraform {
  # 1.9 for the cross-variable validation in variables.tf. The module itself
  # requires only 1.6, so it can be called from an older root.
  required_version = ">= 1.9"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 6.0"
    }
  }

  # Local state is workable for a single operator. Uncomment this for a team,
  # so that two people cannot apply over each other.
  #
  # backend "s3" {
  #   bucket       = "my-terraform-state"
  #   key          = "assurance-evidence-import/terraform.tfstate"
  #   region       = "us-west-2"
  #   encrypt      = true
  #   use_lockfile = true
  # }
}
