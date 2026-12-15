provider "aws" {
  region = var.region

  # The module tags nothing itself; every resource it creates inherits these.
  # var.tags lets you add account-specific tags from terraform.tfvars without
  # editing this file, which would conflict on every upgrade.
  default_tags {
    tags = merge(
      {
        Application = "assurance-evidence-import"
        ManagedBy   = "terraform"
      },
      var.tags,
    )
  }
}
