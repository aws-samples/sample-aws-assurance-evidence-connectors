# The release zip carries the library source inside the package; a source
# checkout has it alongside. SRC=... overrides either.
SRC     ?= $(if $(wildcard library/pyproject.toml),library,../library)
MODULE  := modules/assurance-evidence-import
ZIP     := build/assurance-evidence-import.zip

.DEFAULT_GOAL := help

.PHONY: help
help: ## Show this help
	@grep -hE '^[a-z-]+:.*?## ' $(MAKEFILE_LIST) | awk 'BEGIN{FS=":.*?## "};{printf "  \033[36m%-10s\033[0m %s\n", $$1, $$2}'

.PHONY: build
build: ## Build the Lambda deployment package
	./scripts/build.sh $(SRC)

.PHONY: lock
lock: ## Re-resolve requirements.in into the hash-pinned requirements.lock
	./scripts/lock.sh

.PHONY: attribution
attribution: ## Rebuild the zip and regenerate THIRD-PARTY-LICENSES.txt from it (SRC=...)
	ATTRIBUTION=write ./scripts/build.sh $(SRC)

.PHONY: attribution-check
attribution-check: ## Check the built zip against THIRD-PARTY-LICENSES.txt, and run the attribution tests
	@test -f $(ZIP) || { echo "$(ZIP) not found. Run make build first." >&2; exit 1; }
	python3 scripts/attribution.py $(ZIP) --check THIRD-PARTY-LICENSES.txt
	python3 -m unittest discover -s tests -p 'test_*.py'

.PHONY: fmt
fmt: ## Rewrite every directory to canonical format
	terraform fmt -recursive

.PHONY: validate
validate: ## Validate the module and the root
	terraform -chdir=$(MODULE) init -backend=false -input=false
	terraform -chdir=$(MODULE) validate
	terraform init -backend=false -input=false
	terraform validate
	terraform fmt -check -recursive

# Terraform only warns when terraform.tfvars sets a variable the root does not
# declare, then ignores the value. This runs a plan, so unlike validate it needs
# AWS credentials. A plan that fails for any other reason fails this target too.
.PHONY: check-tfvars
check-tfvars: ## Fail if terraform.tfvars sets a variable the root ignores (needs AWS credentials)
	@if [ ! -f terraform.tfvars ]; then echo "no terraform.tfvars"; exit 0; fi; \
	out=$$(terraform plan -input=false -no-color 2>&1) || { echo "$$out" >&2; exit 1; }; \
	if echo "$$out" | grep -q "Value for undeclared variable"; then \
	  echo "ERROR: terraform.tfvars sets a variable the root does not declare; its value is being ignored." >&2; \
	  echo "$$out" | grep -A2 "Value for undeclared variable" >&2; \
	  exit 1; \
	fi; \
	echo "no ignored terraform.tfvars values"

# Depends on the phony build target, not on $(ZIP): a file target with no
# source prerequisites is up to date the moment it exists, so a changed library
# would be planned against a stale package. The build is byte reproducible, so
# rebuilding changes no hash and triggers no deploy.
.PHONY: test
test: build ## Run both plan-only test suites
	terraform -chdir=$(MODULE) init -backend=false -input=false
	terraform -chdir=$(MODULE) test
	terraform init -backend=false -input=false
	terraform test

.PHONY: verify-reproducible
verify-reproducible: ## Prove the deployment package builds identically across paths and umasks
	./scripts/verify-reproducible.sh $(SRC)

.PHONY: lint
lint: ## Run tflint, checkov and the pre-commit hooks
	tflint --recursive --config=$(CURDIR)/.tflint.hcl
	checkov --config-file .checkov.yaml
	pre-commit run --all-files

.PHONY: docs
docs: ## Regenerate the module's inputs and outputs tables
	terraform-docs --config=.terraform-docs.yaml $(MODULE)

.PHONY: check
check: validate check-tfvars test verify-reproducible ## What to run before opening a pull request

.PHONY: clean
clean: ## Remove build output and local Terraform directories
	rm -rf build
	find . -type d -name .terraform -prune -exec rm -rf {} +
