# The release zip carries the library source inside the package; a source
# checkout has it alongside. SRC=... overrides either.
SRC      ?= $(if $(wildcard library/pyproject.toml),library,../library)
STACK    ?= assurance-evidence-import
PARAMS   ?= parameters.env
TAGS     ?= Application=assurance-evidence-import ManagedBy=cloudformation

ZIP      := build/assurance-evidence-import.zip
PACKAGED := build/packaged.yaml

CAPABILITIES := CAPABILITY_NAMED_IAM CAPABILITY_AUTO_EXPAND

.DEFAULT_GOAL := help

.PHONY: help
help: ## Show this help
	@grep -hE '^[a-z-]+:.*?## ' $(MAKEFILE_LIST) | awk 'BEGIN{FS=":.*?## "};{printf "  \033[36m%-20s\033[0m %s\n", $$1, $$2}'

.PHONY: build
build: ## Build the Lambda deployment zip from the Python library (SRC=...)
	./scripts/build.sh $(SRC)

.PHONY: lock
lock: ## Re-resolve requirements.in into the hash-pinned requirements.lock
	./scripts/lock.sh

.PHONY: attribution
attribution: ## Rebuild the zip and regenerate THIRD-PARTY-LICENSES.txt from it (SRC=...)
	ATTRIBUTION=write ./scripts/build.sh $(SRC)

.PHONY: attribution-check
attribution-check: ## Check the built zip against THIRD-PARTY-LICENSES.txt
	@test -f $(ZIP) || { echo "$(ZIP) not found. Run make build first." >&2; exit 1; }
	python3 scripts/attribution.py $(ZIP) --check THIRD-PARTY-LICENSES.txt

.PHONY: lint
lint: ## Lint the template with cfn-lint
	cfn-lint template.yaml

.PHONY: test
test: ## Check the template's invariants (needs PyYAML, no AWS access)
	python3 -m unittest discover -s tests -v

.PHONY: package
package: ## Upload the Lambda zip to S3 and write the packaged template (ARTIFACT_BUCKET=...)
	@test -n "$(ARTIFACT_BUCKET)" || { echo "Set ARTIFACT_BUCKET to an S3 bucket for the deployment package." >&2; exit 1; }
	@test -f $(ZIP) || { echo "$(ZIP) not found. Run make build, or copy the prebuilt zip there." >&2; exit 1; }
	aws cloudformation package \
	  --template-file template.yaml \
	  --s3-bucket $(ARTIFACT_BUCKET) \
	  --s3-prefix $(STACK) \
	  --output-template-file $(PACKAGED)

.PHONY: deploy
deploy: package ## Create or update the stack from parameters.env
	@test -f $(PARAMS) || { echo "$(PARAMS) not found. Copy parameters.example.env and fill it in." >&2; exit 1; }
	set -f; aws cloudformation deploy \
	  --template-file $(PACKAGED) \
	  --stack-name $(STACK) \
	  --capabilities $(CAPABILITIES) \
	  --parameter-overrides $$(grep -Ev '^[[:space:]]*(#|$$)' $(PARAMS)) \
	  --tags $(TAGS) \
	  --no-fail-on-empty-changeset

.PHONY: outputs
outputs: ## Show the stack outputs
	aws cloudformation describe-stacks --stack-name $(STACK) \
	  --query 'Stacks[0].Outputs[].[OutputKey,OutputValue]' --output table

.PHONY: delete
delete: ## Delete the stack and wait until it is gone
	aws cloudformation delete-stack --stack-name $(STACK)
	aws cloudformation wait stack-delete-complete --stack-name $(STACK)

.PHONY: verify-reproducible
verify-reproducible: ## Check the Lambda zip builds identically across paths and umasks
	./scripts/verify-reproducible.sh $(SRC)

.PHONY: clean
clean: ## Remove build output
	rm -rf build
