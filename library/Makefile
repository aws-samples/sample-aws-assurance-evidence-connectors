# One command to a working environment. `make help` lists everything.

VENV    := .venv
PY      := $(VENV)/bin/python
PIP     := $(VENV)/bin/pip
MODELS  := $(CURDIR)/assurance/aws_models

# Override if `python3` is not the interpreter you want the venv built from:
#   make install PYTHON=python3.12
PYTHON  ?= python3

.DEFAULT_GOAL := help
.PHONY: help venv install dev test check wheel clean

help:  ## show this
	@grep -hE '^[a-z-]+:.*?##' $(MAKEFILE_LIST) \
	  | awk -F':.*?## ' '{printf "  \033[1m%-10s\033[0m %s\n", $$1, $$2}'

# pip refuses 3.9 too (requires-python), but its message is metadata-speak;
# this one says what to do.
$(VENV):
	@$(PYTHON) -c 'import sys; \
	  sys.exit(0) if sys.version_info >= (3, 10) else \
	  sys.exit("need Python 3.10 or later, found %d.%d. boto3 dropped 3.9 in " \
	           "April 2026. Try: make install PYTHON=python3.12" \
	           % sys.version_info[:2])'
	$(PYTHON) -m venv $(VENV)

venv: $(VENV)  ## create the virtual environment

install: $(VENV)  ## venv + the package, the standard install
	@$(PIP) install -q --upgrade pip
# `pip install .`, not `-r requirements.txt`: same dependencies, but only this
# puts the `assurance-evidence-import` and `assurance-evidence-import-model-path` commands on the path.
	@$(PIP) install -q .
	@echo "ready.  activate with:  . $(VENV)/bin/activate"
	@echo "        then:            assurance-evidence-import --help"

# Not `dev: install`; that would install the package twice, regular then
# editable over the top.
dev: $(VENV)  ## editable install plus test dependencies
	@$(PIP) install -q --upgrade pip
	@$(PIP) install -q -e ".[dev]"
	@echo "ready.  run tests with:  make test"

# Unsets every live-test credential, so live tests skip even if the shell
# has them set.
LIVE_VARS = $(shell env | cut -d= -f1 | grep -E '^(ASSURANCE_TEST_|CONFLUENCE_|JIRA_|SHAREPOINT_|GDRIVE_TEST_|GITHUB_TOKEN$$|GOOGLE_SA_KEY$$)')

test: dev  ## the offline suite: no network, no credentials
	@env $(addprefix -u ,$(LIVE_VARS)) $(PY) -m pytest test/ -q

# This package bundles the Assurance service model the SDK needs.
# AWS_DATA_PATH must point at it before python starts: botocore caches its
# service loader at import time, so setting it from inside a script does
# nothing.
check: dev  ## prove the client constructs and every connector imports
	@AWS_DATA_PATH="$(MODELS)" $(PY) -c "\
import boto3; \
boto3.client('assurance', region_name='us-east-1', \
             endpoint_url='https://assurance.us-east-1.api.aws'); \
from assurance.connectors import available_ids; \
print('  assurance client  OK'); \
print('  connectors        ' + ', '.join(available_ids()))"

# Builds a wheel, installs it into a throwaway environment and constructs a
# client with nothing but the wheel on the path. An editable install cannot
# catch a missing package-data declaration: it resolves back to the source
# tree, where the model is present whether or not it would ship.
wheel: $(VENV)  ## prove a pip-installed wheel can reach Assurance
	@$(PIP) install -q --upgrade pip build
	# Remove `build` as well as `dist`: setuptools copies sources into build/lib
	# and does not prune it, so a deleted or renamed file keeps shipping in
	# every later wheel unless the tree starts empty.
	@rm -rf dist build && $(PY) -m build --wheel -o dist -q .
	@rm -rf .wheeltest && $(PYTHON) -m venv .wheeltest
	@.wheeltest/bin/pip install -q dist/*.whl
	@echo "  model path        $$(.wheeltest/bin/assurance-evidence-import-model-path)"
	@AWS_DATA_PATH="$$(.wheeltest/bin/assurance-evidence-import-model-path)" \
	  .wheeltest/bin/python -c "\
import boto3; \
boto3.client('assurance', region_name='us-east-1', \
             endpoint_url='https://assurance.us-east-1.api.aws'); \
print('  wheel client      OK')"
	@rm -rf .wheeltest
	@echo "  wheel is self-sufficient."

clean:  ## remove the virtual environment and caches
	rm -rf $(VENV) .wheeltest .pytest_cache dist build
	find . -name __pycache__ -type d -exec rm -rf {} +
