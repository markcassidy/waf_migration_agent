.PHONY: install pre-commit lint typecheck test eval run-web tf-fmt tf-validate deploy-adk

install:
	python3 -m pip install -e ".[dev]"

pre-commit:
	pre-commit install
	pre-commit run --all-files

lint:
	ruff check waf_migration_agent tests
	ruff format --check waf_migration_agent tests

typecheck:
	mypy waf_migration_agent

test:
	pytest tests/unit -v

eval:
	pytest tests/eval_suite -v

run-web:
	adk web .

tf-fmt:
	terraform -chdir=terraform fmt -check -recursive

tf-validate:
	terraform -chdir=terraform init -backend=false
	terraform -chdir=terraform validate

deploy-adk:
	@echo "Deploying via ADK CLI (set GOOGLE_CLOUD_PROJECT and GOOGLE_CLOUD_LOCATION):"
	adk deploy cloud_run \
		--project="$${GOOGLE_CLOUD_PROJECT}" \
		--region="$${GOOGLE_CLOUD_LOCATION:-us-central1}" \
		--service_name="waf-migration-agent" \
		--with_ui \
		./waf_migration_agent
