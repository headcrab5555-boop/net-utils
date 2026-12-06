PYTHON ?= python3.14

.PHONY: setup check fetch sites lab-test lab-up lab-destroy
setup:
	$(PYTHON) -m venv .venv
	.venv/bin/python -m pip install -r requirements.txt

check:
	.venv/bin/python tests/check.py

fetch:
	.venv/bin/python scripts/cascade.py fetch

sites:
	.venv/bin/python scripts/sites.py

lab-test:
	.venv/bin/python -u scripts/lima.py test

lab-up:
	.venv/bin/python -u scripts/lima.py up

lab-destroy:
	.venv/bin/python -u scripts/lima.py destroy
