PY ?= python3

.PHONY: help test sample triage eval unblock-all clean

help:
	@echo "make test        run the test suite"
	@echo "make sample      regenerate the synthetic sample"
	@echo "make triage      run the pipeline with the mock model (dry-run)"
	@echo "make eval        sample + triage + metrics"
	@echo "make unblock-all clear every block this tool installed"

test:
	$(PY) -m pytest -q

sample:
	$(PY) -m eval.sim --out data/sample/eve.jsonl

triage:
	$(PY) -m agent.cli triage --input data/sample/eve.jsonl --out results --mock

eval: sample triage
	$(PY) -m eval.report --cases results/cases.jsonl --ledger results/ledger.jsonl

unblock-all:
	nft flush set inet soc blackhole

clean:
	rm -rf results/*.jsonl results/*.csv .pytest_cache
