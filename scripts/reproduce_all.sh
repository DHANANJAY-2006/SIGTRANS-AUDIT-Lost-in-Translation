#!/usr/bin/env bash
# E13 One-Command Clean-Room Reproducibility Pipeline for SIGTRANS-AUDIT
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT_DIR"

echo "[1/7] Running E3 Oracle Conformance & E11 Unit Tests..."
.venv/bin/pytest -q

echo "[2/7] Running E1 Full SigmaHQ Compile Matrix (3,163 rules)..."
PYTHONPATH=src .venv/bin/python -m sigtrans.compile_matrix

echo "[3/7] Running E2 Stratified Rule Selection & AST Witness Synthesis..."
PYTHONPATH=src .venv/bin/python -m sigtrans.corpus
PYTHONPATH=src .venv/bin/python -m sigtrans.witness_synth

echo "[4/7] Running Oracle & SQLite Differential Baselines..."
PYTHONPATH=src .venv/bin/python -m sigtrans.runner --engine oracle
PYTHONPATH=src .venv/bin/python -m sigtrans.runner --engine sqlite

echo "[5/7] Running OpenSearch 2.18.0 (Strict CI, Strict Raw, Default Dynamic)..."
docker compose -f docker/docker-compose.yml --profile opensearch up -d --wait
PYTHONPATH=src .venv/bin/python -m sigtrans.runner --engine opensearch_ci
PYTHONPATH=src .venv/bin/python -m sigtrans.runner --engine opensearch_strict
PYTHONPATH=src .venv/bin/python -m sigtrans.runner --engine opensearch_default
PYTHONPATH=src .venv/bin/python -m sigtrans.eval_live_rewrites_and_witnesses --stage opensearch
docker compose -f docker/docker-compose.yml --profile opensearch stop

echo "[6/7] Running Splunk 9.4.1 (Sequential)..."
docker compose -f docker/docker-compose.yml --profile splunk up -d --wait
PYTHONPATH=src .venv/bin/python -m sigtrans.runner --engine splunk
PYTHONPATH=src .venv/bin/python -m sigtrans.eval_live_rewrites_and_witnesses --stage splunk
docker compose -f docker/docker-compose.yml --profile splunk stop

echo "[7/7] Analyzing Divergences, Evaluating Defense, Building Figures & Paper..."
PYTHONPATH=src .venv/bin/python -m sigtrans.analyzer
PYTHONPATH=src .venv/bin/python -m sigtrans.e11_eval
PYTHONPATH=src .venv/bin/python -m sigtrans.build_witnesses
PYTHONPATH=src .venv/bin/python scripts/build_figures_and_tables.py
(cd paper && pdflatex -interaction=nonstopmode main_ieee_tdsc.tex && bibtex main_ieee_tdsc && pdflatex -interaction=nonstopmode main_ieee_tdsc.tex && pdflatex -interaction=nonstopmode main_ieee_tdsc.tex)

echo "[+] Complete clean-room reproduction finished."
