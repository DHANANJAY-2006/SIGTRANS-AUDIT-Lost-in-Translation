#!/usr/bin/env bash
# E13 One-Command Clean-Room Reproducibility Pipeline for SIGTRANS-AUDIT
# Runs E1, Stratified (v2), Exhaustive (_full), OTRF Real Telemetry (E9), Defense (E11/E12), and Builds Manuscript PDFs.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT_DIR"

echo "[1/9] Running E3 Oracle Conformance, E6, E7, E10 & E11 Unit/Integration Tests..."
.venv/bin/pytest -q

echo "[2/9] Running E1 Full SigmaHQ Compile Matrix (3,163 rules) & E5/E6 Matrices..."
PYTHONPATH=src .venv/bin/python -m sigtrans.compile_matrix
PYTHONPATH=src .venv/bin/python -m sigtrans.e1_ast_and_support
PYTHONPATH=src .venv/bin/python -m sigtrans.export_matrices

echo "[3/9] Generating Stratified (v2), Exhaustive (_full), and Real OTRF (E9) Batches..."
PYTHONPATH=src .venv/bin/python -m sigtrans.corpus
PYTHONPATH=src .venv/bin/python -m sigtrans.witness_synth
PYTHONPATH=src .venv/bin/python -m sigtrans.corpus_full
PYTHONPATH=src .venv/bin/python -m sigtrans.e9_replay --normalize

echo "[4/9] Running Oracle & SQLite Across Stratified (v2), Exhaustive (_full), and E9..."
for spec in \
  "results/e2_corpus_selected.jsonl:data/canonical_batch_v2.jsonl:" \
  "results/e2_corpus_full.jsonl:data/canonical_batch_full.jsonl:_full" \
  "results/e2_corpus_full.jsonl:data/canonical_batch_e9.jsonl:_e9"; do
  IFS=":" read -r CORPUS BATCH SUF <<< "$spec"
  PYTHONPATH=src .venv/bin/python -m sigtrans.runner --engine oracle --corpus "$CORPUS" --batch "$BATCH" --out-suffix "$SUF"
  PYTHONPATH=src .venv/bin/python -m sigtrans.runner --engine sqlite --corpus "$CORPUS" --batch "$BATCH" --out-suffix "$SUF"
done

echo "[5/9] Running OpenSearch 2.18.0 Sequentially (v2, _full, _e9, Live Rewrites & E12)..."
docker compose -f docker/docker-compose.yml --profile opensearch up -d --wait
trap 'docker compose -f docker/docker-compose.yml --profile opensearch stop || true' EXIT
for spec in \
  "results/e2_corpus_selected.jsonl:data/canonical_batch_v2.jsonl:" \
  "results/e2_corpus_full.jsonl:data/canonical_batch_full.jsonl:_full" \
  "results/e2_corpus_full.jsonl:data/canonical_batch_e9.jsonl:_e9"; do
  IFS=":" read -r CORPUS BATCH SUF <<< "$spec"
  for variant in opensearch_ci opensearch_strict opensearch_default; do
    PYTHONPATH=src .venv/bin/python -m sigtrans.runner --engine "$variant" --corpus "$CORPUS" --batch "$BATCH" --out-suffix "$SUF"
  done
done
PYTHONPATH=src .venv/bin/python -m sigtrans.eval_live_rewrites_and_witnesses --stage opensearch --batch data/canonical_batch_full.jsonl --corpus results/e2_corpus_full.jsonl --suffix _full --n-reps 10
PYTHONPATH=src .venv/bin/python -m sigtrans.e11_opensearch_default_sweep
PYTHONPATH=src .venv/bin/python -m sigtrans.e12_opensearch_bench
PYTHONPATH=src .venv/bin/python -m sigtrans.e12_splunk_and_resources --stage opensearch
docker compose -f docker/docker-compose.yml --profile opensearch stop

echo "[6/9] Running Splunk 9.4.1 Sequentially (v2, _full, _e9, Live Rewrites & E12)..."
docker compose -f docker/docker-compose.yml --profile splunk up -d --wait
trap 'docker compose -f docker/docker-compose.yml --profile splunk stop || true' EXIT
for spec in \
  "results/e2_corpus_selected.jsonl:data/canonical_batch_v2.jsonl:" \
  "results/e2_corpus_full.jsonl:data/canonical_batch_full.jsonl:_full" \
  "results/e2_corpus_full.jsonl:data/canonical_batch_e9.jsonl:_e9"; do
  IFS=":" read -r CORPUS BATCH SUF <<< "$spec"
  PYTHONPATH=src .venv/bin/python -m sigtrans.runner --engine splunk --corpus "$CORPUS" --batch "$BATCH" --out-suffix "$SUF"
done
PYTHONPATH=src .venv/bin/python -m sigtrans.eval_live_rewrites_and_witnesses --stage splunk --batch data/canonical_batch_full.jsonl --corpus results/e2_corpus_full.jsonl --suffix _full --n-reps 10
PYTHONPATH=src .venv/bin/python -m sigtrans.e12_splunk_and_resources --stage splunk
docker compose -f docker/docker-compose.yml --profile splunk stop
trap - EXIT

echo "[7/9] Analyzing Divergences, Minimization, E11 Defense & E12 Rigor..."
PYTHONPATH=src .venv/bin/python -m sigtrans.analyzer --batch data/canonical_batch_v2.jsonl --suffix ""
PYTHONPATH=src .venv/bin/python -m sigtrans.analyzer --batch data/canonical_batch_full.jsonl --suffix _full
PYTHONPATH=src .venv/bin/python -m sigtrans.analyzer --batch data/canonical_batch_e9.jsonl --suffix _e9
PYTHONPATH=src .venv/bin/python -m sigtrans.classification_audit
PYTHONPATH=src .venv/bin/python -m sigtrans.e11_eval
PYTHONPATH=src .venv/bin/python -m sigtrans.build_witnesses --batch data/canonical_batch_v2.jsonl --corpus results/e2_corpus_selected.jsonl --suffix ""
PYTHONPATH=src .venv/bin/python -m sigtrans.build_witnesses --batch data/canonical_batch_full.jsonl --corpus results/e2_corpus_full.jsonl --suffix _full
PYTHONPATH=src .venv/bin/python -m sigtrans.e12_benchmarks

echo "[8/9] Auditing Gates, Extended Analyses, Figures/Tables & SHA-256 Manifest..."
PYTHONPATH=src .venv/bin/python -m sigtrans.journal_analyses
PYTHONPATH=src .venv/bin/python -m sigtrans.cross_backend_and_version
PYTHONPATH=src .venv/bin/python -m sigtrans.audit_gates
PYTHONPATH=src .venv/bin/python scripts/build_figures_and_tables.py
bash scripts/verify_clean_checkout.sh

echo "[9/9] Compiling Springer Nature Journal Manuscript (main_springer.pdf)..."
(cd paper && for doc in main_springer; do
  pdflatex -interaction=nonstopmode "${doc}.tex" >/dev/null
  bibtex "${doc}" >/dev/null
  pdflatex -interaction=nonstopmode "${doc}.tex" >/dev/null
  pdflatex -interaction=nonstopmode "${doc}.tex" >/dev/null
done)

echo "[+] Complete clean-room reproduction finished."
