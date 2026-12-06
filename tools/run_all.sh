#!/bin/sh
# One-command sample evaluation (tests + benchmarks up to 10k calls). Measured ~10s on the dev sandbox.
set -e
export PYTHONPATH=src
python -m pytest -q tests 2>/dev/null || python tools/run_tests_stdlib.py
python -m voxguard.benchmark --sizes 100 1000 10000 --workers 1 --out benchmarks/results_sample.json
