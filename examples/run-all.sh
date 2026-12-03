#!/bin/sh
# Scan the samples with and without the allowlist, then run tests.
set -e
cd "$(dirname "$0")/.."
python3 run.py samples/ || true
python3 run.py samples/ --allowlist samples/allowlist.txt || true
python3 -m unittest discover -s tests -v
