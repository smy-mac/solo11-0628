#!/usr/bin/env bash
# Offline acceptance for the SSD1 workbench:
#   1. full unittest discovery (existing wire/file tests + release regressions)
#   2. the original seed-73421 baseline benchmark
#   3. the two-trip release capacity/handoff regression (2 CPU / 2 GiB / 128 PID)
# Usage: tools/run_acceptance.sh [report-dir]
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
REPORT_DIR="${1:-/tmp/ssd1-acceptance}"
mkdir -p "$REPORT_DIR"

echo '== [1/3] unittest discover -s tests =='
python3 -B -m unittest discover -s tests

echo '== [2/3] tools/verify_baseline.py =='
python3 -B tools/verify_baseline.py --report-dir "$REPORT_DIR/baseline" > "$REPORT_DIR/baseline.stdout.json"

echo '== [3/3] tools/verify_split_release.py =='
python3 -B tools/verify_split_release.py --report-dir "$REPORT_DIR/split" > "$REPORT_DIR/split.stdout.json"

echo "acceptance OK; reports in $REPORT_DIR (baseline/ and split/)"
