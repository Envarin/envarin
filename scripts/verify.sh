#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
python=.poc/verify/bin/python
if [[ ! -x "$python" ]]; then
  python3 -m venv .poc/verify
fi
"$python" -m pip install --only-binary=:all: --disable-pip-version-check --quiet -r verify/requirements.txt
"$python" -m unittest discover -s verify
"$python" verify/transcript.py
./scripts/scenario.sh --standby-transcript | "$python" verify/standby_checks.py
"$python" scripts/matrix.py --verify
