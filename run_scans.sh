#!/usr/bin/env bash
# Reproduces the scans used in the report (Linux / macOS / WSL / Codespaces)
set -u
git clone https://github.com/we45/Vulnerable-Flask-App.git target
git -C target checkout b6a4f97afd466e83e1f60781494252dec1c37039
python3 -m venv .venv && . .venv/bin/activate
pip install -q bandit semgrep pip-audit
mkdir -p scans
bandit -r target/app -f txt  -o scans/bandit_report.txt  || true
bandit -r target/app -f json -o scans/bandit_report.json || true
semgrep scan --config p/python --metrics=off target/app -o scans/semgrep_report.txt || true
pip-audit -r target/app/requirements.txt --no-deps --disable-pip -f columns -o scans/pip_audit_report.txt || true
pip-audit -r target/app/requirements.txt --no-deps --disable-pip -f json    -o scans/pip_audit.json || true
echo "Scans finished. See the scans/ folder."
