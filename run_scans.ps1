# Windows PowerShell: runs Bandit + pip-audit natively.
# Semgrep does not run natively on Windows: use WSL (run_scans.sh) or Docker:
#   docker run --rm -v "${PWD}:/src" semgrep/semgrep semgrep scan --config p/python /src/target/app
git clone https://github.com/we45/Vulnerable-Flask-App.git target
git -C target checkout b6a4f97afd466e83e1f60781494252dec1c37039
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install bandit pip-audit
New-Item -ItemType Directory -Force scans | Out-Null
bandit -r target/app -f txt -o scans/bandit_report.txt
pip-audit -r target/app/requirements.txt --no-deps --disable-pip -f columns -o scans/pip_audit_report.txt
pip-audit -r target/app/requirements.txt --no-deps --disable-pip -f json -o scans/pip_audit.json
Write-Host "Done. See the scans folder."
