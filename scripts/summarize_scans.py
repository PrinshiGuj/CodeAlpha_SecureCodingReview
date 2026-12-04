#!/usr/bin/env python3
"""Prints a Markdown summary of Bandit, Semgrep and pip-audit JSON results.
Usage: python scripts/summarize_scans.py <folder with the JSON files>"""
import collections
import json
import os
import sys

folder = sys.argv[1] if len(sys.argv) > 1 else "scans"


def load(name):
    path = os.path.join(folder, name)
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, json.JSONDecodeError):
        return None


print("## Security scan results\n")
print("| Tool | Result |\n|---|---|")

b = load("bandit_report.json")
if b:
    c = collections.Counter(r["issue_severity"] for r in b["results"])
    print(f"| Bandit | {len(b['results'])} issues (High {c['HIGH']}, Medium {c['MEDIUM']}, Low {c['LOW']}) |")
else:
    print("| Bandit | no result |")

s = load("semgrep_report.json")
if s:
    c = collections.Counter(r["extra"]["severity"] for r in s["results"])
    print(f"| Semgrep | {len(s['results'])} results (ERROR {c['ERROR']}, WARNING {c['WARNING']}, INFO {c['INFO']}) |")
else:
    print("| Semgrep | no result |")

p = load("pip_audit.json")
if p:
    deps = p.get("dependencies", [])
    bad = [d for d in deps if d.get("vulns")]
    total = sum(len(d["vulns"]) for d in bad)
    print(f"| pip-audit | {total} advisories in {len(bad)} of {len(deps)} packages |")
else:
    print("| pip-audit | no result |")

print("\nRaw results are attached to this run as the **scan-results** artifact.")
