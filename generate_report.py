#!/usr/bin/env python3
"""
Builds the Secure Code Review report (PDF + Markdown) from the findings below
and the raw scan output stored in scans/.
Usage:  pip install reportlab matplotlib && python generate_report.py
"""
import json
import math
import os
from html import escape

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import (Image, KeepTogether, PageBreak, Paragraph,
                                Preformatted, SimpleDocTemplate, Spacer, Table,
                                TableStyle)

HERE = os.path.dirname(os.path.abspath(__file__))
AUTHOR = "<Your Name>"
DATE = "02 December 2026"
TARGET = "we45/Vulnerable-Flask-App"
COMMIT = "b6a4f97"


# ----------------------------------------------------------------- CVSS v3.1
def _roundup(x):
    i = round(x * 100000)
    return i / 100000.0 if i % 10000 == 0 else (math.floor(i / 10000) + 1) / 10.0


def cvss(vec):
    m = dict(p.split(":") for p in vec.split("/"))
    av = {"N": .85, "A": .62, "L": .55, "P": .2}[m["AV"]]
    ac = {"L": .77, "H": .44}[m["AC"]]
    ui = {"N": .85, "R": .62}[m["UI"]]
    ch = {"H": .56, "L": .22, "N": 0}
    changed = m["S"] == "C"
    pr = {"N": .85, "L": .68 if changed else .62, "H": .5 if changed else .27}[m["PR"]]
    iss = 1 - (1 - ch[m["C"]]) * (1 - ch[m["I"]]) * (1 - ch[m["A"]])
    imp = 7.52 * (iss - .029) - 3.25 * (iss - .02) ** 15 if changed else 6.42 * iss
    if imp <= 0:
        return 0.0
    ex = 8.22 * av * ac * pr * ui
    return _roundup(min((imp + ex) * (1.08 if changed else 1), 10))


def rating(score):
    if score is None:
        return "High"
    return ("None" if score == 0 else "Low" if score < 4 else "Medium" if score < 7
            else "High" if score < 9 else "Critical")


assert cvss("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") == 9.8      # sanity check

# ------------------------------------------------------------------ findings
# tools: B = Bandit, S = Semgrep, P = pip-audit, M = manual review only
F = [
 dict(id="F1", title="Unsafe YAML deserialization (remote code execution)",
  vec="AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", cwe="CWE-502", owasp="A08:2021 Software and Data Integrity Failures",
  loc="app.py:329 (/yaml_hammer)", tools="Bandit B506, Semgrep, pip-audit",
  desc="The /yaml_hammer endpoint accepts an uploaded file from any anonymous user and parses it with yaml.load() "
       "without a safe loader. PyYAML's default loader can construct arbitrary Python objects and call functions "
       "that are named inside the YAML document.",
  code="f = request.files['file']                   # no authentication\nf.save(file_path)\nwith open(file_path, 'r') as yfile:\n    y = yfile.read()\nydata = yaml.load(y)                           # line 329: unsafe loader",
  impact="An unauthenticated attacker can execute arbitrary code on the server (full compromise of the host and data).",
  fix="Use yaml.safe_load(), require authentication, limit file size, and upgrade PyYAML (3.12 has known issues).",
  fixcode="ydata = yaml.safe_load(y)          # only plain data types are created\n# plus: @login_required, MAX_CONTENT_LENGTH, and PyYAML >= 5.4"),
 dict(id="F2", title="SQL injection in customer search",
  vec="AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", cwe="CWE-89", owasp="A03:2021 Injection",
  loc="app.py:261, 265 (/search)", tools="Bandit B608, Semgrep (3 rules)",
  desc="The search term from the JSON body is formatted straight into a raw SQL string and executed. "
       "The commented-out lines above it show a safe ORM query that was not used.",
  code="search_term = content['search']\nstr_query = \"SELECT first_name, last_name, username FROM customer \" \\\n            \"WHERE username = '%s';\" % search_term      # line 261\nsearch_query = db.engine.execute(str_query)           # line 265",
  impact="An authenticated user can read or modify the whole database (customer names, e-mails, card numbers, password hashes).",
  fix="Use parameterized queries or the ORM. Never build SQL with string formatting.",
  fixcode="from sqlalchemy import text\nrows = db.session.execute(\n    text(\"SELECT first_name, last_name, username FROM customer \"\n         \"WHERE username = :u\"), {\"u\": search_term})\n# or: Customer.query.filter_by(username=search_term).all()"),
 dict(id="F3", title="Server-side template injection through error pages",
  vec="AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", cwe="CWE-1336", owasp="A03:2021 Injection",
  loc="app.py:271-281 (main), 103-114 (same pattern)", tools="Semgrep (dangerous-template-string)",
  desc="Two error handlers build the HTML page with % string formatting and then pass that string to "
       "render_template_string(), so the data becomes part of the Jinja2 template source. In /search the data is the "
       "exception text, which contains the attacker's own input. The handlers also expose dir, help and locals to the "
       "template, which widens what a template expression can reach. The 404 handler (line 103) uses request.url, "
       "which Werkzeug percent-encodes, so it is much harder to exploit but is the same unsafe pattern.",
  code="template = '''<html> ... <h3>%s</h3> ... </html>''' % str(e)   # data inside template\nreturn render_template_string(template, dir=dir, help=help,\n                              locals=locals), 404      # line 281",
  impact="Template expressions in attacker-controlled text are evaluated by Jinja2, which can lead to remote code execution on the server and also causes reflected XSS.",
  fix="Keep the template static and pass data as variables so Jinja2 escapes it. Return a generic error message to the client and log details server-side.",
  fixcode="ERROR_PAGE = '<h1>Oops, an error occurred</h1><h3>{{ msg }}</h3>'\nreturn render_template_string(ERROR_PAGE, msg='Search failed'), 400\n# never pass dir/help/locals into the template context"),
 dict(id="F4", title="JWT signature verification disabled (authentication bypass)",
  vec="AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", cwe="CWE-347", owasp="A07:2021 Identification and Authentication Failures",
  loc="app.py:96-99, used at 227 (/get/<id>)", tools="Manual review (not detected by any tool)",
  desc="insecure_verify() decodes the token with verify=False and always returns True. The /get/<cust_id> endpoint "
       "relies on it, so any well-formed token is accepted, even one signed with the wrong key or not signed at all.",
  code="def insecure_verify(token):\n    decoded = jwt.decode(token, verify = False)   # signature not checked\n    print(decoded)\n    return True                                   # always 'valid'",
  impact="Anyone can read customer records, including card numbers, without a valid login.",
  fix="Delete insecure_verify() and use one verification function everywhere, with a fixed list of allowed algorithms and required claims.",
  fixcode="def verify_jwt(token):\n    try:\n        return jwt.decode(token, SECRET, algorithms=['HS256'],\n                          issuer='we45', options={'require': ['exp', 'iss']})\n    except jwt.PyJWTError:\n        return None"),
 dict(id="F5", title="Hard-coded secrets and default credentials",
  vec="AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N", cwe="CWE-798", owasp="A07:2021 Identification and Authentication Failures",
  loc="app.py:26-28, 63", tools="Bandit B105 (x4, rated Low)",
  desc="The JWT signing key is the word 'secret', the Flask session key and a second HMAC key are written in the source, "
       "and a default admin account is created with the password 'admin123'. The code is public on GitHub.",
  code="app.config['SECRET_KEY_HMAC'] = 'secret'              # JWT signing key\napp.config['SECRET_KEY_HMAC_2'] = 'am0r3C0mpl3xK3y'\napp.secret_key = 'F12Zr47j...'\nuser.username = 'admin'; user.password = 'admin123'   # default login",
  impact="Anyone can forge valid tokens (the key is public and trivially guessable) and impersonate any user, or log in as admin.",
  fix="Load secrets from environment variables or a secret manager, generate long random keys, rotate the exposed ones, and remove the default account (or force a password change).",
  fixcode="import os, secrets\nSECRET = os.environ['JWT_SECRET']            # fail fast if missing\napp.secret_key = os.environ['FLASK_SECRET_KEY']\n# generate with: python -c \"import secrets; print(secrets.token_hex(32))\""),
 dict(id="F6", title="Broken access control (IDOR) and plaintext card numbers",
  vec="AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", cwe="CWE-639 / CWE-311", owasp="A01:2021 Broken Access Control",
  loc="app.py:207-214 (/fetch/customer), 230-237 (/get/<id>)", tools="Manual review (not detected by any tool)",
  desc="Any logged-in user can request any customer id and receive that customer's data, including the full credit-card "
       "number, which is stored unencrypted. There is no ownership or role check. The first endpoint also reads "
       "customer_record.id before testing whether the record exists, which crashes on an unknown id.",
  code="customer_record = Customer.query.get(customer_id)     # any id accepted\ncustomer_dict = {'id': customer_record.id, ...,\n                 'cc_num': customer_record.ccn, ...}    # full card number",
  impact="Mass disclosure of personal and payment data by iterating over ids (IDOR); a compliance breach under PCI DSS.",
  fix="Check that the token's user is allowed to see the record, never return full card numbers (mask to last 4 digits), store card data only via a payment provider token, and test for None first.",
  fixcode="rec = Customer.query.get_or_404(customer_id)\nif rec.username != token_user and not is_admin(token_user):\n    abort(403)\nreturn jsonify({'id': rec.id, 'cc_last4': rec.ccn[-4:]})"),
 dict(id="F7", title="Weak password hashing (unsalted MD5)",
  vec="AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N", cwe="CWE-327 / CWE-916", owasp="A02:2021 Cryptographic Failures",
  loc="app.py:141 (also 63, 182)", tools="Bandit B324 (High), Semgrep (2 rules)",
  desc="Passwords are hashed with MD5, which is fast and has no salt. In addition the login query compares the raw "
       "password to the stored value (line 182), and the seeded admin password is stored in plaintext, so the hash and "
       "the login logic do not even match.",
  code="hash_pass = hashlib.md5(password).hexdigest()           # line 141\nUser.query.filter_by(username=username, password=password)  # line 182",
  impact="If the database leaks, most passwords are recovered in seconds with rainbow tables or a GPU.",
  fix="Use a slow, salted password hash (Argon2, bcrypt or scrypt) and verify with a constant-time check.",
  fixcode="from werkzeug.security import generate_password_hash, check_password_hash\nuser.password = generate_password_hash(password)\nif user and check_password_hash(user.password, password): ..."),
 dict(id="F8", title="Credentials and tokens written to logs",
  vec="AV:L/AC:L/PR:H/UI:N/S:U/C:H/I:N/A:N", cwe="CWE-532", owasp="A09:2021 Security Logging and Monitoring Failures",
  loc="app.py:87, 98, 179", tools="Manual review (not detected by any tool)",
  desc="The code prints the full login request (username and password in clear text) and decoded JWT claims to standard output.",
  code="content = request.json\nprint(content)                      # line 179: logs the password\nprint(\"JWT Token from API: {0}\".format(decoded))   # line 87",
  impact="Anyone with access to the logs (admins, log tools, support staff) can read user passwords and session data.",
  fix="Remove the print() calls. Use the logging module, log events (not secrets), and mask sensitive fields.",
  fixcode="import logging\nlog = logging.getLogger(__name__)\nlog.info('login attempt for user=%s', username)   # never log the password"),
 dict(id="F9", title="Unrestricted file upload without authentication",
  vec="AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:L", cwe="CWE-434", owasp="A04:2021 Insecure Design",
  loc="app.py:290-308 (/xxe_uploader), 315-331 (/yaml_hammer)", tools="Manual review (Semgrep only flagged a code-quality item here)",
  desc="Both upload endpoints are open to anonymous users and accept any file type and size. Files are saved to disk and "
       "then parsed (docx and YAML). secure_filename() is used, which is good, but a random 1-100 prefix makes name "
       "collisions and overwrites likely. The docx upload should also be tested for XML external entity (XXE) handling.",
  code="f = request.files['file']                    # no auth, no type or size check\nfname = str(random.randint(1, 100)) + secure_filename(f.filename)\nf.save(cwd + '/Files/' + fname)",
  impact="Disk filling, overwriting of earlier uploads, and a way to feed hostile files into the vulnerable parsers (see F1).",
  fix="Require authentication, allow-list extensions, set MAX_CONTENT_LENGTH, save under a random UUID name outside the web root, and parse documents with XXE protections.",
  fixcode="app.config['MAX_CONTENT_LENGTH'] = 1 * 1024 * 1024\nif not f.filename.lower().endswith(('.docx', '.yaml')): abort(400)\nfname = uuid.uuid4().hex + ext"),
 dict(id="F10", title="Outdated dependencies with known vulnerabilities",
  vec=None, cwe="CWE-1104 / CWE-1395", owasp="A06:2021 Vulnerable and Outdated Components",
  loc="app/requirements.txt (14 of 28 packages)", tools="pip-audit",
  desc="14 of the 28 pinned packages (including Flask 0.12.2, Werkzeug 0.14.1, Jinja2 2.9.6, PyJWT 1.5.2, PyYAML 3.12, "
       "requests, urllib3, lxml and tornado) have known security advisories: 153 advisory entries, about 89 unique issues "
       "once duplicate identifiers are merged. The code is also written for Python 2 (MySQL-python, e.message), which is end-of-life.",
  code="Flask==0.12.2\nWerkzeug==0.14.1\nJinja2==2.9.6\nPyJWT==1.5.2\nPyYAML==3.12\nrequests==2.18.1",
  impact="Attackers can use public exploits against the framework and libraries themselves. Severity differs per advisory, so one CVSS score would be misleading; the overall risk is rated High.",
  fix="Upgrade to maintained versions (see the table below), port the code to Python 3, pin with hashes, and run pip-audit in CI with automated update pull requests.",
  fixcode="pip install --upgrade flask werkzeug jinja2 pyjwt pyyaml requests urllib3 lxml tornado\npip-audit -r requirements.txt        # run in CI on every push"),
]
for f in F:
    f["score"] = cvss(f["vec"]) if f["vec"] else None
    f["sev"] = rating(f["score"])
SEV_ORDER = ["Critical", "High", "Medium", "Low"]
SEV_COL = {"Critical": "#7f1d1d", "High": "#b91c1c", "Medium": "#b45309", "Low": "#1d4ed8"}
counts = {s: sum(1 for f in F if f["sev"] == s) for s in SEV_ORDER}

FALSE_POS = [
 ("Bandit B311 (lines 295, 319)", "random.randint() is used only for a file-name prefix, not for a secret or token.",
  "Low risk. Not a security issue by itself (but collisions are noted in F9)."),
 ("Semgrep unspecified-open-encoding (line 326)", "Code-quality hint, not a vulnerability.", "Informational."),
 ("Semgrep: 14 raw results", "Several rules fire on the same line (e.g. 3 rules on line 261).", "Equals 9 unique code locations."),
 ("pip-audit: 153 entries", "The same flaw is listed under several IDs (PYSEC, GHSA, CVE).", "About 89 unique issues."),
 ("Bandit severity vs real risk", "Hard-coded secrets (F5) are rated Low by Bandit but allow full account takeover.",
  "Scanner severity is not business risk; CVSS and context were used instead."),
]
def load_deps():
    """Rows: (package, installed, advisories, minimum fixed version, unique CVEs)."""
    scans = os.path.join(HERE, "scans")
    summary = os.path.join(scans, "dep_summary.json")
    if os.path.exists(summary):
        return json.load(open(summary))["rows"]
    audit = os.path.join(scans, "pip_audit.json")
    if not os.path.exists(audit):
        raise SystemExit("scans/pip_audit.json not found. Run run_scans.ps1 (or run_scans.sh) first.")
    from packaging.version import Version
    rows = []
    for dep in json.load(open(audit))["dependencies"]:
        vulns = dep.get("vulns", [])
        if not vulns:
            continue
        fixes = [min(Version(x) for x in v["fix_versions"]) for v in vulns if v.get("fix_versions")]
        cves = {a for v in vulns for a in [v["id"]] + v.get("aliases", []) if a.startswith("CVE-")}
        rows.append((dep["name"], dep["version"], len(vulns), str(max(fixes)) if fixes else "?", len(cves)))
    return sorted(rows, key=lambda r: -r[2])


DEP = load_deps()
MATRIX = [  # finding, Bandit, Semgrep, pip-audit, manual
 ("F1 YAML deserialization", "Yes", "Yes", "Partly", "Yes"), ("F2 SQL injection", "Yes", "Yes", "-", "Yes"),
 ("F3 Template injection", "-", "Yes", "-", "Yes"), ("F4 JWT verify disabled", "-", "-", "-", "Yes"),
 ("F5 Hard-coded secrets", "Yes", "-", "-", "Yes"), ("F6 IDOR / plaintext card", "-", "-", "-", "Yes"),
 ("F7 MD5 hashing", "Yes", "Yes", "-", "Yes"), ("F8 Secrets in logs", "-", "-", "-", "Yes"),
 ("F9 Unrestricted upload", "-", "-", "-", "Yes"), ("F10 Vulnerable libraries", "-", "-", "Yes", "Yes"),
]
RECS = [
 "Never trust input: validate it (allow-lists) and encode output. Pass data to templates and queries as parameters.",
 "Use one authentication and authorization layer for every route; check ownership on every object access.",
 "Keep secrets out of source code (environment variables or a vault) and rotate any secret that was ever committed.",
 "Use modern password hashing (Argon2 / bcrypt) and never log credentials or tokens.",
 "Avoid unsafe functions on untrusted data: yaml.load, pickle, eval, os.system, render_template_string with user data.",
 "Keep dependencies updated; run pip-audit and a SAST tool (Bandit, Semgrep) in CI on every pull request.",
 "Add rate limiting on login, security headers, request-size limits and generic error messages.",
 "Do manual code review for logic flaws (access control, authentication). Tools found only 6 of the 10 issues here.",
]
CI_SNIPPET = ("name: security-scan\non: [push, pull_request]\njobs:\n  scan:\n    runs-on: ubuntu-latest\n    steps:\n"
              "      - uses: actions/checkout@v4\n      - run: pip install bandit pip-audit\n"
              "      - run: bandit -r app -ll          # fail on medium+ issues\n"
              "      - run: pip-audit -r app/requirements.txt")


# --------------------------------------------------------------------- chart
def make_chart(path):
    fig, ax = plt.subplots(1, 2, figsize=(9, 3.2))
    sev = [counts[s] for s in SEV_ORDER]
    ax[0].bar(SEV_ORDER, sev, color=[SEV_COL[s] for s in SEV_ORDER])
    ax[0].set_title("Findings by severity (CVSS v3.1)", fontsize=10)
    ax[0].set_ylabel("Number of findings")
    for i, v in enumerate(sev):
        ax[0].text(i, v + .05, str(v), ha="center", fontsize=9)
    names = ["Bandit", "Semgrep", "pip-audit", "All 3 tools", "Manual review"]
    vals = [4, 4, 2, 6, 10]
    ax[1].barh(names, vals, color=["#2563eb", "#2563eb", "#2563eb", "#475569", "#15803d"])
    ax[1].set_xlim(0, 11)
    ax[1].invert_yaxis()
    ax[1].set_title("Findings detected (out of 10)", fontsize=10)
    for i, v in enumerate(vals):
        ax[1].text(v + .15, i, str(v), va="center", fontsize=9)
    for a in ax:
        a.spines[["top", "right"]].set_visible(False)
    plt.tight_layout()
    fig.savefig(path, dpi=160)
    plt.close(fig)


# ----------------------------------------------------------------------- PDF
def build_pdf(path, chart):
    ss = getSampleStyleSheet()
    body = ParagraphStyle("b", parent=ss["BodyText"], fontSize=9.5, leading=13.5)
    small = ParagraphStyle("s", parent=body, fontSize=8, leading=10.5)
    h1 = ParagraphStyle("h1", parent=ss["Heading1"], fontSize=15, textColor=colors.HexColor("#0f2a52"), spaceBefore=12)
    h2 = ParagraphStyle("h2", parent=ss["Heading2"], fontSize=11.5, textColor=colors.HexColor("#0f2a52"), spaceBefore=10)
    code = ParagraphStyle("c", fontName="Courier", fontSize=7.4, leading=9.2)
    title = ParagraphStyle("t", parent=ss["Title"], fontSize=24, textColor=colors.HexColor("#0f2a52"), alignment=TA_CENTER)
    sub = ParagraphStyle("sub", parent=body, alignment=TA_CENTER, fontSize=11, textColor=colors.HexColor("#475569"))
    P = lambda t, s=body: Paragraph(t, s)

    def codebox(text, bg="#f1f5f9"):
        t = Table([[Preformatted(text, code, maxLineLength=100)]], colWidths=[6.85 * inch])
        t.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), colors.HexColor(bg)),
                               ("BOX", (0, 0), (-1, -1), .4, colors.HexColor("#cbd5e1")),
                               ("LEFTPADDING", (0, 0), (-1, -1), 6), ("TOPPADDING", (0, 0), (-1, -1), 5),
                               ("BOTTOMPADDING", (0, 0), (-1, -1), 5)]))
        return t

    def table(rows, widths, head="#0f2a52", extra=None):
        t = Table(rows, colWidths=[w * inch for w in widths], repeatRows=1)
        st = [("BACKGROUND", (0, 0), (-1, 0), colors.HexColor(head)), ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
              ("GRID", (0, 0), (-1, -1), .4, colors.HexColor("#cbd5e1")), ("VALIGN", (0, 0), (-1, -1), "TOP"),
              ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f8fafc")]),
              ("TOPPADDING", (0, 0), (-1, -1), 3), ("BOTTOMPADDING", (0, 0), (-1, -1), 3)]
        t.setStyle(TableStyle(st + (extra or [])))
        return t

    hd = lambda t: Paragraph(f'<font color="white"><b>{t}</b></font>', small)
    sevtag = lambda f: f'<font color="{SEV_COL[f["sev"]]}"><b>{f["sev"]}</b></font>'
    score = lambda f: f"{f['score']:.1f}" if f["score"] is not None else "n/a"

    def footer(c, d):
        c.saveState()
        c.setFont("Helvetica", 8)
        c.setFillColor(colors.HexColor("#64748b"))
        c.drawString(.75 * inch, .45 * inch, "Secure Code Review | CodeAlpha Cyber Security Internship, Task 3")
        c.drawRightString(A4[0] - .75 * inch, .45 * inch, f"Page {d.page}")
        c.restoreState()

    s = []
    # cover + summary
    s += [Spacer(1, 20), P("Secure Code Review Report", title), Spacer(1, 6),
          P(f"Python / Flask application: <b>{TARGET}</b>", sub),
          P(f"Prepared by {escape(AUTHOR)} | CodeAlpha Cyber Security Internship | {DATE}", sub), Spacer(1, 16)]
    s += [P("1. Executive Summary", h1),
          P(f"This report documents a secure code review of <b>{TARGET}</b> (commit {COMMIT}), a public, intentionally "
            "vulnerable Python REST API built with Flask, SQLAlchemy and JWT (339 lines in app/app.py, 28 pinned dependencies). "
            "The review combined <b>three automated tools</b> (Bandit, Semgrep and pip-audit) with <b>manual code inspection</b>, "
            "and every finding was scored with <b>CVSS v3.1</b>."),
          Spacer(1, 4),
          P(f"<b>Result: 10 distinct vulnerabilities</b>: {counts['Critical']} Critical, {counts['High']} High, "
            f"{counts['Medium']} Medium. The most serious are unsafe YAML loading that allows remote code execution without "
            "login (F1) and hard-coded secrets that let anyone forge tokens (F5). Automated tools detected only <b>6 of the 10</b>; "
            "the other 4 (JWT verification bypass, IDOR, secrets in logs, unrestricted upload) were found only by reading the code."),
          Spacer(1, 6)]
    rows = [[hd("Severity"), hd("Count"), hd("Findings")]]
    for sv in SEV_ORDER:
        ids = ", ".join(f["id"] for f in F if f["sev"] == sv) or "-"
        rows.append([P(f'<font color="{SEV_COL[sv]}"><b>{sv}</b></font>', small), P(str(counts[sv]), small), P(ids, small)])
    s += [table(rows, [1.3, .8, 4.7]), Spacer(1, 8), Image(chart, width=6.8 * inch, height=2.42 * inch)]
    s += [P("2. Scope, Methodology and Tools", h1),
          P("<b>Target:</b> app/app.py and app/requirements.txt of the open-source training project. <b>Approach:</b> static analysis only. "
            "The application was not run and no system was attacked; exploitability statements come from reading the code. "
            "Because the target is a public, intentionally vulnerable teaching application, high finding counts are expected."),
          Spacer(1, 4)]
    tl = [[hd("Tool"), hd("Type"), hd("Result on this code base")],
          [P("Bandit 1.9.4", small), P("SAST for Python", small), P("9 issues: 1 High, 2 Medium, 6 Low", small)],
          [P("Semgrep 1.187 (community python rules)", small), P("Pattern-based SAST", small), P("14 results (6 ERROR, 8 WARNING) at 9 unique lines", small)],
          [P("pip-audit 2.10", small), P("Dependency scan (PyPI advisories)", small), P("153 advisories (about 89 unique) in 14 of 28 packages", small)],
          [P("Manual review", small), P("Line-by-line, OWASP Top 10 and CWE", small), P("Confirmed all findings, added 4 more", small)]]
    s += [table(tl, [2.2, 2.1, 2.55]), Spacer(1, 4),
          P("<b>Process:</b> (1) run the three tools, (2) read all 339 lines and confirm each alert, (3) discard false positives, "
            "(4) add issues tools cannot see, (5) score with CVSS v3.1, (6) write remediation and fixed code.", body),
          P("<b>Limitations:</b> no dynamic testing (DAST), no proof-of-concept exploitation, CVSS scores assume the app is deployed as-is "
            "and reachable. Items marked as unverified (XXE in the docx parser) need a runtime test.", body)]
    s.append(PageBreak())
    # summary table
    s.append(P("3. Findings Summary", h1))
    rows = [[hd("ID"), hd("Finding"), hd("Severity"), hd("CVSS"), hd("CWE"), hd("Location")]]
    for f in F:
        rows.append([P(f["id"], small), P(escape(f["title"]), small), P(sevtag(f), small), P(score(f), small),
                     P(f["cwe"], small), P(escape(f["loc"].split(" (")[0]), small)])
    s += [table(rows, [.4, 2.8, .75, .5, .95, 1.45]), Spacer(1, 4),
          P("Severity bands (CVSS v3.1): Critical 9.0-10, High 7.0-8.9, Medium 4.0-6.9, Low 0.1-3.9.", small)]
    # details
    s.append(P("4. Detailed Findings", h1))
    for f in F:
        vec = f"CVSS:3.1/{f['vec']}" if f["vec"] else "Not scored (aggregate of many advisories)"
        head = Table([[Paragraph(f'<font color="white"><b>{f["id"]}: {escape(f["title"])}</b></font>',
                                 ParagraphStyle("hh", parent=body, fontSize=10.5)),
                       Paragraph(f'<font color="white"><b>{f["sev"]} {score(f) if f["score"] else ""}</b></font>',
                                 ParagraphStyle("hr", parent=body, alignment=2))]],
                     colWidths=[5.4 * inch, 1.45 * inch])
        head.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), colors.HexColor(SEV_COL[f["sev"]])),
                                  ("TOPPADDING", (0, 0), (-1, -1), 5), ("BOTTOMPADDING", (0, 0), (-1, -1), 5)]))
        meta = P(f"<b>Location:</b> {escape(f['loc'])} &nbsp;|&nbsp; <b>{f['cwe']}</b> &nbsp;|&nbsp; <b>OWASP:</b> {escape(f['owasp'])}<br/>"
                 f"<b>Detected by:</b> {escape(f['tools'])}<br/><b>Vector:</b> {vec}", small)
        s.append(KeepTogether([head, Spacer(1, 3), meta, Spacer(1, 3), P("<b>Description.</b> " + escape(f["desc"])),
                               P("<b>Vulnerable code (excerpt)</b>", small), codebox(f["code"]), Spacer(1, 3),
                               P("<b>Impact.</b> " + escape(f["impact"]))]))
        s.append(KeepTogether([P("<b>Remediation.</b> " + escape(f["fix"])), codebox(f["fixcode"], "#ecfdf5"), Spacer(1, 10)]))
    # dependencies
    s.append(P("5. Dependency Analysis (pip-audit)", h1))
    s.append(P("Minimum version that fixes every advisory found for the package (from the advisory data). The code base targets "
               "Python 2, so upgrading needs a port to Python 3 and regression testing."))
    rows = [[hd("Package"), hd("Installed"), hd("Advisories"), hd("Unique CVEs"), hd("Upgrade to at least")]]
    for n, v, a, fx, c in DEP:
        rows.append([P(n, small), P(v, small), P(str(a), small), P(str(c), small), P(fx, small)])
    s += [table(rows, [1.5, 1.2, 1.1, 1.2, 1.85]), Spacer(1, 6)]
    # comparison
    s.append(P("6. Tool Comparison and Triage", h1))
    rows = [[hd("Finding"), hd("Bandit"), hd("Semgrep"), hd("pip-audit"), hd("Manual")]]
    rows += [[P(r[0], small)] + [P(x, small) for x in r[1:]] for r in MATRIX]
    s += [table(rows, [2.7, 1, 1, 1.1, 1.05]), Spacer(1, 4),
          P("<b>Observation:</b> each tool has blind spots. Bandit found hard-coded secrets that Semgrep did not; Semgrep found "
            "template injection that Bandit did not; pip-audit is the only one that sees vulnerable libraries; and logic flaws "
            "(F4, F6, F8, F9) needed a human reader. Using several tools plus manual review gives the best coverage.")]
    s.append(P("False positives and noise removed during triage", h2))
    rows = [[hd("Item"), hd("Why"), hd("Decision")]] + [[P(a, small), P(b, small), P(c, small)] for a, b, c in FALSE_POS]
    s += [table(rows, [1.9, 2.9, 2.05])]
    # recs
    s.append(P("7. Secure Coding Recommendations", h1))
    for i, r in enumerate(RECS, 1):
        s.append(P(f"{i}. {escape(r)}"))
    s += [P("Suggested remediation order", h2),
          P("<b>Immediately:</b> F1 (safe_load), F5 (rotate secrets, remove default admin). <b>Short term:</b> F2, F3, F4, F10. "
            "<b>Next:</b> F6, F7, F8, F9. <b>Long term:</b> add the CI pipeline below and migrate to Python 3."),
          P("Example CI pipeline (GitHub Actions)", h2), codebox(CI_SNIPPET)]
    s += [P("8. Conclusion", h1),
          P("The application contains the full range of common web flaws: injection (SQL, template, deserialization), broken "
            "authentication and access control, cryptographic failures, sensitive-data exposure and outdated components. "
            "Combining automated scanning with manual review found 10 vulnerabilities, 4 of which no tool reported. "
            "Applying the listed fixes and the CI checks would remove all Critical and High findings and prevent most of them "
            "from returning."),
          Spacer(1, 6), P("Tools: Bandit, Semgrep, pip-audit, CVSS v3.1 calculator (first.org), OWASP Top 10 (2021), MITRE CWE. "
                          "Target project: github.com/we45/Vulnerable-Flask-App (training use).", small)]
    SimpleDocTemplate(path, pagesize=A4, leftMargin=.75 * inch, rightMargin=.75 * inch, topMargin=.7 * inch,
                      bottomMargin=.8 * inch, title="Secure Code Review Report", author=AUTHOR).build(
        s, onFirstPage=footer, onLaterPages=footer)


# ------------------------------------------------------------------ Markdown
def build_md(path):
    L = [f"# Secure Code Review Report: {TARGET}", "",
         f"**Prepared by:** {AUTHOR} | **Date:** {DATE} | **Target commit:** `{COMMIT}`", "",
         "**Tools:** Bandit, Semgrep, pip-audit + manual review | **Scoring:** CVSS v3.1", "",
         "> Full PDF version: [`Secure_Code_Review_Report.pdf`](Secure_Code_Review_Report.pdf)", "",
         "## Summary", "",
         f"**10 vulnerabilities:** {counts['Critical']} Critical, {counts['High']} High, {counts['Medium']} Medium. "
         "Tools found 6 of 10; 4 were found only by manual review.", "",
         "![charts](charts.png)", "",
         "| ID | Finding | Severity | CVSS | CWE | Location | Detected by |", "|---|---|---|---|---|---|---|"]
    for f in F:
        L.append(f"| {f['id']} | {f['title']} | **{f['sev']}** | {score_md(f)} | {f['cwe']} | `{f['loc'].split(' (')[0]}` | {f['tools']} |")
    L += ["", "## Detailed findings", ""]
    for f in F:
        vec = f"CVSS:3.1/{f['vec']}" if f["vec"] else "not scored (aggregate)"
        L += [f"### {f['id']}: {f['title']} ({f['sev']}{', ' + score_md(f) if f['score'] else ''})", "",
              f"- **Location:** {f['loc']}", f"- **CWE:** {f['cwe']} | **OWASP:** {f['owasp']}", f"- **Vector:** `{vec}`",
              f"- **Detected by:** {f['tools']}", "", f"**Description.** {f['desc']}", "", "**Vulnerable code**",
              "```python", f["code"], "```", "", f"**Impact.** {f['impact']}", "", f"**Remediation.** {f['fix']}", "",
              "```python", f["fixcode"], "```", ""]
    L += ["## Dependency analysis", "", "| Package | Installed | Advisories | Unique CVEs | Upgrade to at least |", "|---|---|---|---|---|"]
    L += [f"| {n} | {v} | {a} | {c} | {fx} |" for n, v, a, fx, c in DEP]
    L += ["", "## Tool comparison", "", "| Finding | Bandit | Semgrep | pip-audit | Manual |", "|---|---|---|---|---|"]
    L += ["| " + " | ".join(r) + " |" for r in MATRIX]
    L += ["", "### Triage: false positives and noise", "", "| Item | Why | Decision |", "|---|---|---|"]
    L += [f"| {a} | {b} | {c} |" for a, b, c in FALSE_POS]
    L += ["", "## Recommendations", ""] + [f"{i}. {r}" for i, r in enumerate(RECS, 1)]
    L += ["", "### Example CI pipeline", "", "```yaml", CI_SNIPPET, "```", ""]
    open(path, "w", encoding="utf-8").write("\n".join(L))


def score_md(f):
    return f"{f['score']:.1f}" if f["score"] is not None else "n/a"


if __name__ == "__main__":
    out = os.path.join(HERE, "reports")
    os.makedirs(out, exist_ok=True)
    chart = os.path.join(out, "charts.png")
    make_chart(chart)
    build_pdf(os.path.join(out, "Secure_Code_Review_Report.pdf"), chart)
    build_md(os.path.join(out, "Secure_Code_Review_Report.md"))
    print("Done:", {f["id"]: (f["score"], f["sev"]) for f in F})
