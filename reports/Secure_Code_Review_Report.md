# Secure Code Review Report: we45/Vulnerable-Flask-App

**Prepared by:** <Your Name> | **Date:** 02 December 2026 | **Target commit:** `b6a4f97`

**Tools:** Bandit, Semgrep, pip-audit + manual review | **Scoring:** CVSS v3.1

> Full PDF version: [`Secure_Code_Review_Report.pdf`](Secure_Code_Review_Report.pdf)

## Summary

**10 vulnerabilities:** 2 Critical, 4 High, 4 Medium. Tools found 6 of 10; 4 were found only by manual review.

![charts](charts.png)

| ID | Finding | Severity | CVSS | CWE | Location | Detected by |
|---|---|---|---|---|---|---|
| F1 | Unsafe YAML deserialization (remote code execution) | **Critical** | 9.8 | CWE-502 | `app.py:329` | Bandit B506, Semgrep, pip-audit |
| F2 | SQL injection in customer search | **High** | 8.8 | CWE-89 | `app.py:261, 265` | Bandit B608, Semgrep (3 rules) |
| F3 | Server-side template injection through error pages | **High** | 8.8 | CWE-1336 | `app.py:271-281` | Semgrep (dangerous-template-string) |
| F4 | JWT signature verification disabled (authentication bypass) | **High** | 7.5 | CWE-347 | `app.py:96-99, used at 227` | Manual review (not detected by any tool) |
| F5 | Hard-coded secrets and default credentials | **Critical** | 9.1 | CWE-798 | `app.py:26-28, 63` | Bandit B105 (x4, rated Low) |
| F6 | Broken access control (IDOR) and plaintext card numbers | **Medium** | 6.5 | CWE-639 / CWE-311 | `app.py:207-214` | Manual review (not detected by any tool) |
| F7 | Weak password hashing (unsalted MD5) | **Medium** | 5.9 | CWE-327 / CWE-916 | `app.py:141` | Bandit B324 (High), Semgrep (2 rules) |
| F8 | Credentials and tokens written to logs | **Medium** | 4.4 | CWE-532 | `app.py:87, 98, 179` | Manual review (not detected by any tool) |
| F9 | Unrestricted file upload without authentication | **Medium** | 6.5 | CWE-434 | `app.py:290-308` | Manual review (Semgrep only flagged a code-quality item here) |
| F10 | Outdated dependencies with known vulnerabilities | **High** | n/a | CWE-1104 / CWE-1395 | `app/requirements.txt` | pip-audit |

## Detailed findings

### F1: Unsafe YAML deserialization (remote code execution) (Critical, 9.8)

- **Location:** app.py:329 (/yaml_hammer)
- **CWE:** CWE-502 | **OWASP:** A08:2021 Software and Data Integrity Failures
- **Vector:** `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`
- **Detected by:** Bandit B506, Semgrep, pip-audit

**Description.** The /yaml_hammer endpoint accepts an uploaded file from any anonymous user and parses it with yaml.load() without a safe loader. PyYAML's default loader can construct arbitrary Python objects and call functions that are named inside the YAML document.

**Vulnerable code**
```python
f = request.files['file']                   # no authentication
f.save(file_path)
with open(file_path, 'r') as yfile:
    y = yfile.read()
ydata = yaml.load(y)                           # line 329: unsafe loader
```

**Impact.** An unauthenticated attacker can execute arbitrary code on the server (full compromise of the host and data).

**Remediation.** Use yaml.safe_load(), require authentication, limit file size, and upgrade PyYAML (3.12 has known issues).

```python
ydata = yaml.safe_load(y)          # only plain data types are created
# plus: @login_required, MAX_CONTENT_LENGTH, and PyYAML >= 5.4
```

### F2: SQL injection in customer search (High, 8.8)

- **Location:** app.py:261, 265 (/search)
- **CWE:** CWE-89 | **OWASP:** A03:2021 Injection
- **Vector:** `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H`
- **Detected by:** Bandit B608, Semgrep (3 rules)

**Description.** The search term from the JSON body is formatted straight into a raw SQL string and executed. The commented-out lines above it show a safe ORM query that was not used.

**Vulnerable code**
```python
search_term = content['search']
str_query = "SELECT first_name, last_name, username FROM customer " \
            "WHERE username = '%s';" % search_term      # line 261
search_query = db.engine.execute(str_query)           # line 265
```

**Impact.** An authenticated user can read or modify the whole database (customer names, e-mails, card numbers, password hashes).

**Remediation.** Use parameterized queries or the ORM. Never build SQL with string formatting.

```python
from sqlalchemy import text
rows = db.session.execute(
    text("SELECT first_name, last_name, username FROM customer "
         "WHERE username = :u"), {"u": search_term})
# or: Customer.query.filter_by(username=search_term).all()
```

### F3: Server-side template injection through error pages (High, 8.8)

- **Location:** app.py:271-281 (main), 103-114 (same pattern)
- **CWE:** CWE-1336 | **OWASP:** A03:2021 Injection
- **Vector:** `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H`
- **Detected by:** Semgrep (dangerous-template-string)

**Description.** Two error handlers build the HTML page with % string formatting and then pass that string to render_template_string(), so the data becomes part of the Jinja2 template source. In /search the data is the exception text, which contains the attacker's own input. The handlers also expose dir, help and locals to the template, which widens what a template expression can reach. The 404 handler (line 103) uses request.url, which Werkzeug percent-encodes, so it is much harder to exploit but is the same unsafe pattern.

**Vulnerable code**
```python
template = '''<html> ... <h3>%s</h3> ... </html>''' % str(e)   # data inside template
return render_template_string(template, dir=dir, help=help,
                              locals=locals), 404      # line 281
```

**Impact.** Template expressions in attacker-controlled text are evaluated by Jinja2, which can lead to remote code execution on the server and also causes reflected XSS.

**Remediation.** Keep the template static and pass data as variables so Jinja2 escapes it. Return a generic error message to the client and log details server-side.

```python
ERROR_PAGE = '<h1>Oops, an error occurred</h1><h3>{{ msg }}</h3>'
return render_template_string(ERROR_PAGE, msg='Search failed'), 400
# never pass dir/help/locals into the template context
```

### F4: JWT signature verification disabled (authentication bypass) (High, 7.5)

- **Location:** app.py:96-99, used at 227 (/get/<id>)
- **CWE:** CWE-347 | **OWASP:** A07:2021 Identification and Authentication Failures
- **Vector:** `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N`
- **Detected by:** Manual review (not detected by any tool)

**Description.** insecure_verify() decodes the token with verify=False and always returns True. The /get/<cust_id> endpoint relies on it, so any well-formed token is accepted, even one signed with the wrong key or not signed at all.

**Vulnerable code**
```python
def insecure_verify(token):
    decoded = jwt.decode(token, verify = False)   # signature not checked
    print(decoded)
    return True                                   # always 'valid'
```

**Impact.** Anyone can read customer records, including card numbers, without a valid login.

**Remediation.** Delete insecure_verify() and use one verification function everywhere, with a fixed list of allowed algorithms and required claims.

```python
def verify_jwt(token):
    try:
        return jwt.decode(token, SECRET, algorithms=['HS256'],
                          issuer='we45', options={'require': ['exp', 'iss']})
    except jwt.PyJWTError:
        return None
```

### F5: Hard-coded secrets and default credentials (Critical, 9.1)

- **Location:** app.py:26-28, 63
- **CWE:** CWE-798 | **OWASP:** A07:2021 Identification and Authentication Failures
- **Vector:** `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N`
- **Detected by:** Bandit B105 (x4, rated Low)

**Description.** The JWT signing key is the word 'secret', the Flask session key and a second HMAC key are written in the source, and a default admin account is created with the password 'admin123'. The code is public on GitHub.

**Vulnerable code**
```python
app.config['SECRET_KEY_HMAC'] = 'secret'              # JWT signing key
app.config['SECRET_KEY_HMAC_2'] = 'am0r3C0mpl3xK3y'
app.secret_key = 'F12Zr47j...'
user.username = 'admin'; user.password = 'admin123'   # default login
```

**Impact.** Anyone can forge valid tokens (the key is public and trivially guessable) and impersonate any user, or log in as admin.

**Remediation.** Load secrets from environment variables or a secret manager, generate long random keys, rotate the exposed ones, and remove the default account (or force a password change).

```python
import os, secrets
SECRET = os.environ['JWT_SECRET']            # fail fast if missing
app.secret_key = os.environ['FLASK_SECRET_KEY']
# generate with: python -c "import secrets; print(secrets.token_hex(32))"
```

### F6: Broken access control (IDOR) and plaintext card numbers (Medium, 6.5)

- **Location:** app.py:207-214 (/fetch/customer), 230-237 (/get/<id>)
- **CWE:** CWE-639 / CWE-311 | **OWASP:** A01:2021 Broken Access Control
- **Vector:** `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N`
- **Detected by:** Manual review (not detected by any tool)

**Description.** Any logged-in user can request any customer id and receive that customer's data, including the full credit-card number, which is stored unencrypted. There is no ownership or role check. The first endpoint also reads customer_record.id before testing whether the record exists, which crashes on an unknown id.

**Vulnerable code**
```python
customer_record = Customer.query.get(customer_id)     # any id accepted
customer_dict = {'id': customer_record.id, ...,
                 'cc_num': customer_record.ccn, ...}    # full card number
```

**Impact.** Mass disclosure of personal and payment data by iterating over ids (IDOR); a compliance breach under PCI DSS.

**Remediation.** Check that the token's user is allowed to see the record, never return full card numbers (mask to last 4 digits), store card data only via a payment provider token, and test for None first.

```python
rec = Customer.query.get_or_404(customer_id)
if rec.username != token_user and not is_admin(token_user):
    abort(403)
return jsonify({'id': rec.id, 'cc_last4': rec.ccn[-4:]})
```

### F7: Weak password hashing (unsalted MD5) (Medium, 5.9)

- **Location:** app.py:141 (also 63, 182)
- **CWE:** CWE-327 / CWE-916 | **OWASP:** A02:2021 Cryptographic Failures
- **Vector:** `CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N`
- **Detected by:** Bandit B324 (High), Semgrep (2 rules)

**Description.** Passwords are hashed with MD5, which is fast and has no salt. In addition the login query compares the raw password to the stored value (line 182), and the seeded admin password is stored in plaintext, so the hash and the login logic do not even match.

**Vulnerable code**
```python
hash_pass = hashlib.md5(password).hexdigest()           # line 141
User.query.filter_by(username=username, password=password)  # line 182
```

**Impact.** If the database leaks, most passwords are recovered in seconds with rainbow tables or a GPU.

**Remediation.** Use a slow, salted password hash (Argon2, bcrypt or scrypt) and verify with a constant-time check.

```python
from werkzeug.security import generate_password_hash, check_password_hash
user.password = generate_password_hash(password)
if user and check_password_hash(user.password, password): ...
```

### F8: Credentials and tokens written to logs (Medium, 4.4)

- **Location:** app.py:87, 98, 179
- **CWE:** CWE-532 | **OWASP:** A09:2021 Security Logging and Monitoring Failures
- **Vector:** `CVSS:3.1/AV:L/AC:L/PR:H/UI:N/S:U/C:H/I:N/A:N`
- **Detected by:** Manual review (not detected by any tool)

**Description.** The code prints the full login request (username and password in clear text) and decoded JWT claims to standard output.

**Vulnerable code**
```python
content = request.json
print(content)                      # line 179: logs the password
print("JWT Token from API: {0}".format(decoded))   # line 87
```

**Impact.** Anyone with access to the logs (admins, log tools, support staff) can read user passwords and session data.

**Remediation.** Remove the print() calls. Use the logging module, log events (not secrets), and mask sensitive fields.

```python
import logging
log = logging.getLogger(__name__)
log.info('login attempt for user=%s', username)   # never log the password
```

### F9: Unrestricted file upload without authentication (Medium, 6.5)

- **Location:** app.py:290-308 (/xxe_uploader), 315-331 (/yaml_hammer)
- **CWE:** CWE-434 | **OWASP:** A04:2021 Insecure Design
- **Vector:** `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:L`
- **Detected by:** Manual review (Semgrep only flagged a code-quality item here)

**Description.** Both upload endpoints are open to anonymous users and accept any file type and size. Files are saved to disk and then parsed (docx and YAML). secure_filename() is used, which is good, but a random 1-100 prefix makes name collisions and overwrites likely. The docx upload should also be tested for XML external entity (XXE) handling.

**Vulnerable code**
```python
f = request.files['file']                    # no auth, no type or size check
fname = str(random.randint(1, 100)) + secure_filename(f.filename)
f.save(cwd + '/Files/' + fname)
```

**Impact.** Disk filling, overwriting of earlier uploads, and a way to feed hostile files into the vulnerable parsers (see F1).

**Remediation.** Require authentication, allow-list extensions, set MAX_CONTENT_LENGTH, save under a random UUID name outside the web root, and parse documents with XXE protections.

```python
app.config['MAX_CONTENT_LENGTH'] = 1 * 1024 * 1024
if not f.filename.lower().endswith(('.docx', '.yaml')): abort(400)
fname = uuid.uuid4().hex + ext
```

### F10: Outdated dependencies with known vulnerabilities (High)

- **Location:** app/requirements.txt (14 of 28 packages)
- **CWE:** CWE-1104 / CWE-1395 | **OWASP:** A06:2021 Vulnerable and Outdated Components
- **Vector:** `not scored (aggregate)`
- **Detected by:** pip-audit

**Description.** 14 of the 28 pinned packages (including Flask 0.12.2, Werkzeug 0.14.1, Jinja2 2.9.6, PyJWT 1.5.2, PyYAML 3.12, requests, urllib3, lxml and tornado) have known security advisories: 153 advisory entries, about 89 unique issues once duplicate identifiers are merged. The code is also written for Python 2 (MySQL-python, e.message), which is end-of-life.

**Vulnerable code**
```python
Flask==0.12.2
Werkzeug==0.14.1
Jinja2==2.9.6
PyJWT==1.5.2
PyYAML==3.12
requests==2.18.1
```

**Impact.** Attackers can use public exploits against the framework and libraries themselves. Severity differs per advisory, so one CVSS score would be misleading; the overall risk is rated High.

**Remediation.** Upgrade to maintained versions (see the table below), port the code to Python 3, pin with hashes, and run pip-audit in CI with automated update pull requests.

```python
pip install --upgrade flask werkzeug jinja2 pyjwt pyyaml requests urllib3 lxml tornado
pip-audit -r requirements.txt        # run in CI on every push
```

## Dependency analysis

| Package | Installed | Advisories | Unique CVEs | Upgrade to at least |
|---|---|---|---|---|
| certifi | 2017.4.17 | 2 | 1 | 2023.7.22 |
| flask | 0.12.2 | 8 | 4 | 3.1.3 |
| gevent | 1.2.2 | 2 | 1 | 23.9.0 |
| idna | 2.5 | 4 | 2 | 3.15 |
| jinja2 | 2.9.6 | 12 | 6 | 3.1.6 |
| lxml | 4.2.1 | 12 | 6 | 6.1.0 |
| pyjwt | 1.5.2 | 15 | 11 | 2.14.0 |
| python-docx | 0.8.5 | 2 | 1 | 0.8.6 |
| pyyaml | 3.12 | 4 | 2 | 5.4 |
| requests | 2.18.1 | 10 | 5 | 2.33.0 |
| sqlalchemy | 1.1.11 | 4 | 2 | 1.3.0b3 |
| tornado | 4.5.1 | 36 | 16 | 6.6.1 |
| urllib3 | 1.21.1 | 21 | 11 | 2.8.0 |
| werkzeug | 0.14.1 | 21 | 12 | 3.1.9 |

## Tool comparison

| Finding | Bandit | Semgrep | pip-audit | Manual |
|---|---|---|---|---|
| F1 YAML deserialization | Yes | Yes | Partly | Yes |
| F2 SQL injection | Yes | Yes | - | Yes |
| F3 Template injection | - | Yes | - | Yes |
| F4 JWT verify disabled | - | - | - | Yes |
| F5 Hard-coded secrets | Yes | - | - | Yes |
| F6 IDOR / plaintext card | - | - | - | Yes |
| F7 MD5 hashing | Yes | Yes | - | Yes |
| F8 Secrets in logs | - | - | - | Yes |
| F9 Unrestricted upload | - | - | - | Yes |
| F10 Vulnerable libraries | - | - | Yes | Yes |

### Triage: false positives and noise

| Item | Why | Decision |
|---|---|---|
| Bandit B311 (lines 295, 319) | random.randint() is used only for a file-name prefix, not for a secret or token. | Low risk. Not a security issue by itself (but collisions are noted in F9). |
| Semgrep unspecified-open-encoding (line 326) | Code-quality hint, not a vulnerability. | Informational. |
| Semgrep: 14 raw results | Several rules fire on the same line (e.g. 3 rules on line 261). | Equals 9 unique code locations. |
| pip-audit: 153 entries | The same flaw is listed under several IDs (PYSEC, GHSA, CVE). | About 89 unique issues. |
| Bandit severity vs real risk | Hard-coded secrets (F5) are rated Low by Bandit but allow full account takeover. | Scanner severity is not business risk; CVSS and context were used instead. |

## Recommendations

1. Never trust input: validate it (allow-lists) and encode output. Pass data to templates and queries as parameters.
2. Use one authentication and authorization layer for every route; check ownership on every object access.
3. Keep secrets out of source code (environment variables or a vault) and rotate any secret that was ever committed.
4. Use modern password hashing (Argon2 / bcrypt) and never log credentials or tokens.
5. Avoid unsafe functions on untrusted data: yaml.load, pickle, eval, os.system, render_template_string with user data.
6. Keep dependencies updated; run pip-audit and a SAST tool (Bandit, Semgrep) in CI on every pull request.
7. Add rate limiting on login, security headers, request-size limits and generic error messages.
8. Do manual code review for logic flaws (access control, authentication). Tools found only 6 of the 10 issues here.

### Example CI pipeline

```yaml
name: security-scan
on: [push, pull_request]
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: pip install bandit pip-audit
      - run: bandit -r app -ll          # fail on medium+ issues
      - run: pip-audit -r app/requirements.txt
```
