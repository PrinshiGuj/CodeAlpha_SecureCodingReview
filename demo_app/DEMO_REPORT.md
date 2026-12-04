# Secure Coding Review Report

**Application:** Flask web app (`vulnerable_app.py`), a deliberately vulnerable demo app
**Language:** Python 3 (Flask, SQLite)
**Review type:** Automated static analysis (Bandit) + manual code inspection
**Reviewer:** <Your Name> | CodeAlpha Cyber Security Internship, Task 3

---

## 1. Scope & Methodology
1. **Static analysis:** `bandit -r vulnerable_app.py` (raw output in `demo_app/reports/bandit_vulnerable.txt`)
2. **Manual review:** line-by-line inspection against the **OWASP Top 10** to catch issues Bandit cannot detect (XSS, path traversal)
3. **Remediation:** every finding fixed in `secure_app.py`
4. **Re-test:** Bandit re-run on the fixed code (`demo_app/reports/bandit_secure.txt`)

## 2. Summary of Results
| | Vulnerable app | Secure app |
|---|---|---|
| High | 4 | 0 |
| Medium | 5 | 0 |
| Low | 4 | 3 (informational, justified) |
| Manual-only findings (not detected by Bandit) | 2 | 0 |

## 3. Findings

| ID | Vulnerability | Severity | CWE | OWASP | Location |
|---|---|---|---|---|---|
| F1 | Command Injection | **High** | CWE-78 | A03 Injection | line 59 |
| F2 | Flask `debug=True` | **High** | CWE-489 | A05 Misconfiguration | line 89 |
| F3 | Weak password hashing (MD5) | **High** | CWE-327 | A02 Cryptographic Failures | lines 34, 44 |
| F4 | SQL Injection | Medium | CWE-89 | A03 Injection | lines 36, 45 |
| F5 | Code Injection via `eval()` | Medium | CWE-95 | A03 Injection | line 73 |
| F6 | Insecure Deserialization (`pickle`) | Medium | CWE-502 | A08 Integrity Failures | line 79 |
| F7 | Binding to all interfaces (`0.0.0.0`) | Medium | CWE-605 | A05 Misconfiguration | line 89 |
| F8 | Hardcoded secrets | Low | CWE-798 | A07 Auth Failures | lines 15, 16 |
| F9 | Predictable token (`random`) | Low | CWE-330 | A02 Cryptographic Failures | line 84 |
| F10 | Reflected XSS *(manual)* | Medium | CWE-79 | A03 Injection | line 53 |
| F11 | Path Traversal *(manual)* | High | CWE-22 | A01 Broken Access Control | line 66 |

*(Severity for F10/F11 is assigned manually; Bandit does not detect them.)*

---

### F1: Command Injection (High)
**Vulnerable code**
```python
os.system("ping -c 1 " + host)
```
**Impact:** `?host=8.8.8.8; cat /etc/passwd` runs arbitrary OS commands on the server (full compromise).
**Fix**
```python
ip = str(ipaddress.ip_address(host))          # validate
subprocess.run(["ping", "-c", "1", ip], timeout=5)   # no shell, argument list
```

### F2: Debug mode enabled (High)
**Vulnerable code:** `app.run(debug=True)`
**Impact:** The Werkzeug debugger allows remote code execution and leaks source code and stack traces.
**Fix:** `app.run(debug=False)`. In production use Gunicorn/uWSGI behind a reverse proxy.

### F3: Weak password hashing (High)
**Vulnerable code**
```python
password = hashlib.md5(request.form["password"].encode()).hexdigest()
```
**Impact:** MD5 is fast and unsalted, so leaked hashes are cracked in seconds with rainbow tables/GPUs.
**Fix**
```python
hashed = generate_password_hash(password)           # salted PBKDF2/scrypt
check_password_hash(stored_hash, password)
```

### F4: SQL Injection (Medium)
**Vulnerable code**
```python
query = f"SELECT * FROM users WHERE username='{u}' AND password='{p}'"
```
**Impact:** Username `admin' --` bypasses login; attackers can read or modify the whole database.
**Fix:** Parameterized queries
```python
con.execute("SELECT password FROM users WHERE username = ?", (u,))
```

### F5: Code Injection via eval() (Medium)
**Vulnerable code:** `eval(expr)`
**Impact:** `?expr=__import__('os').system('id')` executes arbitrary Python.
**Fix:** `ast.literal_eval(expr)` (literals only) or a proper math-expression parser.

### F6: Insecure Deserialization (Medium)
**Vulnerable code:** `pickle.loads(base64.b64decode(data))`
**Impact:** Pickle can execute code during loading, so a crafted payload gives remote code execution.
**Fix:** Use a safe data format such as `json.loads()`. Never unpickle untrusted data.

### F7: Binding to all interfaces (Medium)
**Vulnerable code:** `app.run(host="0.0.0.0")`
**Impact:** The app (with its debug console) is reachable from every machine on the network.
**Fix:** `host="127.0.0.1"` for development; use a reverse proxy with TLS in production.

### F8: Hardcoded secrets (Low)
**Vulnerable code**
```python
app.secret_key = "supersecret123"
ADMIN_PASSWORD = "admin@123"
```
**Impact:** Anyone with repo access can forge session cookies; secrets leak via Git history.
**Fix:** `app.secret_key = os.environ.get("SECRET_KEY")`. Keep secrets in environment variables or a secret manager, and add `.env` to `.gitignore`.

### F9: Predictable token (Low)
**Vulnerable code:** `random.randint(100000, 999999)`
**Impact:** Mersenne Twister is predictable, so password-reset tokens can be guessed.
**Fix:** `secrets.token_urlsafe(32)`

### F10: Reflected XSS (Medium, manual finding)
**Vulnerable code**
```python
return "<h1>Results for " + q + "</h1>"
```
**Impact:** `?q=<script>alert(document.cookie)</script>` runs JavaScript in the victim's browser (session theft).
**Fix:** `escape(q)` from `markupsafe`, or use Jinja2 templates which auto-escape. Add a Content-Security-Policy header.

### F11: Path Traversal (High, manual finding)
**Vulnerable code**
```python
open("files/" + name, "rb")
```
**Impact:** `?file=../etc/passwd` reads any file on the server.
**Fix:** `send_from_directory(FILES_DIR, name)`, which blocks `` sequences.

---

## 4. Residual Bandit Findings in the Secure App (Low)
| Bandit ID | Reason it is acceptable |
|---|---|
| B404 (import subprocess) | Informational only; the module is used safely |
| B603 / B607 (subprocess call) | Shell is not used, arguments are passed as a list, and the host is validated as a real IP address. `ping` is resolved from PATH; in production use the full path (`/bin/ping`). |

## 5. General Secure Coding Recommendations
1. **Validate all input** (allow-list) and **encode all output**.
2. Use **parameterized queries / ORM**, never string concatenation for SQL.
3. Hash passwords with **bcrypt / scrypt / Argon2**; enforce a minimum length.
4. Never hardcode secrets; use environment variables or a vault.
5. Turn **off debug mode** in production; serve over **HTTPS**.
6. Avoid `eval`, `exec`, `pickle` and `os.system` on user data.
7. Add **rate limiting**, **CSRF protection** (Flask-WTF) and security headers (Flask-Talisman).
8. Keep dependencies updated; scan them with `pip-audit`.
9. Run **Bandit/Semgrep in CI** on every commit, and do peer code reviews.

## 6. Conclusion
The review found **11 distinct vulnerabilities** (13 Bandit alerts + 2 manual findings), covering injection, broken access control, cryptographic failures and misconfiguration from the OWASP Top 10. All were fixed in `secure_app.py`, and the re-scan shows 0 High and 0 Medium issues.

## 7. Tools Used
- [Bandit](https://github.com/PyCQA/bandit): Python static security analyzer
- OWASP Top 10 and CWE as classification references
